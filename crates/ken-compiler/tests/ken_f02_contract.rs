//! Contract tests for `F02` — conservative static read footprint derivation for every v1 query node (`EF01`).
//!
//! Structured into `ken_f02_contract::golden` and `ken_f02_contract::boundary` so
//! `cargo test --test ken_f02_contract`, `cargo test ken_f02_contract::golden`, and
//! `cargo test ken_f02_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f02_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_compiler::evidence::{
        CompletenessKind, EvidenceLimits, EvidenceSubject, ObservationKind, OperationKind,
        PlanStrategy, canonical_footprint_json, decode_evidence_footprint_json,
        derive_requirement_id, footprint_digest_hex, validate_evidence_footprint,
    };
    use ken_compiler::footprint::{
        FootprintAnalysis, FootprintError, FootprintLimits, FootprintRequest, MAX_EXPR_DEPTH,
        MAX_IR_NODE_DEPTH, OperatorKind, derive_footprint_from_json, derive_query_footprint,
    };
    use ken_compiler::{
        AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
        FieldMeta, GroupKey, Layer, LiteralValue, Measure, MeasureLaw, NullsOrder, ProjectedField,
        QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType, SortDirection, SortKey,
        TemporalRole, parse_sql_to_ir, query_ir_digest_hex,
    };
    use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
    use serde::Deserialize;
    use serde_json::Value;

    const FIXTURE_FILES: [&str; 6] = [
        "ef01_01_scan.json",
        "ef01_02_filter.json",
        "ef01_03_group.json",
        "ef01_04_project.json",
        "ef01_05_sort.json",
        "ef01_06_limit.json",
    ];

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn gh_profile_catalog() -> BTreeMap<String, RelationMeta> {
        let path = repo_root().join("fixtures/gh-profile/catalog_v2.json");
        let raw = fs::read_to_string(&path).expect("read catalog_v2.json");
        let doc: Value = serde_json::from_str(&raw).expect("parse catalog_v2.json");
        let mut out = BTreeMap::new();
        for rel in doc["relations"].as_array().expect("relations array") {
            let name = rel["name"].as_str().expect("relation name").to_owned();
            let grain: Vec<String> = rel["grain"]
                .as_array()
                .expect("grain array")
                .iter()
                .map(|g| g.as_str().expect("grain str").to_owned())
                .collect();
            let mut fields = BTreeMap::new();
            for field in rel["fields"].as_array().expect("fields array") {
                let field_id = field["id"].as_str().expect("field id").to_owned();
                let st = &field["semanticType"];
                let law = match st["law"].as_str().expect("law") {
                    "SUM" => MeasureLaw::Sum,
                    "RATIO" => MeasureLaw::Ratio,
                    _ => MeasureLaw::NonAdditive,
                };
                let temporal_role = st["temporalRole"].as_str().map(|r| match r {
                    "EVENT_TIME" => TemporalRole::EventTime,
                    "OBSERVATION_TIME" => TemporalRole::ObservationTime,
                    other => panic!("unexpected temporalRole {other}"),
                });
                let additive_across = st["additiveAcross"]
                    .as_array()
                    .expect("additiveAcross")
                    .iter()
                    .map(|d| d.as_str().expect("dim").to_owned())
                    .collect();
                fields.insert(
                    field_id.clone(),
                    FieldMeta {
                        field_id,
                        quantity_kind: st["quantityKind"]
                            .as_str()
                            .expect("quantityKind")
                            .to_owned(),
                        unit: st["unit"].as_str().expect("unit").to_owned(),
                        currency: st["currency"].as_str().map(str::to_owned),
                        temporal_role,
                        law,
                        additive_across,
                    },
                );
            }
            out.insert(
                name.clone(),
                RelationMeta {
                    name,
                    grain,
                    fields,
                },
            );
        }
        out
    }

    fn sample_subject() -> EvidenceSubject {
        EvidenceSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: "flyingrobots/ken".to_owned(),
            native_cut_digest: "a".repeat(64),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: "b".repeat(64),
            evidence_catalog_digest: Some("c".repeat(64)),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: "d".repeat(64),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: "e".repeat(64),
        }
    }

    /// Counting guard that represents any downstream provider scan boundary.
    /// Static footprint derivation never receives this guard and on any error
    /// the guard counter must remain strictly 0.
    struct ZeroScanGuard {
        attempted_scans: AtomicUsize,
    }

    impl ZeroScanGuard {
        const fn new() -> Self {
            Self {
                attempted_scans: AtomicUsize::new(0),
            }
        }

        fn record_if_ok<T, E>(&self, res: Result<T, E>) -> Result<T, E> {
            if res.is_ok() {
                self.attempted_scans.fetch_add(1, Ordering::SeqCst);
            }
            res
        }

        fn count(&self) -> usize {
            self.attempted_scans.load(Ordering::SeqCst)
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        id: String,
        operator: OperatorKind,
        requested_observations: Vec<ObservationKind>,
        ir: Value,
        expected: FixtureExpected,
    }

    #[expect(
        clippy::struct_excessive_bools,
        reason = "mirrors the five independent expected fixture flags"
    )]
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureExpected {
        scan_ir_path: String,
        relation: String,
        layer: Layer,
        grain: Vec<String>,
        required_fields: Vec<String>,
        tie_fields: Vec<String>,
        requires_multiplicity: bool,
        requires_nullability: bool,
        requires_lineage: bool,
        requires_resolution_history: bool,
        has_unordered_limit: bool,
        located_predicates: Vec<ExpectedPredicate>,
        node_snapshots: Vec<ExpectedNodeSnapshot>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExpectedPredicate {
        ir_path: String,
        predicate_ir_path: String,
        post_group: bool,
        resolved_base_fields: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExpectedNodeSnapshot {
        ir_path: String,
        operator: OperatorKind,
        resolved_base_fields: Vec<String>,
    }

    fn load_fixture(file_name: &str) -> FixtureFile {
        let path = repo_root().join("fixtures/footprint").join(file_name);
        let raw = fs::read_to_string(&path).expect("read fixture file");
        serde_json::from_str(&raw).expect("parse fixture JSON")
    }

    fn assert_valid_canonical_footprint(analysis: &FootprintAnalysis) {
        validate_evidence_footprint(&analysis.footprint, &EvidenceLimits::DEFAULT)
            .expect("derived footprint must pass RFC 10 validation");
        let recomputed =
            footprint_digest_hex(&analysis.footprint).expect("recompute footprint digest");
        assert_eq!(analysis.footprint_digest, recomputed);
        assert_eq!(
            analysis.footprint.footprint_digest.as_deref(),
            Some(recomputed.as_str())
        );
        for req in &analysis.footprint.requirements {
            let derived = derive_requirement_id(req).expect("recompute requirement id");
            assert_eq!(req.id, derived);
        }
        let canon = canonical_footprint_json(&analysis.footprint).expect("canonical JSON");
        let decoded = decode_evidence_footprint_json(&canon).expect("round-trip decode");
        assert_eq!(
            footprint_digest_hex(&decoded).expect("round-trip digest"),
            analysis.footprint_digest
        );
    }

    // -----------------------------------------------------------------------
    // Independent conservative AST reference oracle for stress/fuzz checks
    // Shares ZERO derivation logic with `ken_compiler::footprint`.
    // -----------------------------------------------------------------------

    fn oracle_collect_expr_refs(expr: &Expr, out: &mut BTreeSet<String>) {
        match expr {
            Expr::Field { field_id, .. } => {
                out.insert(field_id.clone());
            }
            Expr::AggregateRef { alias, .. } => {
                out.insert(alias.clone());
            }
            Expr::Literal { .. } => {}
            Expr::Compare { left, right, .. } => {
                oracle_collect_expr_refs(left, out);
                oracle_collect_expr_refs(right, out);
            }
            Expr::Boolean { args, .. } => {
                for a in args {
                    oracle_collect_expr_refs(a, out);
                }
            }
            Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
                oracle_collect_expr_refs(input, out);
            }
            Expr::In { input, values, .. } => {
                oracle_collect_expr_refs(input, out);
                for v in values {
                    oracle_collect_expr_refs(v, out);
                }
            }
        }
    }

    fn oracle_scope_map(
        node: &QueryNode,
        catalog: &BTreeMap<String, RelationMeta>,
    ) -> BTreeMap<String, BTreeSet<String>> {
        match node {
            QueryNode::Scan { relation } => catalog[&relation.name]
                .fields
                .keys()
                .map(|k| (k.clone(), BTreeSet::from([k.clone()])))
                .collect(),
            QueryNode::Filter { input, .. }
            | QueryNode::Sort { input, .. }
            | QueryNode::Limit { input, .. } => oracle_scope_map(input, catalog),
            QueryNode::Group {
                input,
                keys,
                measures,
            } => {
                let child = oracle_scope_map(input, catalog);
                let mut map = BTreeMap::new();
                for k in keys {
                    let mut refs = BTreeSet::new();
                    oracle_collect_expr_refs(&k.expr, &mut refs);
                    let mut base = BTreeSet::new();
                    for r in refs {
                        base.extend(child[&r].iter().cloned());
                    }
                    map.insert(k.alias.clone(), base);
                }
                for m in measures {
                    let mut base = BTreeSet::new();
                    if let Some(e) = &m.expr {
                        let mut refs = BTreeSet::new();
                        oracle_collect_expr_refs(e, &mut refs);
                        for r in refs {
                            base.extend(child[&r].iter().cloned());
                        }
                    }
                    map.insert(m.alias.clone(), base);
                }
                map
            }
            QueryNode::Project { input, fields } => {
                let child = oracle_scope_map(input, catalog);
                let mut map = BTreeMap::new();
                for f in fields {
                    let mut refs = BTreeSet::new();
                    oracle_collect_expr_refs(&f.expr, &mut refs);
                    let mut base = BTreeSet::new();
                    for r in refs {
                        base.extend(child[&r].iter().cloned());
                    }
                    map.insert(f.alias.clone(), base);
                }
                map
            }
        }
    }

    fn oracle_required_base_fields(
        node: &QueryNode,
        demanded: &BTreeSet<String>,
        catalog: &BTreeMap<String, RelationMeta>,
    ) -> BTreeSet<String> {
        let scope = oracle_scope_map(node, catalog);
        match node {
            QueryNode::Scan { relation } => {
                let mut out = demanded.clone();
                out.extend(catalog[&relation.name].grain.iter().cloned());
                out
            }
            QueryNode::Filter { input, predicate } => {
                let mut next = demanded.clone();
                oracle_collect_expr_refs(predicate, &mut next);
                oracle_required_base_fields(input, &next, catalog)
            }
            QueryNode::Group {
                input,
                keys,
                measures,
            } => {
                let mut next = BTreeSet::new();
                for k in keys {
                    oracle_collect_expr_refs(&k.expr, &mut next);
                }
                for m in measures {
                    if let Some(e) = &m.expr {
                        oracle_collect_expr_refs(e, &mut next);
                    }
                }
                oracle_required_base_fields(input, &next, catalog)
            }
            QueryNode::Project { input, fields } => {
                let mut next = BTreeSet::new();
                for f in fields {
                    oracle_collect_expr_refs(&f.expr, &mut next);
                }
                oracle_required_base_fields(input, &next, catalog)
            }
            QueryNode::Sort { input, keys } => {
                let mut next: BTreeSet<String> = scope.keys().cloned().collect();
                for k in keys {
                    oracle_collect_expr_refs(&k.expr, &mut next);
                }
                oracle_required_base_fields(input, &next, catalog)
            }
            QueryNode::Limit { input, .. } => {
                let next = if oracle_has_order(input) {
                    demanded.clone()
                } else {
                    scope.keys().cloned().collect()
                };
                oracle_required_base_fields(input, &next, catalog)
            }
        }
    }

    fn oracle_has_order(node: &QueryNode) -> bool {
        match node {
            QueryNode::Sort { .. } | QueryNode::Group { .. } => true,
            QueryNode::Scan { .. } => false,
            QueryNode::Filter { input, .. }
            | QueryNode::Project { input, .. }
            | QueryNode::Limit { input, .. } => oracle_has_order(input),
        }
    }

    fn assert_fixture_matches(fixture: &FixtureFile, analysis: &FootprintAnalysis) {
        assert_valid_canonical_footprint(analysis);
        assert_eq!(analysis.footprint.operation, OperationKind::Query);
        assert_eq!(analysis.footprint.requirements.len(), 1);
        assert_eq!(analysis.footprint.alternatives.len(), 1);
        assert_eq!(
            analysis.footprint.alternatives[0].strategy,
            PlanStrategy::FullScan
        );

        let req = &analysis.footprint.requirements[0];
        assert_eq!(req.ir_path, fixture.expected.scan_ir_path, "{}", fixture.id);
        assert_eq!(req.relation, fixture.expected.relation, "{}", fixture.id);
        assert_eq!(req.layer, fixture.expected.layer, "{}", fixture.id);
        assert_eq!(analysis.layer, fixture.expected.layer, "{}", fixture.id);
        assert_eq!(req.grain, fixture.expected.grain, "{}", fixture.id);
        assert_eq!(
            req.kind,
            CompletenessKind::CompleteRelation,
            "{}",
            fixture.id
        );
        assert!(req.domain.unrestricted, "{}", fixture.id);

        let actual_fields: Vec<String> = req.fields.iter().map(|f| f.field_id.clone()).collect();
        assert_eq!(
            actual_fields, fixture.expected.required_fields,
            "required fields mismatch for {}",
            fixture.id
        );
        assert_eq!(
            req.qualifiers.tie_fields, fixture.expected.tie_fields,
            "tie fields mismatch for {}",
            fixture.id
        );
        assert_eq!(
            req.qualifiers.requires_multiplicity, fixture.expected.requires_multiplicity,
            "{}",
            fixture.id
        );
        assert_eq!(
            req.qualifiers.requires_nullability, fixture.expected.requires_nullability,
            "{}",
            fixture.id
        );
        assert_eq!(
            req.qualifiers.requires_lineage, fixture.expected.requires_lineage,
            "{}",
            fixture.id
        );
        assert_eq!(
            req.qualifiers.requires_resolution_history,
            fixture.expected.requires_resolution_history,
            "{}",
            fixture.id
        );
        assert_eq!(
            analysis.has_unordered_limit, fixture.expected.has_unordered_limit,
            "{}",
            fixture.id
        );
        assert_fixture_diagnostics(fixture, analysis);
    }

    fn assert_fixture_diagnostics(fixture: &FixtureFile, analysis: &FootprintAnalysis) {
        assert_eq!(
            analysis.located_predicates.len(),
            fixture.expected.located_predicates.len(),
            "{}",
            fixture.id
        );
        for (actual, exp) in analysis
            .located_predicates
            .iter()
            .zip(&fixture.expected.located_predicates)
        {
            assert_eq!(actual.ir_path, exp.ir_path, "{}", fixture.id);
            assert_eq!(
                actual.predicate_ir_path, exp.predicate_ir_path,
                "{}",
                fixture.id
            );
            assert_eq!(actual.post_group, exp.post_group, "{}", fixture.id);
            let actual_pred_fields: Vec<String> =
                actual.resolved_base_fields.iter().cloned().collect();
            assert_eq!(
                actual_pred_fields, exp.resolved_base_fields,
                "{}",
                fixture.id
            );
        }

        assert_eq!(
            analysis.node_diagnostics.len(),
            fixture.expected.node_snapshots.len(),
            "{}",
            fixture.id
        );
        for (actual, exp) in analysis
            .node_diagnostics
            .iter()
            .zip(&fixture.expected.node_snapshots)
        {
            assert_eq!(actual.ir_path, exp.ir_path, "{}", fixture.id);
            assert_eq!(actual.operator, exp.operator, "{}", fixture.id);
            assert_eq!(
                actual.resolved_base_fields, exp.resolved_base_fields,
                "node snapshot mismatch at {} in {}",
                exp.ir_path, fixture.id
            );
        }
    }

    mod golden {
        use super::*;

        #[test]
        fn all_six_v1_operator_fixtures_match_hand_walked_footprints_and_ir_paths() {
            // Oracle: RFC 10 Section 3 (EF01) + hand-walked fixtures in fixtures/footprint/ef01_*.json
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let mut seen_operators = BTreeSet::new();

            for file_name in FIXTURE_FILES {
                let fixture = load_fixture(file_name);
                seen_operators.insert(fixture.operator);

                let ir_json =
                    serde_json::to_string(&fixture.ir).expect("serialize fixture IR JSON");
                let request = FootprintRequest::query(
                    &subject,
                    &catalog,
                    fixture.requested_observations.clone(),
                );
                let analysis = derive_footprint_from_json(&ir_json, &request)
                    .unwrap_or_else(|err| panic!("fixture {} failed: {err}", fixture.id));
                assert_fixture_matches(&fixture, &analysis);
            }

            assert_eq!(
                seen_operators.len(),
                6,
                "must exercise all 6 v1 relational operators"
            );
        }

        #[test]
        fn projected_total_retains_unprojected_where_field_and_projected_away_sort_and_tie_inputs()
        {
            // Oracle: Issue #84 acceptance — projected total depends on unprojected WHERE field
            // and every relevant sort/tie input even when sort key is projected away after sorting.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let fixture = load_fixture("ef01_06_limit.json");
            let ir_json = serde_json::to_string(&fixture.ir).expect("serialize IR");
            let request = FootprintRequest::query(
                &subject,
                &catalog,
                vec![
                    ObservationKind::Values,
                    ObservationKind::RowMultiplicity,
                    ObservationKind::RowOrder,
                ],
            );

            let analysis = derive_footprint_from_json(&ir_json, &request).expect("derive");
            let req = &analysis.footprint.requirements[0];
            let field_ids: BTreeSet<&str> =
                req.fields.iter().map(|f| f.field_id.as_str()).collect();

            // Output only projects `total_views`, yet:
            assert!(field_ids.contains("views"), "summed measure operand");
            assert!(
                field_ids.contains("clones"),
                "unprojected WHERE field must remain in footprint"
            );
            assert!(
                field_ids.contains("day"),
                "unprojected WHERE and grain field must remain"
            );
            assert!(
                field_ids.contains("repo"),
                "sort key projected away after sorting must remain"
            );
            assert_eq!(req.qualifiers.tie_fields, vec!["repo", "views"]);
            assert!(!field_ids.contains("commits"));
            assert!(!field_ids.contains("unique_visitors"));
        }

        #[test]
        fn hidden_tie_field_is_retained_when_projected_away_after_sorting() {
            // Oracle: Issue #84 known failure mode — hidden tie field must not be pruned too early.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let fixture = load_fixture("ef01_05_sort.json");
            let ir_json = serde_json::to_string(&fixture.ir).expect("serialize IR");
            let request = FootprintRequest::query(
                &subject,
                &catalog,
                vec![ObservationKind::Values, ObservationKind::RowOrder],
            );

            let analysis = derive_footprint_from_json(&ir_json, &request).expect("derive");
            let req = &analysis.footprint.requirements[0];
            let field_ids: BTreeSet<&str> =
                req.fields.iter().map(|f| f.field_id.as_str()).collect();

            assert!(
                field_ids.contains("clones"),
                "hidden tie_clones column in Sort input must not be pruned by outer Project"
            );
            assert!(
                field_ids.contains("views"),
                "sort key v projected away by outer Project must remain"
            );
            assert_eq!(req.qualifiers.tie_fields, vec!["views", "repo", "clones"]);
            assert!(
                !field_ids.contains("commits"),
                "column dropped BEFORE Sort is not a tie input"
            );
        }

        #[test]
        fn alias_shadowing_traces_backward_to_true_base_field() {
            // Oracle: RFC 10 Section 3 — expand aliases backward to resolved input IDs.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Project {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "gh_profile_repo_daily".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        fields: vec![
                            // Shadow `repo` with `clones`, and drop `views`
                            ProjectedField {
                                alias: "repo".to_owned(),
                                expr: Expr::Field {
                                    field_id: "clones".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                            ProjectedField {
                                alias: "unused_commits".to_owned(),
                                expr: Expr::Field {
                                    field_id: "commits".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    fields: vec![ProjectedField {
                        alias: "shadowed_out".to_owned(),
                        expr: Expr::Field {
                            field_id: "repo".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            };

            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let analysis = derive_query_footprint(&ir, &request).expect("derive shadowed alias");
            let req = &analysis.footprint.requirements[0];
            let field_ids: Vec<String> = req.fields.iter().map(|f| f.field_id.clone()).collect();

            // `shadowed_out` -> `repo` (inner alias) -> `clones` (base), plus grain `[day, repo]`.
            // Inner `Project` also unconditionally evaluates `unused_commits` (`commits`) in
            // `ken-exec`, so `commits` must remain in the footprint while omitted `views` is excluded.
            assert_eq!(field_ids, vec!["clones", "commits", "day", "repo"]);
            assert!(!field_ids.iter().any(|f| f == "views"));
            assert_eq!(
                analysis.node_diagnostics[0]
                    .alias_provenance
                    .get("shadowed_out"),
                Some(&vec!["clones".to_owned()])
            );
        }

        #[test]
        fn post_group_filter_is_flagged_and_traces_aggregate_ref_backward() {
            // Oracle: RFC 10 Section 3 & Issue #85 prereq — post-group Filter sets post_group=true.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Filter {
                        input: Box::new(QueryNode::Group {
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: "gh_profile_repo_daily".to_owned(),
                                    schema_digest: None,
                                },
                            }),
                            keys: vec![GroupKey {
                                alias: "repo".to_owned(),
                                expr: Expr::Field {
                                    field_id: "repo".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            }],
                            measures: vec![Measure {
                                alias: "total_clones".to_owned(),
                                op: AggregateOp::Sum,
                                expr: Some(Expr::Field {
                                    field_id: "clones".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                semantic_type: SemanticType::ExactInt,
                            }],
                        }),
                        predicate: Expr::Compare {
                            cmp: CompareOp::Gt,
                            left: Box::new(Expr::AggregateRef {
                                alias: "total_clones".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            }),
                            right: Box::new(Expr::Literal {
                                value: LiteralValue::ExactInt("5".to_owned()),
                            }),
                        },
                    }),
                    fields: vec![ProjectedField {
                        alias: "repo".to_owned(),
                        expr: Expr::Field {
                            field_id: "repo".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            };

            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let analysis = derive_query_footprint(&ir, &request).expect("derive HAVING plan");
            assert_eq!(analysis.located_predicates.len(), 1);
            let pred = &analysis.located_predicates[0];
            assert!(pred.post_group, "post-group Filter must be flagged for F03");
            assert_eq!(pred.ir_path, "$.root.input");
            assert_eq!(
                pred.resolved_base_fields,
                BTreeSet::from(["clones".to_owned()])
            );

            let field_ids: Vec<String> = analysis.footprint.requirements[0]
                .fields
                .iter()
                .map(|f| f.field_id.clone())
                .collect();
            assert_eq!(field_ids, vec!["clones", "day", "repo"]);
        }

        #[test]
        fn count_star_vs_count_column_distinguishes_nullability_and_multiplicity() {
            // Oracle: RFC 10 Section 3 — COUNT(*) requires multiplicity; COUNT(x) also requires nullability.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let count_star_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Group {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "gh_profile_repo_daily".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    keys: vec![],
                    measures: vec![Measure {
                        alias: "row_count".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            };
            let count_col_ir = QueryIr {
                root: QueryNode::Group {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "gh_profile_repo_daily".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    keys: vec![],
                    measures: vec![Measure {
                        alias: "views_count".to_owned(),
                        op: AggregateOp::Count,
                        expr: Some(Expr::Field {
                            field_id: "views".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
                ..count_star_ir.clone()
            };

            let req_cfg =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let star = derive_query_footprint(&count_star_ir, &req_cfg).expect("count(*)");
            let col = derive_query_footprint(&count_col_ir, &req_cfg).expect("count(views)");

            assert!(
                star.footprint.requirements[0]
                    .qualifiers
                    .requires_multiplicity
            );
            assert!(
                !star.footprint.requirements[0]
                    .qualifiers
                    .requires_nullability
            );
            assert_eq!(
                star.footprint.requirements[0]
                    .fields
                    .iter()
                    .map(|f| f.field_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["day", "repo"]
            );

            assert!(
                col.footprint.requirements[0]
                    .qualifiers
                    .requires_multiplicity
            );
            assert!(
                col.footprint.requirements[0]
                    .qualifiers
                    .requires_nullability
            );
            assert_eq!(
                col.footprint.requirements[0]
                    .fields
                    .iter()
                    .map(|f| f.field_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["day", "repo", "views"]
            );
        }

        #[test]
        fn sql_frontend_plan_derives_consistent_conservative_footprint() {
            // Oracle: SQL frontend lowering + RFC 10 Section 3.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let ir = parse_sql_to_ir(
                "SELECT repo AS r, SUM(views) AS total_views \
                 FROM silver.gh_profile_repo_daily \
                 WHERE day >= '2026-01-01' AND clones >= 0 \
                 GROUP BY repo \
                 ORDER BY total_views DESC \
                 LIMIT 10",
            )
            .expect("parse SQL");
            let request = FootprintRequest::query(
                &subject,
                &catalog,
                vec![
                    ObservationKind::Values,
                    ObservationKind::RowOrder,
                    ObservationKind::Lineage,
                ],
            );

            let analysis = derive_query_footprint(&ir, &request).expect("derive SQL footprint");
            assert_valid_canonical_footprint(&analysis);
            let req = &analysis.footprint.requirements[0];
            let fields: Vec<&str> = req.fields.iter().map(|f| f.field_id.as_str()).collect();
            assert_eq!(fields, vec!["clones", "day", "repo", "views"]);
            assert!(req.qualifiers.requires_lineage);
            assert!(req.qualifiers.requires_multiplicity);
            assert!(req.qualifiers.requires_nullability);
            assert_eq!(req.qualifiers.tie_fields, vec!["views", "repo"]);
        }

        #[test]
        fn resolution_history_observation_emits_source_replay_strategy() {
            // Oracle: RFC 10 Section 3 — resolution history requires SourceReplay / ResolutionHistory.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Bronze,
                        name: "gh_profile_events".to_owned(),
                        schema_digest: None,
                    },
                },
            };
            let request = FootprintRequest::query(
                &subject,
                &catalog,
                vec![ObservationKind::Values, ObservationKind::ResolutionHistory],
            );
            let analysis = derive_query_footprint(&ir, &request).expect("derive bronze replay");
            assert_valid_canonical_footprint(&analysis);
            let req = &analysis.footprint.requirements[0];
            assert_eq!(req.layer, Layer::Bronze);
            assert_eq!(req.kind, CompletenessKind::ResolutionHistory);
            assert!(req.qualifiers.requires_resolution_history);
            assert_eq!(
                analysis.footprint.alternatives[0].strategy,
                PlanStrategy::SourceReplay
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn changed_bound_parameter_changes_footprint_and_neg_zero_normalizes() {
            // Oracle: Issue #84 acceptance — changing a bound parameter changes the footprint.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let base_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::from([
                    (
                        "repo".to_owned(),
                        LiteralValue::String("flyingrobots/ken".to_owned()),
                    ),
                    (
                        "min_views".to_owned(),
                        LiteralValue::ExactInt("10".to_owned()),
                    ),
                ]),
                root: QueryNode::Filter {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "gh_profile_repo_daily".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    predicate: Expr::Compare {
                        cmp: CompareOp::Gte,
                        left: Box::new(Expr::Field {
                            field_id: "views".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::ExactInt("10".to_owned()),
                        }),
                    },
                },
            };

            let mut changed_param_ir = base_ir.clone();
            changed_param_ir.parameters.insert(
                "min_views".to_owned(),
                LiteralValue::ExactInt("11".to_owned()),
            );

            let mut added_param_ir = base_ir.clone();
            added_param_ir
                .parameters
                .insert("extra".to_owned(), LiteralValue::Bool(true));

            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let a = derive_query_footprint(&base_ir, &request).expect("base");
            let b = derive_query_footprint(&changed_param_ir, &request).expect("changed param");
            let c = derive_query_footprint(&added_param_ir, &request).expect("added param");

            assert_ne!(
                a.footprint.query_ir_digest, b.footprint.query_ir_digest,
                "changing parameter value must change queryIrDigest"
            );
            assert_ne!(
                a.footprint_digest, b.footprint_digest,
                "changing parameter value must change footprint digest"
            );
            assert_ne!(
                a.footprint_digest, c.footprint_digest,
                "adding a bound parameter must change footprint digest"
            );
            assert_eq!(a.parameters, base_ir.parameters);
            assert_eq!(b.parameters, changed_param_ir.parameters);

            // -0.0 and +0.0 parameter normalize identically.
            let mut neg_zero = base_ir.clone();
            neg_zero
                .parameters
                .insert("z".to_owned(), LiteralValue::Binary64Finite(-0.0));
            let mut pos_zero = base_ir;
            pos_zero
                .parameters
                .insert("z".to_owned(), LiteralValue::Binary64Finite(0.0));
            assert_eq!(
                derive_query_footprint(&neg_zero, &request)
                    .expect("-0.0")
                    .footprint_digest,
                derive_query_footprint(&pos_zero, &request)
                    .expect("+0.0")
                    .footprint_digest
            );
        }

        #[test]
        fn changed_layer_changes_requirement_id_and_footprint_digest() {
            // Oracle: Issue #84 Approach — retain layer in requirement and footprint identity.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let silver = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                },
            };
            let gold = QueryIr {
                root: QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Gold,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                },
                ..silver.clone()
            };
            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let fp_silver = derive_query_footprint(&silver, &request).expect("silver");
            let fp_gold = derive_query_footprint(&gold, &request).expect("gold");

            assert_eq!(fp_silver.layer, Layer::Silver);
            assert_eq!(fp_gold.layer, Layer::Gold);
            assert_ne!(
                fp_silver.footprint.requirements[0].id,
                fp_gold.footprint.requirements[0].id
            );
            assert_ne!(fp_silver.footprint_digest, fp_gold.footprint_digest);
        }

        fn assert_unsupported_json_ops_refuse(
            request: &FootprintRequest<'_>,
            guard: &ZeroScanGuard,
        ) {
            for bad_op in ["join", "window", "union", "eval_js"] {
                let raw = format!(
                    r#"{{
                        "version": "data-query-ir/v1",
                        "numericProfile": "bunny.exact/v1",
                        "executionProfile": "ken.exec/v1",
                        "parameters": {{}},
                        "root": {{
                            "op": "{bad_op}",
                            "input": {{
                                "op": "scan",
                                "relation": {{ "layer": "silver", "name": "gh_profile_repo_daily" }}
                            }}
                        }}
                    }}"#
                );
                let res = guard.record_if_ok(derive_footprint_from_json(&raw, request));
                assert!(
                    matches!(res, Err(FootprintError::UnsupportedOperator { ref op, .. }) if op == bad_op),
                    "expected UnsupportedOperator for {bad_op}, got {res:?}"
                );
            }

            let bad_expr = r#"{
                "version": "data-query-ir/v1",
                "numericProfile": "bunny.exact/v1",
                "executionProfile": "ken.exec/v1",
                "parameters": {},
                "root": {
                    "op": "filter",
                    "input": {
                        "op": "scan",
                        "relation": { "layer": "silver", "name": "gh_profile_repo_daily" }
                    },
                    "predicate": {
                        "op": "subquery",
                        "sql": "SELECT 1"
                    }
                }
            }"#;
            let res = guard.record_if_ok(derive_footprint_from_json(bad_expr, request));
            assert!(
                matches!(res, Err(FootprintError::UnsupportedOperator { ref op, ref ir_path, .. }) if op == "subquery" && ir_path == "$.root.predicate"),
                "expected UnsupportedOperator for subquery expr, got {res:?}"
            );
        }

        fn assert_unratified_stats_refuse(request: &FootprintRequest<'_>, guard: &ZeroScanGuard) {
            for unratified in [
                AggregateOp::Correlation,
                AggregateOp::Regression,
                AggregateOp::Nnls,
                AggregateOp::Quantile,
                AggregateOp::Sketch,
            ] {
                let ir = QueryIr {
                    version: DATA_QUERY_IR_VERSION.to_owned(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    parameters: BTreeMap::new(),
                    root: QueryNode::Group {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "gh_profile_repo_daily".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        keys: vec![],
                        measures: vec![Measure {
                            alias: "bad_stat".to_owned(),
                            op: unratified,
                            expr: Some(Expr::Field {
                                field_id: "views".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::Binary64Finite,
                        }],
                    },
                };
                let res = guard.record_if_ok(derive_query_footprint(&ir, request));
                assert!(
                    matches!(res, Err(FootprintError::UnsupportedOperator { .. })),
                    "expected UnsupportedOperator for {unratified:?}, got {res:?}"
                );
            }
        }

        #[test]
        fn unsupported_operators_refuse_statically_with_zero_scans() {
            // Oracle: Issue #84 acceptance — an unsupported operator refuses with zero scans.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let guard = ZeroScanGuard::new();

            assert_unsupported_json_ops_refuse(&request, &guard);
            assert_unratified_stats_refuse(&request, &guard);

            let valid_scan = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                },
            };

            let mut join_req = request.clone();
            join_req.operation = OperationKind::Join;
            let res = guard.record_if_ok(derive_query_footprint(&valid_scan, &join_req));
            assert!(matches!(
                res,
                Err(FootprintError::UnsupportedOperation {
                    operation: OperationKind::Join,
                    ..
                })
            ));

            let bad_sum = QueryIr {
                root: QueryNode::Group {
                    input: Box::new(valid_scan.root.clone()),
                    keys: vec![GroupKey {
                        alias: "repo".to_owned(),
                        expr: Expr::Field {
                            field_id: "repo".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![Measure {
                        alias: "bad_u".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(Expr::Field {
                            field_id: "unique_visitors".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
                ..valid_scan.clone()
            };
            let res = guard.record_if_ok(derive_query_footprint(&bad_sum, &request));
            assert!(matches!(res, Err(FootprintError::TypeCheck(_))));

            let bare_agg_ref = QueryIr {
                root: QueryNode::Project {
                    input: Box::new(valid_scan.root.clone()),
                    fields: vec![ProjectedField {
                        alias: "bad_ref".to_owned(),
                        expr: Expr::AggregateRef {
                            alias: "views".to_owned(),
                            agg: AggregateOp::Sum,
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
                ..valid_scan.clone()
            };
            let res = guard.record_if_ok(derive_query_footprint(&bare_agg_ref, &request));
            assert!(matches!(
                res,
                Err(FootprintError::UnsupportedOperator { ref op, .. }) if op == "aggregate_ref"
            ));

            let mut b64_ir = valid_scan;
            b64_ir.numeric_profile = KEN_BINARY64_PROFILE_ID.to_owned();
            let res = guard.record_if_ok(derive_query_footprint(&b64_ir, &request));
            assert!(matches!(
                res,
                Err(FootprintError::ProfileMismatch {
                    field: "numericProfile",
                    ..
                })
            ));

            assert_eq!(
                guard.count(),
                0,
                "refused plans must invoke strictly zero scans"
            );
        }

        #[test]
        fn unordered_limit_sets_diagnostic_flag_and_retains_all_competitor_inputs() {
            // Oracle: RFC 10 Section 3 — unordered LIMIT cannot certify subset; retains all inputs.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Limit {
                        input: Box::new(QueryNode::Project {
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: "gh_profile_repo_daily".to_owned(),
                                    schema_digest: None,
                                },
                            }),
                            fields: vec![
                                ProjectedField {
                                    alias: "repo".to_owned(),
                                    expr: Expr::Field {
                                        field_id: "repo".to_owned(),
                                        semantic_type: SemanticType::String,
                                    },
                                    semantic_type: SemanticType::String,
                                },
                                ProjectedField {
                                    alias: "clones".to_owned(),
                                    expr: Expr::Field {
                                        field_id: "clones".to_owned(),
                                        semantic_type: SemanticType::ExactInt,
                                    },
                                    semantic_type: SemanticType::ExactInt,
                                },
                            ],
                        }),
                        count: 1,
                    }),
                    fields: vec![ProjectedField {
                        alias: "repo".to_owned(),
                        expr: Expr::Field {
                            field_id: "repo".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            };

            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let analysis = derive_query_footprint(&ir, &request).expect("derive unordered limit");
            assert!(analysis.has_unordered_limit);
            assert!(analysis.node_diagnostics[1].unordered_limit);
            assert!(
                analysis.footprint.requirements[0]
                    .qualifiers
                    .requires_multiplicity
            );
            let field_ids: Vec<&str> = analysis.footprint.requirements[0]
                .fields
                .iter()
                .map(|f| f.field_id.as_str())
                .collect();
            // Even though outer Project drops `clones`, unordered Limit conservatively keeps all inputs.
            assert_eq!(field_ids, vec!["clones", "day", "repo"]);
        }

        #[test]
        fn nested_expressions_succeed_at_depth_bound_and_reject_above_depth_bound() {
            // Oracle: Issue #84 Test plan (Fuzz & stress) — nested expressions up to depth bound.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);

            let make_nested_not = |depth: usize| -> QueryIr {
                // Leaf comparison has depth 2 (Compare -> Field/Literal).
                // Wrapping in `depth - 2` NOT nodes yields exact AST depth == `depth`.
                let mut expr = Expr::Compare {
                    cmp: CompareOp::Gte,
                    left: Box::new(Expr::Field {
                        field_id: "clones".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt("0".to_owned()),
                    }),
                };
                for _ in 0..depth.saturating_sub(2) {
                    expr = Expr::Boolean {
                        bool_op: BooleanOp::Not,
                        args: vec![expr],
                    };
                }
                QueryIr {
                    version: DATA_QUERY_IR_VERSION.to_owned(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    parameters: BTreeMap::new(),
                    root: QueryNode::Project {
                        input: Box::new(QueryNode::Filter {
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: "gh_profile_repo_daily".to_owned(),
                                    schema_digest: None,
                                },
                            }),
                            predicate: expr,
                        }),
                        fields: vec![ProjectedField {
                            alias: "repo".to_owned(),
                            expr: Expr::Field {
                                field_id: "repo".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    },
                }
            };

            // Exactly at MAX_EXPR_DEPTH -> succeeds and still retains deep `clones` leaf!
            let at_bound = make_nested_not(MAX_EXPR_DEPTH);
            let analysis = derive_query_footprint(&at_bound, &request)
                .expect("expression at exact depth bound must succeed");
            let fields: BTreeSet<&str> = analysis.footprint.requirements[0]
                .fields
                .iter()
                .map(|f| f.field_id.as_str())
                .collect();
            assert!(
                fields.contains("clones"),
                "deeply nested predicate leaf at depth {MAX_EXPR_DEPTH} must be retained"
            );

            // Exceeding MAX_EXPR_DEPTH -> cleanly refused with LimitExceeded and zero scans!
            let guard = ZeroScanGuard::new();
            let over_bound = make_nested_not(MAX_EXPR_DEPTH + 1);
            let err = guard.record_if_ok(derive_query_footprint(&over_bound, &request));
            assert!(matches!(
                err,
                Err(FootprintError::LimitExceeded {
                    limit: "maxExprDepth",
                    ..
                })
            ));
            assert_eq!(guard.count(), 0);
        }

        #[test]
        fn nested_operator_chain_enforces_ir_node_depth_bound() {
            // Oracle: FootprintLimits::max_ir_node_depth prevents unbounded recursion.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);

            let make_chain = |nodes: usize| -> QueryIr {
                let mut node = QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                };
                for _ in 1..nodes {
                    node = QueryNode::Limit {
                        input: Box::new(node),
                        count: 100,
                    };
                }
                QueryIr {
                    version: DATA_QUERY_IR_VERSION.to_owned(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    parameters: BTreeMap::new(),
                    root: node,
                }
            };

            let at_bound = make_chain(MAX_IR_NODE_DEPTH);
            let ok = derive_query_footprint(&at_bound, &request)
                .expect("plan at exact MAX_IR_NODE_DEPTH must succeed");
            assert_eq!(ok.node_diagnostics.len(), MAX_IR_NODE_DEPTH);

            let over_bound = make_chain(MAX_IR_NODE_DEPTH + 1);
            let err = derive_query_footprint(&over_bound, &request);
            assert!(matches!(
                err,
                Err(FootprintError::LimitExceeded {
                    limit: "maxIrNodeDepth",
                    ..
                })
            ));
        }

        fn next_u64(state: &mut u64) -> u64 {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            x
        }

        fn pick_index(rng: &mut u64, len: usize) -> usize {
            let bound = u64::try_from(len).expect("non-empty small slice");
            usize::try_from(next_u64(rng) % bound).expect("index fits usize")
        }

        fn col_ref_expr(name: &str, semantic_type: SemanticType, agg: Option<AggregateOp>) -> Expr {
            match agg {
                Some(op) => Expr::AggregateRef {
                    alias: name.to_owned(),
                    agg: op,
                    semantic_type,
                },
                None => Expr::Field {
                    field_id: name.to_owned(),
                    semantic_type,
                },
            }
        }

        fn build_seeded_predicate(rng: &mut u64, f_int: &str, f_str: &str) -> Expr {
            Expr::Boolean {
                bool_op: if next_u64(rng).is_multiple_of(2) {
                    BooleanOp::And
                } else {
                    BooleanOp::Or
                },
                args: vec![
                    Expr::Compare {
                        cmp: CompareOp::Gte,
                        left: Box::new(Expr::Field {
                            field_id: f_int.to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::ExactInt("0".to_owned()),
                        }),
                    },
                    Expr::IsNull {
                        input: Box::new(Expr::Field {
                            field_id: "observed_at".to_owned(),
                            semantic_type: SemanticType::Timestamp,
                        }),
                        negated: next_u64(rng).is_multiple_of(2),
                    },
                    Expr::In {
                        input: Box::new(Expr::Field {
                            field_id: f_str.to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        values: vec![Expr::Literal {
                            value: LiteralValue::String("flyingrobots/ken".to_owned()),
                        }],
                        negated: false,
                    },
                    Expr::Like {
                        input: Box::new(Expr::Field {
                            field_id: "repo".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        pattern: "flyingrobots/%".to_owned(),
                        case_insensitive: next_u64(rng).is_multiple_of(2),
                        negated: false,
                    },
                ],
            }
        }

        fn build_seeded_group(
            rng: &mut u64,
            input: QueryNode,
            int_fields: &[&str],
        ) -> (QueryNode, Vec<(String, SemanticType, Option<AggregateOp>)>) {
            let m_col = int_fields[pick_index(rng, int_fields.len())];
            let (measure, agg_op) = if next_u64(rng).is_multiple_of(3) {
                (
                    Measure {
                        alias: "m_out".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    },
                    AggregateOp::Count,
                )
            } else {
                (
                    Measure {
                        alias: "m_out".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(Expr::Field {
                            field_id: m_col.to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    },
                    AggregateOp::Sum,
                )
            };
            let node = QueryNode::Group {
                input: Box::new(input),
                keys: vec![GroupKey {
                    alias: "g_repo".to_owned(),
                    expr: Expr::Field {
                        field_id: "repo".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![measure],
            };
            let cols = vec![
                ("g_repo".to_owned(), SemanticType::String, None),
                ("m_out".to_owned(), SemanticType::ExactInt, Some(agg_op)),
            ];
            (node, cols)
        }

        fn build_seeded_inner_project(
            rng: &mut u64,
            input: QueryNode,
            int_fields: &[&str],
        ) -> (QueryNode, Vec<(String, SemanticType, Option<AggregateOp>)>) {
            let chosen_a = int_fields[pick_index(rng, int_fields.len())];
            let chosen_b = int_fields[pick_index(rng, int_fields.len())];
            let mut fields = vec![
                ProjectedField {
                    alias: "p_repo".to_owned(),
                    expr: Expr::Field {
                        field_id: "repo".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedField {
                    alias: "p_a".to_owned(),
                    expr: Expr::Field {
                        field_id: chosen_a.to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                },
            ];
            let mut cols = vec![
                ("p_repo".to_owned(), SemanticType::String, None),
                ("p_a".to_owned(), SemanticType::ExactInt, None),
            ];
            if chosen_b != chosen_a {
                fields.push(ProjectedField {
                    alias: "p_tie".to_owned(),
                    expr: Expr::Field {
                        field_id: chosen_b.to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                });
                cols.push(("p_tie".to_owned(), SemanticType::ExactInt, None));
            }
            (
                QueryNode::Project {
                    input: Box::new(input),
                    fields,
                },
                cols,
            )
        }

        fn build_seeded_plan(
            rng: &mut u64,
            case_idx: u32,
            saw_ops: &mut BTreeSet<OperatorKind>,
        ) -> QueryIr {
            let int_fields = ["views", "clones", "commits"];
            let str_fields = ["day", "repo"];
            let mut node = QueryNode::Scan {
                relation: RelationRef {
                    layer: match next_u64(rng) % 3 {
                        0 => Layer::Bronze,
                        1 => Layer::Silver,
                        _ => Layer::Gold,
                    },
                    name: "gh_profile_repo_daily".to_owned(),
                    schema_digest: None,
                },
            };
            saw_ops.insert(OperatorKind::Scan);

            if !next_u64(rng).is_multiple_of(5) {
                let f_int = int_fields[pick_index(rng, int_fields.len())];
                let f_str = str_fields[pick_index(rng, str_fields.len())];
                node = QueryNode::Filter {
                    input: Box::new(node),
                    predicate: build_seeded_predicate(rng, f_int, f_str),
                };
                saw_ops.insert(OperatorKind::Filter);
            }

            let mut current_cols = vec![
                ("day".to_owned(), SemanticType::String, None),
                ("repo".to_owned(), SemanticType::String, None),
                ("views".to_owned(), SemanticType::ExactInt, None),
                ("clones".to_owned(), SemanticType::ExactInt, None),
                ("commits".to_owned(), SemanticType::ExactInt, None),
            ];
            let grouped = next_u64(rng).is_multiple_of(2);
            if grouped {
                let (next_node, next_cols) = build_seeded_group(rng, node, &int_fields);
                node = next_node;
                current_cols = next_cols;
                saw_ops.insert(OperatorKind::Group);
            } else if next_u64(rng).is_multiple_of(2) {
                let (next_node, next_cols) = build_seeded_inner_project(rng, node, &int_fields);
                node = next_node;
                current_cols = next_cols;
                saw_ops.insert(OperatorKind::Project);
            }

            if !next_u64(rng).is_multiple_of(3) {
                let (sort_col, sort_ty, agg_opt) =
                    &current_cols[pick_index(rng, current_cols.len())];
                node = QueryNode::Sort {
                    input: Box::new(node),
                    keys: vec![SortKey {
                        expr: col_ref_expr(sort_col, *sort_ty, *agg_opt),
                        direction: if next_u64(rng).is_multiple_of(2) {
                            SortDirection::Asc
                        } else {
                            SortDirection::Desc
                        },
                        nulls: if next_u64(rng).is_multiple_of(2) {
                            NullsOrder::First
                        } else {
                            NullsOrder::Last
                        },
                    }],
                };
                saw_ops.insert(OperatorKind::Sort);
            }

            if next_u64(rng).is_multiple_of(2) {
                let (keep_col, keep_ty, agg_opt) = &current_cols[0];
                node = QueryNode::Project {
                    input: Box::new(node),
                    fields: vec![ProjectedField {
                        alias: "final_out".to_owned(),
                        expr: col_ref_expr(keep_col, *keep_ty, *agg_opt),
                        semantic_type: *keep_ty,
                    }],
                };
                saw_ops.insert(OperatorKind::Project);
            }

            if next_u64(rng).is_multiple_of(2) {
                node = QueryNode::Limit {
                    input: Box::new(node),
                    count: (next_u64(rng) % 20) + 1,
                };
                saw_ops.insert(OperatorKind::Limit);
            }

            QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::from([(
                    "case".to_owned(),
                    LiteralValue::ExactInt(case_idx.to_string()),
                )]),
                root: node,
            }
        }

        #[test]
        fn seeded_stress_generator_varies_all_six_operators_and_matches_independent_oracle() {
            // Oracle: Independent AST walker + RFC 10 round-trip wire validation across 120 seeded plans.
            // Replay seed: 0xF02E_F010_2026_1229_u64.
            const SEED: u64 = 0xF02E_F010_2026_1229;
            let mut rng = SEED;
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let mut saw_ops = BTreeSet::new();

            for case_idx in 0..120u32 {
                let ir = build_seeded_plan(&mut rng, case_idx, &mut saw_ops);
                let request = FootprintRequest {
                    operation: OperationKind::Query,
                    requested_observations: vec![ObservationKind::Values],
                    subject: &subject,
                    catalog: &catalog,
                    field_types: BTreeMap::new(),
                    limits: FootprintLimits::DEFAULT,
                };

                let analysis = derive_query_footprint(&ir, &request)
                    .unwrap_or_else(|err| panic!("seed={SEED:#x} case={case_idx} failed: {err}"));
                assert_valid_canonical_footprint(&analysis);
                assert_eq!(
                    analysis.footprint.query_ir_digest,
                    query_ir_digest_hex(&ir).expect("ir digest")
                );

                let root_scope = oracle_scope_map(&ir.root, &catalog);
                let root_demanded: BTreeSet<String> = root_scope.keys().cloned().collect();
                let oracle_fields = oracle_required_base_fields(&ir.root, &root_demanded, &catalog);
                let actual_fields: BTreeSet<String> = analysis.footprint.requirements[0]
                    .fields
                    .iter()
                    .map(|f| f.field_id.clone())
                    .collect();
                assert_eq!(
                    actual_fields, oracle_fields,
                    "seed={SEED:#x} case={case_idx}: footprint fields disagreed with independent oracle"
                );
            }

            assert_eq!(
                saw_ops.len(),
                6,
                "stress suite must exercise all 6 v1 operators"
            );
        }

        fn shadowed_day_project_node() -> QueryNode {
            QueryNode::Project {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                }),
                fields: vec![
                    ProjectedField {
                        alias: "day".to_owned(),
                        expr: Expr::Field {
                            field_id: "views".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                    ProjectedField {
                        alias: "real_day".to_owned(),
                        expr: Expr::Field {
                            field_id: "day".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    },
                ],
            }
        }

        #[test]
        fn bs10_pre_group_alias_shadowing_does_not_overwrite_base_column_semantic_type() {
            // Regression (BS-10): Pre-group `Project` aliasing `views` (ExactInt) as `day`
            // (which shadows base `String` column `day`) must not overwrite base `day`'s
            // `SemanticType::String` when a downstream pre-group Filter/Sort references alias `day`.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let request = FootprintRequest {
                operation: OperationKind::Query,
                requested_observations: vec![ObservationKind::Values],
                subject: &subject,
                catalog: &catalog,
                field_types: BTreeMap::new(),
                limits: FootprintLimits::DEFAULT,
            };

            let filter_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Filter {
                    input: Box::new(shadowed_day_project_node()),
                    predicate: Expr::Compare {
                        cmp: CompareOp::Gte,
                        left: Box::new(Expr::Field {
                            field_id: "day".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::ExactInt("10".to_owned()),
                        }),
                    },
                },
            };
            let sort_ir = QueryIr {
                root: QueryNode::Sort {
                    input: Box::new(shadowed_day_project_node()),
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "day".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                },
                ..filter_ir.clone()
            };

            for ir in [&filter_ir, &sort_ir] {
                let analysis = derive_query_footprint(ir, &request).expect("footprint derives");
                let field_map: BTreeMap<&str, SemanticType> = analysis.footprint.requirements[0]
                    .fields
                    .iter()
                    .map(|f| (f.field_id.as_str(), f.semantic_type))
                    .collect();
                assert_eq!(
                    field_map.get("day"),
                    Some(&SemanticType::String),
                    "shadowing alias `day` (ExactInt) must not overwrite base `day` (String): {field_map:?}"
                );
                assert_eq!(field_map.get("views"), Some(&SemanticType::ExactInt));
            }
        }

        fn f4_plan_with_root(root: QueryNode) -> QueryIr {
            QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root,
            }
        }

        fn f4_silver_scan() -> QueryNode {
            QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "gh_profile_repo_daily".to_owned(),
                    schema_digest: None,
                },
            }
        }

        fn f4_field_proj(
            alias: &str,
            field_id: &str,
            semantic_type: SemanticType,
        ) -> ProjectedField {
            ProjectedField {
                alias: alias.to_owned(),
                expr: Expr::Field {
                    field_id: field_id.to_owned(),
                    semantic_type,
                },
                semantic_type,
            }
        }

        fn f4_count_star_measure() -> Measure {
            Measure {
                alias: "row_count".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }
        }

        #[test]
        fn f4_intermediate_project_unused_column_retained_matching_ken_exec_evaluation() {
            // Regression (F-4): `ken-exec`'s `QueryNode::Project` evaluates every projected
            // field unconditionally with no dead-column pruning. Intermediate `Project`
            // columns dropped by an outer `Group` or `Project` must still retain their base
            // operands and nullability in the derived footprint.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);

            let group_ir = f4_plan_with_root(QueryNode::Group {
                input: Box::new(QueryNode::Project {
                    input: Box::new(f4_silver_scan()),
                    fields: vec![
                        f4_field_proj("repo", "repo", SemanticType::String),
                        f4_field_proj("unused_views", "views", SemanticType::ExactInt),
                    ],
                }),
                keys: vec![GroupKey {
                    alias: "repo".to_owned(),
                    expr: Expr::Field {
                        field_id: "repo".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![f4_count_star_measure()],
            });
            let group_analysis = derive_query_footprint(&group_ir, &request).expect("derive group");
            let group_fields: BTreeSet<&str> = group_analysis.footprint.requirements[0]
                .fields
                .iter()
                .map(|f| f.field_id.as_str())
                .collect();
            assert!(group_fields.contains("views"), "{group_fields:?}");

            let nested_proj_ir = f4_plan_with_root(QueryNode::Project {
                input: Box::new(QueryNode::Project {
                    input: Box::new(f4_silver_scan()),
                    fields: vec![
                        f4_field_proj("repo", "repo", SemanticType::String),
                        f4_field_proj("unused_views", "views", SemanticType::ExactInt),
                        ProjectedField {
                            alias: "unused_null_check".to_owned(),
                            expr: Expr::IsNull {
                                input: Box::new(Expr::Field {
                                    field_id: "observed_at".to_owned(),
                                    semantic_type: SemanticType::Timestamp,
                                }),
                                negated: false,
                            },
                            semantic_type: SemanticType::Bool,
                        },
                    ],
                }),
                fields: vec![f4_field_proj("repo", "repo", SemanticType::String)],
            });
            let proj_analysis =
                derive_query_footprint(&nested_proj_ir, &request).expect("derive nested project");
            let proj_req = &proj_analysis.footprint.requirements[0];
            let proj_fields: BTreeSet<&str> = proj_req
                .fields
                .iter()
                .map(|f| f.field_id.as_str())
                .collect();
            assert!(proj_fields.contains("views"), "{proj_fields:?}");
            assert!(proj_fields.contains("observed_at"), "{proj_fields:?}");
            assert!(proj_req.qualifiers.requires_nullability);

            let keyless_group_ir = f4_plan_with_root(QueryNode::Group {
                input: Box::new(QueryNode::Project {
                    input: Box::new(f4_silver_scan()),
                    fields: vec![ProjectedField {
                        alias: "unused_cmp".to_owned(),
                        expr: Expr::Compare {
                            cmp: CompareOp::Gt,
                            left: Box::new(Expr::Field {
                                field_id: "views".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            right: Box::new(Expr::Literal {
                                value: LiteralValue::ExactInt("0".to_owned()),
                            }),
                        },
                        semantic_type: SemanticType::Bool,
                    }],
                }),
                keys: vec![],
                measures: vec![f4_count_star_measure()],
            });
            let keyless_analysis =
                derive_query_footprint(&keyless_group_ir, &request).expect("derive keyless group");
            let keyless_req = &keyless_analysis.footprint.requirements[0];
            let keyless_fields: BTreeSet<&str> = keyless_req
                .fields
                .iter()
                .map(|f| f.field_id.as_str())
                .collect();
            assert!(keyless_fields.contains("views"), "{keyless_fields:?}");
            assert!(keyless_req.qualifiers.requires_nullability);
        }

        #[test]
        fn f6_limit_over_group_with_values_only_observation_records_group_key_tie_fields() {
            // Regression (F-6): `Limit` directly over `Group` (or `Project -> Group`) relies
            // on `Group`'s deterministic `BTreeMap` key order (`unordered = false`), so it
            // must populate `tie_fields` with the group key base fields even when only
            // `ObservationKind::Values` is requested.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let request =
                FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);

            let group_node = || QueryNode::Group {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                }),
                keys: vec![GroupKey {
                    alias: "repo".to_owned(),
                    expr: Expr::Field {
                        field_id: "repo".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![Measure {
                    alias: "total_views".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(Expr::Field {
                        field_id: "views".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            };

            let limit_over_group_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Limit {
                    input: Box::new(group_node()),
                    count: 1,
                },
            };
            let analysis = derive_query_footprint(&limit_over_group_ir, &request)
                .expect("derive limit over group");
            assert_valid_canonical_footprint(&analysis);
            assert!(!analysis.has_unordered_limit);
            assert_eq!(
                analysis.footprint.requirements[0].qualifiers.tie_fields,
                vec!["repo"],
                "Limit(1) -> Group(keys: [repo]) with Values-only observation must record group key tie_fields"
            );

            // Also verify Limit -> Project -> Group preserves group-key tie_fields.
            let limit_over_project_group_ir = QueryIr {
                root: QueryNode::Limit {
                    input: Box::new(QueryNode::Project {
                        input: Box::new(group_node()),
                        fields: vec![ProjectedField {
                            alias: "total_views".to_owned(),
                            expr: Expr::AggregateRef {
                                alias: "total_views".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        }],
                    }),
                    count: 1,
                },
                ..limit_over_group_ir.clone()
            };
            let proj_analysis = derive_query_footprint(&limit_over_project_group_ir, &request)
                .expect("derive limit over project over group");
            assert!(!proj_analysis.has_unordered_limit);
            assert_eq!(
                proj_analysis.footprint.requirements[0]
                    .qualifiers
                    .tie_fields,
                vec!["repo"]
            );

            // Control: Group without Limit and Values-only observation keeps empty tie_fields.
            let bare_group_ir = QueryIr {
                root: group_node(),
                ..limit_over_group_ir
            };
            let bare_analysis =
                derive_query_footprint(&bare_group_ir, &request).expect("derive bare group");
            assert!(
                bare_analysis.footprint.requirements[0]
                    .qualifiers
                    .tie_fields
                    .is_empty(),
                "bare Group without Limit and without RowOrder should not emit tie_fields"
            );
        }
    }
}
