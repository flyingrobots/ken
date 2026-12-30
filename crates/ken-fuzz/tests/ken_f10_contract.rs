//! Contract tests for `F10` — Check every admitted footprint against a complete reference (`EF06`, `EF09`).
//!
//! Structured into `ken_f10_contract::golden` and `ken_f10_contract::boundary` so
//! `cargo test --test ken_f10_contract`, `cargo test ken_f10_contract::golden`, and
//! `cargo test ken_f10_contract::boundary` execute the exact acceptance probes for
//! `flyingrobots/ken#92`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f10_contract {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    use ken_compiler::evidence::{ObservationKind, PlanStrategy};
    use ken_compiler::parse_sql_to_ir;
    use ken_fuzz::{
        CompletionDeterminacyVerdict, ExpectedAdmission, F10_SUITE_VERSION, F10ConformanceConfig,
        F10NegativeControlOutcome, OracleAssertion, OracleAssertionKind, OracleEvalOutcome,
        OracleRow, OracleValue, check_completion_determinacy, evaluate_oracle_query,
        evaluate_promotion_gate, hand_enumerated_cases, resolve_oracle_history,
        run_f10_conformance_suite, run_f10_negative_controls, run_small_world_case,
        verify_f08_operation_conformance, verify_runner_up_becomes_first_after_retraction,
    };
    use serde_json::Value as JsonValue;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn load_f10_fixture() -> JsonValue {
        let path = repo_root().join("fixtures/evidence/ef06_ef09_footprint_conformance.json");
        let raw =
            fs::read_to_string(&path).expect("read ef06_ef09_footprint_conformance.json fixture");
        serde_json::from_str(&raw).expect("parse ef06_ef09_footprint_conformance.json fixture")
    }

    mod golden {
        use super::*;

        #[test]
        fn ef09_hand_enumerated_complete_histories_record_zero_false_admissions() {
            // Oracle: RFC 10 §1 & §5 (EF09) — every hand-enumerated complete history matches
            // the independent reference oracle across all declared observations with zero
            // false admissions and verified runtime dependency containment.
            let fixture = load_f10_fixture();
            assert_eq!(
                fixture["seedManifest"]["suiteVersion"].as_str(),
                Some(F10_SUITE_VERSION)
            );

            let cases = hand_enumerated_cases().expect("build hand-enumerated cases");
            let golden_cases: Vec<_> = cases
                .into_iter()
                .filter(|c| c.expected == ExpectedAdmission::MustAdmit)
                .collect();
            assert!(
                golden_cases.len() >= 6,
                "expected at least 6 hand-enumerated MustAdmit golden cases"
            );

            let mut saw_sufficient_stats = false;
            for case in &golden_cases {
                let outcome = run_small_world_case(case).expect("run golden case");
                assert!(
                    outcome.failure.is_none(),
                    "golden case {} failed: {:?}",
                    case.case_id,
                    outcome.failure
                );
                assert!(
                    outcome.admitted,
                    "golden case {} must be admitted",
                    case.case_id
                );
                assert!(
                    outcome.dependencies_checked > 0,
                    "golden case {} must verify at least one runtime dependency",
                    case.case_id
                );
                if outcome.selected_strategy == Some(PlanStrategy::SufficientStatistics) {
                    saw_sufficient_stats = true;
                }
            }
            assert!(
                saw_sufficient_stats,
                "golden cases must exercise the F09 sufficient-statistics alternate plan"
            );
        }

        #[test]
        fn ef06_runner_up_becomes_first_after_retraction_matching_independent_oracle() {
            // Oracle: RFC 10 EF06 + #92 golden acceptance — retracting the winning assertion
            // on the leader demotes alpha (15 -> 10) and promotes runner-up beta (12) to first.
            let fixture = load_f10_fixture();
            let spec = &fixture["golden"]["runnerUpAfterRetraction"];
            assert_eq!(
                spec["expectedBaselineWinner"]["repo"].as_str(),
                Some("alpha")
            );
            assert_eq!(
                spec["expectedRetractedWinner"]["repo"].as_str(),
                Some("beta")
            );

            // Also independently check the fixture's exact Bronze assertions via the oracle.
            let mut assertions = Vec::new();
            for entry in spec["baselineAssertions"].as_array().unwrap() {
                assertions.push(OracleAssertion {
                    run: entry["run"].as_str().unwrap().to_owned(),
                    seq: entry["seq"].as_u64().unwrap(),
                    fact_id: entry["factId"].as_str().unwrap().to_owned(),
                    effective_at: 1,
                    observed_at: entry["observedAt"].as_i64().unwrap(),
                    kind: OracleAssertionKind::Assert {
                        fields: BTreeMap::from([
                            (
                                "repo".to_owned(),
                                OracleValue::String {
                                    value: entry["repo"].as_str().unwrap().to_owned(),
                                },
                            ),
                            (
                                "views".to_owned(),
                                OracleValue::Int {
                                    value: i128::from(entry["views"].as_i64().unwrap()),
                                },
                            ),
                        ]),
                    },
                    evidence_ref: entry["evidenceRef"].as_str().unwrap().to_owned(),
                });
            }
            let ir = parse_sql_to_ir(spec["sql"].as_str().unwrap()).unwrap();
            let obs = [
                ObservationKind::Values,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ];

            let base_resolved = resolve_oracle_history(&assertions).unwrap();
            let OracleEvalOutcome::Deterministic(base_top1) =
                evaluate_oracle_query(&ir, &base_resolved.silver_rows, &obs).unwrap()
            else {
                panic!("baseline query must be deterministic");
            };
            assert_eq!(
                base_top1[0].fields.get("repo"),
                Some(&OracleValue::String {
                    value: "alpha".to_owned()
                })
            );

            let ret = &spec["retraction"];
            assertions.push(OracleAssertion {
                run: ret["run"].as_str().unwrap().to_owned(),
                seq: ret["seq"].as_u64().unwrap(),
                fact_id: ret["factId"].as_str().unwrap().to_owned(),
                effective_at: 1,
                observed_at: ret["observedAt"].as_i64().unwrap(),
                kind: OracleAssertionKind::Retract {
                    target_run: ret["targetRun"].as_str().unwrap().to_owned(),
                    target_seq: ret["targetSeq"].as_u64().unwrap(),
                },
                evidence_ref: "ev-retract".to_owned(),
            });
            let ret_resolved = resolve_oracle_history(&assertions).unwrap();
            let OracleEvalOutcome::Deterministic(ret_top1) =
                evaluate_oracle_query(&ir, &ret_resolved.silver_rows, &obs).unwrap()
            else {
                panic!("retracted query must be deterministic");
            };
            assert_eq!(
                ret_top1[0].fields.get("repo"),
                Some(&OracleValue::String {
                    value: "beta".to_owned()
                })
            );
            assert_eq!(
                ret_top1[0].fields.get("views"),
                Some(&OracleValue::Int { value: 12 })
            );

            // End-to-end check: ken-history + F08 SourceRehearsal + F07 checked execution + trace!
            let outcome = verify_runner_up_becomes_first_after_retraction()
                .expect("runner-up retraction scenario must succeed end-to-end");
            assert!(outcome.admitted);
            assert!(outcome.failure.is_none());
            assert!(outcome.dependencies_checked > 0);
        }

        #[test]
        fn ef09_f08_operation_cases_match_reference_with_token_isolation() {
            // Oracle: #90 prerequisite — Silver-only admits ValueQuery while refusing Why and
            // single-side ExplainDelta; complete Bronze + two-cut Silver admits all with distinct tokens.
            let checked = verify_f08_operation_conformance()
                .expect("F08 operation matrix conformance must pass");
            assert!(checked >= 6);
        }

        #[test]
        fn ef09_bounded_seeded_corpus_has_zero_false_admissions_and_is_deterministic() {
            // Oracle: RFC 10 EF09 + #92 DoD — deterministic bounded seeded corpus passes with
            // zero false admissions, all negative controls caught, and identical replay reports.
            let fixture = load_f10_fixture();
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let generated_cases = usize::try_from(
                fixture["seedManifest"]["defaultGeneratedCases"]
                    .as_u64()
                    .unwrap(),
            )
            .unwrap();

            let cfg = F10ConformanceConfig {
                base_seed,
                generated_cases,
            };
            let report_a = run_f10_conformance_suite(cfg).expect("run F10 suite A");
            let report_b = run_f10_conformance_suite(cfg).expect("run F10 suite B");

            assert_eq!(report_a, report_b, "F10 suite must be byte-deterministic");
            assert!(
                report_a.failures.is_empty(),
                "expected zero conformance failures, got: {:#?}",
                report_a.failures
            );
            assert_eq!(report_a.coverage_summary.false_admissions, 0);
            assert_eq!(
                report_a.coverage_summary.negative_controls_caught,
                report_a.coverage_summary.negative_controls_total
            );
            assert!(report_a.coverage_summary.negative_controls_total >= 5);
            assert!(report_a.case_counts.admitted_cases > 0);
            assert!(report_a.case_counts.refused_cases > 0);
            assert!(report_a.case_counts.sufficient_stats_admitted > 0);
            assert!(report_a.case_counts.dependencies_checked > 0);
            assert!(
                report_a.promote_allowed,
                "promotion gate must be open on clean run"
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn ef06_preview_missing_competitor_refuses_top_one_claim_with_zero_scans() {
            // Oracle: RFC 10 EF06 + #92 boundary acceptance — a one-row preview missing a
            // competitor must refuse admission while the independent oracle confirms a hidden
            // competitor changes the top-one winner.
            let fixture = load_f10_fixture();
            let spec = &fixture["boundary"]["previewMissingCompetitor"];
            let ir = parse_sql_to_ir(spec["sql"].as_str().unwrap()).unwrap();
            let obs = [
                ObservationKind::Values,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ];

            let preview_row = OracleRow {
                fields: BTreeMap::from([
                    (
                        "repo".to_owned(),
                        OracleValue::String {
                            value: "alpha".to_owned(),
                        },
                    ),
                    ("views".to_owned(), OracleValue::Int { value: 15 }),
                ]),
                evidence_refs: vec!["ev-alpha".to_owned()],
            };
            let hidden_comp = OracleRow {
                fields: BTreeMap::from([
                    (
                        "repo".to_owned(),
                        OracleValue::String {
                            value: "gamma".to_owned(),
                        },
                    ),
                    ("views".to_owned(), OracleValue::Int { value: 25 }),
                ]),
                evidence_refs: vec!["ev-gamma".to_owned()],
            };
            let verdict = check_completion_determinacy(
                &ir,
                &obs,
                &[
                    ("preview_only", vec![preview_row.clone()]),
                    ("with_hidden_competitor", vec![preview_row, hidden_comp]),
                ],
            )
            .unwrap();
            assert!(
                matches!(verdict, CompletionDeterminacyVerdict::Incomplete { .. }),
                "independent oracle must classify preview missing competitor as Incomplete, got {verdict:?}"
            );

            let cases = hand_enumerated_cases().unwrap();
            let preview_case = cases
                .iter()
                .find(|c| c.case_id == "boundary_ef06_preview_missing_competitor")
                .expect("preview case present");
            let outcome = run_small_world_case(preview_case).unwrap();
            assert!(
                !outcome.admitted,
                "preview missing competitor MUST be refused"
            );
            assert!(
                outcome.failure.is_none(),
                "preview refusal must have zero harness failure: {:?}",
                outcome.failure
            );
        }

        #[test]
        fn ef06_unordered_limit_refuses_claim_statically_with_zero_scans() {
            // Oracle: RFC 10 §3 — an unordered LIMIT without a guaranteed canonical order
            // cannot certify a particular subset and must refuse prior to scanning.
            let cases = hand_enumerated_cases().unwrap();
            let unordered_case = cases
                .iter()
                .find(|c| c.case_id == "boundary_ef06_unordered_limit_refused")
                .expect("unordered limit case present");
            let outcome = run_small_world_case(unordered_case).unwrap();
            assert!(!outcome.admitted, "unordered LIMIT MUST be refused");
            assert!(
                outcome.failure.is_none(),
                "unordered LIMIT refusal had unexpected failure: {:?}",
                outcome.failure
            );
        }

        #[test]
        fn ef06_lineage_tie_without_deterministic_winner_refuses_both_statically_and_at_runtime() {
            // Oracle: RFC 10 §3 & EF06 + #92 boundary acceptance — a lineage tie with no
            // deterministic winner refuses the claim both statically (when grain is projected
            // away before Sort/Limit) and at runtime (when duplicate bag rows share identical
            // fields with distinct evidence references), while Values-only over identical
            // projected values remains admissible.
            let cases = hand_enumerated_cases().unwrap();

            // 1. Static non-total order (grain dropped before Sort/Limit + Lineage requested).
            let static_tie = cases
                .iter()
                .find(|c| c.case_id == "boundary_ef06_static_lineage_tie_refused")
                .expect("static tie case");
            let static_out = run_small_world_case(static_tie).unwrap();
            assert!(
                !static_out.admitted,
                "static non-total-order lineage tie MUST be refused at admission"
            );
            assert!(static_out.failure.is_none(), "{:?}", static_out.failure);

            // 2. Runtime duplicate-bag lineage tie (full grain projected, identical fields,
            //    distinct evidence_refs -> checked dispatch refuses with RuntimeDivergence).
            let runtime_tie = cases
                .iter()
                .find(|c| c.case_id == "boundary_ef06_runtime_duplicate_bag_lineage_tie_refused")
                .expect("runtime tie case");
            let runtime_out = run_small_world_case(runtime_tie).unwrap();
            assert!(
                !runtime_out.admitted,
                "runtime duplicate-bag lineage tie MUST refuse checked execution with zero receipt"
            );
            assert!(runtime_out.failure.is_none(), "{:?}", runtime_out.failure);

            // 3. Precision control: same dropped-grain query with Values-only succeeds!
            let values_only = cases
                .iter()
                .find(|c| c.case_id == "golden_ef06_values_only_projected_tie_admitted")
                .expect("values-only precision control");
            let val_out = run_small_world_case(values_only).unwrap();
            assert!(
                val_out.admitted,
                "Values-only query over tied identical values must remain admissible"
            );
            assert!(val_out.failure.is_none(), "{:?}", val_out.failure);
        }

        #[test]
        fn ef09_deliberately_incomplete_negative_controls_are_caught_shrunk_and_gate_promotion() {
            // Oracle: #92 Test Plan & Risks — every deliberately incomplete accepted plan
            // negative control must be caught, shrunk retaining (seed, minimized_history,
            // observation, first_differing_dependency), and reproduced. If any negative
            // control passes uncaught, promotion MUST halt even with zero corpus failures.
            let fixture = load_f10_fixture();
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();

            let controls = run_f10_negative_controls(base_seed).expect("run negative controls");
            let expected_controls = fixture["negativeControls"].as_array().unwrap();
            assert_eq!(controls.len(), expected_controls.len());

            for (ctrl, spec) in controls.iter().zip(expected_controls.iter()) {
                assert_eq!(ctrl.control_id, spec["controlId"].as_str().unwrap());
                assert!(
                    ctrl.caught,
                    "negative control {} MUST be caught by F10 oracle/trace checker",
                    ctrl.control_id
                );
                let ev = ctrl
                    .minimized_evidence
                    .as_ref()
                    .expect("caught negative control must retain minimized evidence");
                assert_eq!(ev.seed, base_seed);
                assert!(ev.reproduced, "minimized counterexample must reproduce");
                assert!(
                    !ev.first_differing_dependency.is_empty(),
                    "must record first differing dependency"
                );
                if ctrl.control_id == "neg_ctrl_missing_cohort_c2" {
                    assert!(
                        ev.first_differing_dependency.contains("seg-cohort-2"),
                        "missing cohort control must verify cohort-trace containment gate caught seg-cohort-2, got: {}",
                        ev.first_differing_dependency
                    );
                }
                if ctrl.control_id == "neg_ctrl_missing_middle_day" {
                    assert!(
                        ev.first_differing_dependency.contains("2026-01-02"),
                        "missing middle-day control must identify interior gap day 2026-01-02, got: {}",
                        ev.first_differing_dependency
                    );
                    assert!(
                        ev.minimized_history.iter().any(|r| {
                            r.fields.get("day")
                                == Some(&OracleValue::String {
                                    value: "2026-01-02".to_owned(),
                                })
                        }),
                        "missing middle-day minimized counterexample must retain day 2026-01-02, got: {:?}",
                        ev.minimized_history
                    );
                }
                assert!(
                    !ev.requested_observations.is_empty(),
                    "must retain requested observations"
                );
                assert!(
                    ev.minimized_history_len <= ev.original_history_len,
                    "minimized history must not grow"
                );
                let max_expected =
                    usize::try_from(spec["expectedMinimizedMaxRows"].as_u64().unwrap()).unwrap();
                assert!(
                    ev.minimized_history_len <= max_expected,
                    "control {} shrunk to {} rows, expected <= {max_expected}",
                    ctrl.control_id,
                    ev.minimized_history_len
                );
            }

            // Risk gate check: all caught + zero failures -> promote_allowed == true.
            assert!(evaluate_promotion_gate(&[], &controls));

            // Simulate a bypassed/uncaught negative control -> promotion MUST halt even with 0 failures!
            let mut bypassed = controls;
            bypassed[0] = F10NegativeControlOutcome {
                caught: false,
                minimized_evidence: None,
                ..bypassed[0].clone()
            };
            assert!(
                !evaluate_promotion_gate(&[], &bypassed),
                "promotion MUST halt if any negative control passes uncaught, even with 0 corpus failures"
            );
            assert!(
                !evaluate_promotion_gate(&[], &[]),
                "promotion MUST halt when zero negative controls ran"
            );
        }

        #[test]
        fn ef09_reference_oracle_in_and_not_in_project_three_valued_logic_with_null() {
            // Oracle: SQL 3VL (ISO/IEC 9075) & G-18 — x IN ('a', NULL) and x NOT IN ('a', NULL)
            // evaluate to NULL when x does not match 'a', and TRUE / FALSE when x matches 'a'.
            use ken_compiler::{
                DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, LiteralValue,
                ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType,
            };
            use ken_numeric::EXACT_PROFILE_ID;

            let list_with_null = vec![
                Expr::Literal {
                    value: LiteralValue::String("a".to_owned()),
                },
                Expr::Literal {
                    value: LiteralValue::Null,
                },
            ];
            let x_field = Expr::Field {
                field_id: "x".to_owned(),
                semantic_type: SemanticType::String,
            };
            let project_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "t".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    fields: vec![
                        ProjectedField {
                            alias: "x".to_owned(),
                            expr: x_field.clone(),
                            semantic_type: SemanticType::String,
                        },
                        ProjectedField {
                            alias: "in_res".to_owned(),
                            expr: Expr::In {
                                input: Box::new(x_field.clone()),
                                values: list_with_null.clone(),
                                negated: false,
                            },
                            semantic_type: SemanticType::Bool,
                        },
                        ProjectedField {
                            alias: "not_in_res".to_owned(),
                            expr: Expr::In {
                                input: Box::new(x_field),
                                values: list_with_null,
                                negated: true,
                            },
                            semantic_type: SemanticType::Bool,
                        },
                    ],
                },
            };

            let row_for = |val: &str, ev: &str| OracleRow {
                fields: BTreeMap::from([(
                    "x".to_owned(),
                    OracleValue::String {
                        value: val.to_owned(),
                    },
                )]),
                evidence_refs: vec![ev.to_owned()],
            };
            let rows = vec![row_for("b", "ev-b"), row_for("a", "ev-a")];
            let OracleEvalOutcome::Deterministic(out) =
                evaluate_oracle_query(&project_ir, &rows, &[ObservationKind::Values]).unwrap()
            else {
                panic!("projection query must be deterministic");
            };
            assert_eq!(out.len(), 2);

            let find_x = |v: &str| {
                out.iter()
                    .find(|r| {
                        r.fields.get("x")
                            == Some(&OracleValue::String {
                                value: v.to_owned(),
                            })
                    })
                    .expect("row present")
            };
            assert_eq!(find_x("b").fields.get("in_res"), Some(&OracleValue::Null));
            assert_eq!(
                find_x("b").fields.get("not_in_res"),
                Some(&OracleValue::Null)
            );
            assert_eq!(
                find_x("a").fields.get("in_res"),
                Some(&OracleValue::Bool { value: true })
            );
            assert_eq!(
                find_x("a").fields.get("not_in_res"),
                Some(&OracleValue::Bool { value: false })
            );
        }

        #[test]
        fn ef09_reference_oracle_not_in_with_null_filters_out_non_matching_rows() {
            // Oracle: SQL 3VL (ISO/IEC 9075) & G-18 — in WHERE, `'b' NOT IN ('a', NULL)`
            // evaluates to NULL and therefore filters out `'b'`.
            use ken_compiler::{
                DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, LiteralValue,
                QueryIr, QueryNode, RelationRef, SemanticType,
            };
            use ken_numeric::EXACT_PROFILE_ID;

            let filter_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Filter {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "t".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    predicate: Expr::In {
                        input: Box::new(Expr::Field {
                            field_id: "x".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        values: vec![
                            Expr::Literal {
                                value: LiteralValue::String("a".to_owned()),
                            },
                            Expr::Literal {
                                value: LiteralValue::Null,
                            },
                        ],
                        negated: true,
                    },
                },
            };
            let rows = vec![
                OracleRow {
                    fields: BTreeMap::from([(
                        "x".to_owned(),
                        OracleValue::String {
                            value: "b".to_owned(),
                        },
                    )]),
                    evidence_refs: vec!["ev-b".to_owned()],
                },
                OracleRow {
                    fields: BTreeMap::from([(
                        "x".to_owned(),
                        OracleValue::String {
                            value: "a".to_owned(),
                        },
                    )]),
                    evidence_refs: vec!["ev-a".to_owned()],
                },
            ];
            let OracleEvalOutcome::Deterministic(filtered) =
                evaluate_oracle_query(&filter_ir, &rows, &[ObservationKind::Values]).unwrap()
            else {
                panic!("filter query must be deterministic");
            };
            assert!(
                filtered.is_empty(),
                "x NOT IN ('a', NULL) must filter out both 'a' (FALSE) and 'b' (NULL), got {filtered:?}"
            );
        }

        #[test]
        fn ef06_must_admit_runtime_duplicate_bag_refusal_records_minimized_failure() {
            // Oracle: CR-16 & CR-20 — a MustAdmit case that refuses at runtime with
            // RuntimeDivergence must record a minimized, replay-confirmed failure rather
            // than silently passing with failure = None.
            let cases = hand_enumerated_cases().unwrap();
            let mut case = cases
                .into_iter()
                .find(|c| c.case_id == "boundary_ef06_runtime_duplicate_bag_lineage_tie_refused")
                .expect("runtime tie case present");
            case.expected = ExpectedAdmission::MustAdmit;
            // Add extra lower-ranked filler rows so minimization must visibly shrink!
            case.complete_history.push(OracleRow {
                fields: BTreeMap::from([
                    (
                        "repo".to_owned(),
                        OracleValue::String {
                            value: "filler-1".to_owned(),
                        },
                    ),
                    ("views".to_owned(), OracleValue::Int { value: 10 }),
                    (
                        "tag".to_owned(),
                        OracleValue::String {
                            value: "core".to_owned(),
                        },
                    ),
                ]),
                evidence_refs: vec!["ev-filler-1".to_owned()],
            });
            case.complete_history.push(OracleRow {
                fields: BTreeMap::from([
                    (
                        "repo".to_owned(),
                        OracleValue::String {
                            value: "filler-2".to_owned(),
                        },
                    ),
                    ("views".to_owned(), OracleValue::Int { value: 5 }),
                    (
                        "tag".to_owned(),
                        OracleValue::String {
                            value: "core".to_owned(),
                        },
                    ),
                ]),
                evidence_refs: vec!["ev-filler-2".to_owned()],
            });

            let outcome = run_small_world_case(&case).unwrap();
            assert!(!outcome.admitted);
            let fail = outcome
                .failure
                .expect("MustAdmit refusal on runtime duplicate-bag tie MUST record a failure");
            assert_eq!(fail.original_history_len, 4);
            assert_eq!(
                fail.minimized_history_len, 2,
                "ddmin must shrink out unrelated filler rows from corpus failure"
            );
            assert!(
                fail.shrink_iterations > 0,
                "corpus failure minimization must record shrink iterations"
            );
            assert!(
                fail.reproduced,
                "minimized corpus failure must be replay-confirmed"
            );
        }

        #[test]
        fn ef09_projected_alias_in_order_by_admits_without_false_missing_field_escape() {
            // Oracle: CR-19 — SELECT repo AS project FROM repo_rank ORDER BY project must
            // resolve `project` back to base field `repo` during runtime trace checking.
            use ken_compiler::Layer;
            use ken_compiler::evidence::CompletenessKind;
            use ken_compiler::sufficient_stats::SufficientStatsRewritePolicy;
            use ken_fuzz::{SmallWorldCase, SmallWorldSegment};

            let ir =
                parse_sql_to_ir("SELECT repo AS project FROM repo_rank ORDER BY project").unwrap();
            let case = SmallWorldCase {
                case_id: "golden_projected_alias_order_by".to_owned(),
                seed: 0,
                relation: "repo_rank".to_owned(),
                ir,
                requested_observations: vec![ObservationKind::Values, ObservationKind::RowOrder],
                rewrite_policy: SufficientStatsRewritePolicy::Disabled,
                complete_history: vec![
                    OracleRow {
                        fields: BTreeMap::from([
                            (
                                "repo".to_owned(),
                                OracleValue::String {
                                    value: "beta".to_owned(),
                                },
                            ),
                            ("views".to_owned(), OracleValue::Int { value: 12 }),
                            (
                                "tag".to_owned(),
                                OracleValue::String {
                                    value: "core".to_owned(),
                                },
                            ),
                        ]),
                        evidence_refs: vec!["ev-beta".to_owned()],
                    },
                    OracleRow {
                        fields: BTreeMap::from([
                            (
                                "repo".to_owned(),
                                OracleValue::String {
                                    value: "alpha".to_owned(),
                                },
                            ),
                            ("views".to_owned(), OracleValue::Int { value: 15 }),
                            (
                                "tag".to_owned(),
                                OracleValue::String {
                                    value: "core".to_owned(),
                                },
                            ),
                        ]),
                        evidence_refs: vec!["ev-alpha".to_owned()],
                    },
                ],
                segments: vec![SmallWorldSegment {
                    segment_id: "seg-rank-all".to_owned(),
                    relation: "repo_rank".to_owned(),
                    layer: Layer::Silver,
                    kind: CompletenessKind::CompleteRelation,
                    domain: ken_compiler::evidence::PopulationDomain {
                        equalities: Vec::new(),
                        key_sets: Vec::new(),
                        intervals: Vec::new(),
                        null_constraints: Vec::new(),
                        temporal_role: None,
                        unrestricted: true,
                    },
                    temporal_axis: None,
                    cohort: None,
                }],
                completions: Vec::new(),
                expected: ExpectedAdmission::MustAdmit,
            };

            let outcome = run_small_world_case(&case).unwrap();
            assert!(outcome.admitted, "valid alias query must admit");
            assert!(
                outcome.failure.is_none(),
                "projected alias must not trigger false missing-field escape: {:?}",
                outcome.failure
            );
        }
    }
}
