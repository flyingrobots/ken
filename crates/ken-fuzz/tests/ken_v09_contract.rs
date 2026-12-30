//! Contract tests for `V09` — Gate joined rehearsals on an independent conformance exam
//! (`RFC-11` §J08; `ADR-0002`; `ADR-0004`; `flyingrobots/ken#128`).
//!
//! Structured into `ken_v09_contract::golden` and `ken_v09_contract::boundary` so
//! `cargo test -p ken-fuzz --test ken_v09_contract`, `cargo test ken_v09_contract::golden`,
//! and `cargo test ken_v09_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v09_contract {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    use ken_bundle::publisher::RELEASE_BLOCKED_CODE;
    use ken_compiler::{
        DATA_QUERY_IR_V2_VERSION, JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinEqualityPair,
        JoinKind, JoinNode, JoinOperand, JoinSide, Layer, QueryIrV2, QueryNodeV2, RelationRef,
        parse_sql_to_ir,
    };
    use ken_fuzz::{
        JOIN_EXAM_LEDGER_VERSION, JOIN_ORACLE_VERSION, JoinCapabilityGateError,
        JoinConformanceExamConfig, JoinConformanceExamLedger, JoinExamLimits, JoinExamProbeId,
        JoinExamProbeRecord, JoinExamProbeVerdict, JoinFuzzCategory, JoinOracleOutcome,
        JoinOracleRefusal, JoinOracleRow, JoinOracleScalar, JoinRefusalKind,
        JoinedRehearsalCapabilityGate, JoinedRehearsalGateDecision, SyntheticJoinMutation,
        WitnessMatrixCategory, all_36_customer_order_permutations,
        build_default_j03_to_j08_exam_ledger, evaluate_nested_loop_join,
        exercise_cancel_during_index_build, exercise_j07_protected_membership_branch_through_gate,
        exercise_one_key_budget_against_three_demanded_keys, rfc11_customers,
        run_36_permutation_operator_conformance, run_j08_conformance_exam,
        run_seeded_join_fuzz_suite, run_synthetic_disagreement_shrink_controls,
    };
    use ken_numeric::EXACT_PROFILE_ID;
    use serde_json::Value as JsonValue;

    const CANDIDATE_DIGEST: &str =
        "9999999999999999999999999999999999999999999999999999999999999999";

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn load_j08_fixture() -> JsonValue {
        let path = repo_root().join("fixtures/joins/j08_conformance_exam_cases.json");
        let raw = fs::read_to_string(&path).expect("read j08_conformance_exam_cases.json fixture");
        serde_json::from_str(&raw).expect("parse j08_conformance_exam_cases.json fixture")
    }

    mod golden {
        use super::*;

        #[test]
        fn j08_all_three_join_operators_match_independent_nested_loop_oracle_across_36_permutations()
         {
            // Oracle: RFC 11 §J08 & evidence-exam.md J08 — all 36 (3! x 3!) permutations of the
            // Customer(A, B, C) x Order((1,A,100), (2,A,200), (3,null,300)) fixture match the
            // independent nested-loop oracle across Inner, Left, Forward Anti, and Reverse Anti
            // on complete bags, left order, match states, evidence, and canonical receipts.
            let fixture = load_j08_fixture();
            assert_eq!(fixture["oracleVersion"].as_str(), Some(JOIN_ORACLE_VERSION));
            let perms = all_36_customer_order_permutations();
            assert_eq!(
                perms.len(),
                usize::try_from(
                    fixture["rfc11Dataset"]["expectedPermutationCount"]
                        .as_u64()
                        .unwrap()
                )
                .unwrap()
            );

            let report = run_36_permutation_operator_conformance()
                .expect("36-permutation conformance run must succeed");
            assert_eq!(report.permutations_checked, 36);
            assert_eq!(report.operator_runs_checked, 36 * 4);
            assert!(
                report.disagreements.is_empty(),
                "expected zero oracle disagreements across 36 permutations, got: {:#?}",
                report.disagreements
            );
            assert_eq!(report.forward_inner_sum_cents, "300");
            assert_eq!(report.forward_left_sum_cents, "600");
            assert_eq!(report.forward_anti_left_grains, vec!["3".to_owned()]);
            assert_eq!(
                report.reverse_anti_left_grains,
                vec!["B".to_owned(), "C".to_owned()]
            );
            // All 36 permutations must yield identical canonical receipt digests per operator.
            assert_eq!(report.distinct_forward_inner_receipt_digests, 1);
            assert_eq!(report.distinct_forward_left_receipt_digests, 1);
            assert_eq!(report.distinct_forward_anti_receipt_digests, 1);
            assert_eq!(report.distinct_reverse_anti_receipt_digests, 1);
        }

        #[test]
        fn j08_j07_branch_restores_buyer_b_and_protected_membership_produces_zero_public_bytes() {
            // Oracle: RFC 11 §J07–§J08 + #128 golden acceptance — retracting Order 2's assertion
            // for buyer A restores buyer B, changing reverse anti from [B, C] to [C] while left
            // sum stays 600; matching the independent nested-loop oracle on both baseline and
            // branch, while managed disclosure refuses the protected-membership export with
            // RELEASE_BLOCKED and 0 public bytes (UnpublishableCorrectAnswer in witness matrix).
            let fixture = load_j08_fixture();
            let spec = &fixture["golden"]["j07ProtectedMembershipBranch"];

            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let exam = run_j08_conformance_exam(JoinConformanceExamConfig {
                candidate_digest: CANDIDATE_DIGEST.to_owned(),
                base_seed,
                fuzz_case_count: 18,
                limits: JoinExamLimits::DEFAULT,
            })
            .expect("run J08 conformance exam");
            assert!(exam.all_passed(), "J08 exam must pass: {exam:#?}");

            let gate_decision = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                true,
                CANDIDATE_DIGEST,
                Some(exam.ledger.clone()),
            );
            let gate = match gate_decision {
                JoinedRehearsalGateDecision::Enabled(gate) => gate,
                JoinedRehearsalGateDecision::Disabled { reason } => {
                    panic!(
                        "expected opt-in gate to unlock with complete J03-J08 ledger, got: {reason:?}"
                    )
                }
            };
            assert!(gate.is_enabled());

            let outcome = exercise_j07_protected_membership_branch_through_gate(&gate)
                .expect("gated J07 branch rehearsal must complete");
            assert!(
                outcome.oracle_matched_baseline,
                "baseline must match independent nested-loop oracle"
            );
            assert!(
                outcome.oracle_matched_branch,
                "restored-B branch must match independent nested-loop oracle"
            );
            assert_eq!(outcome.baseline_reverse_anti_customers, vec!["B", "C"]);
            assert_eq!(outcome.branch_reverse_anti_customers, vec!["C"]);
            assert_eq!(outcome.baseline_left_sum_cents, "600");
            assert_eq!(outcome.branch_left_sum_cents, "600");
            assert_eq!(outcome.baseline_demanded_keys, vec!["A"]);
            assert_eq!(outcome.branch_demanded_keys, vec!["A", "B"]);
            assert_eq!(
                outcome.public_response_code,
                spec["expectedPublicResponseCode"].as_str().unwrap()
            );
            assert_eq!(outcome.public_response_code, RELEASE_BLOCKED_CODE);
            assert_eq!(outcome.delivered_bytes, 0);
            assert_eq!(
                outcome.witness_matrix_entry.category(),
                WitnessMatrixCategory::UnpublishableCorrectAnswer
            );
        }

        #[test]
        fn j08_complete_j03_to_j08_exam_ledger_unlocks_opt_in_v2_while_v1_stays_refused() {
            // Oracle: RFC 11 §J03 & §J08 + #128 golden acceptance — opt-in capability is OFF by
            // default; a complete verified J03-J08 exam ledger recording exam index, oracle
            // version, seeds, and limits unlocks v2 joined rehearsal while v1 remains refused.
            let fixture = load_j08_fixture();
            assert_eq!(
                fixture["examLedgerVersion"].as_str(),
                Some(JOIN_EXAM_LEDGER_VERSION)
            );

            // 1. Default capability gate is strictly OFF.
            let default_gate = JoinedRehearsalCapabilityGate::default();
            assert!(!default_gate.is_enabled());
            assert_eq!(
                fixture["golden"]["capabilityGate"]["defaultEnabled"].as_bool(),
                Some(false)
            );

            // 2. Complete J03-J08 ledger with opt-in=false STILL stays OFF.
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let ledger = build_default_j03_to_j08_exam_ledger(CANDIDATE_DIGEST, base_seed)
                .expect("build complete J03-J08 ledger");
            assert_eq!(ledger.version, JOIN_EXAM_LEDGER_VERSION);
            assert_eq!(ledger.oracle_version, JOIN_ORACLE_VERSION);
            assert_eq!(ledger.exam_index_digest.len(), 64);
            assert_ne!(ledger.fuzz_seeds, Vec::<String>::new());
            assert_eq!(ledger.probes.len(), 6);
            for probe in JoinExamProbeId::ALL {
                assert_eq!(
                    ledger.probes.get(&probe).map(|r| r.verdict),
                    Some(JoinExamProbeVerdict::Pass),
                    "probe {probe:?} must pass in complete ledger"
                );
            }

            let no_opt_in = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                false,
                CANDIDATE_DIGEST,
                Some(ledger.clone()),
            );
            assert!(
                matches!(
                    no_opt_in,
                    JoinedRehearsalGateDecision::Disabled {
                        reason: JoinCapabilityGateError::OptInNotRequested
                    }
                ),
                "opt-in=false must keep joined rehearsal OFF, got {no_opt_in:?}"
            );

            // 3. Complete J03-J08 ledger with opt-in=true unlocks v2 joined rehearsal.
            let unlocked = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                true,
                CANDIDATE_DIGEST,
                Some(ledger),
            );
            let gate = match unlocked {
                JoinedRehearsalGateDecision::Enabled(g) => g,
                JoinedRehearsalGateDecision::Disabled { reason } => {
                    panic!("expected Enabled gate, got Disabled({reason:?})")
                }
            };
            assert!(gate.is_enabled());
            assert!(gate.exam_ledger().is_some());

            // 4. V1 SQL frontend and v1 profile remain explicitly refused even when v2 is unlocked!
            let v1_sql = fixture["golden"]["capabilityGate"]["v1SqlJoinSample"]
                .as_str()
                .unwrap();
            assert!(
                parse_sql_to_ir(v1_sql).is_err(),
                "v1 SQL parser must continue refusing JOIN"
            );
            assert!(
                matches!(
                    gate.assert_v1_join_refused(v1_sql),
                    Err(JoinCapabilityGateError::V1JoinExplicitlyRefused { .. })
                ),
                "gate must explicitly enforce v1 refusal"
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn j08_cancel_during_build_and_one_key_budget_vs_three_demanded_keys_yield_no_receipt() {
            // Oracle: RFC 11 §J08 + #128 boundary acceptance — cancelling during right index build
            // AND testing a 1-key budget against 3 demanded keys MUST both fail closed with zero
            // successful receipt and classify as QueryRefusal in the witness matrix.
            let fixture = load_j08_fixture();
            let cancel_spec = &fixture["boundary"]["cancelDuringBuild"];
            let budget_spec = &fixture["boundary"]["oneKeyBudgetAgainstThreeDemandedKeys"];

            let cancel_outcome = exercise_cancel_during_index_build(
                usize::try_from(cancel_spec["afterInserts"].as_u64().unwrap()).unwrap(),
            )
            .expect("cancel during build harness should run cleanly");
            assert_eq!(
                cancel_outcome.error_code,
                cancel_spec["expectedErrorCode"].as_str().unwrap()
            );
            assert!(!cancel_outcome.receipt_emitted);
            assert_eq!(
                cancel_outcome.witness_matrix_entry.category(),
                WitnessMatrixCategory::QueryRefusal
            );
            assert!(matches!(
                cancel_outcome.refusal_kind,
                JoinRefusalKind::Cancelled
            ));

            let budget_outcome = exercise_one_key_budget_against_three_demanded_keys()
                .expect("1-key vs 3-demanded-keys harness should run cleanly");
            assert_eq!(
                budget_outcome.error_code,
                budget_spec["expectedErrorCode"].as_str().unwrap()
            );
            assert_eq!(budget_outcome.demanded_key_count, 3);
            assert_eq!(budget_outcome.max_distinct_keys, 1);
            assert!(!budget_outcome.receipt_emitted);
            assert_eq!(
                budget_outcome.witness_matrix_entry.category(),
                WitnessMatrixCategory::QueryRefusal
            );
            assert!(matches!(
                budget_outcome.refusal_kind,
                JoinRefusalKind::BudgetExhausted
            ));
        }

        #[test]
        fn j08_omitted_j07_or_any_missing_j03_to_j08_probe_keeps_capability_off() {
            // Oracle: #128 safe intermediate state + boundary acceptance — omitting J07 (or ANY
            // other required probe in J03..J08) leaves the opt-in capability OFF and refuses
            // gated branch rehearsal before scanning.
            let fixture = load_j08_fixture();
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let valid_ledger = build_default_j03_to_j08_exam_ledger(CANDIDATE_DIGEST, base_seed)
                .expect("build valid ledger");

            for omitted in JoinExamProbeId::ALL {
                let mut partial = valid_ledger.probes.clone();
                partial.remove(&omitted);
                let partial_ledger = JoinConformanceExamLedger::seal(
                    CANDIDATE_DIGEST.to_owned(),
                    base_seed,
                    valid_ledger.fuzz_seeds.clone(),
                    valid_ledger.limits,
                    partial,
                )
                .expect("seal partial ledger");
                let dec = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                    true,
                    CANDIDATE_DIGEST,
                    Some(partial_ledger),
                );
                assert!(
                    matches!(
                        dec,
                        JoinedRehearsalGateDecision::Disabled {
                            reason: JoinCapabilityGateError::MissingRequiredProbe { probe }
                        } if probe == omitted
                    ),
                    "omitting {omitted:?} must keep capability OFF, got {dec:?}"
                );
            }

            let disabled_gate = JoinedRehearsalCapabilityGate::default();
            let gated_err = exercise_j07_protected_membership_branch_through_gate(&disabled_gate)
                .expect_err("disabled gate must refuse joined branch rehearsal");
            assert!(matches!(
                gated_err,
                JoinCapabilityGateError::CapabilityDisabled
            ));
        }

        #[test]
        fn j08_unrun_probe_or_tampered_exam_index_keeps_capability_off() {
            // Oracle: #128 boundary acceptance — marking J07 Unrun or tampering with
            // exam_index_digest MUST leave the opt-in capability OFF.
            let fixture = load_j08_fixture();
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let valid_ledger = build_default_j03_to_j08_exam_ledger(CANDIDATE_DIGEST, base_seed)
                .expect("build valid ledger");

            let mut failed_j07_probes = valid_ledger.probes.clone();
            failed_j07_probes.insert(
                JoinExamProbeId::J07,
                JoinExamProbeRecord {
                    probe: JoinExamProbeId::J07,
                    verdict: JoinExamProbeVerdict::Unrun,
                    candidate_digest: CANDIDATE_DIGEST.to_owned(),
                    case_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .to_owned(),
                    cases_executed: 0,
                    disagreements: 0,
                    summary: "unrun".to_owned(),
                },
            );
            let unrun_j07_ledger = JoinConformanceExamLedger::seal(
                CANDIDATE_DIGEST.to_owned(),
                base_seed,
                valid_ledger.fuzz_seeds.clone(),
                valid_ledger.limits,
                failed_j07_probes,
            )
            .expect("seal unrun J07 ledger");
            let dec_unrun = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                true,
                CANDIDATE_DIGEST,
                Some(unrun_j07_ledger),
            );
            assert!(
                matches!(
                    dec_unrun,
                    JoinedRehearsalGateDecision::Disabled {
                        reason: JoinCapabilityGateError::ProbeNotPassing {
                            probe: JoinExamProbeId::J07,
                            ..
                        }
                    }
                ),
                "unrun J07 must keep capability OFF, got {dec_unrun:?}"
            );

            let mut tampered = valid_ledger;
            tampered.exam_index_digest =
                "0000000000000000000000000000000000000000000000000000000000000000".to_owned();
            let dec_tampered = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                true,
                CANDIDATE_DIGEST,
                Some(tampered),
            );
            assert!(
                matches!(
                    dec_tampered,
                    JoinedRehearsalGateDecision::Disabled {
                        reason: JoinCapabilityGateError::TamperedExamIndex { .. }
                    }
                ),
                "tampered exam index must keep capability OFF, got {dec_tampered:?}"
            );
        }

        #[test]
        fn j08_empty_or_non_decimal_seeds_rejected_and_keep_capability_off() {
            // Oracle: F-6 / RFC 11 §J08 — JoinConformanceExamLedger::verify must reject empty or
            // non-decimal seed strings in `fuzz_seeds` or `base_seed` and keep the gate OFF.
            let fixture = load_j08_fixture();
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let valid_ledger = build_default_j03_to_j08_exam_ledger(CANDIDATE_DIGEST, base_seed)
                .expect("build valid ledger");

            for bad_fuzz_seeds in [
                vec![String::new()],
                vec!["12345".to_owned(), "   ".to_owned()],
                vec!["not-a-seed".to_owned()],
                vec!["-1".to_owned()],
                vec!["+42".to_owned()],
                vec!["0xdeadbeef".to_owned()],
            ] {
                let bad_ledger = JoinConformanceExamLedger::seal(
                    CANDIDATE_DIGEST.to_owned(),
                    base_seed,
                    bad_fuzz_seeds.clone(),
                    valid_ledger.limits,
                    valid_ledger.probes.clone(),
                )
                .expect("seal ledger with invalid fuzz_seeds");
                assert!(
                    matches!(
                        bad_ledger.verify(CANDIDATE_DIGEST),
                        Err(JoinCapabilityGateError::EmptySeeds)
                    ),
                    "verify must reject invalid fuzz_seeds={bad_fuzz_seeds:?}"
                );
                let dec = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                    true,
                    CANDIDATE_DIGEST,
                    Some(bad_ledger),
                );
                assert!(
                    matches!(
                        dec,
                        JoinedRehearsalGateDecision::Disabled {
                            reason: JoinCapabilityGateError::EmptySeeds
                        }
                    ),
                    "invalid fuzz_seeds={bad_fuzz_seeds:?} must keep capability OFF, got {dec:?}"
                );
            }

            for bad_base_seed in ["", "   ", "not-a-seed", "-7", "+7", "0x10"] {
                let mut bad_ledger = valid_ledger.clone();
                bad_ledger.base_seed = bad_base_seed.to_owned();
                bad_ledger.exam_index_digest = bad_ledger
                    .compute_exam_index_digest()
                    .expect("recompute exam index digest for invalid base_seed");
                assert!(
                    matches!(
                        bad_ledger.verify(CANDIDATE_DIGEST),
                        Err(JoinCapabilityGateError::EmptySeeds)
                    ),
                    "verify must reject invalid base_seed={bad_base_seed:?}"
                );
                let dec = JoinedRehearsalCapabilityGate::evaluate_opt_in(
                    true,
                    CANDIDATE_DIGEST,
                    Some(bad_ledger),
                );
                assert!(
                    matches!(
                        dec,
                        JoinedRehearsalGateDecision::Disabled {
                            reason: JoinCapabilityGateError::EmptySeeds
                        }
                    ),
                    "invalid base_seed={bad_base_seed:?} must keep capability OFF, got {dec:?}"
                );
            }
        }

        #[test]
        fn j08_bounded_seeded_fuzz_stress_passes_with_zero_disagreements_and_shrinks_synthetic_faults()
         {
            // Oracle: #128 boundary acceptance — bounded seeded fuzz/stress suite with nulls,
            // duplicate targets, skewed keys, stale witnesses, and permit changes passes with
            // zero disagreements, is byte-deterministic across replays, and exercises the bounded
            // shrinker on synthetic disagreement controls.
            let fixture = load_j08_fixture();
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let case_count =
                usize::try_from(fixture["seedManifest"]["fuzzCaseCount"].as_u64().unwrap())
                    .unwrap();
            let max_shrink = usize::try_from(
                fixture["seedManifest"]["maxShrinkIterations"]
                    .as_u64()
                    .unwrap(),
            )
            .unwrap();

            let report_a = run_seeded_join_fuzz_suite(base_seed, case_count)
                .expect("run seeded join fuzz suite A");
            let report_b = run_seeded_join_fuzz_suite(base_seed, case_count)
                .expect("run seeded join fuzz suite B");
            assert_eq!(
                report_a, report_b,
                "seeded join fuzz suite must be deterministic"
            );
            assert_eq!(report_a.cases_executed, case_count);
            assert!(
                report_a.disagreements.is_empty(),
                "expected zero disagreements across seeded fuzz suite, got: {:#?}",
                report_a.disagreements
            );

            // Verify every required stress category was actually exercised!
            for category in [
                JoinFuzzCategory::NullKeysAndPayloads,
                JoinFuzzCategory::DuplicateTargets,
                JoinFuzzCategory::SkewedKeys,
                JoinFuzzCategory::StaleWitness,
                JoinFuzzCategory::PermitChange,
                JoinFuzzCategory::ShuffledMultiOperator,
            ] {
                assert!(
                    report_a
                        .category_counts
                        .get(&category)
                        .copied()
                        .unwrap_or(0)
                        > 0,
                    "fuzz suite must exercise category {category:?}"
                );
            }
            assert!(
                report_a.query_refusal_count > 0,
                "fuzz suite must record query refusals (duplicate targets, stale witnesses, permit changes)"
            );
            assert!(
                report_a.admitted_match_count > 0,
                "fuzz suite must record admitted oracle-matched join executions"
            );

            // Exercise the bounded shrinker on all synthetic disagreement controls.
            let shrink_controls = run_synthetic_disagreement_shrink_controls(base_seed, max_shrink)
                .expect("synthetic disagreement shrink controls must execute");
            assert_eq!(shrink_controls.len(), SyntheticJoinMutation::ALL.len());
            for ctrl in &shrink_controls {
                assert!(
                    ctrl.caught,
                    "synthetic disagreement {:?} must be caught by independent nested-loop oracle",
                    ctrl.mutation
                );
                let ev = ctrl
                    .shrink_evidence
                    .as_ref()
                    .expect("caught synthetic disagreement must produce shrink evidence");
                assert!(ev.reproduced, "minimized counterexample must reproduce");
                assert!(
                    ev.minimized_left_len + ev.minimized_right_len
                        < ev.original_left_len + ev.original_right_len,
                    "shrinker must reduce counterexample size for {:?}: orig=({}, {}), min=({}, {})",
                    ctrl.mutation,
                    ev.original_left_len,
                    ev.original_right_len,
                    ev.minimized_left_len,
                    ev.minimized_right_len
                );
                assert!(ev.shrink_iterations > 0);
                assert!(ev.shrink_iterations <= max_shrink);
                assert_ne!(ev.first_difference, "");
            }
        }

        #[test]
        fn j08_witness_matrix_cleanly_separates_query_refusal_from_unpublishable_correct_answer() {
            // Oracle: RFC 11 §J07–§J08 + #128 — witness matrix cleanly distinguishes query refusals
            // (zero receipt) from a correct answer that cannot be published (verified receipt
            // matching oracle, RELEASE_BLOCKED, 0 public bytes).
            let fixture = load_j08_fixture();
            let base_seed: u64 = fixture["seedManifest"]["baseSeed"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let exam = run_j08_conformance_exam(JoinConformanceExamConfig {
                candidate_digest: CANDIDATE_DIGEST.to_owned(),
                base_seed,
                fuzz_case_count: 12,
                limits: JoinExamLimits::DEFAULT,
            })
            .expect("run J08 conformance exam");
            assert!(exam.all_passed());

            let query_refusals: Vec<_> = exam
                .witness_matrix
                .iter()
                .filter(|e| e.category() == WitnessMatrixCategory::QueryRefusal)
                .collect();
            let unpublishable: Vec<_> = exam
                .witness_matrix
                .iter()
                .filter(|e| e.category() == WitnessMatrixCategory::UnpublishableCorrectAnswer)
                .collect();

            assert!(
                query_refusals.len() >= 4,
                "witness matrix must include query refusals (v1 refusal, cut skew, cancel, budget)"
            );
            for entry in &query_refusals {
                assert!(
                    entry.receipt_digest.is_none(),
                    "query refusal {} must NEVER emit a receipt",
                    entry.case_id
                );
                assert_eq!(entry.delivered_bytes, 0);
                assert!(entry.refusal_kind.is_some());
            }

            assert!(
                !unpublishable.is_empty(),
                "witness matrix must include unpublishable correct answer (J07 protected membership)"
            );
            for entry in &unpublishable {
                assert!(
                    entry.receipt_digest.is_some(),
                    "unpublishable correct answer {} must carry a verified private receipt",
                    entry.case_id
                );
                assert!(entry.oracle_matched);
                assert_eq!(
                    entry.public_response_code.as_deref(),
                    Some(RELEASE_BLOCKED_CODE)
                );
                assert_eq!(entry.delivered_bytes, 0);
                assert!(entry.refusal_kind.is_none());
            }
        }

        #[test]
        fn j08_nested_loop_oracle_refuses_withheld_key_distinct_from_sql_null() {
            // Oracle: RFC 11 §J06 — a withheld/redacted key column is unavailable evidence, never SQL NULL.
            let withheld_order = JoinOracleRow {
                fields: BTreeMap::from([
                    ("id".to_owned(), JoinOracleScalar::String("99".to_owned())),
                    ("cents".to_owned(), JoinOracleScalar::Int(500)),
                ]),
                evidence_refs: vec!["ev:order:99".to_owned()],
            };
            let ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest:
                    "893552da47ee8c7704802bba359bf6db8deaa68e4fb847d31f0d77ff3f1ebe39".to_owned(),
                root: QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: JoinOperand::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "Order".to_owned(),
                            schema_digest: None,
                        },
                    },
                    right: JoinOperand::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "Customer".to_owned(),
                            schema_digest: None,
                        },
                    },
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                }),
                parameters: BTreeMap::new(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            };
            let outcome = evaluate_nested_loop_join(
                &ir,
                &[withheld_order],
                &rfc11_customers(),
                &["id".to_owned()],
                &["id".to_owned()],
                &["id".to_owned(), "region".to_owned()],
            );
            assert_eq!(
                outcome,
                JoinOracleOutcome::Refused(JoinOracleRefusal::WithheldKeyField {
                    side: JoinSide::Left,
                    field_id: "buyer".to_owned(),
                }),
                "withheld key column must refuse as WithheldKeyField, never SQL NULL"
            );
        }
    }
}
