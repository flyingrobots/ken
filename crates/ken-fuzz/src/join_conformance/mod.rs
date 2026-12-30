//! Independent nested-loop join conformance oracle, `J03`–`J08` exam ledger,
//! v2 opt-in joined rehearsal capability gate, and seeded fuzz/shrinker suite
//! (`RFC-11` §J08; `ADR-0002`; `ADR-0004`; `V09`).
//!
//! This module owns:
//! - [`oracle`]: A standalone nested-loop reference oracle (`O(|L| * |R|)`) sharing
//!   zero join indexing, hash-table lookup, or witness-derivation helpers with `ken-exec`.
//! - [`gate`]: The opt-in v2 joined rehearsal capability gate (OFF by default), the
//!   tamper-evident `ken.join-conformance-exam/v1` ledger covering all six required
//!   probes (`J03`–`J08`), and the witness matrix cleanly separating query refusals
//!   from unpublishable correct answers (`RELEASE_BLOCKED` + `0` public bytes).
//! - [`harness`]: 36-permutation operator conformance checks across `Inner`, `Left`,
//!   `Forward Anti`, and `Reverse Anti`, the gated `J07` protected-membership branch
//!   probe, cancellation-during-build and one-key-budget-vs-three-demanded-keys
//!   boundary probes, and full `J03`–`J08` exam execution.
//! - [`fuzz`]: Bounded deterministic seeded fuzz/stress suite (nulls, duplicate targets,
//!   skewed keys, stale witnesses, permit changes, shuffled scans) and bounded shrinker
//!   exercised against synthetic disagreement controls.

pub mod fuzz;
pub mod gate;
pub mod harness;
pub mod oracle;

pub use fuzz::{
    JoinFuzzCategory, JoinShrinkEvidence, SeededJoinFuzzReport, SyntheticJoinMutation,
    SyntheticJoinShrinkOutcome, run_seeded_join_fuzz_suite,
    run_synthetic_disagreement_shrink_controls, shrink_join_disagreement,
};
pub use gate::{
    JOIN_EXAM_LEDGER_DOMAIN, JOIN_EXAM_LEDGER_VERSION, JoinCapabilityGateError,
    JoinConformanceExamLedger, JoinExamLimits, JoinExamProbeId, JoinExamProbeRecord,
    JoinExamProbeVerdict, JoinRefusalKind, JoinedRehearsalCapabilityGate,
    JoinedRehearsalGateDecision, WitnessMatrixCategory, WitnessMatrixEntry,
};
pub use harness::{
    BoundaryRefusalOutcome, J07ProtectedBranchOutcome, J08ConformanceExamReport,
    JoinConformanceExamConfig, PermutationConformanceReport, all_36_customer_order_permutations,
    build_default_j03_to_j08_exam_ledger, exercise_cancel_during_index_build,
    exercise_j07_protected_membership_branch_through_gate,
    exercise_one_key_budget_against_three_demanded_keys, rfc11_customers, rfc11_orders,
    run_36_permutation_operator_conformance, run_j08_conformance_exam,
};
pub use oracle::{
    JOIN_ORACLE_VERSION, JoinDisagreement, JoinOracleGrain, JoinOracleMatchState,
    JoinOracleOutcome, JoinOracleOutputRow, JoinOracleRefusal, JoinOracleRow, JoinOracleScalar,
    compare_anti_outcome_with_oracle, compare_forward_result_with_oracle,
    compare_join_receipt_with_oracle, evaluate_nested_loop_join, exec_rows_to_oracle_rows,
    oracle_rows_to_exec_rows, oracle_rows_to_segment_rows,
};
