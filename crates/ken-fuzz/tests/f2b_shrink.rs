//! Integration tests for seeded mutation detection and failure shrinking (`F2b`: `F02`, `F03`).

use ken_fuzz::{
    ExecutorMutation, reproduce_counterexample, run_f2b_mutation_suite, shrink_counterexample,
};

#[test]
fn f2b_all_four_seeded_mutations_are_caught_shrunk_and_reproduced() {
    let suite = run_f2b_mutation_suite(42, 200, "cand-f2b-test").expect("suite should succeed");
    assert_eq!(suite.len(), 4, "must test all 4 required mutations");

    let mut seen = Vec::new();
    for ev in &suite {
        seen.push(ev.mutation);
        assert_eq!(ev.seed, 42);
        assert_eq!(ev.candidate_digest, "cand-f2b-test");
        assert!(
            ev.minimized_len <= ev.original_len,
            "shrunk length must not exceed original for {:?}",
            ev.mutation
        );
        assert!(
            ev.minimized_len < ev.original_len,
            "expected strict shrinking for {:?}",
            ev.mutation
        );
        assert_ne!(ev.expected_digest, ev.actual_digest);
        assert_ne!(ev.first_difference, "");
        assert!(
            reproduce_counterexample(ev).expect("reproduction should succeed"),
            "minimized counterexample must reproduce independently for {:?}",
            ev.mutation
        );
    }
    assert!(seen.contains(&ExecutorMutation::WrongWinner));
    assert!(seen.contains(&ExecutorMutation::DroppedOffset));
    assert!(seen.contains(&ExecutorMutation::NullCount));
    assert!(seen.contains(&ExecutorMutation::UnsafeSum));
}

#[test]
fn f2b_shrinking_is_deterministic_and_respects_iteration_bound() {
    let s1 = run_f2b_mutation_suite(7, 100, "cand-det").unwrap();
    let s2 = run_f2b_mutation_suite(7, 100, "cand-det").unwrap();
    for (a, b) in s1.iter().zip(s2.iter()) {
        assert_eq!(a.minimized_len, b.minimized_len);
        assert_eq!(a.expected_digest, b.expected_digest);
        assert_eq!(a.actual_digest, b.actual_digest);
        assert_eq!(a.iterations_used, b.iterations_used);
        assert!(a.iterations_used <= 100);
    }

    // Passing input (no mutation trigger) returns Ok(None).
    let none = shrink_counterexample(7, &[], ExecutorMutation::NullCount, 10, "cand-empty")
        .unwrap();
    assert!(none.is_none());
}
