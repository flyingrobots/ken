//! Integration tests for metamorphic and differential oracle harness (`F2a`, `F02`).

use ken_fuzz::{DiffError, run_f2a_differential_corpus, verify_sqlite_parity_detects_mutations};

#[test]
fn f2a_deterministic_corpus_passes_with_zero_skipped_checks() {
    let report = run_f2a_differential_corpus().expect("differential corpus must pass");
    assert!(report.passed_cases >= 6, "expected full corpus coverage");
    assert!(
        report.oracle_checks_executed >= 4,
        "expected SQLite oracle checks to execute"
    );
    assert_eq!(
        report.skipped_checks, 0,
        "skipped oracle check is not a pass"
    );
    assert!(
        report.exact_outside_sqlite_checks >= 2,
        "expected independent arbitrary-precision fixtures"
    );
}

#[test]
fn f2a_comparator_detects_mutated_outputs_and_dropped_lineage() {
    let err = verify_sqlite_parity_detects_mutations();
    assert!(
        matches!(err, Err(DiffError::Mismatch { .. })),
        "expected Mismatch on mutated output, got {err:?}"
    );
}
