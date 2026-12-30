//! Deterministic seeded fixture generator for KEN conformance testing (`F1a`, `F1b`, `F01`).
//!
//! Emits bounded, valid `wesley-data-catalog/v2` catalogs and conforming ledger
//! fixtures alongside separately generated adversarial invalid fixtures with
//! explicit generator version, seed, obligation class, expected rejection, and
//! preserved raw invalid bytes. Uses a self-contained `SplitMix64` PRNG with no
//! host clock or external entropy so identical inputs always produce
//! byte-identical RFC 8785 JCS output.

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod adversarial;
pub mod differential;
pub mod footprint_conformance;
pub mod r#gen;
pub mod shrink;

pub use adversarial::{
    ADVERSARIAL_FIXTURE_DOMAIN, ADVERSARIAL_FIXTURE_FORMAT, AdversarialClass, AdversarialFixture,
    AdversarialTargetKind, CanonErrorKind, CatalogErrorKind, CompatErrorKind, ExpectedRejection,
    LedgerObligationKind, adversarial_fixture_digest_hex, generate_adversarial_fixture,
    generate_adversarial_suite, serialize_adversarial_fixture_canonical,
};
pub use differential::{
    DiffError, DifferentialReport, run_f2a_differential_corpus, verify_append_after_cut,
    verify_cut_relocation, verify_exact_outside_sqlite_range, verify_input_permutation,
    verify_sqlite_parity_detects_mutations, verify_sqlite_shared_subset,
};
pub use footprint_conformance::{
    CaseRunOutcome, CompletionDeterminacyVerdict, DependencyContainmentReport, ExpectedAdmission,
    F10_SUITE_VERSION, F10CaseCounts, F10ConformanceConfig, F10ConformanceReport,
    F10CoverageSummary, F10FailureRecord, F10NegativeControlOutcome, F10SeedManifest,
    FieldRestrictedCutProvider, LogicalDependency, LogicalDependencyKind, OracleAssertion,
    OracleAssertionKind, OracleEvalOutcome, OracleFactResolution, OracleObservationProjection,
    OracleResolvedHistory, OracleRow, OracleValue, RuntimeTraceLog, SmallWorldCase,
    SmallWorldSegment, TraceEvent, TracedCohortRecord, TracingCutProvider,
    TracingSufficientStatsProvider, check_cohort_trace_contained_in_footprint,
    check_completion_determinacy, check_row_trace_contained_in_footprint,
    compare_exec_rows_with_oracle, diff_observation_projections, evaluate_oracle_query,
    evaluate_promotion_gate, generate_seeded_small_world_cases, hand_enumerated_cases,
    independent_exec_row_matches_domain, independent_oracle_row_matches_domain,
    minimize_f10_failure, project_oracle_observations, resolve_oracle_history,
    run_f10_conformance_suite, run_f10_negative_controls, run_small_world_case, summarize_exec_row,
    verify_f08_operation_conformance, verify_runner_up_becomes_first_after_retraction,
};
pub use r#gen::{
    FIXTURE_DOMAIN, FIXTURE_FORMAT, FixtureBundle, FixtureConfig, GENERATOR_NAME,
    GENERATOR_VERSION, GenError, LEDGER_SCHEMA_ID, LedgerRecord, MAX_GRAIN_DIMS_LIMIT,
    MAX_LEDGER_RECORDS_LIMIT, MAX_MEASURES_LIMIT, MAX_RELATIONS_LIMIT, ObligationClass,
    SchemaIdentities, fixture_digest_hex, generate_valid_catalog, generate_valid_catalog_json,
    generate_valid_catalog_with_config, generate_valid_fixture, generate_valid_fixture_for_catalog,
    serialize_catalog_canonical, serialize_fixture_canonical,
};
pub use shrink::{
    ExecutorMutation, MutationDetectionReport, SHRINK_TOOL_VERSION, ShrinkError, ShrinkEvidence,
    detect_mutation, reproduce_counterexample, run_f2b_mutation_suite, shrink_counterexample,
};
