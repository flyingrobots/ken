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
