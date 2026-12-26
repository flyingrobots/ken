//! Deterministic seeded fixture generator for KEN conformance testing (`F1a`, `F01`).
//!
//! Emits bounded, valid `wesley-data-catalog/v2` catalogs and conforming ledger
//! fixtures with explicit generator version, seed, obligation class, and schema
//! identities. Uses a self-contained `SplitMix64` PRNG with no host clock or
//! external entropy so identical inputs always produce byte-identical RFC 8785
//! JCS output.

#![forbid(unsafe_code)]

pub mod r#gen;

pub use r#gen::{
    FIXTURE_DOMAIN, FIXTURE_FORMAT, FixtureBundle, FixtureConfig, GENERATOR_NAME,
    GENERATOR_VERSION, GenError, LEDGER_SCHEMA_ID, LedgerRecord, MAX_GRAIN_DIMS_LIMIT,
    MAX_LEDGER_RECORDS_LIMIT, MAX_MEASURES_LIMIT, MAX_RELATIONS_LIMIT, ObligationClass,
    SchemaIdentities, fixture_digest_hex, generate_valid_catalog, generate_valid_catalog_json,
    generate_valid_catalog_with_config, generate_valid_fixture, generate_valid_fixture_for_catalog,
    serialize_catalog_canonical, serialize_fixture_canonical,
};
