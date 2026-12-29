//! Deterministic reference executor for KEN (`G4a`–`G4c`: `Q02`–`Q09`, `Q11`, `R02`–`R03`, `E12`–`E16`, `E21`).
//!
//! Executes admitted logical plans over a [`CutProvider`] with authorization
//! scope checks, cooperative cancellation, explicit null ordering,
//! deterministic tie-breaking across permuted input orders, exact and finite
//! binary64 `Group` aggregations, enforced resource budgets, and canonical
//! derivation receipts with lineage.

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod aggregate;
pub mod exec;
pub mod receipt;

pub use aggregate::{eval_gold_ratio, eval_group, execute_query, execute_with_budget};
pub use exec::{
    CutProvider, ExecContext, ExecError, InMemoryCutProvider, Row, Value, execute_linear,
};
pub use receipt::{
    DERIVATION_RECEIPT_DOMAIN, DERIVATION_RECEIPT_VERSION, DERIVATION_RESULT_DOMAIN,
    DerivationReceipt, ExecutionMetadata, canonical_result_digest_hex, emit_derivation_receipt,
    verify_derivation_receipt,
};
