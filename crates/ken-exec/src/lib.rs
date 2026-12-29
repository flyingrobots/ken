//! Deterministic reference executor for KEN (`G4a`–`G4b`: `Q02`–`Q08`, `R03`, `E12`–`E14`, `E16`, `E21`).
//!
//! Executes admitted logical plans over a [`CutProvider`] with authorization
//! scope checks, cooperative cancellation, explicit null ordering,
//! deterministic tie-breaking across permuted input orders, exact and finite
//! binary64 `Group` aggregations, and enforced resource budgets.

#![forbid(unsafe_code)]

pub mod aggregate;
pub mod exec;

pub use aggregate::{eval_gold_ratio, eval_group, execute_query, execute_with_budget};
pub use exec::{
    CutProvider, ExecContext, ExecError, InMemoryCutProvider, Row, Value, execute_linear,
};
