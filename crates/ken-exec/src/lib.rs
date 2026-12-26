//! Deterministic reference executor for KEN (`G4a`: `Q02`–`Q05`, `R03`, `E16`).
//!
//! Executes admitted logical plans over a [`CutProvider`] with authorization
//! scope checks, cooperative cancellation, explicit null ordering, and
//! deterministic tie-breaking across permuted input orders.

#![forbid(unsafe_code)]

pub mod exec;

pub use exec::{
    CutProvider, ExecContext, ExecError, InMemoryCutProvider, Row, Value, execute_linear,
};
