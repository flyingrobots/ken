//! `EXPLAIN DELTA` contract validation and per-grain Silver diff (`X1`: `X01`, `X02`).
//!
//! Validates that two [`ken_exec::DerivationReceipt`] values share identical
//! query IR, catalog, numeric profile, execution profile, and authorized scope
//! before classifying per-grain Silver transitions (`AbsentToPresent`,
//! `PresentToAbsent`, `ChangedValue`, and `ChangedEvidenceOnly`).

#![forbid(unsafe_code)]

pub mod diff;

pub use diff::{
    DeltaError, DeltaReport, EXPLAIN_DELTA_DOMAIN, EXPLAIN_DELTA_VERSION, GrainTransition,
    TransitionKind, explain_silver_delta, validate_delta_contract,
};
