//! `EXPLAIN DELTA` contract validation, per-grain Silver diff, and exact debit/credit
//! reconciliation (`X1`–`X2`: `X01`, `X02`, `E17`–`E19`).
//!
//! Validates that two [`ken_exec::DerivationReceipt`] values share identical
//! query IR, catalog, numeric profile, execution profile, and authorized scope
//! before classifying per-grain Silver transitions (`AbsentToPresent`,
//! `PresentToAbsent`, `ChangedValue`, and `ChangedEvidenceOnly`) and computing
//! signed additive debit/credit contributions that reconcile exactly to
//! `after - before`.

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod additive;
pub mod diff;
pub mod nonlinear;

pub use additive::{
    AdditiveDeltaReport, Contribution, ContributionKind, ContributionReason, GroupReconciliation,
    reconcile_additive_count, reconcile_additive_sum,
};
pub use diff::{
    DeltaError, DeltaReport, EXPLAIN_DELTA_DOMAIN, EXPLAIN_DELTA_VERSION, GrainTransition,
    TransitionKind, explain_silver_delta, validate_delta_contract,
};
pub use nonlinear::{
    AvgDelta, CODE_DECOMPOSITION_UNSUPPORTED, OrderStatDelta, OrderStatKind, RankBoundaryDelta,
    UnsupportedDecomposition, explain_avg_delta, explain_order_stat_delta,
    explain_rank_boundary_delta, refuse_unsupported_decomposition,
};
