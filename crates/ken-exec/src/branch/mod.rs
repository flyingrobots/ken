//! Counterfactual scenario branch execution over re-resolved Parley-vous rows
//! (`RFC 13`, `PR03`, `EF06`, `T03`).
//!
//! This module owns:
//! - [`BranchCutProvider`] and typed [`decode_silver_rows`] conversion from resolved
//!   Parley-vous [`ken_history::SilverRow`]s into typed [`crate::Row`]s carrying
//!   canonical native evidence references ([`format_silver_evidence_ref`]).
//! - [`replay_baseline_with_withheld_expected`] and [`verify_replayed_baseline`], keeping
//!   expected baseline outputs structurally inaccessible during baseline replay and
//!   comparing them independently before gating any branch execution.
//! - [`orchestrate_parley_scenario_branch`] and [`execute_resolved_scenario_branch`],
//!   which enforce authority before target lookup, verify the baseline, resolve the
//!   complete re-resolved branch population, rebuild every query IR operator in IR order
//!   via a gated second [`crate::execute_with_budget`] invocation, and return a typed
//!   [`ExecutedBranch`] without minting an observed cut or an observed derivation receipt
//!   for the hypothetical rows.

pub mod orchestrate;
pub mod provider;
pub mod types;

pub use orchestrate::{
    execute_resolved_scenario_branch, orchestrate_parley_scenario_branch,
    replay_baseline_with_withheld_expected, verify_replayed_baseline,
};
pub use provider::{
    BranchCutProvider, BranchRelationSchema, decode_silver_rows, format_silver_evidence_ref,
};
pub use types::{
    BranchExecError, BranchExecutionCounts, BranchExecutionOutcome, BranchRefusalReason,
    ExecutedBranch, ParleyBranchRequest, PlanOperatorStep, ResolvedBranchRequest, trace_query_plan,
};
