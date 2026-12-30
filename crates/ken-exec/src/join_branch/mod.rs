//! Gated v2 join counterfactual branch adapter over immutable Parley-vous history
//! (`RFC-11` §J07; `RFC-13` §2–§3; `ADR-0002`; `ADR-0004`; `V07`).
//!
//! This module owns:
//! - Deterministic `ken.scenario/v1` scenario digesting and branch-scoped `branch_id`
//!   derivation ([`compute_join_scenario_digest`], [`branch_id_for_scenario`]), keeping
//!   hypothetical branches distinct from observed cuts and from sibling scenarios sharing
//!   the same observed cut.
//! - Branch-scoped dual-operand provider ([`JoinBranchProvider`]) and branch-keyed
//!   witness store ([`JoinBranchWitnessStore`], [`JoinBranchWitnessLookupKey`]) ensuring
//!   indexes and witness caches are NEVER keyed solely by source cut.
//! - Observed Parley-vous v2 join baseline orchestration ([`execute_parley_join_baseline`])
//!   and gated v2 joined scenario re-admission and execution
//!   ([`orchestrate_parley_join_branch`], [`orchestrate_parley_join_branch_with_store`]):
//!   resolves both operands under one pinned scenario, rebuilds left keys `K` and right
//!   multiplicities, repeats offline v2 join admission (`admit_join_checked`), refuses
//!   stale or baseline-only witnesses before any join execution scan, executes forward or
//!   anti joins over a fresh branch-local provider, and emits a verified hypothetical
//!   `ken.join-receipt/v1` while keeping the observed baseline receipt bytes immutable.
//!
//! **Safe intermediate state (`flyingrobots/ken#126`):** The initial single-relation
//! replay profile (`QueryIr` / `ken.exec/v1` / `crates/ken-exec/src/branch/`) remains
//! strictly closed to joins. This v2 branch adapter stays confined to `data-query-ir/v2`
//! (`ken.exec/v2`) until `flyingrobots/ken#128`.

pub mod orchestrate;
pub mod provider;
pub mod types;

pub use orchestrate::{
    execute_parley_join_baseline, orchestrate_parley_join_branch,
    orchestrate_parley_join_branch_with_store,
};
pub use provider::{JoinBranchProvider, JoinBranchWitnessStore, decode_join_operand_rows};
pub use types::{
    ExecutedJoinBaseline, ExecutedJoinBranch, JOIN_BRANCH_ID_PREFIX,
    JOIN_RESOLUTION_PROFILE_DOMAIN, JOIN_SCENARIO_DOMAIN, JoinBranchBudgets,
    JoinBranchCoverageSource, JoinBranchExecError, JoinBranchExecutionCounts,
    JoinBranchExecutionOutput, JoinBranchOutcome, JoinBranchParleyInputs, JoinBranchPolicyInputs,
    JoinBranchRefusalReason, JoinBranchWitnessLookupEvent, JoinBranchWitnessLookupKey,
    OBSERVED_JOIN_BRANCH_ID, ParleyJoinBaselineRequest, ParleyJoinBranchRequest,
    SuppliedJoinBranchWitnesses, branch_id_for_scenario, compute_join_scenario_digest,
};
