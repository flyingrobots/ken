//! Deterministic reference executor for KEN (`G4a`–`G4c`: `Q02`–`Q09`, `Q11`, `R02`–`R03`, `E12`–`E16`, `E21`).
//!
//! Executes admitted logical plans over a [`CutProvider`] with authorization
//! scope checks, cooperative cancellation, explicit null ordering,
//! deterministic tie-breaking across permuted input orders, exact and finite
//! binary64 `Group` aggregations, enforced resource budgets, and canonical
//! derivation receipts with lineage.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_compiler::{
//!     AdmittedPlan, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Layer, QueryIr, QueryNode,
//!     RelationRef,
//! };
//! use ken_exec::{ExecContext, InMemoryCutProvider, Row, Value, execute_linear};
//!
//! let mut provider = InMemoryCutProvider::new();
//! provider.insert(
//!     "cut-1",
//!     "repos",
//!     vec![Row::new(BTreeMap::from([("repo".to_owned(), Value::String("ken".to_owned()))]))],
//! );
//! let ir = QueryIr {
//!     version: DATA_QUERY_IR_VERSION.to_owned(),
//!     numeric_profile: "bunny.exact/v1".to_owned(),
//!     execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
//!     parameters: BTreeMap::new(),
//!     root: QueryNode::Scan {
//!         relation: RelationRef {
//!             layer: Layer::Silver,
//!             name: "repos".to_owned(),
//!             schema_digest: None,
//!         },
//!     },
//! };
//! let plan = AdmittedPlan {
//!     query_ir_digest: "ir-digest".to_owned(),
//!     cut_digest: "cut-1".to_owned(),
//!     catalog_digest: "cat-digest".to_owned(),
//!     obligations: Vec::new(),
//! };
//! let ctx = ExecContext::with_scopes(["repos"]);
//! let rows = execute_linear(&plan, &ir, &provider, &ctx)?;
//! assert_eq!(rows.len(), 1);
//! # Ok::<(), ken_exec::ExecError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod aggregate;
pub mod anti_join;
pub mod branch;
pub mod checked;
pub mod exec;
pub mod forward_join;
pub mod join_branch;
pub mod join_receipt;
mod like;
pub mod observed_values;
pub mod receipt;
pub mod rehearsal;
pub mod spy;
pub mod sufficient_stats;

pub use aggregate::{eval_gold_ratio, eval_group, execute_query, execute_with_budget};
pub use anti_join::{
    ANTI_JOIN_DIRECTION_MULTIPLICITY_TABLE, ANTI_JOIN_RESULT_DOMAIN, AbsenceBasis, AntiJoinBudget,
    AntiJoinDispatchRequest, AntiJoinError, AntiJoinExecutionStats, AntiJoinGrainField,
    AntiJoinMultiplicityAction, AntiJoinMultiplicityBucket, AntiJoinMultiplicityRule,
    AntiJoinOutcome, AntiJoinOutputRow, AntiJoinRowBasis, DEFAULT_MAX_ANTI_JOIN_COMPARISONS,
    DEFAULT_MAX_ANTI_JOIN_EMITTED_ROWS, NullKeyAbsence, WitnessedAbsence,
    canonical_anti_join_rows_digest_hex, execute_anti_join,
};
pub use branch::{
    BranchCutProvider, BranchExecError, BranchExecutionCounts, BranchExecutionOutcome,
    BranchRefusalReason, BranchRelationSchema, ExecutedBranch, ParleyBranchRequest,
    PlanOperatorStep, ResolvedBranchRequest, decode_silver_rows, execute_resolved_scenario_branch,
    format_silver_evidence_ref, orchestrate_parley_scenario_branch,
    replay_baseline_with_withheld_expected, trace_query_plan, verify_replayed_baseline,
};
pub use checked::{
    CHECKED_EXECUTION_RECEIPT_DOMAIN, CHECKED_EXECUTION_RECEIPT_VERSION, CheckedDispatchContracts,
    CheckedDispatchRequest, CheckedExecError, CheckedExecutionReceipt, CheckedExecutionResult,
    execute_checked, verify_checked_execution_receipt,
};
pub use exec::{
    CutProvider, ExecContext, ExecError, InMemoryCutProvider, Row, Value, execute_linear,
};
pub use forward_join::{
    DEFAULT_MAX_FORWARD_COMPARISONS, DEFAULT_MAX_FORWARD_DISTINCT_KEYS,
    DEFAULT_MAX_FORWARD_LEFT_SCAN_ROWS, DEFAULT_MAX_FORWARD_OUTPUT_ROWS,
    DEFAULT_MAX_FORWARD_RIGHT_SCAN_ROWS, DEFAULT_MAX_FORWARD_WORKING_MEMORY_BYTES,
    ForwardJoinBudget, ForwardJoinDispatchRequest, ForwardJoinError, ForwardJoinOutputRow,
    ForwardJoinPhase, ForwardJoinResult, ForwardJoinTraceEvent, ForwardJoinTraceFault,
    ForwardJoinTracer, ForwardJoinUsage, GrainKey, GrainScalar, JoinMatchState, JoinRowLineage,
    JoinUnmatchedReason, execute_forward_join, execute_forward_join_traced,
};
pub use join_branch::{
    ExecutedJoinBaseline, ExecutedJoinBranch, JOIN_BRANCH_ID_PREFIX,
    JOIN_RESOLUTION_PROFILE_DOMAIN, JOIN_SCENARIO_DOMAIN, JoinBranchBudgets,
    JoinBranchCoverageSource, JoinBranchExecError, JoinBranchExecutionCounts,
    JoinBranchExecutionOutput, JoinBranchOutcome, JoinBranchParleyInputs, JoinBranchPolicyInputs,
    JoinBranchProvider, JoinBranchRefusalReason, JoinBranchWitnessLookupEvent,
    JoinBranchWitnessLookupKey, JoinBranchWitnessStore, OBSERVED_JOIN_BRANCH_ID,
    ParleyJoinBaselineRequest, ParleyJoinBranchRequest, SuppliedJoinBranchWitnesses,
    branch_id_for_scenario, compute_join_scenario_digest, decode_join_operand_rows,
    execute_parley_join_baseline, orchestrate_parley_join_branch,
    orchestrate_parley_join_branch_with_store,
};
pub use join_receipt::{
    HypotheticalJoinReceiptBinding, JOIN_RECEIPT_DOMAIN, JOIN_RECEIPT_LINEAGE_DOMAIN,
    JOIN_RECEIPT_RESULT_DOMAIN, JOIN_RECEIPT_VERSION, JoinReceipt, JoinReceiptComparison,
    JoinReceiptComparisonKind, JoinReceiptContributor, JoinReceiptCoverageBinding,
    JoinReceiptError, JoinReceiptEvidenceState, JoinReceiptMatchEvidence, JoinReceiptObligation,
    JoinReceiptObligationStatus, JoinReceiptOutputRow, JoinReceiptRowLineage,
    JoinReceiptSubjectKind, canonical_join_lineage_digest_hex,
    canonical_join_receipt_payload_bytes, canonical_join_result_digest_hex, compare_join_receipts,
    compute_join_receipt_digest_hex, decode_join_receipt_json, emit_anti_join_receipt,
    emit_forward_join_receipt, emit_hypothetical_anti_join_receipt,
    emit_hypothetical_forward_join_receipt, encode_join_receipt_json, verify_join_receipt,
    verify_join_receipt_against_anti_outcome, verify_join_receipt_against_forward_result,
    verify_join_receipt_against_match_witness, verify_join_receipt_json,
};
pub use observed_values::{
    ObservationEquivalenceClaim, ObservedValueDiff, ObservedValuesComparison,
    ValuesAndDerivationComparison, build_observed_values, compare_observed_values,
    compare_receipts_values_and_derivation, compare_rows_values_and_derivation,
};
pub use receipt::{
    DERIVATION_RECEIPT_DOMAIN, DERIVATION_RECEIPT_VERSION, DERIVATION_RESULT_DOMAIN,
    DerivationReceipt, ExecutionMetadata, canonical_result_digest_hex, emit_derivation_receipt,
    verify_derivation_receipt,
};
pub use rehearsal::{
    COUNTERFACTUAL_OVERLAY_DOMAIN, CounterfactualOverlay, REHEARSAL_RECEIPT_DOMAIN,
    REHEARSAL_RECEIPT_VERSION, RESULT_FILTER_OPERATION_LABEL, RehearsalOutcome, RehearsalReceipt,
    compute_overlay_digest, rehearse_counterfactual, rehearse_with_policy_filter,
    verify_rehearsal_receipt,
};
pub use spy::{ScanSpyEvent, ScanSpyFault, ScanSpyLog, ScanSpyOutcome, ScanSpyProvider};
pub use sufficient_stats::{
    CHECKED_SUFFICIENT_STATS_RECEIPT_DOMAIN, CHECKED_SUFFICIENT_STATS_RECEIPT_VERSION,
    CheckedSufficientStatsDispatchRequest, CheckedSufficientStatsReceipt,
    CheckedSufficientStatsResult, CohortFetchResult, CutBoundSufficientStatsStore,
    SufficientStatsExecBudget, SufficientStatsProvider, SufficientStatsSpyProvider,
    execute_checked_sufficient_stats, verify_checked_sufficient_stats_receipt,
};
