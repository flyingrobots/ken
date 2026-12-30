//! Typed requests, operator plan trace, execution counters, refusals, and outcomes for
//! counterfactual scenario branch execution (`RFC 13`, `PR03`, `T03`).

use ken_compiler::evidence::CoverageDecisionStatus;
use ken_compiler::operations::{OperationAdmissionToken, SourceHistoryInventory};
use ken_compiler::{
    AdmittedPlan, ConsumerDiagnostic, DiagnosticDisclosurePolicy, IrError, Layer, QueryIr,
    QueryNode,
};
use ken_history::{
    AssertionOverlay, AuthoritativeInventory, BranchResolutionTrace, CutManifest, ResolvedScenario,
    ScenarioRefusalReason, ScenarioResolutionBudget,
};
use ken_numeric::ExactBudget;
use thiserror::Error;

use crate::branch::provider::BranchRelationSchema;
use crate::exec::{ExecContext, ExecError, Row};
use crate::receipt::DerivationReceipt;

/// Single logical operator step traced in bottom-up execution (IR) order (`T03`, `PR03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanOperatorStep {
    /// Scans the named relation at `layer`.
    Scan {
        /// Analytical layer (`bronze`, `silver`, or `gold`).
        layer: Layer,
        /// Stable relation name.
        relation: String,
    },
    /// Evaluates a row-level or post-group boolean filter predicate.
    Filter,
    /// Groups rows by `key_aliases` and computes `measure_aliases`.
    Group {
        /// Grouping key aliases in IR order (empty for scalar ungrouped aggregates).
        key_aliases: Vec<String>,
        /// Aggregate measure aliases in IR order.
        measure_aliases: Vec<String>,
    },
    /// Projects `field_aliases` in IR order.
    Project {
        /// Output projection aliases in IR order.
        field_aliases: Vec<String>,
    },
    /// Sorts rows by `key_count` explicit sort keys with deterministic tie-breaking.
    Sort {
        /// Number of explicit sort keys.
        key_count: usize,
    },
    /// Limits output to at most `count` rows.
    Limit {
        /// Maximum number of emitted rows.
        count: u64,
    },
}

/// Traces every logical operator in `root` in bottom-up execution order (`Scan` first,
/// enclosing operators in IR order up to the root).
#[must_use]
pub fn trace_query_plan(root: &QueryNode) -> Vec<PlanOperatorStep> {
    let mut steps = Vec::new();
    collect_plan_steps(root, &mut steps);
    steps
}

fn collect_plan_steps(node: &QueryNode, steps: &mut Vec<PlanOperatorStep>) {
    match node {
        QueryNode::Scan { relation } => {
            steps.push(PlanOperatorStep::Scan {
                layer: relation.layer,
                relation: relation.name.clone(),
            });
        }
        QueryNode::Filter { input, .. } => {
            collect_plan_steps(input, steps);
            steps.push(PlanOperatorStep::Filter);
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            collect_plan_steps(input, steps);
            steps.push(PlanOperatorStep::Group {
                key_aliases: keys.iter().map(|k| k.alias.clone()).collect(),
                measure_aliases: measures.iter().map(|m| m.alias.clone()).collect(),
            });
        }
        QueryNode::Project { input, fields } => {
            collect_plan_steps(input, steps);
            steps.push(PlanOperatorStep::Project {
                field_aliases: fields.iter().map(|f| f.alias.clone()).collect(),
            });
        }
        QueryNode::Sort { input, keys } => {
            collect_plan_steps(input, steps);
            steps.push(PlanOperatorStep::Sort {
                key_count: keys.len(),
            });
        }
        QueryNode::Limit { input, count } => {
            collect_plan_steps(input, steps);
            steps.push(PlanOperatorStep::Limit { count: *count });
        }
    }
}

/// Deterministic execution and scan counters recorded across baseline replay and
/// counterfactual branch execution (`T03`, `PR03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BranchExecutionCounts {
    /// Number of baseline `execute_with_budget` invocations executed (`0` or `1`).
    pub baseline_executions: usize,
    /// Number of baseline provider scans observed (`0` or `1`).
    pub baseline_provider_scans: usize,
    /// Number of counterfactual branch `execute_with_budget` invocations executed (`0` or `1`).
    pub branch_executions: usize,
    /// Number of counterfactual branch provider scans observed (`0` or `1`).
    pub branch_provider_scans: usize,
    /// Number of complete resolved Silver rows fed into baseline execution.
    pub baseline_input_rows: usize,
    /// Number of complete re-resolved Silver rows fed into branch execution.
    pub branch_input_rows: usize,
    /// Number of output rows produced by baseline execution.
    pub baseline_output_rows: usize,
    /// Number of output rows produced by branch execution.
    pub branch_output_rows: usize,
}

/// Complete request for end-to-end counterfactual branch orchestration over immutable
/// verified Parley-vous history (`RFC 13`, `PR03`, `T03`).
#[derive(Clone, Copy)]
pub struct ParleyBranchRequest<'a> {
    /// Authoritative source inventory pinning the complete required prefix set.
    pub inventory: &'a AuthoritativeInventory,
    /// Committed baseline Parley-vous cut manifest.
    pub manifest: &'a CutManifest,
    /// Validated `ken.assertion-overlay/v1` source retraction set.
    pub overlay: &'a AssertionOverlay,
    /// Scoped relation name (must match `overlay.relation()`, `schema.relation`, and `ir`).
    pub relation: &'a str,
    /// Authorization/population scope label.
    pub authorization_scope: &'a str,
    /// Optional F08 per-role source-history inventory (`EF07`).
    pub source_history: Option<&'a SourceHistoryInventory>,
    /// Required F08 admission token authorizing `OperationKind::SourceRehearsal`.
    pub admission_token: &'a OperationAdmissionToken,
    /// Admitted baseline logical plan pinned to the observed cut digest.
    pub plan: &'a AdmittedPlan,
    /// Original typed logical query IR rebuilt in full over baseline and branch rows.
    pub ir: &'a QueryIr,
    /// Typed field schema decoding resolved `SilverRow` payloads into `Row`s.
    pub schema: &'a BranchRelationSchema,
    /// Expected baseline derivation receipt verified independently (withheld during replay).
    pub expected_baseline_receipt: &'a DerivationReceipt,
    /// Execution authorization scopes and cooperative cancellation token.
    pub exec_ctx: &'a ExecContext,
    /// Disclosure policy controlling whether internal refusal details may leave the boundary.
    pub disclosure_policy: DiagnosticDisclosurePolicy,
    /// Explicit resource bounds for Parley-vous history resolution.
    pub scenario_budget: ScenarioResolutionBudget,
    /// Explicit exact arithmetic and memory budget enforced during baseline and branch execution.
    pub exec_budget: ExactBudget,
}

/// Request for executing a counterfactual branch over a pre-resolved [`ResolvedScenario`]
/// supplied by `ken-history` (`T02` -> `T03`).
#[derive(Clone, Copy)]
pub struct ResolvedBranchRequest<'a> {
    /// Pre-resolved counterfactual scenario from `ken_history::resolve_parley_scenario`.
    pub resolved: &'a ResolvedScenario,
    /// Validated `ken.assertion-overlay/v1` source retraction set matching `resolved`.
    pub overlay: &'a AssertionOverlay,
    /// Required F08 admission token authorizing `OperationKind::SourceRehearsal`.
    pub admission_token: &'a OperationAdmissionToken,
    /// Admitted baseline logical plan pinned to the observed cut digest.
    pub plan: &'a AdmittedPlan,
    /// Original typed logical query IR rebuilt in full over baseline and branch rows.
    pub ir: &'a QueryIr,
    /// Typed field schema decoding resolved `SilverRow` payloads into `Row`s.
    pub schema: &'a BranchRelationSchema,
    /// Expected baseline derivation receipt verified independently (withheld during replay).
    pub expected_baseline_receipt: &'a DerivationReceipt,
    /// Execution authorization scopes and cooperative cancellation token.
    pub exec_ctx: &'a ExecContext,
    /// Disclosure policy controlling whether internal refusal details may leave the boundary.
    pub disclosure_policy: DiagnosticDisclosurePolicy,
    /// Explicit exact arithmetic and memory budget enforced during baseline and branch execution.
    pub exec_budget: ExactBudget,
}

/// Typed refusal reasons for counterfactual branch orchestration (`RFC 13`, `PR03`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BranchRefusalReason {
    /// F08 admission token did not authorize `SourceRehearsal` for this exact overlay/plan.
    #[error("operation admission token rejected: {detail}")]
    OperationTokenRejected {
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Query IR, plan, overlay, or execution context scope binding disagreed.
    #[error("branch scope or contract binding mismatch on `{field}`: {detail}")]
    ScopeBindingMismatch {
        /// Mismatched binding field name.
        field: &'static str,
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Expected baseline receipt failed contract validation or independent replay comparison.
    #[error("baseline verification failed: {detail}")]
    BaselineVerificationFailed {
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Underlying `ken-history` prefix completeness or target validation refused the scenario.
    #[error("scenario resolution refused: {0}")]
    ScenarioResolution(#[from] ScenarioRefusalReason),

    /// Pre-resolved scenario disagreed with overlay or baseline bindings.
    #[error("resolved scenario binding mismatch on `{field}`: {detail}")]
    ResolvedScenarioMismatch {
        /// Mismatched binding field name.
        field: &'static str,
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Query IR failed structural validation or canonical digesting.
    #[error("invalid query IR: {0}")]
    InvalidIr(#[from] IrError),
}

impl BranchRefusalReason {
    /// Returns the stable machine-readable refusal code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::OperationTokenRejected { .. } => "OPERATION_TOKEN_REJECTED",
            Self::ScopeBindingMismatch { .. } => "SCOPE_BINDING_MISMATCH",
            Self::BaselineVerificationFailed { .. } => "BASELINE_VERIFICATION_FAILED",
            Self::ScenarioResolution(inner) => inner.code(),
            Self::ResolvedScenarioMismatch { .. } => "RESOLVED_SCENARIO_MISMATCH",
            Self::InvalidIr(_) => "INVALID_IR",
        }
    }

    /// Formats a consumer-facing diagnostic obeying `policy` (`RFC 13 §2.3`, `EF10`).
    #[must_use]
    pub fn to_consumer_diagnostic(&self, policy: DiagnosticDisclosurePolicy) -> ConsumerDiagnostic {
        match policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => {
                ConsumerDiagnostic::redacted_unavailable()
            }
            DiagnosticDisclosurePolicy::FullInternal => {
                ConsumerDiagnostic::internal(self.code(), self.to_string())
            }
        }
    }
}

/// Typed execution failure during counterfactual branch execution (cancellation, budget
/// exhaustion, row decoding, or runtime execution error).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BranchExecError {
    /// Cooperative cancellation terminated execution before completion.
    #[error("branch execution cancelled")]
    Cancelled,
    /// Declared [`BranchRelationSchema`] was structurally invalid.
    #[error("invalid branch relation schema: {detail}")]
    InvalidSchema {
        /// Diagnostic detail.
        detail: String,
    },
    /// A resolved `SilverRow` payload failed typed field decoding.
    #[error("failed to decode field `{field_id}` on fact `{fact_id}`: {detail}")]
    RowDecode {
        /// Logical fact identifier.
        fact_id: String,
        /// Field identifier.
        field_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Underlying reference executor failure (budget exhaustion, nonfinite float, type error, etc.).
    #[error("execution error: {0}")]
    Exec(#[from] ExecError),
}

impl BranchExecError {
    /// Returns the stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidSchema { .. } => "INVALID_SCHEMA",
            Self::RowDecode { .. } => "ROW_DECODE_ERROR",
            Self::Exec(_) => "EXEC_ERROR",
        }
    }

    /// Formats a consumer-facing diagnostic obeying `policy`.
    #[must_use]
    pub fn to_consumer_diagnostic(&self, policy: DiagnosticDisclosurePolicy) -> ConsumerDiagnostic {
        match policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => {
                ConsumerDiagnostic::redacted_unavailable()
            }
            DiagnosticDisclosurePolicy::FullInternal => {
                ConsumerDiagnostic::internal(self.code(), self.to_string())
            }
        }
    }
}

/// Complete typed counterfactual branch execution outcome (`RFC 13`, `PR03`, `T03`).
///
/// Supplies both independently verified baseline rows and full re-resolved branch rows
/// alongside the verified baseline receipt and branch resolution trace — without minting
/// an observed provider cut or an observed [`DerivationReceipt`] for the hypothetical rows.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutedBranch {
    /// Always `true`: marks this branch as counterfactual, never observed testimony.
    pub is_counterfactual: bool,
    /// Scenario identifier from the applied `ken.assertion-overlay/v1`.
    pub scenario_id: String,
    /// Canonical `ken.assertion-overlay/v1` digest of the applied overlay.
    pub overlay_digest: String,
    /// Immutable baseline Parley-vous cut identity (unchanged; no observed cut minted).
    pub base_cut_id: String,
    /// Canonical digest of the verified authoritative inventory.
    pub inventory_digest: String,
    /// Independently verified observed baseline derivation receipt.
    pub baseline_receipt: DerivationReceipt,
    /// Complete decoded baseline Silver rows fed into baseline query execution.
    pub baseline_silver_rows: Vec<Row>,
    /// Complete decoded re-resolved branch Silver rows fed into branch query execution.
    pub branch_silver_rows: Vec<Row>,
    /// Baseline query output rows produced by independent replay.
    pub baseline_rows: Vec<Row>,
    /// Counterfactual branch query output rows produced by rebuilding every IR operator.
    pub branch_rows: Vec<Row>,
    /// Canonical `ken.derivation-result/v1` digest of `branch_rows` (including per-row evidence).
    pub branch_result_digest: String,
    /// Sorted, deduplicated native evidence references backing `branch_rows`.
    pub branch_lineage_refs: Vec<String>,
    /// Counterfactual branch resolution trace retaining separate native and hypothetical exclusions.
    pub resolution_trace: BranchResolutionTrace,
    /// Ordered list of query IR operators rebuilt in execution order.
    pub plan_trace: Vec<PlanOperatorStep>,
    /// Deterministic execution and scan counts across baseline and branch.
    pub counts: BranchExecutionCounts,
}

/// Scoped outcome of counterfactual scenario branch execution (`RFC 13`, `PR03`, `T03`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum BranchExecutionOutcome {
    /// Baseline verified independently and counterfactual branch rebuilt in full.
    Executed(Box<ExecutedBranch>),
    /// Required source history prefix or role coverage was incomplete or redacted;
    /// stopped before target lookup and branch execution.
    RequiresEvidence {
        /// Scoped refusal reason.
        reason: BranchRefusalReason,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
        /// Observed execution and scan counts prior to stopping.
        counts: BranchExecutionCounts,
    },
    /// Authority, contract bindings, baseline verification, or target validation failed closed.
    Rejected {
        /// Scoped refusal reason.
        reason: BranchRefusalReason,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
        /// Observed execution and scan counts prior to stopping.
        counts: BranchExecutionCounts,
    },
    /// Cancellation, budget exhaustion, schema error, or runtime execution failure withheld
    /// any complete or partial result.
    Failed {
        /// Typed execution failure.
        error: BranchExecError,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
        /// Observed execution and scan counts prior to stopping.
        counts: BranchExecutionCounts,
    },
}

impl BranchExecutionOutcome {
    /// Returns the RFC 10 [`CoverageDecisionStatus`] corresponding to this outcome.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Executed(_) => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } | Self::Failed { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Borrows the [`ExecutedBranch`] iff execution succeeded end-to-end.
    #[must_use]
    pub fn as_executed(&self) -> Option<&ExecutedBranch> {
        match self {
            Self::Executed(branch) => Some(branch.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } | Self::Failed { .. } => None,
        }
    }

    /// Returns the deterministic [`BranchExecutionCounts`] recorded for this outcome.
    #[must_use]
    pub const fn counts(&self) -> BranchExecutionCounts {
        match self {
            Self::Executed(branch) => branch.counts,
            Self::RequiresEvidence { counts, .. }
            | Self::Rejected { counts, .. }
            | Self::Failed { counts, .. } => *counts,
        }
    }

    /// Formats a consumer-facing diagnostic obeying `disclosure_policy`.
    #[must_use]
    pub fn consumer_diagnostic(&self) -> ConsumerDiagnostic {
        match self {
            Self::Executed(branch) => {
                ConsumerDiagnostic::internal("EXECUTED", branch.overlay_digest.clone())
            }
            Self::RequiresEvidence {
                reason,
                disclosure_policy,
                ..
            }
            | Self::Rejected {
                reason,
                disclosure_policy,
                ..
            } => reason.to_consumer_diagnostic(*disclosure_policy),
            Self::Failed {
                error,
                disclosure_policy,
                ..
            } => error.to_consumer_diagnostic(*disclosure_policy),
        }
    }
}
