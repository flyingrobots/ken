//! `EXPLAIN DELTA` contract validation, per-grain Silver diff, and exact debit/credit
//! reconciliation (`X1`–`X2`: `X01`, `X02`, `E17`–`E19`).
//!
//! Validates that two [`ken_exec::DerivationReceipt`] values share identical
//! query IR, catalog, numeric profile, execution profile, and authorized scope
//! before classifying per-grain Silver transitions (`AbsentToPresent`,
//! `PresentToAbsent`, `ChangedValue`, and `ChangedEvidenceOnly`) and computing
//! signed additive debit/credit contributions that reconcile exactly to
//! `after - before`.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_delta::{TransitionKind, explain_silver_delta};
//! use ken_exec::{DerivationReceipt, ExecutionMetadata, Row, Value};
//!
//! let receipt = |cut: &str| DerivationReceipt {
//!     version: "ken.derivation-receipt/v1".to_owned(),
//!     derivation_digest: format!("drv-{cut}"),
//!     result_digest: format!("res-{cut}"),
//!     query_ir_digest: "ir-1".to_owned(),
//!     cut_digest: cut.to_owned(),
//!     catalog_digest: "cat-1".to_owned(),
//!     numeric_profile_id: "bunny.exact/v1".to_owned(),
//!     numeric_profile_digest: "pdig-1".to_owned(),
//!     execution_profile: "ken.exec/v1".to_owned(),
//!     authorized_scope: vec!["repos".to_owned()],
//!     lineage_refs: Vec::new(),
//!     row_count: 1,
//!     metadata: ExecutionMetadata {
//!         invocation_id: "inv-1".to_owned(),
//!         physical_plan_id: "plan-1".to_owned(),
//!         elapsed_ms: 0,
//!         cache_hit: false,
//!     },
//! };
//! let row = |repo: &str| {
//!     Row::new(BTreeMap::from([("repo".to_owned(), Value::String(repo.to_owned()))]))
//! };
//! let report = explain_silver_delta(
//!     &receipt("cut-1"),
//!     &[row("ken")],
//!     &receipt("cut-2"),
//!     &[row("ken"), row("wesley")],
//!     &["repo"],
//! )?;
//! assert_eq!(report.transitions.len(), 1);
//! assert_eq!(report.transitions[0].kind, TransitionKind::AbsentToPresent);
//! # Ok::<(), ken_delta::DeltaError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod additive;
pub mod branch_receipt;
pub mod coverage_adapter;
pub mod cross_policy;
pub mod diff;
pub mod nonlinear;

pub use additive::{
    AdditiveDeltaReport, Contribution, ContributionKind, ContributionReason, GroupReconciliation,
    reconcile_additive_count, reconcile_additive_sum,
};
pub use branch_receipt::{
    BRANCH_DELTA_DOMAIN, BRANCH_DELTA_VERSION, BRANCH_LINEAGE_DOMAIN, BRANCH_LINEAGE_VERSION,
    BRANCH_RECEIPT_DOMAIN, BRANCH_RECEIPT_VERSION, BRANCH_TRACE_DOMAIN, BRANCH_TRACE_VERSION,
    BranchAttribution, BranchAttributionRequest, BranchDeltaExplanation, BranchDeltaStatus,
    BranchDeltaStrategy, BranchExpectedBindings, BranchLineageRecord, BranchLineageRowRecord,
    BranchMeasureAttribution, BranchReceipt, BranchReceiptDigest, BranchReceiptError,
    BranchReceiptMetadata, BranchSilverTransition, BranchTraceAssertionRef, BranchTraceDisposition,
    BranchTraceFactRecord, BranchTraceRecord, BranchTransitionKind, BranchUnsupportedDecomposition,
    BranchVerificationInputs, CanonicalAdditiveDelta, CanonicalAvgDelta, CanonicalContribution,
    CanonicalContributionKind, CanonicalContributionReason, CanonicalGroupReconciliation,
    CanonicalOrderStatDelta, CanonicalOrderStatKind, CanonicalRankBoundaryDelta,
    RESOLUTION_PROFILE_DOMAIN, SCENARIO_DOMAIN, SCENARIO_VERSION, ScenarioDigest, ScenarioIdentity,
    TaggedExactInt, TaggedExactRational, attribute_executed_branch, canonical_branch_delta_jcs,
    canonical_branch_lineage_jcs, canonical_branch_receipt_jcs, canonical_branch_trace_jcs,
    canonical_resolution_profile_digest_hex, canonical_scenario_jcs,
    compute_branch_delta_digest_hex, compute_branch_lineage_digest_hex,
    compute_branch_receipt_digest, compute_branch_receipt_digest_hex,
    compute_branch_trace_digest_hex, compute_scenario_digest, decode_branch_delta_json,
    decode_branch_lineage_json, decode_branch_receipt_json, decode_branch_trace_json,
    decode_scenario_json, verify_branch_attribution, verify_branch_delta_explanation,
    verify_branch_lineage, verify_branch_receipt, verify_branch_receipt_against_artifacts,
    verify_branch_receipt_json, verify_branch_receipt_with_expected_digest, verify_branch_trace,
    verify_scenario_identity,
};
pub use coverage_adapter::{
    CheckedDeltaError, CheckedDeltaReport, DeltaCoverageRequest, admit_explain_delta,
    build_delta_operation_variant, explain_checked_silver_delta,
};
pub use cross_policy::{
    AttributionCategory, CROSS_POLICY_DELTA_DOMAIN, CROSS_POLICY_DELTA_VERSION, ContractDifference,
    ContractDimension, CrossPolicyDeltaReport, CrossPolicyOptions, CrossPolicyTransition,
    explain_cross_policy_delta,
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
