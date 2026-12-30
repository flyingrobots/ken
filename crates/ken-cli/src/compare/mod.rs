//! Private offline two-investigation local comparison without trusting imported
//! viewers (`Z02`, `RFC 13` §4–§5, `PR05` / `PR08`, `RFC 04`, `ADR 0004`).
//!
//! This module owns:
//! - Drop-to-compare data-only carrier extraction ([`adapter`]) accepting any
//!   combination of `.ken` and `.html` (including executable offline HTML readers)
//!   without ever executing imported scripts or WebAssembly.
//! - Independent per-side isolated verification and reauthorization under the
//!   recipient's own [`RecipientVerifyPolicy`], retaining each valid original's
//!   own status and [`EvaluatorAccessTrace`] (`expected_output_read_count == 0`).
//! - Contract and policy compatibility checking ([`compatibility`]) with fail-closed
//!   refusal on unmatched profiles, incompatible contracts, or unapproved policy
//!   changes, and explicit mapping validation when cross-policy comparison is requested.
//! - Fresh two-sided `ken.evidence-footprint/v1` admission, per-side complete
//!   `ResolutionHistory` checks, and `ken-delta` dispatch ([`dispatch`]).
//!
//! Comparison remains strictly private (`is_private = true`) with zero live source
//! access and zero export/publication authority (`export_authority_granted = false`).

pub mod adapter;
pub mod compatibility;
pub mod dispatch;

use std::path::Path;

use ken_bundle::BundleKindV2;
use ken_canon::decode_strict_json;
use ken_compiler::DiagnosticDisclosurePolicy;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::verify::io::read_regular_file_bounded;
use crate::verify::{
    CarrierEnvelope, CarrierFormat, EvaluatorAccessTrace, REDACTED_FAILURE_DETAIL,
    RecipientVerifyPolicy, VerificationReport, VerifyError, VerifyLimits,
};

/// Wire version tag for canonical private two-investigation comparison reports (`Z02`).
pub const COMPARISON_REPORT_VERSION: &str = "ken.comparison-report/v1";

/// Wire version tag for explicit opt-in cross-policy comparison mappings (`Z02`, `RFC 13 §5`).
pub const POLICY_MAPPING_VERSION: &str = "ken.policy-comparison-mapping/v1";

/// Canonical digest domain for private comparison delta views.
pub const COMPARISON_DELTA_DOMAIN: &str = "ken.comparison-delta/v1";

/// Default maximum byte size of a `ken.policy-comparison-mapping/v1` JSON file.
pub const DEFAULT_MAX_POLICY_MAPPING_BYTES: usize = 256 * 1024;

/// Which slot of the two-investigation comparison an outcome or refusal pertains to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonSide {
    /// Earlier / baseline / left-hand dropped investigation.
    Left,
    /// Later / candidate / right-hand dropped investigation.
    Right,
}

/// Independent verification status retained for each dropped investigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEvaluationStatus {
    /// Carrier extracted cleanly as data and passed independent offline verification.
    Verified,
    /// Carrier extraction, integrity, coverage, or isolated replay failed.
    Failed,
}

/// Overall outcome status of the offline two-investigation comparison (`Z02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ComparisonStatus {
    /// Both sides verified, compatible under same policy, complete history established,
    /// two-sided footprint admitted, and `ken-delta` reconciliation succeeded.
    Reconciled,
    /// Both sides verified with complete history and differed in policy dimensions
    /// explicitly covered by an approved [`PolicyComparisonMapping`]; separate policy
    /// identities are preserved without minting a same-policy reconciliation.
    CrossPolicyMapped,
    /// Both sides verified and admitted under same policy, but the query measure lacks
    /// a lawful per-row decomposition (`DECOMPOSITION_UNSUPPORTED`); both valid originals
    /// are preserved without invented attribution.
    UnsupportedDecomposition,
    /// Comparison cannot proceed because one or both sides lack required evidence or
    /// complete resolution history; valid originals are preserved.
    RequiresEvidence,
    /// Both sides verified independently, but hard structural contracts (provider,
    /// namespace, relation, resolution profile, or evidence catalog) are incompatible.
    Incompatible,
    /// Both sides verified independently, but policy dimensions differ without an
    /// explicit, approved, matching [`PolicyComparisonMapping`].
    PolicyMappingRequired,
    /// One or both dropped carriers failed independent extraction or offline verification;
    /// any valid original on the other side is preserved.
    SideVerificationFailed,
}

/// Structured machine-readable refusal recorded separately per unavailable comparison
/// condition without discarding either valid original (`Z02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonRefusal {
    /// Stable machine-readable refusal code.
    pub code: String,
    /// Affected side when the refusal is side-specific (`Left` or `Right`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<ComparisonSide>,
    /// Differing contract or policy dimension when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimension: Option<String>,
    /// Actionable diagnostic detail (redacted under `RedactedGeneric`).
    pub detail: String,
}

/// Verified semantic and policy identity retained separately per investigation side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SidePolicyIdentity {
    /// History provider kind (e.g. `"parley-vous"`).
    pub provider_kind: String,
    /// Provider namespace / tenant identifier.
    pub namespace: String,
    /// Scoped Silver relation name.
    pub relation: String,
    /// Canonical `data-query-ir/v1` digest.
    pub query_ir_digest: String,
    /// Canonical `wesley-data-catalog/v2` base catalog digest.
    pub catalog_digest: String,
    /// Canonical `ken.evidence-catalog/v1` companion catalog digest.
    pub evidence_catalog_digest: String,
    /// Numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_id: String,
    /// Canonical numeric profile digest.
    pub numeric_profile_digest: String,
    /// Execution semantic profile identifier (`ken.exec/v1`).
    pub execution_profile: String,
    /// Canonical `ken.resolution-profile/v1` digest.
    pub resolution_profile_digest: String,
    /// Canonical `ken.evidence-scope/v1` scope digest.
    pub scope_digest: String,
}

/// Independent status, verified identity, and evaluator read trace retained for one side
/// of the comparison (`Z02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SideComparisonOutcome {
    /// Slot in the two-investigation comparison (`left` or `right`).
    pub side: ComparisonSide,
    /// Independent verification status of this side.
    pub status: SideEvaluationStatus,
    /// Container-specific transport envelope metadata (kept separate from `facts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_envelope: Option<CarrierEnvelope>,
    /// Canonical `ken.investigation-bundle/v2` `artifactDigest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
    /// SHA-256 hex digest of the canonical `.ken` v2 carrier bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_sha256: Option<String>,
    /// Bundle kind (`baseline` or `branch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_kind: Option<BundleKindV2>,
    /// `true` iff this side represents a counterfactual scenario branch.
    pub is_counterfactual: bool,
    /// Canonical `ken.scenario/v1` digest when `is_counterfactual == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_digest: Option<String>,
    /// Independently verified observed cut identifier (`cut_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_id: Option<String>,
    /// Independently replayed canonical `ken.derivation-result/v1` digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_result_digest: Option<String>,
    /// Independently replayed canonical `ken.branch-lineage/v1` digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_lineage_digest: Option<String>,
    /// Number of independently replayed output rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_row_count: Option<usize>,
    /// `true` iff complete verified Bronze `ResolutionHistory` coverage is established on this side.
    pub has_verified_resolution_history: bool,
    /// Verified policy & contract identity for this side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_identity: Option<SidePolicyIdentity>,
    /// Full independent `T09` verification report when carrier extraction succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_report: Option<VerificationReport>,
    /// Instrumented evaluator access trace proving zero expected-output reads.
    pub evaluator_access_trace: EvaluatorAccessTrace,
    /// Extraction-level refusal when raw carrier decoding failed before verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extraction_error: Option<ComparisonRefusal>,
}

/// Explicit opt-in policy comparison mapping required whenever two verified
/// investigations differ in numeric profile, catalog, query IR, execution profile,
/// or authorized scope (`RFC 13 §3 & §5`, `Z02`).
///
/// No default or automatic cross-policy mapping exists; `approved` MUST be `true`
/// and every declared expected policy binding MUST match the independently verified
/// side identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct PolicyComparisonMapping {
    /// Wire version tag (must equal [`POLICY_MAPPING_VERSION`]).
    pub version: String,
    /// Non-blank, NUL-free identifier naming this explicit mapping.
    pub mapping_id: String,
    /// Explicit approval flag; `false` always fails closed (`UNAPPROVED_POLICY_COMPARISON`).
    pub approved: bool,
    /// Non-blank rationale describing the mapped policy comparison.
    pub rationale: String,
    /// Optional expected left numeric profile ID verified against left's actual profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_left_numeric_profile_id: Option<String>,
    /// Optional expected right numeric profile ID verified against right's actual profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_right_numeric_profile_id: Option<String>,
    /// Permit differing `queryIrDigest` values under this mapping.
    #[serde(default)]
    pub allow_query_ir_change: bool,
    /// Permit differing `catalogDigest` values under this mapping.
    #[serde(default)]
    pub allow_catalog_change: bool,
    /// Permit differing numeric profile IDs or digests under this mapping.
    #[serde(default)]
    pub allow_numeric_profile_change: bool,
    /// Permit differing `executionProfile` values under this mapping.
    #[serde(default)]
    pub allow_execution_profile_change: bool,
    /// Permit differing `scopeDigest` values under this mapping.
    #[serde(default)]
    pub allow_scope_change: bool,
}

/// Record of a single differing contract or policy dimension between left and right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractMismatch {
    /// Canonical camelCase dimension name.
    pub dimension: String,
    /// Verified value on the left side.
    pub left: String,
    /// Verified value on the right side.
    pub right: String,
}

/// Contract compatibility assessment across both verified sides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityReport {
    /// `true` iff both sides satisfy strict same-policy compatibility (zero mismatches).
    pub compatible: bool,
    /// `true` iff both sides carry identical canonical `artifactDigest` values (`RFC 13 §5`).
    pub same_artifact: bool,
    /// `true` iff both sides represent the exact same cut/scenario state.
    pub same_cut: bool,
    /// Ordered list of all observed contract/policy mismatches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatches: Vec<ContractMismatch>,
}

/// Freshly derived two-sided `ken.evidence-footprint/v1` and admission facts (`Z02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoSidedFootprintFacts {
    /// Canonical two-subject `ken.evidence-footprint/v1` digest.
    pub footprint_digest: String,
    /// Canonical `ken.operation-binding/v1` digest.
    pub operation_binding_digest: String,
    /// Canonical `ken.operation-admission-token/v1` binding digest.
    pub token_binding_digest: String,
    /// Established `ken.coverage-decision/v1` digest for the left (`Before`) side.
    pub left_decision_digest: String,
    /// Established `ken.coverage-decision/v1` digest for the right (`After`) side.
    pub right_decision_digest: String,
    /// Whether complete Bronze `ResolutionHistory` was verified on the left side.
    pub left_history_verified: bool,
    /// Whether complete Bronze `ResolutionHistory` was verified on the right side.
    pub right_history_verified: bool,
    /// Whether the independently replayed active output digests of both sides are equal.
    #[serde(default)]
    pub observed_values_equal: bool,
    /// Ordered Silver grain fields bound by the two-sided footprint.
    pub grain_fields: Vec<String>,
    /// Explanation version bound by admission (`ken.explain-delta/v1`).
    pub explanation_version: String,
}

/// Canonical per-grain Silver transition emitted by same-policy comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonSilverTransition {
    /// Canonical Silver grain key string.
    pub grain_key: String,
    /// Transition kind (`absent_to_present`, `present_to_absent`, `changed_value`, `changed_evidence_only`).
    pub kind: String,
    /// Sorted unique winning evidence references on the left side.
    pub before_evidence: Vec<String>,
    /// Sorted unique winning evidence references on the right side.
    pub after_evidence: Vec<String>,
}

/// Signed contribution record emitted by additive reconciliation (`E17`–`E19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonContribution {
    /// Canonical Silver grain key string.
    pub grain_key: String,
    /// Canonical group key string.
    pub group_key: String,
    /// Contribution kind (`credit`, `debit`, or `evidence_only`).
    pub kind: String,
    /// Semantic contribution cause (`new_arrival`, `removed`, `where_entered`, `where_exited`,
    /// `group_move_debit`, `group_move_credit`, `value_corrected_debit`,
    /// `value_corrected_credit`, `evidence_changed`).
    pub reason: String,
    /// Canonical signed exact integer delta (`"0"` for `evidence_only`).
    pub delta: String,
    /// Sorted unique winning evidence references on the left side.
    pub before_evidence: Vec<String>,
    /// Sorted unique winning evidence references on the right side.
    pub after_evidence: Vec<String>,
}

/// Per-group exact debit/credit reconciliation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonGroupReconciliation {
    /// Canonical group key string.
    pub group_key: String,
    /// Exact total before (`None` denotes absent/empty, distinct from `"0"`).
    pub before_total: Option<String>,
    /// Exact total after (`None` denotes absent/empty, distinct from `"0"`).
    pub after_total: Option<String>,
    /// Exact `after - before` delta.
    pub expected_delta: String,
    /// Exact sum of emitted signed contributions for this group.
    pub sum_of_contributions: String,
    /// `true` iff `sum_of_contributions == expected_delta`.
    pub reconciled: bool,
}

/// Canonical `AVG` delta view reporting numerator, denominator, and recomputed exact means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonAvgDelta {
    /// Exact sum on the left side.
    pub before_numerator: String,
    /// Exact non-null count on the left side.
    pub before_denominator: String,
    /// Exact sum on the right side.
    pub after_numerator: String,
    /// Exact non-null count on the right side.
    pub after_denominator: String,
    /// Exact `after_numerator - before_numerator`.
    pub numerator_delta: String,
    /// Exact `after_denominator - before_denominator`.
    pub denominator_delta: String,
    /// Exact reduced rational `num/den` mean on the left side (`None` if denominator is 0).
    pub before_avg: Option<String>,
    /// Exact reduced rational `num/den` mean on the right side (`None` if denominator is 0).
    pub after_avg: Option<String>,
    /// Always `false`: nonlinear ratios lack unique per-row attribution.
    pub has_unique_per_row_attribution: bool,
}

/// Canonical order-statistic (`MEDIAN`/`MIN`/`MAX`) contributor summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonOrderStatDelta {
    /// Order-statistic kind (`median`, `min`, or `max`).
    pub stat: String,
    /// Canonical value before (`None` if empty).
    pub before_value: Option<String>,
    /// Canonical value after (`None` if empty).
    pub after_value: Option<String>,
    /// Sorted added contributor grain keys.
    pub added_contributors: Vec<String>,
    /// Sorted removed contributor grain keys.
    pub removed_contributors: Vec<String>,
    /// Sorted changed contributor grain keys.
    pub changed_contributors: Vec<String>,
    /// Always `false`: order statistics lack unique per-row additive attribution.
    pub has_unique_per_row_attribution: bool,
}

/// Canonical `LIMIT` / rank boundary entrants, departures, and ordering diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonRankBoundaryDelta {
    /// Ranked output field identifier.
    pub rank_field: String,
    /// Configured `LIMIT` boundary.
    pub limit: usize,
    /// Ordered top-K keys on the left side.
    pub before_top_k: Vec<String>,
    /// Ordered top-K keys on the right side.
    pub after_top_k: Vec<String>,
    /// Keys that entered the top-K boundary.
    pub entrants: Vec<String>,
    /// Keys that departed the top-K boundary.
    pub departures: Vec<String>,
    /// Keys that remained in top-K with changed rank positions.
    pub reordered: Vec<String>,
}

/// Measure-level attribution dispatched from `ken-delta` for compatible same-policy cuts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ComparisonMeasureDelta {
    /// Pure Silver transition diff (unaggregated scan/filter/project query).
    SilverOnly,
    /// Exact additive grouped `SUM` debit/credit reconciliation.
    AdditiveSum {
        /// Grouping dimension field identifier.
        group_field: String,
        /// Additive measure field identifier.
        measure_field: String,
        /// `true` iff every group reconciled exactly.
        all_reconciled: bool,
        /// Ordered signed (and evidence-only) contributions.
        contributions: Vec<ComparisonContribution>,
        /// Per-group exact reconciliations sorted by `group_key`.
        group_reconciliations: Vec<ComparisonGroupReconciliation>,
    },
    /// Exact additive grouped `COUNT(*)` debit/credit reconciliation.
    AdditiveCount {
        /// Grouping dimension field identifier.
        group_field: String,
        /// `true` iff every group reconciled exactly.
        all_reconciled: bool,
        /// Ordered signed (and evidence-only) contributions.
        contributions: Vec<ComparisonContribution>,
        /// Per-group exact reconciliations sorted by `group_key`.
        group_reconciliations: Vec<ComparisonGroupReconciliation>,
    },
    /// Combined additive `SUM` reconciliation and `LIMIT` rank-boundary diff.
    AdditiveWithRankBoundary {
        /// Grouping dimension field identifier.
        group_field: String,
        /// Additive measure field identifier.
        measure_field: String,
        /// `true` iff every group reconciled exactly.
        all_reconciled: bool,
        /// Ordered signed (and evidence-only) contributions.
        contributions: Vec<ComparisonContribution>,
        /// Per-group exact reconciliations sorted by `group_key`.
        group_reconciliations: Vec<ComparisonGroupReconciliation>,
        /// Top-K rank boundary entrants, departures, and reordered items.
        rank_boundary: ComparisonRankBoundaryDelta,
    },
    /// Exact numerator/denominator `AVG` explanation.
    Avg {
        /// Averaged measure field identifier.
        measure_field: String,
        /// Exact `AVG` numerator/denominator breakdown.
        avg: ComparisonAvgDelta,
    },
    /// Order-statistic (`MEDIAN`, `MIN`, `MAX`) contributor summary.
    OrderStat {
        /// Order-statistic measure field identifier.
        measure_field: String,
        /// Contributor summary.
        order_stat: ComparisonOrderStatDelta,
    },
    /// Ranked `LIMIT` boundary diff without an additive grouped measure.
    RankBoundary {
        /// Top-K rank boundary diff.
        rank_boundary: ComparisonRankBoundaryDelta,
    },
    /// Explicit refusal of unsupported decomposition retaining both valid results.
    UnsupportedDecomposition {
        /// Stable refusal code (`DECOMPOSITION_UNSUPPORTED`).
        code: String,
        /// Measure or query construct lacking lawful attribution.
        measure: String,
        /// Human-readable reason decomposition was withheld.
        reason: String,
    },
}

/// Reconciled same-policy delta view produced by `ken-delta` after two-sided admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SamePolicyDeltaView {
    /// Explanation version (`ken.explain-delta/v1`).
    pub explanation_version: String,
    /// Canonical `ken.explain-delta/v1` Silver delta digest.
    pub silver_delta_digest: String,
    /// Canonical `ken.comparison-delta/v1` digest over the full comparison delta view.
    pub comparison_delta_digest: String,
    /// `true` iff zero Silver transitions occurred between left and right.
    pub is_zero_delta: bool,
    /// `true` iff the comparison lawfully reconciled both sides.
    pub reconciled: bool,
    /// Ordered per-grain Silver transitions.
    pub transitions: Vec<ComparisonSilverTransition>,
    /// Measure-level attribution view.
    pub measure_delta: ComparisonMeasureDelta,
}

/// Single contract/policy change recorded in an explicitly mapped cross-policy view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrossPolicyChangeRecord {
    /// Differing contract dimension name.
    pub dimension: String,
    /// Causal attribution category tag.
    pub category: String,
    /// Value on the left side.
    pub from: String,
    /// Value on the right side.
    pub to: String,
}

/// Per-grain transition recorded in an explicitly mapped cross-policy view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrossPolicyTransitionView {
    /// Canonical Silver grain key string.
    pub grain_key: String,
    /// Transition classification tag.
    pub kind: String,
    /// Sorted list of field names whose values changed.
    pub changed_fields: Vec<String>,
    /// Sorted unique attribution category tags.
    pub attributions: Vec<String>,
    /// Left-side evidence references.
    pub before_evidence: Vec<String>,
    /// Right-side evidence references.
    pub after_evidence: Vec<String>,
}

/// Explicitly mapped cross-policy comparison view retaining separate policy identities
/// for both investigations (`RFC 13 §3 & §5`, `Z02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "wire schema mirrors ken.cross-policy-delta/v1 independent dimension flags"
)]
pub struct CrossPolicyComparisonView {
    /// Algorithm/wire version (`ken.cross-policy-delta/v1`).
    pub version: String,
    /// Approved explicit mapping identifier.
    pub mapping_id: String,
    /// Approved explicit mapping rationale.
    pub rationale: String,
    /// Canonical `ken.cross-policy-delta/v1` digest.
    pub delta_digest: String,
    /// Separately retained verified policy identity for the left investigation.
    pub left_policy_identity: SidePolicyIdentity,
    /// Separately retained verified policy identity for the right investigation.
    pub right_policy_identity: SidePolicyIdentity,
    /// `true` iff zero policy, cut, or row differences exist.
    pub is_zero_delta: bool,
    /// `true` iff observation/cut differences exist.
    pub has_observation_delta: bool,
    /// `true` iff query IR or catalog definitions differed.
    pub has_definition_change: bool,
    /// `true` iff numeric profile ID or digest differed.
    pub has_numeric_profile_change: bool,
    /// `true` iff execution profile differed.
    pub has_execution_profile_change: bool,
    /// `true` iff authorized scope differed.
    pub has_scope_change: bool,
    /// Active causal attribution category tags.
    pub attributions: Vec<String>,
    /// Ordered differing policy fields.
    pub policy_changes: Vec<CrossPolicyChangeRecord>,
    /// Per-grain cross-policy transitions.
    pub transitions: Vec<CrossPolicyTransitionView>,
}

/// Carrier-envelope-independent comparison facts (`ADR 0004`, `Z02`).
///
/// Comparing `.ken` vs `.ken`, `.html` vs `.ken`, `.ken` vs `.html`, or `.html` vs `.html`
/// carrying the same logical v2 bundles MUST produce identical [`ComparisonFacts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "wire schema exposes independent privacy, export, viewer-isolation, reconciliation, and counterfactual invariants"
)]
pub struct ComparisonFacts {
    /// Overall comparison verdict.
    pub comparison_status: ComparisonStatus,
    /// Always `true`: comparison remains strictly private.
    pub is_private: bool,
    /// Always `false`: comparison grants zero export or publication authority.
    pub export_authority_granted: bool,
    /// Always `false`: neither imported viewer script nor WASM ever executes.
    pub viewer_executed: bool,
    /// `true` iff `comparison_status == ComparisonStatus::Reconciled`.
    pub same_policy_reconciled: bool,
    /// `true` iff either side represents a hypothetical counterfactual branch.
    pub contains_counterfactual: bool,
    /// Contract & policy compatibility summary when both sides verified independently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<CompatibilityReport>,
    /// Fresh two-sided evidence footprint & admission facts when same-policy admission ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub two_sided_footprint: Option<TwoSidedFootprintFacts>,
    /// Same-policy `ken-delta` reconciliation view (present iff same-policy dispatch completed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_policy_delta: Option<SamePolicyDeltaView>,
    /// Explicitly mapped cross-policy view (present iff `comparison_status == CrossPolicyMapped`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_policy_delta: Option<CrossPolicyComparisonView>,
    /// Separate structured refusals per unavailable comparison condition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refusals: Vec<ComparisonRefusal>,
}

/// Complete offline two-investigation comparison report (`ken.comparison-report/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonReport {
    /// Wire version tag (`ken.comparison-report/v1`).
    pub version: String,
    /// Independently verified status, identity, and read trace for the left investigation.
    pub left: SideComparisonOutcome,
    /// Independently verified status, identity, and read trace for the right investigation.
    pub right: SideComparisonOutcome,
    /// Carrier-envelope-independent comparison facts.
    pub facts: ComparisonFacts,
}

impl ComparisonReport {
    /// Returns `true` iff comparison succeeded (`Reconciled` or `CrossPolicyMapped`)
    /// with both sides independently verified under the caller's historical-trust setting.
    #[must_use]
    pub const fn succeeded(&self) -> bool {
        matches!(
            self.facts.comparison_status,
            ComparisonStatus::Reconciled | ComparisonStatus::CrossPolicyMapped
        ) && matches!(self.left.status, SideEvaluationStatus::Verified)
            && matches!(self.right.status, SideEvaluationStatus::Verified)
    }
}

/// Drop-to-compare input adapter accepting either in-memory bytes or a filesystem path
/// for one investigation carrier (`.ken` or `.html`).
#[derive(Debug, Clone, Copy)]
pub enum CarrierDropInput<'a> {
    /// Raw `.ken` or `.html` carrier bytes already in memory.
    Bytes {
        /// Carrier bytes.
        bytes: &'a [u8],
        /// Explicit or auto-detected carrier container format.
        format: CarrierFormat,
    },
    /// Local filesystem path to a regular `.ken` or `.html` carrier file (loaded via `O_NOFOLLOW | O_NONBLOCK`).
    Path {
        /// Path to the carrier file.
        path: &'a Path,
        /// Explicit or auto-detected carrier container format.
        format: CarrierFormat,
    },
}

/// Options governing offline two-investigation comparison (`Z02`).
#[derive(Debug, Clone, Default)]
pub struct ComparisonOptions {
    /// Require historical trust verification to pass on both sides.
    pub require_historical_trust: bool,
    /// Optional explicit opt-in cross-policy mapping (defaults to `None`: strict same-policy).
    pub policy_mapping: Option<PolicyComparisonMapping>,
    /// Bounded resource limits enforced before decoding or allocation on both sides.
    pub limits: VerifyLimits,
}

/// Typed errors returned on invalid recipient policy or malformed policy mapping inputs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompareError {
    /// Underlying I/O or unsafe-path error while loading a policy mapping file.
    #[error("compare i/o or policy error: {0}")]
    Verify(#[from] VerifyError),
    /// Supplied [`PolicyComparisonMapping`] failed strict JSON or structural validation.
    #[error("invalid policy comparison mapping: {detail}")]
    InvalidPolicyMapping {
        /// Specific structural validation reason.
        detail: String,
    },
}

/// Strictly decodes and validates a `ken.policy-comparison-mapping/v1` JSON payload.
///
/// # Errors
///
/// Returns [`CompareError::InvalidPolicyMapping`] on invalid JSON, unknown fields,
/// unsupported version, blank/NUL identifiers, or blank rationale.
pub fn parse_policy_mapping_json(bytes: &[u8]) -> Result<PolicyComparisonMapping, CompareError> {
    let val = decode_strict_json(bytes).map_err(|e| CompareError::InvalidPolicyMapping {
        detail: e.to_string(),
    })?;
    let mapping: PolicyComparisonMapping =
        serde_json::from_value(val).map_err(|e| CompareError::InvalidPolicyMapping {
            detail: e.to_string(),
        })?;
    validate_policy_mapping_structure(&mapping)?;
    Ok(mapping)
}

/// Loads and validates a `ken.policy-comparison-mapping/v1` JSON file from `path` under
/// `O_NOFOLLOW | O_NONBLOCK` and bounded byte limits.
///
/// # Errors
///
/// Returns [`CompareError`] on unsafe path, limit overrun, I/O error, or schema failure.
pub fn load_policy_mapping_path(
    path: &Path,
    max_bytes: usize,
) -> Result<PolicyComparisonMapping, CompareError> {
    let bytes = read_regular_file_bounded(path, max_bytes, "policy_mapping_file_bytes")?;
    parse_policy_mapping_json(&bytes)
}

/// Validates structural invariants of a [`PolicyComparisonMapping`] (does not check `approved`).
pub(crate) fn validate_policy_mapping_structure(
    mapping: &PolicyComparisonMapping,
) -> Result<(), CompareError> {
    if mapping.version != POLICY_MAPPING_VERSION {
        return Err(CompareError::InvalidPolicyMapping {
            detail: format!(
                "unsupported policy mapping version {:?}; expected {POLICY_MAPPING_VERSION:?}",
                mapping.version
            ),
        });
    }
    if mapping.mapping_id.trim().is_empty() || mapping.mapping_id.as_bytes().contains(&0) {
        return Err(CompareError::InvalidPolicyMapping {
            detail: "mappingId must be non-empty and NUL-free".to_owned(),
        });
    }
    if mapping.rationale.trim().is_empty() || mapping.rationale.as_bytes().contains(&0) {
        return Err(CompareError::InvalidPolicyMapping {
            detail: "rationale must be non-empty and NUL-free".to_owned(),
        });
    }
    Ok(())
}

/// Redacts diagnostic details across comparison facts when `disclosure_policy == RedactedGeneric`.
pub(crate) fn redact_facts_for_policy(
    disclosure_policy: DiagnosticDisclosurePolicy,
    facts: &mut ComparisonFacts,
) {
    if disclosure_policy != DiagnosticDisclosurePolicy::RedactedGeneric {
        return;
    }
    for r in &mut facts.refusals {
        REDACTED_FAILURE_DETAIL.clone_into(&mut r.detail);
    }
    if let Some(delta) = facts.same_policy_delta.as_mut()
        && let ComparisonMeasureDelta::UnsupportedDecomposition { reason, .. } =
            &mut delta.measure_delta
    {
        REDACTED_FAILURE_DETAIL.clone_into(reason);
    }
}

/// Compares two dropped local investigations (bytes or paths, `.ken` or `.html`) strictly
/// offline and strictly as data without executing either imported viewer (`Z02`).
///
/// # Errors
///
/// Returns [`CompareError`] only if an explicitly supplied [`PolicyComparisonMapping`]
/// is structurally malformed (invalid version or blank/NUL fields). Carrier extraction,
/// verification, compatibility, history-coverage, and approval refusals are reported
/// cleanly inside [`ComparisonReport`] so each valid original retains its own status.
pub fn compare_dropped_carriers(
    left: CarrierDropInput<'_>,
    right: CarrierDropInput<'_>,
    policy: &RecipientVerifyPolicy,
    options: &ComparisonOptions,
) -> Result<ComparisonReport, CompareError> {
    if let Some(mapping) = options.policy_mapping.as_ref() {
        validate_policy_mapping_structure(mapping)?;
    }

    let left_eval = adapter::evaluate_dropped_side(
        ComparisonSide::Left,
        left,
        policy,
        options.require_historical_trust,
        options.limits,
    );
    let right_eval = adapter::evaluate_dropped_side(
        ComparisonSide::Right,
        right,
        policy,
        options.require_historical_trust,
        options.limits,
    );

    let mut facts = dispatch::run_comparison_dispatch(
        &left_eval,
        &right_eval,
        policy,
        options.policy_mapping.as_ref(),
    );
    redact_facts_for_policy(policy.disclosure_policy, &mut facts);

    Ok(ComparisonReport {
        version: COMPARISON_REPORT_VERSION.to_owned(),
        left: left_eval.outcome,
        right: right_eval.outcome,
        facts,
    })
}

/// Compares two local investigations supplied as in-memory `.ken` or `.html` bytes
/// without executing either imported viewer (`Z02`).
///
/// # Errors
///
/// Returns [`CompareError`] if an explicitly supplied [`PolicyComparisonMapping`] is
/// structurally invalid.
pub fn compare_carriers_bytes(
    left_bytes: &[u8],
    left_format: CarrierFormat,
    right_bytes: &[u8],
    right_format: CarrierFormat,
    policy: &RecipientVerifyPolicy,
    options: &ComparisonOptions,
) -> Result<ComparisonReport, CompareError> {
    compare_dropped_carriers(
        CarrierDropInput::Bytes {
            bytes: left_bytes,
            format: left_format,
        },
        CarrierDropInput::Bytes {
            bytes: right_bytes,
            format: right_format,
        },
        policy,
        options,
    )
}

/// Compares two local investigations loaded from regular `.ken` or `.html` files on disk
/// under `O_NOFOLLOW | O_NONBLOCK` and bounded limits without executing either viewer (`Z02`).
///
/// # Errors
///
/// Returns [`CompareError`] if an explicitly supplied [`PolicyComparisonMapping`] is
/// structurally invalid.
pub fn compare_carriers_path(
    left_path: &Path,
    left_format: CarrierFormat,
    right_path: &Path,
    right_format: CarrierFormat,
    policy: &RecipientVerifyPolicy,
    options: &ComparisonOptions,
) -> Result<ComparisonReport, CompareError> {
    compare_dropped_carriers(
        CarrierDropInput::Path {
            path: left_path,
            format: left_format,
        },
        CarrierDropInput::Path {
            path: right_path,
            format: right_format,
        },
        policy,
        options,
    )
}
