//! Typed identities, witness lookup keys, requests, refusals, errors, and outcomes
//! for gated v2 joined counterfactual branch execution (`RFC-11` §J07; `V07`).

use ken_canon::domain_digest_hex;
use ken_catalog::CheckedCatalogPair;
use ken_compiler::evidence::{CoverageDecisionStatus, CoverageWitness};
use ken_compiler::join_coverage::{
    CheckedJoinExecutionContext, JoinCoverageBudget, JoinCoverageError, JoinCoverageGapReason,
    JoinCoverageRejectionReason, JoinDispatchError, JoinEvidenceProducerAuth, JoinKeyMultiplicity,
    JoinKeyTuple, JoinMatchCoverageMode, JoinSubjectBinding, ProducedJoinEvidence,
    RightMatchEvidence,
};
use ken_compiler::operations::{OperationAdmissionToken, SourceHistoryInventory};
use ken_compiler::trust::{TrustSnapshot, UtcTimestamp, WitnessProof};
use ken_compiler::{
    CheckedAuthorization, ConsumerDiagnostic, DiagnosticDisclosurePolicy, JoinAuthorizationPolicy,
    JoinDirection, JoinKind, QueryIrV2,
};
use ken_history::{
    AssertionOverlay, AuthoritativeInventory, BranchResolutionTrace, CutManifest,
    ScenarioRefusalReason, ScenarioResolutionBudget,
};
use ken_numeric::ExactBudget;
use serde_json::json;
use thiserror::Error;

use crate::anti_join::{AntiJoinBudget, AntiJoinError, AntiJoinOutcome};
use crate::branch::BranchRelationSchema;
use crate::exec::{ExecContext, Row};
use crate::forward_join::{ForwardJoinBudget, ForwardJoinError, ForwardJoinResult};
use crate::join_receipt::{JoinReceipt, JoinReceiptComparison, JoinReceiptError};
use crate::receipt::ExecutionMetadata;

/// Canonical digest domain for `ken.scenario/v1` scenario identities (`RFC-13` §3).
pub const JOIN_SCENARIO_DOMAIN: &str = "ken.scenario/v1";

/// Canonical digest domain for `ken.resolution-profile/v1` resolution profile identities (`RFC-13` §3).
pub const JOIN_RESOLUTION_PROFILE_DOMAIN: &str = "ken.resolution-profile/v1";

/// Prefix used to derive canonical hypothetical `branch_id` bindings from a `ken.scenario/v1`
/// digest, keeping every scenario branch disjoint from [`OBSERVED_JOIN_BRANCH_ID`] and from
/// every sibling scenario sharing the same observed cut (`RFC-11` §J07).
pub const JOIN_BRANCH_ID_PREFIX: &str = "branch:scenario:";

/// Default canonical `branch_id` assigned to observed baseline join subjects.
pub const OBSERVED_JOIN_BRANCH_ID: &str = "branch:main";

/// Computes the canonical `ken.scenario/v1` SHA-256 hex identity from `(base_cut_digest,
/// overlay_digest, resolver_version)` matching `RFC-13` §3 and `ken-delta`'s `ScenarioIdentity`.
///
/// First computes `resolutionProfileDigest` under [`JOIN_RESOLUTION_PROFILE_DOMAIN`]
/// (`{"resolverVersion": resolver_version, "version": "ken.resolution-profile/v1"}`),
/// then digests `{"version": "ken.scenario/v1", "baseCutDigest": base_cut_digest,
/// "overlayDigest": overlay_digest, "resolutionProfileDigest": resolution_profile_digest}`
/// under [`JOIN_SCENARIO_DOMAIN`]. Kept strictly distinct from observed provider cut identities.
///
/// # Errors
///
/// Returns [`JoinBranchExecError::InvalidIdentity`] if any digest is not lowercase 64-hex,
/// `resolver_version` is blank or contains NUL, the computed digest collides with
/// `base_cut_digest`, or canonical JCS framing fails.
pub fn compute_join_scenario_digest(
    base_cut_digest: &str,
    overlay_digest: &str,
    resolver_version: &str,
) -> Result<String, JoinBranchExecError> {
    validate_sha256_hex(base_cut_digest, "baseCutDigest")?;
    validate_sha256_hex(overlay_digest, "overlayDigest")?;
    if resolver_version.trim().is_empty() || resolver_version.contains('\0') {
        return Err(JoinBranchExecError::InvalidIdentity {
            detail: "resolverVersion must be non-blank and NUL-free".to_owned(),
        });
    }
    let resolution_profile_payload = json!({
        "resolverVersion": resolver_version,
        "version": JOIN_RESOLUTION_PROFILE_DOMAIN,
    });
    let resolution_profile_digest =
        domain_digest_hex(JOIN_RESOLUTION_PROFILE_DOMAIN, &resolution_profile_payload).map_err(
            |err| JoinBranchExecError::InvalidIdentity {
                detail: format!("failed to digest resolution profile identity: {err}"),
            },
        )?;
    let payload = json!({
        "version": JOIN_SCENARIO_DOMAIN,
        "baseCutDigest": base_cut_digest,
        "overlayDigest": overlay_digest,
        "resolutionProfileDigest": resolution_profile_digest,
    });
    let digest = domain_digest_hex(JOIN_SCENARIO_DOMAIN, &payload).map_err(|err| {
        JoinBranchExecError::InvalidIdentity {
            detail: format!("failed to digest scenario identity: {err}"),
        }
    })?;
    if digest == base_cut_digest {
        return Err(JoinBranchExecError::InvalidIdentity {
            detail: "scenarioDigest must remain distinct from baseCutDigest".to_owned(),
        });
    }
    Ok(digest)
}

/// Derives the canonical hypothetical `branch_id` (`"branch:scenario:<scenario_digest>"`)
/// for a validated `ken.scenario/v1` digest.
///
/// # Errors
///
/// Returns [`JoinBranchExecError::InvalidIdentity`] if `scenario_digest` is not lowercase 64-hex.
pub fn branch_id_for_scenario(scenario_digest: &str) -> Result<String, JoinBranchExecError> {
    validate_sha256_hex(scenario_digest, "scenarioDigest")?;
    Ok(format!("{JOIN_BRANCH_ID_PREFIX}{scenario_digest}"))
}

fn validate_sha256_hex(value: &str, field: &'static str) -> Result<(), JoinBranchExecError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(JoinBranchExecError::InvalidIdentity {
            detail: format!("{field} must be lowercase 64-hex SHA-256"),
        });
    }
    Ok(())
}

/// Full branch-, policy-, and demand-scoped lookup key for join witness stores (`RFC-11` §J07).
///
/// Binds `native_cut_digest`, `branch_id`, `query_ir_digest`, `relationship`, `join_kind`,
/// `direction`, `demanded_keys_digest`, `coverage_mode`, `base_catalog_digest`,
/// `evidence_catalog_digest`, `audience`, `scope_digest`, and `resolver_version` so neither
/// baseline witnesses, sibling scenario witnesses, weaker coverage modes, nor cross-audience /
/// cross-catalog witnesses sharing one observed cut can ever collide or poison cache lookups.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JoinBranchWitnessLookupKey {
    /// Immutable observed Parley-vous cut digest shared across baseline and sibling branches.
    pub native_cut_digest: String,
    /// Distinct branch identity (`"branch:main"` for baseline; `"branch:scenario:<digest>"` for branch).
    pub branch_id: String,
    /// Canonical `data-query-ir/v2` digest.
    pub query_ir_digest: String,
    /// Declared relationship name from `ken.evidence-catalog/v1`.
    pub relationship: String,
    /// Executed join kind (`inner`, `left`, or `anti`).
    pub join_kind: JoinKind,
    /// Executed join traversal direction (`forward` or `reverse`).
    pub direction: JoinDirection,
    /// Canonical `ken.join-key-demand/v1` digest of the rebuilt left key set `K`.
    pub demanded_keys_digest: String,
    /// Requested or observed right-side coverage mode (`None` when supplied evidence is `Missing`).
    pub coverage_mode: Option<JoinMatchCoverageMode>,
    /// Lowercase 64-hex digest of the pinned `wesley-data-catalog/v2` base catalog.
    pub base_catalog_digest: String,
    /// Lowercase 64-hex digest of the pinned `ken.evidence-catalog/v1` companion catalog.
    pub evidence_catalog_digest: String,
    /// Entitled target audience bound at admission.
    pub audience: String,
    /// Canonical lowercase 64-hex `ken.evidence-scope/v1` digest.
    pub scope_digest: String,
    /// Pinned deterministic resolution profile version identifier.
    pub resolver_version: String,
}

const fn coverage_mode_sort_rank(mode: Option<JoinMatchCoverageMode>) -> u8 {
    match mode {
        None => 0,
        Some(JoinMatchCoverageMode::EmptyLeftNoScan) => 1,
        Some(JoinMatchCoverageMode::KeyScopedMultiplicities) => 2,
        Some(JoinMatchCoverageMode::FullRightRelation) => 3,
    }
}

impl Ord for JoinBranchWitnessLookupKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.native_cut_digest
            .cmp(&other.native_cut_digest)
            .then_with(|| self.branch_id.cmp(&other.branch_id))
            .then_with(|| self.query_ir_digest.cmp(&other.query_ir_digest))
            .then_with(|| self.relationship.cmp(&other.relationship))
            .then_with(|| self.join_kind.cmp(&other.join_kind))
            .then_with(|| self.direction.cmp(&other.direction))
            .then_with(|| self.demanded_keys_digest.cmp(&other.demanded_keys_digest))
            .then_with(|| {
                coverage_mode_sort_rank(self.coverage_mode)
                    .cmp(&coverage_mode_sort_rank(other.coverage_mode))
            })
            .then_with(|| self.base_catalog_digest.cmp(&other.base_catalog_digest))
            .then_with(|| {
                self.evidence_catalog_digest
                    .cmp(&other.evidence_catalog_digest)
            })
            .then_with(|| self.audience.cmp(&other.audience))
            .then_with(|| self.scope_digest.cmp(&other.scope_digest))
            .then_with(|| self.resolver_version.cmp(&other.resolver_version))
    }
}

impl PartialOrd for JoinBranchWitnessLookupKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Single observed witness lookup event recorded by [`crate::join_branch::JoinBranchWitnessStore`]
/// so sibling-branch caching discipline can be audited directly (`flyingrobots/ken#126`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinBranchWitnessLookupEvent {
    /// Exact branch- and demand-scoped key presented for lookup.
    pub key: JoinBranchWitnessLookupKey,
    /// Whether an exact entry existed under `key`.
    pub hit: bool,
    /// Origin label (`"store_lookup"`, `"regenerated"`, or `"supplied"`).
    pub source_label: &'static str,
}

/// Externally supplied witnesses presented to offline v2 join branch admission (zero
/// implicit source access; used to test baseline-only or missing-key witness refusal).
#[derive(Debug, Clone, Copy)]
pub struct SuppliedJoinBranchWitnesses<'a> {
    /// Candidate F05 left-relation `CoverageWitness`.
    pub left_witness: &'a CoverageWitness,
    /// Proof for `left_witness`.
    pub left_proof: &'a WitnessProof,
    /// Candidate aligned right-side match evidence (may be `Missing` or stale/incomplete).
    pub right_evidence: RightMatchEvidence<'a>,
}

/// Selects how branch coverage evidence is obtained prior to offline v2 join admission.
#[derive(Debug, Clone, Copy)]
pub enum JoinBranchCoverageSource<'a> {
    /// Regenerate fresh branch-scoped coverage (`produce_join_evidence`) over the
    /// branch-local [`crate::join_branch::JoinBranchProvider`] bound to both re-resolved
    /// operands under `branch:scenario:<scenario_digest>`.
    Regenerate {
        /// Requested right-side coverage mode (`FullRightRelation` or `KeyScopedMultiplicities`).
        desired_mode: JoinMatchCoverageMode,
        /// Issuer authority and signing credentials for the authorized evidence producer.
        producer_auth: &'a JoinEvidenceProducerAuth,
    },
    /// Present pre-existing witnesses directly to offline admission (`admit_join_checked`)
    /// without invoking the evidence producer.
    Supplied(SuppliedJoinBranchWitnesses<'a>),
}

/// Deterministic scan and execution counters tracked across join branch orchestration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JoinBranchExecutionCounts {
    /// Left operand scans executed by the evidence producer (`0` or `1`).
    pub evidence_left_scans: usize,
    /// Right operand scans executed by the evidence producer (`0` or `1`).
    pub evidence_right_scans: usize,
    /// Number of gated v2 join executions started (`0` on any refusal, `1` on admitted branch).
    pub branch_join_executions: usize,
    /// Left operand scans executed by the join operator (`0` on refusal, `1` on admitted branch).
    pub branch_left_exec_scans: usize,
    /// Right operand scans executed by the join operator (`0` on refusal or empty-left).
    pub branch_right_exec_scans: usize,
    /// Number of baseline Silver rows resolved for the left join operand.
    pub baseline_left_rows: usize,
    /// Number of baseline Silver rows resolved for the right join operand.
    pub baseline_right_rows: usize,
    /// Number of branch Silver rows resolved for the left join operand.
    pub branch_left_rows: usize,
    /// Number of branch Silver rows resolved for the right join operand.
    pub branch_right_rows: usize,
    /// Number of output rows emitted by the branch join execution.
    pub branch_output_rows: usize,
}

/// Grouped explicit resource bounds enforced across resolution, coverage production,
/// admission, and forward/anti join execution (`RFC-11` §J08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinBranchBudgets {
    /// Parley-vous history resolution bounds.
    pub scenario: ScenarioResolutionBudget,
    /// V03 join coverage and witness bounds.
    pub coverage: JoinCoverageBudget,
    /// V04 bounded forward join execution bounds.
    pub forward: ForwardJoinBudget,
    /// V05 bounded anti-join execution bounds.
    pub anti: AntiJoinBudget,
    /// Exact numeric decoding and arithmetic bounds.
    pub exact: ExactBudget,
}

impl JoinBranchBudgets {
    /// Conservative frozen defaults across all v2 join branch phases.
    pub const DEFAULT: Self = Self {
        scenario: ScenarioResolutionBudget::DEFAULT,
        coverage: JoinCoverageBudget::DEFAULT,
        forward: ForwardJoinBudget::DEFAULT,
        anti: AntiJoinBudget::DEFAULT,
        exact: ExactBudget {
            max_int_bits: 4_096,
            max_rational_bits: 4_096,
            max_ops: 1_000_000,
            max_retained_values: 100_000,
        },
    };
}

impl Default for JoinBranchBudgets {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Parley-vous history, overlay, schemas, and optional F08 source-history inputs for a
/// joined counterfactual branch (`V07`).
#[derive(Clone, Copy)]
pub struct JoinBranchParleyInputs<'a> {
    /// Authoritative source inventory pinning the complete multi-relation prefix set.
    pub inventory: &'a AuthoritativeInventory,
    /// Committed baseline Parley-vous cut manifest covering both join relations.
    pub manifest: &'a CutManifest,
    /// Validated `ken.assertion-overlay/v1` targeting one of the two join relations.
    pub overlay: &'a AssertionOverlay,
    /// Authorization/population scope label matching `overlay.scope_digest()`.
    pub authorization_scope: &'a str,
    /// Typed field schema decoding resolved left-operand `SilverRow`s.
    pub left_schema: &'a BranchRelationSchema,
    /// Typed field schema decoding resolved right-operand `SilverRow`s.
    pub right_schema: &'a BranchRelationSchema,
    /// Optional F08 per-role source-history inventory for `overlay.relation()`.
    pub targeted_source_history: Option<&'a SourceHistoryInventory>,
    /// Optional F08 per-role source-history inventory for the sibling join operand.
    pub sibling_source_history: Option<&'a SourceHistoryInventory>,
    /// Optional F08 `SourceRehearsal` operation admission token for the targeted relation.
    pub admission_token: Option<&'a OperationAdmissionToken>,
}

/// V2 query, catalog pair, authorization, trust snapshot, and explicit clock inputs
/// shared by baseline and counterfactual join orchestration (`V07`).
#[derive(Clone, Copy)]
pub struct JoinBranchPolicyInputs<'a> {
    /// Decoded `data-query-ir/v2` join plan (`executionProfile == "ken.exec/v2"`).
    pub ir: &'a QueryIrV2,
    /// Validated `(wesley-data-catalog/v2, ken.evidence-catalog/v1)` catalog pair.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// Deny-by-default relationship authorization policy.
    pub join_authorization: &'a JoinAuthorizationPolicy,
    /// Entitled audience grant, scope binding, disclosure policy, and relation allowlist.
    pub checked_authorization: &'a CheckedAuthorization,
    /// Pinned offline `ken.trust-snapshot/v1` governing authorities, keys, and horizons.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Lowercase 64-hex digest of the active admission policy snapshot.
    pub admission_policy_digest: &'a str,
    /// Explicit committed cut UTC timestamp bound onto both ordered subjects.
    pub cut_timestamp: UtcTimestamp,
    /// Deterministic resolution profile version string (e.g. `"ken.resolver/v1"`).
    pub resolver_version: &'a str,
    /// Explicit injected UTC timestamp used during offline admission.
    pub evaluation_time: UtcTimestamp,
    /// Explicit injected UTC timestamp used during pre-scan dispatch revalidation.
    pub dispatch_time: UtcTimestamp,
    /// Whether live revocation freshness was separately verified.
    pub live_revocation_verified: bool,
}

/// Request to execute and seal an observed v2 join baseline directly from an immutable
/// multi-relation Parley-vous cut (`RFC-11` §J07).
#[derive(Clone)]
pub struct ParleyJoinBaselineRequest<'a> {
    /// Authoritative source inventory pinning the complete multi-relation prefix set.
    pub inventory: &'a AuthoritativeInventory,
    /// Committed baseline Parley-vous cut manifest covering both join relations.
    pub manifest: &'a CutManifest,
    /// Typed field schema decoding resolved left-operand `SilverRow`s.
    pub left_schema: &'a BranchRelationSchema,
    /// Typed field schema decoding resolved right-operand `SilverRow`s.
    pub right_schema: &'a BranchRelationSchema,
    /// V2 query, catalog pair, authorization, trust snapshot, and explicit clock inputs.
    pub policy: JoinBranchPolicyInputs<'a>,
    /// Requested right-side coverage mode for baseline evidence production.
    pub desired_mode: JoinMatchCoverageMode,
    /// Issuer authority and signing credentials for the authorized evidence producer.
    pub producer_auth: &'a JoinEvidenceProducerAuth,
    /// Execution authorization scopes and cooperative cancellation token.
    pub exec_ctx: &'a ExecContext,
    /// Explicit resource bounds enforced across all phases.
    pub budgets: JoinBranchBudgets,
    /// Non-semantic invocation metadata attached to the emitted baseline receipt.
    pub metadata: ExecutionMetadata,
}

/// Complete request for gated v2 joined counterfactual branch re-admission and execution
/// over an immutable Parley-vous cut (`RFC-11` §J07; `V07`).
#[derive(Clone)]
pub struct ParleyJoinBranchRequest<'a> {
    /// Parley-vous history, overlay, schemas, and optional F08 source-history inputs.
    pub parley: JoinBranchParleyInputs<'a>,
    /// V2 query, catalog pair, authorization, trust snapshot, and explicit clock inputs.
    pub policy: JoinBranchPolicyInputs<'a>,
    /// Immutable verified observed baseline `ken.join-receipt/v1` receipt.
    pub baseline_receipt: &'a JoinReceipt,
    /// Selects fresh branch coverage regeneration vs externally supplied offline witnesses.
    pub coverage_source: JoinBranchCoverageSource<'a>,
    /// Execution authorization scopes and cooperative cancellation token.
    pub exec_ctx: &'a ExecContext,
    /// Explicit resource bounds enforced across all phases.
    pub budgets: JoinBranchBudgets,
    /// Non-semantic invocation metadata attached to the emitted hypothetical branch receipt.
    pub metadata: ExecutionMetadata,
}

/// Typed join execution output preserving either forward (`Inner`/`Left`) or `Anti`
/// result details.
#[derive(Debug, Clone, PartialEq)]
pub enum JoinBranchExecutionOutput {
    /// Completed bounded forward `Inner` or `Left` join result (`V04`).
    Forward(Box<ForwardJoinResult>),
    /// Completed bounded `Anti` join outcome (`V05`).
    Anti(Box<AntiJoinOutcome>),
}

/// Complete verified observed baseline produced from an immutable multi-relation
/// Parley-vous cut (`V07`).
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutedJoinBaseline {
    /// Immutable Parley-vous cut identity (`ken-cut-identity/v1`).
    pub base_cut_id: String,
    /// Canonical digest of the verified [`AuthoritativeInventory`].
    pub inventory_digest: String,
    /// Observed branch identity (`"branch:main"`).
    pub branch_id: String,
    /// Ordered observed left subject binding.
    pub left_subject: JoinSubjectBinding,
    /// Ordered observed right subject binding.
    pub right_subject: JoinSubjectBinding,
    /// Sorted distinct non-null demanded join keys `K` at baseline.
    pub demanded_keys: Vec<JoinKeyTuple>,
    /// Canonical `ken.join-key-demand/v1` digest of baseline `K`.
    pub demanded_keys_digest: String,
    /// Observed per-key right multiplicities recorded in the baseline match witness.
    pub key_multiplicities: Vec<JoinKeyMultiplicity>,
    /// Complete baseline evidence bundle produced for offline admission.
    pub produced_evidence: ProducedJoinEvidence,
    /// Admitted observed v2 join execution context.
    pub checked_context: CheckedJoinExecutionContext,
    /// Complete decoded baseline left Silver rows.
    pub left_rows: Vec<Row>,
    /// Complete decoded baseline right Silver rows.
    pub right_rows: Vec<Row>,
    /// Completed forward or anti join execution result at baseline.
    pub execution_output: JoinBranchExecutionOutput,
    /// Verified observed `ken.join-receipt/v1` baseline receipt.
    pub receipt: JoinReceipt,
    /// Canonical RFC 8785 JCS JSON bytes of `receipt` for immutability assertions.
    pub canonical_receipt_json: Vec<u8>,
    /// Full branch- and demand-scoped lookup key recorded for baseline coverage.
    pub witness_lookup_key: JoinBranchWitnessLookupKey,
}

/// Complete verified counterfactual joined scenario branch (`RFC-11` §J07; `V07`).
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutedJoinBranch {
    /// Always `true`: marks this execution as counterfactual, never observed testimony.
    pub is_counterfactual: bool,
    /// Scenario identifier from the applied `ken.assertion-overlay/v1`.
    pub scenario_id: String,
    /// Canonical `ken.scenario/v1` SHA-256 digest of this pinned scenario.
    pub scenario_digest: String,
    /// Canonical `ken.assertion-overlay/v1` digest of the applied overlay.
    pub overlay_digest: String,
    /// Distinct hypothetical branch identity (`"branch:scenario:<scenario_digest>"`).
    pub branch_id: String,
    /// Immutable baseline Parley-vous cut identity (unchanged; no observed cut minted).
    pub base_cut_id: String,
    /// Canonical digest of the verified [`AuthoritativeInventory`].
    pub inventory_digest: String,
    /// Ordered hypothetical left subject binding carrying `branch_id`.
    pub left_subject: JoinSubjectBinding,
    /// Ordered hypothetical right subject binding carrying `branch_id`.
    pub right_subject: JoinSubjectBinding,
    /// Immutable observed baseline receipt verified prior to branch execution.
    pub baseline_receipt: JoinReceipt,
    /// Lowercase 64-hex `receiptDigest` of `baseline_receipt`.
    pub baseline_receipt_digest: String,
    /// Verified hypothetical `ken.join-receipt/v1` receipt binding the branch.
    pub branch_receipt: JoinReceipt,
    /// Canonical RFC 8785 JCS JSON bytes of `branch_receipt`.
    pub canonical_branch_receipt_json: Vec<u8>,
    /// Independent comparison of baseline vs branch receipts (`ValuesDiffer` / `EqualValuesDistinctEvidence` / `Identical`).
    pub receipt_comparison: JoinReceiptComparison,
    /// Sorted distinct non-null demanded join keys `K` reconstructed at baseline.
    pub baseline_demanded_keys: Vec<JoinKeyTuple>,
    /// Sorted distinct non-null demanded join keys `K` rebuilt on the counterfactual branch.
    pub branch_demanded_keys: Vec<JoinKeyTuple>,
    /// Canonical `ken.join-key-demand/v1` digest of `branch_demanded_keys`.
    pub branch_demanded_keys_digest: String,
    /// Rebuilt per-key right multiplicities verified for the branch.
    pub branch_key_multiplicities: Vec<JoinKeyMultiplicity>,
    /// Canonical `ken.join-coverage-decision/v1` digest of the branch admission decision.
    pub coverage_decision_digest: String,
    /// Verified F05 left coverage witness digest for the branch.
    pub left_witness_digest: String,
    /// Verified `ken.join-match-witness/v1` digest for the branch.
    pub match_witness_digest: String,
    /// Exact branch- and demand-scoped lookup key used for this branch's witness lookup.
    pub witness_lookup_key: JoinBranchWitnessLookupKey,
    /// Per-fact Parley-vous branch resolution trace for `overlay.relation()`.
    pub targeted_resolution_trace: BranchResolutionTrace,
    /// Complete decoded baseline left Silver rows.
    pub baseline_left_rows: Vec<Row>,
    /// Complete decoded baseline right Silver rows.
    pub baseline_right_rows: Vec<Row>,
    /// Complete decoded branch left Silver rows.
    pub branch_left_rows: Vec<Row>,
    /// Complete decoded branch right Silver rows.
    pub branch_right_rows: Vec<Row>,
    /// Completed forward or anti join execution output on the branch.
    pub execution_output: JoinBranchExecutionOutput,
    /// Deterministic scan and execution counters across coverage and join execution.
    pub counts: JoinBranchExecutionCounts,
}

/// Typed refusal reasons for gated v2 joined counterfactual branch orchestration (`V07`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JoinBranchRefusalReason {
    /// Request did not target the opt-in `ken.exec/v2` profile.
    #[error("joined rehearsals require execution profile `ken.exec/v2`, found `{found}`")]
    UnsupportedProfile {
        /// Profile string presented on the query IR.
        found: String,
    },

    /// Baseline join receipt failed verification, was hypothetical, or disagreed with bindings.
    #[error("baseline join receipt verification failed: {detail}")]
    InvalidBaselineReceipt {
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Request, overlay, catalog, schema, or execution scope bindings disagreed.
    #[error("join branch scope binding mismatch on `{field}`: {detail}")]
    ScopeBindingMismatch {
        /// Mismatched binding field name.
        field: &'static str,
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Static V02 join relationship typecheck failed before scanning.
    #[error("static v2 join typecheck failed: {detail}")]
    StaticTypeCheckFailed {
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Underlying `ken-history` prefix completeness or target validation refused the scenario.
    #[error("scenario resolution refused: {0}")]
    ScenarioResolution(#[from] ScenarioRefusalReason),

    /// Offline v2 join admission returned `RequiresEvidence` for the rebuilt branch demand.
    #[error("branch coverage incomplete (`RequiresEvidence`, decision `{decision_digest}`)")]
    CoverageGap {
        /// Canonical `ken.join-coverage-decision/v1` digest.
        decision_digest: String,
        /// All coverage gaps reported by offline admission.
        gaps: Vec<JoinCoverageGapReason>,
        /// Demanded branch keys missing right-side match coverage (e.g. newly required buyer `B`).
        missing_demanded_keys: Vec<JoinKeyTuple>,
    },

    /// Offline v2 join admission returned `Rejected` (stale branch, tampered witness, policy denial).
    #[error("branch coverage rejected (decision `{decision_digest}`)")]
    CoverageRejected {
        /// Canonical `ken.join-coverage-decision/v1` digest.
        decision_digest: String,
        /// All rejection reasons reported by offline admission.
        rejections: Vec<JoinCoverageRejectionReason>,
        /// Any coverage gaps observed alongside the rejections.
        gaps: Vec<JoinCoverageGapReason>,
    },

    /// Pre-scan dispatch revalidation rejected execution.
    #[error("join dispatch rejected: {0}")]
    DispatchRejected(#[from] JoinDispatchError),
}

impl JoinBranchRefusalReason {
    /// Returns the stable machine-readable refusal code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedProfile { .. } => "UNSUPPORTED_PROFILE",
            Self::InvalidBaselineReceipt { .. } => "INVALID_BASELINE_RECEIPT",
            Self::ScopeBindingMismatch { .. } => "SCOPE_BINDING_MISMATCH",
            Self::StaticTypeCheckFailed { .. } => "STATIC_TYPECHECK_FAILED",
            Self::ScenarioResolution(inner) => inner.code(),
            Self::CoverageGap { .. } => "BRANCH_COVERAGE_GAP",
            Self::CoverageRejected { .. } => "BRANCH_COVERAGE_REJECTED",
            Self::DispatchRejected(_) => "DISPATCH_REJECTED",
        }
    }

    /// Formats a consumer-facing diagnostic obeying `policy` (`RFC-11` §J07, `RFC-13` §2.3).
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

/// Typed execution failure during joined branch orchestration (cancellation, schema or row
/// decoding failure, evidence production error, join execution error, or receipt error).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JoinBranchExecError {
    /// Cooperative cancellation stopped orchestration before completion.
    #[error("join branch execution cancelled")]
    Cancelled,
    /// Scenario or branch identity validation failed.
    #[error("invalid join branch identity: {detail}")]
    InvalidIdentity {
        /// Diagnostic detail.
        detail: String,
    },
    /// Declared [`BranchRelationSchema`] failed validation.
    #[error("invalid join branch schema: {detail}")]
    InvalidSchema {
        /// Diagnostic detail.
        detail: String,
    },
    /// Resolved `SilverRow` failed typed field decoding or canonical segment conversion.
    #[error("failed to decode `{relation}.{field_id}` on fact `{fact_id}`: {detail}")]
    RowDecode {
        /// Relation name.
        relation: String,
        /// Logical fact identifier.
        fact_id: String,
        /// Field identifier.
        field_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Baseline orchestration refused a prerequisite contract or coverage check.
    #[error("baseline join execution refused: {0}")]
    BaselineRefused(#[from] JoinBranchRefusalReason),
    /// Authorized evidence producer failed.
    #[error("join evidence production failed: {0}")]
    EvidenceProduction(#[from] JoinCoverageError),
    /// Bounded forward join execution failed.
    #[error("forward join execution failed: {0}")]
    ForwardJoin(#[from] ForwardJoinError),
    /// Bounded anti-join execution failed.
    #[error("anti-join execution failed: {0}")]
    AntiJoin(#[from] AntiJoinError),
    /// Canonical `ken.join-receipt/v1` emission or verification failed.
    #[error("join receipt error: {0}")]
    Receipt(#[from] JoinReceiptError),
}

impl JoinBranchExecError {
    /// Returns the stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidIdentity { .. } => "INVALID_IDENTITY",
            Self::InvalidSchema { .. } => "INVALID_SCHEMA",
            Self::RowDecode { .. } => "ROW_DECODE_ERROR",
            Self::BaselineRefused(r) => r.code(),
            Self::EvidenceProduction(_) => "EVIDENCE_PRODUCTION_ERROR",
            Self::ForwardJoin(_) => "FORWARD_JOIN_ERROR",
            Self::AntiJoin(_) => "ANTI_JOIN_ERROR",
            Self::Receipt(_) => "JOIN_RECEIPT_ERROR",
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

/// Scoped outcome of gated v2 joined counterfactual branch orchestration (`RFC-11` §J07; `V07`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum JoinBranchOutcome {
    /// Both operands resolved, branch coverage admitted, join executed, and hypothetical
    /// `ken.join-receipt/v1` sealed and verified.
    Executed(Box<ExecutedJoinBranch>),
    /// Required history prefix, source role, or branch right-side key coverage was missing;
    /// stopped before join execution (`counts.branch_join_executions == 0`).
    RequiresEvidence {
        /// Scoped refusal reason (carrying `missing_demanded_keys` on key coverage gaps).
        reason: JoinBranchRefusalReason,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
        /// Demanded keys `K` reconstructed at baseline (empty if stopped before resolution).
        baseline_demanded_keys: Vec<JoinKeyTuple>,
        /// Demanded keys `K` rebuilt for the counterfactual branch (empty if stopped before resolution).
        branch_demanded_keys: Vec<JoinKeyTuple>,
        /// Observed witness lookup key when resolution reached demand reconstruction.
        witness_lookup_key: Option<JoinBranchWitnessLookupKey>,
        /// Scan and execution counts recorded prior to stopping.
        counts: JoinBranchExecutionCounts,
    },
    /// Authority, contract bindings, baseline receipt, target validation, or stale branch
    /// witness failed closed (`counts.branch_join_executions == 0`).
    Rejected {
        /// Scoped refusal reason.
        reason: JoinBranchRefusalReason,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
        /// Demanded keys `K` reconstructed at baseline (empty if stopped before resolution).
        baseline_demanded_keys: Vec<JoinKeyTuple>,
        /// Demanded keys `K` rebuilt for the counterfactual branch (empty if stopped before resolution).
        branch_demanded_keys: Vec<JoinKeyTuple>,
        /// Observed witness lookup key when resolution reached demand reconstruction.
        witness_lookup_key: Option<JoinBranchWitnessLookupKey>,
        /// Scan and execution counts recorded prior to stopping.
        counts: JoinBranchExecutionCounts,
    },
    /// Cancellation, budget exhaustion, schema error, or runtime execution error withheld
    /// any complete or partial result.
    Failed {
        /// Typed execution failure.
        error: JoinBranchExecError,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
        /// Scan and execution counts recorded prior to stopping.
        counts: JoinBranchExecutionCounts,
    },
}

impl JoinBranchOutcome {
    /// Returns the RFC 10 [`CoverageDecisionStatus`] corresponding to this outcome.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Executed(_) => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } | Self::Failed { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Borrows [`ExecutedJoinBranch`] iff the branch verified and executed cleanly.
    #[must_use]
    pub fn as_executed(&self) -> Option<&ExecutedJoinBranch> {
        match self {
            Self::Executed(b) => Some(b.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } | Self::Failed { .. } => None,
        }
    }

    /// Returns the deterministic scan and execution counters recorded for this outcome.
    #[must_use]
    pub const fn counts(&self) -> JoinBranchExecutionCounts {
        match self {
            Self::Executed(b) => b.counts,
            Self::RequiresEvidence { counts, .. }
            | Self::Rejected { counts, .. }
            | Self::Failed { counts, .. } => *counts,
        }
    }

    /// Formats a consumer-facing diagnostic obeying `disclosure_policy`.
    #[must_use]
    pub fn consumer_diagnostic(&self) -> ConsumerDiagnostic {
        match self {
            Self::Executed(b) => {
                ConsumerDiagnostic::internal("EXECUTED", b.branch_receipt.receipt_digest.clone())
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
