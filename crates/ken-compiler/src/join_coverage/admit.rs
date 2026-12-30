//! Pure offline v2 join coverage admission gate (`RFC-11` §J04, `V03`).
//!
//! Performs **zero implicit source access**: accepts no provider adapter,
//! independently reconstructs `K` from the verified complete left bag `L`,
//! verifies all witness bindings and issuer credentials against the pinned
//! [`TrustSnapshot`], enforces `Rejected`-over-`RequiresEvidence` precedence,
//! rejects forward `MANY_TO_ONE` cardinality violations and same-timestamp cut
//! mismatches, and mints a private, unforgeable [`CheckedJoinExecutionContext`]
//! only when every join obligation is established.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_catalog::{CheckedCatalogPair, RelationshipCardinality};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};
use serde_json::json;

use crate::admit::{
    AccessDenialKind, AudienceGrant, CheckedAuthorization, ConsumerDiagnostic,
    DiagnosticDisclosurePolicy, ObligationStatus,
};
use crate::containment::{SegmentRow, canonical_segment_rows_digest_hex};
use crate::evidence::subject::validate_digest_hex;
use crate::evidence::{
    CompletenessKind, CoverageDecisionStatus, CoverageWitness, EvidenceSubject, ObservationKind,
    PopulationDomain,
};
use crate::ir::Layer;
use crate::ir_v2::{JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinSide, QueryIrV2};
use crate::join_coverage::demand::{
    ReconstructedLeftDemand, reconstruct_left_key_demand_with_digest,
};
use crate::join_coverage::error::{
    JoinCoverageError, JoinCoverageGapReason, JoinCoverageRejectionReason,
};
use crate::join_coverage::record::{
    JOIN_CHECKED_CONTEXT_DOMAIN, JOIN_DECISION_DOMAIN, JoinCoverageBudget, JoinKeyDomainBinding,
    JoinKeyTuple, JoinMatchCoverageMode, JoinMatchWitness, JoinSubjectBinding,
    compute_local_predicates_digest, join_match_witness_digest_hex, validate_join_match_witness,
    validate_subject_binding,
};
use crate::join_coverage::verifier::{
    JoinMatchWitnessProof, JoinWitnessVerifier, verify_match_witness_authority,
};
use crate::join_typecheck::{
    JoinAuthorizationPolicy, JoinObligationKind, JoinTypeCheckContext, TypedJoinPlan,
    typecheck_query_ir_v2,
};
use crate::trust::{
    CheckedWitness, EvidenceVerifier, ExpectedWitnessBinding, PinnedCatalogPair, ScopeBinding,
    TrustSnapshot, UtcTimestamp, ValidityWindow, VerificationRequest, WindowStatus, WitnessProof,
    WitnessVerificationOutcome, trust_snapshot_digest_hex, validate_trust_snapshot,
    verify_coverage_witness,
};

/// Canonical analytical observations required to produce, admit, and dispatch
/// a checked `data-query-ir/v2` Silver equijoin (`RFC-11` §J04, `ADR-0001`).
///
/// Checked join evidence exposes filtered left row values and verified right-side
/// key multiplicities, so callers must hold both [`ObservationKind::Values`] and
/// [`ObservationKind::RowMultiplicity`].
pub const REQUIRED_JOIN_OBSERVATIONS: [ObservationKind; 2] =
    [ObservationKind::Values, ObservationKind::RowMultiplicity];

/// Verified complete left-side input evidence presented to offline v2 join admission.
#[derive(Debug, Clone, Copy)]
pub struct LeftInputEvidence<'a> {
    /// F05 `ken.coverage-witness/v1` establishing complete left Silver relation coverage.
    pub witness: &'a CoverageWitness,
    /// Cryptographic attestation or local reconstruction proof for `witness`.
    pub proof: &'a WitnessProof,
    /// Complete left Silver rows whose canonical content digest must match `witness`.
    pub rows: &'a [SegmentRow],
}

/// Candidate right-side aligned match coverage evidence presented to offline v2 join admission.
#[derive(Debug, Clone, Copy)]
pub enum RightMatchEvidence<'a> {
    /// No match witness was supplied (blocks execution with `RequiresEvidence`).
    Missing,
    /// Authenticated `ken.join-match-witness/v1` plus optional F05 full-right coverage proof.
    Witnessed {
        /// Candidate join match witness.
        witness: &'a JoinMatchWitness,
        /// Cryptographic attestation or local reconstruction proof for `witness`.
        proof: &'a JoinMatchWitnessProof,
        /// Required when `witness.coverage_mode == FullRightRelation`: F05 full-relation
        /// coverage witness and proof for the right Silver relation.
        full_right_coverage: Option<(&'a CoverageWitness, &'a WitnessProof)>,
    },
}

/// Pure offline admission request for a `data-query-ir/v2` bounded Silver equijoin (`V03`).
///
/// Contains **no provider adapter**: zero implicit source access occurs on the admission path.
#[derive(Debug, Clone, Copy)]
pub struct CheckedJoinAdmissionRequest<'a> {
    /// Decoded `data-query-ir/v2` plan.
    pub ir: &'a QueryIrV2,
    /// Validated `(wesley-data-catalog/v2, ken.evidence-catalog/v1)` catalog pair.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// Ordered left subject binding (relation, provider, namespace, cut, timestamp, resolver, branch).
    pub left_subject: &'a JoinSubjectBinding,
    /// Ordered right subject binding (relation, provider, namespace, cut, timestamp, resolver, branch).
    pub right_subject: &'a JoinSubjectBinding,
    /// Deny-by-default relationship authorization policy.
    pub join_authorization: &'a JoinAuthorizationPolicy,
    /// Audience grant, scope binding, authorized relation allowlist, and disclosure policy.
    pub checked_authorization: &'a CheckedAuthorization,
    /// Pinned offline `ken.trust-snapshot/v1` governing authorities, keys, revocations, and horizons.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Lowercase 64-hex digest of the active admission policy snapshot.
    pub admission_policy_digest: &'a str,
    /// Explicit injected UTC evaluation timestamp (zero ambient clock reads).
    pub evaluation_time: UtcTimestamp,
    /// Whether live revocation freshness was separately confirmed.
    pub live_revocation_verified: bool,
    /// Verified complete left-side input evidence (`None` => `RequiresEvidence`).
    pub left_evidence: Option<LeftInputEvidence<'a>>,
    /// Aligned right-side match evidence (`RightMatchEvidence::Missing` => `RequiresEvidence`).
    pub right_evidence: RightMatchEvidence<'a>,
    /// Enforced join coverage resource budget (`max_distinct_keys`, `max_witness_bytes`, scan caps).
    pub budget: JoinCoverageBudget,
}

/// Discharged join coverage obligation bound into [`CheckedJoinExecutionContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinEstablishedObligation {
    /// Exact obligation identifier from [`TypedJoinPlan`].
    pub obligation_id: String,
    /// Kind of join coverage obligation (`LeftPopulationCoverage` or `AlignedMatchCoverage`).
    pub kind: JoinObligationKind,
    /// Silver relation covered by this obligation.
    pub relation: String,
    /// Admission status (always [`ObligationStatus::Established`] on an admitted context).
    pub status: ObligationStatus,
    /// Machine-readable reason code (e.g. `"OK_LEFT_COMPLETE"`, `"OK_ALIGNED_MATCH"`).
    pub reason_code: String,
    /// Canonical sorted accepted witness digests discharging this obligation.
    pub accepted_witness_digests: Vec<String>,
}

/// Private, unforgeable proof token authorizing checked dispatch of one exact `data-query-ir/v2`
/// bounded Silver equijoin (`RFC-11` §J04, `V03`).
///
/// Every field is private, no public constructor or `Deserialize` implementation exists,
/// and no upgrade from legacy v1 [`crate::ObligationEvidence`] or [`crate::AdmittedPlan`]
/// is permitted.
///
/// Attempting to construct a `CheckedJoinExecutionContext` outside `ken_compiler::join_coverage::admit`
/// fails to compile:
///
/// ```compile_fail
/// use ken_compiler::join_coverage::CheckedJoinExecutionContext;
///
/// let _forged: CheckedJoinExecutionContext = CheckedJoinExecutionContext {
///     binding_digest: String::new(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct CheckedJoinExecutionContext {
    binding_digest: String,
    typed_plan: TypedJoinPlan,
    left_subject: JoinSubjectBinding,
    right_subject: JoinSubjectBinding,
    catalog_pair: PinnedCatalogPair,
    audience: String,
    population_scope: String,
    scope_digest: String,
    authorized_relations: BTreeSet<String>,
    required_observations: BTreeSet<ObservationKind>,
    permitted_observations: BTreeSet<ObservationKind>,
    left_predicates_digest: String,
    right_predicates_digest: String,
    key_domains: Vec<JoinKeyDomainBinding>,
    demanded_keys: Vec<JoinKeyTuple>,
    demanded_keys_digest: String,
    key_multiplicities: BTreeMap<JoinKeyTuple, u64>,
    coverage_mode: JoinMatchCoverageMode,
    left_filtered_row_count: u64,
    left_witness_digest: String,
    match_witness_digest: String,
    decision_digest: String,
    trust_snapshot_digest: String,
    admission_policy_digest: String,
    admitted_at: UtcTimestamp,
    validity_window: ValidityWindow,
    disclosure_policy: DiagnosticDisclosurePolicy,
    obligations: Vec<JoinEstablishedObligation>,
}

impl CheckedJoinExecutionContext {
    /// Canonical lowercase 64-hex `ken.join-checked-context/v1` commitment binding all fields.
    #[must_use]
    pub fn binding_digest(&self) -> &str {
        &self.binding_digest
    }

    /// Canonical `data-query-ir/v2` SHA-256 hex digest of the admitted join plan.
    #[must_use]
    pub fn query_ir_digest(&self) -> &str {
        self.typed_plan.query_ir_digest()
    }

    /// Statically verified `V02` join plan with discharged obligations.
    #[must_use]
    pub const fn typed_plan(&self) -> &TypedJoinPlan {
        &self.typed_plan
    }

    /// Ordered left subject binding verified at admission.
    #[must_use]
    pub const fn left_subject(&self) -> &JoinSubjectBinding {
        &self.left_subject
    }

    /// Ordered right subject binding verified at admission.
    #[must_use]
    pub const fn right_subject(&self) -> &JoinSubjectBinding {
        &self.right_subject
    }

    /// Pinned base + companion catalog digest pair bound at admission.
    #[must_use]
    pub const fn catalog_pair(&self) -> &PinnedCatalogPair {
        &self.catalog_pair
    }

    /// Entitled target audience bound at admission.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Population scope descriptor hashed into `scope_digest`.
    #[must_use]
    pub fn population_scope(&self) -> &str {
        &self.population_scope
    }

    /// Canonical lowercase 64-hex `ken.evidence-scope/v1` digest.
    #[must_use]
    pub fn scope_digest(&self) -> &str {
        &self.scope_digest
    }

    /// Authorized Silver relations bound at admission.
    #[must_use]
    pub const fn authorized_relations(&self) -> &BTreeSet<String> {
        &self.authorized_relations
    }

    /// Required observations enforced for this admitted join context.
    #[must_use]
    pub const fn required_observations(&self) -> &BTreeSet<ObservationKind> {
        &self.required_observations
    }

    /// Permitted observations bound at admission.
    #[must_use]
    pub const fn permitted_observations(&self) -> &BTreeSet<ObservationKind> {
        &self.permitted_observations
    }

    /// Canonical digest of left local filter predicates.
    #[must_use]
    pub fn left_predicates_digest(&self) -> &str {
        &self.left_predicates_digest
    }

    /// Canonical digest of right local filter predicates.
    #[must_use]
    pub fn right_predicates_digest(&self) -> &str {
        &self.right_predicates_digest
    }

    /// Ordered key-field and identity-domain bindings verified at admission.
    #[must_use]
    pub fn key_domains(&self) -> &[JoinKeyDomainBinding] {
        &self.key_domains
    }

    /// Canonical sorted distinct non-null demanded join keys `K` reconstructed from `L`.
    #[must_use]
    pub fn demanded_keys(&self) -> &[JoinKeyTuple] {
        &self.demanded_keys
    }

    /// Canonical `ken.join-key-demand/v1` digest of `K`.
    #[must_use]
    pub fn demanded_keys_digest(&self) -> &str {
        &self.demanded_keys_digest
    }

    /// Verified right-side multiplicity for `key` (including `Some(0)` for established absence).
    #[must_use]
    pub fn key_multiplicity(&self, key: &JoinKeyTuple) -> Option<u64> {
        self.key_multiplicities.get(key).copied()
    }

    /// Complete verified per-key multiplicity map for `K`.
    #[must_use]
    pub const fn key_multiplicities(&self) -> &BTreeMap<JoinKeyTuple, u64> {
        &self.key_multiplicities
    }

    /// Coverage mode that discharged the right-side match obligation.
    #[must_use]
    pub const fn coverage_mode(&self) -> JoinMatchCoverageMode {
        self.coverage_mode
    }

    /// Verified count of rows in the complete filtered left population `L`.
    #[must_use]
    pub const fn left_filtered_row_count(&self) -> u64 {
        self.left_filtered_row_count
    }

    /// Canonical digest of the verified left F05 `CoverageWitness`.
    #[must_use]
    pub fn left_witness_digest(&self) -> &str {
        &self.left_witness_digest
    }

    /// Canonical digest of the verified `ken.join-match-witness/v1`.
    #[must_use]
    pub fn match_witness_digest(&self) -> &str {
        &self.match_witness_digest
    }

    /// Canonical `ken.join-coverage-decision/v1` digest.
    #[must_use]
    pub fn decision_digest(&self) -> &str {
        &self.decision_digest
    }

    /// Canonical digest of the pinned `ken.trust-snapshot/v1`.
    #[must_use]
    pub fn trust_snapshot_digest(&self) -> &str {
        &self.trust_snapshot_digest
    }

    /// Canonical digest of the admission policy snapshot.
    #[must_use]
    pub fn admission_policy_digest(&self) -> &str {
        &self.admission_policy_digest
    }

    /// Explicit UTC timestamp when admission succeeded.
    #[must_use]
    pub const fn admitted_at(&self) -> UtcTimestamp {
        self.admitted_at
    }

    /// Effective half-open UTC validity window `[valid_from, valid_until)`.
    #[must_use]
    pub const fn validity_window(&self) -> ValidityWindow {
        self.validity_window
    }

    /// Disclosure policy governing consumer diagnostics.
    #[must_use]
    pub const fn disclosure_policy(&self) -> DiagnosticDisclosurePolicy {
        self.disclosure_policy
    }

    /// Discharged join coverage obligations (all [`ObligationStatus::Established`]).
    #[must_use]
    pub fn obligations(&self) -> &[JoinEstablishedObligation] {
        &self.obligations
    }
}

/// Outcome of pure offline v2 join coverage admission (`RFC-11` §J04, `V03`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum CheckedJoinAdmissionOutcome {
    /// All static, authorization, left-completeness, and aligned right-match obligations established.
    Admitted(Box<CheckedJoinExecutionContext>),
    /// Refused before execution because required coverage, witness proof, key coverage, or freshness is missing.
    RequiresEvidence {
        /// Ordered non-empty list of coverage gap reasons.
        reasons: Vec<JoinCoverageGapReason>,
        /// Canonical `ken.join-coverage-decision/v1` digest.
        decision_digest: String,
        /// Disclosure policy governing consumer-facing diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
    /// Refused before execution due to static failure, misalignment, cardinality violation, replay, or budget exceedance.
    Rejected {
        /// Ordered non-empty list of rejection reasons.
        reasons: Vec<JoinCoverageRejectionReason>,
        /// Canonical `ken.join-coverage-decision/v1` digest.
        decision_digest: String,
        /// Disclosure policy governing consumer-facing diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
}

impl CheckedJoinAdmissionOutcome {
    /// Returns the RFC 10 [`CoverageDecisionStatus`] verdict.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Admitted(_) => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Borrows the private [`CheckedJoinExecutionContext`] iff admission succeeded.
    #[must_use]
    pub fn as_admitted(&self) -> Option<&CheckedJoinExecutionContext> {
        match self {
            Self::Admitted(ctx) => Some(ctx.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } => None,
        }
    }

    /// Formats a consumer-facing diagnostic obeying [`DiagnosticDisclosurePolicy`].
    #[must_use]
    pub fn consumer_diagnostic(&self) -> ConsumerDiagnostic {
        match self {
            Self::Admitted(ctx) => {
                ConsumerDiagnostic::internal("ADMITTED", ctx.decision_digest().to_owned())
            }
            Self::RequiresEvidence {
                reasons,
                disclosure_policy,
                ..
            } => match disclosure_policy {
                DiagnosticDisclosurePolicy::RedactedGeneric => {
                    ConsumerDiagnostic::redacted_unavailable()
                }
                DiagnosticDisclosurePolicy::FullInternal => {
                    let codes: Vec<&str> = reasons
                        .iter()
                        .map(JoinCoverageGapReason::reason_code)
                        .collect();
                    ConsumerDiagnostic::internal("REQUIRES_EVIDENCE", codes.join(", "))
                }
            },
            Self::Rejected {
                reasons,
                disclosure_policy,
                ..
            } => match disclosure_policy {
                DiagnosticDisclosurePolicy::RedactedGeneric => {
                    ConsumerDiagnostic::redacted_unavailable()
                }
                DiagnosticDisclosurePolicy::FullInternal => {
                    let codes: Vec<&str> = reasons
                        .iter()
                        .map(JoinCoverageRejectionReason::reason_code)
                        .collect();
                    ConsumerDiagnostic::internal("REJECTED", codes.join(", "))
                }
            },
        }
    }
}

/// Runs `f` **only** when `outcome` is [`CheckedJoinAdmissionOutcome::Admitted`].
#[must_use]
pub fn run_if_join_checked_admitted<T>(
    outcome: &CheckedJoinAdmissionOutcome,
    f: impl FnOnce(&CheckedJoinExecutionContext) -> T,
) -> Option<T> {
    match outcome {
        CheckedJoinAdmissionOutcome::Admitted(ctx) => Some(f(ctx.as_ref())),
        CheckedJoinAdmissionOutcome::RequiresEvidence { .. }
        | CheckedJoinAdmissionOutcome::Rejected { .. } => None,
    }
}

struct PreparedAdmission {
    typed_plan: TypedJoinPlan,
    catalog_pair: PinnedCatalogPair,
    scope_binding: ScopeBinding,
    numeric_profile_digest: String,
    validated_snapshot: TrustSnapshot,
    trust_snapshot_digest: String,
    left_predicates_digest: String,
    right_predicates_digest: String,
    key_domains: Vec<JoinKeyDomainBinding>,
    left_obligation_id: String,
    match_obligation_id: String,
}

/// Pure offline v2 join admission gate verifying static typing, authorization, complete left
/// population `L`, independently reconstructed demanded key set `K`, and aligned right-side
/// match coverage (full, key-scoped, or empty-left shortcut) with **zero provider access** (`V03`).
pub fn admit_join_checked(
    request: &CheckedJoinAdmissionRequest<'_>,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
) -> CheckedJoinAdmissionOutcome {
    let policy = request.checked_authorization.disclosure_policy;
    let prep = match prepare_admission(request) {
        Ok(p) => p,
        Err(rejections) => return build_rejected(&rejections, "static", policy),
    };

    let mut rejections = Vec::new();
    let mut gaps = Vec::new();

    // 1. Verify complete left input coverage and independently reconstruct L and K.
    let left_verified = verify_left_input(
        request,
        &prep,
        evidence_verifier,
        &mut rejections,
        &mut gaps,
    );

    // 2. Verify aligned right match witness against independently reconstructed L and K.
    let right_verified = verify_right_match(
        request,
        &prep,
        left_verified.as_ref(),
        evidence_verifier,
        match_verifier,
        &mut rejections,
        &mut gaps,
    );

    if !rejections.is_empty() {
        return build_rejected(&rejections, prep.typed_plan.query_ir_digest(), policy);
    }
    if !gaps.is_empty() {
        return build_requires_evidence(&gaps, prep.typed_plan.query_ir_digest(), policy);
    }

    let (Some(left_ok), Some(right_ok)) = (left_verified, right_verified) else {
        gaps.push(JoinCoverageGapReason::MissingMatchWitness);
        return build_requires_evidence(&gaps, prep.typed_plan.query_ir_digest(), policy);
    };

    finalize_admitted(request, prep, left_ok, right_ok, policy)
}

fn prepare_admission(
    request: &CheckedJoinAdmissionRequest<'_>,
) -> Result<PreparedAdmission, Vec<JoinCoverageRejectionReason>> {
    let mut rejections = Vec::new();
    let scope_binding = check_admission_authorization(request, &mut rejections);
    check_admission_subjects_and_policy(request, &mut rejections);
    let typed_plan = check_admission_static_plan(request, &mut rejections);
    let validated_snapshot =
        match validate_trust_snapshot(request.trust_snapshot, &request.budget.evidence_limits) {
            Ok(s) => Some(s),
            Err(err) => {
                rejections.push(JoinCoverageRejectionReason::MalformedInput {
                    detail: err.to_string(),
                });
                None
            }
        };

    if !rejections.is_empty() {
        return Err(rejections);
    }

    let (Some(typed_plan), Some(scope_binding), Some(validated_snapshot)) =
        (typed_plan, scope_binding, validated_snapshot)
    else {
        return Err(vec![JoinCoverageRejectionReason::MalformedInput {
            detail: "admission preconditions failed".to_owned(),
        }]);
    };

    build_prepared_admission(request, typed_plan, scope_binding, validated_snapshot)
}

fn check_admission_authorization(
    request: &CheckedJoinAdmissionRequest<'_>,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) -> Option<ScopeBinding> {
    if request.checked_authorization.grant != AudienceGrant::Entitled {
        rejections.push(JoinCoverageRejectionReason::AccessDenied {
            reason: AccessDenialKind::AudienceNotEntitled,
            detail: format!(
                "audience {:?} is not entitled",
                request.checked_authorization.audience
            ),
        });
    }
    for obs in REQUIRED_JOIN_OBSERVATIONS {
        if !request
            .checked_authorization
            .permitted_observations
            .contains(&obs)
        {
            rejections.push(JoinCoverageRejectionReason::AccessDenied {
                reason: AccessDenialKind::ObservationNotPermitted,
                detail: format!(
                    "required join observation {obs:?} is not permitted for audience {:?}",
                    request.checked_authorization.audience
                ),
            });
        }
    }
    match request.checked_authorization.scope_binding() {
        Ok(b) => Some(b),
        Err(err) => {
            rejections.push(JoinCoverageRejectionReason::AccessDenied {
                reason: AccessDenialKind::ScopeBindingMismatch,
                detail: err.to_string(),
            });
            None
        }
    }
}

fn check_admission_subjects_and_policy(
    request: &CheckedJoinAdmissionRequest<'_>,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) {
    if let Err(err) = validate_subject_binding(
        request.left_subject,
        "admission.leftSubject",
        &request.budget.evidence_limits,
    ) {
        rejections.push(JoinCoverageRejectionReason::MalformedInput {
            detail: err.to_string(),
        });
    }
    if let Err(err) = validate_subject_binding(
        request.right_subject,
        "admission.rightSubject",
        &request.budget.evidence_limits,
    ) {
        rejections.push(JoinCoverageRejectionReason::MalformedInput {
            detail: err.to_string(),
        });
    }
    if request.left_subject.native_cut_digest != request.right_subject.native_cut_digest {
        rejections.push(JoinCoverageRejectionReason::MisalignedCut {
            left_cut: request.left_subject.native_cut_digest.clone(),
            right_cut: request.right_subject.native_cut_digest.clone(),
            same_timestamp: request.left_subject.cut_timestamp
                == request.right_subject.cut_timestamp,
        });
    }
    if request.left_subject.branch_id != request.right_subject.branch_id {
        rejections.push(JoinCoverageRejectionReason::OrderedSubjectMismatch {
            side: JoinSide::Right,
            field: "branchId",
            expected: request.left_subject.branch_id.clone(),
            observed: request.right_subject.branch_id.clone(),
        });
    }
    if validate_digest_hex(request.admission_policy_digest, "admissionPolicyDigest").is_err() {
        rejections.push(JoinCoverageRejectionReason::MalformedInput {
            detail: "admissionPolicyDigest must be lowercase 64-hex".to_owned(),
        });
    }
}

fn check_admission_static_plan(
    request: &CheckedJoinAdmissionRequest<'_>,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) -> Option<TypedJoinPlan> {
    let left_v2 = request.left_subject.to_join_input_subject();
    let right_v2 = request.right_subject.to_join_input_subject();
    let tc_ctx = JoinTypeCheckContext::new(
        request.catalog_pair,
        &left_v2,
        &right_v2,
        request.join_authorization,
    );
    let plan = match typecheck_query_ir_v2(request.ir, &tc_ctx) {
        Ok(p) => p,
        Err(err) => {
            rejections.push(JoinCoverageRejectionReason::StaticTypeCheckFailed {
                detail: err.to_string(),
            });
            return None;
        }
    };

    if request.left_subject.relation != plan.left_relation() {
        rejections.push(JoinCoverageRejectionReason::OrderedSubjectMismatch {
            side: JoinSide::Left,
            field: "relation",
            expected: plan.left_relation().to_owned(),
            observed: request.left_subject.relation.clone(),
        });
    }
    if request.right_subject.relation != plan.right_relation() {
        rejections.push(JoinCoverageRejectionReason::OrderedSubjectMismatch {
            side: JoinSide::Right,
            field: "relation",
            expected: plan.right_relation().to_owned(),
            observed: request.right_subject.relation.clone(),
        });
    }
    if !request
        .checked_authorization
        .authorized_relations
        .contains(plan.left_relation())
    {
        rejections.push(JoinCoverageRejectionReason::AccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: format!("left relation {:?} is not authorized", plan.left_relation()),
        });
    }
    if !request
        .checked_authorization
        .authorized_relations
        .contains(plan.right_relation())
    {
        rejections.push(JoinCoverageRejectionReason::AccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: format!(
                "right relation {:?} is not authorized",
                plan.right_relation()
            ),
        });
    }
    Some(plan)
}

fn build_prepared_admission(
    request: &CheckedJoinAdmissionRequest<'_>,
    typed_plan: TypedJoinPlan,
    scope_binding: ScopeBinding,
    validated_snapshot: TrustSnapshot,
) -> Result<PreparedAdmission, Vec<JoinCoverageRejectionReason>> {
    let malformed = |detail: String| vec![JoinCoverageRejectionReason::MalformedInput { detail }];
    let trust_snapshot_digest =
        trust_snapshot_digest_hex(&validated_snapshot).map_err(|e| malformed(e.to_string()))?;
    let catalog_pair = PinnedCatalogPair::new(
        request.catalog_pair.base_digest(),
        request.catalog_pair.companion_digest(),
    )
    .map_err(|e| malformed(e.to_string()))?;

    let profile = match request.ir.numeric_profile.as_str() {
        EXACT_PROFILE_ID => NumericProfile::ExactV1,
        KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
        other => return Err(malformed(format!("unsupported numeric profile {other:?}"))),
    };
    let numeric_profile_digest =
        profile_digest_hex(profile).map_err(|e| malformed(e.to_string()))?;

    let join = request.ir.join_node();
    let left_predicates_digest = compute_local_predicates_digest(
        typed_plan.left_relation(),
        &join.left.local_filters(),
        &request.ir.parameters,
    )
    .map_err(|e| malformed(e.to_string()))?;
    let right_predicates_digest = compute_local_predicates_digest(
        typed_plan.right_relation(),
        &join.right.local_filters(),
        &request.ir.parameters,
    )
    .map_err(|e| malformed(e.to_string()))?;

    let key_domains: Vec<JoinKeyDomainBinding> = typed_plan
        .resolved_key_pairs()
        .iter()
        .map(JoinKeyDomainBinding::from)
        .collect();

    let left_obligation_id = typed_plan
        .pending_obligations()
        .iter()
        .find(|o| *o.kind() == JoinObligationKind::LeftPopulationCoverage)
        .map_or_else(|| "join.coverage.left".to_owned(), |o| o.id().to_owned());
    let match_obligation_id = typed_plan
        .pending_obligations()
        .iter()
        .find(|o| *o.kind() == JoinObligationKind::AlignedMatchCoverage)
        .map_or_else(|| "join.coverage.match".to_owned(), |o| o.id().to_owned());

    Ok(PreparedAdmission {
        typed_plan,
        catalog_pair,
        scope_binding,
        numeric_profile_digest,
        validated_snapshot,
        trust_snapshot_digest,
        left_predicates_digest,
        right_predicates_digest,
        key_domains,
        left_obligation_id,
        match_obligation_id,
    })
}

struct VerifiedLeftArtifacts {
    checked_witness: CheckedWitness,
    demand: ReconstructedLeftDemand,
}

fn verify_left_input(
    request: &CheckedJoinAdmissionRequest<'_>,
    prep: &PreparedAdmission,
    evidence_verifier: &dyn EvidenceVerifier,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
    gaps: &mut Vec<JoinCoverageGapReason>,
) -> Option<VerifiedLeftArtifacts> {
    let Some(left_ev) = request.left_evidence else {
        gaps.push(JoinCoverageGapReason::MissingLeftWitness);
        return None;
    };
    if left_ev.rows.len() > request.budget.max_left_rows {
        rejections.push(JoinCoverageRejectionReason::LimitExceeded {
            limit: "maxLeftRows",
            observed: left_ev.rows.len(),
            max: request.budget.max_left_rows,
        });
        return None;
    }
    let (left_raw_content_digest, _) = match canonical_segment_rows_digest_hex(left_ev.rows) {
        Ok(pair) => pair,
        Err(err) => {
            rejections.push(JoinCoverageRejectionReason::MalformedInput {
                detail: err.to_string(),
            });
            return None;
        }
    };

    // Always verify the left CoverageWitness even when left_ev.rows has withheld key/filter
    // columns so Rejected (forged/revoked/tampered witness) prevails over RequiresEvidence.
    let expected_binding = build_relation_expected_binding(
        request.left_subject,
        prep,
        &request.ir.numeric_profile,
        prep.typed_plan.left_relation(),
        &left_ev.witness.authority_ref.verifier_profile_id,
        &request.checked_authorization.audience,
        &left_raw_content_digest,
    );
    let ver_req = VerificationRequest {
        witness: left_ev.witness,
        expected: &expected_binding,
        proof: left_ev.proof,
        trust_snapshot: &prep.validated_snapshot,
        evaluation_time: request.evaluation_time,
        live_revocation_verified: request.live_revocation_verified,
        limits: &request.budget.evidence_limits,
    };

    let checked_witness = match verify_coverage_witness(&ver_req, evidence_verifier) {
        WitnessVerificationOutcome::Established(checked) => {
            if checked.covered_content_digests() == [left_raw_content_digest.as_str()] {
                Some(*checked)
            } else {
                rejections.push(JoinCoverageRejectionReason::LeftContentDigestMismatch {
                    expected: checked.covered_content_digests().join(","),
                    observed: left_raw_content_digest.clone(),
                });
                None
            }
        }
        WitnessVerificationOutcome::RequiresEvidence { reasons } => {
            gaps.push(JoinCoverageGapReason::LeftWitnessRequiresEvidence { reasons });
            None
        }
        WitnessVerificationOutcome::Rejected { reasons } => {
            rejections.push(JoinCoverageRejectionReason::LeftWitnessRejected { reasons });
            None
        }
    };

    let demand = reconstruct_left_demand_or_record(
        request,
        prep,
        left_ev.rows,
        left_raw_content_digest,
        rejections,
        gaps,
    );

    Some(VerifiedLeftArtifacts {
        checked_witness: checked_witness?,
        demand: demand?,
    })
}

fn reconstruct_left_demand_or_record(
    request: &CheckedJoinAdmissionRequest<'_>,
    prep: &PreparedAdmission,
    rows: &[SegmentRow],
    left_raw_content_digest: String,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
    gaps: &mut Vec<JoinCoverageGapReason>,
) -> Option<ReconstructedLeftDemand> {
    match reconstruct_left_key_demand_with_digest(
        request.ir,
        &prep.typed_plan,
        rows,
        left_raw_content_digest,
        &request.budget,
    ) {
        Ok(d) => Some(d),
        Err(JoinCoverageError::LimitExceeded {
            limit,
            observed,
            max,
            ..
        }) => {
            rejections.push(JoinCoverageRejectionReason::LimitExceeded {
                limit,
                observed,
                max,
            });
            None
        }
        Err(JoinCoverageError::WithheldKeyField {
            relation,
            field_id,
            row_index,
        }) => {
            gaps.push(JoinCoverageGapReason::WithheldKeyField {
                relation,
                field_id,
                row_index,
            });
            None
        }
        Err(JoinCoverageError::WithheldFilterField {
            relation,
            field_id,
            row_index,
        }) => {
            gaps.push(JoinCoverageGapReason::WithheldFilterField {
                relation,
                field_id,
                row_index,
            });
            None
        }
        Err(err) => {
            rejections.push(JoinCoverageRejectionReason::MalformedInput {
                detail: err.to_string(),
            });
            None
        }
    }
}

fn build_relation_expected_binding(
    subject: &JoinSubjectBinding,
    prep: &PreparedAdmission,
    numeric_profile_id: &str,
    relation: &str,
    verifier_profile_id: &str,
    audience: &str,
    content_digest: &str,
) -> ExpectedWitnessBinding {
    ExpectedWitnessBinding {
        subject: EvidenceSubject {
            provider_kind: subject.provider_kind.clone(),
            namespace: subject.namespace.clone(),
            native_cut_digest: subject.native_cut_digest.clone(),
            resolver_version: subject.resolver_version.clone(),
            catalog_digest: prep.catalog_pair.base_catalog_digest().to_owned(),
            evidence_catalog_digest: Some(prep.catalog_pair.evidence_catalog_digest().to_owned()),
            numeric_profile_id: numeric_profile_id.to_owned(),
            numeric_profile_digest: prep.numeric_profile_digest.clone(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            scope_digest: prep.scope_binding.scope_digest().to_owned(),
        },
        catalog_pair: prep.catalog_pair.clone(),
        layer: Layer::Silver,
        relation: relation.to_owned(),
        claim_kind: CompletenessKind::CompleteRelation,
        temporal_axis: None,
        verifier_profile_id: verifier_profile_id.to_owned(),
        audience: audience.to_owned(),
        scope_binding: Some(prep.scope_binding.clone()),
        domain: Some(PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        }),
        covered_content_digests: vec![content_digest.to_owned()],
        instantiated_requirement_digest: None,
        derivation_digest: None,
    }
}

struct VerifiedRightArtifacts {
    match_witness_digest: String,
    coverage_mode: JoinMatchCoverageMode,
    key_multiplicities: BTreeMap<JoinKeyTuple, u64>,
    effective_window: ValidityWindow,
    extra_witness_digests: Vec<String>,
    full_right_witness: Option<CheckedWitness>,
}

fn verify_right_match(
    request: &CheckedJoinAdmissionRequest<'_>,
    prep: &PreparedAdmission,
    left_verified: Option<&VerifiedLeftArtifacts>,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
    gaps: &mut Vec<JoinCoverageGapReason>,
) -> Option<VerifiedRightArtifacts> {
    let RightMatchEvidence::Witnessed {
        witness,
        proof,
        full_right_coverage,
    } = request.right_evidence
    else {
        gaps.push(JoinCoverageGapReason::MissingMatchWitness);
        return None;
    };

    let (normalized, witness_digest) =
        validate_and_digest_match_witness(witness, &request.budget, rejections)?;
    check_match_witness_bindings(request, prep, &normalized, rejections);

    match ValidityWindow::new(
        normalized.effective_valid_from,
        normalized.effective_valid_until,
        "matchWitness.effectiveWindow",
    ) {
        Ok(win) => {
            let st = win.status_at(request.evaluation_time);
            if st != WindowStatus::Active {
                gaps.push(JoinCoverageGapReason::StaleEffectiveWindow { status: st });
            }
        }
        Err(err) => {
            rejections.push(JoinCoverageRejectionReason::MalformedInput {
                detail: err.to_string(),
            });
        }
    }

    let auth_ver = verify_match_witness_authority(
        &normalized,
        &witness_digest,
        proof,
        &prep.validated_snapshot,
        &prep.trust_snapshot_digest,
        &request.checked_authorization.audience,
        prep.scope_binding.scope_digest(),
        request.evaluation_time,
        request.live_revocation_verified,
        match_verifier,
    );
    if !auth_ver.rejections.is_empty() {
        rejections.push(JoinCoverageRejectionReason::MatchWitnessRejected {
            reasons: auth_ver.rejections,
        });
    }
    if !auth_ver.gaps.is_empty() {
        gaps.push(JoinCoverageGapReason::MatchWitnessRequiresEvidence {
            reasons: auth_ver.gaps,
        });
    }

    let mut extra_witness_digests = Vec::new();
    let full_right_witness = if normalized.coverage_mode == JoinMatchCoverageMode::FullRightRelation
    {
        verify_full_right_f05_witness(
            request,
            prep,
            &normalized,
            full_right_coverage,
            evidence_verifier,
            rejections,
            gaps,
            &mut extra_witness_digests,
        )
    } else {
        None
    };

    check_forward_cardinality(prep, &normalized, rejections);
    let left_ok = left_verified?;
    let witnessed_map = check_match_keys_against_demand(&normalized, left_ok, rejections, gaps);

    let effective_window = auth_ver.effective_window?;
    Some(VerifiedRightArtifacts {
        match_witness_digest: witness_digest,
        coverage_mode: normalized.coverage_mode,
        key_multiplicities: witnessed_map,
        effective_window,
        extra_witness_digests,
        full_right_witness,
    })
}

fn validate_and_digest_match_witness(
    witness: &JoinMatchWitness,
    budget: &JoinCoverageBudget,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) -> Option<(JoinMatchWitness, String)> {
    let normalized = match validate_join_match_witness(witness, budget) {
        Ok(w) => w,
        Err(JoinCoverageError::LimitExceeded {
            limit,
            observed,
            max,
            ..
        }) => {
            rejections.push(JoinCoverageRejectionReason::LimitExceeded {
                limit,
                observed,
                max,
            });
            return None;
        }
        Err(err) => {
            rejections.push(JoinCoverageRejectionReason::MalformedInput {
                detail: err.to_string(),
            });
            return None;
        }
    };
    let witness_digest = match join_match_witness_digest_hex(&normalized, budget) {
        Ok(d) => d,
        Err(err) => {
            rejections.push(JoinCoverageRejectionReason::MalformedInput {
                detail: err.to_string(),
            });
            return None;
        }
    };
    Some((normalized, witness_digest))
}

fn check_forward_cardinality(
    prep: &PreparedAdmission,
    normalized: &JoinMatchWitness,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) {
    if prep.typed_plan.direction() == JoinDirection::Forward
        && prep.typed_plan.cardinality() == RelationshipCardinality::ManyToOne
    {
        for entry in &normalized.key_multiplicities {
            if entry.right_match_count > 1 {
                rejections.push(JoinCoverageRejectionReason::ForwardCardinalityViolation {
                    key: entry.key.clone(),
                    observed_multiplicity: entry.right_match_count,
                });
            }
        }
    }
}

fn check_match_keys_against_demand(
    normalized: &JoinMatchWitness,
    left_ok: &VerifiedLeftArtifacts,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
    gaps: &mut Vec<JoinCoverageGapReason>,
) -> BTreeMap<JoinKeyTuple, u64> {
    if normalized.left_input_content_digest != left_ok.demand.left_raw_content_digest {
        rejections.push(JoinCoverageRejectionReason::BindingMismatch {
            field: "leftInputContentDigest",
            expected: left_ok.demand.left_raw_content_digest.clone(),
            observed: normalized.left_input_content_digest.clone(),
        });
    }

    match normalized.coverage_mode {
        JoinMatchCoverageMode::EmptyLeftNoScan => {
            if left_ok.demand.left_filtered_row_count > 0 {
                rejections.push(JoinCoverageRejectionReason::EmptyLeftClaimContradicted {
                    observed_left_rows: left_ok.demand.left_filtered_row_count,
                });
            }
        }
        JoinMatchCoverageMode::FullRightRelation
        | JoinMatchCoverageMode::KeyScopedMultiplicities => {
            if normalized.left_filtered_row_count != left_ok.demand.left_filtered_row_count {
                rejections.push(JoinCoverageRejectionReason::BindingMismatch {
                    field: "leftFilteredRowCount",
                    expected: left_ok.demand.left_filtered_row_count.to_string(),
                    observed: normalized.left_filtered_row_count.to_string(),
                });
            }
        }
    }

    let witnessed_map: BTreeMap<JoinKeyTuple, u64> = normalized
        .key_multiplicities
        .iter()
        .map(|m| (m.key.clone(), m.right_match_count))
        .collect();

    let missing_keys: Vec<JoinKeyTuple> = left_ok
        .demand
        .demanded_keys
        .iter()
        .filter(|k| !witnessed_map.contains_key(*k))
        .cloned()
        .collect();
    if !missing_keys.is_empty() {
        gaps.push(JoinCoverageGapReason::MissingDemandedKeys { missing_keys });
    }

    if normalized.coverage_mode == JoinMatchCoverageMode::KeyScopedMultiplicities {
        let demanded_set: BTreeSet<&JoinKeyTuple> = left_ok.demand.demanded_keys.iter().collect();
        let extra_keys: Vec<JoinKeyTuple> = witnessed_map
            .keys()
            .filter(|k| !demanded_set.contains(k))
            .cloned()
            .collect();
        if !extra_keys.is_empty() {
            rejections.push(JoinCoverageRejectionReason::ExtraWitnessedKeys { extra_keys });
        }
    }
    witnessed_map
}

fn check_match_witness_bindings(
    request: &CheckedJoinAdmissionRequest<'_>,
    prep: &PreparedAdmission,
    witness: &JoinMatchWitness,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) {
    if witness.obligation_id != prep.match_obligation_id {
        rejections.push(JoinCoverageRejectionReason::ObligationIdMismatch {
            expected: prep.match_obligation_id.clone(),
            observed: witness.obligation_id.clone(),
        });
    }
    check_binding(
        "queryIrDigest",
        prep.typed_plan.query_ir_digest(),
        &witness.query_ir_digest,
        rejections,
    );
    check_binding(
        "relationship",
        prep.typed_plan.relationship(),
        &witness.relationship,
        rejections,
    );
    if witness.join_kind != prep.typed_plan.kind() {
        rejections.push(JoinCoverageRejectionReason::BindingMismatch {
            field: "joinKind",
            expected: format!("{:?}", prep.typed_plan.kind()),
            observed: format!("{:?}", witness.join_kind),
        });
    }
    if witness.direction != prep.typed_plan.direction() {
        rejections.push(JoinCoverageRejectionReason::BindingMismatch {
            field: "direction",
            expected: format!("{:?}", prep.typed_plan.direction()),
            observed: format!("{:?}", witness.direction),
        });
    }

    let w_left = &witness.ordered_subjects[0];
    let w_right = &witness.ordered_subjects[1];
    if w_left.native_cut_digest != w_right.native_cut_digest {
        rejections.push(JoinCoverageRejectionReason::MisalignedCut {
            left_cut: w_left.native_cut_digest.clone(),
            right_cut: w_right.native_cut_digest.clone(),
            same_timestamp: w_left.cut_timestamp == w_right.cut_timestamp,
        });
    }
    check_ordered_subject(JoinSide::Left, request.left_subject, w_left, rejections);
    check_ordered_subject(JoinSide::Right, request.right_subject, w_right, rejections);
    check_match_contract_and_predicate_bindings(request, prep, witness, rejections);
}

fn check_match_contract_and_predicate_bindings(
    request: &CheckedJoinAdmissionRequest<'_>,
    prep: &PreparedAdmission,
    witness: &JoinMatchWitness,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) {
    check_binding(
        "baseCatalogDigest",
        prep.catalog_pair.base_catalog_digest(),
        &witness.base_catalog_digest,
        rejections,
    );
    check_binding(
        "evidenceCatalogDigest",
        prep.catalog_pair.evidence_catalog_digest(),
        &witness.evidence_catalog_digest,
        rejections,
    );
    check_binding(
        "numericProfileId",
        &request.ir.numeric_profile,
        &witness.numeric_profile_id,
        rejections,
    );
    check_binding(
        "numericProfileDigest",
        &prep.numeric_profile_digest,
        &witness.numeric_profile_digest,
        rejections,
    );
    check_binding(
        "executionProfile",
        JOIN_EXECUTION_PROFILE_V2,
        &witness.execution_profile,
        rejections,
    );
    check_binding(
        "audience",
        &request.checked_authorization.audience,
        &witness.audience,
        rejections,
    );
    check_binding(
        "scopeDigest",
        prep.scope_binding.scope_digest(),
        &witness.scope_digest,
        rejections,
    );

    if witness.left_predicates_digest != prep.left_predicates_digest {
        rejections.push(JoinCoverageRejectionReason::PredicateMismatch {
            side: JoinSide::Left,
            expected: prep.left_predicates_digest.clone(),
            observed: witness.left_predicates_digest.clone(),
        });
    }
    if witness.right_predicates_digest != prep.right_predicates_digest {
        rejections.push(JoinCoverageRejectionReason::PredicateMismatch {
            side: JoinSide::Right,
            expected: prep.right_predicates_digest.clone(),
            observed: witness.right_predicates_digest.clone(),
        });
    }

    if witness.key_domains.len() == prep.key_domains.len() {
        for (idx, (exp, obs)) in prep
            .key_domains
            .iter()
            .zip(witness.key_domains.iter())
            .enumerate()
        {
            if exp != obs {
                rejections.push(JoinCoverageRejectionReason::KeyDomainMismatch {
                    pair_index: idx,
                    expected: format!(
                        "{}={} ({}:{})",
                        exp.left_field, exp.right_field, exp.physical_type, exp.identity_domain
                    ),
                    observed: format!(
                        "{}={} ({}:{})",
                        obs.left_field, obs.right_field, obs.physical_type, obs.identity_domain
                    ),
                });
            }
        }
    } else {
        rejections.push(JoinCoverageRejectionReason::KeyDomainMismatch {
            pair_index: 0,
            expected: format!("{} key pair(s)", prep.key_domains.len()),
            observed: format!("{} key pair(s)", witness.key_domains.len()),
        });
    }
}

fn check_ordered_subject(
    side: JoinSide,
    expected: &JoinSubjectBinding,
    observed: &JoinSubjectBinding,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) {
    if expected.native_cut_digest != observed.native_cut_digest {
        rejections.push(JoinCoverageRejectionReason::MisalignedCut {
            left_cut: expected.native_cut_digest.clone(),
            right_cut: observed.native_cut_digest.clone(),
            same_timestamp: expected.cut_timestamp == observed.cut_timestamp,
        });
    }
    check_subj_field(
        side,
        "relation",
        &expected.relation,
        &observed.relation,
        rejections,
    );
    if expected.layer != observed.layer {
        rejections.push(JoinCoverageRejectionReason::OrderedSubjectMismatch {
            side,
            field: "layer",
            expected: format!("{:?}", expected.layer),
            observed: format!("{:?}", observed.layer),
        });
    }
    check_subj_field(
        side,
        "providerKind",
        &expected.provider_kind,
        &observed.provider_kind,
        rejections,
    );
    check_subj_field(
        side,
        "namespace",
        &expected.namespace,
        &observed.namespace,
        rejections,
    );
    check_subj_field(
        side,
        "cutTimestamp",
        &expected.cut_timestamp.to_canonical_string(),
        &observed.cut_timestamp.to_canonical_string(),
        rejections,
    );
    check_subj_field(
        side,
        "resolverVersion",
        &expected.resolver_version,
        &observed.resolver_version,
        rejections,
    );
    check_subj_field(
        side,
        "branchId",
        &expected.branch_id,
        &observed.branch_id,
        rejections,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "verifies full-right F05 witness and appends outcomes to admission accumulators"
)]
fn verify_full_right_f05_witness(
    request: &CheckedJoinAdmissionRequest<'_>,
    prep: &PreparedAdmission,
    witness: &JoinMatchWitness,
    full_right_coverage: Option<(&CoverageWitness, &WitnessProof)>,
    evidence_verifier: &dyn EvidenceVerifier,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
    gaps: &mut Vec<JoinCoverageGapReason>,
    extra_witness_digests: &mut Vec<String>,
) -> Option<CheckedWitness> {
    let Some((right_cov_w, right_cov_p)) = full_right_coverage else {
        gaps.push(JoinCoverageGapReason::MissingFullRightCoverageWitness);
        return None;
    };
    let Some(expected_right_digest) = witness.right_full_content_digest.as_ref() else {
        rejections.push(JoinCoverageRejectionReason::MalformedInput {
            detail: "FullRightRelation witness missing rightFullContentDigest".to_owned(),
        });
        return None;
    };

    let expected_right_subject = EvidenceSubject {
        provider_kind: request.right_subject.provider_kind.clone(),
        namespace: request.right_subject.namespace.clone(),
        native_cut_digest: request.right_subject.native_cut_digest.clone(),
        resolver_version: request.right_subject.resolver_version.clone(),
        catalog_digest: prep.catalog_pair.base_catalog_digest().to_owned(),
        evidence_catalog_digest: Some(prep.catalog_pair.evidence_catalog_digest().to_owned()),
        numeric_profile_id: request.ir.numeric_profile.clone(),
        numeric_profile_digest: prep.numeric_profile_digest.clone(),
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
        scope_digest: prep.scope_binding.scope_digest().to_owned(),
    };

    let expected_binding = ExpectedWitnessBinding {
        subject: expected_right_subject,
        catalog_pair: prep.catalog_pair.clone(),
        layer: Layer::Silver,
        relation: prep.typed_plan.right_relation().to_owned(),
        claim_kind: CompletenessKind::CompleteRelation,
        temporal_axis: None,
        verifier_profile_id: right_cov_w.authority_ref.verifier_profile_id.clone(),
        audience: request.checked_authorization.audience.clone(),
        scope_binding: Some(prep.scope_binding.clone()),
        domain: Some(PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        }),
        covered_content_digests: vec![expected_right_digest.clone()],
        instantiated_requirement_digest: None,
        derivation_digest: None,
    };

    let ver_req = VerificationRequest {
        witness: right_cov_w,
        expected: &expected_binding,
        proof: right_cov_p,
        trust_snapshot: &prep.validated_snapshot,
        evaluation_time: request.evaluation_time,
        live_revocation_verified: request.live_revocation_verified,
        limits: &request.budget.evidence_limits,
    };
    match verify_coverage_witness(&ver_req, evidence_verifier) {
        WitnessVerificationOutcome::Established(checked) => {
            extra_witness_digests.push(checked.witness_digest().to_owned());
            Some(*checked)
        }
        WitnessVerificationOutcome::RequiresEvidence { reasons } => {
            gaps.push(JoinCoverageGapReason::FullRightWitnessRequiresEvidence { reasons });
            None
        }
        WitnessVerificationOutcome::Rejected { reasons } => {
            rejections.push(JoinCoverageRejectionReason::FullRightWitnessRejected { reasons });
            None
        }
    }
}

enum WindowIntersectionError {
    Stale(WindowStatus),
    Malformed(String),
}

fn finalize_admitted(
    request: &CheckedJoinAdmissionRequest<'_>,
    mut prep: PreparedAdmission,
    left_ok: VerifiedLeftArtifacts,
    right_ok: VerifiedRightArtifacts,
    policy: DiagnosticDisclosurePolicy,
) -> CheckedJoinAdmissionOutcome {
    let validity_window = match intersect_effective_window(
        &prep.validated_snapshot,
        right_ok.effective_window,
        left_ok.checked_witness.witness(),
        right_ok
            .full_right_witness
            .as_ref()
            .map(CheckedWitness::witness),
        request.evaluation_time,
    ) {
        Ok(w) => w,
        Err(WindowIntersectionError::Stale(status)) => {
            return build_requires_evidence(
                &[JoinCoverageGapReason::StaleEffectiveWindow { status }],
                prep.typed_plan.query_ir_digest(),
                policy,
            );
        }
        Err(WindowIntersectionError::Malformed(detail)) => {
            return build_rejected(
                &[JoinCoverageRejectionReason::MalformedInput { detail }],
                prep.typed_plan.query_ir_digest(),
                policy,
            );
        }
    };

    prep.typed_plan
        .mark_pending_obligations_established("discharged by verified aligned join coverage");

    let obligations = build_established_obligations(&prep, &left_ok, &right_ok);
    let (decision_digest, binding_digest) =
        match compute_admitted_digests(request, &prep, &left_ok, &right_ok, validity_window) {
            Ok(pair) => pair,
            Err(detail) => {
                return build_rejected(
                    &[JoinCoverageRejectionReason::MalformedInput { detail }],
                    prep.typed_plan.query_ir_digest(),
                    policy,
                );
            }
        };

    CheckedJoinAdmissionOutcome::Admitted(Box::new(CheckedJoinExecutionContext {
        binding_digest,
        typed_plan: prep.typed_plan,
        left_subject: request.left_subject.clone(),
        right_subject: request.right_subject.clone(),
        catalog_pair: prep.catalog_pair,
        audience: request.checked_authorization.audience.clone(),
        population_scope: request.checked_authorization.population_scope.clone(),
        scope_digest: prep.scope_binding.scope_digest().to_owned(),
        authorized_relations: request.checked_authorization.authorized_relations.clone(),
        required_observations: REQUIRED_JOIN_OBSERVATIONS.into_iter().collect(),
        permitted_observations: request.checked_authorization.permitted_observations.clone(),
        left_predicates_digest: prep.left_predicates_digest,
        right_predicates_digest: prep.right_predicates_digest,
        key_domains: prep.key_domains,
        demanded_keys: left_ok.demand.demanded_keys,
        demanded_keys_digest: left_ok.demand.demanded_keys_digest,
        key_multiplicities: right_ok.key_multiplicities,
        coverage_mode: right_ok.coverage_mode,
        left_filtered_row_count: left_ok.demand.left_filtered_row_count,
        left_witness_digest: left_ok.checked_witness.witness_digest().to_owned(),
        match_witness_digest: right_ok.match_witness_digest,
        decision_digest,
        trust_snapshot_digest: prep.trust_snapshot_digest,
        admission_policy_digest: request.admission_policy_digest.to_owned(),
        admitted_at: request.evaluation_time,
        validity_window,
        disclosure_policy: policy,
        obligations,
    }))
}

fn intersect_effective_window(
    snapshot: &TrustSnapshot,
    right_window: ValidityWindow,
    left_witness: &CoverageWitness,
    full_right_witness: Option<&CoverageWitness>,
    evaluation_time: UtcTimestamp,
) -> Result<ValidityWindow, WindowIntersectionError> {
    let snapshot_window = snapshot
        .validity_window()
        .map_err(|err| WindowIntersectionError::Malformed(err.to_string()))?;
    let mut eff_from = right_window.valid_from().max(snapshot_window.valid_from());
    let mut eff_until = right_window
        .valid_until()
        .min(snapshot_window.valid_until());

    narrow_window_from_coverage_witness(snapshot, left_witness, &mut eff_from, &mut eff_until)?;
    if let Some(right_cov) = full_right_witness {
        narrow_window_from_coverage_witness(snapshot, right_cov, &mut eff_from, &mut eff_until)?;
    }

    let window = ValidityWindow::new(eff_from, eff_until, "joinValidityWindow")
        .map_err(|_| WindowIntersectionError::Stale(WindowStatus::Expired))?;
    let status = window.status_at(evaluation_time);
    if status != WindowStatus::Active {
        return Err(WindowIntersectionError::Stale(status));
    }
    Ok(window)
}

fn narrow_window_from_coverage_witness(
    snapshot: &TrustSnapshot,
    witness: &CoverageWitness,
    eff_from: &mut UtcTimestamp,
    eff_until: &mut UtcTimestamp,
) -> Result<(), WindowIntersectionError> {
    narrow_optional_bounds(
        witness.authority_ref.valid_from.as_deref(),
        witness.authority_ref.valid_until.as_deref(),
        eff_from,
        eff_until,
    )?;
    let Some(auth) = snapshot.authority(&witness.authority_ref.issuer_id) else {
        return Err(WindowIntersectionError::Malformed(format!(
            "missing trust snapshot authority for accepted witness issuer {:?}",
            witness.authority_ref.issuer_id
        )));
    };
    narrow_optional_bounds(
        auth.valid_from.as_deref(),
        auth.valid_until.as_deref(),
        eff_from,
        eff_until,
    )
}

fn narrow_optional_bounds(
    raw_from: Option<&str>,
    raw_until: Option<&str>,
    eff_from: &mut UtcTimestamp,
    eff_until: &mut UtcTimestamp,
) -> Result<(), WindowIntersectionError> {
    if let Some(from_s) = raw_from {
        let parsed = UtcTimestamp::parse(from_s)
            .map_err(|err| WindowIntersectionError::Malformed(err.to_string()))?;
        if parsed > *eff_from {
            *eff_from = parsed;
        }
    }
    if let Some(until_s) = raw_until {
        let parsed = UtcTimestamp::parse(until_s)
            .map_err(|err| WindowIntersectionError::Malformed(err.to_string()))?;
        if parsed < *eff_until {
            *eff_until = parsed;
        }
    }
    Ok(())
}

fn build_established_obligations(
    prep: &PreparedAdmission,
    left_ok: &VerifiedLeftArtifacts,
    right_ok: &VerifiedRightArtifacts,
) -> Vec<JoinEstablishedObligation> {
    let mut match_witness_digests = vec![right_ok.match_witness_digest.clone()];
    match_witness_digests.extend(right_ok.extra_witness_digests.iter().cloned());
    match_witness_digests.sort();
    match_witness_digests.dedup();

    vec![
        JoinEstablishedObligation {
            obligation_id: prep.left_obligation_id.clone(),
            kind: JoinObligationKind::LeftPopulationCoverage,
            relation: prep.typed_plan.left_relation().to_owned(),
            status: ObligationStatus::Established,
            reason_code: "OK_LEFT_COMPLETE".to_owned(),
            accepted_witness_digests: vec![left_ok.checked_witness.witness_digest().to_owned()],
        },
        JoinEstablishedObligation {
            obligation_id: prep.match_obligation_id.clone(),
            kind: JoinObligationKind::AlignedMatchCoverage,
            relation: prep.typed_plan.right_relation().to_owned(),
            status: ObligationStatus::Established,
            reason_code: match right_ok.coverage_mode {
                JoinMatchCoverageMode::FullRightRelation => "OK_ALIGNED_FULL_RIGHT".to_owned(),
                JoinMatchCoverageMode::KeyScopedMultiplicities => {
                    "OK_ALIGNED_KEY_SCOPED".to_owned()
                }
                JoinMatchCoverageMode::EmptyLeftNoScan => "OK_EMPTY_LEFT_NO_RIGHT_SCAN".to_owned(),
            },
            accepted_witness_digests: match_witness_digests,
        },
    ]
}

fn compute_admitted_digests(
    request: &CheckedJoinAdmissionRequest<'_>,
    prep: &PreparedAdmission,
    left_ok: &VerifiedLeftArtifacts,
    right_ok: &VerifiedRightArtifacts,
    validity_window: ValidityWindow,
) -> Result<(String, String), String> {
    let decision_payload = json!({
        "queryIrDigest": prep.typed_plan.query_ir_digest(),
        "status": "established",
        "leftWitnessDigest": left_ok.checked_witness.witness_digest(),
        "matchWitnessDigest": right_ok.match_witness_digest,
        "demandedKeysDigest": left_ok.demand.demanded_keys_digest,
        "coverageMode": right_ok.coverage_mode,
        "trustSnapshotDigest": prep.trust_snapshot_digest,
        "admissionPolicyDigest": request.admission_policy_digest,
    });
    let decision_digest =
        domain_digest_hex(JOIN_DECISION_DOMAIN, &decision_payload).map_err(|e| e.to_string())?;

    let mut required_observations: Vec<&str> = REQUIRED_JOIN_OBSERVATIONS
        .iter()
        .map(|o| o.as_wire_str())
        .collect();
    required_observations.sort_unstable();
    let mut permitted_observations: Vec<&str> = request
        .checked_authorization
        .permitted_observations
        .iter()
        .map(|o| o.as_wire_str())
        .collect();
    permitted_observations.sort_unstable();

    let binding_payload = json!({
        "queryIrDigest": prep.typed_plan.query_ir_digest(),
        "leftSubject": request.left_subject,
        "rightSubject": request.right_subject,
        "baseCatalogDigest": prep.catalog_pair.base_catalog_digest(),
        "evidenceCatalogDigest": prep.catalog_pair.evidence_catalog_digest(),
        "audience": request.checked_authorization.audience,
        "scopeDigest": prep.scope_binding.scope_digest(),
        "requiredObservations": required_observations,
        "permittedObservations": permitted_observations,
        "leftPredicatesDigest": prep.left_predicates_digest,
        "rightPredicatesDigest": prep.right_predicates_digest,
        "demandedKeysDigest": left_ok.demand.demanded_keys_digest,
        "leftWitnessDigest": left_ok.checked_witness.witness_digest(),
        "matchWitnessDigest": right_ok.match_witness_digest,
        "decisionDigest": decision_digest,
        "trustSnapshotDigest": prep.trust_snapshot_digest,
        "admissionPolicyDigest": request.admission_policy_digest,
        "admittedAt": request.evaluation_time.to_canonical_string(),
        "validFrom": validity_window.valid_from().to_canonical_string(),
        "validUntil": validity_window.valid_until().to_canonical_string(),
    });
    let binding_digest = domain_digest_hex(JOIN_CHECKED_CONTEXT_DOMAIN, &binding_payload)
        .map_err(|e| e.to_string())?;
    Ok((decision_digest, binding_digest))
}

fn check_binding(
    field: &'static str,
    expected: &str,
    observed: &str,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) {
    if expected != observed {
        rejections.push(JoinCoverageRejectionReason::BindingMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
}

fn check_subj_field(
    side: JoinSide,
    field: &'static str,
    expected: &str,
    observed: &str,
    rejections: &mut Vec<JoinCoverageRejectionReason>,
) {
    if expected != observed {
        rejections.push(JoinCoverageRejectionReason::OrderedSubjectMismatch {
            side,
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
}

fn build_rejected(
    reasons: &[JoinCoverageRejectionReason],
    query_ref: &str,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> CheckedJoinAdmissionOutcome {
    let codes: Vec<&str> = reasons
        .iter()
        .map(JoinCoverageRejectionReason::reason_code)
        .collect();
    let payload = json!({
        "queryRef": query_ref,
        "status": "rejected",
        "reasonCodes": codes,
    });
    let decision_digest =
        domain_digest_hex(JOIN_DECISION_DOMAIN, &payload).unwrap_or_else(|_| "0".repeat(64));
    CheckedJoinAdmissionOutcome::Rejected {
        reasons: reasons.to_vec(),
        decision_digest,
        disclosure_policy,
    }
}

fn build_requires_evidence(
    reasons: &[JoinCoverageGapReason],
    query_ref: &str,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> CheckedJoinAdmissionOutcome {
    let codes: Vec<&str> = reasons
        .iter()
        .map(JoinCoverageGapReason::reason_code)
        .collect();
    let payload = json!({
        "queryRef": query_ref,
        "status": "requires_evidence",
        "reasonCodes": codes,
    });
    let decision_digest =
        domain_digest_hex(JOIN_DECISION_DOMAIN, &payload).unwrap_or_else(|_| "0".repeat(64));
    CheckedJoinAdmissionOutcome::RequiresEvidence {
        reasons: reasons.to_vec(),
        decision_digest,
        disclosure_policy,
    }
}
