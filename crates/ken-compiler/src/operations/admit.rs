//! Operation-specific checked admission, independent per-operation refusals, and
//! isolated admission tokens preventing value-only token reuse (`F08`: `EF07`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};
use serde_json::json;

use crate::admit::{
    AccessDenialKind, AdmissionOutcome, AudienceGrant, CheckedAdmissionOutcome,
    CheckedAdmissionRequest, CheckedAuthorization, CheckedExecutionContext, CheckedRefusalReason,
    ConsumerDiagnostic, DiagnosticDisclosurePolicy, ObligationEvidence, admit_checked_query,
    admit_query,
};
use crate::containment::{
    CellAssignment, ClaimVerificationInput, CoverageGap, CoverageGapKind, CoveragePlanProposal,
    CoverageRejection, CoverageSolveOutcome, CoverageSolverConfig, SegmentContentAdapter,
    VerifyAndSolveRequest, verify_and_solve_coverage,
};
use crate::domain::{DomainBudget, DomainError};
use crate::evidence::{
    CompletenessKind, ContentRef, CoverageDecision, CoverageDecisionStatus, CoverageManifest,
    EvidenceSubject, ObservationKind, OperationKind,
};
use crate::footprint::{FootprintError, FootprintLimits};
use crate::ir::{Layer, QueryIr, SemanticType, query_ir_digest_hex};
use crate::operations::spec::{
    DeltaComparisonSpec, DeltaSubjectSlot, OperationError, OperationFootprintAnalysis,
    OperationFootprintVariant, SourceHistoryInventory, SourceHistoryRole, SourceRehearsalSpec,
    SourceRoleCoverageState, derive_operation_footprint,
};
use crate::trust::{
    EvidenceVerifier, FreshnessPolicy, PinnedCatalogPair, ScopeBinding, TrustSnapshot,
    UtcTimestamp, WindowStatus, trust_snapshot_digest_hex, validate_trust_snapshot,
};
use crate::typecheck::{RelationMeta, typecheck_query_ir};

/// Canonical digest domain for private operation-scoped admission tokens (`F08`).
pub const OPERATION_ADMISSION_TOKEN_DOMAIN: &str = "ken.operation-admission-token/v1";

/// Verified manifest, claim proofs, and cut-bound content adapter for a single subject.
#[derive(Clone, Copy)]
pub struct SubjectEvidenceInput<'a> {
    /// Candidate `ken.coverage-manifest/v1` record for this subject.
    pub manifest: &'a CoverageManifest,
    /// Map from `claim_id` to candidate witness and proof.
    pub claim_inputs: &'a BTreeMap<String, ClaimVerificationInput>,
    /// Cut-bound content adapter for this subject's segments.
    pub content_adapter: &'a dyn SegmentContentAdapter,
}

/// Operation-aligned evidence inputs passed to pure checked operation admission (`F08`).
#[derive(Clone, Copy)]
pub enum OperationEvidenceBundle<'a> {
    /// Single-subject manifest, claims, cut-bound adapter, and optional Bronze role inventory.
    SingleSubject {
        /// Candidate `ken.coverage-manifest/v1` record.
        manifest: &'a CoverageManifest,
        /// Map from `claim_id` to candidate witness and proof.
        claim_inputs: &'a BTreeMap<String, ClaimVerificationInput>,
        /// Cut-bound segment content adapter.
        content_adapter: &'a dyn SegmentContentAdapter,
        /// Verified Bronze source-history role inventory (required for `Why` & `SourceRehearsal`).
        source_history: Option<&'a SourceHistoryInventory>,
    },
    /// Ordered two-subject evidence pair for `EXPLAIN DELTA` (`before` then `after`).
    OrderedPair {
        /// Evidence for `DeltaSubjectSlot::Before` (`None` when earlier population is unavailable).
        before: Option<SubjectEvidenceInput<'a>>,
        /// Evidence for `DeltaSubjectSlot::After` (`None` when later population is unavailable).
        after: Option<SubjectEvidenceInput<'a>>,
        /// Optional observation that aggregate totals agreed — NEVER discharges per-grain delta.
        observed_values_equal: Option<bool>,
    },
}

/// Scoped refusal reason retained independently per operation (`F08`: `EF07`).
#[derive(Debug, Clone, PartialEq)]
pub enum OperationRefusalReason {
    /// Operation variant specification failed static validation.
    InvalidOperationSpec {
        /// Actionable diagnostic detail.
        detail: String,
    },
    /// Two ordered subjects in `EXPLAIN DELTA` had incompatible contracts.
    IncompatibleDeltaContract {
        /// Exact contract field that disagreed.
        field: &'static str,
        /// Diagnostic detail.
        detail: String,
    },
    /// Audience grant, scope binding, relation allowlist, or observation permission denied access.
    AccessDenied {
        /// Structured denial classification.
        reason: AccessDenialKind,
        /// Diagnostic detail.
        detail: String,
    },
    /// Underlying F07 single-subject checked query admission refused.
    CheckedAdmissionRefused {
        /// Underlying typed refusal reason.
        reason: CheckedRefusalReason,
    },
    /// Required Bronze `ResolutionHistory` coverage was absent (e.g. Silver-only input).
    MissingResolutionHistory {
        /// Relation lacking Bronze resolution history.
        relation: String,
        /// Actionable detail.
        detail: String,
    },
    /// One required resolution testimony role was missing for a target/competing fact.
    MissingSourceHistoryRole {
        /// Fact identifier lacking the role.
        fact_id: String,
        /// Missing resolution testimony role.
        role: SourceHistoryRole,
        /// Actionable detail.
        detail: String,
    },
    /// A declared source retraction target `(fact_id, run, seq)` was absent from complete history.
    MissingRetractionTarget {
        /// Logical fact identifier.
        fact_id: String,
        /// Native run identifier.
        run: String,
        /// Native sequence number.
        seq: u64,
        /// Actionable detail.
        detail: String,
    },
    /// Source testimony for `(fact_id, role)` is redacted and can never silently establish absence.
    RedactedEvidenceUnavailable {
        /// Fact identifier whose testimony is redacted.
        fact_id: String,
        /// Redacted resolution role.
        role: SourceHistoryRole,
        /// Internal detail (withheld under `DiagnosticDisclosurePolicy::RedactedGeneric`).
        detail: String,
    },
    /// One side of a two-subject `EXPLAIN DELTA` lacked an available population entirely.
    MissingDeltaPopulation {
        /// Missing ordered subject slot (`Before` or `After`).
        slot: DeltaSubjectSlot,
        /// `true` when equal aggregate totals were reported (which still cannot substitute for both sides).
        aggregate_totals_equal: bool,
        /// Actionable detail.
        detail: String,
    },
    /// One side of an `EXPLAIN DELTA` failed coverage containment with missing evidence gaps.
    DeltaSideRequiresEvidence {
        /// Ordered subject slot that lacked coverage.
        slot: DeltaSubjectSlot,
        /// Canonical `ken.coverage-decision/v1` digest for that side.
        decision_digest: String,
        /// Explicit missing coverage gaps for that side.
        gaps: Vec<CoverageGap>,
    },
    /// One side of an `EXPLAIN DELTA` was rejected by witness/containment verification.
    DeltaSideRejected {
        /// Ordered subject slot that was rejected.
        slot: DeltaSubjectSlot,
        /// Canonical `ken.coverage-decision/v1` digest for that side.
        decision_digest: String,
        /// Explicit rejection diagnostics for that side.
        rejections: Vec<CoverageRejection>,
    },
    /// Operation token mismatch (including flagging a value-only token passed to source replay).
    OperationTokenMismatch {
        /// Required operation discriminant.
        expected: OperationKind,
        /// Observed operation discriminant on the supplied token.
        observed: OperationKind,
        /// Actionable detail.
        detail: String,
    },
}

impl OperationRefusalReason {
    /// Returns the stable machine-readable reason code for this refusal.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidOperationSpec { .. } => "INVALID_OPERATION_SPEC",
            Self::IncompatibleDeltaContract { .. } => "INCOMPATIBLE_DELTA_CONTRACT",
            Self::AccessDenied { .. } => "ACCESS_DENIED",
            Self::CheckedAdmissionRefused { reason } => reason.code(),
            Self::MissingResolutionHistory { .. } => "MISSING_RESOLUTION_HISTORY",
            Self::MissingSourceHistoryRole { .. } => "MISSING_SOURCE_HISTORY_ROLE",
            Self::MissingRetractionTarget { .. } => "MISSING_RETRACTION_TARGET",
            Self::RedactedEvidenceUnavailable { .. } => "REDACTED_EVIDENCE_UNAVAILABLE",
            Self::MissingDeltaPopulation {
                slot: DeltaSubjectSlot::Before,
                ..
            } => "MISSING_BEFORE_POPULATION",
            Self::MissingDeltaPopulation {
                slot: DeltaSubjectSlot::After,
                ..
            } => "MISSING_AFTER_POPULATION",
            Self::DeltaSideRequiresEvidence { .. } => "DELTA_SIDE_REQUIRES_EVIDENCE",
            Self::DeltaSideRejected { .. } => "DELTA_SIDE_REJECTED",
            Self::OperationTokenMismatch {
                expected: OperationKind::SourceRehearsal,
                observed: OperationKind::Query,
                ..
            } => "VALUE_ONLY_TOKEN_REJECTED_FOR_SOURCE_REPLAY",
            Self::OperationTokenMismatch { .. } => "OPERATION_TOKEN_MISMATCH",
        }
    }

    /// Formats a consumer-facing diagnostic obeying `policy` (`EF07`, `EF10`).
    ///
    /// Under [`DiagnosticDisclosurePolicy::RedactedGeneric`], private fact IDs, relation names,
    /// subjects, cut digests, and hidden counts never leave the boundary.
    #[must_use]
    pub fn to_consumer_diagnostic(&self, policy: DiagnosticDisclosurePolicy) -> ConsumerDiagnostic {
        match policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => {
                ConsumerDiagnostic::redacted_unavailable()
            }
            DiagnosticDisclosurePolicy::FullInternal => {
                let message = match self {
                    Self::InvalidOperationSpec { detail }
                    | Self::MissingResolutionHistory { detail, .. }
                    | Self::MissingSourceHistoryRole { detail, .. }
                    | Self::MissingRetractionTarget { detail, .. }
                    | Self::RedactedEvidenceUnavailable { detail, .. }
                    | Self::MissingDeltaPopulation { detail, .. }
                    | Self::OperationTokenMismatch { detail, .. } => detail.clone(),
                    Self::IncompatibleDeltaContract { field, detail } => {
                        format!("incompatible delta contract on {field}: {detail}")
                    }
                    Self::AccessDenied { reason, detail } => {
                        format!("access denied ({reason:?}): {detail}")
                    }
                    Self::CheckedAdmissionRefused { reason } => {
                        reason.to_consumer_diagnostic(policy).message
                    }
                    Self::DeltaSideRequiresEvidence {
                        slot,
                        decision_digest,
                        gaps,
                    } => format!(
                        "delta {slot:?} side requires evidence (decision {decision_digest}, {} gap(s))",
                        gaps.len()
                    ),
                    Self::DeltaSideRejected {
                        slot,
                        decision_digest,
                        rejections,
                    } => format!(
                        "delta {slot:?} side rejected (decision {decision_digest}, {} rejection(s))",
                        rejections.len()
                    ),
                };
                ConsumerDiagnostic::internal(self.code(), message)
            }
        }
    }
}

/// Verified per-subject coverage binding recorded on an [`OperationAdmissionToken`] (`F08`: `EF07`).
///
/// Ordered 1-to-1 with [`OperationAdmissionToken::ordered_subjects`] (`[subject]` for
/// single-subject operations; `[before, after]` for `EXPLAIN DELTA`). Every field is
/// private so downstream consumers cannot forge or mutate coverage bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct AdmittedSubjectCoverageBinding {
    footprint_digest: String,
    manifest_digest: String,
    decision_digest: String,
    selected_alternative_id: String,
    accepted_witness_digests: Vec<String>,
    selected_segment_ids: Vec<String>,
    requested_observations: Vec<ObservationKind>,
    scope_digest: String,
}

impl AdmittedSubjectCoverageBinding {
    fn from_checked_context(ctx: &CheckedExecutionContext) -> Self {
        Self {
            footprint_digest: ctx.footprint_digest().to_owned(),
            manifest_digest: ctx.manifest_digest().to_owned(),
            decision_digest: ctx.decision_digest().to_owned(),
            selected_alternative_id: ctx.selected_alternative_id().to_owned(),
            accepted_witness_digests: ctx.accepted_witness_digests().to_vec(),
            selected_segment_ids: ctx.selected_segment_ids().to_vec(),
            requested_observations: ctx.requested_observations().to_vec(),
            scope_digest: ctx.subject().scope_digest.clone(),
        }
    }

    fn from_proposal(
        proposal: &CoveragePlanProposal,
        decision_digest: String,
        requested_observations: Vec<ObservationKind>,
        scope_digest: String,
    ) -> Self {
        Self {
            footprint_digest: proposal.footprint_digest().to_owned(),
            manifest_digest: proposal.manifest_digest().to_owned(),
            decision_digest,
            selected_alternative_id: proposal.selected_alternative_id().to_owned(),
            accepted_witness_digests: proposal.accepted_witness_digests().to_vec(),
            selected_segment_ids: proposal.selected_segment_ids().to_vec(),
            requested_observations,
            scope_digest,
        }
    }

    /// Canonical `ken.evidence-footprint/v1` digest bound for this subject.
    #[must_use]
    pub fn footprint_digest(&self) -> &str {
        &self.footprint_digest
    }

    /// Canonical `ken.coverage-manifest/v1` digest bound for this subject.
    #[must_use]
    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    /// Canonical `ken.coverage-decision/v1` digest bound for this subject.
    #[must_use]
    pub fn decision_digest(&self) -> &str {
        &self.decision_digest
    }

    /// Selected plan alternative ID from the established decision for this subject.
    #[must_use]
    pub fn selected_alternative_id(&self) -> &str {
        &self.selected_alternative_id
    }

    /// Canonical UTF-8 sorted unique accepted witness digests discharging this subject.
    #[must_use]
    pub fn accepted_witness_digests(&self) -> &[String] {
        &self.accepted_witness_digests
    }

    /// Canonical UTF-8 sorted unique selected segment IDs covering this subject.
    #[must_use]
    pub fn selected_segment_ids(&self) -> &[String] {
        &self.selected_segment_ids
    }

    /// Canonical ordered requested observations bound for this subject.
    #[must_use]
    pub fn requested_observations(&self) -> &[ObservationKind] {
        &self.requested_observations
    }

    /// Canonical `ken.evidence-scope/v1` digest bound for this subject.
    #[must_use]
    pub fn scope_digest(&self) -> &str {
        &self.scope_digest
    }
}

/// Private, unforgeable operation-scoped admission token (`F08`: `EF07`).
///
/// Every field is private, no public constructor or `Deserialize` implementation exists,
/// and tokens are strictly bound to their exact [`OperationKind`], ordered subjects,
/// footprint digest, explanation version, selector digest, and scenario digest.
///
/// Attempting to construct an `OperationAdmissionToken` outside `ken_compiler::operations::admit`
/// fails to compile:
///
/// ```compile_fail
/// use ken_compiler::operations::OperationAdmissionToken;
///
/// let _forged = OperationAdmissionToken {
///     binding_digest: String::new(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct OperationAdmissionToken {
    binding_digest: String,
    operation: OperationKind,
    query_ir_digest: String,
    footprint_digest: String,
    operation_binding_digest: String,
    ordered_subjects: Vec<EvidenceSubject>,
    requested_observations: Vec<ObservationKind>,
    explanation_version: Option<String>,
    selector_digest: Option<String>,
    scenario_digest: Option<String>,
    delta_grain_fields: Vec<String>,
    source_history_digest: Option<String>,
    decision_digests: Vec<String>,
    accepted_witness_digests: Vec<String>,
    audience: String,
    scope_digest: String,
    trust_snapshot_digest: String,
    admission_policy_digest: String,
    subject_coverage_bindings: Vec<AdmittedSubjectCoverageBinding>,
    checked_context: Option<Box<CheckedExecutionContext>>,
}

impl OperationAdmissionToken {
    /// Canonical lowercase 64-hex `ken.operation-admission-token/v1` binding digest.
    #[must_use]
    pub fn binding_digest(&self) -> &str {
        &self.binding_digest
    }

    /// Exact [`OperationKind`] authorized by this token.
    #[must_use]
    pub const fn operation(&self) -> OperationKind {
        self.operation
    }

    /// Canonical `data-query-ir/v1` digest bound by this token.
    #[must_use]
    pub fn query_ir_digest(&self) -> &str {
        &self.query_ir_digest
    }

    /// Canonical `ken.evidence-footprint/v1` digest bound by this token.
    #[must_use]
    pub fn footprint_digest(&self) -> &str {
        &self.footprint_digest
    }

    /// Canonical `ken.operation-binding/v1` digest bound by this token.
    #[must_use]
    pub fn operation_binding_digest(&self) -> &str {
        &self.operation_binding_digest
    }

    /// Ordered semantic subjects bound by this token (`[subject]` or `[before, after]`).
    #[must_use]
    pub fn ordered_subjects(&self) -> &[EvidenceSubject] {
        &self.ordered_subjects
    }

    /// Canonical ordered requested observations bound by this token.
    #[must_use]
    pub fn requested_observations(&self) -> &[ObservationKind] {
        &self.requested_observations
    }

    /// Explanation version bound by `WHY`, `EXPLAIN DELTA`, or `SourceRehearsal`.
    #[must_use]
    pub fn explanation_version(&self) -> Option<&str> {
        self.explanation_version.as_deref()
    }

    /// Canonical `ken.why-selector/v1` digest when bound.
    #[must_use]
    pub fn selector_digest(&self) -> Option<&str> {
        self.selector_digest.as_deref()
    }

    /// Canonical `ken.assertion-overlay/v1` scenario digest when `operation == SourceRehearsal`.
    #[must_use]
    pub fn scenario_digest(&self) -> Option<&str> {
        self.scenario_digest.as_deref()
    }

    /// Ordered grain fields bound when `operation == ExplainDelta`.
    #[must_use]
    pub fn delta_grain_fields(&self) -> &[String] {
        &self.delta_grain_fields
    }

    /// Canonical `ken.source-history-inventory/v1` digest bound for `WHY` / `SourceRehearsal`.
    #[must_use]
    pub fn source_history_digest(&self) -> Option<&str> {
        self.source_history_digest.as_deref()
    }

    /// Canonical `ken.coverage-decision/v1` digest(s) discharging this operation
    /// (length 1 for single-subject operations; length 2 `[before, after]` for `ExplainDelta`).
    #[must_use]
    pub fn decision_digests(&self) -> &[String] {
        &self.decision_digests
    }

    /// Canonical UTF-8 sorted unique accepted witness digests discharging this operation.
    #[must_use]
    pub fn accepted_witness_digests(&self) -> &[String] {
        &self.accepted_witness_digests
    }

    /// Entitled target audience bound at admission.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Canonical `ken.evidence-scope/v1` digest bound at admission.
    #[must_use]
    pub fn scope_digest(&self) -> &str {
        &self.scope_digest
    }

    /// Canonical `ken.trust-snapshot/v1` digest bound at admission.
    #[must_use]
    pub fn trust_snapshot_digest(&self) -> &str {
        &self.trust_snapshot_digest
    }

    /// Canonical admission policy digest bound at admission.
    #[must_use]
    pub fn admission_policy_digest(&self) -> &str {
        &self.admission_policy_digest
    }

    /// Ordered per-subject verified coverage bindings matching [`Self::ordered_subjects`]
    /// (`[subject]` for single-subject operations; `[before, after]` for `ExplainDelta`).
    #[must_use]
    pub fn subject_coverage_bindings(&self) -> &[AdmittedSubjectCoverageBinding] {
        &self.subject_coverage_bindings
    }

    /// Borrows the F07 [`CheckedExecutionContext`] **exclusively** when `operation == OperationKind::Query`.
    ///
    /// Non-query operations (`Why`, `ExplainDelta`, `SourceRehearsal`) always return `None`
    /// so a value-only execution token is never shared across operations.
    #[must_use]
    pub fn checked_context(&self) -> Option<&CheckedExecutionContext> {
        if self.operation == OperationKind::Query {
            self.checked_context.as_deref()
        } else {
            None
        }
    }

    /// Verifies that this token authorizes `expected` and refuses cross-operation reuse.
    ///
    /// # Errors
    ///
    /// Returns [`OperationRefusalReason::OperationTokenMismatch`] if `self.operation != expected`.
    pub fn verify_for_operation(
        &self,
        expected: OperationKind,
    ) -> Result<(), OperationRefusalReason> {
        if self.operation != expected {
            return Err(OperationRefusalReason::OperationTokenMismatch {
                expected,
                observed: self.operation,
                detail: format!(
                    "token bound to {:?} cannot authorize {:?}",
                    self.operation, expected
                ),
            });
        }
        Ok(())
    }

    /// Verifies that this token specifically authorizes `OperationKind::SourceRehearsal`
    /// for `expected_scenario_digest` and rejects any value-only or mismatched token.
    ///
    /// # Errors
    ///
    /// Returns [`OperationRefusalReason::OperationTokenMismatch`] or
    /// [`OperationRefusalReason::InvalidOperationSpec`] on any mismatch.
    pub fn verify_for_source_rehearsal(
        &self,
        expected_scenario_digest: &str,
    ) -> Result<(), OperationRefusalReason> {
        self.verify_for_operation(OperationKind::SourceRehearsal)?;
        if self.scenario_digest.as_deref() != Some(expected_scenario_digest) {
            return Err(OperationRefusalReason::InvalidOperationSpec {
                detail: format!(
                    "source rehearsal token scenario digest {:?} disagreed with expected {:?}",
                    self.scenario_digest, expected_scenario_digest
                ),
            });
        }
        Ok(())
    }

    /// Verifies that two tokens do not illegally share a binding digest across distinct operations.
    ///
    /// # Errors
    ///
    /// Returns [`OperationRefusalReason::OperationTokenMismatch`] if the two tokens share a
    /// binding digest across different operations.
    pub fn verify_not_shared_with(&self, other: &Self) -> Result<(), OperationRefusalReason> {
        if self.operation != other.operation && self.binding_digest == other.binding_digest {
            return Err(OperationRefusalReason::OperationTokenMismatch {
                expected: other.operation,
                observed: self.operation,
                detail: format!(
                    "operations {:?} and {:?} illegally share admission token {}",
                    self.operation, other.operation, self.binding_digest
                ),
            });
        }
        Ok(())
    }

    /// Explicitly flags any attempt to supply a value-only [`CheckedExecutionContext`]
    /// to a non-`Query` operation (such as `SourceRehearsal`, `Why`, or `ExplainDelta`).
    #[must_use]
    pub fn reject_value_token_for_operation(
        value_ctx: &CheckedExecutionContext,
        target_op: OperationKind,
    ) -> OperationRefusalReason {
        OperationRefusalReason::OperationTokenMismatch {
            expected: target_op,
            observed: value_ctx.operation(),
            detail: format!(
                "value-only execution context {} ({:?}) cannot authorize {:?}",
                value_ctx.binding_digest(),
                value_ctx.operation(),
                target_op
            ),
        }
    }
}

/// Independent admission outcome for one analytical operation (`F08`: `EF07`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum OperationAdmissionOutcome {
    /// Operation passed all static, authorization, witness, containment, and source-role checks.
    Admitted(Box<OperationAdmissionToken>),
    /// Operation requires additional verified evidence (zero provider scans performed).
    RequiresEvidence {
        /// Operation that requested evidence.
        operation: OperationKind,
        /// Scoped refusal reason.
        reason: OperationRefusalReason,
        /// Optional underlying `ken.coverage-decision/v1` record.
        decision: Option<CoverageDecision>,
        /// Optional canonical digest of `decision`.
        decision_digest: Option<String>,
        /// Diagnostic disclosure policy governing consumer messages.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
    /// Operation was rejected statically or due to invalid/contradictory coverage.
    Rejected {
        /// Operation that was rejected.
        operation: OperationKind,
        /// Scoped refusal reason.
        reason: OperationRefusalReason,
        /// Optional underlying `ken.coverage-decision/v1` record.
        decision: Option<CoverageDecision>,
        /// Optional canonical digest of `decision`.
        decision_digest: Option<String>,
        /// Diagnostic disclosure policy governing consumer messages.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
}

impl OperationAdmissionOutcome {
    /// Returns the RFC 10 [`CoverageDecisionStatus`] verdict.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Admitted(_) => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Returns the [`OperationKind`] evaluated by this outcome.
    #[must_use]
    pub const fn operation(&self) -> OperationKind {
        match self {
            Self::Admitted(tok) => tok.operation(),
            Self::RequiresEvidence { operation, .. } | Self::Rejected { operation, .. } => {
                *operation
            }
        }
    }

    /// Borrows the private [`OperationAdmissionToken`] iff admission succeeded.
    #[must_use]
    pub fn as_admitted(&self) -> Option<&OperationAdmissionToken> {
        match self {
            Self::Admitted(tok) => Some(tok.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } => None,
        }
    }

    /// Borrows the scoped refusal reason iff admission did not succeed.
    #[must_use]
    pub const fn reason(&self) -> Option<&OperationRefusalReason> {
        match self {
            Self::Admitted(_) => None,
            Self::RequiresEvidence { reason, .. } | Self::Rejected { reason, .. } => Some(reason),
        }
    }

    /// Borrows the primary canonical `ken.coverage-decision/v1` digest when available.
    #[must_use]
    pub fn decision_digest(&self) -> Option<&str> {
        match self {
            Self::Admitted(tok) => tok.decision_digests().first().map(String::as_str),
            Self::RequiresEvidence {
                decision_digest, ..
            }
            | Self::Rejected {
                decision_digest, ..
            } => decision_digest.as_deref(),
        }
    }

    /// Formats a consumer-facing diagnostic obeying [`DiagnosticDisclosurePolicy`].
    #[must_use]
    pub fn consumer_diagnostic(&self) -> ConsumerDiagnostic {
        match self {
            Self::Admitted(tok) => {
                ConsumerDiagnostic::internal("ADMITTED", tok.binding_digest().to_owned())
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
        }
    }
}

/// Complete pure-admission request for one F08 operation variant (`EF07`).
#[derive(Clone, Copy)]
pub struct OperationAdmissionRequest<'a> {
    /// Typed `data-query-ir/v1` plan associated with the operation.
    pub ir: &'a QueryIr,
    /// Concrete operation variant (`ValueQuery`, `Why`, `ExplainDelta`, `SourceRehearsal`).
    pub variant: &'a OperationFootprintVariant,
    /// Semantic relation catalog keyed by relation name.
    pub catalog: &'a BTreeMap<String, RelationMeta>,
    /// Pinned base + companion catalog digest pair.
    pub catalog_pair: &'a PinnedCatalogPair,
    /// Optional explicit `(relation_name, field_id) -> SemanticType` overrides.
    pub field_types: &'a BTreeMap<(String, String), SemanticType>,
    /// Operation-aligned coverage manifests, claims, cut-bound adapters, and source history.
    pub evidence: OperationEvidenceBundle<'a>,
    /// Pinned offline trust snapshot.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Audience grant, scope binding, authorized relations, and disclosure policy.
    pub authorization: &'a CheckedAuthorization,
    /// Explicit injected UTC evaluation timestamp.
    pub evaluation_time: UtcTimestamp,
    /// Whether live revocation freshness was separately confirmed.
    pub live_revocation_verified: bool,
    /// Optional cut- and catalog-bound S05 disjointness evidence.
    pub disjointness_evidence: &'a [ObligationEvidence],
    /// Measure fields requiring S05 disjointness obligations.
    pub required_disjointness_fields: &'a BTreeSet<String>,
    /// Static footprint analysis limits.
    pub footprint_limits: FootprintLimits,
    /// Static predicate domain normalization budget.
    pub domain_budget: DomainBudget,
    /// F06 containment solver configuration.
    pub solver_config: &'a CoverageSolverConfig,
}

/// Single entry inside an [`OperationCoverageMatrix`].
#[derive(Debug, Clone, PartialEq)]
pub struct OperationMatrixEntry {
    /// Operation evaluated.
    pub operation: OperationKind,
    /// Independent admission outcome for this operation.
    pub outcome: OperationAdmissionOutcome,
}

/// Independent operation-by-evidence coverage matrix (`EF07`).
///
/// Retains an independent verdict and refusal per operation rather than collapsing
/// distinct observations behind one artifact-wide badge.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationCoverageMatrix {
    /// Ordered independent admission outcomes in submission order.
    pub entries: Vec<OperationMatrixEntry>,
}

impl OperationCoverageMatrix {
    /// Looks up the first matrix entry for `operation`.
    #[must_use]
    pub fn entry_for(&self, operation: OperationKind) -> Option<&OperationMatrixEntry> {
        self.entries.iter().find(|e| e.operation == operation)
    }

    /// Verifies that no two admitted entries for distinct operations share an admission token.
    ///
    /// # Errors
    ///
    /// Returns [`OperationRefusalReason::OperationTokenMismatch`] if a shared token is detected.
    pub fn verify_distinct_admitted_tokens(&self) -> Result<(), OperationRefusalReason> {
        let admitted: Vec<&OperationAdmissionToken> = self
            .entries
            .iter()
            .filter_map(|e| e.outcome.as_admitted())
            .collect();
        for (idx, left) in admitted.iter().enumerate() {
            for right in admitted.iter().skip(idx.saturating_add(1)) {
                left.verify_not_shared_with(right)?;
            }
        }
        Ok(())
    }
}

/// Evaluates a slice of independent [`OperationAdmissionRequest`]s and returns an
/// [`OperationCoverageMatrix`] retaining every operation's verdict independently.
#[must_use]
pub fn evaluate_operation_matrix(
    requests: &[OperationAdmissionRequest<'_>],
    verifier: &dyn EvidenceVerifier,
) -> OperationCoverageMatrix {
    let entries = requests
        .iter()
        .map(|req| {
            let outcome = admit_operation(req, verifier);
            OperationMatrixEntry {
                operation: req.variant.operation_kind(),
                outcome,
            }
        })
        .collect();
    OperationCoverageMatrix { entries }
}

/// Pure checked admission for any F08 operation variant (`ValueQuery`, `Why`,
/// `ExplainDelta`, `SourceRehearsal`) without touching any `CutProvider` (`EF07`).
pub fn admit_operation(
    request: &OperationAdmissionRequest<'_>,
    verifier: &dyn EvidenceVerifier,
) -> OperationAdmissionOutcome {
    let op = request.variant.operation_kind();
    let policy = request.authorization.disclosure_policy;

    let analysis = match derive_operation_footprint(
        request.ir,
        request.variant,
        request.catalog,
        request.field_types,
        request.footprint_limits,
        request.domain_budget,
    ) {
        Ok(a) => a,
        Err(err) => return map_footprint_error(op, err, policy),
    };

    match request.variant {
        OperationFootprintVariant::ValueQuery {
            subject,
            requested_observations,
        } => admit_value_query(
            request,
            &analysis,
            subject,
            requested_observations,
            verifier,
        ),
        OperationFootprintVariant::Why { subject, .. } => {
            admit_history_operation(request, &analysis, subject, None, verifier)
        }
        OperationFootprintVariant::ExplainDelta { spec } => {
            admit_explain_delta_operation(request, &analysis, spec, verifier)
        }
        OperationFootprintVariant::SourceRehearsal { spec } => admit_history_operation(
            request,
            &analysis,
            &spec.baseline_subject,
            Some(spec),
            verifier,
        ),
    }
}

fn map_footprint_error(
    op: OperationKind,
    err: OperationError,
    policy: DiagnosticDisclosurePolicy,
) -> OperationAdmissionOutcome {
    match err {
        OperationError::IncompatibleDeltaContract { field, detail } => rejected_op(
            op,
            OperationRefusalReason::IncompatibleDeltaContract { field, detail },
            None,
            None,
            policy,
        ),
        OperationError::Footprint(FootprintError::TypeCheck(tc_err))
        | OperationError::Domain(DomainError::Footprint(FootprintError::TypeCheck(tc_err))) => {
            rejected_op(
                op,
                OperationRefusalReason::CheckedAdmissionRefused {
                    reason: CheckedRefusalReason::StaticTypeCheckFailed {
                        detail: tc_err.to_string(),
                    },
                },
                None,
                None,
                policy,
            )
        }
        OperationError::Footprint(FootprintError::ProfileMismatch { field, subject, ir })
        | OperationError::Domain(DomainError::Footprint(FootprintError::ProfileMismatch {
            field,
            subject,
            ir,
        })) => {
            let contract_field = if field == "numericProfile" {
                "numericProfileId"
            } else {
                field
            };
            rejected_op(
                op,
                OperationRefusalReason::CheckedAdmissionRefused {
                    reason: CheckedRefusalReason::ContractBindingMismatch {
                        field: contract_field,
                        detail: format!(
                            "subject.{contract_field} ({subject:?}) disagreed with query IR ({ir:?})"
                        ),
                    },
                },
                None,
                None,
                policy,
            )
        }
        other => rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: other.to_string(),
            },
            None,
            None,
            policy,
        ),
    }
}

fn admit_value_query(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    requested_observations: &[ObservationKind],
    verifier: &dyn EvidenceVerifier,
) -> OperationAdmissionOutcome {
    let policy = request.authorization.disclosure_policy;
    let OperationEvidenceBundle::SingleSubject {
        manifest,
        claim_inputs,
        content_adapter,
        ..
    } = request.evidence
    else {
        return rejected_op(
            OperationKind::Query,
            OperationRefusalReason::InvalidOperationSpec {
                detail: "ValueQuery requires OperationEvidenceBundle::SingleSubject".to_owned(),
            },
            None,
            None,
            policy,
        );
    };

    let checked_req = CheckedAdmissionRequest {
        ir: request.ir,
        operation: OperationKind::Query,
        requested_observations,
        subject,
        catalog: request.catalog,
        catalog_pair: request.catalog_pair,
        field_types: request.field_types,
        manifest,
        claim_inputs,
        trust_snapshot: request.trust_snapshot,
        authorization: request.authorization,
        evaluation_time: request.evaluation_time,
        live_revocation_verified: request.live_revocation_verified,
        disjointness_evidence: request.disjointness_evidence,
        required_disjointness_fields: request.required_disjointness_fields,
        footprint_limits: request.footprint_limits,
        domain_budget: request.domain_budget,
        solver_config: request.solver_config,
    };

    match admit_checked_query(&checked_req, verifier, content_adapter) {
        CheckedAdmissionOutcome::Admitted(ctx) => {
            let binding = AdmittedSubjectCoverageBinding::from_checked_context(&ctx);
            mint_token(
                analysis,
                TokenMintInputs {
                    query_ir_digest: ctx.query_ir_digest().to_owned(),
                    ordered_subjects: vec![subject.clone()],
                    delta_grain_fields: Vec::new(),
                    source_history_digest: None,
                    decision_digests: vec![binding.decision_digest.clone()],
                    accepted_witness_digests: binding.accepted_witness_digests.clone(),
                    audience: ctx.audience().to_owned(),
                    scope_digest: binding.scope_digest.clone(),
                    trust_snapshot_digest: ctx.trust_snapshot_digest().to_owned(),
                    admission_policy_digest: ctx.admission_policy_digest().to_owned(),
                    subject_coverage_bindings: vec![binding],
                    checked_context: Some(ctx),
                },
                policy,
            )
        }
        CheckedAdmissionOutcome::RequiresEvidence {
            reason,
            decision,
            decision_digest,
            disclosure_policy,
        } => OperationAdmissionOutcome::RequiresEvidence {
            operation: OperationKind::Query,
            reason: OperationRefusalReason::CheckedAdmissionRefused { reason },
            decision,
            decision_digest,
            disclosure_policy,
        },
        CheckedAdmissionOutcome::Rejected {
            reason,
            decision,
            decision_digest,
            disclosure_policy,
        } => OperationAdmissionOutcome::Rejected {
            operation: OperationKind::Query,
            reason: OperationRefusalReason::CheckedAdmissionRefused { reason },
            decision,
            decision_digest,
            disclosure_policy,
        },
    }
}

fn admit_history_operation(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    rehearsal_spec: Option<&SourceRehearsalSpec>,
    verifier: &dyn EvidenceVerifier,
) -> OperationAdmissionOutcome {
    let op = analysis.operation;
    let policy = request.authorization.disclosure_policy;

    let OperationEvidenceBundle::SingleSubject {
        manifest,
        claim_inputs,
        content_adapter,
        source_history,
    } = request.evidence
    else {
        return rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: format!("{op:?} requires OperationEvidenceBundle::SingleSubject"),
            },
            None,
            None,
            policy,
        );
    };

    let pre = match check_common_auth_and_trust(request, analysis, subject) {
        Ok(v) => v,
        Err(outcome) => return *outcome,
    };

    let solve_req = VerifyAndSolveRequest {
        footprint: &analysis.footprint,
        manifest,
        claim_inputs,
        trust_snapshot: &pre.validated_snapshot,
        catalog_pair: request.catalog_pair,
        audience: &request.authorization.audience,
        scope_binding: Some(&pre.scope_binding),
        evaluation_time: request.evaluation_time,
        live_revocation_verified: request.live_revocation_verified,
        catalog: request.catalog,
        config: request.solver_config,
    };

    let solve_outcome = match verify_and_solve_coverage(&solve_req, verifier, content_adapter) {
        Ok(o) => o,
        Err(err) => {
            return rejected_op(
                op,
                OperationRefusalReason::InvalidOperationSpec {
                    detail: err.to_string(),
                },
                None,
                None,
                policy,
            );
        }
    };

    finalize_history_solve_outcome(
        request,
        analysis,
        subject,
        rehearsal_spec,
        manifest,
        source_history,
        solve_outcome,
        pre.deferred_requires_evidence,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "private finalizer preserving Rejected-over-RequiresEvidence precedence across coverage, inventory, and deferred prechecks"
)]
fn finalize_history_solve_outcome(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    rehearsal_spec: Option<&SourceRehearsalSpec>,
    manifest: &CoverageManifest,
    source_history: Option<&SourceHistoryInventory>,
    solve_outcome: CoverageSolveOutcome,
    deferred_requires_evidence: Vec<OperationRefusalReason>,
) -> OperationAdmissionOutcome {
    let op = analysis.operation;
    let policy = request.authorization.disclosure_policy;
    match solve_outcome {
        CoverageSolveOutcome::RequiresEvidence {
            decision,
            decision_digest,
            gaps,
            ..
        } => {
            if let Some(inventory) = source_history
                && let Err(reason) =
                    check_source_history_hard_rejections(analysis, subject, manifest, inventory)
            {
                return rejected_op(op, reason, Some(decision), Some(decision_digest), policy);
            }
            if let Some(deferred_reason) = deferred_requires_evidence.into_iter().next() {
                return requires_evidence_op(op, deferred_reason, None, None, policy);
            }
            let reason = if gaps
                .iter()
                .any(|g| matches!(g.kind, CoverageGapKind::MissingResolutionHistory))
            {
                let rel = gaps
                    .first()
                    .map_or_else(|| "unknown".to_owned(), |g| g.relation.clone());
                OperationRefusalReason::MissingResolutionHistory {
                    relation: rel,
                    detail: format!(
                        "{op:?} requires verified Bronze ResolutionHistory coverage (Silver-only coverage cannot discharge)"
                    ),
                }
            } else {
                OperationRefusalReason::CheckedAdmissionRefused {
                    reason: CheckedRefusalReason::CoverageRequiresEvidence {
                        decision_digest: decision_digest.clone(),
                        gaps,
                    },
                }
            };
            requires_evidence_op(op, reason, Some(decision), Some(decision_digest), policy)
        }
        CoverageSolveOutcome::Rejected {
            decision,
            decision_digest,
            rejections,
            ..
        } => rejected_op(
            op,
            OperationRefusalReason::CheckedAdmissionRefused {
                reason: CheckedRefusalReason::CoverageRejected {
                    decision_digest: decision_digest.clone(),
                    rejections,
                },
            },
            Some(decision),
            Some(decision_digest),
            policy,
        ),
        CoverageSolveOutcome::Established {
            decision,
            decision_digest,
            proposal,
            ..
        } => admit_established_history_with_inventory(
            request,
            analysis,
            subject,
            rehearsal_spec,
            source_history,
            decision,
            decision_digest,
            &proposal,
            deferred_requires_evidence,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "private finalizer binding verified Bronze decision, inventory, witnesses, and deferred prechecks"
)]
fn admit_established_history_with_inventory(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    rehearsal_spec: Option<&SourceRehearsalSpec>,
    source_history: Option<&SourceHistoryInventory>,
    decision: CoverageDecision,
    decision_digest: String,
    proposal: &CoveragePlanProposal,
    deferred_requires_evidence: Vec<OperationRefusalReason>,
) -> OperationAdmissionOutcome {
    let op = analysis.operation;
    let policy = request.authorization.disclosure_policy;
    let Some(inventory) = source_history else {
        if let Some(deferred_reason) = deferred_requires_evidence.into_iter().next() {
            return requires_evidence_op(op, deferred_reason, None, None, policy);
        }
        let rel = analysis
            .footprint
            .requirements
            .first()
            .map_or_else(|| "unknown".to_owned(), |r| r.relation.clone());
        return requires_evidence_op(
            op,
            OperationRefusalReason::MissingResolutionHistory {
                relation: rel,
                detail: format!(
                    "{op:?} requires verified per-role source-history inventory (winning, considered, excluded, retracted, tombstoned)"
                ),
            },
            Some(decision),
            Some(decision_digest),
            policy,
        );
    };

    let verified_history_digests = collect_verified_history_digests(analysis, proposal);

    let history_digest = match verify_source_history_inventory(
        analysis,
        subject,
        inventory,
        rehearsal_spec,
        &verified_history_digests,
    ) {
        Ok(digest) => digest,
        Err((is_rejected, reason)) => {
            if is_rejected {
                return rejected_op(op, reason, Some(decision), Some(decision_digest), policy);
            }
            if let Some(deferred_reason) = deferred_requires_evidence.into_iter().next() {
                return requires_evidence_op(op, deferred_reason, None, None, policy);
            }
            return requires_evidence_op(op, reason, Some(decision), Some(decision_digest), policy);
        }
    };

    let query_ir_digest = match query_ir_digest_hex(request.ir) {
        Ok(d) => d,
        Err(err) => {
            return rejected_op(
                op,
                OperationRefusalReason::InvalidOperationSpec {
                    detail: err.to_string(),
                },
                None,
                None,
                policy,
            );
        }
    };

    if let Some(deferred_reason) = deferred_requires_evidence.into_iter().next() {
        return requires_evidence_op(op, deferred_reason, None, None, policy);
    }

    let binding = AdmittedSubjectCoverageBinding::from_proposal(
        proposal,
        decision_digest.clone(),
        analysis.footprint.requested_observations.clone(),
        subject.scope_digest.clone(),
    );
    mint_token(
        analysis,
        TokenMintInputs {
            query_ir_digest,
            ordered_subjects: vec![subject.clone()],
            delta_grain_fields: Vec::new(),
            source_history_digest: Some(history_digest),
            decision_digests: vec![decision_digest],
            accepted_witness_digests: binding.accepted_witness_digests.clone(),
            audience: request.authorization.audience.clone(),
            scope_digest: subject.scope_digest.clone(),
            trust_snapshot_digest: request.solver_config.trust_profile_digest.clone(),
            admission_policy_digest: request.solver_config.admission_policy_digest.clone(),
            subject_coverage_bindings: vec![binding],
            checked_context: None,
        },
        policy,
    )
}

fn collect_verified_history_digests<'a>(
    analysis: &OperationFootprintAnalysis,
    proposal: &'a CoveragePlanProposal,
) -> BTreeSet<&'a str> {
    let history_req_ids: BTreeSet<&str> = analysis
        .footprint
        .requirements
        .iter()
        .filter(|req| req.layer == Layer::Bronze && req.kind == CompletenessKind::ResolutionHistory)
        .map(|req| req.id.as_str())
        .collect();
    proposal
        .requirement_plans()
        .iter()
        .filter(|plan| history_req_ids.contains(plan.requirement_id()))
        .flat_map(|plan| plan.assignments().iter())
        .filter(|assignment| {
            assignment.supplier_completeness_kind() == CompletenessKind::ResolutionHistory
        })
        .map(CellAssignment::supplier_content_digest)
        .collect()
}

fn admit_explain_delta_operation(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    spec: &DeltaComparisonSpec,
    verifier: &dyn EvidenceVerifier,
) -> OperationAdmissionOutcome {
    let op = OperationKind::ExplainDelta;
    let policy = request.authorization.disclosure_policy;

    let OperationEvidenceBundle::OrderedPair {
        before,
        after,
        observed_values_equal,
    } = request.evidence
    else {
        return rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: "ExplainDelta requires OperationEvidenceBundle::OrderedPair".to_owned(),
            },
            None,
            None,
            policy,
        );
    };

    let (before_pre, after_pre) = match combine_delta_outcomes(
        check_common_auth_and_trust(request, analysis, &spec.before_subject),
        check_common_auth_and_trust(request, analysis, &spec.after_subject),
    ) {
        Ok(pair) => pair,
        Err(outcome) => return *outcome,
    };
    let scope_binding = before_pre.scope_binding;
    let validated_snapshot = before_pre.validated_snapshot;
    let mut deferred_requires_evidence = before_pre.deferred_requires_evidence;
    deferred_requires_evidence.extend(after_pre.deferred_requires_evidence);

    let (Some(before_fp), Some(after_fp)) = (&analysis.before_footprint, &analysis.after_footprint)
    else {
        return rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: "ExplainDelta analysis missing per-side sub-footprints".to_owned(),
            },
            None,
            None,
            policy,
        );
    };

    let agg_equal = observed_values_equal.unwrap_or(false);
    let before_result = evaluate_delta_side(
        DeltaSubjectSlot::Before,
        before_fp,
        before,
        agg_equal,
        &validated_snapshot,
        &scope_binding,
        request,
        verifier,
    );
    let after_result = evaluate_delta_side(
        DeltaSubjectSlot::After,
        after_fp,
        after,
        agg_equal,
        &validated_snapshot,
        &scope_binding,
        request,
        verifier,
    );

    finalize_explain_delta_admission(
        request,
        analysis,
        spec,
        before_result,
        after_result,
        deferred_requires_evidence,
    )
}

fn finalize_explain_delta_admission(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    spec: &DeltaComparisonSpec,
    before_result: Result<AdmittedSubjectCoverageBinding, Box<OperationAdmissionOutcome>>,
    after_result: Result<AdmittedSubjectCoverageBinding, Box<OperationAdmissionOutcome>>,
    deferred_requires_evidence: Vec<OperationRefusalReason>,
) -> OperationAdmissionOutcome {
    let op = OperationKind::ExplainDelta;
    let policy = request.authorization.disclosure_policy;
    let (before_binding, after_binding) = match combine_delta_outcomes(before_result, after_result)
    {
        Ok(pair) => pair,
        Err(outcome) => {
            if outcome.status() == CoverageDecisionStatus::Rejected {
                return *outcome;
            }
            if let Some(deferred_reason) = deferred_requires_evidence.into_iter().next() {
                return requires_evidence_op(op, deferred_reason, None, None, policy);
            }
            return *outcome;
        }
    };

    let query_ir_digest = match query_ir_digest_hex(request.ir) {
        Ok(d) => d,
        Err(err) => {
            return rejected_op(
                op,
                OperationRefusalReason::InvalidOperationSpec {
                    detail: err.to_string(),
                },
                None,
                None,
                policy,
            );
        }
    };

    if let Some(deferred_reason) = deferred_requires_evidence.into_iter().next() {
        return requires_evidence_op(op, deferred_reason, None, None, policy);
    }

    let mut all_witnesses: BTreeSet<String> = before_binding
        .accepted_witness_digests
        .iter()
        .cloned()
        .collect();
    all_witnesses.extend(after_binding.accepted_witness_digests.iter().cloned());
    let decision_digests = vec![
        before_binding.decision_digest.clone(),
        after_binding.decision_digest.clone(),
    ];

    mint_token(
        analysis,
        TokenMintInputs {
            query_ir_digest,
            ordered_subjects: vec![spec.before_subject.clone(), spec.after_subject.clone()],
            delta_grain_fields: spec.grain_fields.clone(),
            source_history_digest: None,
            decision_digests,
            accepted_witness_digests: all_witnesses.into_iter().collect(),
            audience: request.authorization.audience.clone(),
            scope_digest: spec.before_subject.scope_digest.clone(),
            trust_snapshot_digest: request.solver_config.trust_profile_digest.clone(),
            admission_policy_digest: request.solver_config.admission_policy_digest.clone(),
            subject_coverage_bindings: vec![before_binding, after_binding],
            checked_context: None,
        },
        policy,
    )
}

fn combine_delta_outcomes<T>(
    before: Result<T, Box<OperationAdmissionOutcome>>,
    after: Result<T, Box<OperationAdmissionOutcome>>,
) -> Result<(T, T), Box<OperationAdmissionOutcome>> {
    match (before, after) {
        (Ok(b), Ok(a)) => Ok((b, a)),
        (Err(out), _) | (_, Err(out)) if out.status() == CoverageDecisionStatus::Rejected => {
            Err(out)
        }
        (Err(out), _) | (_, Err(out)) => Err(out),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "private delta-side evaluator preserving Rejected-over-RequiresEvidence precedence"
)]
fn evaluate_delta_side(
    slot: DeltaSubjectSlot,
    side_fp: &crate::evidence::EvidenceFootprint,
    side_input: Option<SubjectEvidenceInput<'_>>,
    agg_equal: bool,
    validated_snapshot: &TrustSnapshot,
    scope_binding: &ScopeBinding,
    request: &OperationAdmissionRequest<'_>,
    verifier: &dyn EvidenceVerifier,
) -> Result<AdmittedSubjectCoverageBinding, Box<OperationAdmissionOutcome>> {
    match side_input {
        Some(input) => solve_delta_side(
            slot,
            side_fp,
            input,
            validated_snapshot,
            scope_binding,
            request,
            verifier,
        ),
        None => Err(Box::new(missing_delta_population_outcome(
            slot,
            agg_equal,
            request.authorization.disclosure_policy,
        ))),
    }
}

fn missing_delta_population_outcome(
    slot: DeltaSubjectSlot,
    agg_equal: bool,
    policy: DiagnosticDisclosurePolicy,
) -> OperationAdmissionOutcome {
    let side = match slot {
        DeltaSubjectSlot::Before => "before",
        DeltaSubjectSlot::After => "after",
    };
    requires_evidence_op(
        OperationKind::ExplainDelta,
        OperationRefusalReason::MissingDeltaPopulation {
            slot,
            aggregate_totals_equal: agg_equal,
            detail: missing_delta_pop_message(side, agg_equal),
        },
        None,
        None,
        policy,
    )
}

fn missing_delta_pop_message(side: &str, agg_equal: bool) -> String {
    if agg_equal {
        format!(
            "per-grain EXPLAIN DELTA requires verified {side} population even when aggregate totals are equal"
        )
    } else {
        format!("per-grain EXPLAIN DELTA requires verified {side} population")
    }
}

fn solve_delta_side(
    slot: DeltaSubjectSlot,
    side_fp: &crate::evidence::EvidenceFootprint,
    side_input: SubjectEvidenceInput<'_>,
    validated_snapshot: &TrustSnapshot,
    scope_binding: &ScopeBinding,
    request: &OperationAdmissionRequest<'_>,
    verifier: &dyn EvidenceVerifier,
) -> Result<AdmittedSubjectCoverageBinding, Box<OperationAdmissionOutcome>> {
    let policy = request.authorization.disclosure_policy;
    let solve_req = VerifyAndSolveRequest {
        footprint: side_fp,
        manifest: side_input.manifest,
        claim_inputs: side_input.claim_inputs,
        trust_snapshot: validated_snapshot,
        catalog_pair: request.catalog_pair,
        audience: &request.authorization.audience,
        scope_binding: Some(scope_binding),
        evaluation_time: request.evaluation_time,
        live_revocation_verified: request.live_revocation_verified,
        catalog: request.catalog,
        config: request.solver_config,
    };

    let outcome = verify_and_solve_coverage(&solve_req, verifier, side_input.content_adapter)
        .map_err(|err| {
            Box::new(rejected_op(
                OperationKind::ExplainDelta,
                OperationRefusalReason::InvalidOperationSpec {
                    detail: err.to_string(),
                },
                None,
                None,
                policy,
            ))
        })?;

    match outcome {
        CoverageSolveOutcome::Established {
            decision_digest,
            proposal,
            ..
        } => Ok(AdmittedSubjectCoverageBinding::from_proposal(
            &proposal,
            decision_digest,
            side_fp.requested_observations.clone(),
            scope_binding.scope_digest().to_owned(),
        )),
        CoverageSolveOutcome::RequiresEvidence {
            decision,
            decision_digest,
            gaps,
            ..
        } => Err(Box::new(requires_evidence_op(
            OperationKind::ExplainDelta,
            OperationRefusalReason::DeltaSideRequiresEvidence {
                slot,
                decision_digest: decision_digest.clone(),
                gaps,
            },
            Some(decision),
            Some(decision_digest),
            policy,
        ))),
        CoverageSolveOutcome::Rejected {
            decision,
            decision_digest,
            rejections,
            ..
        } => Err(Box::new(rejected_op(
            OperationKind::ExplainDelta,
            OperationRefusalReason::DeltaSideRejected {
                slot,
                decision_digest: decision_digest.clone(),
                rejections,
            },
            Some(decision),
            Some(decision_digest),
            policy,
        ))),
    }
}

fn validate_source_history_binding(
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    inventory: &SourceHistoryInventory,
) -> Result<(SourceHistoryInventory, String), OperationRefusalReason> {
    let canonical =
        inventory
            .canonicalize()
            .map_err(|err| OperationRefusalReason::InvalidOperationSpec {
                detail: err.to_string(),
            })?;

    let expected_rel = analysis
        .footprint
        .requirements
        .first()
        .map_or("", |r| r.relation.as_str());
    if canonical.relation != expected_rel || canonical.cut_digest != subject.native_cut_digest {
        return Err(OperationRefusalReason::InvalidOperationSpec {
            detail: format!(
                "source history inventory ({}, {}) disagreed with bound subject ({}, {})",
                canonical.relation, canonical.cut_digest, expected_rel, subject.native_cut_digest
            ),
        });
    }

    let history_digest = canonical.canonical_digest_hex().map_err(|err| {
        OperationRefusalReason::InvalidOperationSpec {
            detail: err.to_string(),
        }
    })?;
    Ok((canonical, history_digest))
}

fn check_source_history_hard_rejections(
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    manifest: &CoverageManifest,
    inventory: &SourceHistoryInventory,
) -> Result<(), OperationRefusalReason> {
    let (canonical, history_digest) =
        validate_source_history_binding(analysis, subject, inventory)?;

    let mut saw_local_bronze_history = false;
    let mut saw_unresolved_bronze_history = false;
    let mut matched_local_bronze_history = false;
    for seg in &manifest.segments {
        if seg.layer == Layer::Bronze
            && seg.completeness_kind == CompletenessKind::ResolutionHistory
            && seg.relation == canonical.relation
        {
            match &seg.content_ref {
                ContentRef::Local { content_digest, .. } => {
                    saw_local_bronze_history = true;
                    if content_digest == &history_digest {
                        matched_local_bronze_history = true;
                    }
                }
                ContentRef::ExternalUnresolved { .. } => {
                    saw_unresolved_bronze_history = true;
                }
            }
        }
    }
    if saw_local_bronze_history && !saw_unresolved_bronze_history && !matched_local_bronze_history {
        return Err(OperationRefusalReason::CheckedAdmissionRefused {
            reason: CheckedRefusalReason::ContractBindingMismatch {
                field: "sourceHistoryDigest",
                detail: format!(
                    "source history inventory digest {history_digest} is not covered by any Bronze ResolutionHistory segment in manifest"
                ),
            },
        });
    }
    Ok(())
}

fn verify_source_history_inventory(
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    inventory: &SourceHistoryInventory,
    rehearsal_spec: Option<&SourceRehearsalSpec>,
    verified_history_digests: &BTreeSet<&str>,
) -> Result<String, (bool, OperationRefusalReason)> {
    let (canonical, history_digest) = validate_source_history_binding(analysis, subject, inventory)
        .map_err(|reason| (true, reason))?;

    if !verified_history_digests.contains(history_digest.as_str()) {
        return Err((
            true,
            OperationRefusalReason::CheckedAdmissionRefused {
                reason: CheckedRefusalReason::ContractBindingMismatch {
                    field: "sourceHistoryDigest",
                    detail: format!(
                        "source history inventory digest {history_digest} is not covered by any verified Bronze ResolutionHistory witness"
                    ),
                },
            },
        ));
    }

    let fact_ids = collect_required_history_facts(analysis, &canonical, &canonical.relation)?;
    verify_fact_roles(&canonical, &fact_ids, &analysis.required_source_roles)?;

    if let Some(spec) = rehearsal_spec {
        for target in &spec.targets {
            if !canonical.contains_complete_assertion(&target.fact_id, &target.run, target.seq) {
                return Err((
                    false,
                    OperationRefusalReason::MissingRetractionTarget {
                        fact_id: target.fact_id.clone(),
                        run: target.run.clone(),
                        seq: target.seq,
                        detail: format!(
                            "retraction target ({}, {}, {}) is absent from complete source history",
                            target.fact_id, target.run, target.seq
                        ),
                    },
                ));
            }
        }
    }

    Ok(history_digest)
}

fn collect_required_history_facts<'a>(
    analysis: &'a OperationFootprintAnalysis,
    canonical: &'a SourceHistoryInventory,
    expected_rel: &str,
) -> Result<Vec<&'a str>, (bool, OperationRefusalReason)> {
    let fact_ids: Vec<&str> = if analysis.required_fact_ids.is_empty() {
        let unique: BTreeSet<&str> = canonical
            .entries
            .iter()
            .map(|e| e.fact_id.as_str())
            .collect();
        unique.into_iter().collect()
    } else {
        analysis
            .required_fact_ids
            .iter()
            .map(String::as_str)
            .collect()
    };
    if fact_ids.is_empty() {
        return Err((
            false,
            OperationRefusalReason::MissingResolutionHistory {
                relation: expected_rel.to_owned(),
                detail:
                    "source history inventory contains no resolution records for selected facts"
                        .to_owned(),
            },
        ));
    }
    Ok(fact_ids)
}

fn verify_fact_roles(
    canonical: &SourceHistoryInventory,
    fact_ids: &[&str],
    required_roles: &[SourceHistoryRole],
) -> Result<(), (bool, OperationRefusalReason)> {
    for &fact_id in fact_ids {
        for &role in required_roles {
            match canonical.role_entry(fact_id, role) {
                None
                | Some(crate::operations::spec::SourceRoleEntry {
                    state: SourceRoleCoverageState::Missing,
                    ..
                }) => {
                    return Err((
                        false,
                        OperationRefusalReason::MissingSourceHistoryRole {
                            fact_id: fact_id.to_owned(),
                            role,
                            detail: format!(
                                "source history role {role:?} is missing for fact {fact_id:?}"
                            ),
                        },
                    ));
                }
                Some(crate::operations::spec::SourceRoleEntry {
                    state: SourceRoleCoverageState::Redacted,
                    ..
                }) => {
                    return Err((
                        false,
                        OperationRefusalReason::RedactedEvidenceUnavailable {
                            fact_id: fact_id.to_owned(),
                            role,
                            detail: format!(
                                "source history role {role:?} for fact {fact_id:?} is redacted and cannot establish absence"
                            ),
                        },
                    ));
                }
                Some(crate::operations::spec::SourceRoleEntry {
                    state: SourceRoleCoverageState::Complete,
                    ..
                }) => {}
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
struct CommonPrecheckArtifacts {
    scope_binding: ScopeBinding,
    validated_snapshot: TrustSnapshot,
    deferred_requires_evidence: Vec<OperationRefusalReason>,
}

fn check_common_auth_and_trust(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
) -> Result<CommonPrecheckArtifacts, Box<OperationAdmissionOutcome>> {
    let op = analysis.operation;
    let policy = request.authorization.disclosure_policy;
    let scope_binding = check_operation_authorization(request, analysis, subject, op, policy)?;
    typecheck_query_ir(request.ir, request.catalog).map_err(|err| {
        Box::new(rejected_op(
            op,
            OperationRefusalReason::CheckedAdmissionRefused {
                reason: CheckedRefusalReason::StaticTypeCheckFailed {
                    detail: err.to_string(),
                },
            },
            None,
            None,
            policy,
        ))
    })?;
    check_subject_contract_bindings(request, op, subject, policy)?;
    let mut deferred_requires_evidence = Vec::new();
    let validated_snapshot =
        check_operation_trust_snapshot(request, op, policy, &mut deferred_requires_evidence)?;
    check_operation_disjointness_obligations(
        request,
        op,
        subject,
        policy,
        &mut deferred_requires_evidence,
    )?;
    Ok(CommonPrecheckArtifacts {
        scope_binding,
        validated_snapshot,
        deferred_requires_evidence,
    })
}

fn check_operation_authorization(
    request: &OperationAdmissionRequest<'_>,
    analysis: &OperationFootprintAnalysis,
    subject: &EvidenceSubject,
    op: OperationKind,
    policy: DiagnosticDisclosurePolicy,
) -> Result<ScopeBinding, Box<OperationAdmissionOutcome>> {
    if request.authorization.grant != AudienceGrant::Entitled {
        return Err(Box::new(rejected_op(
            op,
            OperationRefusalReason::AccessDenied {
                reason: AccessDenialKind::AudienceNotEntitled,
                detail: format!(
                    "audience {:?} is not entitled to execute {op:?}",
                    request.authorization.audience
                ),
            },
            None,
            None,
            policy,
        )));
    }

    let scope_binding = request.authorization.scope_binding().map_err(|err| {
        Box::new(rejected_op(
            op,
            OperationRefusalReason::AccessDenied {
                reason: AccessDenialKind::ScopeBindingMismatch,
                detail: err.to_string(),
            },
            None,
            None,
            policy,
        ))
    })?;
    if scope_binding.scope_digest() != subject.scope_digest {
        return Err(Box::new(rejected_op(
            op,
            OperationRefusalReason::AccessDenied {
                reason: AccessDenialKind::ScopeBindingMismatch,
                detail: "authorization scope digest disagreed with subject.scopeDigest".to_owned(),
            },
            None,
            None,
            policy,
        )));
    }

    for obs in &analysis.footprint.requested_observations {
        if !request.authorization.permitted_observations.contains(obs) {
            return Err(Box::new(rejected_op(
                op,
                OperationRefusalReason::AccessDenied {
                    reason: AccessDenialKind::ObservationNotPermitted,
                    detail: format!(
                        "observation {obs:?} is not permitted for audience {:?}",
                        request.authorization.audience
                    ),
                },
                None,
                None,
                policy,
            )));
        }
    }

    for req in &analysis.footprint.requirements {
        if !request
            .authorization
            .authorized_relations
            .contains(&req.relation)
        {
            return Err(Box::new(rejected_op(
                op,
                OperationRefusalReason::AccessDenied {
                    reason: AccessDenialKind::RelationScopeDenied,
                    detail: format!(
                        "relation {:?} is not authorized in execution scope",
                        req.relation
                    ),
                },
                None,
                None,
                policy,
            )));
        }
    }
    Ok(scope_binding)
}

fn check_operation_trust_snapshot(
    request: &OperationAdmissionRequest<'_>,
    op: OperationKind,
    policy: DiagnosticDisclosurePolicy,
    deferred_requires_evidence: &mut Vec<OperationRefusalReason>,
) -> Result<TrustSnapshot, Box<OperationAdmissionOutcome>> {
    let validated_snapshot = validate_trust_snapshot(
        request.trust_snapshot,
        &request.solver_config.evidence_limits,
    )
    .map_err(|err| {
        Box::new(rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: err.to_string(),
            },
            None,
            None,
            policy,
        ))
    })?;
    let snap_digest = trust_snapshot_digest_hex(&validated_snapshot).map_err(|err| {
        Box::new(rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: err.to_string(),
            },
            None,
            None,
            policy,
        ))
    })?;
    if request.solver_config.trust_profile_digest != snap_digest {
        return Err(Box::new(rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: "solver_config.trust_profile_digest disagreed with trust snapshot"
                    .to_owned(),
            },
            None,
            None,
            policy,
        )));
    }
    let snapshot_window = validated_snapshot.validity_window().map_err(|err| {
        Box::new(rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: err.to_string(),
            },
            None,
            None,
            policy,
        ))
    })?;
    if snapshot_window.status_at(request.evaluation_time) != WindowStatus::Active {
        deferred_requires_evidence.push(OperationRefusalReason::CheckedAdmissionRefused {
            reason: CheckedRefusalReason::ValidityWindowExpired {
                detail: format!(
                    "trust snapshot validity window [{}, {}) is not active at {}",
                    snapshot_window.valid_from(),
                    snapshot_window.valid_until(),
                    request.evaluation_time
                ),
            },
        });
    }
    if validated_snapshot.freshness_policy == FreshnessPolicy::RequireLiveRevocation
        && !request.live_revocation_verified
    {
        deferred_requires_evidence.push(OperationRefusalReason::CheckedAdmissionRefused {
            reason: CheckedRefusalReason::ValidityWindowExpired {
                detail: "live revocation freshness is required by trust snapshot policy".to_owned(),
            },
        });
    }
    Ok(validated_snapshot)
}

fn check_subject_contract_bindings(
    request: &OperationAdmissionRequest<'_>,
    op: OperationKind,
    subject: &EvidenceSubject,
    policy: DiagnosticDisclosurePolicy,
) -> Result<(), Box<OperationAdmissionOutcome>> {
    if subject.catalog_digest != request.catalog_pair.base_catalog_digest() {
        return Err(contract_binding_mismatch(
            op,
            "catalogDigest",
            "subject.catalogDigest disagreed with pinned base catalog digest",
            policy,
        ));
    }
    if subject.evidence_catalog_digest.as_deref()
        != Some(request.catalog_pair.evidence_catalog_digest())
    {
        return Err(contract_binding_mismatch(
            op,
            "evidenceCatalogDigest",
            "subject.evidenceCatalogDigest disagreed with pinned companion digest",
            policy,
        ));
    }
    if subject.numeric_profile_id != request.ir.numeric_profile {
        return Err(contract_binding_mismatch(
            op,
            "numericProfileId",
            "subject.numericProfileId disagreed with query IR numericProfile",
            policy,
        ));
    }
    if subject.execution_profile != request.ir.execution_profile {
        return Err(contract_binding_mismatch(
            op,
            "executionProfile",
            "subject.executionProfile disagreed with query IR executionProfile",
            policy,
        ));
    }
    let profile = match request.ir.numeric_profile.as_str() {
        EXACT_PROFILE_ID => NumericProfile::ExactV1,
        KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
        other => {
            return Err(contract_binding_mismatch(
                op,
                "numericProfileId",
                format!("unsupported numeric profile {other:?}"),
                policy,
            ));
        }
    };
    let expected_numeric_digest = profile_digest_hex(profile).map_err(|err| {
        contract_binding_mismatch(op, "numericProfileDigest", err.to_string(), policy)
    })?;
    if subject.numeric_profile_digest != expected_numeric_digest {
        return Err(contract_binding_mismatch(
            op,
            "numericProfileDigest",
            "subject.numericProfileDigest disagreed with canonical profile digest",
            policy,
        ));
    }
    Ok(())
}

fn contract_binding_mismatch(
    op: OperationKind,
    field: &'static str,
    detail: impl Into<String>,
    policy: DiagnosticDisclosurePolicy,
) -> Box<OperationAdmissionOutcome> {
    Box::new(rejected_op(
        op,
        OperationRefusalReason::CheckedAdmissionRefused {
            reason: CheckedRefusalReason::ContractBindingMismatch {
                field,
                detail: detail.into(),
            },
        },
        None,
        None,
        policy,
    ))
}

fn check_operation_disjointness_obligations(
    request: &OperationAdmissionRequest<'_>,
    op: OperationKind,
    subject: &EvidenceSubject,
    policy: DiagnosticDisclosurePolicy,
    deferred_requires_evidence: &mut Vec<OperationRefusalReason>,
) -> Result<(), Box<OperationAdmissionOutcome>> {
    if request.required_disjointness_fields.is_empty() {
        return Ok(());
    }
    match admit_query(
        request.ir,
        request.catalog,
        &subject.native_cut_digest,
        &subject.catalog_digest,
        request.disjointness_evidence,
        request.required_disjointness_fields,
    ) {
        Ok(AdmissionOutcome::Admitted(_)) => Ok(()),
        Ok(AdmissionOutcome::Refused { obligations, .. }) => {
            deferred_requires_evidence.push(OperationRefusalReason::CheckedAdmissionRefused {
                reason: CheckedRefusalReason::OpenDisjointnessObligations { obligations },
            });
            Ok(())
        }
        Err(err) => Err(Box::new(rejected_op(
            op,
            OperationRefusalReason::InvalidOperationSpec {
                detail: err.to_string(),
            },
            None,
            None,
            policy,
        ))),
    }
}

struct TokenMintInputs {
    query_ir_digest: String,
    ordered_subjects: Vec<EvidenceSubject>,
    delta_grain_fields: Vec<String>,
    source_history_digest: Option<String>,
    decision_digests: Vec<String>,
    accepted_witness_digests: Vec<String>,
    audience: String,
    scope_digest: String,
    trust_snapshot_digest: String,
    admission_policy_digest: String,
    subject_coverage_bindings: Vec<AdmittedSubjectCoverageBinding>,
    checked_context: Option<Box<CheckedExecutionContext>>,
}

fn mint_token(
    analysis: &OperationFootprintAnalysis,
    inputs: TokenMintInputs,
    policy: DiagnosticDisclosurePolicy,
) -> OperationAdmissionOutcome {
    let bindings_json: Vec<serde_json::Value> = inputs
        .subject_coverage_bindings
        .iter()
        .map(|b| {
            json!({
                "acceptedWitnessDigests": b.accepted_witness_digests,
                "decisionDigest": b.decision_digest,
                "footprintDigest": b.footprint_digest,
                "manifestDigest": b.manifest_digest,
                "requestedObservations": b.requested_observations,
                "scopeDigest": b.scope_digest,
                "selectedAlternativeId": b.selected_alternative_id,
                "selectedSegmentIds": b.selected_segment_ids,
            })
        })
        .collect();
    let payload = json!({
        "acceptedWitnessDigests": inputs.accepted_witness_digests,
        "admissionPolicyDigest": inputs.admission_policy_digest,
        "audience": inputs.audience,
        "decisionDigests": inputs.decision_digests,
        "deltaGrainFields": inputs.delta_grain_fields,
        "explanationVersion": analysis.explanation_version,
        "footprintDigest": analysis.footprint_digest,
        "format": OPERATION_ADMISSION_TOKEN_DOMAIN,
        "operation": analysis.operation,
        "operationBindingDigest": analysis.operation_binding_digest,
        "orderedSubjects": inputs.ordered_subjects,
        "queryIrDigest": inputs.query_ir_digest,
        "requestedObservations": analysis.footprint.requested_observations,
        "scenarioDigest": analysis.scenario_digest,
        "scopeDigest": inputs.scope_digest,
        "selectorDigest": analysis.selector_digest,
        "sourceHistoryDigest": inputs.source_history_digest,
        "subjectCoverageBindings": bindings_json,
        "trustSnapshotDigest": inputs.trust_snapshot_digest,
    });
    let binding_digest = match domain_digest_hex(OPERATION_ADMISSION_TOKEN_DOMAIN, &payload) {
        Ok(d) => d,
        Err(err) => {
            return rejected_op(
                analysis.operation,
                OperationRefusalReason::InvalidOperationSpec {
                    detail: err.to_string(),
                },
                None,
                None,
                policy,
            );
        }
    };

    OperationAdmissionOutcome::Admitted(Box::new(OperationAdmissionToken {
        binding_digest,
        operation: analysis.operation,
        query_ir_digest: inputs.query_ir_digest,
        footprint_digest: analysis.footprint_digest.clone(),
        operation_binding_digest: analysis.operation_binding_digest.clone(),
        ordered_subjects: inputs.ordered_subjects,
        requested_observations: analysis.footprint.requested_observations.clone(),
        explanation_version: analysis.explanation_version.clone(),
        selector_digest: analysis.selector_digest.clone(),
        scenario_digest: analysis.scenario_digest.clone(),
        delta_grain_fields: inputs.delta_grain_fields,
        source_history_digest: inputs.source_history_digest,
        decision_digests: inputs.decision_digests,
        accepted_witness_digests: inputs.accepted_witness_digests,
        audience: inputs.audience,
        scope_digest: inputs.scope_digest,
        trust_snapshot_digest: inputs.trust_snapshot_digest,
        admission_policy_digest: inputs.admission_policy_digest,
        subject_coverage_bindings: inputs.subject_coverage_bindings,
        checked_context: inputs.checked_context,
    }))
}

fn rejected_op(
    operation: OperationKind,
    reason: OperationRefusalReason,
    decision: Option<CoverageDecision>,
    decision_digest: Option<String>,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> OperationAdmissionOutcome {
    OperationAdmissionOutcome::Rejected {
        operation,
        reason,
        decision,
        decision_digest,
        disclosure_policy,
    }
}

fn requires_evidence_op(
    operation: OperationKind,
    reason: OperationRefusalReason,
    decision: Option<CoverageDecision>,
    decision_digest: Option<String>,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> OperationAdmissionOutcome {
    OperationAdmissionOutcome::RequiresEvidence {
        operation,
        reason,
        decision,
        decision_digest,
        disclosure_policy,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests fail loudly"
)]
mod tests {
    use super::*;
    use crate::containment::{CutBoundSegmentStore, ProofBudget};
    use crate::evidence::{
        AuthorityKind, CompletenessKind, DEFAULT_EVIDENCE_RULESET_VERSION,
        EVIDENCE_FOOTPRINT_DOMAIN, EVIDENCE_REQUIREMENT_DOMAIN, EvidenceLimits,
        EvidenceRequirement, PopulationDomain, RequirementQualifiers,
    };
    use crate::ir::Layer;
    use crate::sql::parse_sql_to_ir;
    use crate::trust::{
        AuthorityScope, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        TRUST_SNAPSHOT_DOMAIN, TrustedAuthority, TrustedKey,
    };
    use crate::typecheck::{FieldMeta, MeasureLaw};

    const CUT_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const BASE_CAT: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const COMP_CAT: &str = "4444444444444444444444444444444444444444444444444444444444444444";
    const POLICY_DIGEST: &str = "6666666666666666666666666666666666666666666666666666666666666666";
    const AUDIENCE: &str = "audience:internal-analytics";
    const SCOPE: &str = "repo=flyingrobots/ken;layer=silver";
    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
    const KEY_SECRET: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn sample_catalog_with_ratio() -> BTreeMap<String, RelationMeta> {
        let mut fields = BTreeMap::new();
        fields.insert(
            "day".to_owned(),
            FieldMeta {
                field_id: "day".to_owned(),
                quantity_kind: "date".to_owned(),
                unit: "day".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
        fields.insert(
            "views".to_owned(),
            FieldMeta {
                field_id: "views".to_owned(),
                quantity_kind: "count".to_owned(),
                unit: "count".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::Sum,
                additive_across: BTreeSet::from(["day".to_owned()]),
            },
        );
        fields.insert(
            "ctr".to_owned(),
            FieldMeta {
                field_id: "ctr".to_owned(),
                quantity_kind: "ratio".to_owned(),
                unit: "1".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::Ratio,
                additive_across: BTreeSet::new(),
            },
        );
        BTreeMap::from([(
            "metrics".to_owned(),
            RelationMeta {
                name: "metrics".to_owned(),
                grain: vec!["day".to_owned()],
                fields,
            },
        )])
    }

    fn sample_subject() -> EvidenceSubject {
        let scope = ScopeBinding::new(AUDIENCE, SCOPE).unwrap();
        EvidenceSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: "flyingrobots/ken".to_owned(),
            native_cut_digest: CUT_DIGEST.to_owned(),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: BASE_CAT.to_owned(),
            evidence_catalog_digest: Some(COMP_CAT.to_owned()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: profile_digest_hex(NumericProfile::ExactV1).unwrap(),
            execution_profile: crate::ir::DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        }
    }

    fn sample_snapshot() -> (TrustSnapshot, String) {
        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key("k1", KEN_HMAC_SHA256_ALG, KEY_SECRET)
            .unwrap();
        let mut snap = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "snap-1".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: "issuer-1".to_owned(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![AuthorityKind::Attested],
                    allowed_verifier_profiles: vec!["vp-1".to_owned()],
                    allowed_providers: vec!["parley-vous".to_owned()],
                    allowed_namespaces: vec!["flyingrobots/ken".to_owned()],
                    allowed_audiences: vec![AUDIENCE.to_owned()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec!["metrics".to_owned()],
                    allowed_claim_kinds: vec![CompletenessKind::ResolutionHistory],
                    allowed_scope_digests: Vec::new(),
                },
                pinned_keys: vec![TrustedKey {
                    key_id: "k1".to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some(VALID_FROM.to_owned()),
                valid_until: Some(VALID_UNTIL.to_owned()),
                revoked: false,
            }],
            revoked_issuers: Vec::new(),
            revoked_key_ids: Vec::new(),
            snapshot_digest: None,
        };
        let digest = trust_snapshot_digest_hex(&snap).unwrap();
        snap.snapshot_digest = Some(digest.clone());
        (snap, digest)
    }

    fn sample_auth() -> CheckedAuthorization {
        CheckedAuthorization {
            audience: AUDIENCE.to_owned(),
            population_scope: SCOPE.to_owned(),
            grant: AudienceGrant::Entitled,
            authorized_relations: BTreeSet::from(["metrics".to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        }
    }

    fn sample_analysis(subject: &EvidenceSubject) -> OperationFootprintAnalysis {
        let req = EvidenceRequirement {
            format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
            id: "a".repeat(64),
            ir_path: "$.root".to_owned(),
            kind: CompletenessKind::ResolutionHistory,
            relation: "metrics".to_owned(),
            layer: Layer::Bronze,
            grain: vec!["day".to_owned()],
            fields: Vec::new(),
            domain: PopulationDomain {
                equalities: Vec::new(),
                key_sets: Vec::new(),
                intervals: Vec::new(),
                null_constraints: Vec::new(),
                temporal_role: None,
                unrestricted: true,
            },
            qualifiers: RequirementQualifiers::default(),
            signatures: Vec::new(),
            metadata: None,
        };
        let footprint = crate::evidence::EvidenceFootprint {
            format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
            operation: OperationKind::Why,
            requested_observations: vec![
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
                ObservationKind::Values,
            ],
            subjects: vec![subject.clone()],
            query_ir_digest: "b".repeat(64),
            rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
            scenario_digest: None,
            requirements: vec![req],
            alternatives: Vec::new(),
            footprint_digest: Some("c".repeat(64)),
            signatures: Vec::new(),
            metadata: None,
        };
        OperationFootprintAnalysis {
            operation: OperationKind::Why,
            footprint,
            footprint_digest: "c".repeat(64),
            operation_binding_digest: "d".repeat(64),
            selector_digest: None,
            explanation_version: Some("ken.why/v1".to_owned()),
            scenario_digest: None,
            required_source_roles: SourceHistoryRole::ALL.to_vec(),
            required_fact_ids: Vec::new(),
            before_footprint: None,
            after_footprint: None,
        }
    }

    fn dummy_manifest(subject: &EvidenceSubject) -> CoverageManifest {
        CoverageManifest {
            format: crate::evidence::COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: Vec::new(),
            coverage_claims: Vec::new(),
            issuer_id: "issuer-1".to_owned(),
            verifier_profile_id: "vp-1".to_owned(),
            manifest_digest: None,
            signatures: Vec::new(),
            metadata: None,
        }
    }

    #[test]
    fn check_subject_contract_bindings_rejects_mismatched_numeric_profile_id() {
        let ir = parse_sql_to_ir("SELECT SUM(views) FROM metrics").unwrap();
        let catalog = sample_catalog_with_ratio();
        let catalog_pair = PinnedCatalogPair::new(BASE_CAT, COMP_CAT).unwrap();
        let mut subject = sample_subject();
        // Mismatched numeric_profile_id even when numeric_profile_digest still matches IR.
        subject.numeric_profile_id = KEN_BINARY64_PROFILE_ID.to_owned();
        let (snap, trust_digest) = sample_snapshot();
        let auth = sample_auth();
        let config = CoverageSolverConfig {
            admission_policy_digest: POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let manifest = dummy_manifest(&subject);
        let inputs = BTreeMap::new();
        let store =
            CutBoundSegmentStore::new("parley-vous", "flyingrobots/ken", CUT_DIGEST).unwrap();
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::new();
        let variant = OperationFootprintVariant::ValueQuery {
            subject: subject.clone(),
            requested_observations: vec![ObservationKind::Values],
        };
        let req = OperationAdmissionRequest {
            ir: &ir,
            variant: &variant,
            catalog: &catalog,
            catalog_pair: &catalog_pair,
            field_types: &field_types,
            evidence: OperationEvidenceBundle::SingleSubject {
                manifest: &manifest,
                claim_inputs: &inputs,
                content_adapter: &store,
                source_history: None,
            },
            trust_snapshot: &snap,
            authorization: &auth,
            evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &config,
        };

        let err = check_subject_contract_bindings(
            &req,
            OperationKind::Why,
            &subject,
            DiagnosticDisclosurePolicy::FullInternal,
        )
        .expect_err("mismatched numericProfileId must reject");
        assert!(matches!(
            *err,
            OperationAdmissionOutcome::Rejected {
                reason: OperationRefusalReason::CheckedAdmissionRefused {
                    reason: CheckedRefusalReason::ContractBindingMismatch {
                        field: "numericProfileId",
                        ..
                    }
                },
                ..
            }
        ));
    }

    #[test]
    fn check_subject_contract_bindings_rejects_mismatched_execution_profile() {
        let ir = parse_sql_to_ir("SELECT SUM(views) FROM metrics").unwrap();
        let catalog = sample_catalog_with_ratio();
        let catalog_pair = PinnedCatalogPair::new(BASE_CAT, COMP_CAT).unwrap();
        let mut subject = sample_subject();
        subject.execution_profile = "ken.exec/v999".to_owned();
        let (snap, trust_digest) = sample_snapshot();
        let auth = sample_auth();
        let config = CoverageSolverConfig {
            admission_policy_digest: POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let manifest = dummy_manifest(&subject);
        let inputs = BTreeMap::new();
        let store =
            CutBoundSegmentStore::new("parley-vous", "flyingrobots/ken", CUT_DIGEST).unwrap();
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::new();
        let variant = OperationFootprintVariant::ValueQuery {
            subject: subject.clone(),
            requested_observations: vec![ObservationKind::Values],
        };
        let req = OperationAdmissionRequest {
            ir: &ir,
            variant: &variant,
            catalog: &catalog,
            catalog_pair: &catalog_pair,
            field_types: &field_types,
            evidence: OperationEvidenceBundle::SingleSubject {
                manifest: &manifest,
                claim_inputs: &inputs,
                content_adapter: &store,
                source_history: None,
            },
            trust_snapshot: &snap,
            authorization: &auth,
            evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &config,
        };

        let err = check_subject_contract_bindings(
            &req,
            OperationKind::Why,
            &subject,
            DiagnosticDisclosurePolicy::FullInternal,
        )
        .expect_err("mismatched executionProfile must reject");
        assert!(matches!(
            *err,
            OperationAdmissionOutcome::Rejected {
                reason: OperationRefusalReason::CheckedAdmissionRefused {
                    reason: CheckedRefusalReason::ContractBindingMismatch {
                        field: "executionProfile",
                        ..
                    }
                },
                ..
            }
        ));
    }

    #[test]
    fn check_common_auth_and_trust_unconditionally_typechecks_when_disjointness_empty() {
        // Illegal SUM over MeasureLaw::Ratio with empty required_disjointness_fields.
        let ir = parse_sql_to_ir("SELECT SUM(ctr) FROM metrics").unwrap();
        let catalog = sample_catalog_with_ratio();
        let catalog_pair = PinnedCatalogPair::new(BASE_CAT, COMP_CAT).unwrap();
        let subject = sample_subject();
        let analysis = sample_analysis(&subject);
        let (snap, trust_digest) = sample_snapshot();
        let auth = sample_auth();
        let config = CoverageSolverConfig {
            admission_policy_digest: POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let manifest = dummy_manifest(&subject);
        let inputs = BTreeMap::new();
        let store =
            CutBoundSegmentStore::new("parley-vous", "flyingrobots/ken", CUT_DIGEST).unwrap();
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::new();
        let variant = OperationFootprintVariant::ValueQuery {
            subject: subject.clone(),
            requested_observations: vec![ObservationKind::Values],
        };
        let req = OperationAdmissionRequest {
            ir: &ir,
            variant: &variant,
            catalog: &catalog,
            catalog_pair: &catalog_pair,
            field_types: &field_types,
            evidence: OperationEvidenceBundle::SingleSubject {
                manifest: &manifest,
                claim_inputs: &inputs,
                content_adapter: &store,
                source_history: None,
            },
            trust_snapshot: &snap,
            authorization: &auth,
            evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &config,
        };

        let err = check_common_auth_and_trust(&req, &analysis, &subject).expect_err(
            "illegal SUM(ratio) must be statically rejected even with empty disjointness",
        );
        assert!(matches!(
            *err,
            OperationAdmissionOutcome::Rejected {
                reason: OperationRefusalReason::CheckedAdmissionRefused {
                    reason: CheckedRefusalReason::StaticTypeCheckFailed { .. }
                },
                ..
            }
        ));
    }

    #[test]
    fn check_common_auth_and_trust_defers_soft_reasons_and_still_checks_disjointness() {
        let ir = parse_sql_to_ir("SELECT SUM(views) FROM metrics").unwrap();
        let catalog = sample_catalog_with_ratio();
        let catalog_pair = PinnedCatalogPair::new(BASE_CAT, COMP_CAT).unwrap();
        let subject = sample_subject();
        let analysis = sample_analysis(&subject);
        let (mut snap, _) = sample_snapshot();
        snap.freshness_policy = FreshnessPolicy::RequireLiveRevocation;
        snap.snapshot_digest = None;
        let trust_digest = trust_snapshot_digest_hex(&snap).unwrap();
        snap.snapshot_digest = Some(trust_digest.clone());
        let auth = sample_auth();
        let config = CoverageSolverConfig {
            admission_policy_digest: POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let manifest = dummy_manifest(&subject);
        let inputs = BTreeMap::new();
        let store =
            CutBoundSegmentStore::new("parley-vous", "flyingrobots/ken", CUT_DIGEST).unwrap();
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::from(["views".to_owned()]);
        let variant = OperationFootprintVariant::ValueQuery {
            subject: subject.clone(),
            requested_observations: vec![ObservationKind::Values],
        };
        let req = OperationAdmissionRequest {
            ir: &ir,
            variant: &variant,
            catalog: &catalog,
            catalog_pair: &catalog_pair,
            field_types: &field_types,
            evidence: OperationEvidenceBundle::SingleSubject {
                manifest: &manifest,
                claim_inputs: &inputs,
                content_adapter: &store,
                source_history: None,
            },
            trust_snapshot: &snap,
            authorization: &auth,
            evaluation_time: UtcTimestamp::parse("2027-01-01T00:00:00Z").unwrap(),
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &config,
        };

        let artifacts = check_common_auth_and_trust(&req, &analysis, &subject)
            .expect("soft RequiresEvidence prechecks must be deferred, not returned as Err");
        assert_eq!(artifacts.deferred_requires_evidence.len(), 3);
        assert!(matches!(
            &artifacts.deferred_requires_evidence[0],
            OperationRefusalReason::CheckedAdmissionRefused {
                reason: CheckedRefusalReason::ValidityWindowExpired { .. }
            }
        ));
        assert!(matches!(
            &artifacts.deferred_requires_evidence[1],
            OperationRefusalReason::CheckedAdmissionRefused {
                reason: CheckedRefusalReason::ValidityWindowExpired { .. }
            }
        ));
        assert!(matches!(
            &artifacts.deferred_requires_evidence[2],
            OperationRefusalReason::CheckedAdmissionRefused {
                reason: CheckedRefusalReason::OpenDisjointnessObligations { obligations }
            } if !obligations.is_empty()
        ));
    }
}
