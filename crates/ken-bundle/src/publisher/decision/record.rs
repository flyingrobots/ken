//! Private `ken.release-decision/v1` record schema, canonical domain framing,
//! early-refusal phase tracking, and audit reason types (`RFC 12` §2, §5–§6,
//! `ADR 0003`, `DC05`, `U08`).
//!
//! **Safe intermediate state:** [`ReleaseDecision`] intentionally omits
//! `serde::Serialize`, never exposes a mutation path from `Deny`/`Review` to
//! `Allow`, never contains a resulting post-commit ledger head, and always
//! reports [`DeliveryAuthorityState::Uncommitted`]. Atomic commitment before
//! handoff belongs to `U09` (`flyingrobots/ken#114`).

use std::collections::BTreeSet;

use ken_canon::{CanonError, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use thiserror::Error;

use crate::v2::sha256_hex;

use super::super::authority::{
    AuthReason, PublicReleaseStatus, QueryAccessState, RELEASE_BLOCKED_CODE, ReleaseVerdict,
};
use super::super::classifier::DisclosureReason;
use super::super::history::{DomainHeadBinding, HistoryError, HistoryResolutionReason};
use super::super::inventory::InventoryError;
use super::super::policy::ReleaseMode;
use super::super::residual_classes::ResidualClassError;
use super::super::staging::{StagedCarrierKind, StagingBlockReason};

/// Wire version tag for private release decision records (`RFC 12` §5).
pub const RELEASE_DECISION_VERSION: &str = "ken.release-decision/v1";

/// Canonical domain separator for [`ReleaseDecision`] SHA-256 digests (`RFC 12` §5).
pub const RELEASE_DECISION_DOMAIN: &str = "ken.release-decision/v1";

/// Canonical domain separator for fully staged release decision subject digests (`U08`).
pub const RELEASE_DECISION_SUBJECT_DOMAIN: &str = "ken.release-decision-subject/v1";

/// Rule-set version bound into every `ken.release-decision/v1` record (`U08`).
pub const DISCLOSURE_RULE_VERSION: &str = "ken.disclosure-rules/v1";

/// Evaluation phase reached when issuing a [`ReleaseDecision`] (`RFC 12` §5).
///
/// Early refusals record the earliest blocking phase and omit unverified subject
/// bindings rather than fabricating a subject digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionPhase {
    /// Refused during independent pre-staging authorization (`U01`).
    PreStagingAuthorization,
    /// Refused during overlapping-audience and prior-history resolution (`U05`).
    HistoryResolution,
    /// Refused during disclosure classification and cross-release linkage checks (`U02`).
    DisclosureClassification,
    /// Refused before or during private byte staging and execution-free reparsing (`U07`).
    PrivateStaging,
    /// Completed full evaluation over immutable staged bytes, coverage, history, and exact sums (`U08`).
    FullyStagedEvaluation,
}

/// Delivery authority state of a [`ReleaseDecision`].
///
/// An uncommitted `U08` evaluation carries zero delivery authority; atomic
/// commitment into protected storage belongs to `U09` (`flyingrobots/ken#114`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryAuthorityState {
    /// Evaluated privately in memory; no exposure or delivery intent has been committed.
    Uncommitted,
}

/// Coverage outcome bound into a [`ReleaseDecision`] (`RFC 12` §1 & §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseCoverageBinding {
    /// Query admission and coverage state (`QueryAccessState::Established` required for Allow).
    pub query_access: QueryAccessState,
    /// Optional canonical `ken.coverage-decision/v1` digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_decision_digest: Option<String>,
    /// Optional canonical `ken.evidence-footprint/v1` digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footprint_digest: Option<String>,
    /// Optional admitted operation kind label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_kind: Option<String>,
}

/// Verified source-side identities bound into a [`ReleaseDecision`] (`RFC 12` §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceIdentitiesBinding {
    /// Canonical SHA-256 hex digest of the base `wesley-data-catalog/v2` catalog.
    pub base_catalog_digest: String,
    /// Canonical SHA-256 hex digest of the companion `ken.evidence-catalog/v1` sidecar.
    pub sidecar_digest: String,
    /// Canonical SHA-256 hex digest of the assessed logical `QueryIr` (or multi-dataset batch).
    pub query_ir_digest: String,
    /// Strictly ordered source cut digests participating in this candidate.
    pub source_cut_digests: BTreeSet<String>,
    /// Optional parent investigation `artifactDigest` for a counterfactual child release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_artifact_digest: Option<String>,
    /// Optional canonical `ken.scenario/v1` digest for a counterfactual branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scenario_digest: Option<String>,
    /// Optional canonical `ken.assertion-overlay/v1` digest for a counterfactual branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_digest: Option<String>,
    /// Optional canonical `ken.branch-receipt/v1` digest for a counterfactual branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_receipt_digest: Option<String>,
}

/// Verified `U06` projected-cut and private derivation identities bound into a [`ReleaseDecision`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedIdentitiesBinding {
    /// Canonical `ken.projected-claim/v1` digest.
    pub projected_claim_digest: String,
    /// Exact SHA-256 hex digest of the canonical projected claim bytes.
    pub projected_bytes_digest: String,
    /// Canonical `U06` projection byte inventory digest.
    pub projection_inventory_digest: String,
    /// Canonical `U06` trusted-side private derivation mapping digest.
    pub private_derivation_mapping_digest: String,
}

/// Authorization snapshot bound into a [`ReleaseDecision`] (`RFC 12` §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationSnapshotBinding {
    /// Canonical `ken.release-subject/v1` digest over the request coordinates.
    pub authority_subject_digest: String,
    /// Verdict produced by independent `U01` authority evaluation.
    pub verdict: ReleaseVerdict,
    /// Explicit injected policy-evaluation timestamp in UTC epoch seconds.
    pub evaluated_at_epoch_secs: i64,
    /// Sorted identifiers of active `Allow` grants matched by this evaluation.
    pub matched_grant_ids: Vec<String>,
}

/// Fully staged immutable byte-level subject binding inside a [`ReleaseDecision`] (`RFC 12` §5).
///
/// Present exclusively when `phase == DecisionPhase::FullyStagedEvaluation`; early refusals
/// leave this binding `None` rather than fabricating a subject digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StagedSubjectBinding {
    /// Canonical `ken.staged-candidate/v1` digest.
    pub staged_candidate_digest: String,
    /// Canonical `ken.staged-byte-inventory/v1` digest.
    pub staged_inventory_digest: String,
    /// Exact lowercase 64-hex SHA-256 digest of the immutable final staged file bytes.
    pub final_byte_digest: String,
    /// Exact byte length of the immutable final staged file.
    pub final_byte_len: usize,
    /// Canonical v2 investigation `artifactDigest`.
    pub artifact_digest: String,
    /// Canonical distribution digest (`ken.html-distribution/v1` for HTML; carrier SHA-256 for `.ken`).
    pub distribution_digest: String,
    /// Exact SHA-256 hex digest of the canonical `.ken` v2 carrier bytes.
    pub carrier_sha256: String,
    /// Canonical `ken.staged-renderer-binding/v1` digest pinning renderer, template, and assets.
    pub renderer_binding_digest: String,
    /// Carrier format family (`.ken`, inert HTML, or offline reader HTML).
    pub carrier_kind: StagedCarrierKind,
}

/// Privileged internal audit reason recorded inside a private [`ReleaseDecision`] (`RFC 12` §6).
///
/// Unprivileged callers receive only [`PublicReleaseStatus::Blocked`] with
/// [`RELEASE_BLOCKED_CODE`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionReason {
    /// Reason emitted by `U01` publisher authority evaluation.
    Authority(AuthReason),
    /// Reason emitted by `U02` disclosure classification and cross-release linkage checks.
    Disclosure(DisclosureReason),
    /// Reason emitted by `U05` overlap-index and prior-history snapshot resolution.
    History(HistoryResolutionReason),
    /// Reason emitted by `U07` private staging and byte-accounting checks.
    Staging(StagingBlockReason),
    /// Query coverage outcome was not `QueryAccessState::Established` (`Deny`).
    CoverageNotEstablished {
        /// Observed non-established query access state.
        state: QueryAccessState,
    },
    /// `HistoryQueryRequest` coordinates disagreed with the authorized request or policy (`Deny`).
    HistoryQueryBindingMismatch {
        /// Specific coordinate mismatch detail.
        detail: String,
    },
    /// `StagedPublicationCandidate` disagreed with the evaluated policy, authority, disclosure inventory, or projection (`Deny`).
    StagedCandidateBindingMismatch {
        /// Specific binding mismatch detail.
        detail: String,
    },
    /// Staged candidate byte digest or length disagreed with its recorded inventory (`Deny`).
    StagedBytesDigestMismatch {
        /// Digest recorded in the staged inventory.
        expected_sha256: String,
        /// Recomputed SHA-256 digest of the staged byte slice.
        actual_sha256: String,
    },
    /// Private staging was not completed prior to evaluation (`Review`).
    StagingNotCompleted,
    /// Cross-policy comparison permission never grants release permission (`Deny`).
    CrossPolicyComparisonNotAuthorized {
        /// Release policy governing the candidate.
        candidate_policy_id: String,
        /// Different policy compared against.
        compared_policy_id: String,
    },
    /// Restricted aggregate evaluation lacked modeled candidate exact-sum cells (`Review`).
    RestrictedCompositionMissing,
    /// A relevant prior exposure in the resolved history snapshot lacked its protected witness (`Review`).
    MissingExposureWitness {
        /// Exposure identifier missing from the protected witness store.
        exposure_id: String,
    },
    /// A protected witness disagreed with the witness ID, digest, or kind on its prior exposure (`Review`).
    ExposureWitnessMismatch {
        /// Affected prior exposure identifier.
        exposure_id: String,
        /// Specific mismatch detail.
        detail: String,
    },
    /// A counterfactual branch restored an earlier winner, changing the value basis (`Review`).
    RestoredWinnerChangedValueBasis {
        /// Component identifier of the counterfactual cell.
        component_id: String,
        /// Diagnostic detail for privileged audit records.
        detail: String,
    },
    /// A cross-cut comparison lacked valid proof of identical frozen population and contributions (`Review`).
    CrossCutComparisonRequiresReview {
        /// Component identifier of the cross-cut cell.
        component_id: String,
        /// Cut digest of the compared cell.
        cut_digest: String,
        /// Reference cut digest of the candidate composition.
        reference_cut_digest: String,
    },
    /// A candidate exact-sum cell failed `U03` protected-unit resolution (`Deny` or `Review`).
    CandidateCellResolutionBlocked {
        /// Component identifier inside the candidate release.
        component_id: String,
        /// Candidate cell identifier.
        cell_id: String,
        /// Blocking verdict returned by `U03`.
        verdict: ReleaseVerdict,
        /// Diagnostic summary of the `U03` refusal.
        detail: String,
    },
    /// Restricted composition violated policy `restrictedAggregate` or `unitOfProtection` bindings (`Deny`).
    ResidualPolicyMismatch {
        /// Specific mismatch detail.
        detail: String,
    },
    /// Candidate output cell had fewer than `k` residual units after removing known disclosures (`Deny`).
    ResidualClassUndersizedCell {
        /// Scoped cell identifier.
        cell_id: String,
        /// Remaining residual distinct units in this cell.
        residual_unit_count: usize,
        /// Policy minimum distinct units required.
        min_required_units: u64,
    },
    /// Nonzero residual membership class had fewer than `k` distinct units (`Deny`).
    ResidualClassBelowMinimum {
        /// Sorted scoped cell IDs defining this nonzero membership vector.
        cell_ids: Vec<String>,
        /// Distinct residual units in this class.
        observed_units: usize,
        /// Policy minimum distinct units required.
        min_required_units: u64,
    },
    /// Nonzero residual membership class hit its exact lower bound `n * l` (`Deny`).
    ResidualClassAtLowerBound {
        /// Sorted scoped cell IDs defining this class.
        cell_ids: Vec<String>,
        /// Distinct residual units in this class.
        unit_count: usize,
        /// Exact minor-unit class total encoded as canonical decimal string.
        class_total_minor_units: String,
        /// Exact lower bound `n * l` encoded as canonical decimal string.
        lower_bound_minor_units: String,
    },
    /// Nonzero residual membership class hit its exact upper bound `n * u` (`Deny`).
    ResidualClassAtUpperBound {
        /// Sorted scoped cell IDs defining this class.
        cell_ids: Vec<String>,
        /// Distinct residual units in this class.
        unit_count: usize,
        /// Exact minor-unit class total encoded as canonical decimal string.
        class_total_minor_units: String,
        /// Exact upper bound `n * u` encoded as canonical decimal string.
        upper_bound_minor_units: String,
    },
    /// Unit contribution fell outside the common inclusive interval `[l, u]` (`Deny`).
    ResidualContributionOutOfRange {
        /// Common inclusive minimum as canonical decimal string.
        min_minor_units: String,
        /// Common inclusive maximum as canonical decimal string.
        max_minor_units: String,
        /// Count of violating distinct units.
        violating_unit_count: usize,
    },
    /// A modeled cell disagreed with the frozen cut, measure, time basis, or protection unit (`Review`).
    ResidualIncompatibleBasis {
        /// Scoped cell identifier.
        cell_id: String,
        /// Basis field that disagreed (`"cutDigest"`, `"measureName"`, `"timeBasis"`, or `"unitSpec"`).
        field: String,
    },
    /// A modeled cell carried heterogeneous contribution bounds (`Review`).
    ResidualHeterogeneousBounds {
        /// Scoped cell identifier.
        cell_id: String,
    },
    /// Same protected unit carried conflicting values across cells or known disclosures (`Review`).
    ResidualInconsistentUnitContribution {
        /// Scoped cell identifier or `"<known_disclosures>"`.
        cell_id: String,
        /// Count of conflicting unit contributions detected.
        conflicting_unit_count: usize,
    },
    /// Residual membership analysis exceeded bounded `AnalysisLimits` (`Review`).
    ResidualWorkBudgetExceeded {
        /// Limit dimension (`"maxCells"`, `"maxUnits"`, `"maxBytes"`, or `"maxWorkSteps"`).
        limit: String,
        /// Observed usage.
        observed: u64,
        /// Configured ceiling.
        max: u64,
    },
    /// Exact `i128` arithmetic overflowed during residual analysis (`Review`).
    ResidualArithmeticOverflow {
        /// Overflow context.
        context: String,
    },
}

/// Structural or configuration error preventing release evaluation (`U08`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReleaseEvaluationError {
    /// Required identifier was empty, whitespace-only, or contained NUL.
    #[error("invalid release evaluation identifier {field}: {detail}")]
    InvalidIdentifier {
        /// Field name that failed validation.
        field: &'static str,
        /// Validation failure detail.
        detail: String,
    },
    /// Candidate evaluation supplied zero logical queries.
    #[error("release evaluation requires at least one candidate query")]
    EmptyCandidateQueries,
    /// Two candidate cell components collided on the same scoped cell identifier.
    #[error("duplicate candidate cell component {scoped_id:?}")]
    DuplicateCandidateCell {
        /// Colliding scoped cell identifier.
        scoped_id: String,
    },
    /// Conflicting witness was registered for an already-indexed `exposure_id`.
    #[error("conflicting exposure witness for {exposure_id:?}")]
    ConflictingExposureWitness {
        /// Exposure identifier that already had a different witness.
        exposure_id: String,
    },
    /// Underlying `U02` inventory or query IR error.
    #[error("disclosure classification error: {0}")]
    Inventory(#[from] InventoryError),
    /// Underlying `U05` history configuration error.
    #[error("history resolution configuration error: {0}")]
    History(#[from] HistoryError),
    /// Underlying `U04` residual class configuration error.
    #[error("residual class configuration error: {0}")]
    ResidualClass(#[from] ResidualClassError),
    /// Canonical JCS framing or hashing error.
    #[error("canonical release decision encoding failed: {0}")]
    Canon(#[from] CanonError),
}

/// Immutable private `ken.release-decision/v1` record produced by `U08` release evaluation
/// (`RFC 12` §2, §5–§6, `ADR 0003`, `DC05`).
///
/// Intentionally omits `serde::Serialize` so private decision records and audit reasons
/// stay inside the trusted publisher. An uncommitted [`ReleaseDecision`] grants zero
/// delivery authority (`U09` commits atomically before handoff), and no method mutates
/// a `Deny` or `Review` decision into `Allow`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ReleaseDecision {
    version: String,
    phase: DecisionPhase,
    rule_version: String,
    decision_digest: String,
    decision_subject_digest: Option<String>,
    delivery_authority: DeliveryAuthorityState,
    verdict: ReleaseVerdict,
    request_id: String,
    principal: String,
    destination: String,
    audience: String,
    purpose: String,
    release_mode: ReleaseMode,
    policy_id: String,
    policy_revision: u64,
    policy_digest: Option<String>,
    authorization_snapshot: Option<AuthorizationSnapshotBinding>,
    source_identities: Option<SourceIdentitiesBinding>,
    projected_identities: Option<ProjectedIdentitiesBinding>,
    coverage_outcome: Option<ReleaseCoverageBinding>,
    disclosure_inventory_digest: Option<String>,
    staged_subject: Option<StagedSubjectBinding>,
    overlap_index_generation: Option<u64>,
    overlap_index_digest: Option<String>,
    history_snapshot_digest: Option<String>,
    ordered_domain_heads_read: Option<Vec<DomainHeadBinding>>,
    residual_partition_digest: Option<String>,
    deny_reasons: Vec<DecisionReason>,
    review_reasons: Vec<DecisionReason>,
}

pub(crate) struct ReleaseDecisionParts {
    pub phase: DecisionPhase,
    pub verdict: ReleaseVerdict,
    pub request_id: String,
    pub principal: String,
    pub destination: String,
    pub audience: String,
    pub purpose: String,
    pub release_mode: ReleaseMode,
    pub policy_id: String,
    pub policy_revision: u64,
    pub policy_digest: Option<String>,
    pub authorization_snapshot: Option<AuthorizationSnapshotBinding>,
    pub source_identities: Option<SourceIdentitiesBinding>,
    pub projected_identities: Option<ProjectedIdentitiesBinding>,
    pub coverage_outcome: Option<ReleaseCoverageBinding>,
    pub disclosure_inventory_digest: Option<String>,
    pub staged_subject: Option<StagedSubjectBinding>,
    pub overlap_index_generation: Option<u64>,
    pub overlap_index_digest: Option<String>,
    pub history_snapshot_digest: Option<String>,
    pub ordered_domain_heads_read: Option<Vec<DomainHeadBinding>>,
    pub residual_partition_digest: Option<String>,
    pub deny_reasons: Vec<DecisionReason>,
    pub review_reasons: Vec<DecisionReason>,
}

impl ReleaseDecision {
    pub(crate) fn build(parts: ReleaseDecisionParts) -> Result<Self, ReleaseEvaluationError> {
        let decision_subject_digest = if parts.phase == DecisionPhase::FullyStagedEvaluation {
            let subject_payload = json!({
                "audience": parts.audience,
                "authorizationSnapshot": parts.authorization_snapshot,
                "coverageOutcome": parts.coverage_outcome,
                "destination": parts.destination,
                "disclosureInventoryDigest": parts.disclosure_inventory_digest,
                "historySnapshotDigest": parts.history_snapshot_digest,
                "orderedDomainHeadsRead": parts.ordered_domain_heads_read,
                "overlapIndexDigest": parts.overlap_index_digest,
                "overlapIndexGeneration": parts.overlap_index_generation,
                "policyDigest": parts.policy_digest,
                "policyId": parts.policy_id,
                "policyRevision": parts.policy_revision,
                "principal": parts.principal,
                "projectedIdentities": parts.projected_identities,
                "purpose": parts.purpose,
                "releaseMode": parts.release_mode,
                "requestId": parts.request_id,
                "ruleVersion": DISCLOSURE_RULE_VERSION,
                "sourceIdentities": parts.source_identities,
                "stagedSubject": parts.staged_subject,
                "version": RELEASE_DECISION_SUBJECT_DOMAIN,
            });
            Some(domain_digest_hex(
                RELEASE_DECISION_SUBJECT_DOMAIN,
                &subject_payload,
            )?)
        } else {
            None
        };

        let mut decision = Self {
            version: RELEASE_DECISION_VERSION.to_owned(),
            phase: parts.phase,
            rule_version: DISCLOSURE_RULE_VERSION.to_owned(),
            decision_digest: String::new(),
            decision_subject_digest,
            delivery_authority: DeliveryAuthorityState::Uncommitted,
            verdict: parts.verdict,
            request_id: parts.request_id,
            principal: parts.principal,
            destination: parts.destination,
            audience: parts.audience,
            purpose: parts.purpose,
            release_mode: parts.release_mode,
            policy_id: parts.policy_id,
            policy_revision: parts.policy_revision,
            policy_digest: parts.policy_digest,
            authorization_snapshot: parts.authorization_snapshot,
            source_identities: parts.source_identities,
            projected_identities: parts.projected_identities,
            coverage_outcome: parts.coverage_outcome,
            disclosure_inventory_digest: parts.disclosure_inventory_digest,
            staged_subject: parts.staged_subject,
            overlap_index_generation: parts.overlap_index_generation,
            overlap_index_digest: parts.overlap_index_digest,
            history_snapshot_digest: parts.history_snapshot_digest,
            ordered_domain_heads_read: parts.ordered_domain_heads_read,
            residual_partition_digest: parts.residual_partition_digest,
            deny_reasons: parts.deny_reasons,
            review_reasons: parts.review_reasons,
        };
        let canonical = decision.canonical_record_json();
        decision.decision_digest = domain_digest_hex(RELEASE_DECISION_DOMAIN, &canonical)?;
        Ok(decision)
    }

    pub(crate) fn reconstruct_verified(
        parts: ReleaseDecisionParts,
        expected_digest: &str,
        expected_subject_digest: Option<&str>,
    ) -> Result<Self, ReleaseEvaluationError> {
        let decision = Self::build(parts)?;
        if decision.decision_digest != expected_digest {
            return Err(ReleaseEvaluationError::InvalidIdentifier {
                field: "decisionDigest",
                detail: format!(
                    "recomputed decision digest {} disagreed with stored digest {expected_digest}",
                    decision.decision_digest
                ),
            });
        }
        if decision.decision_subject_digest.as_deref() != expected_subject_digest {
            return Err(ReleaseEvaluationError::InvalidIdentifier {
                field: "decisionSubjectDigest",
                detail: "recomputed decision subject digest disagreed with stored digest"
                    .to_owned(),
            });
        }
        Ok(decision)
    }

    /// Wire version (`ken.release-decision/v1`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Evaluation phase reached when issuing this decision.
    #[must_use]
    pub const fn phase(&self) -> DecisionPhase {
        self.phase
    }

    /// Disclosure rule-set version (`ken.disclosure-rules/v1`).
    #[must_use]
    pub fn rule_version(&self) -> &str {
        &self.rule_version
    }

    /// Canonical SHA-256 hex digest over [`Self::canonical_record_json`] framed with
    /// [`RELEASE_DECISION_DOMAIN`] (excluding its own digest and any resulting ledger head).
    #[must_use]
    pub fn decision_digest(&self) -> &str {
        &self.decision_digest
    }

    /// Canonical subject digest binding staged bytes, policy, coverage, inventory, and
    /// ordered domain heads read (`None` for early refusals; never fabricated).
    #[must_use]
    pub fn decision_subject_digest(&self) -> Option<&str> {
        self.decision_subject_digest.as_deref()
    }

    /// Delivery authority state (always [`DeliveryAuthorityState::Uncommitted`] for `U08`).
    #[must_use]
    pub const fn delivery_authority(&self) -> DeliveryAuthorityState {
        self.delivery_authority
    }

    /// Final verdict (`Allow`, `Review`, or `Deny`); `Deny` always prevails over `Review`.
    pub const fn verdict(&self) -> ReleaseVerdict {
        self.verdict
    }

    /// Uniform unprivileged external status (`RFC 12` §6, `DC08`).
    pub const fn public_status(&self) -> PublicReleaseStatus {
        match self.verdict {
            ReleaseVerdict::Allow => PublicReleaseStatus::Allowed,
            ReleaseVerdict::Review | ReleaseVerdict::Deny => PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
        }
    }

    /// Publisher-issued request identifier bound to destination and candidate bytes.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Requesting principal identifier.
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// Explicit delivery destination identifier.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Target recipient audience identifier.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Declared publication purpose.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// Requested release mode (`PublicMaterial`, `FullDisclosure`, or `RestrictedAggregate`).
    #[must_use]
    pub const fn release_mode(&self) -> ReleaseMode {
        self.release_mode
    }

    /// Requested policy identifier.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Requested policy revision.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Canonical digest of the resolved trusted policy, when resolved.
    #[must_use]
    pub fn policy_digest(&self) -> Option<&str> {
        self.policy_digest.as_deref()
    }

    /// Authorization snapshot bound into this decision, when authorization ran.
    #[must_use]
    pub const fn authorization_snapshot(&self) -> Option<&AuthorizationSnapshotBinding> {
        self.authorization_snapshot.as_ref()
    }

    /// Verified source identities bound into this decision, when verified.
    #[must_use]
    pub const fn source_identities(&self) -> Option<&SourceIdentitiesBinding> {
        self.source_identities.as_ref()
    }

    /// Verified `U06` projected identities bound into this decision, when present.
    #[must_use]
    pub const fn projected_identities(&self) -> Option<&ProjectedIdentitiesBinding> {
        self.projected_identities.as_ref()
    }

    /// Coverage outcome bound into this decision, when verified.
    #[must_use]
    pub const fn coverage_outcome(&self) -> Option<&ReleaseCoverageBinding> {
        self.coverage_outcome.as_ref()
    }

    /// Canonical `U02` disclosure inventory digest, when classification ran.
    #[must_use]
    pub fn disclosure_inventory_digest(&self) -> Option<&str> {
        self.disclosure_inventory_digest.as_deref()
    }

    /// Verified staged byte-level subject binding (`Some` only for `FullyStagedEvaluation`).
    #[must_use]
    pub const fn staged_subject(&self) -> Option<&StagedSubjectBinding> {
        self.staged_subject.as_ref()
    }

    /// Overlap index generation bound during `U05` history resolution, when resolved.
    #[must_use]
    pub const fn overlap_index_generation(&self) -> Option<u64> {
        self.overlap_index_generation
    }

    /// Canonical overlap index digest bound during `U05` history resolution, when resolved.
    #[must_use]
    pub fn overlap_index_digest(&self) -> Option<&str> {
        self.overlap_index_digest.as_deref()
    }

    /// Canonical `U05` history snapshot digest, when resolved.
    #[must_use]
    pub fn history_snapshot_digest(&self) -> Option<&str> {
        self.history_snapshot_digest.as_deref()
    }

    /// Strictly sorted pre-commit composition domain heads read during evaluation (`None` if
    /// history resolution failed; never contains a resulting post-commit head).
    #[must_use]
    pub fn ordered_domain_heads_read(&self) -> Option<&[DomainHeadBinding]> {
        self.ordered_domain_heads_read.as_deref()
    }

    /// Canonical `U04` residual partition digest when restricted exact-sum checks passed.
    #[must_use]
    pub fn residual_partition_digest(&self) -> Option<&str> {
        self.residual_partition_digest.as_deref()
    }

    /// Sorted, deduplicated privileged denial reasons.
    #[must_use]
    pub fn deny_reasons(&self) -> &[DecisionReason] {
        &self.deny_reasons
    }

    /// Sorted, deduplicated privileged review reasons.
    #[must_use]
    pub fn review_reasons(&self) -> &[DecisionReason] {
        &self.review_reasons
    }

    /// Verifies that `bytes` match this decision's bound final staged byte length and SHA-256
    /// digest exactly. Always returns `false` on early refusals lacking a staged subject.
    #[must_use]
    pub fn verify_staged_bytes_match(&self, bytes: &[u8]) -> bool {
        let Some(staged) = &self.staged_subject else {
            return false;
        };
        bytes.len() == staged.final_byte_len && sha256_hex(bytes) == staged.final_byte_digest
    }

    /// Returns the exact canonical JSON payload hashed under [`RELEASE_DECISION_DOMAIN`].
    ///
    /// Deliberately excludes `decisionDigest` (no self-digest) and any post-commit
    /// ledger head (`RFC 12` §5).
    #[must_use]
    pub fn canonical_record_json(&self) -> JsonValue {
        json!({
            "audience": self.audience,
            "authorizationSnapshot": self.authorization_snapshot,
            "coverageOutcome": self.coverage_outcome,
            "decisionSubjectDigest": self.decision_subject_digest,
            "denyReasons": self.deny_reasons,
            "destination": self.destination,
            "disclosureInventoryDigest": self.disclosure_inventory_digest,
            "historySnapshotDigest": self.history_snapshot_digest,
            "orderedDomainHeadsRead": self.ordered_domain_heads_read,
            "outcome": self.verdict,
            "overlapIndexDigest": self.overlap_index_digest,
            "overlapIndexGeneration": self.overlap_index_generation,
            "phase": self.phase,
            "policyDigest": self.policy_digest,
            "policyId": self.policy_id,
            "policyRevision": self.policy_revision,
            "principal": self.principal,
            "projectedIdentities": self.projected_identities,
            "purpose": self.purpose,
            "releaseMode": self.release_mode,
            "requestId": self.request_id,
            "residualPartitionDigest": self.residual_partition_digest,
            "reviewReasons": self.review_reasons,
            "ruleVersion": self.rule_version,
            "sourceIdentities": self.source_identities,
            "stagedSubject": self.staged_subject,
            "version": self.version,
        })
    }

    /// Returns a privileged audit JSON representation including `decisionDigest` and
    /// `deliveryAuthority` for restricted publisher audit storage (`RFC 12` §6).
    #[must_use]
    pub fn to_audit_json(&self) -> JsonValue {
        let mut obj = self.canonical_record_json();
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "decisionDigest".to_owned(),
                JsonValue::String(self.decision_digest.clone()),
            );
            map.insert(
                "deliveryAuthority".to_owned(),
                json!(self.delivery_authority),
            );
        }
        obj
    }
}

pub(crate) fn validate_decision_id(
    field: &'static str,
    value: &str,
) -> Result<(), ReleaseEvaluationError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(ReleaseEvaluationError::InvalidIdentifier {
            field,
            detail: "must be non-empty without NUL bytes".to_owned(),
        });
    }
    Ok(())
}
