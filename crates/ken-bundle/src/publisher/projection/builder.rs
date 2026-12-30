//! Publisher projection builder, fail-closed parent-link boundary enforcement,
//! and private staging handle (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`, `U06`).
//!
//! Starts from an **empty output**, verifies both the `F07` private
//! [`CheckedExecutionResult`] and `U02` [`DisclosureDecision`], checks parent-link
//! eligibility, extracts only permitted aggregate cells and approved public labels,
//! materializes a fresh [`ProjectedAggregateCut`], recomputes the distributable
//! [`ProjectedClaim`] over that cut, confirms zero private digest leakage, and
//! returns an immutable [`StagedProjection`] held solely in private staging.

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::{QueryIr, SemanticType};
use ken_exec::{CheckedExecutionResult, verify_checked_execution_receipt};
use ken_numeric::{EXACT_PROFILE_ID, ExactBudget};
use serde::{Deserialize, Serialize};

use super::super::authority::{PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseVerdict};
use super::super::classifier::DisclosureDecision;
use super::super::inventory::StableReferenceKind;
use super::super::policy::{AnalysisLimits, FieldClassification, ReleaseMode};
use super::super::unit_resolution::CheckedCellContributions;
use super::claim::{ProjectedClaim, replay_projected_claim_bytes, sha256_hex};
use super::cut::{
    AuthorizedPublicParentRef, PUBLIC_CELL_REF_PREFIX, ProjectedAggregateCut, ProjectedCell,
    ProjectedPublicationKind, ProjectedScalar, ProjectionError, PublicColumnRole,
    PublicColumnSchema, validate_non_empty,
};
use super::mapping::{
    ParentLinkDisposition, PrivateBranchMapping, PrivateCellMapping, PrivateDerivationMapping,
    PrivateDerivationMappingParts, ProjectionByteInventory,
};

/// Mapping from a private source column on the checked execution result to an
/// approved public column label in the fresh [`ProjectedAggregateCut`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedColumnSpec {
    /// Column name on the verified private execution rows.
    pub source_field: String,
    /// Approved public label emitted in the fresh projected cut.
    pub public_label: String,
    /// Declared semantic type enforced on every extracted cell value.
    pub semantic_type: SemanticType,
}

/// Trusted-side anchor binding a projected aggregate cell to a verified `U03`
/// [`CheckedCellContributions`] calculation without exporting unit identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCellAnchor {
    cut_digest: String,
    measure_name: String,
    total_minor_units: i128,
    commitment_digest: String,
}

impl CheckedCellAnchor {
    /// Builds a trusted-side [`CheckedCellAnchor`] from a verified `U03`
    /// [`CheckedCellContributions`].
    #[must_use]
    pub fn from_checked_cell(cell: &CheckedCellContributions) -> Self {
        Self {
            cut_digest: cell.cut_digest().to_owned(),
            measure_name: cell.measure_name().to_owned(),
            total_minor_units: cell.cell_total_minor_units(),
            commitment_digest: cell.map_digest().to_owned(),
        }
    }

    /// Cut digest bound to the `U03` checked cell.
    #[must_use]
    pub fn cut_digest(&self) -> &str {
        &self.cut_digest
    }

    /// Exact measure name bound to the `U03` checked cell.
    #[must_use]
    pub fn measure_name(&self) -> &str {
        &self.measure_name
    }

    /// Verified exact integer minor-unit sum across distinct protected units.
    #[must_use]
    pub const fn total_minor_units(&self) -> i128 {
        self.total_minor_units
    }

    /// Trusted-side commitment digest of the `U03` contribution map.
    #[must_use]
    pub fn commitment_digest(&self) -> &str {
        &self.commitment_digest
    }
}

/// Private provenance describing a counterfactual or derived branch (`RFC 12` §3, `ADR 0004`).
///
/// Retained strictly on the trusted side inside [`PrivateBranchMapping`] and never
/// embedded into restricted aggregate or independent summary public outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateBranchProvenance {
    /// Private parent cut digest from which this branch derived.
    pub parent_cut_digest: String,
    /// Private parent derivation receipt digest.
    pub parent_derivation_digest: String,
    /// Optional private counterfactual overlay digest.
    pub overlay_digest: Option<String>,
    /// Optional private counterfactual rehearsal receipt digest.
    pub rehearsal_digest: Option<String>,
    /// Private scenario identifier for the branch.
    pub scenario_id: String,
    /// Optional private branch rationale or analyst note.
    pub branch_note: Option<String>,
    /// Identity/commitment domain of the parent reference.
    pub parent_reference_domain: String,
    /// `true` when full branch replay requires a parent link back to the parent cut/branch.
    pub parent_link_required_for_full_replay: bool,
}

/// Independent disclosure assessment authorizing a branch or aggregate to be published
/// as a standalone summary carrying zero private parent digest (`RFC 12` §3).
#[derive(Debug, Clone)]
pub struct IndependentSummaryAssessment<'a> {
    /// Trusted audit identifier for this independent summary assessment.
    pub assessment_id: String,
    /// Independent `U02` disclosure decision for the standalone summary itself.
    pub summary_disclosure_decision: &'a DisclosureDecision,
    /// Optional `U04` residual membership-class partition digest supporting this summary.
    pub residual_partition_digest: Option<String>,
}

/// Target publication kind requested from [`build_projected_claim`].
#[derive(Debug, Clone)]
pub enum PublicationTarget<'a> {
    /// Standard restricted aggregate report replaying only freshly published cells.
    RestrictedAggregateReport,
    /// Full branch publication requiring an authorized public parent link (`RFC 12` §3).
    ReplayableBranch {
        /// Explicitly authorized public parent reference (forbidden in `RestrictedAggregate`).
        authorized_parent: Option<AuthorizedPublicParentRef>,
    },
    /// Independently assessed summary carrying zero private parent digest (`RFC 12` §3).
    IndependentSummary {
        /// Independent assessment evidence authorizing standalone summary publication.
        assessment: IndependentSummaryAssessment<'a>,
    },
}

/// Approved public projection specification supplied by the trusted publisher.
#[derive(Debug, Clone)]
pub struct ProjectionSpec {
    /// Approved public relation name for the freshly materialized cut.
    pub public_relation: String,
    /// Positive allowlist of approved public label columns.
    pub approved_labels: Vec<ApprovedColumnSpec>,
    /// Positive allowlist of approved aggregate measure columns.
    pub approved_measures: Vec<ApprovedColumnSpec>,
    /// Optional prespecified allowlist of permitted public cell label tuples (`RFC 12` §4.1).
    pub approved_cell_keys: Option<BTreeSet<BTreeMap<String, ProjectedScalar>>>,
    /// When `true` and `approved_cell_keys` is `Some`, every listed cell key must be present.
    pub require_all_approved_cells: bool,
    /// Optional trusted-side `U03` checked-cell anchors keyed by public label tuple.
    pub checked_cell_anchors: BTreeMap<BTreeMap<String, ProjectedScalar>, CheckedCellAnchor>,
    /// Fixed public replay query IR executed strictly over `public_relation`.
    pub public_query: QueryIr,
}

/// Complete trusted-side request to rebuild a distributable claim from approved cells (`U06`).
#[derive(Debug, Clone)]
pub struct ProjectionRequest<'a> {
    /// Verified private `F07` checked execution result (`#89`); never mutated.
    pub private_source: &'a CheckedExecutionResult,
    /// Verified `U02` disclosure decision (`#107`).
    pub disclosure_decision: &'a DisclosureDecision,
    /// Effective release mode governed by the trusted policy.
    pub release_mode: ReleaseMode,
    /// Positive allowlist of public columns, cells, anchors, and public replay query.
    pub spec: ProjectionSpec,
    /// Requested publication kind (report, full branch, or independently assessed summary).
    pub target: PublicationTarget<'a>,
    /// Optional private branch provenance retained strictly on the trusted side.
    pub branch_provenance: Option<PrivateBranchProvenance>,
    /// Bounded analysis limits enforced before allocation and during staging.
    pub limits: AnalysisLimits,
    /// Exact numeric budget enforced during fresh-cut replay.
    pub exec_budget: ExactBudget,
}

/// Privileged internal audit reason explaining why projection staging was blocked (`RFC 12` §6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectionReason {
    /// Underlying `U02` disclosure classification did not yield `Allow`.
    DisclosureBlocked {
        /// Blocking verdict returned by `U02`.
        verdict: ReleaseVerdict,
    },
    /// Independent summary's own `U02` disclosure assessment did not yield `Allow`.
    SummaryAssessmentBlocked {
        /// Blocking verdict returned by the summary's `U02` evaluation.
        verdict: ReleaseVerdict,
    },
    /// Bound `U02` disclosure inventory base catalog disagreed with the private execution receipt.
    CatalogBindingMismatch,
    /// Caller-supplied `release_mode` disagreed with the mode bound in the `U02` authority decision.
    ReleaseModeMismatch {
        /// Release mode authorized by the bound `U02` decision.
        authorized: ReleaseMode,
        /// Release mode requested by the caller.
        requested: ReleaseMode,
    },
    /// Private execution receipt audience disagreed with the audience bound in the `U02` authority decision.
    AudienceBindingMismatch {
        /// Audience authorized by the bound `U02` decision.
        authorized: String,
        /// Audience observed on the verified private execution receipt.
        observed: String,
    },
    /// Private execution receipt `query_ir_digest` disagreed with the query bound in the `U02` disclosure decision.
    QueryBindingMismatch {
        /// Canonical query IR digest assessed by the bound `U02` disclosure decision.
        assessed: String,
        /// Canonical query IR digest observed on the verified private execution receipt.
        observed: String,
    },
    /// Private `F07` checked execution receipt failed independent cryptographic verification.
    PrivateReceiptVerificationFailed {
        /// Verification failure detail.
        detail: String,
    },
    /// A required parent link is forbidden or unauthorized for full branch publication (`DC02`).
    ForbiddenParentLink {
        /// Reason the parent link blocked branch publication.
        detail: String,
    },
    /// Branch provenance requiring a parent link cannot bypass branch checks as a plain report.
    BranchRequiresIndependentSummaryOrAuthorizedParent,
    /// Full branch publication requested without private branch provenance.
    MissingBranchProvenance,
    /// Independent summary's own disclosure inventory still exposed a `ParentReference`.
    ParentReferenceInIndependentSummary,
    /// `RestrictedAggregate` mode requires exact integer arithmetic (`bunny.exact/v1`).
    UnsupportedNumericProfileForRestrictedAggregate {
        /// Observed non-exact numeric profile.
        found: String,
    },
    /// A requested projection column was absent from the `U02` disclosure inventory or
    /// carried a classification disallowed for its role (`Deny` or `Review`).
    UnapprovedSourceColumn {
        /// Private source column name requested by `ProjectionSpec`.
        source_field: String,
        /// Explanation of why the column cannot be projected.
        detail: String,
    },
    /// A private source row lacked an approved column or failed semantic type / exactness checks.
    InvalidSourceCellValue {
        /// Private source row index.
        row_index: usize,
        /// Column name that failed extraction.
        column: String,
        /// Failure detail.
        detail: String,
    },
    /// A projected cell's public label tuple was outside the prespecified `approved_cell_keys`.
    UnapprovedCellKey {
        /// Private source row index.
        row_index: usize,
    },
    /// Two private source rows mapped to the same public cell label tuple.
    DuplicateCellKey {
        /// Private source row index where the duplicate occurred.
        row_index: usize,
    },
    /// A required prespecified cell key was absent from the private source rows.
    MissingApprovedCell,
    /// A projected cell disagreed with its trusted-side `U03` [`CheckedCellAnchor`].
    CheckedCellAnchorMismatch {
        /// Explanation of the mismatch.
        detail: String,
    },
    /// Bounded analysis limit (`cells`, `work_steps`, or `bytes`) was exhausted (`Review`).
    AnalysisBudgetExhausted {
        /// Exhausted limit dimension.
        limit_kind: &'static str,
        /// Configured limit.
        limit: u64,
        /// Observed usage.
        actual: u64,
    },
    /// Defense-in-depth post-build check detected a private digest or private lineage leak.
    PrivateDigestLeakDetected {
        /// Description of the detected leak boundary.
        detail: String,
    },
}

/// Immutable private-staging handle returned exclusively when `U06` projection succeeds.
///
/// Remains strictly in private staging (no delivery occurs here; carrier inspection
/// belongs to `U07` and durable commit to `U09`). Intentionally omits `Serialize`.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct StagedProjection {
    projected_bytes: Vec<u8>,
    projected_bytes_digest: String,
    projected_claim: ProjectedClaim,
    private_mapping: PrivateDerivationMapping,
    byte_inventory: ProjectionByteInventory,
}

impl StagedProjection {
    /// Immutable canonical RFC 8785 JCS bytes of the distributable [`ProjectedClaim`].
    #[must_use]
    pub fn projected_bytes(&self) -> &[u8] {
        &self.projected_bytes
    }

    /// Lowercase SHA-256 hex digest of [`Self::projected_bytes`].
    #[must_use]
    pub fn projected_bytes_digest(&self) -> &str {
        &self.projected_bytes_digest
    }

    /// Typed distributable [`ProjectedClaim`] serialized into [`Self::projected_bytes`].
    #[must_use]
    pub const fn projected_claim(&self) -> &ProjectedClaim {
        &self.projected_claim
    }

    /// Trusted-side [`PrivateDerivationMapping`] retaining original cuts, receipts, and branch maps.
    #[must_use]
    pub const fn private_mapping(&self) -> &PrivateDerivationMapping {
        &self.private_mapping
    }

    /// Per-surface [`ProjectionByteInventory`] explaining every public byte before `U07` handoff.
    #[must_use]
    pub const fn byte_inventory(&self) -> &ProjectionByteInventory {
        &self.byte_inventory
    }
}

/// Outcome of rebuilding a distributable claim from approved cells (`U06`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum ProjectionOutcome {
    /// Projection succeeded and produced an immutable private-staging candidate.
    Staged(Box<StagedProjection>),
    /// Projection blocked (`Deny` takes precedence over `Review`); zero bytes staged.
    Blocked {
        /// Blocking verdict (`Deny` or `Review`).
        verdict: ReleaseVerdict,
        /// Uniform unprivileged external status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
        /// Privileged audit denial reasons.
        deny_reasons: Vec<ProjectionReason>,
        /// Privileged audit review reasons.
        review_reasons: Vec<ProjectionReason>,
    },
}

struct WorkCounter {
    used: u64,
    limit: u64,
}

impl WorkCounter {
    const fn new(limit: u64) -> Self {
        Self { used: 0, limit }
    }

    fn tick(&mut self) -> Result<(), ProjectionReason> {
        self.used = self.used.saturating_add(1);
        if self.used > self.limit {
            return Err(ProjectionReason::AnalysisBudgetExhausted {
                limit_kind: "work_steps",
                limit: self.limit,
                actual: self.used,
            });
        }
        Ok(())
    }
}

struct ExtractedCell {
    cell: ProjectedCell,
    source_row_index: usize,
    private_evidence_refs: Vec<String>,
    checked_anchor_digest: Option<String>,
}

/// Rebuilds a distributable [`ProjectedClaim`] starting from an **empty output**,
/// materializing a fresh [`ProjectedAggregateCut`] over approved cells and labels,
/// recomputing the claim independently, and keeping the private derivation mapping
/// strictly on the trusted side (`RFC 12` §3, `DC02`, `U06`).
///
/// # Errors
///
/// Returns [`ProjectionError`] only for structurally malformed projection
/// specifications or canonical framing errors; policy, disclosure, parent-link,
/// receipt-verification, cell-allowlist, and budget refusals return
/// [`ProjectionOutcome::Blocked`] with uniform `RELEASE_BLOCKED` public status.
pub fn build_projected_claim(
    request: &ProjectionRequest<'_>,
) -> Result<ProjectionOutcome, ProjectionError> {
    let columns = validate_spec_and_build_columns(&request.spec)?;
    let mut deny_reasons = Vec::new();
    let mut review_reasons = Vec::new();
    let mut work = WorkCounter::new(request.limits.max_work_steps);

    if let Some(bp) = &request.branch_provenance {
        validate_non_empty("branchProvenance.parentCutDigest", &bp.parent_cut_digest)?;
        validate_non_empty(
            "branchProvenance.parentDerivationDigest",
            &bp.parent_derivation_digest,
        )?;
        validate_non_empty("branchProvenance.scenarioId", &bp.scenario_id)?;
        validate_non_empty(
            "branchProvenance.parentReferenceDomain",
            &bp.parent_reference_domain,
        )?;
    }

    check_disclosure_and_receipt(request, &mut deny_reasons, &mut review_reasons);
    check_columns_against_disclosure_inventory(request, &mut deny_reasons, &mut review_reasons);
    let (pub_kind, authorized_parent, disposition, summary_meta) =
        check_target_and_parent_boundary(request, &mut deny_reasons, &mut review_reasons)?;

    let extracted =
        extract_approved_cells(request, &mut work, &mut deny_reasons, &mut review_reasons);

    if !deny_reasons.is_empty() || !review_reasons.is_empty() {
        return Ok(build_blocked_outcome(deny_reasons, review_reasons));
    }

    let mut extracted = extracted;
    extracted.sort_by(|a, b| a.cell.cmp(&b.cell));

    let cells: Vec<ProjectedCell> = extracted.iter().map(|e| e.cell.clone()).collect();
    let projected_cut = ProjectedAggregateCut::materialize(
        request.spec.public_relation.clone(),
        pub_kind,
        columns,
        cells,
        authorized_parent,
    )?;

    let projected_claim = ProjectedClaim::build_from_cut(
        projected_cut,
        request.spec.public_query.clone(),
        request.exec_budget,
    )?;
    let projected_bytes = projected_claim.to_canonical_bytes()?;
    check_no_private_digest_leak(
        request,
        &projected_bytes,
        &projected_claim,
        &mut deny_reasons,
    );
    if projected_bytes.len() > request.limits.max_bytes {
        review_reasons.push(ProjectionReason::AnalysisBudgetExhausted {
            limit_kind: "bytes",
            limit: u64::try_from(request.limits.max_bytes).unwrap_or(u64::MAX),
            actual: u64::try_from(projected_bytes.len()).unwrap_or(u64::MAX),
        });
    }
    if !deny_reasons.is_empty() || !review_reasons.is_empty() {
        return Ok(build_blocked_outcome(deny_reasons, review_reasons));
    }

    // Defense-in-depth: independently replay our own staged bytes before returning Staged.
    let replay_report =
        replay_projected_claim_bytes(&projected_bytes, request.limits, request.exec_budget)?;

    let projected_bytes_digest = sha256_hex(&projected_bytes);
    let staged = assemble_staged_projection(
        request,
        extracted,
        projected_claim,
        projected_bytes,
        projected_bytes_digest,
        replay_report,
        disposition,
        summary_meta,
    )?;
    Ok(ProjectionOutcome::Staged(Box::new(staged)))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal assembly helper binding all verified staging artifacts"
)]
fn assemble_staged_projection(
    request: &ProjectionRequest<'_>,
    extracted: Vec<ExtractedCell>,
    projected_claim: ProjectedClaim,
    projected_bytes: Vec<u8>,
    projected_bytes_digest: String,
    replay_report: super::claim::IndependentReplayReport,
    disposition: ParentLinkDisposition,
    summary_meta: SummaryAssessmentMeta,
) -> Result<StagedProjection, ProjectionError> {
    let byte_inventory =
        projected_claim.build_byte_inventory(&projected_bytes, projected_bytes_digest.clone())?;

    let branch_mapping = request.branch_provenance.as_ref().map(|bp| {
        PrivateBranchMapping::new(
            bp.parent_cut_digest.clone(),
            bp.parent_derivation_digest.clone(),
            bp.overlay_digest.clone(),
            bp.rehearsal_digest.clone(),
            bp.scenario_id.clone(),
            bp.branch_note.clone(),
            bp.parent_reference_domain.clone(),
            disposition,
        )
    });
    let cell_mappings: Vec<PrivateCellMapping> = extracted
        .into_iter()
        .map(|e| {
            PrivateCellMapping::new(
                e.cell.cell_ref,
                e.source_row_index,
                e.private_evidence_refs,
                e.checked_anchor_digest,
            )
        })
        .collect();

    let auth = request.disclosure_decision.authority_decision();
    let private_mapping = PrivateDerivationMapping::build(PrivateDerivationMappingParts {
        original_checked_receipt: request.private_source.receipt.clone(),
        disclosure_inventory_digest: request
            .disclosure_decision
            .inventory()
            .inventory_digest()
            .to_owned(),
        authority_subject_digest: auth.subject_digest().to_owned(),
        policy_id: auth.policy_id().to_owned(),
        policy_revision: auth.policy_revision(),
        projected_cut_digest: replay_report.projected_cut_digest,
        projected_claim_digest: replay_report.claim_digest,
        projected_derivation_digest: replay_report.public_derivation_digest,
        projected_bytes_digest: projected_bytes_digest.clone(),
        branch_mapping,
        cell_mappings,
        independent_summary_assessment_id: summary_meta.0,
        independent_summary_inventory_digest: summary_meta.1,
        residual_partition_digest: summary_meta.2,
    })?;

    Ok(StagedProjection {
        projected_bytes,
        projected_bytes_digest,
        projected_claim,
        private_mapping,
        byte_inventory,
    })
}

fn validate_spec_and_build_columns(
    spec: &ProjectionSpec,
) -> Result<Vec<PublicColumnSchema>, ProjectionError> {
    validate_non_empty("spec.publicRelation", &spec.public_relation)?;
    if spec.approved_measures.is_empty() {
        return Err(ProjectionError::InvalidSpec {
            detail: "projection spec must declare at least one approved measure".to_owned(),
        });
    }
    let mut seen_public = BTreeSet::new();
    let mut seen_source = BTreeSet::new();
    let mut columns = Vec::with_capacity(spec.approved_labels.len() + spec.approved_measures.len());

    for col in &spec.approved_labels {
        validate_column_spec(col, &mut seen_public, &mut seen_source)?;
        columns.push(PublicColumnSchema {
            public_label: col.public_label.clone(),
            semantic_type: col.semantic_type,
            role: PublicColumnRole::ApprovedLabel,
        });
    }
    for col in &spec.approved_measures {
        validate_column_spec(col, &mut seen_public, &mut seen_source)?;
        columns.push(PublicColumnSchema {
            public_label: col.public_label.clone(),
            semantic_type: col.semantic_type,
            role: PublicColumnRole::ApprovedMeasure,
        });
    }
    columns.sort();
    Ok(columns)
}

fn validate_column_spec(
    col: &ApprovedColumnSpec,
    seen_public: &mut BTreeSet<String>,
    seen_source: &mut BTreeSet<String>,
) -> Result<(), ProjectionError> {
    validate_non_empty("column.sourceField", &col.source_field)?;
    validate_non_empty("column.publicLabel", &col.public_label)?;
    if !seen_public.insert(col.public_label.clone()) {
        return Err(ProjectionError::InvalidSpec {
            detail: format!("duplicate approved public_label {:?}", col.public_label),
        });
    }
    if !seen_source.insert(col.source_field.clone()) {
        return Err(ProjectionError::InvalidSpec {
            detail: format!("duplicate approved source_field {:?}", col.source_field),
        });
    }
    Ok(())
}

fn check_authority_binding(
    request: &ProjectionRequest<'_>,
    decision: &DisclosureDecision,
    deny_reasons: &mut Vec<ProjectionReason>,
) {
    let auth = decision.authority_decision();
    if request.release_mode != auth.release_mode() {
        deny_reasons.push(ProjectionReason::ReleaseModeMismatch {
            authorized: auth.release_mode(),
            requested: request.release_mode,
        });
    }
    if request.private_source.receipt.audience != auth.audience() {
        deny_reasons.push(ProjectionReason::AudienceBindingMismatch {
            authorized: auth.audience().to_owned(),
            observed: request.private_source.receipt.audience.clone(),
        });
    }
    let observed_query_digest = &request
        .private_source
        .receipt
        .derivation_receipt
        .query_ir_digest;
    if decision.query_ir_digest() != observed_query_digest {
        deny_reasons.push(ProjectionReason::QueryBindingMismatch {
            assessed: decision.query_ir_digest().to_owned(),
            observed: observed_query_digest.clone(),
        });
    }
}

fn check_disclosure_and_receipt(
    request: &ProjectionRequest<'_>,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) {
    match request.disclosure_decision.verdict() {
        ReleaseVerdict::Allow => {}
        ReleaseVerdict::Deny => deny_reasons.push(ProjectionReason::DisclosureBlocked {
            verdict: ReleaseVerdict::Deny,
        }),
        ReleaseVerdict::Review => review_reasons.push(ProjectionReason::DisclosureBlocked {
            verdict: ReleaseVerdict::Review,
        }),
    }

    check_authority_binding(request, request.disclosure_decision, deny_reasons);

    if request
        .disclosure_decision
        .inventory()
        .base_catalog_digest()
        != request
            .private_source
            .receipt
            .derivation_receipt
            .catalog_digest
    {
        deny_reasons.push(ProjectionReason::CatalogBindingMismatch);
    }

    if let Err(err) = verify_checked_execution_receipt(
        &request.private_source.receipt,
        &request.private_source.rows,
    ) {
        deny_reasons.push(ProjectionReason::PrivateReceiptVerificationFailed {
            detail: err.to_string(),
        });
    }

    if (request.release_mode == ReleaseMode::RestrictedAggregate
        || request
            .disclosure_decision
            .authority_decision()
            .release_mode()
            == ReleaseMode::RestrictedAggregate)
        && request.spec.public_query.numeric_profile != EXACT_PROFILE_ID
    {
        deny_reasons.push(
            ProjectionReason::UnsupportedNumericProfileForRestrictedAggregate {
                found: request.spec.public_query.numeric_profile.clone(),
            },
        );
    }
}

type SummaryAssessmentMeta = (Option<String>, Option<String>, Option<String>);

type TargetCheckResult = (
    ProjectedPublicationKind,
    Option<AuthorizedPublicParentRef>,
    ParentLinkDisposition,
    SummaryAssessmentMeta,
);

fn check_target_and_parent_boundary(
    request: &ProjectionRequest<'_>,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) -> Result<TargetCheckResult, ProjectionError> {
    match &request.target {
        PublicationTarget::RestrictedAggregateReport => {
            Ok(check_restricted_report_target(request, deny_reasons))
        }
        PublicationTarget::ReplayableBranch { authorized_parent } => {
            check_replayable_branch_target(request, authorized_parent.as_ref(), deny_reasons)
        }
        PublicationTarget::IndependentSummary { assessment } => {
            check_independent_summary_target(request, assessment, deny_reasons, review_reasons)
        }
    }
}

fn check_restricted_report_target(
    request: &ProjectionRequest<'_>,
    deny_reasons: &mut Vec<ProjectionReason>,
) -> TargetCheckResult {
    if request
        .branch_provenance
        .as_ref()
        .is_some_and(|bp| bp.parent_link_required_for_full_replay)
    {
        deny_reasons.push(ProjectionReason::BranchRequiresIndependentSummaryOrAuthorizedParent);
    }
    if has_parent_reference_in_inventory(request.disclosure_decision) {
        deny_reasons.push(ProjectionReason::ForbiddenParentLink {
            detail: "restricted aggregate report forbids exposed parent references".to_owned(),
        });
    }
    (
        ProjectedPublicationKind::RestrictedAggregateReport,
        None,
        ParentLinkDisposition::NotApplicable,
        (None, None, None),
    )
}

fn check_replayable_branch_target(
    request: &ProjectionRequest<'_>,
    authorized_parent: Option<&AuthorizedPublicParentRef>,
    deny_reasons: &mut Vec<ProjectionReason>,
) -> Result<TargetCheckResult, ProjectionError> {
    let blocked_stub = (
        ProjectedPublicationKind::ReplayableBranch,
        None,
        ParentLinkDisposition::NotApplicable,
        (None, None, None),
    );
    if request.branch_provenance.is_none() {
        deny_reasons.push(ProjectionReason::MissingBranchProvenance);
        return Ok(blocked_stub);
    }
    let auth_mode = request
        .disclosure_decision
        .authority_decision()
        .release_mode();
    if request.release_mode == ReleaseMode::RestrictedAggregate
        || auth_mode == ReleaseMode::RestrictedAggregate
    {
        deny_reasons.push(ProjectionReason::ForbiddenParentLink {
            detail:
                "restricted_aggregate mode forbids full branch publication over private parent links"
                    .to_owned(),
        });
        return Ok(blocked_stub);
    }
    let Some(parent_ref) = authorized_parent else {
        deny_reasons.push(ProjectionReason::ForbiddenParentLink {
            detail: "full branch publication requires an explicitly authorized public parent link"
                .to_owned(),
        });
        return Ok(blocked_stub);
    };
    parent_ref.validate()?;
    if !is_full_disclosure_authorized(request) {
        for (label, digest) in collect_private_digests(request, None) {
            if !digest.is_empty()
                && (parent_ref
                    .parent_projected_cut_digest
                    .eq_ignore_ascii_case(digest)
                    || parent_ref.parent_claim_digest.eq_ignore_ascii_case(digest))
            {
                deny_reasons.push(ProjectionReason::ForbiddenParentLink {
                    detail: format!(
                        "private digest {label} cannot be exported as an authorized public parent reference"
                    ),
                });
            }
        }
    }
    let rel_authorized = request
        .disclosure_decision
        .inventory()
        .associations()
        .values()
        .any(|assoc| {
            !assoc.unclassified
                && assoc.required_relationship_label() == parent_ref.authorized_relationship
        });
    if !rel_authorized {
        deny_reasons.push(ProjectionReason::ForbiddenParentLink {
            detail: format!(
                "parent link relationship {:?} is not authorized in the bound U02 disclosure inventory",
                parent_ref.authorized_relationship
            ),
        });
    }
    let disposition = ParentLinkDisposition::AuthorizedPublicParentLink {
        relationship: parent_ref.authorized_relationship.clone(),
        public_parent_cut_digest: parent_ref.parent_projected_cut_digest.clone(),
    };
    Ok((
        ProjectedPublicationKind::ReplayableBranch,
        Some(parent_ref.clone()),
        disposition,
        (None, None, None),
    ))
}

fn check_independent_summary_target(
    request: &ProjectionRequest<'_>,
    assessment: &IndependentSummaryAssessment<'_>,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) -> Result<TargetCheckResult, ProjectionError> {
    validate_non_empty("assessment.assessmentId", &assessment.assessment_id)?;
    match assessment.summary_disclosure_decision.verdict() {
        ReleaseVerdict::Allow => {}
        ReleaseVerdict::Deny => {
            deny_reasons.push(ProjectionReason::SummaryAssessmentBlocked {
                verdict: ReleaseVerdict::Deny,
            });
        }
        ReleaseVerdict::Review => {
            review_reasons.push(ProjectionReason::SummaryAssessmentBlocked {
                verdict: ReleaseVerdict::Review,
            });
        }
    }
    check_authority_binding(
        request,
        assessment.summary_disclosure_decision,
        deny_reasons,
    );
    check_columns_against_inventory(
        assessment.summary_disclosure_decision.inventory(),
        &request.spec,
        assessment
            .summary_disclosure_decision
            .authority_decision()
            .release_mode(),
        deny_reasons,
        review_reasons,
    );
    if assessment
        .summary_disclosure_decision
        .inventory()
        .base_catalog_digest()
        != request
            .private_source
            .receipt
            .derivation_receipt
            .catalog_digest
    {
        deny_reasons.push(ProjectionReason::CatalogBindingMismatch);
    }
    if has_parent_reference_in_inventory(assessment.summary_disclosure_decision) {
        deny_reasons.push(ProjectionReason::ParentReferenceInIndependentSummary);
    }
    let disposition = if request.branch_provenance.is_some() {
        ParentLinkDisposition::OmittedInIndependentSummary
    } else {
        ParentLinkDisposition::NotApplicable
    };
    Ok((
        ProjectedPublicationKind::IndependentSummary,
        None,
        disposition,
        (
            Some(assessment.assessment_id.clone()),
            Some(
                assessment
                    .summary_disclosure_decision
                    .inventory()
                    .inventory_digest()
                    .to_owned(),
            ),
            assessment.residual_partition_digest.clone(),
        ),
    ))
}

fn has_parent_reference_in_inventory(decision: &DisclosureDecision) -> bool {
    decision
        .inventory()
        .stable_references()
        .iter()
        .any(|r| r.kind == StableReferenceKind::ParentReference)
}

fn extract_approved_cells(
    request: &ProjectionRequest<'_>,
    work: &mut WorkCounter,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) -> Vec<ExtractedCell> {
    let row_count = request.private_source.rows.len();
    if row_count > request.limits.max_cells {
        review_reasons.push(ProjectionReason::AnalysisBudgetExhausted {
            limit_kind: "cells",
            limit: u64::try_from(request.limits.max_cells).unwrap_or(u64::MAX),
            actual: u64::try_from(row_count).unwrap_or(u64::MAX),
        });
        return Vec::new();
    }

    let mut extracted = Vec::with_capacity(row_count);
    let mut seen_label_keys = BTreeSet::new();
    let private_cut_digest = &request.private_source.receipt.derivation_receipt.cut_digest;

    for (row_index, row) in request.private_source.rows.iter().enumerate() {
        if let Err(reason) = work.tick() {
            review_reasons.push(reason);
            return Vec::new();
        }
        let Some((public_labels, aggregate_values)) =
            extract_row_maps(row_index, row, request, work, deny_reasons, review_reasons)
        else {
            continue;
        };

        if let Some(allowed_keys) = &request.spec.approved_cell_keys
            && !allowed_keys.contains(&public_labels)
        {
            deny_reasons.push(ProjectionReason::UnapprovedCellKey { row_index });
            continue;
        }
        if !seen_label_keys.insert(public_labels.clone()) {
            deny_reasons.push(ProjectionReason::DuplicateCellKey { row_index });
            continue;
        }

        let checked_anchor_digest = verify_checked_cell_anchor(
            &public_labels,
            &aggregate_values,
            private_cut_digest,
            request,
            deny_reasons,
        );

        let cell = match ProjectedCell::new(public_labels, aggregate_values) {
            Ok(cell) => cell,
            Err(err) => {
                deny_reasons.push(ProjectionReason::InvalidSourceCellValue {
                    row_index,
                    column: "<cell>".to_owned(),
                    detail: err.to_string(),
                });
                continue;
            }
        };

        let mut private_refs: Vec<String> = row
            .evidence_refs
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        private_refs.sort();

        extracted.push(ExtractedCell {
            cell,
            source_row_index: row_index,
            private_evidence_refs: private_refs,
            checked_anchor_digest,
        });
    }

    if request.spec.require_all_approved_cells
        && let Some(allowed_keys) = &request.spec.approved_cell_keys
        && allowed_keys.iter().any(|k| !seen_label_keys.contains(k))
    {
        deny_reasons.push(ProjectionReason::MissingApprovedCell);
    }

    if !request.spec.checked_cell_anchors.is_empty()
        && request.spec.checked_cell_anchors.len() != extracted.len()
    {
        deny_reasons.push(ProjectionReason::CheckedCellAnchorMismatch {
            detail: format!(
                "expected 1-to-1 U03 CheckedCellAnchor coverage: {} anchors vs {} projected cells",
                request.spec.checked_cell_anchors.len(),
                extracted.len()
            ),
        });
    }

    extracted
}

fn check_columns_against_disclosure_inventory(
    request: &ProjectionRequest<'_>,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) {
    check_columns_against_inventory(
        request.disclosure_decision.inventory(),
        &request.spec,
        request
            .disclosure_decision
            .authority_decision()
            .release_mode(),
        deny_reasons,
        review_reasons,
    );
}

fn check_columns_against_inventory(
    inventory: &super::super::inventory::DisclosureInventory,
    spec: &ProjectionSpec,
    release_mode: ReleaseMode,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) {
    for col in &spec.approved_labels {
        check_one_column_classification(
            inventory,
            &col.source_field,
            true,
            release_mode,
            deny_reasons,
            review_reasons,
        );
    }
    for col in &spec.approved_measures {
        check_one_column_classification(
            inventory,
            &col.source_field,
            false,
            release_mode,
            deny_reasons,
            review_reasons,
        );
    }
}

fn check_one_column_classification(
    inventory: &super::super::inventory::DisclosureInventory,
    source_field: &str,
    is_label: bool,
    release_mode: ReleaseMode,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) {
    let mut matched = false;
    for entry in inventory
        .entries()
        .values()
        .filter(|entry| entry.output_alias == source_field)
    {
        matched = true;
        match entry.effective_classification {
            FieldClassification::Public => {}
            FieldClassification::Protected => {
                if release_mode == ReleaseMode::PublicMaterial
                    || (release_mode == ReleaseMode::RestrictedAggregate && is_label)
                {
                    deny_reasons.push(ProjectionReason::UnapprovedSourceColumn {
                        source_field: source_field.to_owned(),
                        detail: "protected column cannot serve as a public label in restricted_aggregate or public_material mode"
                            .to_owned(),
                    });
                }
            }
            FieldClassification::Forbidden => {
                deny_reasons.push(ProjectionReason::UnapprovedSourceColumn {
                    source_field: source_field.to_owned(),
                    detail: "forbidden column cannot be projected".to_owned(),
                });
            }
            FieldClassification::Unknown => {
                review_reasons.push(ProjectionReason::UnapprovedSourceColumn {
                    source_field: source_field.to_owned(),
                    detail: "column classification is unknown and requires review".to_owned(),
                });
            }
        }
    }
    if !matched {
        deny_reasons.push(ProjectionReason::UnapprovedSourceColumn {
            source_field: source_field.to_owned(),
            detail: "source column is not present in the bound U02 disclosure inventory".to_owned(),
        });
    }
}

fn extract_row_maps(
    row_index: usize,
    row: &ken_exec::Row,
    request: &ProjectionRequest<'_>,
    work: &mut WorkCounter,
    deny_reasons: &mut Vec<ProjectionReason>,
    review_reasons: &mut Vec<ProjectionReason>,
) -> Option<(
    BTreeMap<String, ProjectedScalar>,
    BTreeMap<String, ProjectedScalar>,
)> {
    let mut public_labels = BTreeMap::new();
    let mut aggregate_values = BTreeMap::new();
    let mut ok = true;

    for col in &request.spec.approved_labels {
        if let Err(reason) = work.tick() {
            review_reasons.push(reason);
            return None;
        }
        match extract_column(row_index, row, col, false) {
            Ok(val) => {
                public_labels.insert(col.public_label.clone(), val);
            }
            Err(reason) => {
                deny_reasons.push(reason);
                ok = false;
            }
        }
    }
    let require_exact = request.release_mode == ReleaseMode::RestrictedAggregate;
    for col in &request.spec.approved_measures {
        if let Err(reason) = work.tick() {
            review_reasons.push(reason);
            return None;
        }
        match extract_column(row_index, row, col, require_exact) {
            Ok(val) => {
                aggregate_values.insert(col.public_label.clone(), val);
            }
            Err(reason) => {
                deny_reasons.push(reason);
                ok = false;
            }
        }
    }

    ok.then_some((public_labels, aggregate_values))
}

fn extract_column(
    row_index: usize,
    row: &ken_exec::Row,
    col: &ApprovedColumnSpec,
    require_exact_int: bool,
) -> Result<ProjectedScalar, ProjectionReason> {
    let Some(raw_val) = row.fields.get(&col.source_field) else {
        return Err(ProjectionReason::InvalidSourceCellValue {
            row_index,
            column: col.source_field.clone(),
            detail: "approved source column missing from private execution row".to_owned(),
        });
    };
    let scalar = ProjectedScalar::from_exec_value(raw_val).map_err(|err| {
        ProjectionReason::InvalidSourceCellValue {
            row_index,
            column: col.source_field.clone(),
            detail: err.to_string(),
        }
    })?;
    if !scalar.matches_semantic_type(col.semantic_type) {
        return Err(ProjectionReason::InvalidSourceCellValue {
            row_index,
            column: col.source_field.clone(),
            detail: format!(
                "value did not match declared semantic type {:?}",
                col.semantic_type
            ),
        });
    }
    if require_exact_int && !matches!(scalar, ProjectedScalar::ExactInt(_)) {
        return Err(ProjectionReason::InvalidSourceCellValue {
            row_index,
            column: col.source_field.clone(),
            detail: "restricted_aggregate measures must be non-null exact integers".to_owned(),
        });
    }
    Ok(scalar)
}

fn verify_checked_cell_anchor(
    public_labels: &BTreeMap<String, ProjectedScalar>,
    aggregate_values: &BTreeMap<String, ProjectedScalar>,
    private_cut_digest: &str,
    request: &ProjectionRequest<'_>,
    deny_reasons: &mut Vec<ProjectionReason>,
) -> Option<String> {
    if request.spec.checked_cell_anchors.is_empty() {
        return None;
    }
    let Some(anchor) = request.spec.checked_cell_anchors.get(public_labels) else {
        deny_reasons.push(ProjectionReason::CheckedCellAnchorMismatch {
            detail: "projected cell has no matching U03 CheckedCellAnchor".to_owned(),
        });
        return None;
    };
    if anchor.cut_digest() != private_cut_digest {
        deny_reasons.push(ProjectionReason::CheckedCellAnchorMismatch {
            detail: "U03 CheckedCellAnchor cut_digest disagrees with private execution cut_digest"
                .to_owned(),
        });
        return None;
    }
    let matched_measure = request.spec.approved_measures.iter().find_map(|m| {
        if m.source_field == anchor.measure_name() || m.public_label == anchor.measure_name() {
            aggregate_values.get(&m.public_label)
        } else {
            None
        }
    });
    match matched_measure.and_then(ProjectedScalar::as_exact_i128) {
        Some(val) if val == anchor.total_minor_units() => {
            Some(anchor.commitment_digest().to_owned())
        }
        _ => {
            deny_reasons.push(ProjectionReason::CheckedCellAnchorMismatch {
                detail: format!(
                    "projected cell measure disagrees with U03 CheckedCellAnchor total for {:?}",
                    anchor.measure_name()
                ),
            });
            None
        }
    }
}

fn is_full_disclosure_authorized(request: &ProjectionRequest<'_>) -> bool {
    request.release_mode == ReleaseMode::FullDisclosure
        && request
            .disclosure_decision
            .authority_decision()
            .release_mode()
            == ReleaseMode::FullDisclosure
}

fn allowed_public_parent_digests(
    request_mode: ReleaseMode,
    auth_mode: ReleaseMode,
    authorized_parent: Option<&AuthorizedPublicParentRef>,
) -> BTreeSet<&str> {
    if request_mode == ReleaseMode::FullDisclosure && auth_mode == ReleaseMode::FullDisclosure {
        authorized_parent
            .map(|p| {
                BTreeSet::from([
                    p.parent_projected_cut_digest.as_str(),
                    p.parent_claim_digest.as_str(),
                ])
            })
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    }
}

fn collect_private_digests<'a>(
    request: &'a ProjectionRequest<'_>,
    public_claim: Option<&ProjectedClaim>,
) -> Vec<(&'static str, &'a str)> {
    let orig = &request.private_source.receipt;
    let orig_deriv = &orig.derivation_receipt;

    let mut digests: Vec<(&'static str, &'a str)> = vec![
        ("originalCutDigest", orig_deriv.cut_digest.as_str()),
        ("originalCatalogDigest", orig_deriv.catalog_digest.as_str()),
        (
            "originalDerivationDigest",
            orig_deriv.derivation_digest.as_str(),
        ),
        (
            "originalCheckedReceiptDigest",
            orig.checked_receipt_digest.as_str(),
        ),
        (
            "originalContextBindingDigest",
            orig.context_binding_digest.as_str(),
        ),
        ("originalFootprintDigest", orig.footprint_digest.as_str()),
        ("originalManifestDigest", orig.manifest_digest.as_str()),
        ("originalDecisionDigest", orig.decision_digest.as_str()),
        (
            "originalTrustSnapshotDigest",
            orig.trust_snapshot_digest.as_str(),
        ),
        (
            "originalAdmissionPolicyDigest",
            orig.admission_policy_digest.as_str(),
        ),
        ("originalScopeDigest", orig.scope_digest.as_str()),
    ];
    if public_claim.is_none_or(|c| orig_deriv.result_digest != c.public_receipt.result_digest) {
        digests.push(("originalResultDigest", orig_deriv.result_digest.as_str()));
    }
    if public_claim.is_none_or(|c| orig_deriv.query_ir_digest != c.public_receipt.query_ir_digest) {
        digests.push(("originalQueryIrDigest", orig_deriv.query_ir_digest.as_str()));
    }
    for w in &orig.accepted_witness_digests {
        digests.push(("originalWitnessDigest", w.as_str()));
    }
    if let Some(bp) = &request.branch_provenance {
        digests.push(("privateParentCutDigest", bp.parent_cut_digest.as_str()));
        digests.push((
            "privateParentDerivationDigest",
            bp.parent_derivation_digest.as_str(),
        ));
        if let Some(d) = &bp.overlay_digest {
            digests.push(("privateOverlayDigest", d.as_str()));
        }
        if let Some(d) = &bp.rehearsal_digest {
            digests.push(("privateRehearsalDigest", d.as_str()));
        }
    }
    digests
}

fn check_no_private_digest_leak(
    request: &ProjectionRequest<'_>,
    projected_bytes: &[u8],
    claim: &ProjectedClaim,
    deny_reasons: &mut Vec<ProjectionReason>,
) {
    let orig = &request.private_source.receipt;
    let orig_deriv = &orig.derivation_receipt;

    if claim.public_receipt.cut_digest == orig_deriv.cut_digest
        || claim.public_receipt.derivation_digest == orig_deriv.derivation_digest
        || claim.public_receipt.catalog_digest == orig_deriv.catalog_digest
    {
        deny_reasons.push(ProjectionReason::PrivateDigestLeakDetected {
            detail: "public receipt reused a private cut, catalog, or derivation digest".to_owned(),
        });
    }

    let orig_lineage: BTreeSet<&str> = orig_deriv.lineage_refs.iter().map(String::as_str).collect();
    for r in &claim.public_receipt.lineage_refs {
        if !r.starts_with(PUBLIC_CELL_REF_PREFIX) || orig_lineage.contains(r.as_str()) {
            deny_reasons.push(ProjectionReason::PrivateDigestLeakDetected {
                detail: "public receipt exposed a non-projected or original private lineage ref"
                    .to_owned(),
            });
        }
    }

    let Ok(utf8) = std::str::from_utf8(projected_bytes) else {
        deny_reasons.push(ProjectionReason::PrivateDigestLeakDetected {
            detail: "projected bytes were not valid UTF-8".to_owned(),
        });
        return;
    };

    let allowed_public_parent_digests = allowed_public_parent_digests(
        request.release_mode,
        request
            .disclosure_decision
            .authority_decision()
            .release_mode(),
        claim.projected_cut.authorized_parent.as_ref(),
    );

    let forbidden_digests = collect_private_digests(request, Some(claim));

    for (label, digest) in forbidden_digests {
        if digest.len() >= 16
            && !allowed_public_parent_digests.contains(digest)
            && utf8.contains(digest)
        {
            deny_reasons.push(ProjectionReason::PrivateDigestLeakDetected {
                detail: format!("private digest {label} appeared in staged projected bytes"),
            });
        }
    }
}

fn build_blocked_outcome(
    mut deny_reasons: Vec<ProjectionReason>,
    mut review_reasons: Vec<ProjectionReason>,
) -> ProjectionOutcome {
    deny_reasons.sort();
    deny_reasons.dedup();
    review_reasons.sort();
    review_reasons.dedup();
    let verdict = if deny_reasons.is_empty() {
        ReleaseVerdict::Review
    } else {
        ReleaseVerdict::Deny
    };
    ProjectionOutcome::Blocked {
        verdict,
        public_status: PublicReleaseStatus::Blocked {
            code: RELEASE_BLOCKED_CODE,
        },
        deny_reasons,
        review_reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::inventory::{
        DependencyGraphSnapshot, DisclosureInventory, DisclosureInventorySpec, FieldProvenance,
        InventoryError, SurfaceKind,
    };
    use super::*;

    fn inventory_with_entries(
        entries: Vec<(&str, &str, FieldClassification)>,
    ) -> Result<DisclosureInventory, InventoryError> {
        let mut map = BTreeMap::new();
        for (location, alias, classification) in entries {
            map.insert(
                location.to_owned(),
                FieldProvenance {
                    output_alias: alias.to_owned(),
                    logical_location: location.to_owned(),
                    surface_kind: SurfaceKind::RowField,
                    transformations: BTreeSet::new(),
                    value_dependencies: BTreeSet::new(),
                    hidden_dependencies: BTreeSet::new(),
                    channels: BTreeSet::new(),
                    own_roles: BTreeSet::new(),
                    propagated_roles: BTreeSet::new(),
                    identity_domains: BTreeSet::new(),
                    effective_classification: classification,
                    stable_references: BTreeSet::new(),
                },
            );
        }
        DisclosureInventory::from_spec(DisclosureInventorySpec {
            dataset_id: "ds.test".to_owned(),
            base_catalog_digest: "1".repeat(64),
            companion_digest: "2".repeat(64),
            entries: map,
            associations: BTreeMap::new(),
            stable_references: BTreeSet::new(),
            before_projection_graph: None,
            after_projection_graph: DependencyGraphSnapshot {
                stage: "after".to_owned(),
                visible_fields: BTreeSet::new(),
                hidden_context_dependencies: BTreeSet::new(),
                edges: BTreeSet::new(),
            },
            simplification_audits: Vec::new(),
            work_steps: 1,
        })
    }

    #[test]
    fn public_entry_cannot_shadow_forbidden_entry_with_same_alias() -> Result<(), InventoryError> {
        let inv = inventory_with_entries(vec![
            ("a.header.region", "region", FieldClassification::Public),
            ("z.table.region", "region", FieldClassification::Forbidden),
        ])?;
        let mut deny = Vec::new();
        let mut review = Vec::new();
        check_one_column_classification(
            &inv,
            "region",
            true,
            ReleaseMode::RestrictedAggregate,
            &mut deny,
            &mut review,
        );
        assert_eq!(review, Vec::new());
        assert_eq!(deny.len(), 1);
        assert!(matches!(
            &deny[0],
            ProjectionReason::UnapprovedSourceColumn { source_field, detail }
                if source_field == "region" && detail.contains("forbidden")
        ));
        Ok(())
    }

    #[test]
    fn public_entry_cannot_shadow_unknown_entry_with_same_alias() -> Result<(), InventoryError> {
        let inv = inventory_with_entries(vec![
            ("a.header.region", "region", FieldClassification::Public),
            ("z.table.region", "region", FieldClassification::Unknown),
        ])?;
        let mut deny = Vec::new();
        let mut review = Vec::new();
        check_one_column_classification(
            &inv,
            "region",
            true,
            ReleaseMode::RestrictedAggregate,
            &mut deny,
            &mut review,
        );
        assert_eq!(deny, Vec::new());
        assert_eq!(review.len(), 1);
        assert!(matches!(
            &review[0],
            ProjectionReason::UnapprovedSourceColumn { source_field, detail }
                if source_field == "region" && detail.contains("unknown")
        ));
        Ok(())
    }

    #[test]
    fn duplicate_alias_with_unknown_and_forbidden_preserves_deny_over_review()
    -> Result<(), InventoryError> {
        let inv = inventory_with_entries(vec![
            ("a.header.region", "region", FieldClassification::Public),
            ("m.meta.region", "region", FieldClassification::Unknown),
            ("z.table.region", "region", FieldClassification::Forbidden),
        ])?;
        let mut deny = Vec::new();
        let mut review = Vec::new();
        check_one_column_classification(
            &inv,
            "region",
            true,
            ReleaseMode::RestrictedAggregate,
            &mut deny,
            &mut review,
        );
        assert_eq!(deny.len(), 1);
        assert_eq!(review.len(), 1);
        let outcome = build_blocked_outcome(deny, review);
        assert!(matches!(
            outcome,
            ProjectionOutcome::Blocked {
                verdict: ReleaseVerdict::Deny,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn public_entry_cannot_shadow_protected_entry_across_modes() -> Result<(), InventoryError> {
        let inv = inventory_with_entries(vec![
            ("a.header.metric", "metric", FieldClassification::Public),
            ("z.table.metric", "metric", FieldClassification::Protected),
        ])?;

        // Protected label in RestrictedAggregate -> Deny.
        let mut deny = Vec::new();
        let mut review = Vec::new();
        check_one_column_classification(
            &inv,
            "metric",
            true,
            ReleaseMode::RestrictedAggregate,
            &mut deny,
            &mut review,
        );
        assert_eq!(deny.len(), 1);
        assert_eq!(review, Vec::new());

        // Protected measure in PublicMaterial -> Deny.
        deny.clear();
        check_one_column_classification(
            &inv,
            "metric",
            false,
            ReleaseMode::PublicMaterial,
            &mut deny,
            &mut review,
        );
        assert_eq!(deny.len(), 1);
        assert_eq!(review, Vec::new());

        // Protected measure in RestrictedAggregate -> allowed.
        deny.clear();
        check_one_column_classification(
            &inv,
            "metric",
            false,
            ReleaseMode::RestrictedAggregate,
            &mut deny,
            &mut review,
        );
        assert_eq!(deny, Vec::new());
        assert_eq!(review, Vec::new());
        Ok(())
    }

    #[test]
    fn missing_alias_is_denied() -> Result<(), InventoryError> {
        let inv = inventory_with_entries(vec![(
            "rows.col.department",
            "department",
            FieldClassification::Public,
        )])?;
        let mut deny = Vec::new();
        let mut review = Vec::new();
        check_one_column_classification(
            &inv,
            "missing_col",
            true,
            ReleaseMode::RestrictedAggregate,
            &mut deny,
            &mut review,
        );
        assert_eq!(deny.len(), 1);
        assert_eq!(review, Vec::new());
        assert!(matches!(
            &deny[0],
            ProjectionReason::UnapprovedSourceColumn { source_field, .. }
                if source_field == "missing_col"
        ));
        Ok(())
    }

    #[test]
    fn allowed_public_parent_digests_only_exempts_dual_full_disclosure() {
        let parent_ref = AuthorizedPublicParentRef {
            parent_projected_cut_digest: "a".repeat(64),
            parent_claim_digest: "b".repeat(64),
            public_branch_label: "branch-public".to_owned(),
            authorized_relationship: "rel.parent".to_owned(),
        };
        let modes = [
            ReleaseMode::PublicMaterial,
            ReleaseMode::RestrictedAggregate,
            ReleaseMode::FullDisclosure,
        ];
        for req_mode in modes {
            for auth_mode in modes {
                let allowed = allowed_public_parent_digests(req_mode, auth_mode, Some(&parent_ref));
                if req_mode == ReleaseMode::FullDisclosure
                    && auth_mode == ReleaseMode::FullDisclosure
                {
                    assert_eq!(
                        allowed,
                        BTreeSet::from([
                            parent_ref.parent_projected_cut_digest.as_str(),
                            parent_ref.parent_claim_digest.as_str(),
                        ]),
                        "dual FullDisclosure should exempt authorized parent digests"
                    );
                } else {
                    assert!(
                        allowed.is_empty(),
                        "non-FullDisclosure pair ({req_mode:?}, {auth_mode:?}) must never exempt parent digests"
                    );
                }
            }
        }
    }
}
