//! Multi-segment population containment solver and canonical decision builder (`F06`: `EF02`, `EF03`).
//!
//! This module owns discharging `ken.evidence-footprint/v1` plan alternatives against
//! F05-verified `ken.coverage-manifest/v1` claims by:
//! - rejecting malformed inputs, subject/cut/binding mismatches, and revoked/invalid witnesses;
//! - partitioning compatible verified segments at all endpoints (including separate `NULL` atoms);
//! - verifying content agreement across every overlapping cell via [`SegmentContentAdapter`];
//! - selecting exactly one canonical supplier per atomic cell by UTF-8 `segment_id` order;
//! - refusing unsupported projection stitching, unit/type mismatches, and mixed temporal bases;
//! - enforcing explicit [`ProofBudget`] bounds without silent truncation;
//! - returning a validated `ken.coverage-decision/v1` plus either a [`CoveragePlanProposal`]
//!   (exclusively on `Established`) or explicit gaps / rejections.

use std::collections::{BTreeMap, BTreeSet};

use ken_numeric::EXACT_PROFILE_ID;

use crate::containment::adapter::{
    SegmentContentAdapter, SegmentContentQuery, SegmentContentResult, SegmentRow,
};
use crate::containment::error::{
    ContainmentError, CoverageGap, CoverageGapKind, CoverageRejection, CoverageRejectionKind,
};
use crate::containment::partition::{
    AtomicCell, ParsedDomain, PartitionBudget, PartitionFailure, field_types_from_refs,
    merged_field_types, parse_population_domain, partition_requirement_domain, segment_covers_cell,
    segment_intersects_requirement, segment_subset_of_requirement,
};
use crate::evidence::limits::{EvidenceLimits, SortWorkBudget};
use crate::evidence::subject::{canonicalize_domain, validate_digest_hex};
use crate::evidence::{
    AuthorityKind, COVERAGE_DECISION_DOMAIN, CompletenessKind, ContentRef, CoverageDecision,
    CoverageDecisionStatus, CoverageManifest, CoverageWitness, DecisionObligation,
    EstablishmentKind, EvidenceFootprint, EvidenceRequirement, EvidenceSubject, OperationKind,
    PlanAlternative, PlanStrategy, PopulationDomain, SegmentDescriptor, WitnessCheckResult,
    decision_digest_hex, footprint_digest_hex, manifest_digest_hex, validate_coverage_decision,
    validate_coverage_manifest, validate_evidence_footprint,
};
use crate::sufficient_stats::is_values_only_observation;
use crate::trust::{
    CheckedWitness, EvidenceVerifier, ExpectedWitnessBinding, ManifestVerificationRequest,
    PinnedCatalogPair, ScopeBinding, TrustSnapshot, UtcTimestamp, VerificationRequest,
    WitnessGapReason, WitnessProof, WitnessVerificationOutcome, trust_snapshot_digest_hex,
    verify_manifest_witness,
};
use crate::typecheck::RelationMeta;

/// Default maximum manifest segments accepted by the F06 containment solver.
pub const DEFAULT_MAX_SOLVER_SEGMENTS: usize = 256;
/// Default maximum unique cut points permitted on a single axis during endpoint partitioning.
pub const DEFAULT_MAX_ENDPOINTS_PER_AXIS: usize = 256;
/// Default maximum atomic cells permitted in the Cartesian partition of one requirement.
pub const DEFAULT_MAX_PARTITION_CELLS: usize = 512;
/// Default maximum cumulative solver proof steps across all alternatives and cells.
pub const DEFAULT_MAX_PROOF_STEPS: usize = 16_384;
/// Default maximum pairwise overlap content-agreement checks per solve.
pub const DEFAULT_MAX_OVERLAP_CHECKS: usize = 1_024;
/// Default maximum rows inspected per side during a single overlap content-agreement check.
pub const DEFAULT_MAX_ROWS_PER_OVERLAP_CHECK: usize = 10_000;

/// Explicit complexity budgets enforced by the F06 containment solver (fail-closed, zero truncation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofBudget {
    /// Maximum segment descriptors permitted in the candidate manifest.
    pub max_segments: usize,
    /// Maximum unique cut points allowed on any single split axis.
    pub max_endpoints_per_axis: usize,
    /// Maximum atomic cells allowed in the Cartesian partition of one requirement.
    pub max_partition_cells: usize,
    /// Maximum cumulative solver steps before refusing with `ProofBudgetExceeded`.
    pub max_proof_steps: usize,
    /// Maximum pairwise overlap content-agreement comparisons per solve.
    pub max_overlap_checks: usize,
    /// Maximum rows read per segment side during one overlap content-agreement check.
    pub max_rows_per_overlap_check: usize,
}

impl ProofBudget {
    /// Frozen default proof complexity budget for F06 containment solving.
    pub const DEFAULT: Self = Self {
        max_segments: DEFAULT_MAX_SOLVER_SEGMENTS,
        max_endpoints_per_axis: DEFAULT_MAX_ENDPOINTS_PER_AXIS,
        max_partition_cells: DEFAULT_MAX_PARTITION_CELLS,
        max_proof_steps: DEFAULT_MAX_PROOF_STEPS,
        max_overlap_checks: DEFAULT_MAX_OVERLAP_CHECKS,
        max_rows_per_overlap_check: DEFAULT_MAX_ROWS_PER_OVERLAP_CHECK,
    };
}

impl Default for ProofBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Observable proof-work accounting emitted alongside every [`CoverageSolveOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProofBudgetUsage {
    /// Cumulative solver steps consumed.
    pub proof_steps_used: usize,
    /// Peak unique endpoints encountered on any single axis.
    pub max_endpoints_observed: usize,
    /// Total atomic partition cells evaluated.
    pub partition_cells_evaluated: usize,
    /// Total pairwise overlap content-agreement checks executed.
    pub overlap_checks_used: usize,
}

/// Policy digests, proof budgets, and record limits governing one containment solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageSolverConfig {
    /// Lowercase 64-hex SHA-256 digest of the admission policy snapshot.
    pub admission_policy_digest: String,
    /// Lowercase 64-hex SHA-256 digest of the trust profile / trust snapshot.
    pub trust_profile_digest: String,
    /// Explicit proof complexity limits (fail-closed on exhaustion).
    pub proof_budget: ProofBudget,
    /// Underlying RFC 10 wire record validation limits.
    pub evidence_limits: EvidenceLimits,
}

/// F05 verification result paired with a manifest claim and segment identifier.
///
/// Because [`CheckedWitness`] has private fields and no public constructor, a caller can only
/// supply [`WitnessVerificationOutcome::Established`] by running F05 verification.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedSegmentClaim {
    /// Claim identifier in [`CoverageManifest::coverage_claims`].
    pub claim_id: String,
    /// Segment identifier in [`CoverageManifest::segments`].
    pub segment_id: String,
    /// F05 verification outcome for this claim.
    pub verification: WitnessVerificationOutcome,
}

/// Witness and proof pair submitted for one manifest claim to [`verify_and_solve_coverage`].
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimVerificationInput {
    /// Candidate `ken.coverage-witness/v1` record referenced by the manifest claim.
    pub witness: CoverageWitness,
    /// Cryptographic attestation or authoritative local reconstruction proof.
    pub proof: WitnessProof,
}

/// Complete request for end-to-end F05 witness verification + F06 containment solving.
#[derive(Debug, Clone, Copy)]
pub struct VerifyAndSolveRequest<'a> {
    /// Derived `ken.evidence-footprint/v1` record (from F02/F03).
    pub footprint: &'a EvidenceFootprint,
    /// Candidate `ken.coverage-manifest/v1` record declaring segments and claims.
    pub manifest: &'a CoverageManifest,
    /// Map from `claim_id` to its candidate witness and verification proof.
    pub claim_inputs: &'a BTreeMap<String, ClaimVerificationInput>,
    /// Pinned offline trust snapshot governing authorities, keys, revocations, and horizons.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Pinned base + companion catalog digest pair.
    pub catalog_pair: &'a PinnedCatalogPair,
    /// Target audience identifier bound by authority scope and proofs.
    pub audience: &'a str,
    /// Optional explicit `(audience, populationScope)` binding verified against `scopeDigest`.
    pub scope_binding: Option<&'a ScopeBinding>,
    /// Explicit injected UTC evaluation timestamp (zero ambient clock reads).
    pub evaluation_time: UtcTimestamp,
    /// Whether live revocation freshness was separately confirmed.
    pub live_revocation_verified: bool,
    /// Semantic relation catalog metadata.
    pub catalog: &'a BTreeMap<String, RelationMeta>,
    /// Policy digests, proof budgets, and validation limits.
    pub config: &'a CoverageSolverConfig,
}

/// Canonical single-supplier assignment for one mutually disjoint atomic partition cell.
///
/// All fields are private and no public constructor or `Deserialize` implementation exists;
/// assignments are minted exclusively by the F06 containment solver inside an `Established`
/// [`CoveragePlanProposal`].
#[derive(Debug, Clone, PartialEq)]
pub struct CellAssignment {
    cell_index: usize,
    cell_domain: PopulationDomain,
    atomic_cell: AtomicCell,
    supplier_segment_id: String,
    supplier_witness_digest: String,
    supplier_content_digest: String,
    supplier_completeness_kind: CompletenessKind,
    redundant_segment_ids: Vec<String>,
}

impl CellAssignment {
    /// Returns the zero-based deterministic cell index in canonical partition order.
    #[must_use]
    pub const fn cell_index(&self) -> usize {
        self.cell_index
    }

    /// Borrows the canonical RFC 10 population domain of this disjoint cell.
    #[must_use]
    pub const fn cell_domain(&self) -> &PopulationDomain {
        &self.cell_domain
    }

    /// Borrows the exact [`AtomicCell`] carrying open/closed/`After` cut points for evaluation.
    #[must_use]
    pub const fn atomic_cell(&self) -> &AtomicCell {
        &self.atomic_cell
    }

    /// Returns the single selected canonical supplier segment ID (lowest UTF-8 ID among covers).
    #[must_use]
    pub fn supplier_segment_id(&self) -> &str {
        &self.supplier_segment_id
    }

    /// Returns the lowercase 64-hex digest of the verified witness backing the supplier.
    #[must_use]
    pub fn supplier_witness_digest(&self) -> &str {
        &self.supplier_witness_digest
    }

    /// Returns the lowercase 64-hex content digest of the supplier's local content payload.
    #[must_use]
    pub fn supplier_content_digest(&self) -> &str {
        &self.supplier_content_digest
    }

    /// Returns the completeness kind provided by the selected supplier.
    #[must_use]
    pub const fn supplier_completeness_kind(&self) -> CompletenessKind {
        self.supplier_completeness_kind
    }

    /// Returns the canonical UTF-8 sorted list of compatible overlapping segments deduplicated here.
    #[must_use]
    pub fn redundant_segment_ids(&self) -> &[String] {
        &self.redundant_segment_ids
    }
}

/// Discharged partition plan for one [`EvidenceRequirement`] inside a [`CoveragePlanProposal`].
///
/// All fields are private and no public constructor or `Deserialize` implementation exists.
#[derive(Debug, Clone, PartialEq)]
pub struct RequirementCoveragePlan {
    requirement_id: String,
    assignments: Vec<CellAssignment>,
    accepted_witness_digests: Vec<String>,
}

impl RequirementCoveragePlan {
    /// Returns the lowercase 64-hex requirement identifier.
    #[must_use]
    pub fn requirement_id(&self) -> &str {
        &self.requirement_id
    }

    /// Returns the disjoint cell-to-supplier assignments covering the entire demanded domain.
    #[must_use]
    pub fn assignments(&self) -> &[CellAssignment] {
        &self.assignments
    }

    /// Returns the canonical UTF-8 sorted accepted witness digests discharging this requirement.
    #[must_use]
    pub fn accepted_witness_digests(&self) -> &[String] {
        &self.accepted_witness_digests
    }
}

/// Safe intermediate plan proposal emitted **only** when every demanded cell is covered
/// without a gap (`CoverageDecisionStatus::Established`).
///
/// All fields are private and no public constructor or `Deserialize` implementation exists,
/// matching [`CheckedWitness`], so external callers cannot forge a proposal and submit it to
/// [`crate::containment::evaluate_proposal_rows`]. Carries no execution authority or provider
/// scan handle (`#89` / `F07` owns dispatch).
///
/// ```compile_fail,E0451
/// use ken_compiler::containment::CoveragePlanProposal;
/// use ken_compiler::evidence::{EvidenceSubject, PlanStrategy};
///
/// fn forge(subject: EvidenceSubject) -> CoveragePlanProposal {
///     CoveragePlanProposal {
///         selected_alternative_id: "alt-forged".to_owned(),
///         strategy: PlanStrategy::PartitionedCoverage,
///         footprint_digest: "0".repeat(64),
///         manifest_digest: "0".repeat(64),
///         decision_digest: "0".repeat(64),
///         subject,
///         requirement_plans: Vec::new(),
///         selected_segment_ids: Vec::new(),
///         accepted_witness_digests: Vec::new(),
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct CoveragePlanProposal {
    selected_alternative_id: String,
    strategy: PlanStrategy,
    footprint_digest: String,
    manifest_digest: String,
    decision_digest: String,
    subject: EvidenceSubject,
    requirement_plans: Vec<RequirementCoveragePlan>,
    selected_segment_ids: Vec<String>,
    accepted_witness_digests: Vec<String>,
}

impl CoveragePlanProposal {
    /// Returns the selected plan alternative ID from `footprint.alternatives`.
    #[must_use]
    pub fn selected_alternative_id(&self) -> &str {
        &self.selected_alternative_id
    }

    /// Returns the strategy of the selected plan alternative.
    #[must_use]
    pub const fn strategy(&self) -> PlanStrategy {
        self.strategy
    }

    /// Returns the lowercase 64-hex digest of the bound `ken.evidence-footprint/v1`.
    #[must_use]
    pub fn footprint_digest(&self) -> &str {
        &self.footprint_digest
    }

    /// Returns the lowercase 64-hex digest of the bound `ken.coverage-manifest/v1`.
    #[must_use]
    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    /// Returns the lowercase 64-hex digest of the bound `ken.coverage-decision/v1`.
    #[must_use]
    pub fn decision_digest(&self) -> &str {
        &self.decision_digest
    }

    /// Borrows the verified semantic subject bound by footprint, manifest, and witnesses.
    #[must_use]
    pub const fn subject(&self) -> &EvidenceSubject {
        &self.subject
    }

    /// Returns the ordered per-requirement disjoint partition plans.
    #[must_use]
    pub fn requirement_plans(&self) -> &[RequirementCoveragePlan] {
        &self.requirement_plans
    }

    /// Returns the canonical UTF-8 sorted unique segment IDs selected across all assigned cells.
    #[must_use]
    pub fn selected_segment_ids(&self) -> &[String] {
        &self.selected_segment_ids
    }

    /// Returns the canonical UTF-8 sorted unique witness digests accepted across all assigned cells.
    #[must_use]
    pub fn accepted_witness_digests(&self) -> &[String] {
        &self.accepted_witness_digests
    }
}

/// Outcome of the F06 containment solver (`Established`, `RequiresEvidence`, or `Rejected`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum CoverageSolveOutcome {
    /// Every demanded cell of the selected plan alternative has one verified canonical supplier.
    Established {
        /// Validated canonical `ken.coverage-decision/v1` record.
        decision: CoverageDecision,
        /// Lowercase 64-hex canonical digest of `decision`.
        decision_digest: String,
        /// Safe plan proposal with disjoint cell-to-supplier assignments.
        proposal: Box<CoveragePlanProposal>,
        /// Proof complexity budget usage.
        budget_usage: ProofBudgetUsage,
    },
    /// One or more demanded cells or candidate claims lack verified coverage evidence.
    RequiresEvidence {
        /// Validated canonical `ken.coverage-decision/v1` record.
        decision: CoverageDecision,
        /// Lowercase 64-hex canonical digest of `decision`.
        decision_digest: String,
        /// Explicit missing coverage gaps and unestablished claim diagnostics.
        gaps: Vec<CoverageGap>,
        /// Proof complexity budget usage.
        budget_usage: ProofBudgetUsage,
    },
    /// Coverage admission was rejected due to contradiction, binding mismatch, invalid witness,
    /// unsupported projection stitching, or proof budget exhaustion.
    Rejected {
        /// Validated canonical `ken.coverage-decision/v1` record.
        decision: CoverageDecision,
        /// Lowercase 64-hex canonical digest of `decision`.
        decision_digest: String,
        /// Explicit typed rejection diagnostics.
        rejections: Vec<CoverageRejection>,
        /// Proof complexity budget usage.
        budget_usage: ProofBudgetUsage,
    },
}

impl CoverageSolveOutcome {
    /// Returns the RFC 10 [`CoverageDecisionStatus`] verdict.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Established { .. } => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Borrows the canonical `ken.coverage-decision/v1` record.
    #[must_use]
    pub const fn decision(&self) -> &CoverageDecision {
        match self {
            Self::Established { decision, .. }
            | Self::RequiresEvidence { decision, .. }
            | Self::Rejected { decision, .. } => decision,
        }
    }

    /// Returns the canonical lowercase 64-hex digest of [`Self::decision`].
    #[must_use]
    pub fn decision_digest(&self) -> &str {
        match self {
            Self::Established {
                decision_digest, ..
            }
            | Self::RequiresEvidence {
                decision_digest, ..
            }
            | Self::Rejected {
                decision_digest, ..
            } => decision_digest,
        }
    }

    /// Returns the [`CoveragePlanProposal`] iff status is `Established`.
    #[must_use]
    pub fn proposal(&self) -> Option<&CoveragePlanProposal> {
        match self {
            Self::Established { proposal, .. } => Some(proposal.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } => None,
        }
    }

    /// Returns explicit gaps when status is `RequiresEvidence` (empty otherwise).
    #[must_use]
    pub fn gaps(&self) -> &[CoverageGap] {
        match self {
            Self::RequiresEvidence { gaps, .. } => gaps,
            Self::Established { .. } | Self::Rejected { .. } => &[],
        }
    }

    /// Returns explicit rejections when status is `Rejected` (empty otherwise).
    #[must_use]
    pub fn rejections(&self) -> &[CoverageRejection] {
        match self {
            Self::Rejected { rejections, .. } => rejections,
            Self::Established { .. } | Self::RequiresEvidence { .. } => &[],
        }
    }

    /// Returns proof complexity budget usage recorded during solving.
    #[must_use]
    pub const fn budget_usage(&self) -> &ProofBudgetUsage {
        match self {
            Self::Established { budget_usage, .. }
            | Self::RequiresEvidence { budget_usage, .. }
            | Self::Rejected { budget_usage, .. } => budget_usage,
        }
    }
}

/// Verifies every claim in `request.manifest` via F05 [`verify_manifest_witness`] and then
/// runs the F06 containment solver [`solve_coverage`].
///
/// # Errors
///
/// Returns [`ContainmentError`] if `footprint`, `manifest`, or `config` digests fail structural
/// validation before a valid `ken.coverage-decision/v1` can be built.
pub fn verify_and_solve_coverage(
    request: &VerifyAndSolveRequest<'_>,
    verifier: &dyn EvidenceVerifier,
    content_adapter: &dyn SegmentContentAdapter,
) -> Result<CoverageSolveOutcome, ContainmentError> {
    validate_evidence_footprint(request.footprint, &request.config.evidence_limits)?;
    validate_coverage_manifest(request.manifest, &request.config.evidence_limits)?;
    validate_config_digests(request.config)?;

    if let Some(rejection) = verify_trust_snapshot_binding(request) {
        let footprint_digest = footprint_digest_hex(request.footprint)?;
        let manifest_digest = manifest_digest_hex(request.manifest)?;
        let ctx = SolveContext {
            footprint: request.footprint,
            footprint_digest: &footprint_digest,
            manifest_digest: &manifest_digest,
            catalog: request.catalog,
            content_adapter,
            config: request.config,
        };
        return ctx.build_rejected(vec![rejection], ProofBudgetUsage::default());
    }

    let seg_map: BTreeMap<&str, &SegmentDescriptor> = request
        .manifest
        .segments
        .iter()
        .map(|s| (s.segment_id.as_str(), s))
        .collect();

    let mut verified_claims = Vec::with_capacity(request.manifest.coverage_claims.len());
    for claim in &request.manifest.coverage_claims {
        let Some(input) = request.claim_inputs.get(&claim.claim_id) else {
            let reason = if claim.establishment_kind == EstablishmentKind::Unestablished {
                WitnessGapReason::UnestablishedManifestClaim {
                    claim_id: claim.claim_id.clone(),
                }
            } else {
                WitnessGapReason::MissingVerificationEvidence
            };
            verified_claims.push(VerifiedSegmentClaim {
                claim_id: claim.claim_id.clone(),
                segment_id: claim.segment_id.clone(),
                verification: WitnessVerificationOutcome::RequiresEvidence {
                    reasons: vec![reason],
                },
            });
            continue;
        };
        let Some(seg) = seg_map.get(claim.segment_id.as_str()) else {
            continue;
        };
        let covered_content_digests = match &seg.content_ref {
            ContentRef::Local { content_digest, .. } => vec![content_digest.clone()],
            ContentRef::ExternalUnresolved { .. } => Vec::new(),
        };
        let expected = ExpectedWitnessBinding {
            subject: request.manifest.subject.clone(),
            catalog_pair: request.catalog_pair.clone(),
            layer: seg.layer,
            relation: seg.relation.clone(),
            claim_kind: seg.completeness_kind,
            temporal_axis: seg.temporal_axis.clone(),
            verifier_profile_id: request.manifest.verifier_profile_id.clone(),
            audience: request.audience.to_owned(),
            scope_binding: request.scope_binding.cloned(),
            domain: Some(seg.domain.clone()),
            covered_content_digests,
            instantiated_requirement_digest: input.witness.instantiated_requirement_digest.clone(),
            derivation_digest: input.witness.derivation_digest.clone(),
        };
        let verification = verify_manifest_witness(
            &ManifestVerificationRequest {
                manifest: request.manifest,
                claim_id: &claim.claim_id,
                witness_request: VerificationRequest {
                    witness: &input.witness,
                    expected: &expected,
                    proof: &input.proof,
                    trust_snapshot: request.trust_snapshot,
                    evaluation_time: request.evaluation_time,
                    live_revocation_verified: request.live_revocation_verified,
                    limits: &request.config.evidence_limits,
                },
            },
            verifier,
        );
        verified_claims.push(VerifiedSegmentClaim {
            claim_id: claim.claim_id.clone(),
            segment_id: claim.segment_id.clone(),
            verification,
        });
    }

    solve_coverage(
        request.footprint,
        request.manifest,
        &verified_claims,
        request.catalog,
        content_adapter,
        request.config,
    )
}

fn verify_trust_snapshot_binding(request: &VerifyAndSolveRequest<'_>) -> Option<CoverageRejection> {
    match trust_snapshot_digest_hex(request.trust_snapshot) {
        Ok(actual_digest) if actual_digest == request.config.trust_profile_digest => None,
        Ok(actual_digest) => Some(CoverageRejection {
            requirement_id: None,
            kind: CoverageRejectionKind::SubjectBindingMismatch {
                field: "trustProfileDigest",
            },
            detail: format!(
                "trust snapshot digest {actual_digest} disagrees with config.trust_profile_digest {}",
                request.config.trust_profile_digest
            ),
        }),
        Err(err) => Some(CoverageRejection {
            requirement_id: None,
            kind: CoverageRejectionKind::SubjectBindingMismatch {
                field: "trustProfileDigest",
            },
            detail: format!("invalid trust snapshot for trustProfileDigest: {err}"),
        }),
    }
}

/// Pure F06 containment solver discharging `footprint` against `manifest` and F05-verified claims.
///
/// Only verified [`CheckedWitness`] instances inside `verified_claims` can supply coverage;
/// unverified, unestablished, or expired claims cannot establish cells, and revoked, tampered,
/// mismatched, or conflicting coverage rejects fail-closed.
///
/// # Errors
///
/// Returns [`ContainmentError`] if `footprint`, `manifest`, or `config` digests fail structural
/// validation before a valid `ken.coverage-decision/v1` record can be built.
pub fn solve_coverage(
    footprint: &EvidenceFootprint,
    manifest: &CoverageManifest,
    verified_claims: &[VerifiedSegmentClaim],
    catalog: &BTreeMap<String, RelationMeta>,
    content_adapter: &dyn SegmentContentAdapter,
    config: &CoverageSolverConfig,
) -> Result<CoverageSolveOutcome, ContainmentError> {
    validate_evidence_footprint(footprint, &config.evidence_limits)?;
    validate_coverage_manifest(manifest, &config.evidence_limits)?;
    validate_config_digests(config)?;

    let footprint_digest = footprint_digest_hex(footprint)?;
    let manifest_digest = manifest_digest_hex(manifest)?;
    let mut usage = ProofBudgetUsage::default();

    let ctx = SolveContext {
        footprint,
        footprint_digest: &footprint_digest,
        manifest_digest: &manifest_digest,
        catalog,
        content_adapter,
        config,
    };

    if footprint.subjects.len() != 1 {
        return ctx.build_rejected(
            vec![CoverageRejection {
                requirement_id: None,
                kind: CoverageRejectionKind::UnsupportedMultiSubject {
                    count: footprint.subjects.len(),
                },
                detail: format!(
                    "F06 single-relation containment requires 1 subject, found {}",
                    footprint.subjects.len()
                ),
            }],
            usage,
        );
    }
    let subject = &footprint.subjects[0];

    if let Some(rejection) = check_subject_binding(subject, &manifest.subject) {
        return ctx.build_rejected(vec![rejection], usage);
    }

    if manifest.segments.len() > config.proof_budget.max_segments {
        return ctx.build_rejected(
            vec![CoverageRejection {
                requirement_id: None,
                kind: CoverageRejectionKind::ProofBudgetExceeded {
                    budget: "maxSegments",
                    observed: manifest.segments.len(),
                    max: config.proof_budget.max_segments,
                },
                detail: format!(
                    "manifest declares {} segments exceeding maxSegments {}",
                    manifest.segments.len(),
                    config.proof_budget.max_segments
                ),
            }],
            usage,
        );
    }

    let (admissible_segments, unestablished_claims, claim_rejections) =
        collect_admissible_segments(subject, manifest, verified_claims, config);
    if !claim_rejections.is_empty() {
        return ctx.build_rejected(claim_rejections, usage);
    }

    evaluate_alternatives(
        &ctx,
        subject,
        &admissible_segments,
        &unestablished_claims,
        &mut usage,
    )
}

// ---------------------------------------------------------------------------
// Internal solver context, admissible segments, and alternative evaluation
// ---------------------------------------------------------------------------

struct SolveContext<'a> {
    footprint: &'a EvidenceFootprint,
    footprint_digest: &'a str,
    manifest_digest: &'a str,
    catalog: &'a BTreeMap<String, RelationMeta>,
    content_adapter: &'a dyn SegmentContentAdapter,
    config: &'a CoverageSolverConfig,
}

impl SolveContext<'_> {
    fn build_established(
        &self,
        alt: &PlanAlternative,
        subject: &EvidenceSubject,
        req_plans: Vec<RequirementCoveragePlan>,
        obligations: Vec<DecisionObligation>,
        budget_usage: ProofBudgetUsage,
    ) -> Result<CoverageSolveOutcome, ContainmentError> {
        let mut decision = CoverageDecision {
            format: COVERAGE_DECISION_DOMAIN.to_owned(),
            footprint_digest: self.footprint_digest.to_owned(),
            manifest_digest: self.manifest_digest.to_owned(),
            admission_policy_digest: self.config.admission_policy_digest.clone(),
            trust_profile_digest: self.config.trust_profile_digest.clone(),
            selected_alternative_id: Some(alt.alternative_id.clone()),
            status: CoverageDecisionStatus::Established,
            obligations,
            decision_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let decision_digest = decision_digest_hex(&decision)?;
        decision.decision_digest = Some(decision_digest.clone());
        validate_coverage_decision(&decision, &self.config.evidence_limits)?;

        let mut seg_set = BTreeSet::new();
        let mut wit_set = BTreeSet::new();
        for plan in &req_plans {
            for a in &plan.assignments {
                seg_set.insert(a.supplier_segment_id.clone());
                wit_set.insert(a.supplier_witness_digest.clone());
            }
        }
        let proposal = CoveragePlanProposal {
            selected_alternative_id: alt.alternative_id.clone(),
            strategy: alt.strategy,
            footprint_digest: self.footprint_digest.to_owned(),
            manifest_digest: self.manifest_digest.to_owned(),
            decision_digest: decision_digest.clone(),
            subject: subject.clone(),
            requirement_plans: req_plans,
            selected_segment_ids: seg_set.into_iter().collect(),
            accepted_witness_digests: wit_set.into_iter().collect(),
        };
        Ok(CoverageSolveOutcome::Established {
            decision,
            decision_digest,
            proposal: Box::new(proposal),
            budget_usage,
        })
    }

    fn build_requires_evidence(
        &self,
        obligations: Vec<DecisionObligation>,
        gaps: Vec<CoverageGap>,
        budget_usage: ProofBudgetUsage,
    ) -> Result<CoverageSolveOutcome, ContainmentError> {
        let mut decision = CoverageDecision {
            format: COVERAGE_DECISION_DOMAIN.to_owned(),
            footprint_digest: self.footprint_digest.to_owned(),
            manifest_digest: self.manifest_digest.to_owned(),
            admission_policy_digest: self.config.admission_policy_digest.clone(),
            trust_profile_digest: self.config.trust_profile_digest.clone(),
            selected_alternative_id: None,
            status: CoverageDecisionStatus::RequiresEvidence,
            obligations,
            decision_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let decision_digest = decision_digest_hex(&decision)?;
        decision.decision_digest = Some(decision_digest.clone());
        validate_coverage_decision(&decision, &self.config.evidence_limits)?;
        Ok(CoverageSolveOutcome::RequiresEvidence {
            decision,
            decision_digest,
            gaps,
            budget_usage,
        })
    }

    fn build_rejected(
        &self,
        rejections: Vec<CoverageRejection>,
        budget_usage: ProofBudgetUsage,
    ) -> Result<CoverageSolveOutcome, ContainmentError> {
        let obligations = build_rejection_obligations(self.footprint, &rejections);
        let mut decision = CoverageDecision {
            format: COVERAGE_DECISION_DOMAIN.to_owned(),
            footprint_digest: self.footprint_digest.to_owned(),
            manifest_digest: self.manifest_digest.to_owned(),
            admission_policy_digest: self.config.admission_policy_digest.clone(),
            trust_profile_digest: self.config.trust_profile_digest.clone(),
            selected_alternative_id: None,
            status: CoverageDecisionStatus::Rejected,
            obligations,
            decision_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let decision_digest = decision_digest_hex(&decision)?;
        decision.decision_digest = Some(decision_digest.clone());
        validate_coverage_decision(&decision, &self.config.evidence_limits)?;
        Ok(CoverageSolveOutcome::Rejected {
            decision,
            decision_digest,
            rejections,
            budget_usage,
        })
    }
}

struct AdmissibleSegment<'a> {
    segment: &'a SegmentDescriptor,
    witness: &'a CheckedWitness,
    content_digest: String,
}

struct UnestablishedClaimInfo {
    claim_id: String,
    relation: String,
    layer: crate::ir::Layer,
    reasons: Vec<WitnessGapReason>,
}

enum RequirementDischarge {
    Established {
        plan: RequirementCoveragePlan,
        obligation: DecisionObligation,
    },
    RequiresEvidence {
        obligation: DecisionObligation,
        gaps: Vec<CoverageGap>,
    },
    Rejected {
        rejections: Vec<CoverageRejection>,
        fatal_contradiction: bool,
    },
}

fn evaluate_alternatives(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    admissible_segments: &[AdmissibleSegment<'_>],
    unestablished_claims: &[UnestablishedClaimInfo],
    usage: &mut ProofBudgetUsage,
) -> Result<CoverageSolveOutcome, ContainmentError> {
    let req_map: BTreeMap<&str, &EvidenceRequirement> = ctx
        .footprint
        .requirements
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();

    let mut first_gaps: Option<(Vec<DecisionObligation>, Vec<CoverageGap>)> = None;
    let mut deferred_rejections: Vec<CoverageRejection> = Vec::new();

    for alt in &ctx.footprint.alternatives {
        if alt.strategy == PlanStrategy::SufficientStatistics
            && let Some(rej) = check_sufficient_stats_alternative_eligibility(ctx, subject, alt)
        {
            deferred_rejections.push(rej);
            continue;
        }

        let mut alt_plans = Vec::with_capacity(alt.requirement_ids.len());
        let mut alt_obligations = Vec::with_capacity(alt.requirement_ids.len());
        let mut alt_gaps = Vec::new();
        let mut alt_deferred_rejections = Vec::new();

        for (idx, req_id) in alt.requirement_ids.iter().enumerate() {
            let Some(&req) = req_map.get(req_id.as_str()) else {
                return ctx.build_rejected(
                    vec![CoverageRejection {
                        requirement_id: Some(req_id.clone()),
                        kind: CoverageRejectionKind::MalformedRequirementDomain,
                        detail: format!("requirement {req_id:?} not found in footprint"),
                    }],
                    *usage,
                );
            };
            let obl_id = format!("{}:obl-{idx:04}", alt.alternative_id);
            match discharge_requirement(
                ctx,
                subject,
                req,
                &obl_id,
                admissible_segments,
                unestablished_claims,
                usage,
            ) {
                RequirementDischarge::Established { plan, obligation } => {
                    alt_plans.push(plan);
                    alt_obligations.push(obligation);
                }
                RequirementDischarge::RequiresEvidence { obligation, gaps } => {
                    alt_obligations.push(obligation);
                    alt_gaps.extend(gaps);
                }
                RequirementDischarge::Rejected {
                    rejections,
                    fatal_contradiction,
                } => {
                    if fatal_contradiction {
                        return ctx.build_rejected(rejections, *usage);
                    }
                    alt_deferred_rejections.extend(rejections);
                }
            }
        }

        if alt_deferred_rejections.is_empty() && alt_gaps.is_empty() {
            return ctx.build_established(alt, subject, alt_plans, alt_obligations, *usage);
        }
        if !alt_deferred_rejections.is_empty() {
            deferred_rejections.extend(alt_deferred_rejections);
        } else if first_gaps.is_none() {
            first_gaps = Some((alt_obligations, alt_gaps));
        }
    }

    // Projection stitching, metadata/temporal conflicts, and sufficient-statistics overlap/scope
    // violations must not silently downgrade to missing-evidence gaps.
    let has_substantive_rejection = deferred_rejections.iter().any(|r| {
        matches!(
            r.kind,
            CoverageRejectionKind::UnsupportedProjectionStitching { .. }
                | CoverageRejectionKind::MixedTemporalBasis { .. }
                | CoverageRejectionKind::IncompatibleFieldMetadata { .. }
                | CoverageRejectionKind::OverlappingSufficientStatistics { .. }
                | CoverageRejectionKind::SufficientStatsScopeMismatch { .. }
        )
    });
    if has_substantive_rejection {
        return ctx.build_rejected(deferred_rejections, *usage);
    }

    if let Some((obligations, gaps)) = first_gaps {
        return ctx.build_requires_evidence(obligations, gaps, *usage);
    }

    ctx.build_rejected(deferred_rejections, *usage)
}

struct PreparedCandidate<'a> {
    admissible: &'a AdmissibleSegment<'a>,
    parsed: ParsedDomain,
}

fn discharge_requirement(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    obligation_id: &str,
    admissible_segments: &[AdmissibleSegment<'_>],
    unestablished_claims: &[UnestablishedClaimInfo],
    usage: &mut ProofBudgetUsage,
) -> RequirementDischarge {
    let Some(rel_meta) = ctx.catalog.get(&req.relation) else {
        return RequirementDischarge::Rejected {
            rejections: vec![CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::MalformedRequirementDomain,
                detail: format!("unknown relation {:?} in catalog", req.relation),
            }],
            fatal_contradiction: true,
        };
    };

    let field_types = field_types_from_refs(&req.fields);
    let req_parsed = match parse_population_domain(&req.domain, None, rel_meta, &field_types) {
        Ok(parsed) => parsed,
        Err(err) => {
            return RequirementDischarge::Rejected {
                rejections: vec![CoverageRejection {
                    requirement_id: Some(req.id.clone()),
                    kind: CoverageRejectionKind::MalformedRequirementDomain,
                    detail: format!("invalid requirement domain: {err:?}"),
                }],
                fatal_contradiction: true,
            };
        }
    };

    let classified = classify_candidates_for_requirement(
        req,
        &req_parsed,
        rel_meta,
        &field_types,
        admissible_segments,
    );
    if !classified.fatal_rejections.is_empty() {
        return RequirementDischarge::Rejected {
            rejections: classified.fatal_rejections,
            fatal_contradiction: true,
        };
    }
    if !classified.sufficient_stats_rejections.is_empty() {
        return RequirementDischarge::Rejected {
            rejections: classified.sufficient_stats_rejections,
            fatal_contradiction: false,
        };
    }

    let relevant_unestablished = collect_unestablished_gaps(req, unestablished_claims);

    if classified.compatible.is_empty() {
        if let Some(rejections) = check_partial_only_contradictions(
            ctx,
            subject,
            req,
            &req_parsed,
            &classified.partial_projections,
            usage,
        ) {
            return RequirementDischarge::Rejected {
                rejections,
                fatal_contradiction: true,
            };
        }
        if let Some(rejections) = check_non_compatible_rejections(req, &classified, &req_parsed) {
            return RequirementDischarge::Rejected {
                rejections,
                fatal_contradiction: false,
            };
        }
        return build_no_candidates_gap(req, obligation_id, &classified, relevant_unestablished);
    }

    discharge_partitioned_cells(
        ctx,
        subject,
        req,
        obligation_id,
        &req_parsed,
        &classified.compatible,
        &classified.partial_projections,
        &classified.temporal_mismatches,
        relevant_unestablished,
        usage,
    )
}

struct PartialCandidate<'a> {
    candidate: PreparedCandidate<'a>,
    covered_req_fields: BTreeSet<String>,
}

struct ClassifiedCandidates<'a> {
    compatible: Vec<PreparedCandidate<'a>>,
    partial_projections: Vec<PartialCandidate<'a>>,
    temporal_mismatches: Vec<CoverageRejection>,
    fatal_rejections: Vec<CoverageRejection>,
    sufficient_stats_rejections: Vec<CoverageRejection>,
    saw_same_relation: bool,
    saw_wrong_layer: bool,
}

fn classify_candidates_for_requirement<'a>(
    req: &EvidenceRequirement,
    req_parsed: &ParsedDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, crate::ir::SemanticType>,
    admissible_segments: &'a [AdmissibleSegment<'a>],
) -> ClassifiedCandidates<'a> {
    let mut out = ClassifiedCandidates {
        compatible: Vec::new(),
        partial_projections: Vec::new(),
        temporal_mismatches: Vec::new(),
        fatal_rejections: Vec::new(),
        sufficient_stats_rejections: Vec::new(),
        saw_same_relation: false,
        saw_wrong_layer: false,
    };

    for adm in admissible_segments {
        classify_single_candidate(adm, req, req_parsed, rel_meta, field_types, &mut out);
    }

    // Canonical deterministic ordering by UTF-8 `segment_id`.
    out.compatible.sort_by(|a, b| {
        a.admissible
            .segment
            .segment_id
            .as_bytes()
            .cmp(b.admissible.segment.segment_id.as_bytes())
    });
    out.partial_projections.sort_by(|a, b| {
        a.candidate
            .admissible
            .segment
            .segment_id
            .as_bytes()
            .cmp(b.candidate.admissible.segment.segment_id.as_bytes())
    });
    out
}

fn classify_single_candidate<'a>(
    adm: &'a AdmissibleSegment<'a>,
    req: &EvidenceRequirement,
    req_parsed: &ParsedDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, crate::ir::SemanticType>,
    out: &mut ClassifiedCandidates<'a>,
) {
    let seg = adm.segment;
    if seg.relation != req.relation {
        return;
    }
    out.saw_same_relation = true;
    if seg.layer != req.layer {
        out.saw_wrong_layer = true;
        return;
    }
    if !completeness_kind_compatible(req, seg.completeness_kind) || seg.grain != req.grain {
        return;
    }

    let (all_fields_present, covered_req_fields, metadata_err) = check_segment_fields(req, seg);
    if let Some(rejection) = metadata_err {
        out.fatal_rejections.push(rejection);
        return;
    }

    let seg_field_types = merged_field_types(field_types, &seg.fields);
    let seg_parsed = match parse_candidate_domain(req, seg, rel_meta, &seg_field_types) {
        Ok(p) => p,
        Err(rej) => {
            out.fatal_rejections.push(*rej);
            return;
        }
    };

    if let (Some(d_role), Some(s_role)) = (req_parsed.temporal_role, seg_parsed.temporal_role)
        && d_role != s_role
    {
        out.temporal_mismatches.push(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::MixedTemporalBasis {
                segment_id: seg.segment_id.clone(),
                demand_role: d_role,
                segment_role: s_role,
            },
            detail: format!(
                "segment {:?} declares temporal role {s_role:?}, conflicting with demand role {d_role:?}",
                seg.segment_id
            ),
        });
        return;
    }

    match segment_intersects_requirement(req_parsed, &seg_parsed, rel_meta, &seg_field_types) {
        Ok(true) if all_fields_present => {
            if check_sufficient_stats_scope(
                req,
                seg,
                &seg_parsed,
                req_parsed,
                rel_meta,
                &seg_field_types,
                out,
            ) {
                out.compatible.push(PreparedCandidate {
                    admissible: adm,
                    parsed: seg_parsed,
                });
            }
        }
        Ok(true) => {
            out.partial_projections.push(PartialCandidate {
                candidate: PreparedCandidate {
                    admissible: adm,
                    parsed: seg_parsed,
                },
                covered_req_fields,
            });
        }
        Ok(false) => {}
        Err(err) => out.fatal_rejections.push(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::MalformedSegmentDomain {
                segment_id: seg.segment_id.clone(),
            },
            detail: format!("segment {:?} intersection failed: {err:?}", seg.segment_id),
        }),
    }
}

fn check_sufficient_stats_scope(
    req: &EvidenceRequirement,
    seg: &SegmentDescriptor,
    seg_parsed: &ParsedDomain,
    req_parsed: &ParsedDomain,
    rel_meta: &RelationMeta,
    seg_field_types: &BTreeMap<String, crate::ir::SemanticType>,
    out: &mut ClassifiedCandidates<'_>,
) -> bool {
    if req.kind != CompletenessKind::SufficientStatistics
        || seg.completeness_kind != CompletenessKind::SufficientStatistics
    {
        return true;
    }
    match segment_subset_of_requirement(seg_parsed, req_parsed, rel_meta, seg_field_types) {
        Ok(true) => true,
        Ok(false) => {
            out.sufficient_stats_rejections.push(CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::SufficientStatsScopeMismatch {
                    segment_id: seg.segment_id.clone(),
                },
                detail: format!(
                    "sufficient-statistics cohort {:?} extends beyond the demanded domain and cannot be sliced",
                    seg.segment_id
                ),
            });
            false
        }
        Err(err) => {
            out.fatal_rejections.push(CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::MalformedSegmentDomain {
                    segment_id: seg.segment_id.clone(),
                },
                detail: format!("segment {:?} subset check failed: {err:?}", seg.segment_id),
            });
            false
        }
    }
}

fn parse_candidate_domain(
    req: &EvidenceRequirement,
    seg: &SegmentDescriptor,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, crate::ir::SemanticType>,
) -> Result<ParsedDomain, Box<CoverageRejection>> {
    parse_population_domain(
        &seg.domain,
        seg.temporal_axis.as_ref(),
        rel_meta,
        field_types,
    )
    .map_err(|err| match err {
        PartitionFailure::MixedTemporalBasis {
            first_role,
            second_role,
        } => Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::MixedTemporalBasis {
                segment_id: seg.segment_id.clone(),
                demand_role: first_role,
                segment_role: second_role,
            },
            detail: format!(
                "segment {:?} mixes temporal bases {first_role:?} and {second_role:?}",
                seg.segment_id
            ),
        }),
        other => Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::MalformedSegmentDomain {
                segment_id: seg.segment_id.clone(),
            },
            detail: format!(
                "segment {:?} has malformed domain: {other:?}",
                seg.segment_id
            ),
        }),
    })
}

fn check_partial_only_contradictions(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    req_parsed: &ParsedDomain,
    partial_projections: &[PartialCandidate<'_>],
    usage: &mut ProofBudgetUsage,
) -> Option<Vec<CoverageRejection>> {
    if partial_projections.is_empty() {
        return None;
    }
    if let [only] = partial_projections
        && only.candidate.admissible.segment.completeness_kind
            != CompletenessKind::EmptyCompleteRange
    {
        return None;
    }

    let cells =
        match partition_for_requirement(ctx, req, req_parsed, &[], partial_projections, usage) {
            Ok(cells) => cells,
            Err(rej) => return Some(vec![*rej]),
        };

    let mut hard_rejections = Vec::new();
    let mut ignored_unavailable_gap = None;
    for cell in &cells {
        if let Err(rej) =
            charge_solver_step(usage, ctx.config.proof_budget.max_proof_steps, &req.id)
        {
            hard_rejections.push(*rej);
            return Some(hard_rejections);
        }
        let mut covering = Vec::new();
        for partial in partial_projections {
            match segment_covers_cell(&partial.candidate.parsed, req_parsed, cell) {
                Ok(true) => covering.push(&partial.candidate),
                Ok(false) => {}
                Err(err) => hard_rejections.push(CoverageRejection {
                    requirement_id: Some(req.id.clone()),
                    kind: CoverageRejectionKind::MalformedSegmentDomain {
                        segment_id: partial.candidate.admissible.segment.segment_id.clone(),
                    },
                    detail: format!("cell coverage check failed: {err:?}"),
                }),
            }
        }
        if let [only] = covering.as_slice() {
            if let Some(rej) =
                verify_single_supplier_empty_consistency(ctx, subject, req, only.admissible, cell)
            {
                hard_rejections.push(rej);
            }
        } else if covering.len() >= 2 {
            verify_overlapping_pairs(
                ctx,
                subject,
                req,
                &covering,
                cell,
                usage,
                &mut hard_rejections,
                &mut ignored_unavailable_gap,
            );
        }
        if hard_rejections
            .iter()
            .any(|r| matches!(r.kind, CoverageRejectionKind::ProofBudgetExceeded { .. }))
        {
            return Some(hard_rejections);
        }
    }

    if hard_rejections.is_empty() {
        None
    } else {
        Some(hard_rejections)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal cell discharge stage combining immutable context, requirement, candidates, and budget usage"
)]
fn discharge_partitioned_cells(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    obligation_id: &str,
    req_parsed: &ParsedDomain,
    candidates: &[PreparedCandidate<'_>],
    partial_projections: &[PartialCandidate<'_>],
    temporal_mismatches: &[CoverageRejection],
    relevant_unestablished: Vec<CoverageGap>,
    usage: &mut ProofBudgetUsage,
) -> RequirementDischarge {
    let cells = match partition_for_requirement(
        ctx,
        req,
        req_parsed,
        candidates,
        partial_projections,
        usage,
    ) {
        Ok(cells) => cells,
        Err(rej) => {
            return RequirementDischarge::Rejected {
                rejections: vec![*rej],
                fatal_contradiction: true,
            };
        }
    };

    let mut assignments = Vec::with_capacity(cells.len());
    let mut cell_gaps = Vec::new();
    let mut hard_rejections = Vec::new();
    let mut accepted_witnesses = BTreeSet::new();

    for cell in &cells {
        if let Err(rej) =
            charge_solver_step(usage, ctx.config.proof_budget.max_proof_steps, &req.id)
        {
            return RequirementDischarge::Rejected {
                rejections: vec![*rej],
                fatal_contradiction: true,
            };
        }
        evaluate_cell_suppliers(
            ctx,
            subject,
            req,
            req_parsed,
            candidates,
            partial_projections,
            cell,
            usage,
            &mut assignments,
            &mut cell_gaps,
            &mut hard_rejections,
            &mut accepted_witnesses,
        );
        if hard_rejections
            .iter()
            .any(|r| matches!(r.kind, CoverageRejectionKind::ProofBudgetExceeded { .. }))
        {
            break;
        }
    }

    finalize_requirement_discharge(
        req,
        obligation_id,
        candidates,
        partial_projections,
        temporal_mismatches,
        assignments,
        cell_gaps,
        relevant_unestablished,
        hard_rejections,
        accepted_witnesses,
    )
}

fn partition_for_requirement(
    ctx: &SolveContext<'_>,
    req: &EvidenceRequirement,
    req_parsed: &ParsedDomain,
    candidates: &[PreparedCandidate<'_>],
    partial_projections: &[PartialCandidate<'_>],
    usage: &mut ProofBudgetUsage,
) -> Result<Vec<AtomicCell>, Box<CoverageRejection>> {
    let seg_domains: Vec<ParsedDomain> = candidates
        .iter()
        .map(|c| c.parsed.clone())
        .chain(
            partial_projections
                .iter()
                .map(|p| p.candidate.parsed.clone()),
        )
        .collect();
    let part_budget = PartitionBudget {
        max_endpoints_per_axis: ctx.config.proof_budget.max_endpoints_per_axis,
        max_partition_cells: ctx.config.proof_budget.max_partition_cells,
        max_steps: ctx.config.proof_budget.max_proof_steps,
    };

    let (cells, max_ep) = partition_requirement_domain(
        &req.domain,
        req_parsed,
        &seg_domains,
        &part_budget,
        &mut usage.proof_steps_used,
    )
    .map_err(|err| match err {
        PartitionFailure::BudgetExceeded {
            budget,
            observed,
            max,
        } => Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::ProofBudgetExceeded {
                budget,
                observed,
                max,
            },
            detail: format!("proof budget {budget} exceeded ({observed} > {max})"),
        }),
        other => Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::MalformedRequirementDomain,
            detail: format!("partitioning failed: {other:?}"),
        }),
    })?;
    usage.max_endpoints_observed = usage.max_endpoints_observed.max(max_ep);
    usage.partition_cells_evaluated = usage.partition_cells_evaluated.saturating_add(cells.len());
    Ok(cells)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal cell evaluation accumulator"
)]
fn evaluate_cell_suppliers(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    req_parsed: &ParsedDomain,
    candidates: &[PreparedCandidate<'_>],
    partial_projections: &[PartialCandidate<'_>],
    cell: &AtomicCell,
    usage: &mut ProofBudgetUsage,
    assignments: &mut Vec<CellAssignment>,
    gaps: &mut Vec<CoverageGap>,
    hard_rejections: &mut Vec<CoverageRejection>,
    accepted_witnesses: &mut BTreeSet<String>,
) {
    let mut suppliers: Vec<&PreparedCandidate<'_>> = Vec::new();
    for cand in candidates {
        match segment_covers_cell(&cand.parsed, req_parsed, cell) {
            Ok(true) => suppliers.push(cand),
            Ok(false) => {}
            Err(err) => hard_rejections.push(CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::MalformedSegmentDomain {
                    segment_id: cand.admissible.segment.segment_id.clone(),
                },
                detail: format!("cell coverage check failed: {err:?}"),
            }),
        }
    }

    let mut all_covering: Vec<&PreparedCandidate<'_>> = suppliers.clone();
    for partial in partial_projections {
        match segment_covers_cell(&partial.candidate.parsed, req_parsed, cell) {
            Ok(true) => all_covering.push(&partial.candidate),
            Ok(false) => {}
            Err(err) => hard_rejections.push(CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::MalformedSegmentDomain {
                    segment_id: partial.candidate.admissible.segment.segment_id.clone(),
                },
                detail: format!("cell coverage check failed: {err:?}"),
            }),
        }
    }
    all_covering.sort_by(|a, b| {
        a.admissible
            .segment
            .segment_id
            .as_bytes()
            .cmp(b.admissible.segment.segment_id.as_bytes())
    });

    if req.kind == CompletenessKind::SufficientStatistics {
        evaluate_sufficient_stats_cell_suppliers(
            ctx,
            subject,
            req,
            &suppliers,
            cell,
            assignments,
            gaps,
            hard_rejections,
            accepted_witnesses,
        );
        return;
    }

    let mut cell_unavailable_gap: Option<CoverageGap> = None;
    if let [only] = all_covering.as_slice() {
        if let Some(rej) =
            verify_single_supplier_empty_consistency(ctx, subject, req, only.admissible, cell)
        {
            hard_rejections.push(rej);
            return;
        }
    } else if all_covering.len() >= 2 {
        verify_overlapping_pairs(
            ctx,
            subject,
            req,
            &all_covering,
            cell,
            usage,
            hard_rejections,
            &mut cell_unavailable_gap,
        );
    }

    let Some(&primary) = suppliers.first() else {
        gaps.push(build_uncovered_cell_gap(req, cell));
        return;
    };

    if let Some(gap) = cell_unavailable_gap {
        gaps.push(gap);
        return;
    }
    if hard_rejections.is_empty() {
        let redundant = suppliers.get(1..).unwrap_or_default();
        record_cell_assignment(
            primary.admissible,
            redundant,
            cell,
            assignments,
            accepted_witnesses,
        );
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal cell evaluation accumulator for disjoint sufficient-statistics cohorts"
)]
fn evaluate_sufficient_stats_cell_suppliers(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    suppliers: &[&PreparedCandidate<'_>],
    cell: &AtomicCell,
    assignments: &mut Vec<CellAssignment>,
    gaps: &mut Vec<CoverageGap>,
    hard_rejections: &mut Vec<CoverageRejection>,
    accepted_witnesses: &mut BTreeSet<String>,
) {
    let Some(&primary) = suppliers.first() else {
        gaps.push(build_uncovered_cell_gap(req, cell));
        return;
    };
    if suppliers.len() >= 2 {
        for &other in &suppliers[1..] {
            hard_rejections.push(CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::OverlappingSufficientStatistics {
                    left_segment_id: primary.admissible.segment.segment_id.clone(),
                    right_segment_id: other.admissible.segment.segment_id.clone(),
                    overlap_domain: cell.domain.clone(),
                },
                detail: format!(
                    "sufficient-statistics cohorts {:?} and {:?} overlap on cell {}; overlapping aggregates cannot be combined",
                    primary.admissible.segment.segment_id,
                    other.admissible.segment.segment_id,
                    cell.cell_index
                ),
            });
        }
        return;
    }
    if let Some(rej) =
        verify_single_supplier_empty_consistency(ctx, subject, req, primary.admissible, cell)
    {
        hard_rejections.push(rej);
        return;
    }
    if hard_rejections.is_empty() {
        record_cell_assignment(
            primary.admissible,
            &[],
            cell,
            assignments,
            accepted_witnesses,
        );
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal pairwise overlap verifier accumulating rejections and availability gaps"
)]
fn verify_overlapping_pairs(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    covering: &[&PreparedCandidate<'_>],
    cell: &AtomicCell,
    usage: &mut ProofBudgetUsage,
    hard_rejections: &mut Vec<CoverageRejection>,
    cell_unavailable_gap: &mut Option<CoverageGap>,
) {
    for (i, &left) in covering.iter().enumerate() {
        let rest = covering.get(i.saturating_add(1)..).unwrap_or_default();
        for &right in rest {
            match verify_overlap_agreement(
                ctx,
                subject,
                req,
                left.admissible,
                right.admissible,
                cell,
                usage,
            ) {
                OverlapCheck::Agrees => {}
                OverlapCheck::Rejected(rej) => {
                    let budget_exceeded =
                        matches!(rej.kind, CoverageRejectionKind::ProofBudgetExceeded { .. });
                    hard_rejections.push(*rej);
                    if budget_exceeded {
                        return;
                    }
                }
                OverlapCheck::Unavailable(gap) => {
                    if cell_unavailable_gap.is_none() {
                        *cell_unavailable_gap = Some(*gap);
                    }
                }
            }
        }
    }
}

fn build_uncovered_cell_gap(req: &EvidenceRequirement, cell: &AtomicCell) -> CoverageGap {
    let (kind, detail) = if let Some(null_field) = &cell.null_branch_field {
        (
            CoverageGapKind::MissingNullBranchCoverage {
                field_id: null_field.clone(),
            },
            format!("uncovered NULL branch on field `{null_field}`"),
        )
    } else if !cell.domain_is_exact {
        (
            CoverageGapKind::MissingRangeCoverage,
            format!(
                "no verified supplier covers cell {} of relation `{}` (uncovered_domain is a conservative superset; inspect uncovered_cell for exact open bounds)",
                cell.cell_index, req.relation
            ),
        )
    } else {
        (
            CoverageGapKind::MissingRangeCoverage,
            format!(
                "no verified supplier covers cell {} of relation `{}`",
                cell.cell_index, req.relation
            ),
        )
    };
    CoverageGap {
        requirement_id: req.id.clone(),
        relation: req.relation.clone(),
        layer: req.layer,
        kind,
        uncovered_domain: Some(cell.domain.clone()),
        uncovered_cell: Some(cell.clone()),
        detail,
    }
}

fn record_cell_assignment(
    primary: &AdmissibleSegment<'_>,
    redundant: &[&PreparedCandidate<'_>],
    cell: &AtomicCell,
    assignments: &mut Vec<CellAssignment>,
    accepted_witnesses: &mut BTreeSet<String>,
) {
    let redundant_segment_ids: Vec<String> = redundant
        .iter()
        .map(|c| c.admissible.segment.segment_id.clone())
        .collect();
    accepted_witnesses.insert(primary.witness.witness_digest().to_owned());
    assignments.push(CellAssignment {
        cell_index: cell.cell_index,
        cell_domain: cell.domain.clone(),
        atomic_cell: cell.clone(),
        supplier_segment_id: primary.segment.segment_id.clone(),
        supplier_witness_digest: primary.witness.witness_digest().to_owned(),
        supplier_content_digest: primary.content_digest.clone(),
        supplier_completeness_kind: primary.segment.completeness_kind,
        redundant_segment_ids,
    });
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal finalizer turning accumulated cell verdicts into a RequirementDischarge"
)]
fn finalize_requirement_discharge(
    req: &EvidenceRequirement,
    obligation_id: &str,
    candidates: &[PreparedCandidate<'_>],
    partial_projections: &[PartialCandidate<'_>],
    temporal_mismatches: &[CoverageRejection],
    assignments: Vec<CellAssignment>,
    cell_gaps: Vec<CoverageGap>,
    relevant_unestablished: Vec<CoverageGap>,
    hard_rejections: Vec<CoverageRejection>,
    accepted_witnesses: BTreeSet<String>,
) -> RequirementDischarge {
    if !hard_rejections.is_empty() {
        let fatal_contradiction = hard_rejections.iter().any(|r| {
            !matches!(
                r.kind,
                CoverageRejectionKind::OverlappingSufficientStatistics { .. }
                    | CoverageRejectionKind::SufficientStatsScopeMismatch { .. }
            )
        });
        return RequirementDischarge::Rejected {
            rejections: hard_rejections,
            fatal_contradiction,
        };
    }

    if !cell_gaps.is_empty() {
        if !temporal_mismatches.is_empty() {
            return RequirementDischarge::Rejected {
                rejections: temporal_mismatches.to_vec(),
                fatal_contradiction: false,
            };
        }
        if let Some(stitch_rej) = detect_projection_stitching(req, partial_projections) {
            return RequirementDischarge::Rejected {
                rejections: vec![stitch_rej],
                fatal_contradiction: false,
            };
        }
        let mut gaps = cell_gaps;
        gaps.extend(relevant_unestablished);
        let reason_code = gaps
            .first()
            .map_or("MISSING_RANGE_COVERAGE", |g| g.kind.reason_code())
            .to_owned();
        return RequirementDischarge::RequiresEvidence {
            obligation: DecisionObligation {
                obligation_id: obligation_id.to_owned(),
                requirement_id: req.id.clone(),
                status: CoverageDecisionStatus::RequiresEvidence,
                reason_code,
                accepted_witness_digests: Vec::new(),
            },
            gaps,
        };
    }

    let witness_digests: Vec<String> = accepted_witnesses.into_iter().collect();
    let all_reconstructed = assignments.iter().all(|a| {
        candidates
            .iter()
            .find(|c| c.admissible.segment.segment_id == a.supplier_segment_id)
            .is_some_and(|c| c.admissible.witness.authority_kind() == AuthorityKind::Reconstructed)
    });
    let reason_code = if all_reconstructed {
        "OK_RECONSTRUCTED"
    } else {
        "OK_ATTESTED"
    };

    RequirementDischarge::Established {
        plan: RequirementCoveragePlan {
            requirement_id: req.id.clone(),
            assignments,
            accepted_witness_digests: witness_digests.clone(),
        },
        obligation: DecisionObligation {
            obligation_id: obligation_id.to_owned(),
            requirement_id: req.id.clone(),
            status: CoverageDecisionStatus::Established,
            reason_code: reason_code.to_owned(),
            accepted_witness_digests: witness_digests,
        },
    }
}

// ---------------------------------------------------------------------------
// Overlap content-agreement & EmptyCompleteRange consistency checks
// ---------------------------------------------------------------------------

enum OverlapCheck {
    Agrees,
    Rejected(Box<CoverageRejection>),
    Unavailable(Box<CoverageGap>),
}

fn verify_single_supplier_empty_consistency(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    supplier: &AdmissibleSegment<'_>,
    cell: &AtomicCell,
) -> Option<CoverageRejection> {
    if supplier.segment.completeness_kind != CompletenessKind::EmptyCompleteRange {
        return None;
    }
    let query = SegmentContentQuery {
        subject,
        segment_id: &supplier.segment.segment_id,
        expected_content_digest: &supplier.content_digest,
        cell_domain: &cell.domain,
        atomic_cell: Some(cell),
    };
    match ctx.content_adapter.fetch_cell_rows(&query) {
        SegmentContentResult::Rows(rows) if !rows.is_empty() => Some(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::ContradictoryEmptySegment {
                segment_id: supplier.segment.segment_id.clone(),
                observed_rows: rows.len(),
            },
            detail: format!(
                "EmptyCompleteRange segment {:?} yielded {} rows inside cell {}",
                supplier.segment.segment_id,
                rows.len(),
                cell.cell_index
            ),
        }),
        SegmentContentResult::CutMismatch { .. } => Some(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::CutBindingMismatch {
                segment_id: supplier.segment.segment_id.clone(),
            },
            detail: format!(
                "cut-bound adapter refused segment {:?} due to cut mismatch",
                supplier.segment.segment_id
            ),
        }),
        SegmentContentResult::DigestMismatch { .. } => Some(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::SegmentContentIntegrityFailed {
                segment_id: supplier.segment.segment_id.clone(),
            },
            detail: format!(
                "content digest verification failed for segment {:?}",
                supplier.segment.segment_id
            ),
        }),
        SegmentContentResult::Rows(_) | SegmentContentResult::Unavailable { .. } => None,
    }
}

fn verify_overlap_agreement(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    primary: &AdmissibleSegment<'_>,
    other: &AdmissibleSegment<'_>,
    cell: &AtomicCell,
    usage: &mut ProofBudgetUsage,
) -> OverlapCheck {
    let next_checks = usage.overlap_checks_used.saturating_add(1);
    if next_checks > ctx.config.proof_budget.max_overlap_checks {
        return OverlapCheck::Rejected(Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::ProofBudgetExceeded {
                budget: "maxOverlapChecks",
                observed: next_checks,
                max: ctx.config.proof_budget.max_overlap_checks,
            },
            detail: format!(
                "overlap check budget exceeded ({next_checks} > {})",
                ctx.config.proof_budget.max_overlap_checks
            ),
        }));
    }
    usage.overlap_checks_used = next_checks;

    // Fast path: identical canonical domain, schema, completeness kind, and local content digest.
    if primary.witness.witness().domain == other.witness.witness().domain
        && primary.segment.fields == other.segment.fields
        && primary.content_digest == other.content_digest
        && primary.segment.completeness_kind == other.segment.completeness_kind
    {
        if let Some(rej) =
            verify_single_supplier_empty_consistency(ctx, subject, req, primary, cell)
        {
            return OverlapCheck::Rejected(Box::new(rej));
        }
        return OverlapCheck::Agrees;
    }

    let left_rows = match fetch_overlap_rows(ctx, subject, req, primary, cell) {
        Ok(rows) => rows,
        Err(check) => return *check,
    };
    let right_rows = match fetch_overlap_rows(ctx, subject, req, other, cell) {
        Ok(rows) => rows,
        Err(check) => return *check,
    };

    if let Some(rej) = check_empty_segment_rows(req, primary, left_rows.len())
        .or_else(|| check_empty_segment_rows(req, other, right_rows.len()))
    {
        return OverlapCheck::Rejected(rej);
    }

    compare_overlap_row_multisets(req, primary, other, cell, &left_rows, &right_rows)
}

fn check_empty_segment_rows(
    req: &EvidenceRequirement,
    cand: &AdmissibleSegment<'_>,
    row_count: usize,
) -> Option<Box<CoverageRejection>> {
    if cand.segment.completeness_kind == CompletenessKind::EmptyCompleteRange && row_count > 0 {
        Some(Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::ContradictoryEmptySegment {
                segment_id: cand.segment.segment_id.clone(),
                observed_rows: row_count,
            },
            detail: format!(
                "EmptyCompleteRange segment {:?} contained {row_count} rows",
                cand.segment.segment_id
            ),
        }))
    } else {
        None
    }
}

fn compare_overlap_row_multisets(
    req: &EvidenceRequirement,
    primary: &AdmissibleSegment<'_>,
    other: &AdmissibleSegment<'_>,
    cell: &AtomicCell,
    left_rows: &[SegmentRow],
    right_rows: &[SegmentRow],
) -> OverlapCheck {
    let other_field_ids: BTreeSet<&str> = other
        .segment
        .fields
        .iter()
        .map(|f| f.field_id.as_str())
        .collect();
    let shared_fields: Vec<String> = primary
        .segment
        .fields
        .iter()
        .filter(|f| other_field_ids.contains(f.field_id.as_str()))
        .map(|f| f.field_id.clone())
        .collect();

    let (Ok(left_bag), Ok(right_bag)) = (
        canonical_row_multiset(left_rows, &shared_fields),
        canonical_row_multiset(right_rows, &shared_fields),
    ) else {
        return OverlapCheck::Rejected(Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::SegmentContentIntegrityFailed {
                segment_id: primary.segment.segment_id.clone(),
            },
            detail: "failed to canonicalize overlap rows for content agreement".to_owned(),
        }));
    };

    if left_bag != right_bag {
        return OverlapCheck::Rejected(Box::new(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::ConflictingOverlap {
                left_segment_id: primary.segment.segment_id.clone(),
                right_segment_id: other.segment.segment_id.clone(),
                overlap_domain: cell.domain.clone(),
            },
            detail: format!(
                "overlapping segments {:?} and {:?} disagree on cell {}",
                primary.segment.segment_id, other.segment.segment_id, cell.cell_index
            ),
        }));
    }

    OverlapCheck::Agrees
}

fn fetch_overlap_rows(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    req: &EvidenceRequirement,
    cand: &AdmissibleSegment<'_>,
    cell: &AtomicCell,
) -> Result<Vec<SegmentRow>, Box<OverlapCheck>> {
    let query = SegmentContentQuery {
        subject,
        segment_id: &cand.segment.segment_id,
        expected_content_digest: &cand.content_digest,
        cell_domain: &cell.domain,
        atomic_cell: Some(cell),
    };
    match ctx.content_adapter.fetch_cell_rows(&query) {
        SegmentContentResult::Rows(rows) => {
            if rows.len() > ctx.config.proof_budget.max_rows_per_overlap_check {
                return Err(Box::new(OverlapCheck::Rejected(Box::new(
                    CoverageRejection {
                        requirement_id: Some(req.id.clone()),
                        kind: CoverageRejectionKind::ProofBudgetExceeded {
                            budget: "maxRowsPerOverlapCheck",
                            observed: rows.len(),
                            max: ctx.config.proof_budget.max_rows_per_overlap_check,
                        },
                        detail: format!(
                            "overlap check for {:?} exceeded maxRowsPerOverlapCheck ({} > {})",
                            cand.segment.segment_id,
                            rows.len(),
                            ctx.config.proof_budget.max_rows_per_overlap_check
                        ),
                    },
                ))));
            }
            Ok(rows)
        }
        SegmentContentResult::Unavailable { detail } => {
            Err(Box::new(OverlapCheck::Unavailable(Box::new(CoverageGap {
                requirement_id: req.id.clone(),
                relation: req.relation.clone(),
                layer: req.layer,
                kind: CoverageGapKind::OverlapContentUnavailable {
                    segment_ids: vec![cand.segment.segment_id.clone()],
                },
                uncovered_domain: Some(cell.domain.clone()),
                uncovered_cell: Some(cell.clone()),
                detail: format!(
                    "cannot verify content agreement for overlapping segment {:?}: {detail}",
                    cand.segment.segment_id
                ),
            }))))
        }
        SegmentContentResult::CutMismatch { .. } => Err(Box::new(OverlapCheck::Rejected(
            Box::new(CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::CutBindingMismatch {
                    segment_id: cand.segment.segment_id.clone(),
                },
                detail: format!(
                    "cut-bound adapter refused segment {:?} due to cut mismatch",
                    cand.segment.segment_id
                ),
            }),
        ))),
        SegmentContentResult::DigestMismatch { .. } => Err(Box::new(OverlapCheck::Rejected(
            Box::new(CoverageRejection {
                requirement_id: Some(req.id.clone()),
                kind: CoverageRejectionKind::SegmentContentIntegrityFailed {
                    segment_id: cand.segment.segment_id.clone(),
                },
                detail: format!(
                    "content digest verification failed for segment {:?}",
                    cand.segment.segment_id
                ),
            }),
        ))),
    }
}

fn canonical_row_multiset(
    rows: &[SegmentRow],
    fields: &[String],
) -> Result<Vec<Vec<u8>>, ContainmentError> {
    let mut bag = Vec::with_capacity(rows.len());
    for row in rows {
        bag.push(row.canonical_projected_jcs_bytes(fields)?);
    }
    bag.sort();
    Ok(bag)
}

// ---------------------------------------------------------------------------
// Binding, claim, field, projection-stitching, and decision-obligation helpers
// ---------------------------------------------------------------------------

fn validate_config_digests(config: &CoverageSolverConfig) -> Result<(), ContainmentError> {
    validate_digest_hex(&config.admission_policy_digest, "admissionPolicyDigest").map_err(
        |_| ContainmentError::InvalidConfigDigest {
            field: "admissionPolicyDigest",
            value: config.admission_policy_digest.clone(),
        },
    )?;
    validate_digest_hex(&config.trust_profile_digest, "trustProfileDigest").map_err(|_| {
        ContainmentError::InvalidConfigDigest {
            field: "trustProfileDigest",
            value: config.trust_profile_digest.clone(),
        }
    })?;
    Ok(())
}

fn check_subject_binding(
    expected: &EvidenceSubject,
    actual: &EvidenceSubject,
) -> Option<CoverageRejection> {
    let mismatch_field = if expected.provider_kind != actual.provider_kind {
        Some("providerKind")
    } else if expected.namespace != actual.namespace {
        Some("namespace")
    } else if expected.native_cut_digest != actual.native_cut_digest {
        Some("nativeCutDigest")
    } else if expected.resolver_version != actual.resolver_version {
        Some("resolverVersion")
    } else if expected.catalog_digest != actual.catalog_digest {
        Some("catalogDigest")
    } else if expected.evidence_catalog_digest != actual.evidence_catalog_digest {
        Some("evidenceCatalogDigest")
    } else if expected.numeric_profile_id != actual.numeric_profile_id {
        Some("numericProfileId")
    } else if expected.numeric_profile_digest != actual.numeric_profile_digest {
        Some("numericProfileDigest")
    } else if expected.execution_profile != actual.execution_profile {
        Some("executionProfile")
    } else if expected.scope_digest != actual.scope_digest {
        Some("scopeDigest")
    } else {
        None
    };

    mismatch_field.map(|field| CoverageRejection {
        requirement_id: None,
        kind: CoverageRejectionKind::SubjectBindingMismatch { field },
        detail: format!("manifest subject field `{field}` disagrees with footprint subject"),
    })
}

fn collect_admissible_segments<'a>(
    subject: &EvidenceSubject,
    manifest: &'a CoverageManifest,
    verified_claims: &'a [VerifiedSegmentClaim],
    config: &CoverageSolverConfig,
) -> (
    Vec<AdmissibleSegment<'a>>,
    Vec<UnestablishedClaimInfo>,
    Vec<CoverageRejection>,
) {
    let seg_map: BTreeMap<&str, &'a SegmentDescriptor> = manifest
        .segments
        .iter()
        .map(|s| (s.segment_id.as_str(), s))
        .collect();
    let mut rejections = Vec::new();
    let verified_by_claim = index_verified_claims(manifest, verified_claims, &mut rejections);

    let mut best_by_segment: BTreeMap<&str, AdmissibleSegment<'a>> = BTreeMap::new();
    let mut unestablished = Vec::new();

    for claim in &manifest.coverage_claims {
        let Some(&seg) = seg_map.get(claim.segment_id.as_str()) else {
            continue;
        };
        classify_manifest_claim(
            subject,
            manifest,
            config,
            claim,
            seg,
            verified_by_claim.get(claim.claim_id.as_str()).copied(),
            &mut best_by_segment,
            &mut unestablished,
            &mut rejections,
        );
    }

    (
        best_by_segment.into_values().collect(),
        unestablished,
        rejections,
    )
}

fn index_verified_claims<'a>(
    manifest: &CoverageManifest,
    verified_claims: &'a [VerifiedSegmentClaim],
    rejections: &mut Vec<CoverageRejection>,
) -> BTreeMap<&'a str, &'a VerifiedSegmentClaim> {
    let claim_map: BTreeMap<&str, &crate::evidence::CoverageClaim> = manifest
        .coverage_claims
        .iter()
        .map(|c| (c.claim_id.as_str(), c))
        .collect();
    let mut verified_by_claim: BTreeMap<&'a str, &'a VerifiedSegmentClaim> = BTreeMap::new();

    for vc in verified_claims {
        let Some(&manifest_claim) = claim_map.get(vc.claim_id.as_str()) else {
            rejections.push(CoverageRejection {
                requirement_id: None,
                kind: CoverageRejectionKind::UnknownClaimReference {
                    claim_id: vc.claim_id.clone(),
                },
                detail: format!(
                    "verified claim {:?} does not exist in manifest",
                    vc.claim_id
                ),
            });
            continue;
        };
        if manifest_claim.segment_id != vc.segment_id {
            rejections.push(CoverageRejection {
                requirement_id: None,
                kind: CoverageRejectionKind::WitnessSegmentBindingMismatch {
                    claim_id: vc.claim_id.clone(),
                    segment_id: vc.segment_id.clone(),
                },
                detail: format!(
                    "verified claim {:?} targets segment {:?}, but manifest binds {:?}",
                    vc.claim_id, vc.segment_id, manifest_claim.segment_id
                ),
            });
            continue;
        }
        if verified_by_claim.insert(vc.claim_id.as_str(), vc).is_some() {
            rejections.push(CoverageRejection {
                requirement_id: None,
                kind: CoverageRejectionKind::WitnessSegmentBindingMismatch {
                    claim_id: vc.claim_id.clone(),
                    segment_id: vc.segment_id.clone(),
                },
                detail: format!("duplicate verified claim entry for {:?}", vc.claim_id),
            });
        }
    }

    verified_by_claim
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal claim classifier binding manifest, config, claim, segment, and accumulators"
)]
fn classify_manifest_claim<'a>(
    subject: &EvidenceSubject,
    manifest: &CoverageManifest,
    config: &CoverageSolverConfig,
    claim: &crate::evidence::CoverageClaim,
    seg: &'a SegmentDescriptor,
    verified: Option<&'a VerifiedSegmentClaim>,
    best_by_segment: &mut BTreeMap<&'a str, AdmissibleSegment<'a>>,
    unestablished: &mut Vec<UnestablishedClaimInfo>,
    rejections: &mut Vec<CoverageRejection>,
) {
    if let Some(vc) = verified
        && let WitnessVerificationOutcome::Rejected { reasons } = &vc.verification
    {
        rejections.push(CoverageRejection {
            requirement_id: None,
            kind: CoverageRejectionKind::RejectedWitness {
                claim_id: claim.claim_id.clone(),
                segment_id: seg.segment_id.clone(),
                reasons: reasons.clone(),
            },
            detail: format!(
                "manifest claim {:?} for segment {:?} was rejected by witness verifier",
                claim.claim_id, seg.segment_id
            ),
        });
        return;
    }
    if claim.establishment_kind == EstablishmentKind::Unestablished {
        let reasons = match verified {
            Some(VerifiedSegmentClaim {
                verification: WitnessVerificationOutcome::RequiresEvidence { reasons },
                ..
            }) if !reasons.is_empty() => reasons.clone(),
            _ => vec![WitnessGapReason::UnestablishedManifestClaim {
                claim_id: claim.claim_id.clone(),
            }],
        };
        unestablished.push(UnestablishedClaimInfo {
            claim_id: claim.claim_id.clone(),
            relation: seg.relation.clone(),
            layer: seg.layer,
            reasons,
        });
        return;
    }
    let Some(vc) = verified else {
        unestablished.push(UnestablishedClaimInfo {
            claim_id: claim.claim_id.clone(),
            relation: seg.relation.clone(),
            layer: seg.layer,
            reasons: vec![WitnessGapReason::MissingVerificationEvidence],
        });
        return;
    };
    match &vc.verification {
        WitnessVerificationOutcome::Rejected { reasons } => {
            rejections.push(CoverageRejection {
                requirement_id: None,
                kind: CoverageRejectionKind::RejectedWitness {
                    claim_id: claim.claim_id.clone(),
                    segment_id: seg.segment_id.clone(),
                    reasons: reasons.clone(),
                },
                detail: format!(
                    "manifest claim {:?} for segment {:?} was rejected by witness verifier",
                    claim.claim_id, seg.segment_id
                ),
            });
        }
        WitnessVerificationOutcome::RequiresEvidence { reasons } => {
            unestablished.push(UnestablishedClaimInfo {
                claim_id: claim.claim_id.clone(),
                relation: seg.relation.clone(),
                layer: seg.layer,
                reasons: reasons.clone(),
            });
        }
        WitnessVerificationOutcome::Established(checked) => {
            match verify_checked_witness_segment_binding(
                subject, manifest, config, claim, seg, checked,
            ) {
                Ok(content_digest) => {
                    let candidate = AdmissibleSegment {
                        segment: seg,
                        witness: checked.as_ref(),
                        content_digest,
                    };
                    let replace =
                        best_by_segment
                            .get(seg.segment_id.as_str())
                            .is_none_or(|existing| {
                                candidate.witness.witness_digest().as_bytes()
                                    < existing.witness.witness_digest().as_bytes()
                            });
                    if replace {
                        best_by_segment.insert(seg.segment_id.as_str(), candidate);
                    }
                }
                Err(rej) => rejections.push(*rej),
            }
        }
    }
}

fn verify_checked_witness_segment_binding(
    subject: &EvidenceSubject,
    manifest: &CoverageManifest,
    config: &CoverageSolverConfig,
    claim: &crate::evidence::CoverageClaim,
    seg: &SegmentDescriptor,
    checked: &CheckedWitness,
) -> Result<String, Box<CoverageRejection>> {
    let content_digest = match &seg.content_ref {
        ContentRef::Local { content_digest, .. } => content_digest.clone(),
        ContentRef::ExternalUnresolved { .. } => {
            return Err(Box::new(CoverageRejection {
                requirement_id: None,
                kind: CoverageRejectionKind::UnresolvedExternalSegment {
                    segment_id: seg.segment_id.clone(),
                },
                detail: format!(
                    "segment {:?} uses unresolved external reference and cannot establish offline coverage",
                    seg.segment_id
                ),
            }));
        }
    };

    let establishment_matches = match (claim.establishment_kind, checked.authority_kind()) {
        (EstablishmentKind::Reconstructed, AuthorityKind::Reconstructed)
        | (EstablishmentKind::Attested, AuthorityKind::Attested) => true,
        (
            EstablishmentKind::Reconstructed
            | EstablishmentKind::Attested
            | EstablishmentKind::Unestablished,
            AuthorityKind::Reconstructed | AuthorityKind::Attested,
        ) => false,
    };

    let wit = checked.witness();
    let mut sort_budget = SortWorkBudget::new(config.evidence_limits.max_sort_work);
    let domain_matches = match (
        canonicalize_domain(
            &seg.domain,
            "segment.domain",
            &config.evidence_limits,
            &mut sort_budget,
        ),
        canonicalize_domain(
            &wit.domain,
            "witness.domain",
            &config.evidence_limits,
            &mut sort_budget,
        ),
    ) {
        (Ok(seg_dom), Ok(wit_dom)) => seg_dom == wit_dom,
        (Err(_), _) | (_, Err(_)) => false,
    };

    let binding_ok = checked.subject() == subject
        && claim.witness_digest.as_deref() == Some(checked.witness_digest())
        && checked.trust_snapshot_digest() == config.trust_profile_digest
        && checked.verifier_profile_id() == manifest.verifier_profile_id
        && establishment_matches
        && wit.check_result == WitnessCheckResult::Verified
        && wit.layer == seg.layer
        && wit.relation == seg.relation
        && wit.claim_kind == seg.completeness_kind
        && domain_matches
        && checked
            .covered_content_digests()
            .iter()
            .any(|d| d == &content_digest)
        && seg.temporal_axis.as_ref() == checked.temporal_axis();

    if !binding_ok {
        return Err(Box::new(CoverageRejection {
            requirement_id: None,
            kind: CoverageRejectionKind::WitnessSegmentBindingMismatch {
                claim_id: claim.claim_id.clone(),
                segment_id: seg.segment_id.clone(),
            },
            detail: format!(
                "checked witness {:?} disagreed with segment {:?}, manifest, trust profile, or footprint subject",
                checked.witness_digest(),
                seg.segment_id
            ),
        }));
    }

    Ok(content_digest)
}

const fn completeness_kind_compatible(
    req: &EvidenceRequirement,
    seg_kind: CompletenessKind,
) -> bool {
    if req.qualifiers.requires_resolution_history
        || matches!(req.kind, CompletenessKind::ResolutionHistory)
    {
        return matches!(seg_kind, CompletenessKind::ResolutionHistory);
    }
    if matches!(req.kind, CompletenessKind::SufficientStatistics) {
        return matches!(
            seg_kind,
            CompletenessKind::SufficientStatistics | CompletenessKind::EmptyCompleteRange
        );
    }
    matches!(
        seg_kind,
        CompletenessKind::CompleteRange
            | CompletenessKind::CompleteRelation
            | CompletenessKind::CompleteKeySet
            | CompletenessKind::EmptyCompleteRange
    )
}

fn check_sufficient_stats_alternative_eligibility(
    ctx: &SolveContext<'_>,
    subject: &EvidenceSubject,
    alt: &PlanAlternative,
) -> Option<CoverageRejection> {
    let req_id = alt.requirement_ids.first().cloned();
    if subject.numeric_profile_id != EXACT_PROFILE_ID {
        return Some(CoverageRejection {
            requirement_id: req_id,
            kind: CoverageRejectionKind::SufficientStatsIneligible {
                reason: format!(
                    "numeric profile {:?} is not {}; binary64 reductions cannot be regrouped",
                    subject.numeric_profile_id, EXACT_PROFILE_ID
                ),
            },
            detail: format!(
                "sufficient-statistics alternative {:?} refused under non-exact profile {:?}",
                alt.alternative_id, subject.numeric_profile_id
            ),
        });
    }
    if ctx.footprint.operation != OperationKind::Query {
        return Some(CoverageRejection {
            requirement_id: req_id,
            kind: CoverageRejectionKind::SufficientStatsIneligible {
                reason: format!(
                    "operation {:?} cannot use values-only sufficient statistics",
                    ctx.footprint.operation
                ),
            },
            detail: format!(
                "sufficient-statistics alternative {:?} refused for operation {:?}",
                alt.alternative_id, ctx.footprint.operation
            ),
        });
    }
    for &obs in &ctx.footprint.requested_observations {
        if !is_values_only_observation(obs) {
            return Some(CoverageRejection {
                requirement_id: req_id,
                kind: CoverageRejectionKind::SufficientStatsIneligible {
                    reason: format!(
                        "observation {obs:?} requires row/source evidence and cannot use values-only sufficient statistics"
                    ),
                },
                detail: format!(
                    "sufficient-statistics alternative {:?} refused for observation {obs:?}",
                    alt.alternative_id
                ),
            });
        }
    }
    for rid in &alt.requirement_ids {
        if let Some(req) = ctx.footprint.requirements.iter().find(|r| &r.id == rid)
            && (req.kind != CompletenessKind::SufficientStatistics
                || req.qualifiers.requires_lineage
                || req.qualifiers.requires_resolution_history)
        {
            return Some(CoverageRejection {
                requirement_id: Some(rid.clone()),
                kind: CoverageRejectionKind::SufficientStatsIneligible {
                    reason: "sufficient-statistics alternative requires values-only SufficientStatistics requirements".to_owned(),
                },
                detail: format!(
                    "requirement {:?} in alternative {:?} is not a values-only SufficientStatistics requirement",
                    rid, alt.alternative_id
                ),
            });
        }
    }
    None
}

fn check_segment_fields(
    req: &EvidenceRequirement,
    seg: &SegmentDescriptor,
) -> (bool, BTreeSet<String>, Option<CoverageRejection>) {
    let seg_fields: BTreeMap<&str, &crate::evidence::TypedFieldRef> = seg
        .fields
        .iter()
        .map(|f| (f.field_id.as_str(), f))
        .collect();

    let mut covered = BTreeSet::new();
    let mut all_present = true;

    for rf in &req.fields {
        if let Some(&sf) = seg_fields.get(rf.field_id.as_str()) {
            if sf.semantic_type != rf.semantic_type
                || sf.unit != rf.unit
                || sf.currency != rf.currency
                || sf.temporal_role != rf.temporal_role
            {
                return (
                    false,
                    covered,
                    Some(CoverageRejection {
                        requirement_id: Some(req.id.clone()),
                        kind: CoverageRejectionKind::IncompatibleFieldMetadata {
                            segment_id: seg.segment_id.clone(),
                            field_id: rf.field_id.clone(),
                        },
                        detail: format!(
                            "segment {:?} field `{}` disagrees with required type/unit/currency/temporal metadata",
                            seg.segment_id, rf.field_id
                        ),
                    }),
                );
            }
            covered.insert(rf.field_id.clone());
        } else {
            all_present = false;
        }
    }

    (all_present, covered, None)
}

fn check_non_compatible_rejections(
    req: &EvidenceRequirement,
    classified: &ClassifiedCandidates<'_>,
    _req_parsed: &ParsedDomain,
) -> Option<Vec<CoverageRejection>> {
    if !classified.temporal_mismatches.is_empty() {
        return Some(classified.temporal_mismatches.clone());
    }
    detect_projection_stitching(req, &classified.partial_projections).map(|rej| vec![rej])
}

fn detect_projection_stitching(
    req: &EvidenceRequirement,
    partial_projections: &[PartialCandidate<'_>],
) -> Option<CoverageRejection> {
    let contributing: Vec<&PartialCandidate<'_>> = partial_projections
        .iter()
        .filter(|p| !p.covered_req_fields.is_empty())
        .collect();
    if contributing.is_empty() {
        return None;
    }
    let req_field_set: BTreeSet<String> = req.fields.iter().map(|f| f.field_id.clone()).collect();
    let mut union_fields = BTreeSet::new();
    let mut seg_ids = BTreeSet::new();
    for partial in &contributing {
        union_fields.extend(partial.covered_req_fields.iter().cloned());
        seg_ids.insert(partial.candidate.admissible.segment.segment_id.clone());
    }
    // Reject whenever multiple partial-projection segments would need stitching to cover req.fields.
    if contributing.len() >= 2 && req_field_set.is_subset(&union_fields) {
        let missing_fields: Vec<String> = req_field_set
            .iter()
            .filter(|f| {
                contributing
                    .iter()
                    .any(|p| !p.covered_req_fields.contains(*f))
            })
            .cloned()
            .collect();
        return Some(CoverageRejection {
            requirement_id: Some(req.id.clone()),
            kind: CoverageRejectionKind::UnsupportedProjectionStitching {
                missing_fields,
                candidate_segment_ids: seg_ids.into_iter().collect(),
            },
            detail: format!(
                "required fields of `{}` are split across partial-projection segments; projection stitching is refused",
                req.relation
            ),
        });
    }
    None
}

fn collect_unestablished_gaps(
    req: &EvidenceRequirement,
    unestablished: &[UnestablishedClaimInfo],
) -> Vec<CoverageGap> {
    unestablished
        .iter()
        .filter(|u| u.relation == req.relation && u.layer == req.layer)
        .map(|u| CoverageGap {
            requirement_id: req.id.clone(),
            relation: req.relation.clone(),
            layer: req.layer,
            kind: CoverageGapKind::UnestablishedClaim {
                claim_id: u.claim_id.clone(),
                reasons: u.reasons.clone(),
            },
            uncovered_domain: None,
            uncovered_cell: None,
            detail: format!(
                "manifest claim {:?} on `{}` ({:?}) did not establish verified coverage",
                u.claim_id, req.relation, req.layer
            ),
        })
        .collect()
}

fn build_no_candidates_gap(
    req: &EvidenceRequirement,
    obligation_id: &str,
    classified: &ClassifiedCandidates<'_>,
    mut gaps: Vec<CoverageGap>,
) -> RequirementDischarge {
    let (kind, detail) = if req.qualifiers.requires_resolution_history
        || req.kind == CompletenessKind::ResolutionHistory
    {
        (
            CoverageGapKind::MissingResolutionHistory,
            format!(
                "no verified ResolutionHistory witness covers `{}`",
                req.relation
            ),
        )
    } else if classified.saw_wrong_layer {
        (
            CoverageGapKind::MissingLayerCoverage {
                required: req.layer,
            },
            format!(
                "no verified {:?} segment covers `{}` (only other layers present)",
                req.layer, req.relation
            ),
        )
    } else if !classified.saw_same_relation && gaps.is_empty() {
        (
            CoverageGapKind::MissingRelationCoverage,
            format!("no verified segment covers relation `{}`", req.relation),
        )
    } else {
        (
            CoverageGapKind::MissingRangeCoverage,
            format!(
                "no verified segment covers the demanded population of `{}`",
                req.relation
            ),
        )
    };

    let reason_code = kind.reason_code().to_owned();
    gaps.push(CoverageGap {
        requirement_id: req.id.clone(),
        relation: req.relation.clone(),
        layer: req.layer,
        kind,
        uncovered_domain: Some(req.domain.clone()),
        uncovered_cell: None,
        detail,
    });

    RequirementDischarge::RequiresEvidence {
        obligation: DecisionObligation {
            obligation_id: obligation_id.to_owned(),
            requirement_id: req.id.clone(),
            status: CoverageDecisionStatus::RequiresEvidence,
            reason_code,
            accepted_witness_digests: Vec::new(),
        },
        gaps,
    }
}

fn build_rejection_obligations(
    footprint: &EvidenceFootprint,
    rejections: &[CoverageRejection],
) -> Vec<DecisionObligation> {
    let fallback_req_id = footprint
        .alternatives
        .first()
        .and_then(|a| a.requirement_ids.first())
        .or_else(|| footprint.requirements.first().map(|r| &r.id))
        .cloned()
        .unwrap_or_else(|| "0".repeat(64));

    let mut out = Vec::with_capacity(rejections.len().max(1));
    for (idx, rej) in rejections.iter().enumerate() {
        let req_id = rej
            .requirement_id
            .clone()
            .unwrap_or_else(|| fallback_req_id.clone());
        out.push(DecisionObligation {
            obligation_id: format!("reject-{idx:04}"),
            requirement_id: req_id,
            status: CoverageDecisionStatus::Rejected,
            reason_code: rej.kind.reason_code().to_owned(),
            accepted_witness_digests: Vec::new(),
        });
    }
    if out.is_empty() {
        out.push(DecisionObligation {
            obligation_id: "reject-0000".to_owned(),
            requirement_id: fallback_req_id,
            status: CoverageDecisionStatus::Rejected,
            reason_code: "REJECTED".to_owned(),
            accepted_witness_digests: Vec::new(),
        });
    }
    out
}

fn charge_solver_step(
    usage: &mut ProofBudgetUsage,
    max: usize,
    req_id: &str,
) -> Result<(), Box<CoverageRejection>> {
    let next = usage.proof_steps_used.saturating_add(1);
    if next > max {
        return Err(Box::new(CoverageRejection {
            requirement_id: Some(req_id.to_owned()),
            kind: CoverageRejectionKind::ProofBudgetExceeded {
                budget: "maxProofSteps",
                observed: next,
                max,
            },
            detail: format!("proof step budget exceeded ({next} > {max})"),
        }));
    }
    usage.proof_steps_used = next;
    Ok(())
}
