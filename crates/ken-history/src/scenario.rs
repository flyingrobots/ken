//! Counterfactual Parley-vous scenario resolution over immutable verified history
//! (`RFC 13`, `PR02`, `T02`).
//!
//! This module owns the overlay adapter and scenario resolver that validate a complete
//! Parley-vous prefix against an [`AuthoritativeInventory`] and [`CutManifest`], enforce
//! scope, cut identity, optional F08 [`OperationAdmissionToken`] and [`SourceHistoryInventory`]
//! completeness checks, validate every [`AssertionOverlay`] target against the complete
//! native history, and resolve the counterfactual branch without mutating source bytes or
//! minting a new provider cut identity.

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::evidence::CoverageDecisionStatus;
use ken_compiler::operations::{
    OperationAdmissionToken, SourceHistoryInventory, SourceHistoryRole, SourceRoleCoverageState,
    SourceRoleEntry,
};
use ken_compiler::trust::ScopeBinding;
use ken_compiler::{ConsumerDiagnostic, DiagnosticDisclosurePolicy};
use parley_vous_core::port::Filesystem;
use thiserror::Error;

use crate::coverage::{
    AuthoritativeInventory, CoverageError, compute_inventory_scope_digest,
    validate_authoritative_inventory, verify_cut_against_inventory,
};
use crate::manifest::{
    CutManifest, CutManifestError, PARLEY_PROVIDER_KIND, VerifiedCut, validate_manifest_integrity,
    verify_manifest,
};
use crate::overlay::{AssertionOverlay, compute_assertion_overlay_digest};
use crate::resolve::{
    Assertion, AssertionId, AssertionKind, BranchFactTrace, ResolutionEvidence, ResolveError,
    SilverRow, ValidatedNativeHistory, build_source_history_inventory_from_validated,
    parse_assertion, resolve_validated_history_with_exclusions, validate_native_history,
};
use crate::scan::scan_verified_cut;

/// Default maximum simultaneous retraction targets allowed in a scenario resolution.
pub const DEFAULT_MAX_SCENARIO_TARGETS: usize = 1_024;

/// Default maximum Bronze assertions scanned in a single scenario resolution.
pub const DEFAULT_MAX_SCENARIO_ASSERTIONS: usize = 1_000_000;

/// Default maximum distinct facts resolved in a single scenario resolution.
pub const DEFAULT_MAX_SCENARIO_FACTS: usize = 250_000;

/// Explicit resource bounds enforced during counterfactual scenario resolution (`RFC 13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioResolutionBudget {
    /// Maximum number of targets permitted in an [`AssertionOverlay`].
    pub max_targets: usize,
    /// Maximum number of Bronze records permitted in the verified cut prefix.
    pub max_assertions: usize,
    /// Maximum number of distinct logical facts permitted in the resolved history.
    pub max_facts: usize,
}

impl ScenarioResolutionBudget {
    /// Conservative default resource bounds for Parley-vous scenario resolution.
    pub const DEFAULT: Self = Self {
        max_targets: DEFAULT_MAX_SCENARIO_TARGETS,
        max_assertions: DEFAULT_MAX_SCENARIO_ASSERTIONS,
        max_facts: DEFAULT_MAX_SCENARIO_FACTS,
    };
}

impl Default for ScenarioResolutionBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Complete request for resolving a counterfactual Parley-vous scenario over an
/// immutable verified source prefix (`RFC 13`, `PR02`).
#[derive(Clone, Copy)]
pub struct ScenarioResolutionRequest<'a> {
    /// Authoritative source inventory pinning the complete required prefix set.
    pub inventory: &'a AuthoritativeInventory,
    /// Committed baseline Parley-vous cut manifest.
    pub manifest: &'a CutManifest,
    /// Validated `ken.assertion-overlay/v1` target set.
    pub overlay: &'a AssertionOverlay,
    /// Scoped relation name (must match `overlay.relation()`).
    pub relation: &'a str,
    /// Authorization/population scope label used to verify `overlay.scope_digest()`.
    ///
    /// Must be non-empty, non-blank, and free of NUL bytes. When `admission_token` is
    /// supplied, `ScopeBinding::new(token.audience(), authorization_scope)` is verified
    /// against `token.scope_digest()`, and both `token.scope_digest()` and the bound
    /// subject's `scope_digest` are verified against `overlay.scope_digest()`. Otherwise,
    /// `compute_inventory_scope_digest(&inventory.digest, authorization_scope)` is verified
    /// against `overlay.scope_digest()`.
    pub authorization_scope: &'a str,
    /// Optional F08 per-role source-history inventory (`EF07`).
    ///
    /// Any `Missing` or `Redacted` required role yields `RequiresEvidence` before selection.
    pub source_history: Option<&'a SourceHistoryInventory>,
    /// Optional F08 operation admission token (`EF07`).
    ///
    /// Must authorize `OperationKind::SourceRehearsal` for this exact overlay, subject, and
    /// bound `source_history_digest`; value-only `Query` tokens or requests omitting
    /// `source_history` are rejected before inspecting history.
    pub admission_token: Option<&'a OperationAdmissionToken>,
    /// Disclosure policy controlling whether private refusal details may leave the boundary.
    pub disclosure_policy: DiagnosticDisclosurePolicy,
    /// Explicit resource bounds enforced fail-closed before allocation or selection.
    pub budget: ScenarioResolutionBudget,
}

/// Complete deterministic resolution trace for a counterfactual scenario (`RFC 13`, `PR02`).
///
/// Facts are strictly ordered by UTF-8 `fact_id`. Native cut identity (`base_cut_id`)
/// is preserved unchanged and never replaced by a synthetic provider cut ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchResolutionTrace {
    /// Scenario identifier from the applied [`AssertionOverlay`].
    pub scenario_id: String,
    /// Canonical `ken.assertion-overlay/v1` digest of the applied overlay.
    pub overlay_digest: String,
    /// Immutable baseline Parley-vous cut identity (`ken-cut-identity/v1`, unchanged).
    pub base_cut_id: String,
    /// Scoped provider kind (`"parley-vous"`).
    pub provider: String,
    /// Scoped namespace.
    pub namespace: String,
    /// Scoped relation name.
    pub relation: String,
    /// Verified scope digest bound by the overlay.
    pub scope_digest: String,
    /// Per-fact resolution traces strictly ordered by UTF-8 `fact_id`.
    pub facts: Vec<BranchFactTrace>,
}

impl BranchResolutionTrace {
    /// Looks up the retained per-fact trace for `fact_id`.
    #[must_use]
    pub fn fact(&self, fact_id: &str) -> Option<&BranchFactTrace> {
        self.facts.iter().find(|f| f.fact_id == fact_id)
    }
}

/// Complete counterfactual resolution output over an immutable Parley-vous cut (`RFC 13`, `PR02`).
///
/// Retains both baseline resolution (unchanged native cut identity) and counterfactual
/// branch rows and trace without writing to source storage or minting a new observed cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedScenario {
    /// Always `true`: marks this resolution as counterfactual, never observed testimony.
    pub is_counterfactual: bool,
    /// Scenario identifier from the applied [`AssertionOverlay`].
    pub scenario_id: String,
    /// Canonical `ken.assertion-overlay/v1` digest of the applied overlay.
    pub overlay_digest: String,
    /// Immutable baseline Parley-vous cut identity (`ken-cut-identity/v1`, unchanged).
    pub base_cut_id: String,
    /// Canonical digest of the verified [`AuthoritativeInventory`].
    pub inventory_digest: String,
    /// Verified baseline cut manifest receipt.
    pub verified_cut: VerifiedCut,
    /// Baseline resolved Silver rows strictly sorted by UTF-8 `fact_id`.
    pub baseline_rows: Vec<SilverRow>,
    /// Baseline per-fact resolution evidence strictly sorted by UTF-8 `fact_id`.
    pub baseline_evidence: Vec<ResolutionEvidence>,
    /// Counterfactual branch Silver rows strictly sorted by UTF-8 `fact_id`.
    pub branch_rows: Vec<SilverRow>,
    /// Counterfactual branch resolution trace retaining separate native and hypothetical exclusions.
    pub trace: BranchResolutionTrace,
}

/// Typed refusal reasons for counterfactual scenario resolution (`RFC 13`, `PR02`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScenarioRefusalReason {
    /// A required committed prefix is omitted, partial, missing, or truncated (`RequiresEvidence`).
    #[error("incomplete prefix `{logical_name}`: {detail}")]
    IncompletePrefix {
        /// Logical name of the incomplete or omitted prefix.
        logical_name: String,
        /// Internal diagnostic detail.
        detail: String,
    },

    /// A required F08 source-history testimony role is missing (`RequiresEvidence`).
    #[error("incomplete source history for fact `{fact_id}` role {role:?}: {detail}")]
    IncompleteSourceHistory {
        /// Logical fact identifier lacking complete role coverage.
        fact_id: String,
        /// Missing testimony role.
        role: SourceHistoryRole,
        /// Internal diagnostic detail.
        detail: String,
    },

    /// A required F08 source-history testimony role is redacted (`RequiresEvidence`).
    #[error("redacted source history for fact `{fact_id}` role {role:?}: {detail}")]
    RedactedSourceHistory {
        /// Logical fact identifier whose testimony is redacted.
        fact_id: String,
        /// Redacted testimony role.
        role: SourceHistoryRole,
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Overlay scope, provider, namespace, or relation binding disagreed with the request.
    #[error("overlay scope binding mismatch on `{field}`: {detail}")]
    ScopeBindingMismatch {
        /// Mismatched binding field name.
        field: &'static str,
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Overlay `baseCutDigest` disagreed with the verified complete cut identity.
    #[error("overlay baseCutDigest `{expected}` disagreed with verified cut `{actual}`")]
    CutDigestMismatch {
        /// Digest declared on the overlay.
        expected: String,
        /// Verified cut identity computed from the complete prefix.
        actual: String,
    },

    /// Supplied F08 admission token did not authorize `SourceRehearsal` for this scenario.
    #[error("operation admission token rejected: {detail}")]
    OperationTokenRejected {
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Authoritative inventory, cut manifest, or underlying filesystem verification failed.
    #[error("invalid authority or cut manifest: {detail}")]
    InvalidAuthorityOrManifest {
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Native Parley-vous Bronze history failed parsing or native edge validation.
    #[error("invalid native history: {detail}")]
    InvalidNativeHistory {
        /// Internal diagnostic detail.
        detail: String,
    },

    /// Overlay target `(run, seq)` does not exist in the proven complete prefix.
    #[error(
        "target ({}, {}) for fact `{fact_id}` does not exist in verified complete prefix",
        assertion_id.run,
        assertion_id.seq
    )]
    NonexistentTarget {
        /// Fact ID declared on the overlay target.
        fact_id: String,
        /// Missing native assertion identity.
        assertion_id: AssertionId,
    },

    /// Overlay target names a different `factId` than the verified Bronze record.
    #[error(
        "cross-fact target ({}, {}): overlay named `{target_fact_id}` but record belongs to `{actual_fact_id}`",
        assertion_id.run,
        assertion_id.seq
    )]
    CrossFactTarget {
        /// Fact ID declared on the overlay target.
        target_fact_id: String,
        /// Actual fact ID of the verified Bronze record.
        actual_fact_id: String,
        /// Native assertion identity.
        assertion_id: AssertionId,
    },

    /// Overlay target belongs to a fact outside the scoped relation.
    #[error(
        "target ({}, {}) for fact `{fact_id}` belongs to relation `{actual_relation}`, expected `{target_relation}`",
        assertion_id.run,
        assertion_id.seq
    )]
    TargetRelationMismatch {
        /// Scoped relation requested.
        target_relation: String,
        /// Relation declared on the target fact's payload.
        actual_relation: String,
        /// Logical fact identifier.
        fact_id: String,
        /// Native assertion identity.
        assertion_id: AssertionId,
    },

    /// Overlay target attempts to retract a native `retract` record (`RFC 13 §2.3`).
    #[error(
        "target ({}, {}) for fact `{fact_id}` is a native retraction and cannot be retracted",
        assertion_id.run,
        assertion_id.seq
    )]
    RetractionOfRetraction {
        /// Logical fact identifier.
        fact_id: String,
        /// Native retraction record ID.
        assertion_id: AssertionId,
    },

    /// Overlay target was already excluded by a validated native retraction (`RFC 13 §2.3`).
    #[error(
        "target ({}, {}) for fact `{fact_id}` is already natively retracted",
        assertion_id.run,
        assertion_id.seq
    )]
    TargetAlreadyRetracted {
        /// Logical fact identifier.
        fact_id: String,
        /// Already-retracted assertion ID.
        assertion_id: AssertionId,
    },

    /// Scenario resolution exceeded a declared resource bound.
    #[error("scenario budget exceeded for `{limit}`: observed {observed} > max {max}")]
    BudgetExceeded {
        /// Name of the exceeded resource limit.
        limit: &'static str,
        /// Observed count.
        observed: usize,
        /// Configured ceiling.
        max: usize,
    },

    /// Supplied F08 `SourceHistoryInventory` failed validation or disagreed with the cut.
    #[error("invalid source history inventory: {detail}")]
    InvalidSourceHistoryInventory {
        /// Internal diagnostic detail.
        detail: String,
    },
}

impl ScenarioRefusalReason {
    /// Returns the stable machine-readable refusal code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::IncompletePrefix { .. } => "INCOMPLETE_PREFIX",
            Self::IncompleteSourceHistory { .. } => "INCOMPLETE_SOURCE_HISTORY",
            Self::RedactedSourceHistory { .. } => "REDACTED_SOURCE_HISTORY",
            Self::ScopeBindingMismatch { .. } => "SCOPE_BINDING_MISMATCH",
            Self::CutDigestMismatch { .. } => "CUT_DIGEST_MISMATCH",
            Self::OperationTokenRejected { .. } => "OPERATION_TOKEN_REJECTED",
            Self::InvalidAuthorityOrManifest { .. } => "INVALID_AUTHORITY_OR_MANIFEST",
            Self::InvalidNativeHistory { .. } => "INVALID_NATIVE_HISTORY",
            Self::NonexistentTarget { .. } => "NONEXISTENT_TARGET",
            Self::CrossFactTarget { .. } => "CROSS_FACT_TARGET",
            Self::TargetRelationMismatch { .. } => "TARGET_RELATION_MISMATCH",
            Self::RetractionOfRetraction { .. } => "RETRACTION_OF_RETRACTION",
            Self::TargetAlreadyRetracted { .. } => "TARGET_ALREADY_RETRACTED",
            Self::BudgetExceeded { .. } => "BUDGET_EXCEEDED",
            Self::InvalidSourceHistoryInventory { .. } => "INVALID_SOURCE_HISTORY_INVENTORY",
        }
    }

    /// Formats a consumer-facing diagnostic obeying `policy` (`RFC 13 §2.3`, `EF10`).
    ///
    /// Under [`DiagnosticDisclosurePolicy::RedactedGeneric`], private fact IDs, run IDs,
    /// sequence numbers, file paths, and cut digests never cross the boundary.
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

/// Scoped outcome of resolving a counterfactual Parley-vous scenario (`RFC 13`, `PR02`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum ScenarioResolutionOutcome {
    /// Verified complete prefix resolved both baseline and counterfactual scenario cleanly.
    Resolved(Box<ResolvedScenario>),
    /// History prefix or source-role coverage was incomplete or redacted;
    /// stopped before target lookup and winner selection.
    RequiresEvidence {
        /// Scoped refusal reason.
        reason: ScenarioRefusalReason,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
    /// Scope binding, authorization token, cut identity, native history, budget,
    /// or target validation failed closed.
    Rejected {
        /// Scoped refusal reason.
        reason: ScenarioRefusalReason,
        /// Disclosure policy governing consumer diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
}

impl ScenarioResolutionOutcome {
    /// Returns the RFC 10 [`CoverageDecisionStatus`] corresponding to this outcome.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Resolved(_) => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Borrows the [`ResolvedScenario`] iff resolution succeeded.
    #[must_use]
    pub fn as_resolved(&self) -> Option<&ResolvedScenario> {
        match self {
            Self::Resolved(res) => Some(res.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } => None,
        }
    }

    /// Borrows the [`ScenarioRefusalReason`] iff resolution did not succeed.
    #[must_use]
    pub const fn reason(&self) -> Option<&ScenarioRefusalReason> {
        match self {
            Self::Resolved(_) => None,
            Self::RequiresEvidence { reason, .. } | Self::Rejected { reason, .. } => Some(reason),
        }
    }

    /// Formats a consumer-facing diagnostic obeying `disclosure_policy`.
    #[must_use]
    pub fn consumer_diagnostic(&self) -> ConsumerDiagnostic {
        match self {
            Self::Resolved(res) => {
                ConsumerDiagnostic::internal("RESOLVED", res.overlay_digest.clone())
            }
            Self::RequiresEvidence {
                reason,
                disclosure_policy,
            }
            | Self::Rejected {
                reason,
                disclosure_policy,
            } => reason.to_consumer_diagnostic(*disclosure_policy),
        }
    }
}

/// Resolves a complete Parley-vous counterfactual scenario over immutable verified history
/// (`RFC 13`, `PR02`).
///
/// Enforces fail-closed validation in strict order:
/// 1. Target budget, authority/manifest structural integrity, scope binding, and optional
///    F08 [`OperationAdmissionToken`] verification (before disclosing any target existence).
/// 2. Complete prefix verification against [`AuthoritativeInventory`] and `fs` — any
///    omitted, partial, missing, or truncated prefix yields
///    [`ScenarioResolutionOutcome::RequiresEvidence`] before target lookup or winner selection.
/// 3. Cut identity binding (`overlay.base_cut_digest() == cut_id`), record budget, and
///    optional [`SourceHistoryInventory`] per-role completeness (`Missing` / `Redacted`
///    yields `RequiresEvidence` before selection).
/// 4. Single-pass native edge validation, relation scoping, and strict RFC 13 §2.3 target
///    checks (rejecting nonexistent targets, cross-fact targets, out-of-relation targets,
///    retractions of retractions, and already-retracted targets).
/// 5. Union of native and hypothetical exclusions during winner selection while retaining
///    both exclusion origins separately in [`BranchResolutionTrace`].
pub fn resolve_parley_scenario(
    fs: &impl Filesystem,
    root: &str,
    request: &ScenarioResolutionRequest<'_>,
) -> ScenarioResolutionOutcome {
    let policy = request.disclosure_policy;

    let overlay_digest = match check_bindings_and_authority(request) {
        Ok(d) => d,
        Err(outcome) => return *outcome,
    };

    let (verified_cut, scanned) = match verify_and_scan_complete_prefix(fs, root, request) {
        Ok(v) => v,
        Err(outcome) => return *outcome,
    };

    let canonical_source_history = match check_cut_and_source_history(request, &scanned.cut_id) {
        Ok(inv) => inv,
        Err(outcome) => return *outcome,
    };

    let assertions = match parse_all_assertions(&scanned.records, policy) {
        Ok(a) => a,
        Err(outcome) => return *outcome,
    };

    let native_history = match validate_native_history(&assertions) {
        Ok(h) => h,
        Err(err) => {
            return rejected(
                ScenarioRefusalReason::InvalidNativeHistory {
                    detail: err.to_string(),
                },
                policy,
            );
        }
    };

    if native_history.fact_count() > request.budget.max_facts {
        return rejected(
            ScenarioRefusalReason::BudgetExceeded {
                limit: "maxFacts",
                observed: native_history.fact_count(),
                max: request.budget.max_facts,
            },
            policy,
        );
    }

    let fact_relations = match extract_fact_relations(&native_history, policy) {
        Ok(r) => r,
        Err(outcome) => return *outcome,
    };

    let scoped_facts = collect_scoped_facts(&native_history, &fact_relations, request.relation);

    if let Some(canonical_inv) = canonical_source_history.as_ref()
        && let Err(outcome) = cross_check_source_history_against_native(
            request,
            canonical_inv,
            &scanned.cut_id,
            &native_history,
            &scoped_facts,
        )
    {
        return *outcome;
    }

    let hypothetical_retracted =
        match validate_overlay_targets(request, &native_history, &fact_relations) {
            Ok(set) => set,
            Err(outcome) => return *outcome,
        };

    build_resolved_scenario(
        request,
        overlay_digest,
        verified_cut,
        scanned.cut_id,
        &native_history,
        &hypothetical_retracted,
        &scoped_facts,
    )
}

fn collect_scoped_facts(
    native_history: &ValidatedNativeHistory<'_>,
    fact_relations: &BTreeMap<String, String>,
    relation: &str,
) -> BTreeSet<String> {
    native_history
        .by_fact
        .keys()
        .filter(|fid| fact_relations.get(*fid).is_none_or(|rel| rel == relation))
        .cloned()
        .collect()
}

fn build_resolved_scenario(
    request: &ScenarioResolutionRequest<'_>,
    overlay_digest: String,
    verified_cut: VerifiedCut,
    base_cut_id: String,
    native_history: &ValidatedNativeHistory<'_>,
    hypothetical_retracted: &BTreeSet<AssertionId>,
    scoped_facts: &BTreeSet<String>,
) -> ScenarioResolutionOutcome {
    let empty_hyp = BTreeSet::new();
    let (baseline_rows, baseline_traces) =
        resolve_validated_history_with_exclusions(native_history, &empty_hyp, Some(scoped_facts));
    let baseline_evidence: Vec<ResolutionEvidence> = baseline_traces
        .into_iter()
        .map(BranchFactTrace::into_baseline_evidence)
        .collect();

    let (branch_rows, branch_traces) = resolve_validated_history_with_exclusions(
        native_history,
        hypothetical_retracted,
        Some(scoped_facts),
    );

    let trace = BranchResolutionTrace {
        scenario_id: request.overlay.scenario_id().to_owned(),
        overlay_digest: overlay_digest.clone(),
        base_cut_id: base_cut_id.clone(),
        provider: request.overlay.provider().to_owned(),
        namespace: request.overlay.namespace().to_owned(),
        relation: request.overlay.relation().to_owned(),
        scope_digest: request.overlay.scope_digest().to_owned(),
        facts: branch_traces,
    };

    ScenarioResolutionOutcome::Resolved(Box::new(ResolvedScenario {
        is_counterfactual: true,
        scenario_id: request.overlay.scenario_id().to_owned(),
        overlay_digest,
        base_cut_id,
        inventory_digest: request.inventory.digest.clone(),
        verified_cut,
        baseline_rows,
        baseline_evidence,
        branch_rows,
        trace,
    }))
}

/// Builds a complete F08 [`SourceHistoryInventory`] directly from a verified complete
/// Parley-vous prefix on `fs` (`EF07`, `PR02`).
///
/// # Errors
///
/// Returns [`CoverageError`] if inventory or manifest verification, scanning, assertion
/// parsing, or native edge validation fails.
pub fn build_source_history_inventory_from_cut(
    fs: &impl Filesystem,
    root: &str,
    inventory: &AuthoritativeInventory,
    manifest: &CutManifest,
    relation: &str,
) -> Result<SourceHistoryInventory, CoverageError> {
    if relation.trim().is_empty() || relation.as_bytes().contains(&0) {
        return Err(CoverageError::InvalidSegmentSpec {
            reason: "relation must be non-empty and free of NUL".to_owned(),
        });
    }
    verify_cut_against_inventory(inventory, manifest)?;
    let _verified = verify_manifest(fs, root, manifest)?;
    let scanned = scan_verified_cut(fs, root, manifest)?;
    let mut assertions = Vec::with_capacity(scanned.records.len());
    for record in &scanned.records {
        assertions.push(parse_assertion(record)?);
    }
    Ok(build_source_history_inventory_from_assertions(
        relation,
        &scanned.cut_id,
        &assertions,
    )?)
}

/// Builds a complete F08 [`SourceHistoryInventory`] from a validated slice of Bronze
/// [`Assertion`]s for `(relation, cut_id)` (`EF07`, `PR02`).
///
/// # Errors
///
/// Returns [`ResolveError`] if native `(run, seq)`, retraction, or relation discriminator
/// validation fails.
pub fn build_source_history_inventory_from_assertions(
    relation: &str,
    cut_id: &str,
    assertions: &[Assertion],
) -> Result<SourceHistoryInventory, ResolveError> {
    let history = validate_native_history(assertions)?;
    let included = filter_facts_for_relation(&history, relation)?;
    Ok(build_source_history_inventory_from_validated(
        relation,
        cut_id,
        &history,
        Some(&included),
    ))
}

fn check_bindings_and_authority(
    request: &ScenarioResolutionRequest<'_>,
) -> Result<String, Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;

    if request.overlay.targets().len() > request.budget.max_targets {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::BudgetExceeded {
                limit: "maxTargets",
                observed: request.overlay.targets().len(),
                max: request.budget.max_targets,
            },
            policy,
        )));
    }

    if request.relation.trim().is_empty() || request.relation.as_bytes().contains(&0) {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::ScopeBindingMismatch {
                field: "relation",
                detail: "scoped relation must be non-empty and free of NUL".to_owned(),
            },
            policy,
        )));
    }

    if request.authorization_scope.trim().is_empty()
        || request.authorization_scope.as_bytes().contains(&0)
    {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::ScopeBindingMismatch {
                field: "authorizationScope",
                detail: "authorization scope must be non-empty and free of NUL".to_owned(),
            },
            policy,
        )));
    }

    validate_authoritative_inventory(request.inventory).map_err(|err| {
        Box::new(rejected(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: err.to_string(),
            },
            policy,
        ))
    })?;
    validate_manifest_integrity(request.manifest).map_err(|err| {
        Box::new(rejected(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    let overlay_digest = compute_assertion_overlay_digest(request.overlay).map_err(|err| {
        Box::new(rejected(
            ScenarioRefusalReason::ScopeBindingMismatch {
                field: "overlay",
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    if let Some(token) = request.admission_token {
        verify_admission_token(request, token, &overlay_digest)?;
    }

    check_overlay_scope_bindings(request)?;

    Ok(overlay_digest)
}

fn check_overlay_scope_bindings(
    request: &ScenarioResolutionRequest<'_>,
) -> Result<(), Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;

    if request.overlay.provider() != PARLEY_PROVIDER_KIND {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::ScopeBindingMismatch {
                field: "provider",
                detail: format!(
                    "expected `{PARLEY_PROVIDER_KIND}`, got `{}`",
                    request.overlay.provider()
                ),
            },
            policy,
        )));
    }

    if request.overlay.namespace() != request.inventory.namespace {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::ScopeBindingMismatch {
                field: "namespace",
                detail: format!(
                    "overlay namespace `{}` disagreed with inventory namespace `{}`",
                    request.overlay.namespace(),
                    request.inventory.namespace
                ),
            },
            policy,
        )));
    }

    if request.overlay.relation() != request.relation {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::ScopeBindingMismatch {
                field: "relation",
                detail: format!(
                    "overlay relation `{}` disagreed with scoped relation `{}`",
                    request.overlay.relation(),
                    request.relation
                ),
            },
            policy,
        )));
    }

    let expected_scope_digest = if let Some(token) = request.admission_token {
        match token.ordered_subjects().first() {
            Some(subj) if subj.scope_digest == token.scope_digest() => {
                token.scope_digest().to_owned()
            }
            Some(_) => {
                return Err(Box::new(rejected(
                    ScenarioRefusalReason::OperationTokenRejected {
                        detail:
                            "admission token scope_digest disagreed with bound subject scope_digest"
                                .to_owned(),
                    },
                    policy,
                )));
            }
            None => {
                return Err(Box::new(rejected(
                    ScenarioRefusalReason::OperationTokenRejected {
                        detail: "admission token has no bound subject".to_owned(),
                    },
                    policy,
                )));
            }
        }
    } else {
        compute_inventory_scope_digest(&request.inventory.digest, request.authorization_scope)
            .map_err(|err| {
                Box::new(rejected(
                    ScenarioRefusalReason::ScopeBindingMismatch {
                        field: "scopeDigest",
                        detail: err.to_string(),
                    },
                    policy,
                ))
            })?
    };

    if request.overlay.scope_digest() != expected_scope_digest {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::ScopeBindingMismatch {
                field: "scopeDigest",
                detail: "overlay scopeDigest disagreed with authorized scope binding".to_owned(),
            },
            policy,
        )));
    }

    Ok(())
}

fn verify_admission_token(
    request: &ScenarioResolutionRequest<'_>,
    token: &OperationAdmissionToken,
    overlay_digest: &str,
) -> Result<(), Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;
    if let Err(err) = token.verify_for_source_rehearsal(overlay_digest) {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail: format!("{} ({err:?})", err.code()),
            },
            policy,
        )));
    }
    let [subject] = token.ordered_subjects() else {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail: "source rehearsal admission token must bind exactly one subject".to_owned(),
            },
            policy,
        )));
    };
    if subject.provider_kind != request.overlay.provider()
        || subject.namespace != request.overlay.namespace()
        || subject.native_cut_digest != request.overlay.base_cut_digest()
    {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail: "admission token subject disagreed with overlay binding".to_owned(),
            },
            policy,
        )));
    }
    verify_admission_token_scope(request, token, &subject.scope_digest)?;
    if token.source_history_digest().is_none() {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail: "source rehearsal admission token is missing source_history_digest binding"
                    .to_owned(),
            },
            policy,
        )));
    }
    if request.source_history.is_none() {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail:
                    "source rehearsal admission token requires a bound source_history inventory"
                        .to_owned(),
            },
            policy,
        )));
    }
    Ok(())
}

fn verify_admission_token_scope(
    request: &ScenarioResolutionRequest<'_>,
    token: &OperationAdmissionToken,
    subject_scope_digest: &str,
) -> Result<(), Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;
    if subject_scope_digest != request.overlay.scope_digest() {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail: "admission token subject disagreed with overlay binding".to_owned(),
            },
            policy,
        )));
    }
    if token.scope_digest() != request.overlay.scope_digest() {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail: "admission token scope_digest disagreed with overlay binding".to_owned(),
            },
            policy,
        )));
    }
    let scope_binding =
        ScopeBinding::new(token.audience(), request.authorization_scope).map_err(|err| {
            Box::new(rejected(
                ScenarioRefusalReason::OperationTokenRejected {
                    detail: format!("failed to derive admission token scope binding: {err}"),
                },
                policy,
            ))
        })?;
    if scope_binding.scope_digest() != token.scope_digest() {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail: "request authorization_scope disagreed with admission token scope binding"
                    .to_owned(),
            },
            policy,
        )));
    }
    Ok(())
}

fn verify_and_scan_complete_prefix(
    fs: &impl Filesystem,
    root: &str,
    request: &ScenarioResolutionRequest<'_>,
) -> Result<(VerifiedCut, crate::scan::ScannedCut), Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;

    if let Err(err) = verify_cut_against_inventory(request.inventory, request.manifest) {
        return Err(Box::new(classify_coverage_error(err, policy)));
    }

    let verified_cut = match verify_manifest(fs, root, request.manifest) {
        Ok(v) => v,
        Err(err) => return Err(Box::new(classify_manifest_error(err, policy))),
    };

    let scanned = match scan_verified_cut(fs, root, request.manifest) {
        Ok(s) => s,
        Err(err) => {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::InvalidAuthorityOrManifest {
                    detail: err.to_string(),
                },
                policy,
            )));
        }
    };

    if scanned.records.len() > request.budget.max_assertions {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::BudgetExceeded {
                limit: "maxAssertions",
                observed: scanned.records.len(),
                max: request.budget.max_assertions,
            },
            policy,
        )));
    }

    Ok((verified_cut, scanned))
}

fn check_cut_and_source_history(
    request: &ScenarioResolutionRequest<'_>,
    verified_cut_id: &str,
) -> Result<Option<SourceHistoryInventory>, Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;

    if request.overlay.base_cut_digest() != verified_cut_id {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::CutDigestMismatch {
                expected: request.overlay.base_cut_digest().to_owned(),
                actual: verified_cut_id.to_owned(),
            },
            policy,
        )));
    }

    if let Some(history_inv) = request.source_history {
        return verify_supplied_source_history(request, history_inv, verified_cut_id).map(Some);
    }

    if request.admission_token.is_some() {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::OperationTokenRejected {
                detail:
                    "source rehearsal admission token requires a bound source_history inventory"
                        .to_owned(),
            },
            policy,
        )));
    }

    Ok(None)
}

fn check_role_completeness<'a>(
    canonical: &SourceHistoryInventory,
    fact_ids: impl IntoIterator<Item = &'a str>,
    policy: DiagnosticDisclosurePolicy,
) -> Result<(), Box<ScenarioResolutionOutcome>> {
    for fact_id in fact_ids {
        for role in SourceHistoryRole::ALL {
            match canonical.role_entry(fact_id, role) {
                None
                | Some(SourceRoleEntry {
                    state: SourceRoleCoverageState::Missing,
                    ..
                }) => {
                    return Err(Box::new(requires_evidence(
                        ScenarioRefusalReason::IncompleteSourceHistory {
                            fact_id: fact_id.to_owned(),
                            role,
                            detail: format!(
                                "source history role {role:?} is missing for fact `{fact_id}`"
                            ),
                        },
                        policy,
                    )));
                }
                Some(SourceRoleEntry {
                    state: SourceRoleCoverageState::Redacted,
                    ..
                }) => {
                    return Err(Box::new(requires_evidence(
                        ScenarioRefusalReason::RedactedSourceHistory {
                            fact_id: fact_id.to_owned(),
                            role,
                            detail: format!(
                                "source history role {role:?} for fact `{fact_id}` is redacted and cannot establish absence"
                            ),
                        },
                        policy,
                    )));
                }
                Some(SourceRoleEntry {
                    state: SourceRoleCoverageState::Complete,
                    ..
                }) => {}
            }
        }
    }
    Ok(())
}

fn verify_supplied_source_history(
    request: &ScenarioResolutionRequest<'_>,
    inventory: &SourceHistoryInventory,
    verified_cut_id: &str,
) -> Result<SourceHistoryInventory, Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;
    let canonical = inventory.canonicalize().map_err(|err| {
        Box::new(rejected(
            ScenarioRefusalReason::InvalidSourceHistoryInventory {
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    if canonical.relation != request.relation || canonical.cut_digest != verified_cut_id {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::InvalidSourceHistoryInventory {
                detail: format!(
                    "source history inventory ({}, {}) disagreed with verified cut ({}, {})",
                    canonical.relation, canonical.cut_digest, request.relation, verified_cut_id
                ),
            },
            policy,
        )));
    }

    if let Some(token) = request.admission_token {
        let Some(expected_hist_digest) = token.source_history_digest() else {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::OperationTokenRejected {
                    detail:
                        "source rehearsal admission token is missing source_history_digest binding"
                            .to_owned(),
                },
                policy,
            )));
        };
        let actual_hist_digest = canonical.canonical_digest_hex().map_err(|err| {
            Box::new(rejected(
                ScenarioRefusalReason::InvalidSourceHistoryInventory {
                    detail: err.to_string(),
                },
                policy,
            ))
        })?;
        if actual_hist_digest != expected_hist_digest {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::OperationTokenRejected {
                    detail: "source history inventory digest disagreed with admission token"
                        .to_owned(),
                },
                policy,
            )));
        }
    }

    let present_facts: BTreeSet<&str> = canonical
        .entries
        .iter()
        .map(|e| e.fact_id.as_str())
        .collect();
    check_role_completeness(&canonical, present_facts, policy)?;

    Ok(canonical)
}

fn cross_check_source_history_against_native(
    request: &ScenarioResolutionRequest<'_>,
    canonical_supplied: &SourceHistoryInventory,
    verified_cut_id: &str,
    native_history: &ValidatedNativeHistory<'_>,
    scoped_facts: &BTreeSet<String>,
) -> Result<(), Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;
    let expected = build_source_history_inventory_from_validated(
        request.relation,
        verified_cut_id,
        native_history,
        Some(scoped_facts),
    );
    let expected_canonical = expected.canonicalize().map_err(|err| {
        Box::new(rejected(
            ScenarioRefusalReason::InvalidSourceHistoryInventory {
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    check_role_completeness(
        canonical_supplied,
        scoped_facts.iter().map(String::as_str),
        policy,
    )?;

    if let Some(token) = request.admission_token {
        let Some(expected_token_digest) = token.source_history_digest() else {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::OperationTokenRejected {
                    detail:
                        "source rehearsal admission token is missing source_history_digest binding"
                            .to_owned(),
                },
                policy,
            )));
        };
        let derived_digest = expected_canonical.canonical_digest_hex().map_err(|err| {
            Box::new(rejected(
                ScenarioRefusalReason::InvalidSourceHistoryInventory {
                    detail: err.to_string(),
                },
                policy,
            ))
        })?;
        if derived_digest != expected_token_digest {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::OperationTokenRejected {
                    detail:
                        "admission token source_history_digest disagreed with verified Bronze history"
                            .to_owned(),
                },
                policy,
            )));
        }
    }

    if canonical_supplied != &expected_canonical {
        return Err(Box::new(rejected(
            ScenarioRefusalReason::InvalidSourceHistoryInventory {
                detail: "supplied source history inventory disagreed with verified Bronze history"
                    .to_owned(),
            },
            policy,
        )));
    }

    Ok(())
}

fn parse_all_assertions(
    records: &[crate::scan::ScannedRecord],
    policy: DiagnosticDisclosurePolicy,
) -> Result<Vec<Assertion>, Box<ScenarioResolutionOutcome>> {
    let mut assertions = Vec::with_capacity(records.len());
    for record in records {
        let parsed = parse_assertion(record).map_err(|err| {
            Box::new(rejected(
                ScenarioRefusalReason::InvalidNativeHistory {
                    detail: err.to_string(),
                },
                policy,
            ))
        })?;
        assertions.push(parsed);
    }
    Ok(assertions)
}

fn extract_strict_fact_relations(
    history: &ValidatedNativeHistory<'_>,
) -> Result<BTreeMap<String, String>, ResolveError> {
    let mut relations: BTreeMap<String, String> = BTreeMap::new();
    for (fact_id, group) in &history.by_fact {
        for assertion in group {
            let AssertionKind::Assert { payload } = &assertion.kind else {
                continue;
            };
            let Some(rel_val) = payload.as_object().and_then(|obj| obj.get("relation")) else {
                continue;
            };
            let Some(rel_name) = rel_val
                .as_str()
                .filter(|s| !s.trim().is_empty() && !s.as_bytes().contains(&0))
            else {
                return Err(ResolveError::InvalidAssertion {
                    run: assertion.id.run.clone(),
                    seq: assertion.id.seq,
                    reason: format!("fact `{fact_id}` has invalid `relation` discriminator"),
                });
            };
            if let Some(prev) = relations.get(fact_id) {
                if prev != rel_name {
                    return Err(ResolveError::InvalidAssertion {
                        run: assertion.id.run.clone(),
                        seq: assertion.id.seq,
                        reason: format!(
                            "fact `{fact_id}` declares conflicting relations `{prev}` and `{rel_name}`"
                        ),
                    });
                }
            } else {
                relations.insert(fact_id.clone(), rel_name.to_owned());
            }
        }
    }
    Ok(relations)
}

fn extract_fact_relations(
    history: &ValidatedNativeHistory<'_>,
    policy: DiagnosticDisclosurePolicy,
) -> Result<BTreeMap<String, String>, Box<ScenarioResolutionOutcome>> {
    extract_strict_fact_relations(history).map_err(|err| {
        Box::new(rejected(
            ScenarioRefusalReason::InvalidNativeHistory {
                detail: err.to_string(),
            },
            policy,
        ))
    })
}

fn filter_facts_for_relation(
    history: &ValidatedNativeHistory<'_>,
    relation: &str,
) -> Result<BTreeSet<String>, ResolveError> {
    let fact_relations = extract_strict_fact_relations(history)?;
    Ok(collect_scoped_facts(history, &fact_relations, relation))
}

fn validate_overlay_targets(
    request: &ScenarioResolutionRequest<'_>,
    history: &ValidatedNativeHistory<'_>,
    fact_relations: &BTreeMap<String, String>,
) -> Result<BTreeSet<AssertionId>, Box<ScenarioResolutionOutcome>> {
    let policy = request.disclosure_policy;
    let mut hypothetical = BTreeSet::new();

    for target in request.overlay.targets() {
        let native_id = target.assertion_id();
        let Some(assertion) = history.by_id.get(&native_id) else {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::NonexistentTarget {
                    fact_id: target.fact_id().to_owned(),
                    assertion_id: native_id,
                },
                policy,
            )));
        };

        if assertion.fact_id != target.fact_id() {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::CrossFactTarget {
                    target_fact_id: target.fact_id().to_owned(),
                    actual_fact_id: assertion.fact_id.clone(),
                    assertion_id: native_id,
                },
                policy,
            )));
        }

        if let Some(actual_rel) = fact_relations.get(&assertion.fact_id)
            && actual_rel != request.relation
        {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::TargetRelationMismatch {
                    target_relation: request.relation.to_owned(),
                    actual_relation: actual_rel.clone(),
                    fact_id: assertion.fact_id.clone(),
                    assertion_id: native_id,
                },
                policy,
            )));
        }

        if matches!(assertion.kind, AssertionKind::Retract { .. }) {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::RetractionOfRetraction {
                    fact_id: assertion.fact_id.clone(),
                    assertion_id: native_id,
                },
                policy,
            )));
        }

        if history.native_retracted_ids.contains(&native_id) {
            return Err(Box::new(rejected(
                ScenarioRefusalReason::TargetAlreadyRetracted {
                    fact_id: assertion.fact_id.clone(),
                    assertion_id: native_id,
                },
                policy,
            )));
        }

        hypothetical.insert(native_id);
    }

    Ok(hypothetical)
}

fn classify_coverage_error(
    err: CoverageError,
    policy: DiagnosticDisclosurePolicy,
) -> ScenarioResolutionOutcome {
    match err {
        CoverageError::OmittedInventoryEntry { logical_name } => requires_evidence(
            ScenarioRefusalReason::IncompletePrefix {
                detail: format!("required inventory entry `{logical_name}` is omitted from cut"),
                logical_name,
            },
            policy,
        ),
        CoverageError::PartialPrefix {
            logical_name,
            expected_bytes,
            actual_bytes,
        } => requires_evidence(
            ScenarioRefusalReason::IncompletePrefix {
                detail: format!(
                    "partial prefix `{logical_name}` committed {actual_bytes} of {expected_bytes} required bytes"
                ),
                logical_name,
            },
            policy,
        ),
        other => rejected(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: other.to_string(),
            },
            policy,
        ),
    }
}

fn classify_manifest_error(
    err: CutManifestError,
    policy: DiagnosticDisclosurePolicy,
) -> ScenarioResolutionOutcome {
    match err {
        CutManifestError::MissingPrefix { logical_name } => requires_evidence(
            ScenarioRefusalReason::IncompletePrefix {
                detail: format!("committed prefix `{logical_name}` is missing from source storage"),
                logical_name,
            },
            policy,
        ),
        CutManifestError::TruncatedPrefix {
            logical_name,
            expected_bytes,
            actual_bytes,
        } => requires_evidence(
            ScenarioRefusalReason::IncompletePrefix {
                detail: format!(
                    "committed prefix `{logical_name}` is truncated ({actual_bytes} < {expected_bytes} bytes)"
                ),
                logical_name,
            },
            policy,
        ),
        other => rejected(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: other.to_string(),
            },
            policy,
        ),
    }
}

const fn requires_evidence(
    reason: ScenarioRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> ScenarioResolutionOutcome {
    ScenarioResolutionOutcome::RequiresEvidence {
        reason,
        disclosure_policy,
    }
}

const fn rejected(
    reason: ScenarioRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> ScenarioResolutionOutcome {
    ScenarioResolutionOutcome::Rejected {
        reason,
        disclosure_policy,
    }
}
