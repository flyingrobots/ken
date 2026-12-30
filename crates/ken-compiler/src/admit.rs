//! Obligation classification, zero-I/O admission gate (`G3c`: `S05`, `Q01`),
//! and checked coverage-backed execution admission (`F07`: `EF08`, `EF10`).
//!
//! Static validation and obligation admission run **before** any history
//! provider scan is invoked.
//!
//! - Legacy S05 paths ([`admit_query`], [`AdmittedPlan`]) remain intact for
//!   original S05 claims only; protected requests cannot downgrade to them.
//! - Protected execution admission ([`admit_checked_query`],
//!   [`admit_checked_query_with_claims`]) runs pure static validation,
//!   contract/scope/grant checks, F02/F03 demand & footprint derivation,
//!   F05 witness verification, and F06 population containment solving before
//!   minting a private [`CheckedExecutionContext`]. No public constructor or
//!   `Deserialize` implementation exists for [`CheckedExecutionContext`].

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::containment::{
    ClaimVerificationInput, CoverageGap, CoveragePlanProposal, CoverageRejection,
    CoverageSolveOutcome, CoverageSolverConfig, ProofBudgetUsage, SegmentContentAdapter,
    VerifiedSegmentClaim, VerifyAndSolveRequest, solve_coverage, verify_and_solve_coverage,
};
use crate::domain::DomainBudget;
use crate::evidence::{
    AuthorityKind, CompletenessKind, ContentRef, CoverageClaim, CoverageDecision,
    CoverageDecisionStatus, CoverageManifest, EstablishmentKind, EvidenceSubject, ObservationKind,
    OperationKind, PlanStrategy, PopulationDomain, SegmentDescriptor, witness_digest_hex,
};
use crate::footprint::{FootprintLimits, FootprintRequest};
use crate::ir::{
    AggregateOp, Expr, IrError, QueryIr, QueryNode, RelationRef, SemanticType, query_ir_digest_hex,
};
use crate::sufficient_stats::{
    SufficientStatsRewriteOutcome, SufficientStatsRewritePlan, SufficientStatsRewritePolicy,
    analyze_sufficient_stats_rewrite,
};
use crate::trust::{
    EvidenceVerifier, FreshnessPolicy, PinnedCatalogPair, ScopeBinding, TrustError, TrustSnapshot,
    UtcTimestamp, ValidityWindow, WindowStatus, trust_snapshot_digest_hex, validate_trust_snapshot,
};
use crate::typecheck::{FieldMeta, RelationMeta, TypeCheckError, typecheck_query_ir};

/// Classification outcome for a compiler obligation (`S05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObligationStatus {
    /// Fully established statically or by matching cut/catalog-bound evidence.
    Established,
    /// Data-dependent obligation lacking valid cut- and catalog-bound evidence.
    RequiresEvidence,
    /// Statically impossible or unlawful; cannot be discharged by evidence.
    Rejected,
}

/// Kind of obligation produced by static analysis.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ObligationKind {
    /// Requires evidence that collapsed dimensions are disjoint for `SUM`.
    Disjointness {
        /// Summed measure field ID.
        field_id: String,
        /// Collapsed grain dimensions requiring disjointness evidence.
        collapsed_dimensions: Vec<String>,
    },
    /// Static semantic check failure (`E042`, unit/currency/temporal mismatch).
    StaticRejection {
        /// Diagnostic message describing the rejection.
        detail: String,
    },
}

/// A single classified obligation emitted during admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obligation {
    /// Stable obligation identifier bound by evidence records.
    pub id: String,
    /// Obligation category and parameters.
    pub kind: ObligationKind,
    /// Current admission status.
    pub status: ObligationStatus,
    /// Human-readable rationale.
    pub reason: String,
}

/// Cut- and catalog-bound evidence discharging a single data-dependent obligation.
///
/// Must bind the exact `obligation_id`, `cut_digest`, and `catalog_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationEvidence {
    /// Identifier of the obligation this evidence discharges.
    pub obligation_id: String,
    /// Exact provider cut digest this evidence was verified against.
    pub cut_digest: String,
    /// Exact catalog digest this evidence was verified against.
    pub catalog_digest: String,
    /// Verifier identifier that produced the evidence.
    pub verifier: String,
    /// Content digest of the underlying verification artifact.
    pub evidence_digest: String,
}

/// Proof token returned only when all obligations are [`ObligationStatus::Established`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedPlan {
    /// Canonical `data-query-ir/v1` digest of the admitted query.
    pub query_ir_digest: String,
    /// Exact provider cut digest bound to admission.
    pub cut_digest: String,
    /// Exact catalog digest bound to admission.
    pub catalog_digest: String,
    /// All classified obligations (all [`ObligationStatus::Established`]).
    pub obligations: Vec<Obligation>,
}

/// Result of running the zero-I/O admission gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// Query passed static checks and every obligation is established.
    Admitted(AdmittedPlan),
    /// Admission refused prior to any history I/O.
    Refused {
        /// Diagnostic obligations explaining the refusal.
        obligations: Vec<Obligation>,
        /// Summary reason for refusal.
        reason: String,
    },
}

/// Errors returned when admission inputs are malformed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// Query IR validation or digesting failed.
    #[error(transparent)]
    Ir(#[from] IrError),
    /// Cut digest or catalog digest was empty.
    #[error("{context} digest must not be empty")]
    EmptyDigest {
        /// Field name that was empty.
        context: &'static str,
    },
}

/// Classifies obligations and admits or refuses a query **before** any history I/O.
///
/// # Errors
///
/// Returns [`AdmissionError`] if `ir` is structurally invalid or if
/// `cut_digest` / `catalog_digest` is empty.
pub fn admit_query(
    ir: &QueryIr,
    catalog: &BTreeMap<String, RelationMeta>,
    cut_digest: &str,
    catalog_digest: &str,
    evidence: &[ObligationEvidence],
    required_disjointness_fields: &BTreeSet<String>,
) -> Result<AdmissionOutcome, AdmissionError> {
    if cut_digest.trim().is_empty() {
        return Err(AdmissionError::EmptyDigest { context: "cut" });
    }
    if catalog_digest.trim().is_empty() {
        return Err(AdmissionError::EmptyDigest { context: "catalog" });
    }

    let query_ir_digest = query_ir_digest_hex(ir)?;

    if let Err(err) = typecheck_query_ir(ir, catalog) {
        return Ok(reject_static(&err));
    }

    let mut obligations = Vec::new();
    collect_disjointness_obligations(
        &ir.root,
        catalog,
        required_disjointness_fields,
        &mut obligations,
    );

    let mut blocked = false;
    for obligation in &mut obligations {
        if evidence_matches(obligation, cut_digest, catalog_digest, evidence) {
            obligation.status = ObligationStatus::Established;
            "discharged by exact cut- and catalog-bound evidence"
                .clone_into(&mut obligation.reason);
        } else {
            obligation.status = ObligationStatus::RequiresEvidence;
            "missing or mismatched cut/catalog-bound disjointness evidence"
                .clone_into(&mut obligation.reason);
            blocked = true;
        }
    }

    if blocked {
        return Ok(AdmissionOutcome::Refused {
            obligations,
            reason: "unresolved data-dependent obligations refuse admission before history I/O"
                .to_owned(),
        });
    }

    Ok(AdmissionOutcome::Admitted(AdmittedPlan {
        query_ir_digest,
        cut_digest: cut_digest.to_owned(),
        catalog_digest: catalog_digest.to_owned(),
        obligations,
    }))
}

/// Runs `scan` **only** when `outcome` is [`AdmissionOutcome::Admitted`].
///
/// Refused plans never invoke the provider closure (`Q01`, `S05`).
#[must_use]
pub fn run_if_admitted<T>(
    outcome: &AdmissionOutcome,
    scan: impl FnOnce(&AdmittedPlan) -> T,
) -> Option<T> {
    match outcome {
        AdmissionOutcome::Admitted(plan) => Some(scan(plan)),
        AdmissionOutcome::Refused { .. } => None,
    }
}

fn reject_static(err: &TypeCheckError) -> AdmissionOutcome {
    let reason = err.to_string();
    AdmissionOutcome::Refused {
        obligations: vec![Obligation {
            id: "static.typecheck".to_owned(),
            kind: ObligationKind::StaticRejection {
                detail: reason.clone(),
            },
            status: ObligationStatus::Rejected,
            reason: reason.clone(),
        }],
        reason,
    }
}

fn evidence_matches(
    obligation: &Obligation,
    cut_digest: &str,
    catalog_digest: &str,
    evidence: &[ObligationEvidence],
) -> bool {
    evidence.iter().any(|ev| {
        ev.obligation_id == obligation.id
            && ev.cut_digest == cut_digest
            && ev.catalog_digest == catalog_digest
            && !ev.verifier.trim().is_empty()
            && !ev.evidence_digest.trim().is_empty()
    })
}

fn collect_disjointness_obligations(
    node: &QueryNode,
    catalog: &BTreeMap<String, RelationMeta>,
    required_fields: &BTreeSet<String>,
    out: &mut Vec<Obligation>,
) -> Option<RelationMeta> {
    match node {
        QueryNode::Scan { relation } => catalog.get(&relation.name).cloned(),
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. }
        | QueryNode::Project { input, .. } => {
            collect_disjointness_obligations(input, catalog, required_fields, out)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let env = collect_disjointness_obligations(input, catalog, required_fields, out)?;
            let grouped: BTreeSet<&str> = keys
                .iter()
                .filter_map(|k| match &k.expr {
                    Expr::Field { field_id, .. } => Some(field_id.as_str()),
                    _ => None,
                })
                .collect();
            let collapsed: Vec<String> = env
                .grain
                .iter()
                .filter(|dim| !grouped.contains(dim.as_str()))
                .cloned()
                .collect();
            if !collapsed.is_empty() {
                for measure in measures {
                    if measure.op == AggregateOp::Sum
                        && let Some(Expr::Field { field_id, .. }) = &measure.expr
                        && required_fields.contains(field_id)
                        && let Some(meta) = env.fields.get(field_id)
                    {
                        push_disjointness(meta, &collapsed, out);
                    }
                }
            }
            Some(env)
        }
    }
}

fn push_disjointness(meta: &FieldMeta, collapsed: &[String], out: &mut Vec<Obligation>) {
    let mut dims = collapsed.to_vec();
    dims.sort();
    let id = format!("disjointness:{}:{}", meta.field_id, dims.join(","));
    out.push(Obligation {
        id,
        kind: ObligationKind::Disjointness {
            field_id: meta.field_id.clone(),
            collapsed_dimensions: dims,
        },
        status: ObligationStatus::RequiresEvidence,
        reason: "pending evidence check".to_owned(),
    });
}

// ===========================================================================
// F07 — Checked coverage-backed execution admission (EF08, EF10)
// ===========================================================================

/// Canonical digest domain for private checked execution context bindings.
pub const CHECKED_EXECUTION_CONTEXT_DOMAIN: &str = "ken.checked-execution-context/v1";

/// Explicit audience entitlement policy evaluated at admission and revalidated at dispatch (`EF10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AudienceGrant {
    /// Target audience holds an active entitlement for the bound subject and observations.
    Entitled,
    /// Target audience lacks an active entitlement or is explicitly denied.
    Denied,
}

/// Policy controlling how refusal and execution diagnostics are exposed to consumers (`EF10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiagnosticDisclosurePolicy {
    /// Caller is authorized to inspect detailed internal refusal diagnostics.
    FullInternal,
    /// Policy forbids exposing protected subject identities, missing keys, or private causes;
    /// consumer-facing errors must return a generic opaque unavailable message.
    RedactedGeneric,
}

/// Typed reason an authorization or audience entitlement check failed (`EF08`, `EF10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccessDenialKind {
    /// Target audience does not hold an active [`AudienceGrant::Entitled`] grant.
    AudienceNotEntitled,
    /// Scanned relation is absent from the authorized relation scope set.
    RelationScopeDenied,
    /// One or more requested observations are not permitted for this audience.
    ObservationNotPermitted,
    /// Bound `(audience, populationScope)` disagreed with `subject.scopeDigest` or admitted context.
    ScopeBindingMismatch,
    /// Runtime `ExecContext` authorized scopes disagreed with admitted authorized relations.
    ExecScopeMismatch,
}

/// Audience grant, scope binding, relation allowlist, and diagnostic disclosure policy
/// checked purely during admission and revalidated at execution dispatch (`EF08`, `EF10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedAuthorization {
    /// Target audience identifier bound by authority scope and proofs.
    pub audience: String,
    /// Population scope descriptor hashed together with `audience` into `subject.scopeDigest`.
    pub population_scope: String,
    /// Explicit audience entitlement verdict (`Entitled` vs `Denied`).
    pub grant: AudienceGrant,
    /// Exact set of catalog relation names authorized for this execution scope.
    pub authorized_relations: BTreeSet<String>,
    /// Set of analytical observations permitted for this audience.
    pub permitted_observations: BTreeSet<ObservationKind>,
    /// Consumer-facing diagnostic disclosure policy (`FullInternal` vs `RedactedGeneric`).
    pub disclosure_policy: DiagnosticDisclosurePolicy,
}

impl CheckedAuthorization {
    /// Builds the canonical [`ScopeBinding`] for `(self.audience, self.population_scope)`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if `audience` or `population_scope` is empty or contains NUL.
    pub fn scope_binding(&self) -> Result<ScopeBinding, TrustError> {
        ScopeBinding::new(&self.audience, &self.population_scope)
    }
}

/// Consumer-safe refusal or execution diagnostic respecting [`DiagnosticDisclosurePolicy`] (`EF10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsumerDiagnostic {
    /// Stable machine-readable diagnostic code (`"UNAVAILABLE"` when redacted).
    pub code: String,
    /// Human-readable message (opaque generic text when redacted, never leaking protected subjects).
    pub message: String,
    /// `true` when internal details were withheld under [`DiagnosticDisclosurePolicy::RedactedGeneric`].
    pub redacted: bool,
}

impl ConsumerDiagnostic {
    /// Constructs the canonical redacted opaque diagnostic leaking zero protected subject facts.
    #[must_use]
    pub fn redacted_unavailable() -> Self {
        Self {
            code: "UNAVAILABLE".to_owned(),
            message: "requested result is unavailable under current authorization policy"
                .to_owned(),
            redacted: true,
        }
    }

    /// Constructs an unredacted internal diagnostic for authorized callers.
    #[must_use]
    pub fn internal(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            redacted: false,
        }
    }
}

/// Typed reason a protected execution request was refused before any provider scan (`EF08`, `EF10`).
#[derive(Debug, Clone, PartialEq)]
pub enum CheckedRefusalReason {
    /// Query IR validation or canonical digesting failed.
    InvalidQueryIr {
        /// Diagnostic detail.
        detail: String,
    },
    /// Static semantic type checking failed (e.g. `E042`, unit/temporal mismatch).
    StaticTypeCheckFailed {
        /// Diagnostic detail.
        detail: String,
    },
    /// Static footprint derivation failed.
    FootprintError {
        /// Diagnostic detail.
        detail: String,
    },
    /// Static demand normalization failed.
    DomainError {
        /// Diagnostic detail.
        detail: String,
    },
    /// Subject, catalog pair, profile digest, or trust/policy contract binding disagreed.
    ContractBindingMismatch {
        /// Contract field that disagreed.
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
    /// Data-dependent S05 disjointness obligations remain open.
    OpenDisjointnessObligations {
        /// Unresolved obligations blocking admission.
        obligations: Vec<Obligation>,
    },
    /// Population containment or witness verification requires additional evidence.
    CoverageRequiresEvidence {
        /// Canonical `ken.coverage-decision/v1` digest.
        decision_digest: String,
        /// Missing coverage gaps and unestablished claim diagnostics.
        gaps: Vec<CoverageGap>,
    },
    /// Population containment or witness verification rejected the request.
    CoverageRejected {
        /// Canonical `ken.coverage-decision/v1` digest.
        decision_digest: String,
        /// Explicit coverage rejection diagnostics.
        rejections: Vec<CoverageRejection>,
    },
    /// Trust snapshot, authority, or accepted witness validity window was not active at evaluation time.
    ValidityWindowExpired {
        /// Diagnostic detail.
        detail: String,
    },
}

impl CheckedRefusalReason {
    /// Returns the stable machine-readable refusal code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidQueryIr { .. } => "INVALID_QUERY_IR",
            Self::StaticTypeCheckFailed { .. } => "STATIC_TYPECHECK_FAILED",
            Self::FootprintError { .. } => "FOOTPRINT_ERROR",
            Self::DomainError { .. } => "DOMAIN_ERROR",
            Self::ContractBindingMismatch { .. } => "CONTRACT_BINDING_MISMATCH",
            Self::AccessDenied { .. } => "ACCESS_DENIED",
            Self::OpenDisjointnessObligations { .. } => "OPEN_DISJOINTNESS_OBLIGATIONS",
            Self::CoverageRequiresEvidence { .. } => "COVERAGE_REQUIRES_EVIDENCE",
            Self::CoverageRejected { .. } => "COVERAGE_REJECTED",
            Self::ValidityWindowExpired { .. } => "VALIDITY_WINDOW_EXPIRED",
        }
    }

    /// Formats a consumer-facing diagnostic respecting `policy`.
    #[must_use]
    pub fn to_consumer_diagnostic(&self, policy: DiagnosticDisclosurePolicy) -> ConsumerDiagnostic {
        match policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => {
                ConsumerDiagnostic::redacted_unavailable()
            }
            DiagnosticDisclosurePolicy::FullInternal => {
                let message = match self {
                    Self::InvalidQueryIr { detail }
                    | Self::StaticTypeCheckFailed { detail }
                    | Self::FootprintError { detail }
                    | Self::DomainError { detail }
                    | Self::ValidityWindowExpired { detail } => detail.clone(),
                    Self::ContractBindingMismatch { field, detail } => {
                        format!("contract binding mismatch on {field}: {detail}")
                    }
                    Self::AccessDenied { reason, detail } => {
                        format!("access denied ({reason:?}): {detail}")
                    }
                    Self::OpenDisjointnessObligations { obligations } => {
                        format!("{} open disjointness obligation(s)", obligations.len())
                    }
                    Self::CoverageRequiresEvidence {
                        decision_digest,
                        gaps,
                    } => {
                        format!(
                            "coverage requires evidence (decision {decision_digest}, {} gap(s))",
                            gaps.len()
                        )
                    }
                    Self::CoverageRejected {
                        decision_digest,
                        rejections,
                    } => {
                        format!(
                            "coverage rejected (decision {decision_digest}, {} rejection(s))",
                            rejections.len()
                        )
                    }
                };
                ConsumerDiagnostic::internal(self.code(), message)
            }
        }
    }
}

/// Complete pure-admission request verifying static IR, contracts, authorization, F02/F03
/// footprint & demand, F05 witnesses, and F06 containment without touching any `CutProvider`.
#[derive(Debug, Clone, Copy)]
pub struct CheckedAdmissionRequest<'a> {
    /// Typed `data-query-ir/v1` query plan to admit.
    pub ir: &'a QueryIr,
    /// Analytical operation (v1 checked admission supports [`OperationKind::Query`]).
    pub operation: OperationKind,
    /// Requested observations (non-empty; every observation must be permitted by `authorization`).
    pub requested_observations: &'a [ObservationKind],
    /// Complete semantic subject bound by footprint, manifest, witnesses, and dispatch.
    pub subject: &'a EvidenceSubject,
    /// Semantic relation catalog keyed by relation name.
    pub catalog: &'a BTreeMap<String, RelationMeta>,
    /// Pinned base `wesley-data-catalog/v2` + `ken.evidence-catalog/v1` companion digest pair.
    pub catalog_pair: &'a PinnedCatalogPair,
    /// Optional explicit `(relation_name, field_id) -> SemanticType` overrides.
    pub field_types: &'a BTreeMap<(String, String), SemanticType>,
    /// Candidate `ken.coverage-manifest/v1` declaring segments and coverage claims.
    pub manifest: &'a CoverageManifest,
    /// Map from `claim_id` to candidate witness and cryptographic/reconstruction proof.
    pub claim_inputs: &'a BTreeMap<String, ClaimVerificationInput>,
    /// Pinned offline trust snapshot governing authorities, keys, revocations, and horizons.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Audience grant, scope binding, authorized relations, and diagnostic disclosure policy.
    pub authorization: &'a CheckedAuthorization,
    /// Explicit injected UTC evaluation timestamp (zero ambient clock reads).
    pub evaluation_time: UtcTimestamp,
    /// Whether live revocation freshness was separately confirmed.
    pub live_revocation_verified: bool,
    /// Optional cut- and catalog-bound S05 disjointness evidence (never discharges RFC 10 coverage).
    pub disjointness_evidence: &'a [ObligationEvidence],
    /// Measure fields requiring S05 disjointness obligations when grain is collapsed.
    pub required_disjointness_fields: &'a BTreeSet<String>,
    /// Static footprint analysis limits.
    pub footprint_limits: FootprintLimits,
    /// Static predicate domain normalization budget.
    pub domain_budget: DomainBudget,
    /// F06 containment solver configuration, policy digests, and proof budget.
    pub solver_config: &'a CoverageSolverConfig,
}

/// Pure checked-admission request using pre-verified F05 [`VerifiedSegmentClaim`]s
/// (carrying private [`crate::trust::CheckedWitness`] tokens).
#[derive(Debug, Clone, Copy)]
pub struct CheckedAdmissionWithClaimsRequest<'a> {
    /// Typed `data-query-ir/v1` query plan to admit.
    pub ir: &'a QueryIr,
    /// Analytical operation (v1 checked admission supports [`OperationKind::Query`]).
    pub operation: OperationKind,
    /// Requested observations (non-empty; every observation must be permitted by `authorization`).
    pub requested_observations: &'a [ObservationKind],
    /// Complete semantic subject bound by footprint, manifest, witnesses, and dispatch.
    pub subject: &'a EvidenceSubject,
    /// Semantic relation catalog keyed by relation name.
    pub catalog: &'a BTreeMap<String, RelationMeta>,
    /// Pinned base `wesley-data-catalog/v2` + `ken.evidence-catalog/v1` companion digest pair.
    pub catalog_pair: &'a PinnedCatalogPair,
    /// Optional explicit `(relation_name, field_id) -> SemanticType` overrides.
    pub field_types: &'a BTreeMap<(String, String), SemanticType>,
    /// Candidate `ken.coverage-manifest/v1` declaring segments and coverage claims.
    pub manifest: &'a CoverageManifest,
    /// F05-verified segment claims (only `CheckedWitness`-backed `Established` claims can discharge).
    pub verified_claims: &'a [VerifiedSegmentClaim],
    /// Pinned offline trust snapshot governing validity horizon and freshness policy.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Audience grant, scope binding, authorized relations, and diagnostic disclosure policy.
    pub authorization: &'a CheckedAuthorization,
    /// Explicit injected UTC evaluation timestamp (zero ambient clock reads).
    pub evaluation_time: UtcTimestamp,
    /// Whether live revocation freshness was separately confirmed.
    pub live_revocation_verified: bool,
    /// Optional cut- and catalog-bound S05 disjointness evidence (never discharges RFC 10 coverage).
    pub disjointness_evidence: &'a [ObligationEvidence],
    /// Measure fields requiring S05 disjointness obligations when grain is collapsed.
    pub required_disjointness_fields: &'a BTreeSet<String>,
    /// Static footprint analysis limits.
    pub footprint_limits: FootprintLimits,
    /// Static predicate domain normalization budget.
    pub domain_budget: DomainBudget,
    /// F06 containment solver configuration, policy digests, and proof budget.
    pub solver_config: &'a CoverageSolverConfig,
}

/// Verified manifest segment binding pinned inside [`CheckedExecutionContext`] so runtime
/// execution validates exact content digests and domains against admitted segments (`F09`).
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedSegmentBinding {
    /// Segment identifier selected by the admitted coverage plan.
    pub segment_id: String,
    /// Lowercase 64-hex SHA-256 content digest bound by `ContentRef::Local` and its verified witness.
    pub content_digest: String,
    /// Exact population domain declared by the verified segment descriptor.
    pub domain: PopulationDomain,
    /// Completeness kind established for this segment (`SufficientStatistics`, `EmptyCompleteRange`, etc.).
    pub completeness_kind: CompletenessKind,
}

/// Private, unforgeable proof token authorizing checked execution of one exact admitted request
/// (`F07`: `EF08`, `EF10`; `F09`: `EF05`).
///
/// Every field is private, no public constructor or `Deserialize` implementation exists,
/// and no conversion from legacy [`AdmittedPlan`] or publicly constructible
/// [`CoveragePlanProposal`] is permitted. Protected requests cannot downgrade to legacy paths.
///
/// Attempting to construct a `CheckedExecutionContext` directly outside `ken_compiler::admit`
/// fails to compile:
///
/// ```compile_fail
/// use ken_compiler::CheckedExecutionContext;
///
/// let _forged: CheckedExecutionContext = CheckedExecutionContext {
///     binding_digest: String::new(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct CheckedExecutionContext {
    binding_digest: String,
    query_ir_digest: String,
    operation: OperationKind,
    requested_observations: Vec<ObservationKind>,
    subject: EvidenceSubject,
    catalog_pair: PinnedCatalogPair,
    audience: String,
    population_scope: String,
    authorized_relations: BTreeSet<String>,
    permitted_observations: BTreeSet<ObservationKind>,
    disclosure_policy: DiagnosticDisclosurePolicy,
    scanned_relation: RelationRef,
    footprint_digest: String,
    manifest_digest: String,
    decision_digest: String,
    decision: CoverageDecision,
    proposal: CoveragePlanProposal,
    trust_snapshot_digest: String,
    admission_policy_digest: String,
    admitted_at: UtcTimestamp,
    validity_window: ValidityWindow,
    obligations: Vec<Obligation>,
    budget_usage: ProofBudgetUsage,
    sufficient_stats_plan: Option<SufficientStatsRewritePlan>,
    selected_segment_bindings: BTreeMap<String, VerifiedSegmentBinding>,
}

impl CheckedExecutionContext {
    /// Canonical lowercase 64-hex `ken.checked-execution-context/v1` commitment binding all fields.
    #[must_use]
    pub fn binding_digest(&self) -> &str {
        &self.binding_digest
    }

    /// Canonical lowercase 64-hex `data-query-ir/v1` digest of the admitted query.
    #[must_use]
    pub fn query_ir_digest(&self) -> &str {
        &self.query_ir_digest
    }

    /// Analytical operation admitted by this context.
    #[must_use]
    pub const fn operation(&self) -> OperationKind {
        self.operation
    }

    /// Canonical ordered requested observations bound by this context.
    #[must_use]
    pub fn requested_observations(&self) -> &[ObservationKind] {
        &self.requested_observations
    }

    /// Complete semantic subject bound across footprint, manifest, witnesses, and dispatch.
    #[must_use]
    pub const fn subject(&self) -> &EvidenceSubject {
        &self.subject
    }

    /// Pinned base + companion catalog digest pair bound by this context.
    #[must_use]
    pub const fn catalog_pair(&self) -> &PinnedCatalogPair {
        &self.catalog_pair
    }

    /// Entitled target audience bound by this context.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Population scope string bound into `subject.scopeDigest`.
    #[must_use]
    pub fn population_scope(&self) -> &str {
        &self.population_scope
    }

    /// Exact set of authorized relation names bound at admission.
    #[must_use]
    pub const fn authorized_relations(&self) -> &BTreeSet<String> {
        &self.authorized_relations
    }

    /// Permitted observations bound at admission.
    #[must_use]
    pub const fn permitted_observations(&self) -> &BTreeSet<ObservationKind> {
        &self.permitted_observations
    }

    /// Diagnostic disclosure policy governing consumer-facing refusals.
    #[must_use]
    pub const fn disclosure_policy(&self) -> DiagnosticDisclosurePolicy {
        self.disclosure_policy
    }

    /// Exact `Scan` relation reference bound by the admitted query plan.
    #[must_use]
    pub const fn scanned_relation(&self) -> &RelationRef {
        &self.scanned_relation
    }

    /// Lowercase 64-hex `ken.evidence-footprint/v1` digest bound by this context.
    #[must_use]
    pub fn footprint_digest(&self) -> &str {
        &self.footprint_digest
    }

    /// Lowercase 64-hex `ken.coverage-manifest/v1` digest bound by this context.
    #[must_use]
    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    /// Lowercase 64-hex `ken.coverage-decision/v1` digest bound by this context.
    #[must_use]
    pub fn decision_digest(&self) -> &str {
        &self.decision_digest
    }

    /// Validated `Established` coverage decision backing this context.
    #[must_use]
    pub const fn decision(&self) -> &CoverageDecision {
        &self.decision
    }

    /// Discharged F06 coverage plan proposal backing this context.
    #[must_use]
    pub const fn proposal(&self) -> &CoveragePlanProposal {
        &self.proposal
    }

    /// Selected plan alternative ID from the established footprint.
    #[must_use]
    pub fn selected_alternative_id(&self) -> &str {
        self.proposal.selected_alternative_id()
    }

    /// Canonical UTF-8 sorted segment IDs selected to cover the plan.
    #[must_use]
    pub fn selected_segment_ids(&self) -> &[String] {
        self.proposal.selected_segment_ids()
    }

    /// Canonical UTF-8 sorted accepted witness digests discharging the plan.
    #[must_use]
    pub fn accepted_witness_digests(&self) -> &[String] {
        self.proposal.accepted_witness_digests()
    }

    /// Lowercase 64-hex digest of the pinned `ken.trust-snapshot/v1` used at admission.
    #[must_use]
    pub fn trust_snapshot_digest(&self) -> &str {
        &self.trust_snapshot_digest
    }

    /// Lowercase 64-hex digest of the admission policy snapshot used at admission.
    #[must_use]
    pub fn admission_policy_digest(&self) -> &str {
        &self.admission_policy_digest
    }

    /// Explicit UTC timestamp at which admission succeeded.
    #[must_use]
    pub const fn admitted_at(&self) -> UtcTimestamp {
        self.admitted_at
    }

    /// Effective half-open UTC validity window `[valid_from, valid_until)` intersecting the
    /// trust snapshot, issuing authorities, and accepted witnesses.
    #[must_use]
    pub const fn validity_window(&self) -> ValidityWindow {
        self.validity_window
    }

    /// Discharged S05 disjointness obligations bound at admission.
    #[must_use]
    pub fn obligations(&self) -> &[Obligation] {
        &self.obligations
    }

    /// Proof complexity budget usage recorded by the F06 containment solver.
    #[must_use]
    pub const fn budget_usage(&self) -> &ProofBudgetUsage {
        &self.budget_usage
    }

    /// Strategy of the selected admitted plan alternative (`FullScan`, `PartitionedCoverage`,
    /// `SufficientStatistics`, or `SourceReplay`).
    #[must_use]
    pub const fn selected_strategy(&self) -> PlanStrategy {
        self.proposal.strategy()
    }

    /// Approved values-only exact sufficient-statistics rewrite plan iff
    /// [`Self::selected_strategy`] is [`PlanStrategy::SufficientStatistics`] (`F09`).
    #[must_use]
    pub const fn sufficient_stats_plan(&self) -> Option<&SufficientStatsRewritePlan> {
        self.sufficient_stats_plan.as_ref()
    }

    /// Verified manifest segment bindings (content digest, domain, completeness kind) keyed
    /// by canonical `segment_id` for every selected supplier segment (`F09`).
    #[must_use]
    pub const fn selected_segment_bindings(&self) -> &BTreeMap<String, VerifiedSegmentBinding> {
        &self.selected_segment_bindings
    }
}

/// Outcome of pure checked execution admission (`F07`: `EF08`, `EF10`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum CheckedAdmissionOutcome {
    /// Static checks, authorization, F05 witnesses, and F06 containment all established coverage.
    Admitted(Box<CheckedExecutionContext>),
    /// Admission refused prior to any provider scan because evidence or horizon freshness is missing.
    RequiresEvidence {
        /// Typed refusal reason.
        reason: CheckedRefusalReason,
        /// Optional validated `ken.coverage-decision/v1` when refusal occurred in containment solving.
        decision: Option<CoverageDecision>,
        /// Optional canonical digest of `decision`.
        decision_digest: Option<String>,
        /// Disclosure policy governing consumer-facing diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
    /// Admission refused prior to any provider scan due to denial, mismatch, invalid witness, or rejection.
    Rejected {
        /// Typed refusal reason.
        reason: CheckedRefusalReason,
        /// Optional validated `ken.coverage-decision/v1` when refusal occurred in containment solving.
        decision: Option<CoverageDecision>,
        /// Optional canonical digest of `decision`.
        decision_digest: Option<String>,
        /// Disclosure policy governing consumer-facing diagnostics.
        disclosure_policy: DiagnosticDisclosurePolicy,
    },
}

impl CheckedAdmissionOutcome {
    /// Returns the RFC 10 [`CoverageDecisionStatus`] verdict.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Admitted(_) => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Borrows the private [`CheckedExecutionContext`] iff admission succeeded.
    #[must_use]
    pub fn as_admitted(&self) -> Option<&CheckedExecutionContext> {
        match self {
            Self::Admitted(ctx) => Some(ctx.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } => None,
        }
    }

    /// Consumes this outcome and returns the [`CheckedExecutionContext`] iff admission succeeded.
    #[must_use]
    pub fn into_admitted(self) -> Option<CheckedExecutionContext> {
        match self {
            Self::Admitted(ctx) => Some(*ctx),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } => None,
        }
    }

    /// Borrows the refusal reason iff admission did not succeed.
    #[must_use]
    pub const fn reason(&self) -> Option<&CheckedRefusalReason> {
        match self {
            Self::Admitted(_) => None,
            Self::RequiresEvidence { reason, .. } | Self::Rejected { reason, .. } => Some(reason),
        }
    }

    /// Borrows the underlying `ken.coverage-decision/v1` record when available.
    #[must_use]
    pub fn decision(&self) -> Option<&CoverageDecision> {
        match self {
            Self::Admitted(ctx) => Some(ctx.decision()),
            Self::RequiresEvidence { decision, .. } | Self::Rejected { decision, .. } => {
                decision.as_ref()
            }
        }
    }

    /// Borrows the canonical `ken.coverage-decision/v1` digest when available.
    #[must_use]
    pub fn decision_digest(&self) -> Option<&str> {
        match self {
            Self::Admitted(ctx) => Some(ctx.decision_digest()),
            Self::RequiresEvidence {
                decision_digest, ..
            }
            | Self::Rejected {
                decision_digest, ..
            } => decision_digest.as_deref(),
        }
    }

    /// Builds a consumer-facing diagnostic obeying [`DiagnosticDisclosurePolicy`] (`EF10`).
    #[must_use]
    pub fn consumer_diagnostic(&self) -> ConsumerDiagnostic {
        match self {
            Self::Admitted(ctx) => {
                ConsumerDiagnostic::internal("ADMITTED", ctx.decision_digest().to_owned())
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

/// Runs `dispatch` **only** when `outcome` is [`CheckedAdmissionOutcome::Admitted`].
///
/// Refused plans never invoke the execution closure (`EF08`).
#[must_use]
pub fn run_if_checked_admitted<T>(
    outcome: &CheckedAdmissionOutcome,
    dispatch: impl FnOnce(&CheckedExecutionContext) -> T,
) -> Option<T> {
    match outcome {
        CheckedAdmissionOutcome::Admitted(ctx) => Some(dispatch(ctx.as_ref())),
        CheckedAdmissionOutcome::RequiresEvidence { .. }
        | CheckedAdmissionOutcome::Rejected { .. } => None,
    }
}

/// Runs pure checked admission end-to-end (authorization, static IR & typecheck, S05 disjointness,
/// F02/F03 footprint & demand normalization, F05 witness verification, and F06 containment solving)
/// without ever invoking a `CutProvider` (`F07`: `EF08`, `EF10`).
///
/// Sufficient-statistics rewrites are disabled on this entry point; call
/// [`admit_checked_query_with_rewrite`] to opt into the named F09 values-only rewrite.
pub fn admit_checked_query(
    request: &CheckedAdmissionRequest<'_>,
    verifier: &dyn EvidenceVerifier,
    content_adapter: &dyn SegmentContentAdapter,
) -> CheckedAdmissionOutcome {
    admit_checked_query_with_rewrite(
        request,
        SufficientStatsRewritePolicy::Disabled,
        verifier,
        content_adapter,
    )
}

/// Runs pure checked admission end-to-end with an explicit [`SufficientStatsRewritePolicy`]
/// (`F07`: `EF08`, `EF10`; `F09`: `EF05`).
///
/// When `rewrite_policy == SufficientStatsRewritePolicy::Enabled` and the query is eligible
/// (exact profile `bunny.exact/v1`, values-only observations, supported exact aggregates), the
/// approved rewrite alternative is preferred ahead of complete-scan fallbacks and bound into
/// the private [`CheckedExecutionContext`]. When the rewrite is disabled or cannot be discharged,
/// admitted complete-scan / partitioned-coverage fallbacks remain possible.
pub fn admit_checked_query_with_rewrite(
    request: &CheckedAdmissionRequest<'_>,
    rewrite_policy: SufficientStatsRewritePolicy,
    verifier: &dyn EvidenceVerifier,
    content_adapter: &dyn SegmentContentAdapter,
) -> CheckedAdmissionOutcome {
    let pre = match run_checked_prechecks(
        &PrecheckInputs {
            ir: request.ir,
            operation: request.operation,
            requested_observations: request.requested_observations,
            subject: request.subject,
            catalog: request.catalog,
            catalog_pair: request.catalog_pair,
            field_types: request.field_types,
            trust_snapshot: request.trust_snapshot,
            authorization: request.authorization,
            disjointness_evidence: request.disjointness_evidence,
            required_disjointness_fields: request.required_disjointness_fields,
            footprint_limits: request.footprint_limits,
            domain_budget: request.domain_budget,
            solver_config: request.solver_config,
        },
        rewrite_policy,
    ) {
        Ok(pre) => pre,
        Err(outcome) => return *outcome,
    };

    let solve_req = VerifyAndSolveRequest {
        footprint: &pre.footprint,
        manifest: request.manifest,
        claim_inputs: request.claim_inputs,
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
            return rejected_outcome(
                CheckedRefusalReason::ContractBindingMismatch {
                    field: "coverageSolve",
                    detail: err.to_string(),
                },
                request.authorization.disclosure_policy,
            );
        }
    };

    let witness_index = build_witness_horizon_index_from_inputs(request.claim_inputs);
    finalize_checked_admission(
        pre,
        request.manifest,
        solve_outcome,
        &witness_index,
        request.catalog_pair,
        request.authorization,
        request.evaluation_time,
        request.live_revocation_verified,
        request.solver_config,
    )
}

/// Runs pure checked admission using caller-supplied F05 [`VerifiedSegmentClaim`]s
/// (carrying private [`crate::trust::CheckedWitness`] tokens) (`F07`: `EF08`, `EF10`).
///
/// Sufficient-statistics rewrites are disabled on this entry point; call
/// [`admit_checked_query_with_claims_and_rewrite`] to opt into the named F09 values-only rewrite.
pub fn admit_checked_query_with_claims(
    request: &CheckedAdmissionWithClaimsRequest<'_>,
    content_adapter: &dyn SegmentContentAdapter,
) -> CheckedAdmissionOutcome {
    admit_checked_query_with_claims_and_rewrite(
        request,
        SufficientStatsRewritePolicy::Disabled,
        content_adapter,
    )
}

/// Runs pure checked admission using pre-verified F05 [`VerifiedSegmentClaim`]s with an
/// explicit [`SufficientStatsRewritePolicy`] (`F07`: `EF08`, `EF10`; `F09`: `EF05`).
pub fn admit_checked_query_with_claims_and_rewrite(
    request: &CheckedAdmissionWithClaimsRequest<'_>,
    rewrite_policy: SufficientStatsRewritePolicy,
    content_adapter: &dyn SegmentContentAdapter,
) -> CheckedAdmissionOutcome {
    let pre = match run_checked_prechecks(
        &PrecheckInputs {
            ir: request.ir,
            operation: request.operation,
            requested_observations: request.requested_observations,
            subject: request.subject,
            catalog: request.catalog,
            catalog_pair: request.catalog_pair,
            field_types: request.field_types,
            trust_snapshot: request.trust_snapshot,
            authorization: request.authorization,
            disjointness_evidence: request.disjointness_evidence,
            required_disjointness_fields: request.required_disjointness_fields,
            footprint_limits: request.footprint_limits,
            domain_budget: request.domain_budget,
            solver_config: request.solver_config,
        },
        rewrite_policy,
    ) {
        Ok(pre) => pre,
        Err(outcome) => return *outcome,
    };

    if let Err(outcome) = verify_prechecked_claims_bindings(
        request.manifest,
        request.verified_claims,
        &pre.validated_snapshot,
        request.catalog_pair,
        &request.authorization.audience,
        &pre.trust_snapshot_digest,
        request.authorization.disclosure_policy,
    ) {
        return *outcome;
    }

    let solve_outcome = match solve_coverage(
        &pre.footprint,
        request.manifest,
        request.verified_claims,
        request.catalog,
        content_adapter,
        request.solver_config,
    ) {
        Ok(o) => o,
        Err(err) => {
            return rejected_outcome(
                CheckedRefusalReason::ContractBindingMismatch {
                    field: "coverageSolve",
                    detail: err.to_string(),
                },
                request.authorization.disclosure_policy,
            );
        }
    };

    let witness_index = build_witness_horizon_index_from_claims(request.verified_claims);
    finalize_checked_admission(
        pre,
        request.manifest,
        solve_outcome,
        &witness_index,
        request.catalog_pair,
        request.authorization,
        request.evaluation_time,
        request.live_revocation_verified,
        request.solver_config,
    )
}

// ---------------------------------------------------------------------------
// Internal helpers for checked admission
// ---------------------------------------------------------------------------

struct PrecheckInputs<'a> {
    ir: &'a QueryIr,
    operation: OperationKind,
    requested_observations: &'a [ObservationKind],
    subject: &'a EvidenceSubject,
    catalog: &'a BTreeMap<String, RelationMeta>,
    catalog_pair: &'a PinnedCatalogPair,
    field_types: &'a BTreeMap<(String, String), SemanticType>,
    trust_snapshot: &'a TrustSnapshot,
    authorization: &'a CheckedAuthorization,
    disjointness_evidence: &'a [ObligationEvidence],
    required_disjointness_fields: &'a BTreeSet<String>,
    footprint_limits: FootprintLimits,
    domain_budget: DomainBudget,
    solver_config: &'a CoverageSolverConfig,
}

struct PrecheckArtifacts {
    query_ir_digest: String,
    scanned_relation: RelationRef,
    scope_binding: ScopeBinding,
    validated_snapshot: TrustSnapshot,
    trust_snapshot_digest: String,
    snapshot_window: ValidityWindow,
    obligations: Vec<Obligation>,
    has_open_disjointness: bool,
    footprint: crate::evidence::EvidenceFootprint,
    footprint_digest: String,
    candidate_sufficient_stats_plan: Option<SufficientStatsRewritePlan>,
}

#[derive(Debug, Clone)]
struct WitnessHorizonMeta {
    issuer_id: String,
    valid_from: Option<String>,
    valid_until: Option<String>,
}

fn rejected_outcome(
    reason: CheckedRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> CheckedAdmissionOutcome {
    CheckedAdmissionOutcome::Rejected {
        reason,
        decision: None,
        decision_digest: None,
        disclosure_policy,
    }
}

fn requires_evidence_outcome(
    reason: CheckedRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
) -> CheckedAdmissionOutcome {
    CheckedAdmissionOutcome::RequiresEvidence {
        reason,
        decision: None,
        decision_digest: None,
        disclosure_policy,
    }
}

fn run_checked_prechecks(
    inputs: &PrecheckInputs<'_>,
    rewrite_policy: SufficientStatsRewritePolicy,
) -> Result<PrecheckArtifacts, Box<CheckedAdmissionOutcome>> {
    let policy = inputs.authorization.disclosure_policy;
    let scope_binding = check_authorization_inputs(inputs, policy)?;
    let (query_ir_digest, scanned_relation) = check_ir_and_typecheck(inputs, policy)?;
    let (validated_snapshot, trust_snapshot_digest, snapshot_window) =
        check_contract_and_trust_bindings(inputs, policy)?;

    let mut fp_request = FootprintRequest::query(
        inputs.subject,
        inputs.catalog,
        inputs.requested_observations.to_vec(),
    );
    fp_request.operation = inputs.operation;
    fp_request.field_types.clone_from(inputs.field_types);
    fp_request.limits = inputs.footprint_limits;

    let rewrite_analysis = analyze_sufficient_stats_rewrite(
        inputs.ir,
        &fp_request,
        &inputs.domain_budget,
        rewrite_policy,
    )
    .map_err(|err| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::DomainError {
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    if rewrite_analysis.footprint.query_ir_digest != query_ir_digest {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "queryIrDigest",
                detail: "derived footprint queryIrDigest disagreed with query IR".to_owned(),
            },
            policy,
        )));
    }

    if rewrite_analysis.normalization.analysis.has_unordered_limit {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::FootprintError {
                detail: "unordered LIMIT without a deterministic Sort or Group order cannot certify a particular subset"
                    .to_owned(),
            },
            policy,
        )));
    }

    if let Err(detail) =
        check_total_order_for_lineage(inputs.ir, inputs.catalog, inputs.requested_observations)
    {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::FootprintError { detail },
            policy,
        )));
    }

    let candidate_sufficient_stats_plan = match rewrite_analysis.rewrite {
        SufficientStatsRewriteOutcome::Eligible(plan) => Some(*plan),
        SufficientStatsRewriteOutcome::Refused(_) => None,
    };

    let (obligations, has_open_disjointness) = check_disjointness_obligations(inputs);
    Ok(PrecheckArtifacts {
        query_ir_digest,
        scanned_relation,
        scope_binding,
        validated_snapshot,
        trust_snapshot_digest,
        snapshot_window,
        obligations,
        has_open_disjointness,
        footprint: rewrite_analysis.footprint,
        footprint_digest: rewrite_analysis.footprint_digest,
        candidate_sufficient_stats_plan,
    })
}

fn check_authorization_inputs(
    inputs: &PrecheckInputs<'_>,
    policy: DiagnosticDisclosurePolicy,
) -> Result<ScopeBinding, Box<CheckedAdmissionOutcome>> {
    if inputs.authorization.grant != AudienceGrant::Entitled {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::AccessDenied {
                reason: AccessDenialKind::AudienceNotEntitled,
                detail: format!(
                    "audience {:?} is not entitled to execute this request",
                    inputs.authorization.audience
                ),
            },
            policy,
        )));
    }

    let scope_binding = inputs.authorization.scope_binding().map_err(|err| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::AccessDenied {
                reason: AccessDenialKind::ScopeBindingMismatch,
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    if scope_binding.scope_digest() != inputs.subject.scope_digest {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::AccessDenied {
                reason: AccessDenialKind::ScopeBindingMismatch,
                detail: "authorization scope digest disagreed with subject.scopeDigest".to_owned(),
            },
            policy,
        )));
    }

    if inputs.requested_observations.is_empty() {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::FootprintError {
                detail: "requestedObservations must not be empty".to_owned(),
            },
            policy,
        )));
    }

    for obs in inputs.requested_observations {
        if !inputs.authorization.permitted_observations.contains(obs) {
            return Err(Box::new(rejected_outcome(
                CheckedRefusalReason::AccessDenied {
                    reason: AccessDenialKind::ObservationNotPermitted,
                    detail: format!(
                        "observation {obs:?} is not permitted for audience {:?}",
                        inputs.authorization.audience
                    ),
                },
                policy,
            )));
        }
    }

    Ok(scope_binding)
}

fn check_ir_and_typecheck(
    inputs: &PrecheckInputs<'_>,
    policy: DiagnosticDisclosurePolicy,
) -> Result<(String, RelationRef), Box<CheckedAdmissionOutcome>> {
    let query_ir_digest = query_ir_digest_hex(inputs.ir).map_err(|err| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::InvalidQueryIr {
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    typecheck_query_ir(inputs.ir, inputs.catalog).map_err(|err| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::StaticTypeCheckFailed {
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    let scanned_relation = extract_scan_relation(&inputs.ir.root).clone();
    if !inputs
        .authorization
        .authorized_relations
        .contains(&scanned_relation.name)
    {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::AccessDenied {
                reason: AccessDenialKind::RelationScopeDenied,
                detail: format!(
                    "relation {:?} is not authorized in execution scope",
                    scanned_relation.name
                ),
            },
            policy,
        )));
    }

    Ok((query_ir_digest, scanned_relation))
}

fn check_contract_and_trust_bindings(
    inputs: &PrecheckInputs<'_>,
    policy: DiagnosticDisclosurePolicy,
) -> Result<(TrustSnapshot, String, ValidityWindow), Box<CheckedAdmissionOutcome>> {
    if inputs.subject.catalog_digest != inputs.catalog_pair.base_catalog_digest() {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "catalogDigest",
                detail: "subject.catalogDigest disagreed with pinned base catalog digest"
                    .to_owned(),
            },
            policy,
        )));
    }
    if inputs.subject.evidence_catalog_digest.as_deref()
        != Some(inputs.catalog_pair.evidence_catalog_digest())
    {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "evidenceCatalogDigest",
                detail: "subject.evidenceCatalogDigest disagreed with pinned companion digest"
                    .to_owned(),
            },
            policy,
        )));
    }

    check_profile_bindings(inputs, policy)?;

    let validated_snapshot =
        validate_trust_snapshot(inputs.trust_snapshot, &inputs.solver_config.evidence_limits)
            .map_err(|err| {
                Box::new(rejected_outcome(
                    CheckedRefusalReason::ContractBindingMismatch {
                        field: "trustSnapshot",
                        detail: err.to_string(),
                    },
                    policy,
                ))
            })?;
    let trust_snapshot_digest = trust_snapshot_digest_hex(&validated_snapshot).map_err(|err| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "trustSnapshotDigest",
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    if inputs.solver_config.trust_profile_digest != trust_snapshot_digest {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "trustProfileDigest",
                detail: "solver_config.trust_profile_digest disagreed with pinned trust snapshot"
                    .to_owned(),
            },
            policy,
        )));
    }

    let snapshot_window = validated_snapshot.validity_window().map_err(|err| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "trustSnapshot.validityWindow",
                detail: err.to_string(),
            },
            policy,
        ))
    })?;

    Ok((validated_snapshot, trust_snapshot_digest, snapshot_window))
}

fn check_profile_bindings(
    inputs: &PrecheckInputs<'_>,
    policy: DiagnosticDisclosurePolicy,
) -> Result<(), Box<CheckedAdmissionOutcome>> {
    if inputs.subject.numeric_profile_id != inputs.ir.numeric_profile {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "numericProfileId",
                detail: "subject.numericProfileId disagreed with query IR numericProfile"
                    .to_owned(),
            },
            policy,
        )));
    }
    if inputs.subject.execution_profile != inputs.ir.execution_profile {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "executionProfile",
                detail: "subject.executionProfile disagreed with query IR executionProfile"
                    .to_owned(),
            },
            policy,
        )));
    }
    let profile = parse_ratified_numeric_profile(&inputs.ir.numeric_profile).ok_or_else(|| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "numericProfileId",
                detail: format!(
                    "unsupported numeric profile {:?}",
                    inputs.ir.numeric_profile
                ),
            },
            policy,
        ))
    })?;
    let expected_numeric_digest = profile_digest_hex(profile).map_err(|err| {
        Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "numericProfileDigest",
                detail: err.to_string(),
            },
            policy,
        ))
    })?;
    if inputs.subject.numeric_profile_digest != expected_numeric_digest {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "numericProfileDigest",
                detail: "subject.numericProfileDigest disagreed with canonical profile digest"
                    .to_owned(),
            },
            policy,
        )));
    }
    Ok(())
}

fn check_disjointness_obligations(inputs: &PrecheckInputs<'_>) -> (Vec<Obligation>, bool) {
    let mut obligations = Vec::new();
    collect_disjointness_obligations(
        &inputs.ir.root,
        inputs.catalog,
        inputs.required_disjointness_fields,
        &mut obligations,
    );
    let mut has_open_disjointness = false;
    for obligation in &mut obligations {
        if evidence_matches(
            obligation,
            &inputs.subject.native_cut_digest,
            &inputs.subject.catalog_digest,
            inputs.disjointness_evidence,
        ) {
            obligation.status = ObligationStatus::Established;
            "discharged by exact cut- and catalog-bound evidence"
                .clone_into(&mut obligation.reason);
        } else {
            obligation.status = ObligationStatus::RequiresEvidence;
            "missing or mismatched cut/catalog-bound disjointness evidence"
                .clone_into(&mut obligation.reason);
            has_open_disjointness = true;
        }
    }
    (obligations, has_open_disjointness)
}

fn verify_prechecked_claims_bindings(
    manifest: &CoverageManifest,
    verified_claims: &[VerifiedSegmentClaim],
    snapshot: &TrustSnapshot,
    catalog_pair: &PinnedCatalogPair,
    audience: &str,
    trust_snapshot_digest: &str,
    policy: DiagnosticDisclosurePolicy,
) -> Result<(), Box<CheckedAdmissionOutcome>> {
    let claim_map: BTreeMap<&str, &CoverageClaim> = manifest
        .coverage_claims
        .iter()
        .map(|c| (c.claim_id.as_str(), c))
        .collect();
    let segment_map: BTreeMap<&str, &SegmentDescriptor> = manifest
        .segments
        .iter()
        .map(|s| (s.segment_id.as_str(), s))
        .collect();

    for claim in verified_claims {
        if let Some(checked) = claim.verification.as_established() {
            if snapshot.is_issuer_revoked(checked.issuer_id()) {
                return Err(Box::new(rejected_outcome(
                    CheckedRefusalReason::ContractBindingMismatch {
                        field: "issuerId",
                        detail: format!(
                            "verified claim {:?} issuer {:?} is revoked in active trust snapshot",
                            claim.claim_id,
                            checked.issuer_id()
                        ),
                    },
                    policy,
                )));
            }
            if checked.catalog_pair() != catalog_pair {
                return Err(Box::new(rejected_outcome(
                    CheckedRefusalReason::ContractBindingMismatch {
                        field: "catalogPair",
                        detail: format!(
                            "verified claim {:?} catalog pair disagreed with admission catalog pair",
                            claim.claim_id
                        ),
                    },
                    policy,
                )));
            }
            if checked.audience() != audience {
                return Err(Box::new(rejected_outcome(
                    CheckedRefusalReason::AccessDenied {
                        reason: AccessDenialKind::ScopeBindingMismatch,
                        detail: format!(
                            "verified claim {:?} audience disagreed with admission audience",
                            claim.claim_id
                        ),
                    },
                    policy,
                )));
            }
            if checked.trust_snapshot_digest() != trust_snapshot_digest {
                return Err(Box::new(rejected_outcome(
                    CheckedRefusalReason::ContractBindingMismatch {
                        field: "trustSnapshotDigest",
                        detail: format!(
                            "verified claim {:?} trust snapshot disagreed with active trust snapshot",
                            claim.claim_id
                        ),
                    },
                    policy,
                )));
            }
            verify_checked_claim_manifest_binding(
                manifest,
                &claim_map,
                &segment_map,
                claim,
                checked,
                policy,
            )?;
        }
    }
    Ok(())
}

fn verify_checked_claim_manifest_binding(
    manifest: &CoverageManifest,
    claim_map: &BTreeMap<&str, &CoverageClaim>,
    segment_map: &BTreeMap<&str, &SegmentDescriptor>,
    claim: &VerifiedSegmentClaim,
    checked: &crate::trust::CheckedWitness,
    policy: DiagnosticDisclosurePolicy,
) -> Result<(), Box<CheckedAdmissionOutcome>> {
    if manifest.verifier_profile_id != checked.verifier_profile_id() {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "verifierProfileId",
                detail: format!(
                    "verified claim {:?} verifierProfileId {:?} disagreed with manifest {:?}",
                    claim.claim_id,
                    checked.verifier_profile_id(),
                    manifest.verifier_profile_id
                ),
            },
            policy,
        )));
    }

    let manifest_claim = claim_map.get(claim.claim_id.as_str()).copied();
    if let Some(mc) = manifest_claim {
        let kind_matches = matches!(
            (mc.establishment_kind, checked.authority_kind()),
            (
                EstablishmentKind::Reconstructed,
                AuthorityKind::Reconstructed
            ) | (EstablishmentKind::Attested, AuthorityKind::Attested)
        );
        if !kind_matches {
            return Err(Box::new(rejected_outcome(
                CheckedRefusalReason::ContractBindingMismatch {
                    field: "establishmentKind",
                    detail: format!(
                        "verified claim {:?} authorityKind {:?} disagreed with manifest establishmentKind {:?}",
                        claim.claim_id,
                        checked.authority_kind(),
                        mc.establishment_kind
                    ),
                },
                policy,
            )));
        }
    }

    let target_segment_id =
        manifest_claim.map_or(claim.segment_id.as_str(), |mc| mc.segment_id.as_str());
    if let Some(segment) = segment_map.get(target_segment_id).copied() {
        if segment.temporal_axis.as_ref() != checked.temporal_axis() {
            return Err(Box::new(rejected_outcome(
                CheckedRefusalReason::ContractBindingMismatch {
                    field: "temporalAxis",
                    detail: format!(
                        "verified claim {:?} temporalAxis disagreed with manifest segment {:?}",
                        claim.claim_id, segment.segment_id
                    ),
                },
                policy,
            )));
        }
        if segment.temporal_axis.as_ref().map(|a| a.temporal_role)
            != checked.witness().domain.temporal_role
        {
            return Err(Box::new(rejected_outcome(
                CheckedRefusalReason::ContractBindingMismatch {
                    field: "temporalRole",
                    detail: format!(
                        "verified claim {:?} domain temporalRole disagreed with manifest segment {:?}",
                        claim.claim_id, segment.segment_id
                    ),
                },
                policy,
            )));
        }
    }

    Ok(())
}

fn build_witness_horizon_index_from_inputs(
    claim_inputs: &BTreeMap<String, ClaimVerificationInput>,
) -> BTreeMap<String, WitnessHorizonMeta> {
    let mut out = BTreeMap::new();
    for input in claim_inputs.values() {
        if let Ok(digest) = witness_digest_hex(&input.witness) {
            out.insert(
                digest,
                WitnessHorizonMeta {
                    issuer_id: input.witness.authority_ref.issuer_id.clone(),
                    valid_from: input.witness.authority_ref.valid_from.clone(),
                    valid_until: input.witness.authority_ref.valid_until.clone(),
                },
            );
        }
    }
    out
}

fn build_witness_horizon_index_from_claims(
    claims: &[VerifiedSegmentClaim],
) -> BTreeMap<String, WitnessHorizonMeta> {
    let mut out = BTreeMap::new();
    for claim in claims {
        if let Some(checked) = claim.verification.as_established() {
            let w = checked.witness();
            out.insert(
                checked.witness_digest().to_owned(),
                WitnessHorizonMeta {
                    issuer_id: w.authority_ref.issuer_id.clone(),
                    valid_from: w.authority_ref.valid_from.clone(),
                    valid_until: w.authority_ref.valid_until.clone(),
                },
            );
        }
    }
    out
}

fn compute_effective_validity_window(
    snapshot: &TrustSnapshot,
    snapshot_window: ValidityWindow,
    accepted_witness_digests: &[String],
    witness_index: &BTreeMap<String, WitnessHorizonMeta>,
    evaluation_time: UtcTimestamp,
) -> Result<ValidityWindow, String> {
    let mut valid_from = snapshot_window.valid_from();
    let mut valid_until = snapshot_window.valid_until();

    for digest in accepted_witness_digests {
        let Some(meta) = witness_index.get(digest) else {
            return Err(format!(
                "missing witness horizon metadata for accepted witness {digest}"
            ));
        };
        if let Some(raw_from) = &meta.valid_from {
            let parsed = UtcTimestamp::parse(raw_from).map_err(|e| e.to_string())?;
            if parsed > valid_from {
                valid_from = parsed;
            }
        }
        if let Some(raw_until) = &meta.valid_until {
            let parsed = UtcTimestamp::parse(raw_until).map_err(|e| e.to_string())?;
            if parsed < valid_until {
                valid_until = parsed;
            }
        }
        if let Some(auth) = snapshot.authority(&meta.issuer_id) {
            if let Some(raw_from) = &auth.valid_from {
                let parsed = UtcTimestamp::parse(raw_from).map_err(|e| e.to_string())?;
                if parsed > valid_from {
                    valid_from = parsed;
                }
            }
            if let Some(raw_until) = &auth.valid_until {
                let parsed = UtcTimestamp::parse(raw_until).map_err(|e| e.to_string())?;
                if parsed < valid_until {
                    valid_until = parsed;
                }
            }
        }
    }

    let window = ValidityWindow::new(valid_from, valid_until, "checkedExecutionContext")
        .map_err(|e| e.to_string())?;
    if window.status_at(evaluation_time) != WindowStatus::Active {
        return Err(format!(
            "effective validity window [{}, {}) is not active at {}",
            window.valid_from(),
            window.valid_until(),
            evaluation_time
        ));
    }
    Ok(window)
}

#[expect(
    clippy::too_many_arguments,
    reason = "private checked-admission finalizer binding verified artifacts"
)]
fn finalize_checked_admission(
    pre: PrecheckArtifacts,
    manifest: &CoverageManifest,
    solve_outcome: CoverageSolveOutcome,
    witness_index: &BTreeMap<String, WitnessHorizonMeta>,
    catalog_pair: &PinnedCatalogPair,
    authorization: &CheckedAuthorization,
    evaluation_time: UtcTimestamp,
    live_revocation_verified: bool,
    solver_config: &CoverageSolverConfig,
) -> CheckedAdmissionOutcome {
    let policy = authorization.disclosure_policy;
    match solve_outcome {
        CoverageSolveOutcome::Rejected {
            decision,
            decision_digest,
            rejections,
            ..
        } => CheckedAdmissionOutcome::Rejected {
            reason: CheckedRefusalReason::CoverageRejected {
                decision_digest: decision_digest.clone(),
                rejections,
            },
            decision: Some(decision),
            decision_digest: Some(decision_digest),
            disclosure_policy: policy,
        },
        CoverageSolveOutcome::RequiresEvidence {
            decision,
            decision_digest,
            gaps,
            ..
        } => {
            if pre.has_open_disjointness {
                return requires_evidence_outcome(
                    CheckedRefusalReason::OpenDisjointnessObligations {
                        obligations: pre.obligations,
                    },
                    policy,
                );
            }
            CheckedAdmissionOutcome::RequiresEvidence {
                reason: CheckedRefusalReason::CoverageRequiresEvidence {
                    decision_digest: decision_digest.clone(),
                    gaps,
                },
                decision: Some(decision),
                decision_digest: Some(decision_digest),
                disclosure_policy: policy,
            }
        }
        CoverageSolveOutcome::Established {
            decision,
            decision_digest,
            proposal,
            budget_usage,
        } => {
            if decision.status != CoverageDecisionStatus::Established
                || decision.footprint_digest != pre.footprint_digest
                || proposal.decision_digest() != decision_digest
                || proposal.accepted_witness_digests().is_empty()
            {
                return rejected_outcome(
                    CheckedRefusalReason::ContractBindingMismatch {
                        field: "coverageDecision",
                        detail: "established coverage proposal failed internal consistency check"
                            .to_owned(),
                    },
                    policy,
                );
            }
            if pre.has_open_disjointness {
                return requires_evidence_outcome(
                    CheckedRefusalReason::OpenDisjointnessObligations {
                        obligations: pre.obligations,
                    },
                    policy,
                );
            }
            build_admitted_context(
                pre,
                manifest,
                decision,
                decision_digest,
                *proposal,
                budget_usage,
                witness_index,
                catalog_pair,
                authorization,
                evaluation_time,
                live_revocation_verified,
                solver_config,
            )
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "private checked-context builder assembling immutable verified bindings"
)]
fn build_admitted_context(
    pre: PrecheckArtifacts,
    manifest: &CoverageManifest,
    decision: CoverageDecision,
    decision_digest: String,
    proposal: CoveragePlanProposal,
    budget_usage: ProofBudgetUsage,
    witness_index: &BTreeMap<String, WitnessHorizonMeta>,
    catalog_pair: &PinnedCatalogPair,
    authorization: &CheckedAuthorization,
    evaluation_time: UtcTimestamp,
    live_revocation_verified: bool,
    solver_config: &CoverageSolverConfig,
) -> CheckedAdmissionOutcome {
    let policy = authorization.disclosure_policy;
    let (sufficient_stats_plan, selected_segment_bindings) = match resolve_admitted_plan_bindings(
        &pre,
        manifest,
        &decision,
        &decision_digest,
        &proposal,
        live_revocation_verified,
        policy,
    ) {
        Ok(v) => v,
        Err(outcome) => return *outcome,
    };

    let validity_window = match compute_effective_validity_window(
        &pre.validated_snapshot,
        pre.snapshot_window,
        proposal.accepted_witness_digests(),
        witness_index,
        evaluation_time,
    ) {
        Ok(w) => w,
        Err(detail) => {
            return requires_evidence_outcome(
                CheckedRefusalReason::ValidityWindowExpired { detail },
                policy,
            );
        }
    };

    let requested_observations = pre.footprint.requested_observations;
    let binding_digest = match compute_checked_context_digest(
        &pre.query_ir_digest,
        pre.footprint.operation,
        &requested_observations,
        proposal.subject(),
        catalog_pair,
        authorization,
        &pre.scanned_relation,
        &proposal,
        &pre.trust_snapshot_digest,
        &solver_config.admission_policy_digest,
        evaluation_time,
        validity_window,
        sufficient_stats_plan
            .as_ref()
            .map(|p| p.rewrite_digest.as_str()),
    ) {
        Ok(d) => d,
        Err(detail) => {
            return rejected_outcome(
                CheckedRefusalReason::ContractBindingMismatch {
                    field: "bindingDigest",
                    detail,
                },
                policy,
            );
        }
    };

    let manifest_digest = proposal.manifest_digest().to_owned();
    let subject = proposal.subject().clone();

    CheckedAdmissionOutcome::Admitted(Box::new(CheckedExecutionContext {
        binding_digest,
        query_ir_digest: pre.query_ir_digest,
        operation: pre.footprint.operation,
        requested_observations,
        subject,
        catalog_pair: catalog_pair.clone(),
        audience: authorization.audience.clone(),
        population_scope: authorization.population_scope.clone(),
        authorized_relations: authorization.authorized_relations.clone(),
        permitted_observations: authorization.permitted_observations.clone(),
        disclosure_policy: authorization.disclosure_policy,
        scanned_relation: pre.scanned_relation,
        footprint_digest: pre.footprint_digest,
        manifest_digest,
        decision_digest,
        decision,
        proposal,
        trust_snapshot_digest: pre.trust_snapshot_digest,
        admission_policy_digest: solver_config.admission_policy_digest.clone(),
        admitted_at: evaluation_time,
        validity_window,
        obligations: pre.obligations,
        budget_usage,
        sufficient_stats_plan,
        selected_segment_bindings,
    }))
}

#[expect(
    clippy::type_complexity,
    reason = "private tuple bundling optional rewrite plan with selected segment bindings"
)]
fn resolve_admitted_plan_bindings(
    pre: &PrecheckArtifacts,
    manifest: &CoverageManifest,
    decision: &CoverageDecision,
    decision_digest: &str,
    proposal: &CoveragePlanProposal,
    live_revocation_verified: bool,
    policy: DiagnosticDisclosurePolicy,
) -> Result<
    (
        Option<SufficientStatsRewritePlan>,
        BTreeMap<String, VerifiedSegmentBinding>,
    ),
    Box<CheckedAdmissionOutcome>,
> {
    if decision.status != CoverageDecisionStatus::Established
        || decision.footprint_digest != pre.footprint_digest
        || proposal.decision_digest() != decision_digest
        || proposal.accepted_witness_digests().is_empty()
    {
        return Err(Box::new(rejected_outcome(
            CheckedRefusalReason::ContractBindingMismatch {
                field: "coverageDecision",
                detail: "established coverage proposal failed internal consistency check"
                    .to_owned(),
            },
            policy,
        )));
    }

    if pre.validated_snapshot.freshness_policy == FreshnessPolicy::RequireLiveRevocation
        && !live_revocation_verified
    {
        return Err(Box::new(requires_evidence_outcome(
            CheckedRefusalReason::ValidityWindowExpired {
                detail: "live revocation freshness is required by trust snapshot policy".to_owned(),
            },
            policy,
        )));
    }

    let sufficient_stats_plan = if proposal.strategy() == PlanStrategy::SufficientStatistics {
        let Some(plan) = pre.candidate_sufficient_stats_plan.clone() else {
            return Err(Box::new(rejected_outcome(
                CheckedRefusalReason::ContractBindingMismatch {
                    field: "sufficientStatsPlan",
                    detail:
                        "SufficientStatistics strategy selected without an approved rewrite plan"
                            .to_owned(),
                },
                policy,
            )));
        };
        Some(plan)
    } else {
        None
    };

    let selected_segment_bindings =
        collect_selected_segment_bindings(proposal.selected_segment_ids(), manifest).map_err(
            |detail| {
                Box::new(rejected_outcome(
                    CheckedRefusalReason::ContractBindingMismatch {
                        field: "selectedSegmentBindings",
                        detail,
                    },
                    policy,
                ))
            },
        )?;
    Ok((sufficient_stats_plan, selected_segment_bindings))
}

fn collect_selected_segment_bindings(
    selected_segment_ids: &[String],
    manifest: &CoverageManifest,
) -> Result<BTreeMap<String, VerifiedSegmentBinding>, String> {
    let seg_map: BTreeMap<&str, &crate::evidence::SegmentDescriptor> = manifest
        .segments
        .iter()
        .map(|s| (s.segment_id.as_str(), s))
        .collect();
    let mut out = BTreeMap::new();
    for seg_id in selected_segment_ids {
        let Some(seg) = seg_map.get(seg_id.as_str()) else {
            return Err(format!(
                "selected segment {seg_id:?} absent from admitted manifest"
            ));
        };
        let ContentRef::Local { content_digest, .. } = &seg.content_ref else {
            return Err(format!(
                "selected segment {seg_id:?} must carry a local contentDigest"
            ));
        };
        out.insert(
            seg_id.clone(),
            VerifiedSegmentBinding {
                segment_id: seg_id.clone(),
                content_digest: content_digest.clone(),
                domain: seg.domain.clone(),
                completeness_kind: seg.completeness_kind,
            },
        );
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "canonical digest computation over all immutable checked-context bindings"
)]
fn compute_checked_context_digest(
    query_ir_digest: &str,
    operation: OperationKind,
    requested_observations: &[ObservationKind],
    subject: &EvidenceSubject,
    catalog_pair: &PinnedCatalogPair,
    authorization: &CheckedAuthorization,
    scanned_relation: &RelationRef,
    proposal: &CoveragePlanProposal,
    trust_snapshot_digest: &str,
    admission_policy_digest: &str,
    admitted_at: UtcTimestamp,
    validity_window: ValidityWindow,
    sufficient_stats_rewrite_digest: Option<&str>,
) -> Result<String, String> {
    let authorized_relations: Vec<&str> = authorization
        .authorized_relations
        .iter()
        .map(String::as_str)
        .collect();
    let mut permitted_observations: Vec<&str> = authorization
        .permitted_observations
        .iter()
        .map(|o| o.as_wire_str())
        .collect();
    permitted_observations.sort_unstable();
    let mut payload = json!({
        "acceptedWitnessDigests": proposal.accepted_witness_digests(),
        "admissionPolicyDigest": admission_policy_digest,
        "admittedAt": admitted_at.to_canonical_string(),
        "audience": authorization.audience,
        "authorizedRelations": authorized_relations,
        "baseCatalogDigest": catalog_pair.base_catalog_digest(),
        "decisionDigest": proposal.decision_digest(),
        "disclosurePolicy": authorization.disclosure_policy,
        "evidenceCatalogDigest": catalog_pair.evidence_catalog_digest(),
        "footprintDigest": proposal.footprint_digest(),
        "manifestDigest": proposal.manifest_digest(),
        "operation": operation,
        "permittedObservations": permitted_observations,
        "populationScope": authorization.population_scope,
        "queryIrDigest": query_ir_digest,
        "requestedObservations": requested_observations,
        "scannedRelation": {
            "layer": scanned_relation.layer,
            "name": scanned_relation.name,
            "schemaDigest": scanned_relation.schema_digest,
        },
        "selectedAlternativeId": proposal.selected_alternative_id(),
        "selectedSegmentIds": proposal.selected_segment_ids(),
        "subject": subject,
        "trustSnapshotDigest": trust_snapshot_digest,
        "validFrom": validity_window.valid_from().to_canonical_string(),
        "validUntil": validity_window.valid_until().to_canonical_string(),
    });
    if let (Some(digest), Some(obj)) = (sufficient_stats_rewrite_digest, payload.as_object_mut()) {
        obj.insert(
            "sufficientStatsRewriteDigest".to_owned(),
            serde_json::Value::String(digest.to_owned()),
        );
    }
    domain_digest_hex(CHECKED_EXECUTION_CONTEXT_DOMAIN, &payload).map_err(|e| e.to_string())
}

fn extract_scan_relation(node: &QueryNode) -> &RelationRef {
    match node {
        QueryNode::Scan { relation } => relation,
        QueryNode::Filter { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => extract_scan_relation(input),
    }
}

enum UniqueKey {
    /// Guaranteed at most one output row (produced only by scalar `GROUP BY ()`).
    Singleton,
    /// Non-empty set of column identifiers that uniquely identify each row.
    Columns(BTreeSet<String>),
}

struct OrderKeySummary {
    unique_key: Option<UniqueKey>,
    /// True when the current output order came from a `Sort` over rows lacking a unique key,
    /// so tied rows have an ambiguous relative order if observed directly or truncated by `Limit`.
    pending_sort_ambiguity: bool,
    /// True when an ambiguous sort order was already observed by a `Limit` (which can change
    /// downstream row/group membership and cannot be undone by an outer `Group`).
    committed_ambiguity: bool,
}

fn check_total_order_for_lineage(
    ir: &QueryIr,
    catalog: &BTreeMap<String, RelationMeta>,
    requested_observations: &[ObservationKind],
) -> Result<(), String> {
    let requests_lineage = requested_observations.iter().any(|o| {
        matches!(
            o,
            ObservationKind::Lineage | ObservationKind::PerGrainExplanation
        )
    });
    if !requests_lineage {
        return Ok(());
    }
    let summary = analyze_order_keys(&ir.root, catalog);
    if summary.committed_ambiguity || summary.pending_sort_ambiguity {
        return Err(
            "non-total order cannot certify deterministic lineage for tied rows (grain or group key was dropped before Sort/Limit)"
                .to_owned(),
        );
    }
    Ok(())
}

fn analyze_order_keys(
    node: &QueryNode,
    catalog: &BTreeMap<String, RelationMeta>,
) -> OrderKeySummary {
    match node {
        QueryNode::Scan { relation } => {
            let unique_key = catalog.get(&relation.name).and_then(|m| {
                if m.grain.is_empty() {
                    None
                } else {
                    Some(UniqueKey::Columns(m.grain.iter().cloned().collect()))
                }
            });
            OrderKeySummary {
                unique_key,
                pending_sort_ambiguity: false,
                committed_ambiguity: false,
            }
        }
        QueryNode::Filter { input, .. } => analyze_order_keys(input, catalog),
        QueryNode::Limit { input, count } => {
            let mut child = analyze_order_keys(input, catalog);
            if *count == 0 {
                child.pending_sort_ambiguity = false;
                child.committed_ambiguity = false;
            } else if child.pending_sort_ambiguity {
                child.committed_ambiguity = true;
            }
            child
        }
        QueryNode::Group { input, keys, .. } => {
            let child = analyze_order_keys(input, catalog);
            let unique_key = if keys.is_empty() {
                Some(UniqueKey::Singleton)
            } else {
                Some(UniqueKey::Columns(
                    keys.iter().map(|k| k.alias.clone()).collect(),
                ))
            };
            OrderKeySummary {
                unique_key,
                // Order-independent aggregation absorbs uncommitted intermediate sort order
                // ambiguity, but preserves ambiguity already committed by an intervening Limit.
                pending_sort_ambiguity: false,
                committed_ambiguity: child.committed_ambiguity,
            }
        }
        QueryNode::Project { input, fields } => {
            let child = analyze_order_keys(input, catalog);
            let mapped = child.unique_key.and_then(|key| match key {
                UniqueKey::Singleton => Some(UniqueKey::Singleton),
                UniqueKey::Columns(keys) => {
                    if keys.is_empty() {
                        return None;
                    }
                    let mut preserved = BTreeSet::new();
                    for k in &keys {
                        let alias = fields.iter().find_map(|f| match &f.expr {
                            Expr::Field { field_id, .. } if field_id == k => Some(f.alias.clone()),
                            Expr::AggregateRef { alias, .. } if alias == k => Some(f.alias.clone()),
                            _ => None,
                        })?;
                        preserved.insert(alias);
                    }
                    Some(UniqueKey::Columns(preserved))
                }
            });
            OrderKeySummary {
                unique_key: mapped,
                pending_sort_ambiguity: child.pending_sort_ambiguity,
                committed_ambiguity: child.committed_ambiguity,
            }
        }
        QueryNode::Sort { input, .. } => {
            let mut child = analyze_order_keys(input, catalog);
            child.pending_sort_ambiguity = child.unique_key.is_none();
            child
        }
    }
}

fn parse_ratified_numeric_profile(id: &str) -> Option<NumericProfile> {
    match id {
        EXACT_PROFILE_ID => Some(NumericProfile::ExactV1),
        KEN_BINARY64_PROFILE_ID => Some(NumericProfile::Binary64FiniteV1),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, GroupKey, Measure, NullsOrder,
        ProjectedField, SortDirection, SortKey,
    };
    use crate::sql::parse_sql_to_ir;
    use crate::typecheck::MeasureLaw;

    fn rank_catalog(grain: Vec<&str>) -> BTreeMap<String, RelationMeta> {
        let mut fields = BTreeMap::new();
        fields.insert(
            "repo".to_owned(),
            FieldMeta {
                field_id: "repo".to_owned(),
                quantity_kind: "RepoId".to_owned(),
                unit: "id".to_owned(),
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
                quantity_kind: "Count".to_owned(),
                unit: "count".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::Sum,
                additive_across: BTreeSet::from(["repo".to_owned()]),
            },
        );
        BTreeMap::from([(
            "repo_rank".to_owned(),
            RelationMeta {
                name: "repo_rank".to_owned(),
                grain: grain.into_iter().map(str::to_owned).collect(),
                fields,
            },
        )])
    }

    #[test]
    fn empty_catalog_grain_sort_limit_with_lineage_is_rejected() -> Result<(), String> {
        // Oracle: RFC 10 §3 & G-17 — an empty catalog grain does not uniquely identify rows
        // and must NOT be treated as a singleton key; Sort/Limit with Lineage must be rejected.
        let ir = parse_sql_to_ir("SELECT repo, views FROM repo_rank ORDER BY views DESC LIMIT 1")
            .map_err(|e| e.to_string())?;
        let catalog = rank_catalog(vec![]);

        let lineage_obs = [
            ObservationKind::Values,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ];
        assert!(
            check_total_order_for_lineage(&ir, &catalog, &lineage_obs).is_err(),
            "empty catalog grain under Sort/Limit with Lineage must be rejected"
        );

        let per_grain_obs = [
            ObservationKind::Values,
            ObservationKind::PerGrainExplanation,
        ];
        assert!(
            check_total_order_for_lineage(&ir, &catalog, &per_grain_obs).is_err(),
            "empty catalog grain under Sort/Limit with PerGrainExplanation must be rejected"
        );
        Ok(())
    }

    #[test]
    fn scalar_group_singleton_sort_limit_with_lineage_is_admitted() {
        // Oracle: G-17 — scalar GROUP BY () produces at most one row (UniqueKey::Singleton),
        // so Sort/Limit with Lineage remains deterministic even if the base relation has empty grain.
        let ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Limit {
                input: Box::new(QueryNode::Sort {
                    input: Box::new(QueryNode::Project {
                        input: Box::new(QueryNode::Group {
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: crate::ir::Layer::Silver,
                                    name: "repo_rank".to_owned(),
                                    schema_digest: None,
                                },
                            }),
                            keys: Vec::<GroupKey>::new(),
                            measures: vec![Measure {
                                alias: "total_views".to_owned(),
                                op: AggregateOp::Sum,
                                expr: Some(Expr::Field {
                                    field_id: "views".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                semantic_type: SemanticType::ExactInt,
                            }],
                        }),
                        fields: vec![ProjectedField {
                            alias: "total_views".to_owned(),
                            expr: Expr::AggregateRef {
                                alias: "total_views".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        }],
                    }),
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "total_views".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                }),
                count: 1,
            },
        };
        let obs = [
            ObservationKind::Values,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ];

        assert!(
            check_total_order_for_lineage(&ir, &rank_catalog(vec!["repo"]), &obs).is_ok(),
            "scalar GROUP BY () singleton under Sort/Limit must admit with non-empty grain"
        );
        assert!(
            check_total_order_for_lineage(&ir, &rank_catalog(vec![]), &obs).is_ok(),
            "scalar GROUP BY () singleton under Sort/Limit must admit even over empty-grain scan"
        );
    }

    #[test]
    fn non_empty_grain_preserved_admits_and_dropped_rejects() -> Result<(), String> {
        let catalog = rank_catalog(vec!["repo"]);
        let obs = [
            ObservationKind::Values,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ];

        let preserved =
            parse_sql_to_ir("SELECT repo, views FROM repo_rank ORDER BY views DESC LIMIT 1")
                .map_err(|e| e.to_string())?;
        assert!(check_total_order_for_lineage(&preserved, &catalog, &obs).is_ok());

        let dropped = parse_sql_to_ir("SELECT views FROM repo_rank ORDER BY views DESC LIMIT 1")
            .map_err(|e| e.to_string())?;
        assert!(check_total_order_for_lineage(&dropped, &catalog, &obs).is_err());
        Ok(())
    }

    #[test]
    fn sort_ambiguity_absorbed_by_group_admits_and_intervening_limit_rejects() {
        // Oracle: CR-5 — an order-independent Group absorbs intermediate Sort ambiguity when
        // no Limit sits between Sort and Group, while an intervening Limit can change group
        // membership and must still refuse lineage admission.
        let catalog = rank_catalog(vec!["repo"]);
        let obs = [ObservationKind::Values, ObservationKind::Lineage];

        let sort_node = QueryNode::Sort {
            input: Box::new(QueryNode::Project {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: crate::ir::Layer::Silver,
                        name: "repo_rank".to_owned(),
                        schema_digest: None,
                    },
                }),
                fields: vec![ProjectedField {
                    alias: "views".to_owned(),
                    expr: Expr::Field {
                        field_id: "views".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                }],
            }),
            keys: vec![SortKey {
                expr: Expr::Field {
                    field_id: "views".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
                direction: SortDirection::Desc,
                nulls: NullsOrder::Last,
            }],
        };

        let count_measure = vec![Measure {
            alias: "row_count".to_owned(),
            op: AggregateOp::Count,
            expr: None,
            semantic_type: SemanticType::ExactInt,
        }];

        let sort_then_group = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Group {
                input: Box::new(sort_node.clone()),
                keys: Vec::<GroupKey>::new(),
                measures: count_measure.clone(),
            },
        };
        assert!(
            check_total_order_for_lineage(&sort_then_group, &catalog, &obs).is_ok(),
            "Scan -> Project(views) -> Sort(views) -> Group(COUNT(*)) must admit lineage"
        );

        let sort_limit_group = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Group {
                input: Box::new(QueryNode::Limit {
                    input: Box::new(sort_node),
                    count: 1,
                }),
                keys: Vec::<GroupKey>::new(),
                measures: count_measure,
            },
        };
        assert!(
            check_total_order_for_lineage(&sort_limit_group, &catalog, &obs).is_err(),
            "Scan -> Project(views) -> Sort(views) -> Limit(1) -> Group(COUNT(*)) must refuse lineage"
        );
    }
}
