//! Checked coverage-backed execution dispatch adapter (`F07`: `EF08`, `EF10`).
//!
//! Enforces that protected execution consumes **only** a private
//! [`CheckedExecutionContext`] minted by [`ken_compiler::admit_checked_query`] or
//! [`ken_compiler::admit_checked_query_with_claims`], revalidating every bound
//! identity (query IR digest, subject fields, active cut, catalog pair, numeric &
//! execution profiles, trust snapshot & policy digests, validity horizon, audience
//! grant, authorized scopes, and cooperative cancellation) **before** any
//! [`CutProvider::scan`] is invoked.
//!
//! Legacy paths ([`crate::execute_linear`], [`crate::execute_query`],
//! [`crate::execute_with_budget`], [`crate::DerivationReceipt`]) remain unchanged
//! for original claims; protected requests cannot downgrade to them.

use std::sync::atomic::{AtomicUsize, Ordering};

use ken_canon::domain_digest_hex;
use ken_compiler::evidence::{ObservationKind, OperationKind, PlanStrategy};
use ken_compiler::trust::{PinnedCatalogPair, UtcTimestamp, WindowStatus};
use ken_compiler::{
    AccessDenialKind, AudienceGrant, CheckedAuthorization, CheckedExecutionContext,
    ConsumerDiagnostic, DiagnosticDisclosurePolicy, IrError, QueryIr, QueryNode, RelationRef,
    query_ir_digest_hex,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile,
    profile_digest_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::exec::{CheckedEvalError, CutProvider, ExecContext, ExecError, Row, eval_node_checked};
use crate::receipt::{
    DerivationReceipt, ExecutionMetadata, emit_derivation_receipt_parts, verify_derivation_receipt,
};

/// Wire version tag for canonical checked execution receipts (`F07`).
pub const CHECKED_EXECUTION_RECEIPT_VERSION: &str = "ken.checked-execution-receipt/v1";

/// Canonical digest domain for checked execution receipts (`F07`).
pub const CHECKED_EXECUTION_RECEIPT_DOMAIN: &str = "ken.checked-execution-receipt/v1";

/// Live looked-up contracts, active cut, authorization, and dispatch clock presented at the
/// execution boundary and revalidated against [`CheckedExecutionContext`] before any scan.
#[derive(Debug, Clone, Copy)]
pub struct CheckedDispatchContracts<'a> {
    /// Active history provider kind (e.g. `"parley-vous"`).
    pub provider_kind: &'a str,
    /// Active provider namespace / tenant scope.
    pub namespace: &'a str,
    /// Active provider native cut digest at dispatch time (catches stale admission tokens).
    pub active_cut_digest: &'a str,
    /// Active historical resolver version.
    pub resolver_version: &'a str,
    /// Active pinned base + companion catalog digest pair.
    pub catalog_pair: &'a PinnedCatalogPair,
    /// Active pinned `ken.trust-snapshot/v1` digest.
    pub trust_snapshot_digest: &'a str,
    /// Active admission policy digest.
    pub admission_policy_digest: &'a str,
    /// Live audience grant, scope binding, authorized relations, and disclosure policy.
    pub authorization: &'a CheckedAuthorization,
    /// Explicit injected UTC timestamp at dispatch time (zero ambient clock reads).
    pub dispatch_time: UtcTimestamp,
}

/// Complete checked execution dispatch request (`F07`).
#[derive(Debug, Clone)]
pub struct CheckedDispatchRequest<'a> {
    /// Private checked execution context minted exclusively by `ken_compiler::admit`.
    pub checked: &'a CheckedExecutionContext,
    /// Query IR to execute (re-digested and verified against `checked.query_ir_digest()`).
    pub ir: &'a QueryIr,
    /// Live contracts, active cut, authorization, and clock revalidated before any scan.
    pub contracts: &'a CheckedDispatchContracts<'a>,
    /// Execution authorization scopes and cooperative cancellation token.
    pub exec_ctx: &'a ExecContext,
    /// Enforced exact arithmetic and memory budget.
    pub budget: ExactBudget,
    /// Non-semantic invocation observability metadata (excluded from semantic digests).
    pub metadata: ExecutionMetadata,
}

impl<'a> CheckedDispatchRequest<'a> {
    /// Constructs a checked dispatch request using [`ExactBudget::default`].
    #[must_use]
    pub fn with_default_budget(
        checked: &'a CheckedExecutionContext,
        ir: &'a QueryIr,
        contracts: &'a CheckedDispatchContracts<'a>,
        exec_ctx: &'a ExecContext,
        metadata: ExecutionMetadata,
    ) -> Self {
        Self {
            checked,
            ir,
            contracts,
            exec_ctx,
            budget: ExactBudget::default(),
            metadata,
        }
    }
}

/// Typed errors returned by the checked execution dispatcher (`EF08`, `EF10`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CheckedExecError {
    /// Cooperative cancellation was requested before, during, or after execution.
    #[error("checked execution cancelled")]
    Cancelled,
    /// Query IR changed after admission (refused with zero scans).
    #[error("query plan digest mismatch: admitted {expected_ir_digest}, got {observed_ir_digest}")]
    PlanMismatch {
        /// Canonical IR digest bound at admission.
        expected_ir_digest: String,
        /// Canonical IR digest observed at dispatch.
        observed_ir_digest: String,
    },
    /// A semantic subject field (cut, provider, namespace, catalog, profile) disagreed at dispatch.
    #[error("subject mismatch on {field}: admitted {expected:?}, observed {observed:?}")]
    SubjectMismatch {
        /// Exact subject field that disagreed.
        field: &'static str,
        /// Value bound at admission.
        expected: String,
        /// Value observed at dispatch.
        observed: String,
    },
    /// Trust snapshot or admission policy contract rotated after admission.
    #[error("contract mismatch on {field}: admitted {expected:?}, observed {observed:?}")]
    ContractMismatch {
        /// Contract field that disagreed.
        field: &'static str,
        /// Value bound at admission.
        expected: String,
        /// Value observed at dispatch.
        observed: String,
    },
    /// Admission token validity window was not active at `dispatch_time`.
    #[error(
        "stale admission token at {dispatch_time}: valid window is [{valid_from}, {valid_until})"
    )]
    StaleAdmissionToken {
        /// Dispatch timestamp observed.
        dispatch_time: String,
        /// Effective inclusive start of token validity.
        valid_from: String,
        /// Effective exclusive end of token validity.
        valid_until: String,
    },
    /// Audience grant, scope binding, observation entitlement, or `ExecContext` scope denied access.
    #[error("access denied ({reason:?}): {detail}")]
    AccessDenied {
        /// Structured denial classification.
        reason: AccessDenialKind,
        /// Diagnostic detail.
        detail: String,
    },
    /// Runtime provider call diverged from the admitted cut, relation, or scan multiplicity invariant.
    #[error("runtime boundary divergence: {detail}")]
    RuntimeDivergence {
        /// Diagnostic detail.
        detail: String,
    },
    /// Query IR failed structural validation or canonical digesting at dispatch.
    #[error("invalid query IR at dispatch: {0}")]
    InvalidIr(#[from] IrError),
    /// Underlying execution failed (budget exhaustion, unavailable history, receipt mismatch, etc.).
    #[error("execution error: {0}")]
    Exec(#[from] ExecError),
}

impl CheckedExecError {
    /// Returns the stable machine-readable error code for this refusal or failure.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::PlanMismatch { .. } => "PLAN_MISMATCH",
            Self::SubjectMismatch { .. } => "SUBJECT_MISMATCH",
            Self::ContractMismatch { .. } => "CONTRACT_MISMATCH",
            Self::StaleAdmissionToken { .. } => "STALE_ADMISSION_TOKEN",
            Self::AccessDenied { .. } => "ACCESS_DENIED",
            Self::RuntimeDivergence { .. } => "RUNTIME_DIVERGENCE",
            Self::InvalidIr(_) => "INVALID_IR",
            Self::Exec(_) => "EXEC_ERROR",
        }
    }

    /// Formats a consumer-facing diagnostic respecting `policy` (`EF10`).
    #[must_use]
    pub fn consumer_diagnostic(&self, policy: DiagnosticDisclosurePolicy) -> ConsumerDiagnostic {
        match policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => {
                ConsumerDiagnostic::redacted_unavailable()
            }
            DiagnosticDisclosurePolicy::FullInternal => {
                ConsumerDiagnostic::internal(self.error_code(), self.to_string())
            }
        }
    }
}

/// Canonical checked execution receipt binding the derivation receipt to the admitted
/// coverage decision, witnesses, contracts, audience, and provider scan count (`F07`).
///
/// Separate from legacy [`DerivationReceipt`]; legacy receipt wire format and digests are unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckedExecutionReceipt {
    /// Checked receipt wire version (`ken.checked-execution-receipt/v1`).
    pub version: String,
    /// Canonical SHA-256 hex digest over all semantic checked receipt fields (excluding `metadata`).
    pub checked_receipt_digest: String,
    /// Embedded verified canonical derivation receipt (legacy-compatible).
    pub derivation_receipt: DerivationReceipt,
    /// Canonical `ken.checked-execution-context/v1` binding digest from admission.
    pub context_binding_digest: String,
    /// Bound `ken.evidence-footprint/v1` digest.
    pub footprint_digest: String,
    /// Bound `ken.coverage-manifest/v1` digest.
    pub manifest_digest: String,
    /// Bound `ken.coverage-decision/v1` digest.
    pub decision_digest: String,
    /// Selected plan alternative identifier from the established decision.
    pub selected_alternative_id: String,
    /// Canonical sorted accepted witness digests.
    pub accepted_witness_digests: Vec<String>,
    /// Canonical sorted selected supplier segment IDs.
    pub selected_segment_ids: Vec<String>,
    /// Bound `ken.trust-snapshot/v1` digest.
    pub trust_snapshot_digest: String,
    /// Bound admission policy digest.
    pub admission_policy_digest: String,
    /// Entitled audience bound at admission and revalidated at dispatch.
    pub audience: String,
    /// Canonical `ken.evidence-scope/v1` digest.
    pub scope_digest: String,
    /// Canonical ordered requested observations.
    pub requested_observations: Vec<ObservationKind>,
    /// Explicit UTC timestamp when admission succeeded.
    pub admitted_at: UtcTimestamp,
    /// Explicit UTC timestamp when dispatch succeeded.
    pub dispatched_at: UtcTimestamp,
    /// Verified number of provider scans performed (must equal 1 for v1 single-relation plans).
    pub provider_scan_count: usize,
}

/// Verified complete result returned exclusively when checked execution succeeds end-to-end.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct CheckedExecutionResult {
    /// Deterministic output rows with merged lineage references.
    pub rows: Vec<Row>,
    /// Canonical verified checked execution receipt.
    pub receipt: CheckedExecutionReceipt,
}

/// Revalidates every identity, contract, authorization grant, scope, validity horizon, and
/// cancellation token on `request` **before** touching `provider`, executes the admitted query
/// under `request.budget`, and emits a verified [`CheckedExecutionResult`] (`F07`: `EF08`, `EF10`).
///
/// Any refusal, cancellation, budget exhaustion, or runtime divergence produces an error
/// with zero complete result and zero receipt.
///
/// # Errors
///
/// Returns [`CheckedExecError`] on any validation mismatch, access denial, cancellation,
/// budget exhaustion, or provider/runtime failure.
pub fn execute_checked(
    request: &CheckedDispatchRequest<'_>,
    provider: &dyn CutProvider,
) -> Result<CheckedExecutionResult, CheckedExecError> {
    revalidate_common_before_scan(
        request.checked,
        request.ir,
        request.contracts,
        request.exec_ctx,
    )?;

    if request.checked.selected_strategy() == PlanStrategy::SufficientStatistics {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: "PlanStrategy::SufficientStatistics must be dispatched via execute_checked_sufficient_stats, not raw row scan".to_owned(),
        });
    }

    let guarded = CheckedBoundaryProvider {
        inner: provider,
        expected_cut_digest: &request.checked.subject().native_cut_digest,
        expected_relation: request.checked.scanned_relation(),
        scans: AtomicUsize::new(0),
    };

    let check_lineage_ties = request.checked.requested_observations().iter().any(|o| {
        matches!(
            o,
            ObservationKind::Lineage | ObservationKind::PerGrainExplanation
        )
    });
    let mut tracker = ExactTracker::new(request.budget);
    let rows = match eval_node_checked(
        &request.ir.root,
        &request.checked.subject().native_cut_digest,
        &request.ir.numeric_profile,
        &guarded,
        request.exec_ctx,
        &mut tracker,
        check_lineage_ties,
    ) {
        Ok(rows) => rows,
        Err(CheckedEvalError::Exec(ExecError::Cancelled)) => {
            return Err(CheckedExecError::Cancelled);
        }
        Err(CheckedEvalError::Exec(other)) => return Err(CheckedExecError::Exec(other)),
        Err(CheckedEvalError::AmbiguousLineageTie { detail }) => {
            return Err(CheckedExecError::RuntimeDivergence { detail });
        }
    };

    if request.exec_ctx.is_cancelled() {
        return Err(CheckedExecError::Cancelled);
    }

    let scan_count = guarded.scan_count();
    if scan_count != 1 {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!("expected exactly 1 provider scan for v1 plan, observed {scan_count}"),
        });
    }

    let receipt = build_checked_receipt(request, &rows, scan_count)?;
    verify_checked_execution_receipt(&receipt, &rows)?;
    Ok(CheckedExecutionResult { rows, receipt })
}

/// Independently verifies a [`CheckedExecutionReceipt`] against `rows`, checking the
/// version, embedded [`DerivationReceipt`], structural invariants (exact v1 scan count,
/// non-empty bindings, valid lowercase 64-hex SHA-256 digests), and the canonical
/// `ken.checked-execution-receipt/v1` digest.
///
/// # Errors
///
/// Returns [`CheckedExecError::Exec`] with [`ExecError::ReceiptMismatch`] if the version,
/// embedded derivation receipt, structural invariants, or checked receipt digest fails
/// verification.
pub fn verify_checked_execution_receipt(
    receipt: &CheckedExecutionReceipt,
    rows: &[Row],
) -> Result<(), CheckedExecError> {
    if receipt.version != CHECKED_EXECUTION_RECEIPT_VERSION {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "unsupported checked receipt version {:?}; expected {:?}",
                receipt.version, CHECKED_EXECUTION_RECEIPT_VERSION
            ),
        }));
    }
    validate_checked_receipt_structure(receipt)?;
    verify_derivation_receipt(&receipt.derivation_receipt, rows)?;
    let expected_digest = compute_checked_receipt_digest(receipt)?;
    if receipt.checked_receipt_digest != expected_digest {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "checked receipt digest does not match semantic bindings".to_owned(),
        }));
    }
    Ok(())
}

fn validate_checked_receipt_structure(
    receipt: &CheckedExecutionReceipt,
) -> Result<(), CheckedExecError> {
    if receipt.provider_scan_count != 1 {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "checked execution receipt must record exactly 1 verified provider scan for v1 plans, found {}",
                receipt.provider_scan_count
            ),
        }));
    }
    validate_derivation_receipt_for_checked(&receipt.derivation_receipt)?;
    if receipt.accepted_witness_digests.is_empty() {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "checked execution receipt acceptedWitnessDigests must not be empty".to_owned(),
        }));
    }
    if receipt.selected_segment_ids.is_empty() {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "checked execution receipt selectedSegmentIds must be non-empty".to_owned(),
        }));
    }
    if receipt.requested_observations.is_empty() {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "checked execution receipt requestedObservations must not be empty".to_owned(),
        }));
    }
    validate_non_blank_no_nul(&receipt.selected_alternative_id, "selectedAlternativeId")?;
    validate_non_blank_no_nul(&receipt.audience, "audience")?;

    validate_sha256_hex(&receipt.context_binding_digest, "contextBindingDigest")?;
    validate_sha256_hex(&receipt.footprint_digest, "footprintDigest")?;
    validate_sha256_hex(&receipt.manifest_digest, "manifestDigest")?;
    validate_sha256_hex(&receipt.decision_digest, "decisionDigest")?;
    validate_sha256_hex(&receipt.trust_snapshot_digest, "trustSnapshotDigest")?;
    validate_sha256_hex(&receipt.admission_policy_digest, "admissionPolicyDigest")?;
    validate_sha256_hex(&receipt.scope_digest, "scopeDigest")?;

    for (idx, digest) in receipt.accepted_witness_digests.iter().enumerate() {
        validate_sha256_hex(digest, &format!("acceptedWitnessDigests[{idx}]"))?;
    }
    validate_strictly_sorted_unique(&receipt.accepted_witness_digests, "acceptedWitnessDigests")?;

    for (idx, segment_id) in receipt.selected_segment_ids.iter().enumerate() {
        validate_non_blank_no_nul(segment_id, &format!("selectedSegmentIds[{idx}]"))?;
    }
    validate_strictly_sorted_unique(&receipt.selected_segment_ids, "selectedSegmentIds")?;

    if receipt
        .requested_observations
        .windows(2)
        .any(|pair| pair[0].as_wire_str() >= pair[1].as_wire_str())
    {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason:
                "checked execution receipt requestedObservations must be strictly sorted and unique"
                    .to_owned(),
        }));
    }

    Ok(())
}

fn validate_derivation_receipt_for_checked(dr: &DerivationReceipt) -> Result<(), CheckedExecError> {
    validate_sha256_hex(&dr.query_ir_digest, "derivationReceipt.queryIrDigest")?;
    validate_sha256_hex(&dr.cut_digest, "derivationReceipt.cutDigest")?;
    validate_sha256_hex(&dr.catalog_digest, "derivationReceipt.catalogDigest")?;
    validate_sha256_hex(
        &dr.numeric_profile_digest,
        "derivationReceipt.numericProfileDigest",
    )?;

    let profile = parse_numeric_profile(&dr.numeric_profile_id).map_err(|_| {
        CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "checked execution receipt derivationReceipt.numericProfileId {:?} is not a ratified profile",
                dr.numeric_profile_id
            ),
        })
    })?;
    let expected_numeric_digest = profile_digest_hex(profile).map_err(ExecError::from)?;
    if dr.numeric_profile_digest != expected_numeric_digest {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "checked execution receipt derivationReceipt.numericProfileDigest does not match numericProfileId".to_owned(),
        }));
    }

    validate_non_blank_no_nul(&dr.execution_profile, "derivationReceipt.executionProfile")?;
    if dr.authorized_scope.is_empty() {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "checked execution receipt derivationReceipt.authorizedScope must not be empty"
                .to_owned(),
        }));
    }
    for (idx, scope) in dr.authorized_scope.iter().enumerate() {
        validate_non_blank_no_nul(scope, &format!("derivationReceipt.authorizedScope[{idx}]"))?;
    }
    validate_strictly_sorted_unique(&dr.authorized_scope, "derivationReceipt.authorizedScope")?;

    Ok(())
}

fn validate_non_blank_no_nul(value: &str, field: &str) -> Result<(), CheckedExecError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "checked execution receipt field {field} must be non-blank and NUL-free"
            ),
        }));
    }
    Ok(())
}

fn validate_strictly_sorted_unique(values: &[String], field: &str) -> Result<(), CheckedExecError> {
    if values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "checked execution receipt field {field} must be strictly sorted and unique"
            ),
        }));
    }
    Ok(())
}

fn validate_sha256_hex(value: &str, field: &str) -> Result<(), CheckedExecError> {
    let valid = value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "checked execution receipt field {field} must be a lowercase 64-hex SHA-256 digest"
            ),
        }));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pre-scan boundary revalidation & guarded provider
// ---------------------------------------------------------------------------

pub(crate) fn revalidate_common_before_scan(
    checked: &CheckedExecutionContext,
    ir: &QueryIr,
    contracts: &CheckedDispatchContracts<'_>,
    exec_ctx: &ExecContext,
) -> Result<(), CheckedExecError> {
    if exec_ctx.is_cancelled() {
        return Err(CheckedExecError::Cancelled);
    }

    if checked.operation() != OperationKind::Query {
        return Err(CheckedExecError::ContractMismatch {
            field: "operation",
            expected: format!("{:?}", OperationKind::Query),
            observed: format!("{:?}", checked.operation()),
        });
    }

    revalidate_authorization_and_scopes(checked, contracts, exec_ctx)?;
    revalidate_validity_window(checked, contracts)?;
    revalidate_contracts_and_subject(checked, ir, contracts)?;
    revalidate_query_plan(checked, ir)?;

    if exec_ctx.is_cancelled() {
        return Err(CheckedExecError::Cancelled);
    }
    Ok(())
}

fn revalidate_authorization_and_scopes(
    checked: &CheckedExecutionContext,
    contracts: &CheckedDispatchContracts<'_>,
    exec_ctx: &ExecContext,
) -> Result<(), CheckedExecError> {
    let auth = contracts.authorization;

    if auth.grant != AudienceGrant::Entitled {
        return Err(CheckedExecError::AccessDenied {
            reason: AccessDenialKind::AudienceNotEntitled,
            detail: format!("audience {:?} is not entitled at dispatch", auth.audience),
        });
    }

    if auth.audience != checked.audience() || auth.population_scope != checked.population_scope() {
        return Err(CheckedExecError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: "dispatch audience or population scope disagreed with admitted context"
                .to_owned(),
        });
    }

    if auth.disclosure_policy != checked.disclosure_policy() {
        return Err(CheckedExecError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: format!(
                "dispatch disclosurePolicy {:?} disagreed with admitted {:?}",
                auth.disclosure_policy,
                checked.disclosure_policy()
            ),
        });
    }

    let binding = auth
        .scope_binding()
        .map_err(|err| CheckedExecError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: err.to_string(),
        })?;
    if binding.scope_digest() != checked.subject().scope_digest {
        return Err(CheckedExecError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: "dispatch scope digest disagreed with admitted subject.scopeDigest".to_owned(),
        });
    }

    for obs in checked.requested_observations() {
        if !auth.permitted_observations.contains(obs) {
            return Err(CheckedExecError::AccessDenied {
                reason: AccessDenialKind::ObservationNotPermitted,
                detail: format!("observation {obs:?} is no longer permitted at dispatch"),
            });
        }
    }

    if auth.authorized_relations != *checked.authorized_relations() {
        return Err(CheckedExecError::AccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: "authorization relation allowlist changed after admission".to_owned(),
        });
    }

    if exec_ctx.authorized_scopes != *checked.authorized_relations() {
        return Err(CheckedExecError::AccessDenied {
            reason: AccessDenialKind::ExecScopeMismatch,
            detail: "ExecContext authorized scopes disagreed with admitted authorized relations"
                .to_owned(),
        });
    }

    if !exec_ctx
        .authorized_scopes
        .contains(&checked.scanned_relation().name)
    {
        return Err(CheckedExecError::AccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: format!(
                "ExecContext lacks scope for relation {:?}",
                checked.scanned_relation().name
            ),
        });
    }

    Ok(())
}

fn revalidate_validity_window(
    checked: &CheckedExecutionContext,
    contracts: &CheckedDispatchContracts<'_>,
) -> Result<(), CheckedExecError> {
    let window = checked.validity_window();
    if window.status_at(contracts.dispatch_time) != WindowStatus::Active {
        return Err(CheckedExecError::StaleAdmissionToken {
            dispatch_time: contracts.dispatch_time.to_canonical_string(),
            valid_from: window.valid_from().to_canonical_string(),
            valid_until: window.valid_until().to_canonical_string(),
        });
    }
    Ok(())
}

fn revalidate_contracts_and_subject(
    checked: &CheckedExecutionContext,
    ir: &QueryIr,
    contracts: &CheckedDispatchContracts<'_>,
) -> Result<(), CheckedExecError> {
    let subject = checked.subject();

    if contracts.trust_snapshot_digest != checked.trust_snapshot_digest() {
        return Err(CheckedExecError::ContractMismatch {
            field: "trustSnapshotDigest",
            expected: checked.trust_snapshot_digest().to_owned(),
            observed: contracts.trust_snapshot_digest.to_owned(),
        });
    }
    if contracts.admission_policy_digest != checked.admission_policy_digest() {
        return Err(CheckedExecError::ContractMismatch {
            field: "admissionPolicyDigest",
            expected: checked.admission_policy_digest().to_owned(),
            observed: contracts.admission_policy_digest.to_owned(),
        });
    }

    check_subject_field(
        "providerKind",
        &subject.provider_kind,
        contracts.provider_kind,
    )?;
    check_subject_field("namespace", &subject.namespace, contracts.namespace)?;
    check_subject_field(
        "nativeCutDigest",
        &subject.native_cut_digest,
        contracts.active_cut_digest,
    )?;
    check_subject_field(
        "resolverVersion",
        &subject.resolver_version,
        contracts.resolver_version,
    )?;
    check_subject_field(
        "catalogDigest",
        &subject.catalog_digest,
        contracts.catalog_pair.base_catalog_digest(),
    )?;
    let admitted_companion = subject.evidence_catalog_digest.as_deref().unwrap_or("");
    check_subject_field(
        "evidenceCatalogDigest",
        admitted_companion,
        contracts.catalog_pair.evidence_catalog_digest(),
    )?;

    check_subject_field(
        "numericProfileId",
        &subject.numeric_profile_id,
        &ir.numeric_profile,
    )?;
    check_subject_field(
        "executionProfile",
        &subject.execution_profile,
        &ir.execution_profile,
    )?;

    let profile = parse_numeric_profile(&ir.numeric_profile)?;
    let computed_numeric_digest = profile_digest_hex(profile).map_err(ExecError::from)?;
    check_subject_field(
        "numericProfileDigest",
        &subject.numeric_profile_digest,
        &computed_numeric_digest,
    )?;

    Ok(())
}

fn check_subject_field(
    field: &'static str,
    expected: &str,
    observed: &str,
) -> Result<(), CheckedExecError> {
    if expected != observed {
        return Err(CheckedExecError::SubjectMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}

fn revalidate_query_plan(
    checked: &CheckedExecutionContext,
    ir: &QueryIr,
) -> Result<(), CheckedExecError> {
    let observed_ir_digest = query_ir_digest_hex(ir)?;
    if observed_ir_digest != checked.query_ir_digest() {
        return Err(CheckedExecError::PlanMismatch {
            expected_ir_digest: checked.query_ir_digest().to_owned(),
            observed_ir_digest,
        });
    }
    let observed_relation = extract_scan_relation(&ir.root);
    if observed_relation != checked.scanned_relation() {
        return Err(CheckedExecError::PlanMismatch {
            expected_ir_digest: checked.query_ir_digest().to_owned(),
            observed_ir_digest,
        });
    }
    Ok(())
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

fn parse_numeric_profile(id: &str) -> Result<NumericProfile, CheckedExecError> {
    match id {
        EXACT_PROFILE_ID => Ok(NumericProfile::ExactV1),
        KEN_BINARY64_PROFILE_ID => Ok(NumericProfile::Binary64FiniteV1),
        other => Err(CheckedExecError::Exec(
            ExecError::UnsupportedNumericProfile {
                found: other.to_owned(),
            },
        )),
    }
}

struct CheckedBoundaryProvider<'a> {
    inner: &'a dyn CutProvider,
    expected_cut_digest: &'a str,
    expected_relation: &'a RelationRef,
    scans: AtomicUsize,
}

impl CheckedBoundaryProvider<'_> {
    fn scan_count(&self) -> usize {
        self.scans.load(Ordering::SeqCst)
    }
}

impl CutProvider for CheckedBoundaryProvider<'_> {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        ctx.check_cancelled()?;
        ctx.require_scope(&relation.name)?;
        if cut_digest != self.expected_cut_digest {
            return Err(ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            });
        }
        if relation != self.expected_relation {
            return Err(ExecError::ScopeDenied {
                relation: relation.name.clone(),
            });
        }
        let prior = self.scans.fetch_add(1, Ordering::SeqCst);
        if prior >= 1 {
            return Err(ExecError::TypeMismatch {
                detail: "checked boundary refused duplicate provider scan on v1 plan".to_owned(),
            });
        }
        self.inner.scan(relation, cut_digest, ctx)
    }
}

fn build_checked_receipt(
    request: &CheckedDispatchRequest<'_>,
    rows: &[Row],
    provider_scan_count: usize,
) -> Result<CheckedExecutionReceipt, CheckedExecError> {
    let checked = request.checked;
    let derivation_receipt = emit_derivation_receipt_parts(
        checked.query_ir_digest(),
        &checked.subject().native_cut_digest,
        &checked.subject().catalog_digest,
        request.ir,
        request.exec_ctx,
        rows,
        request.metadata.clone(),
    )?;

    let mut receipt = CheckedExecutionReceipt {
        version: CHECKED_EXECUTION_RECEIPT_VERSION.to_owned(),
        checked_receipt_digest: String::new(),
        derivation_receipt,
        context_binding_digest: checked.binding_digest().to_owned(),
        footprint_digest: checked.footprint_digest().to_owned(),
        manifest_digest: checked.manifest_digest().to_owned(),
        decision_digest: checked.decision_digest().to_owned(),
        selected_alternative_id: checked.selected_alternative_id().to_owned(),
        accepted_witness_digests: checked.accepted_witness_digests().to_vec(),
        selected_segment_ids: checked.selected_segment_ids().to_vec(),
        trust_snapshot_digest: checked.trust_snapshot_digest().to_owned(),
        admission_policy_digest: checked.admission_policy_digest().to_owned(),
        audience: checked.audience().to_owned(),
        scope_digest: checked.subject().scope_digest.clone(),
        requested_observations: checked.requested_observations().to_vec(),
        admitted_at: checked.admitted_at(),
        dispatched_at: request.contracts.dispatch_time,
        provider_scan_count,
    };
    receipt.checked_receipt_digest = compute_checked_receipt_digest(&receipt)?;
    Ok(receipt)
}

fn compute_checked_receipt_digest(
    receipt: &CheckedExecutionReceipt,
) -> Result<String, CheckedExecError> {
    let payload = json!({
        "acceptedWitnessDigests": receipt.accepted_witness_digests,
        "admissionPolicyDigest": receipt.admission_policy_digest,
        "admittedAt": receipt.admitted_at.to_canonical_string(),
        "audience": receipt.audience,
        "contextBindingDigest": receipt.context_binding_digest,
        "decisionDigest": receipt.decision_digest,
        "derivationDigest": receipt.derivation_receipt.derivation_digest,
        "dispatchedAt": receipt.dispatched_at.to_canonical_string(),
        "footprintDigest": receipt.footprint_digest,
        "manifestDigest": receipt.manifest_digest,
        "providerScanCount": receipt.provider_scan_count,
        "requestedObservations": receipt.requested_observations,
        "resultDigest": receipt.derivation_receipt.result_digest,
        "scopeDigest": receipt.scope_digest,
        "selectedAlternativeId": receipt.selected_alternative_id,
        "selectedSegmentIds": receipt.selected_segment_ids,
        "trustSnapshotDigest": receipt.trust_snapshot_digest,
        "version": receipt.version,
    });
    Ok(domain_digest_hex(CHECKED_EXECUTION_RECEIPT_DOMAIN, &payload).map_err(ExecError::from)?)
}
