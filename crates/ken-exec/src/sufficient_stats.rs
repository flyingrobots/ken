//! Cut-bound sufficient-statistics cohort store and checked values-only executor (`F09`: `EF05`).
//!
//! Enforces that values-only exact sufficient-statistics execution consumes **only** a
//! private [`CheckedExecutionContext`] whose admitted strategy is
//! [`PlanStrategy::SufficientStatistics`] and carries an approved
//! [`SufficientStatsRewritePlan`], revalidating every contract, cut, audience grant,
//! scope, horizon, cancellation flag, cohort content digest, cohort domain, disjointness
//! assertion, unit/currency, and exact denominator before combining exact sums and counts.
//!
//! Emits a dedicated [`CheckedSufficientStatsReceipt`] (`ken.checked-sufficient-stats-receipt/v1`)
//! carrying `values_only_claim = true` and a canonical `ken.observed-values/v1` commitment,
//! never advertising values-only cohort equality as an identical raw source `DerivationReceipt`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_canon::domain_digest_hex;
use ken_compiler::evidence::{
    CanonicalValue, CompletenessKind, EvidenceLimits, EvidenceSubject, ObservationKind,
    ObservedValues, PlanStrategy, canonical_observed_values_json, observed_values_digest_hex,
    validate_observed_values,
};
use ken_compiler::sufficient_stats::{
    CohortDisjointness, CohortGroupStats, CohortMeasureStat, DEFAULT_MAX_COHORT_GROUPS,
    DEFAULT_MAX_COHORTS, ExactPartialSum, SUFFICIENT_STATS_COHORT_DOMAIN,
    SUFFICIENT_STATS_REWRITE_RULE_ID, SufficientStatsCohort, SufficientStatsError,
    SufficientStatsMeasureKind, SufficientStatsRewritePlan,
    canonical_sufficient_stats_cohort_digest_hex, is_values_only_observation,
};
use ken_compiler::trust::UtcTimestamp;
use ken_compiler::{CheckedExecutionContext, QueryIr, SemanticType, VerifiedSegmentBinding};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactTracker, NumericProfile,
    profile_digest_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::checked::{CheckedDispatchContracts, CheckedExecError, revalidate_common_before_scan};
use crate::exec::{ExecContext, ExecError, Row, Value, eval_post_group_node, value_debug_key};
use crate::observed_values::build_observed_values;
use crate::receipt::{ExecutionMetadata, canonical_result_digest_hex};

/// Wire version tag for checked sufficient-statistics execution receipts (`F09`).
pub const CHECKED_SUFFICIENT_STATS_RECEIPT_VERSION: &str =
    "ken.checked-sufficient-stats-receipt/v1";

/// Canonical digest domain for checked sufficient-statistics execution receipts (`F09`).
pub const CHECKED_SUFFICIENT_STATS_RECEIPT_DOMAIN: &str = "ken.checked-sufficient-stats-receipt/v1";

/// Explicit resource budgets enforced during sufficient-statistics execution (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SufficientStatsExecBudget {
    /// Underlying exact arbitrary-precision arithmetic budget.
    pub exact: ExactBudget,
    /// Maximum disjoint cohorts permitted in one execution.
    pub max_cohorts: usize,
    /// Maximum distinct groups retained across all cohorts before refusing.
    pub max_cohort_groups: usize,
}

impl Default for SufficientStatsExecBudget {
    fn default() -> Self {
        Self {
            exact: ExactBudget::default(),
            max_cohorts: DEFAULT_MAX_COHORTS,
            max_cohort_groups: DEFAULT_MAX_COHORT_GROUPS,
        }
    }
}

/// Outcome returned by a cut-bound [`SufficientStatsProvider`] for one cohort segment.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum CohortFetchResult {
    /// Verified cohort payload matching the requested cut and expected content digest.
    Cohort(SufficientStatsCohort),
    /// Cohort bytes are unavailable offline.
    Unavailable {
        /// Diagnostic detail.
        detail: String,
    },
    /// Provider is bound to a different `(provider_kind, namespace, native_cut_digest)`.
    CutMismatch {
        /// Expected cut digest from the admitted request.
        expected_cut_digest: String,
        /// Cut digest bound by the provider.
        bound_cut_digest: String,
    },
    /// Stored cohort content digest disagreed with the admitted witness/manifest digest.
    DigestMismatch {
        /// Expected content digest from the admitted segment binding.
        expected_digest: String,
        /// Observed digest in the store.
        observed_digest: String,
    },
}

/// Cut-bound port supplying content-addressed [`SufficientStatsCohort`] payloads (`F09`).
pub trait SufficientStatsProvider {
    /// Fetches the cohort bound to `(subject, segment_id, expected_content_digest)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] on cooperative cancellation or denied relation scope.
    fn fetch_cohort(
        &self,
        subject: &EvidenceSubject,
        segment_id: &str,
        expected_content_digest: &str,
        ctx: &ExecContext,
    ) -> Result<CohortFetchResult, ExecError>;
}

#[derive(Debug, Clone)]
struct StoredCohort {
    content_digest: String,
    cohort: SufficientStatsCohort,
}

/// Deterministic cut-bound in-memory [`SufficientStatsProvider`] verifying cut identity and
/// canonical `ken.sufficient-stats-cohort/v1` content digests before returning cohorts.
#[derive(Debug, Clone)]
pub struct CutBoundSufficientStatsStore {
    provider_kind: String,
    namespace: String,
    native_cut_digest: String,
    cohorts: BTreeMap<String, StoredCohort>,
}

impl CutBoundSufficientStatsStore {
    /// Creates a new cohort store permanently bound to `(provider_kind, namespace, native_cut_digest)`.
    ///
    /// # Errors
    ///
    /// Returns [`SufficientStatsError`] if any identifier is empty or `native_cut_digest` is invalid.
    pub fn new(
        provider_kind: impl Into<String>,
        namespace: impl Into<String>,
        native_cut_digest: impl Into<String>,
    ) -> Result<Self, SufficientStatsError> {
        let provider_kind = provider_kind.into();
        let namespace = namespace.into();
        let native_cut_digest = native_cut_digest.into();
        if provider_kind.trim().is_empty() || namespace.trim().is_empty() {
            return Err(SufficientStatsError::InvalidCohort {
                segment_id: "<store>".to_owned(),
                reason: "provider_kind and namespace must not be empty".to_owned(),
            });
        }
        let valid_cut = native_cut_digest.len() == 64
            && native_cut_digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_cut {
            return Err(SufficientStatsError::InvalidCohort {
                segment_id: "<store>".to_owned(),
                reason: "native_cut_digest must be lowercase 64-hex".to_owned(),
            });
        }
        Ok(Self {
            provider_kind,
            namespace,
            native_cut_digest,
            cohorts: BTreeMap::new(),
        })
    }

    /// Registers `cohort`, returning its canonical `(content_digest, byte_length)`.
    ///
    /// # Errors
    ///
    /// Returns [`SufficientStatsError`] if `cohort` fails structural validation or its
    /// `segment_id` was already registered.
    pub fn register_cohort(
        &mut self,
        cohort: SufficientStatsCohort,
    ) -> Result<(String, u64), SufficientStatsError> {
        if self.cohorts.contains_key(&cohort.segment_id) {
            return Err(SufficientStatsError::InvalidCohort {
                segment_id: cohort.segment_id,
                reason: "duplicate cohort registration for segment_id".to_owned(),
            });
        }
        let (content_digest, byte_length) = canonical_sufficient_stats_cohort_digest_hex(&cohort)?;
        let seg_id = cohort.segment_id.clone();
        self.cohorts.insert(
            seg_id,
            StoredCohort {
                content_digest: content_digest.clone(),
                cohort,
            },
        );
        Ok((content_digest, byte_length))
    }
}

impl SufficientStatsProvider for CutBoundSufficientStatsStore {
    fn fetch_cohort(
        &self,
        subject: &EvidenceSubject,
        segment_id: &str,
        expected_content_digest: &str,
        ctx: &ExecContext,
    ) -> Result<CohortFetchResult, ExecError> {
        ctx.check_cancelled()?;
        if subject.provider_kind != self.provider_kind
            || subject.namespace != self.namespace
            || subject.native_cut_digest != self.native_cut_digest
        {
            return Ok(CohortFetchResult::CutMismatch {
                expected_cut_digest: subject.native_cut_digest.clone(),
                bound_cut_digest: self.native_cut_digest.clone(),
            });
        }
        let Some(stored) = self.cohorts.get(segment_id) else {
            return Ok(CohortFetchResult::Unavailable {
                detail: format!("cohort segment {segment_id:?} is not loaded in store"),
            });
        };
        if stored.content_digest != expected_content_digest {
            return Ok(CohortFetchResult::DigestMismatch {
                expected_digest: expected_content_digest.to_owned(),
                observed_digest: stored.content_digest.clone(),
            });
        }
        Ok(CohortFetchResult::Cohort(stored.cohort.clone()))
    }
}

/// Counting spy wrapper around any [`SufficientStatsProvider`] proving zero reads on refusal
/// and exact cohort-read counts on admission (`EF05`, `EF08`).
pub struct SufficientStatsSpyProvider<'a, P: SufficientStatsProvider> {
    inner: &'a P,
    fetches: AtomicUsize,
}

impl<'a, P: SufficientStatsProvider> SufficientStatsSpyProvider<'a, P> {
    /// Wraps `inner` with an atomic cohort fetch counter initialized to zero.
    #[must_use]
    pub const fn new(inner: &'a P) -> Self {
        Self {
            inner,
            fetches: AtomicUsize::new(0),
        }
    }

    /// Returns the total number of `fetch_cohort` calls observed.
    #[must_use]
    pub fn fetch_count(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

impl<P: SufficientStatsProvider> SufficientStatsProvider for SufficientStatsSpyProvider<'_, P> {
    fn fetch_cohort(
        &self,
        subject: &EvidenceSubject,
        segment_id: &str,
        expected_content_digest: &str,
        ctx: &ExecContext,
    ) -> Result<CohortFetchResult, ExecError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        self.inner
            .fetch_cohort(subject, segment_id, expected_content_digest, ctx)
    }
}

/// Complete checked dispatch request for an admitted `PlanStrategy::SufficientStatistics` plan.
#[derive(Debug, Clone)]
pub struct CheckedSufficientStatsDispatchRequest<'a> {
    /// Private checked execution context minted by `ken_compiler::admit_checked_query_with_rewrite`.
    pub checked: &'a CheckedExecutionContext,
    /// Query IR to execute (re-digested and verified against `checked.query_ir_digest()`).
    pub ir: &'a QueryIr,
    /// Live contracts, active cut, authorization, and clock revalidated before any cohort read.
    pub contracts: &'a CheckedDispatchContracts<'a>,
    /// Execution authorization scopes and cooperative cancellation token.
    pub exec_ctx: &'a ExecContext,
    /// Enforced exact arithmetic, cohort-count, and group-count budgets.
    pub budget: SufficientStatsExecBudget,
    /// Non-semantic invocation metadata (excluded from semantic digests).
    pub metadata: ExecutionMetadata,
}

/// Canonical checked receipt emitted for a values-only exact sufficient-statistics execution (`F09`).
///
/// Explicitly carries `values_only_claim = true` and binds `observed_values_digest`
/// (`ken.observed-values/v1`) separately from `cohort_result_digest` (`ken.derivation-result/v1`)
/// so values-only cohort reconstruction is never misrepresented as an identical raw source receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckedSufficientStatsReceipt {
    /// Checked receipt wire version (`ken.checked-sufficient-stats-receipt/v1`).
    pub version: String,
    /// Canonical SHA-256 hex digest over all semantic receipt fields.
    pub receipt_digest: String,
    /// Always `true`: marks this receipt as a values-only sufficient-statistics derivation.
    pub values_only_claim: bool,
    /// Named rewrite rule identifier (`ken.rewrite.sufficient-statistics-exact/v1`).
    pub rewrite_rule_id: String,
    /// Canonical SHA-256 hex digest of the admitted [`SufficientStatsRewritePlan`].
    pub rewrite_digest: String,
    /// Canonical `ken.observed-values/v1` SHA-256 hex digest (values-only, excludes evidence refs).
    pub observed_values_digest: String,
    /// Separate `ken.derivation-result/v1` SHA-256 hex digest over cohort-derived rows.
    pub cohort_result_digest: String,
    /// Canonical `ken.checked-execution-context/v1` binding digest from admission.
    pub context_binding_digest: String,
    /// Bound `ken.evidence-footprint/v1` digest.
    pub footprint_digest: String,
    /// Bound `ken.coverage-manifest/v1` digest.
    pub manifest_digest: String,
    /// Bound `ken.coverage-decision/v1` digest.
    pub decision_digest: String,
    /// Selected plan alternative ID (`alt-sufficient-statistics`).
    pub selected_alternative_id: String,
    /// Canonical sorted accepted witness digests.
    pub accepted_witness_digests: Vec<String>,
    /// Canonical sorted selected disjoint cohort segment IDs.
    pub selected_segment_ids: Vec<String>,
    /// Bound `ken.trust-snapshot/v1` digest.
    pub trust_snapshot_digest: String,
    /// Bound admission policy digest.
    pub admission_policy_digest: String,
    /// Entitled audience bound at admission and revalidated at dispatch.
    pub audience: String,
    /// Canonical `ken.evidence-scope/v1` digest.
    pub scope_digest: String,
    /// Canonical ordered requested observations (values-only).
    pub requested_observations: Vec<ObservationKind>,
    /// Explicit UTC timestamp when admission succeeded.
    pub admitted_at: UtcTimestamp,
    /// Explicit UTC timestamp when dispatch succeeded.
    pub dispatched_at: UtcTimestamp,
    /// Exact count of disjoint cohort segments read.
    pub cohorts_read: usize,
}

/// Complete verified result returned when checked sufficient-statistics execution succeeds (`F09`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct CheckedSufficientStatsResult {
    /// Reconstructed exact output rows (with cohort-level evidence refs, never forged raw lineage).
    pub rows: Vec<Row>,
    /// Validated canonical `ken.observed-values/v1` commitment over `rows`.
    pub observed_values: ObservedValues,
    /// Independently verified checked sufficient-statistics receipt.
    pub receipt: CheckedSufficientStatsReceipt,
}

/// Revalidates every identity, contract, authorization grant, scope, validity horizon,
/// cancellation token, and sufficient-statistics rewrite binding **before** touching `provider`,
/// reads each selected disjoint cohort exactly once, combines exact sums and non-null counts
/// while preserving emptiness state, evaluates any post-group operators, and emits a verified
/// [`CheckedSufficientStatsResult`] (`F09`: `EF05`).
///
/// # Errors
///
/// Returns [`CheckedExecError`] on any contract/cut/plan mismatch, wrong strategy, access denial,
/// finalized mean, missing denominator, unknown overlap, unit/currency conflict, cancellation,
/// budget overrun, or digest failure.
pub fn execute_checked_sufficient_stats(
    request: &CheckedSufficientStatsDispatchRequest<'_>,
    provider: &dyn SufficientStatsProvider,
) -> Result<CheckedSufficientStatsResult, CheckedExecError> {
    revalidate_common_before_scan(
        request.checked,
        request.ir,
        request.contracts,
        request.exec_ctx,
    )?;

    let plan = validate_sufficient_stats_context(request)?;
    let selected_ids = request.checked.selected_segment_ids();
    if selected_ids.len() > request.budget.max_cohorts {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "selected cohort count {} exceeds max_cohorts {}",
                selected_ids.len(),
                request.budget.max_cohorts
            ),
        });
    }

    let mut tracker = ExactTracker::new(request.budget.exact);
    let mut accumulators: BTreeMap<Vec<String>, GroupAccumulator> = BTreeMap::new();
    let mut cohorts_read: usize = 0;

    for segment_id in selected_ids {
        request.exec_ctx.check_cancelled().map_err(map_cancel)?;
        let binding = request
            .checked
            .selected_segment_bindings()
            .get(segment_id)
            .ok_or_else(|| CheckedExecError::RuntimeDivergence {
                detail: format!("missing verified segment binding for {segment_id:?}"),
            })?;

        let read_cohort =
            fetch_and_validate_cohort(request, plan, binding, provider, &mut cohorts_read)?;
        if let Some(cohort) = read_cohort {
            merge_cohort_into_accumulators(
                &cohort,
                plan,
                request.budget.max_cohort_groups,
                &mut accumulators,
                &mut tracker,
                request.exec_ctx,
            )?;
        }
    }

    let group_rows = finalize_group_rows(plan, accumulators, &mut tracker, request.exec_ctx)?;
    let final_rows =
        eval_post_group_node(&request.ir.root, group_rows, request.exec_ctx, &mut tracker)
            .map_err(map_cancel)?;

    if request.exec_ctx.is_cancelled() {
        return Err(CheckedExecError::Cancelled);
    }

    let observed_values = build_observed_values(
        &final_rows,
        &plan.output_schema,
        plan.order_semantics,
        &request.ir.numeric_profile,
        &request.ir.execution_profile,
    )?;

    let receipt =
        build_sufficient_stats_receipt(request, plan, &final_rows, &observed_values, cohorts_read)?;
    verify_checked_sufficient_stats_receipt(&receipt, &final_rows, &observed_values)?;

    Ok(CheckedSufficientStatsResult {
        rows: final_rows,
        observed_values,
        receipt,
    })
}

/// Independently verifies a [`CheckedSufficientStatsReceipt`] against `rows` and
/// `observed_values`, checking version, `values_only_claim`, rewrite rule ID, structural
/// non-empty/NUL-free/strictly-sorted-unique invariants, values-only observations, full
/// `ken.observed-values/v1` validation under [`EvidenceLimits::DEFAULT`] (including any
/// embedded self-digest), exact numeric profile on `observed_values`, lowercase 64-hex SHA-256
/// on all digest fields, consistency between reconstructed `rows` and `observed_values`,
/// `ken.observed-values/v1` digest, `ken.derivation-result/v1` digest, and canonical receipt
/// digest (`F09`).
///
/// # Errors
///
/// Returns [`CheckedExecError::Exec`] with [`ExecError::ReceiptMismatch`] on any mismatch or
/// structural invariant violation.
pub fn verify_checked_sufficient_stats_receipt(
    receipt: &CheckedSufficientStatsReceipt,
    rows: &[Row],
    observed_values: &ObservedValues,
) -> Result<(), CheckedExecError> {
    if receipt.version != CHECKED_SUFFICIENT_STATS_RECEIPT_VERSION {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "unsupported sufficient-stats receipt version {:?}; expected {:?}",
                receipt.version, CHECKED_SUFFICIENT_STATS_RECEIPT_VERSION
            ),
        }));
    }
    if !receipt.values_only_claim {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "sufficient-stats receipt must declare valuesOnlyClaim=true".to_owned(),
        }));
    }
    validate_sufficient_stats_receipt_structure(receipt)?;
    validate_observed_values(observed_values, &EvidenceLimits::DEFAULT).map_err(|err| {
        CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!("observed_values failed validation: {err}"),
        })
    })?;
    validate_exact_observed_values_profile(observed_values)?;

    let expected_obs = observed_values_digest_hex(observed_values).map_err(|err| {
        CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!("observed-values digest recomputation failed: {err}"),
        })
    })?;
    if receipt.observed_values_digest != expected_obs {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "observedValuesDigest does not match observed_values".to_owned(),
        }));
    }
    verify_rows_match_observed_values(rows, observed_values, &receipt.observed_values_digest)?;

    let expected_cohort_res = canonical_result_digest_hex(rows)?;
    if receipt.cohort_result_digest != expected_cohort_res {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "cohortResultDigest does not match reconstructed rows".to_owned(),
        }));
    }
    let expected_digest = compute_sufficient_stats_receipt_digest(receipt)?;
    if receipt.receipt_digest != expected_digest {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "sufficient-stats receipt digest does not match semantic bindings".to_owned(),
        }));
    }
    Ok(())
}

fn verify_rows_match_observed_values(
    rows: &[Row],
    observed_values: &ObservedValues,
    expected_obs_digest: &str,
) -> Result<(), CheckedExecError> {
    for (idx, row) in rows.iter().enumerate() {
        if row.fields.len() != observed_values.schema.len() {
            return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
                reason: format!(
                    "row[{idx}] has {} fields; expected {} matching observed_values schema",
                    row.fields.len(),
                    observed_values.schema.len()
                ),
            }));
        }
    }
    let rebuilt = build_observed_values(
        rows,
        &observed_values.schema,
        observed_values.order_semantics,
        &observed_values.numeric_profile_id,
        &observed_values.execution_profile,
    )
    .map_err(|err| {
        CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!("rebuilding observed_values from rows failed: {err}"),
        })
    })?;
    let rebuilt_digest = observed_values_digest_hex(&rebuilt).map_err(|err| {
        CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!("rebuilt observed-values digest failed: {err}"),
        })
    })?;
    if rebuilt_digest != expected_obs_digest {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "rebuilt observed_values from rows does not match observedValuesDigest"
                .to_owned(),
        }));
    }
    let rebuilt_json = canonical_observed_values_json(&rebuilt).map_err(|err| {
        CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!("rebuilt observed-values canonicalization failed: {err}"),
        })
    })?;
    let observed_json = canonical_observed_values_json(observed_values).map_err(|err| {
        CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!("observed-values canonicalization failed: {err}"),
        })
    })?;
    if rebuilt_json != observed_json {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "rebuilt observed_values rows do not match observed_values".to_owned(),
        }));
    }
    Ok(())
}

fn validate_sufficient_stats_receipt_structure(
    receipt: &CheckedSufficientStatsReceipt,
) -> Result<(), CheckedExecError> {
    if receipt.rewrite_rule_id != SUFFICIENT_STATS_REWRITE_RULE_ID {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "unsupported sufficient-stats rewriteRuleId {:?}; expected {:?}",
                receipt.rewrite_rule_id, SUFFICIENT_STATS_REWRITE_RULE_ID
            ),
        }));
    }
    validate_non_empty_no_nul(&receipt.selected_alternative_id, "selectedAlternativeId")?;
    validate_non_empty_no_nul(&receipt.audience, "audience")?;

    validate_strictly_sorted_unique(&receipt.accepted_witness_digests, "acceptedWitnessDigests")?;
    for (idx, digest) in receipt.accepted_witness_digests.iter().enumerate() {
        validate_sha256_hex(digest, &format!("acceptedWitnessDigests[{idx}]"))?;
    }

    validate_strictly_sorted_unique(&receipt.selected_segment_ids, "selectedSegmentIds")?;
    for (idx, seg_id) in receipt.selected_segment_ids.iter().enumerate() {
        validate_non_empty_no_nul(seg_id, &format!("selectedSegmentIds[{idx}]"))?;
    }

    validate_values_only_observations(&receipt.requested_observations)?;

    if receipt.cohorts_read > receipt.selected_segment_ids.len() {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "sufficient-stats receipt cohortsRead {} exceeds selectedSegmentIds length {}",
                receipt.cohorts_read,
                receipt.selected_segment_ids.len()
            ),
        }));
    }

    validate_sha256_hex(&receipt.receipt_digest, "receiptDigest")?;
    validate_sha256_hex(&receipt.rewrite_digest, "rewriteDigest")?;
    validate_sha256_hex(&receipt.observed_values_digest, "observedValuesDigest")?;
    validate_sha256_hex(&receipt.cohort_result_digest, "cohortResultDigest")?;
    validate_sha256_hex(&receipt.context_binding_digest, "contextBindingDigest")?;
    validate_sha256_hex(&receipt.footprint_digest, "footprintDigest")?;
    validate_sha256_hex(&receipt.manifest_digest, "manifestDigest")?;
    validate_sha256_hex(&receipt.decision_digest, "decisionDigest")?;
    validate_sha256_hex(&receipt.trust_snapshot_digest, "trustSnapshotDigest")?;
    validate_sha256_hex(&receipt.admission_policy_digest, "admissionPolicyDigest")?;
    validate_sha256_hex(&receipt.scope_digest, "scopeDigest")?;
    Ok(())
}

fn validate_exact_observed_values_profile(
    observed_values: &ObservedValues,
) -> Result<(), CheckedExecError> {
    if observed_values.numeric_profile_id != EXACT_PROFILE_ID {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "sufficient-stats observedValues numericProfileId {:?} must equal {EXACT_PROFILE_ID:?}",
                observed_values.numeric_profile_id
            ),
        }));
    }
    let expected_exact_digest =
        profile_digest_hex(NumericProfile::ExactV1).map_err(ExecError::from)?;
    if observed_values.numeric_profile_digest != expected_exact_digest {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "sufficient-stats observedValues numericProfileDigest does not match ExactV1"
                .to_owned(),
        }));
    }
    Ok(())
}

fn validate_non_empty_no_nul(value: &str, field: &str) -> Result<(), CheckedExecError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!(
                "sufficient-stats receipt field {field} must be non-empty and NUL-free"
            ),
        }));
    }
    Ok(())
}

fn validate_strictly_sorted_unique(values: &[String], field: &str) -> Result<(), CheckedExecError> {
    if values.is_empty() {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: format!("sufficient-stats receipt {field} must not be empty"),
        }));
    }
    for pair in values.windows(2) {
        if let [prev, next] = pair
            && prev >= next
        {
            return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
                reason: format!(
                    "sufficient-stats receipt {field} must be strictly sorted and unique"
                ),
            }));
        }
    }
    Ok(())
}

fn validate_values_only_observations(
    observations: &[ObservationKind],
) -> Result<(), CheckedExecError> {
    if observations.is_empty() {
        return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
            reason: "sufficient-stats receipt requestedObservations must not be empty".to_owned(),
        }));
    }
    for &obs in observations {
        if !is_values_only_observation(obs) {
            return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
                reason: format!(
                    "sufficient-stats receipt requestedObservations contains non-values-only observation {obs:?}"
                ),
            }));
        }
    }
    for pair in observations.windows(2) {
        if let [prev, next] = pair
            && prev.as_wire_str() >= next.as_wire_str()
        {
            return Err(CheckedExecError::Exec(ExecError::ReceiptMismatch {
                reason: "sufficient-stats receipt requestedObservations must be strictly sorted and unique"
                    .to_owned(),
            }));
        }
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
                "sufficient-stats receipt field {field} must be a lowercase 64-hex SHA-256 digest"
            ),
        }));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Internal validation, cohort fetching, exact accumulation & finalization
// ---------------------------------------------------------------------------

fn validate_sufficient_stats_context<'a>(
    request: &'a CheckedSufficientStatsDispatchRequest<'a>,
) -> Result<&'a SufficientStatsRewritePlan, CheckedExecError> {
    if request.checked.selected_strategy() != PlanStrategy::SufficientStatistics {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "execute_checked_sufficient_stats requires PlanStrategy::SufficientStatistics, got {:?}",
                request.checked.selected_strategy()
            ),
        });
    }
    if request.ir.numeric_profile != EXACT_PROFILE_ID {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "sufficient-statistics execution requires {EXACT_PROFILE_ID}, got {:?}",
                request.ir.numeric_profile
            ),
        });
    }
    for &obs in request.checked.requested_observations() {
        if !is_values_only_observation(obs) {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "observation {obs:?} is forbidden on values-only sufficient-statistics path"
                ),
            });
        }
    }
    let plan = request.checked.sufficient_stats_plan().ok_or_else(|| {
        CheckedExecError::RuntimeDivergence {
            detail: "checked context lacks an approved SufficientStatsRewritePlan".to_owned(),
        }
    })?;
    if plan.query_ir_digest != request.checked.query_ir_digest() {
        return Err(CheckedExecError::PlanMismatch {
            expected_ir_digest: request.checked.query_ir_digest().to_owned(),
            observed_ir_digest: plan.query_ir_digest.clone(),
        });
    }
    Ok(plan)
}

fn fetch_and_validate_cohort(
    request: &CheckedSufficientStatsDispatchRequest<'_>,
    plan: &SufficientStatsRewritePlan,
    binding: &VerifiedSegmentBinding,
    provider: &dyn SufficientStatsProvider,
    cohorts_read: &mut usize,
) -> Result<Option<SufficientStatsCohort>, CheckedExecError> {
    let fetched = provider
        .fetch_cohort(
            request.checked.subject(),
            &binding.segment_id,
            &binding.content_digest,
            request.exec_ctx,
        )
        .map_err(map_cancel)?;

    let cohort = match fetched {
        CohortFetchResult::Cohort(c) => {
            *cohorts_read = cohorts_read.saturating_add(1);
            c
        }
        CohortFetchResult::Unavailable { detail } => {
            if binding.completeness_kind == CompletenessKind::EmptyCompleteRange {
                return Ok(None);
            }
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort segment {:?} unavailable at dispatch: {detail}",
                    binding.segment_id
                ),
            });
        }
        CohortFetchResult::CutMismatch {
            expected_cut_digest,
            bound_cut_digest,
        } => {
            return Err(CheckedExecError::SubjectMismatch {
                field: "nativeCutDigest",
                expected: expected_cut_digest,
                observed: bound_cut_digest,
            });
        }
        CohortFetchResult::DigestMismatch {
            expected_digest,
            observed_digest,
        } => {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort segment {:?} content digest mismatch: expected {expected_digest}, observed {observed_digest}",
                    binding.segment_id
                ),
            });
        }
    };

    // Independently recompute canonical cohort digest against admitted binding.
    let (recomputed_digest, _) =
        canonical_sufficient_stats_cohort_digest_hex(&cohort).map_err(|err| {
            CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {:?} failed canonical validation: {err}",
                    binding.segment_id
                ),
            }
        })?;
    if recomputed_digest != binding.content_digest {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "cohort {:?} recomputed digest {recomputed_digest} disagreed with admitted {}",
                binding.segment_id, binding.content_digest
            ),
        });
    }

    if cohort.format != SUFFICIENT_STATS_COHORT_DOMAIN
        || cohort.segment_id != binding.segment_id
        || cohort.relation != plan.relation
        || cohort.layer != plan.layer
        || cohort.domain != binding.domain
    {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "cohort {:?} metadata or domain disagreed with admitted segment binding",
                binding.segment_id
            ),
        });
    }

    if cohort.disjointness != CohortDisjointness::ProvenDisjointDomain {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "cohort {:?} declares {:?}; unknown overlap cannot use sufficient-statistics rewrite",
                binding.segment_id, cohort.disjointness
            ),
        });
    }

    if binding.completeness_kind == CompletenessKind::EmptyCompleteRange {
        for group in &cohort.groups {
            if group.row_count.as_str() != "0" {
                return Err(CheckedExecError::RuntimeDivergence {
                    detail: format!(
                        "EmptyCompleteRange segment {:?} reported non-zero rowCount {}",
                        binding.segment_id,
                        group.row_count.as_str()
                    ),
                });
            }
        }
        return Ok(None);
    }

    Ok(Some(cohort))
}

#[derive(Debug, Clone)]
enum ExactSumAcc {
    None,
    Int(ExactBigInt),
    Rational(ExactBigRational),
}

#[derive(Debug, Clone)]
struct FieldStatAcc {
    non_null_count: ExactBigInt,
    sum: ExactSumAcc,
}

impl FieldStatAcc {
    fn new() -> Self {
        Self {
            non_null_count: ExactBigInt::zero(),
            sum: ExactSumAcc::None,
        }
    }
}

struct GroupAccumulator {
    key_values: Vec<Value>,
    row_count: ExactBigInt,
    fields: BTreeMap<String, FieldStatAcc>,
    evidence_refs: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupKeyConvention {
    BaseFieldId,
    Alias,
}

fn merge_cohort_into_accumulators(
    cohort: &SufficientStatsCohort,
    plan: &SufficientStatsRewritePlan,
    max_groups: usize,
    accumulators: &mut BTreeMap<Vec<String>, GroupAccumulator>,
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
) -> Result<(), CheckedExecError> {
    let expected_meta = collect_expected_field_units(plan);
    let zero = ExactBigInt::zero();
    let mut seen_group_keys: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut cohort_convention: Option<GroupKeyConvention> = None;

    for (g_idx, group) in cohort.groups.iter().enumerate() {
        ctx.check_cancelled().map_err(map_cancel)?;
        let row_count = parse_exact_int(&group.row_count, tracker)?;
        if row_count < zero {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {:?} group[{g_idx}] has negative rowCount",
                    cohort.segment_id
                ),
            });
        }

        let (bucket_key, key_values) = extract_group_key_tuple(
            group,
            plan,
            &cohort.segment_id,
            g_idx,
            &mut cohort_convention,
            tracker,
        )?;
        if !seen_group_keys.insert(bucket_key.clone()) {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {:?} group[{g_idx}] duplicates a group-key tuple within the same cohort",
                    cohort.segment_id
                ),
            });
        }

        // Validate field stats even on zero-row groups (catch finalized means / missing denominators
        // / contradictory non-zero stats on empty groups!).
        let parsed_stats = validate_and_parse_group_stats(
            group,
            plan,
            &expected_meta,
            &row_count,
            &cohort.segment_id,
            g_idx,
            tracker,
        )?;

        // Preserve emptiness state: zero-row groups do NOT materialize an output group!
        if row_count == zero {
            continue;
        }

        if !accumulators.contains_key(&bucket_key) && accumulators.len() >= max_groups {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort group count exceeded max_cohort_groups budget ({max_groups})"
                ),
            });
        }

        let acc = accumulators
            .entry(bucket_key)
            .or_insert_with(|| GroupAccumulator {
                key_values,
                row_count: ExactBigInt::zero(),
                fields: BTreeMap::new(),
                evidence_refs: BTreeSet::new(),
            });
        acc.row_count = acc
            .row_count
            .add(&row_count, tracker)
            .map_err(ExecError::from)?;
        acc.evidence_refs
            .extend(cohort.cohort_evidence_refs.iter().cloned());

        for (field_id, (nnc, psum)) in parsed_stats {
            let f_acc = acc
                .fields
                .entry(field_id.clone())
                .or_insert_with(FieldStatAcc::new);
            f_acc.non_null_count = f_acc
                .non_null_count
                .add(&nnc, tracker)
                .map_err(ExecError::from)?;
            if let Some(add_sum) = psum {
                f_acc.sum = add_partial_sum(&f_acc.sum, add_sum, tracker)?;
            }
        }
    }
    Ok(())
}

type ExpectedFieldMeta = BTreeMap<String, (SemanticType, String, Option<String>)>;

fn collect_expected_field_units(plan: &SufficientStatsRewritePlan) -> ExpectedFieldMeta {
    let mut out = BTreeMap::new();
    for m in &plan.measures {
        match &m.kind {
            SufficientStatsMeasureKind::SumExact {
                field_id,
                input_semantic_type,
                unit,
                currency,
            }
            | SufficientStatsMeasureKind::AvgExact {
                field_id,
                input_semantic_type,
                unit,
                currency,
                ..
            } => {
                out.insert(
                    field_id.clone(),
                    (*input_semantic_type, unit.clone(), currency.clone()),
                );
            }
            SufficientStatsMeasureKind::CountStar
            | SufficientStatsMeasureKind::CountField { .. } => {}
        }
    }
    out
}

fn resolve_group_key_convention(
    group: &CohortGroupStats,
    plan: &SufficientStatsRewritePlan,
    segment_id: &str,
    g_idx: usize,
) -> Result<GroupKeyConvention, CheckedExecError> {
    let base_set: BTreeSet<&str> = plan
        .group_keys
        .iter()
        .map(|k| k.base_field_id.as_str())
        .collect();
    let alias_set: BTreeSet<&str> = plan.group_keys.iter().map(|k| k.alias.as_str()).collect();
    if alias_set.len() != plan.group_keys.len() {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!("cohort {segment_id:?} group[{g_idx}] plan contains duplicate aliases"),
        });
    }
    let actual_set: BTreeSet<&str> = group.group_keys.keys().map(String::as_str).collect();

    if actual_set == base_set
        && actual_set == alias_set
        && plan.group_keys.iter().any(|k| k.alias != k.base_field_id)
    {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "cohort {segment_id:?} group[{g_idx}] has ambiguous swapped alias/base group keys"
            ),
        });
    }
    if actual_set == base_set {
        return Ok(GroupKeyConvention::BaseFieldId);
    }
    if actual_set == alias_set {
        let has_alias_base_collision = plan
            .group_keys
            .iter()
            .any(|k| k.alias != k.base_field_id && base_set.contains(k.alias.as_str()));
        if has_alias_base_collision {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {segment_id:?} group[{g_idx}] alias-keyed group_keys collides with base field IDs"
                ),
            });
        }
        return Ok(GroupKeyConvention::Alias);
    }

    Err(CheckedExecError::RuntimeDivergence {
        detail: format!(
            "cohort {segment_id:?} group[{g_idx}] group_keys do not match required base field IDs or aliases"
        ),
    })
}

fn extract_group_key_tuple(
    group: &CohortGroupStats,
    plan: &SufficientStatsRewritePlan,
    segment_id: &str,
    g_idx: usize,
    cohort_convention: &mut Option<GroupKeyConvention>,
    tracker: &mut ExactTracker,
) -> Result<(Vec<String>, Vec<Value>), CheckedExecError> {
    if plan.group_keys.is_empty() {
        if !group.group_keys.is_empty() {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {segment_id:?} group[{g_idx}] key arity {} != expected 0",
                    group.group_keys.len()
                ),
            });
        }
        return Ok((Vec::new(), Vec::new()));
    }

    let convention = resolve_group_key_convention(group, plan, segment_id, g_idx)?;
    if let Some(prev) = *cohort_convention {
        if prev != convention {
            return Err(CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {segment_id:?} group[{g_idx}] mixed group-key naming conventions within one cohort"
                ),
            });
        }
    } else {
        *cohort_convention = Some(convention);
    }

    let mut key_vals = Vec::with_capacity(plan.group_keys.len());
    let mut bucket_key = Vec::with_capacity(plan.group_keys.len());
    let mut seen_base_values: BTreeMap<&str, String> = BTreeMap::new();

    for key_spec in &plan.group_keys {
        let lookup_key = match convention {
            GroupKeyConvention::BaseFieldId => &key_spec.base_field_id,
            GroupKeyConvention::Alias => &key_spec.alias,
        };
        let canon = group.group_keys.get(lookup_key).ok_or_else(|| {
            CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {segment_id:?} group[{g_idx}] missing group key {lookup_key:?}"
                ),
            }
        })?;
        canon
            .validate_against_schema(key_spec.semantic_type, true, &key_spec.alias)
            .map_err(|err| CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {segment_id:?} group[{g_idx}] key {:?} invalid: {err}",
                    key_spec.alias
                ),
            })?;
        let val = canonical_to_exec_value(canon, tracker)?;
        let val_key = value_debug_key(&val);
        if convention == GroupKeyConvention::Alias {
            if let Some(prev_val) = seen_base_values.get(key_spec.base_field_id.as_str()) {
                if *prev_val != val_key {
                    return Err(CheckedExecError::RuntimeDivergence {
                        detail: format!(
                            "cohort {segment_id:?} group[{g_idx}] conflicting alias values for base field {:?}",
                            key_spec.base_field_id
                        ),
                    });
                }
            } else {
                seen_base_values.insert(key_spec.base_field_id.as_str(), val_key.clone());
            }
        }
        bucket_key.push(val_key);
        key_vals.push(val);
    }
    Ok((bucket_key, key_vals))
}

fn validate_and_parse_group_stats(
    group: &CohortGroupStats,
    plan: &SufficientStatsRewritePlan,
    expected_meta: &ExpectedFieldMeta,
    row_count: &ExactBigInt,
    segment_id: &str,
    g_idx: usize,
    tracker: &mut ExactTracker,
) -> Result<BTreeMap<String, (ExactBigInt, Option<ExactSumAcc>)>, CheckedExecError> {
    let zero = ExactBigInt::zero();
    let mut out = BTreeMap::new();

    for field_id in &plan.required_stat_fields {
        let stat = group.field_stats.get(field_id).ok_or_else(|| {
            CheckedExecError::RuntimeDivergence {
                detail: format!(
                    "cohort {segment_id:?} group[{g_idx}] missing sufficient statistics for field {field_id:?}"
                ),
            }
        })?;
        match stat {
            CohortMeasureStat::FinalizedMeanOnly { .. } => {
                return Err(CheckedExecError::RuntimeDivergence {
                    detail: format!(
                        "cohort {segment_id:?} group[{g_idx}] supplies FinalizedMeanOnly for {field_id:?}; finalized means cannot discharge sufficient-statistics rewrite"
                    ),
                });
            }
            CohortMeasureStat::ExactSumAndCount {
                partial_sum,
                non_null_count,
                unit,
                currency,
            } => {
                if let Some((expected_ty, expected_unit, expected_curr)) =
                    expected_meta.get(field_id)
                {
                    if unit != expected_unit || currency != expected_curr {
                        return Err(CheckedExecError::RuntimeDivergence {
                            detail: format!(
                                "cohort {segment_id:?} field {field_id:?} unit/currency ({unit:?}, {currency:?}) disagreed with plan ({expected_unit:?}, {expected_curr:?})"
                            ),
                        });
                    }
                    if let Some(ps) = partial_sum {
                        validate_partial_sum_type(ps, *expected_ty, segment_id, field_id)?;
                    }
                }

                let Some(nnc_raw) = non_null_count else {
                    return Err(CheckedExecError::RuntimeDivergence {
                        detail: format!(
                            "cohort {segment_id:?} group[{g_idx}] missing denominator (nonNullCount) for field {field_id:?}"
                        ),
                    });
                };
                let nnc = parse_exact_int(nnc_raw, tracker)?;
                if nnc < zero || nnc > *row_count {
                    return Err(CheckedExecError::RuntimeDivergence {
                        detail: format!(
                            "cohort {segment_id:?} group[{g_idx}] field {field_id:?} nonNullCount out of range [0, rowCount]"
                        ),
                    });
                }
                let parsed_sum = if nnc == zero {
                    if let Some(ps) = partial_sum
                        && !ps.is_zero()
                    {
                        return Err(CheckedExecError::RuntimeDivergence {
                            detail: format!(
                                "cohort {segment_id:?} group[{g_idx}] field {field_id:?} has non-zero partialSum with zero nonNullCount"
                            ),
                        });
                    }
                    None
                } else {
                    let ps = partial_sum.as_ref().ok_or_else(|| {
                        CheckedExecError::RuntimeDivergence {
                            detail: format!(
                                "cohort {segment_id:?} group[{g_idx}] field {field_id:?} missing partialSum for positive nonNullCount"
                            ),
                        }
                    })?;
                    Some(parse_partial_sum(ps, tracker)?)
                };
                out.insert(field_id.clone(), (nnc, parsed_sum));
            }
        }
    }
    Ok(out)
}

fn validate_partial_sum_type(
    ps: &ExactPartialSum,
    expected: SemanticType,
    segment_id: &str,
    field_id: &str,
) -> Result<(), CheckedExecError> {
    let ok = matches!(
        (ps, expected),
        (ExactPartialSum::ExactInt { .. }, SemanticType::ExactInt)
            | (
                ExactPartialSum::ExactRational { .. },
                SemanticType::ExactRational
            )
    );
    if !ok {
        return Err(CheckedExecError::RuntimeDivergence {
            detail: format!(
                "cohort {segment_id:?} field {field_id:?} partialSum kind disagreed with expected {expected:?}"
            ),
        });
    }
    Ok(())
}

fn finalize_group_rows(
    plan: &SufficientStatsRewritePlan,
    accumulators: BTreeMap<Vec<String>, GroupAccumulator>,
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
) -> Result<Vec<Row>, CheckedExecError> {
    if accumulators.is_empty() {
        return if plan.group_keys.is_empty() {
            let mut fields = BTreeMap::new();
            for m in &plan.measures {
                let empty_val = match m.kind {
                    SufficientStatsMeasureKind::CountStar
                    | SufficientStatsMeasureKind::CountField { .. } => {
                        Value::ExactInt(ExactBigInt::zero())
                    }
                    SufficientStatsMeasureKind::SumExact { .. }
                    | SufficientStatsMeasureKind::AvgExact { .. } => Value::Null,
                };
                fields.insert(m.alias.clone(), empty_val);
            }
            Ok(vec![Row::new(fields)])
        } else {
            Ok(Vec::new())
        };
    }

    let zero = ExactBigInt::zero();
    let mut rows = Vec::with_capacity(accumulators.len());
    for (_, acc) in accumulators {
        ctx.check_cancelled().map_err(map_cancel)?;
        let mut fields = BTreeMap::new();
        for (key_spec, key_val) in plan.group_keys.iter().zip(acc.key_values) {
            fields.insert(key_spec.alias.clone(), key_val);
        }
        for m in &plan.measures {
            let val = match &m.kind {
                SufficientStatsMeasureKind::CountStar => Value::ExactInt(acc.row_count.clone()),
                SufficientStatsMeasureKind::CountField { field_id } => {
                    let nnc = acc
                        .fields
                        .get(field_id)
                        .map_or_else(ExactBigInt::zero, |f| f.non_null_count.clone());
                    Value::ExactInt(nnc)
                }
                SufficientStatsMeasureKind::SumExact { field_id, .. } => {
                    let Some(f_acc) = acc.fields.get(field_id) else {
                        fields.insert(m.alias.clone(), Value::Null);
                        continue;
                    };
                    if f_acc.non_null_count == zero {
                        Value::Null
                    } else {
                        match &f_acc.sum {
                            ExactSumAcc::None => Value::Null,
                            ExactSumAcc::Int(i) => Value::ExactInt(i.clone()),
                            ExactSumAcc::Rational(r) => Value::ExactRational(r.clone()),
                        }
                    }
                }
                SufficientStatsMeasureKind::AvgExact { field_id, .. } => {
                    let Some(f_acc) = acc.fields.get(field_id) else {
                        fields.insert(m.alias.clone(), Value::Null);
                        continue;
                    };
                    if f_acc.non_null_count == zero {
                        Value::Null
                    } else {
                        match &f_acc.sum {
                            ExactSumAcc::None => Value::Null,
                            ExactSumAcc::Int(sum) => {
                                let avg = sum
                                    .div_rational(&f_acc.non_null_count, tracker)
                                    .map_err(ExecError::from)?;
                                Value::ExactRational(avg)
                            }
                            ExactSumAcc::Rational(sum) => {
                                let one =
                                    ExactBigInt::from_i128(1, tracker).map_err(ExecError::from)?;
                                let denom = ExactBigRational::from_ints(
                                    &f_acc.non_null_count,
                                    &one,
                                    tracker,
                                )
                                .map_err(ExecError::from)?;
                                let avg = sum.div(&denom, tracker).map_err(ExecError::from)?;
                                Value::ExactRational(avg)
                            }
                        }
                    }
                }
            };
            fields.insert(m.alias.clone(), val);
        }
        let evidence: Vec<String> = acc.evidence_refs.into_iter().collect();
        rows.push(Row::with_evidence(fields, evidence));
    }
    Ok(rows)
}

fn parse_exact_int(
    raw: &ken_canon::ExactInt,
    tracker: &mut ExactTracker,
) -> Result<ExactBigInt, CheckedExecError> {
    ExactBigInt::parse_str(raw.as_str(), tracker)
        .map_err(|e| CheckedExecError::Exec(ExecError::Exact(e)))
}

fn parse_partial_sum(
    ps: &ExactPartialSum,
    tracker: &mut ExactTracker,
) -> Result<ExactSumAcc, CheckedExecError> {
    match ps {
        ExactPartialSum::ExactInt { value } => {
            Ok(ExactSumAcc::Int(parse_exact_int(value, tracker)?))
        }
        ExactPartialSum::ExactRational { value } => {
            let num = ExactBigInt::parse_str(value.num(), tracker)
                .map_err(|e| CheckedExecError::Exec(ExecError::Exact(e)))?;
            let den = ExactBigInt::parse_str(value.den(), tracker)
                .map_err(|e| CheckedExecError::Exec(ExecError::Exact(e)))?;
            let rat = ExactBigRational::from_ints(&num, &den, tracker)
                .map_err(|e| CheckedExecError::Exec(ExecError::Exact(e)))?;
            Ok(ExactSumAcc::Rational(rat))
        }
    }
}

fn add_partial_sum(
    left: &ExactSumAcc,
    right: ExactSumAcc,
    tracker: &mut ExactTracker,
) -> Result<ExactSumAcc, CheckedExecError> {
    match (left, right) {
        (ExactSumAcc::None, r) => Ok(r),
        (ExactSumAcc::Int(a), ExactSumAcc::Int(b)) => {
            Ok(ExactSumAcc::Int(a.add(&b, tracker).map_err(|e| {
                CheckedExecError::Exec(ExecError::Exact(e))
            })?))
        }
        (ExactSumAcc::Rational(a), ExactSumAcc::Rational(b)) => {
            Ok(ExactSumAcc::Rational(a.add(&b, tracker).map_err(|e| {
                CheckedExecError::Exec(ExecError::Exact(e))
            })?))
        }
        _ => Err(CheckedExecError::RuntimeDivergence {
            detail: "mixed exact integer and rational partial sums across cohorts".to_owned(),
        }),
    }
}

fn canonical_to_exec_value(
    canon: &CanonicalValue,
    tracker: &mut ExactTracker,
) -> Result<Value, CheckedExecError> {
    match canon {
        CanonicalValue::Null => Ok(Value::Null),
        CanonicalValue::Bool(b) => Ok(Value::Bool(*b)),
        CanonicalValue::String(s) => Ok(Value::String(s.clone())),
        CanonicalValue::ExactInt(i) => Ok(Value::ExactInt(parse_exact_int(i, tracker)?)),
        CanonicalValue::ExactRational(r) => {
            let num = ExactBigInt::parse_str(r.num(), tracker)
                .map_err(|e| CheckedExecError::Exec(ExecError::Exact(e)))?;
            let den = ExactBigInt::parse_str(r.den(), tracker)
                .map_err(|e| CheckedExecError::Exec(ExecError::Exact(e)))?;
            let rat = ExactBigRational::from_ints(&num, &den, tracker)
                .map_err(|e| CheckedExecError::Exec(ExecError::Exact(e)))?;
            Ok(Value::ExactRational(rat))
        }
        CanonicalValue::Binary64Finite(_) => Err(CheckedExecError::RuntimeDivergence {
            detail: "binary64 values are forbidden in exact sufficient-statistics execution"
                .to_owned(),
        }),
    }
}

fn build_sufficient_stats_receipt(
    request: &CheckedSufficientStatsDispatchRequest<'_>,
    plan: &SufficientStatsRewritePlan,
    rows: &[Row],
    observed_values: &ObservedValues,
    cohorts_read: usize,
) -> Result<CheckedSufficientStatsReceipt, CheckedExecError> {
    let checked = request.checked;
    let observed_values_digest =
        ken_compiler::evidence::observed_values_digest_hex(observed_values).map_err(|err| {
            CheckedExecError::RuntimeDivergence {
                detail: format!("observed-values digest failed: {err}"),
            }
        })?;
    let cohort_result_digest = canonical_result_digest_hex(rows)?;

    let accepted_witness_digests: Vec<String> = checked
        .accepted_witness_digests()
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let selected_segment_ids: Vec<String> = checked
        .selected_segment_ids()
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut requested_observations: Vec<ObservationKind> =
        checked.requested_observations().to_vec();
    requested_observations.sort_by(|a, b| a.as_wire_str().cmp(b.as_wire_str()));
    requested_observations.dedup();

    let mut receipt = CheckedSufficientStatsReceipt {
        version: CHECKED_SUFFICIENT_STATS_RECEIPT_VERSION.to_owned(),
        receipt_digest: String::new(),
        values_only_claim: true,
        rewrite_rule_id: plan.rule_id.clone(),
        rewrite_digest: plan.rewrite_digest.clone(),
        observed_values_digest,
        cohort_result_digest,
        context_binding_digest: checked.binding_digest().to_owned(),
        footprint_digest: checked.footprint_digest().to_owned(),
        manifest_digest: checked.manifest_digest().to_owned(),
        decision_digest: checked.decision_digest().to_owned(),
        selected_alternative_id: checked.selected_alternative_id().to_owned(),
        accepted_witness_digests,
        selected_segment_ids,
        trust_snapshot_digest: checked.trust_snapshot_digest().to_owned(),
        admission_policy_digest: checked.admission_policy_digest().to_owned(),
        audience: checked.audience().to_owned(),
        scope_digest: checked.subject().scope_digest.clone(),
        requested_observations,
        admitted_at: checked.admitted_at(),
        dispatched_at: request.contracts.dispatch_time,
        cohorts_read,
    };
    receipt.receipt_digest = compute_sufficient_stats_receipt_digest(&receipt)?;
    Ok(receipt)
}

fn compute_sufficient_stats_receipt_digest(
    receipt: &CheckedSufficientStatsReceipt,
) -> Result<String, CheckedExecError> {
    let payload = json!({
        "acceptedWitnessDigests": receipt.accepted_witness_digests,
        "admissionPolicyDigest": receipt.admission_policy_digest,
        "admittedAt": receipt.admitted_at.to_canonical_string(),
        "audience": receipt.audience,
        "cohortResultDigest": receipt.cohort_result_digest,
        "cohortsRead": receipt.cohorts_read,
        "contextBindingDigest": receipt.context_binding_digest,
        "decisionDigest": receipt.decision_digest,
        "dispatchedAt": receipt.dispatched_at.to_canonical_string(),
        "footprintDigest": receipt.footprint_digest,
        "manifestDigest": receipt.manifest_digest,
        "observedValuesDigest": receipt.observed_values_digest,
        "requestedObservations": receipt.requested_observations,
        "rewriteDigest": receipt.rewrite_digest,
        "rewriteRuleId": receipt.rewrite_rule_id,
        "scopeDigest": receipt.scope_digest,
        "selectedAlternativeId": receipt.selected_alternative_id,
        "selectedSegmentIds": receipt.selected_segment_ids,
        "trustSnapshotDigest": receipt.trust_snapshot_digest,
        "valuesOnlyClaim": receipt.values_only_claim,
        "version": receipt.version,
    });
    Ok(
        domain_digest_hex(CHECKED_SUFFICIENT_STATS_RECEIPT_DOMAIN, &payload)
            .map_err(ExecError::from)?,
    )
}

fn map_cancel(err: ExecError) -> CheckedExecError {
    match err {
        ExecError::Cancelled => CheckedExecError::Cancelled,
        other => CheckedExecError::Exec(other),
    }
}
