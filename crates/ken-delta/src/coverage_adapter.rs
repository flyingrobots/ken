//! Operation-specific `EXPLAIN DELTA` request adapter bridging `ken-delta` with
//! `ken-compiler::operations` (`F08`: `EF07`).
//!
//! Legacy [`crate::explain_silver_delta`] remains intact for existing v1 delta
//! outputs without requiring an elevated claim. Protected per-grain comparisons
//! use [`admit_explain_delta`] and [`explain_checked_silver_delta`] to verify
//! complete coverage on BOTH ordered `[before, after]` subjects (including lineage)
//! even when aggregate totals agree.

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::containment::CoverageSolverConfig;
use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{EvidenceSubject, ObservationKind, OperationKind};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::operations::{
    AdmittedSubjectCoverageBinding, DeltaComparisonSpec, DeltaSubjectSlot,
    OperationAdmissionOutcome, OperationAdmissionRequest, OperationAdmissionToken,
    OperationEvidenceBundle, OperationFootprintVariant, SubjectEvidenceInput, WhySelector,
    admit_operation,
};
use ken_compiler::trust::{EvidenceVerifier, PinnedCatalogPair, TrustSnapshot, UtcTimestamp};
use ken_compiler::{CheckedAuthorization, ObligationEvidence, QueryIr, RelationMeta, SemanticType};
use ken_exec::{CheckedExecError, CheckedExecutionReceipt, Row, verify_checked_execution_receipt};
use thiserror::Error;

use crate::diff::{DeltaError, DeltaReport, EXPLAIN_DELTA_VERSION, explain_silver_delta};

/// Typed errors returned when executing a coverage-checked `EXPLAIN DELTA` (`F08`: `EF07`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CheckedDeltaError {
    /// Supplied admission token was not minted for [`OperationKind::ExplainDelta`].
    #[error("operation token mismatch: expected {expected:?}, observed {observed:?}")]
    OperationTokenMismatch {
        /// Required operation (`OperationKind::ExplainDelta`).
        expected: OperationKind,
        /// Actual operation bound on the supplied token.
        observed: OperationKind,
    },
    /// Supplied `ExplainDelta` token did not admit [`ObservationKind::Lineage`], which
    /// per-grain Silver delta attribution requires.
    #[error("lineage observation not admitted on ExplainDelta token: admitted {admitted:?}")]
    LineageObservationNotAdmitted {
        /// Ordered observations bound on the supplied token.
        admitted: Vec<ObservationKind>,
    },
    /// Supplied `ExplainDelta` token bound a targeted selector whose scoped execution is
    /// not supported by [`explain_checked_silver_delta`].
    #[error(
        "selector-scoped checked delta execution is not supported (admitted selector digest {selector_digest})"
    )]
    UnsupportedSelectorScope {
        /// Canonical `ken.why-selector/v1` digest bound on the token.
        selector_digest: String,
    },
    /// One of the supplied checked execution receipts disagreed with the token's ordered
    /// subjects or admitted coverage bindings.
    #[error(
        "delta subject binding mismatch on {field}: admitted {expected:?}, observed {observed:?}"
    )]
    SubjectBindingMismatch {
        /// Exact field or subject slot that disagreed.
        field: &'static str,
        /// Expected value bound in the admission token.
        expected: String,
        /// Observed value on the supplied receipt.
        observed: String,
    },
    /// Token explanation version disagreed with [`EXPLAIN_DELTA_VERSION`].
    #[error("explanation version mismatch: expected {expected:?}, observed {observed:?}")]
    ExplanationVersionMismatch {
        /// Expected explanation version (`ken.explain-delta/v1`).
        expected: &'static str,
        /// Version bound on the token.
        observed: Option<String>,
    },
    /// Requested grain fields disagreed with the admitted delta grain fields.
    #[error("grain mismatch: admitted {admitted:?}, requested {requested:?}")]
    GrainMismatch {
        /// Ordered grain fields bound at admission.
        admitted: Vec<String>,
        /// Ordered grain fields passed to execution.
        requested: Vec<String>,
    },
    /// Supplied checked execution receipt failed integrity verification against its output rows.
    #[error("checked execution receipt verification failed for {slot:?} side: {source}")]
    ReceiptIntegrityMismatch {
        /// Ordered delta subject slot (`Before` or `After`).
        slot: DeltaSubjectSlot,
        /// Underlying checked receipt integrity verification failure.
        #[source]
        source: CheckedExecError,
    },
    /// Underlying `EXPLAIN DELTA` contract validation or per-grain diff failed.
    #[error(transparent)]
    Delta(#[from] DeltaError),
}

/// Coverage-checked `EXPLAIN DELTA` report binding the per-grain [`DeltaReport`] to
/// its admitted two-subject [`OperationAdmissionToken`] (`F08`: `EF07`).
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedDeltaReport {
    /// Canonical `ken.operation-admission-token/v1` binding digest.
    pub token_binding_digest: String,
    /// Canonical two-subject `ken.evidence-footprint/v1` digest.
    pub footprint_digest: String,
    /// Ordered `[before, after]` `ken.coverage-decision/v1` digests.
    pub decision_digests: Vec<String>,
    /// Explanation version bound by admission and diff (`ken.explain-delta/v1`).
    pub explanation_version: String,
    /// Underlying per-grain `EXPLAIN DELTA` report.
    pub report: DeltaReport,
}

/// Request adapter inputs for pure checked two-subject `EXPLAIN DELTA` admission (`F08`).
#[derive(Clone, Copy)]
pub struct DeltaCoverageRequest<'a> {
    /// Typed `data-query-ir/v1` plan compared across both cuts.
    pub ir: &'a QueryIr,
    /// Ordered earlier / baseline subject (`subjects[0]`).
    pub before_subject: &'a EvidenceSubject,
    /// Ordered later / comparison subject (`subjects[1]`).
    pub after_subject: &'a EvidenceSubject,
    /// Ordered Silver grain fields compared per grain.
    pub grain_fields: &'a [String],
    /// Optional targeted selector restricting the delta explanation scope.
    pub selector: Option<&'a WhySelector>,
    /// Semantic relation catalog metadata.
    pub catalog: &'a BTreeMap<String, RelationMeta>,
    /// Pinned base + companion catalog digest pair.
    pub catalog_pair: &'a PinnedCatalogPair,
    /// Optional explicit `(relation, field)` semantic type overrides.
    pub field_types: &'a BTreeMap<(String, String), SemanticType>,
    /// Coverage manifest, claims, and cut-bound adapter for `before_subject` (`None` if unavailable).
    pub before_evidence: Option<SubjectEvidenceInput<'a>>,
    /// Coverage manifest, claims, and cut-bound adapter for `after_subject` (`None` if unavailable).
    pub after_evidence: Option<SubjectEvidenceInput<'a>>,
    /// Optional observation that aggregate totals agreed — never discharges missing population.
    pub observed_values_equal: Option<bool>,
    /// Pinned offline trust snapshot.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Audience grant, scope binding, authorized relations, and diagnostic disclosure policy.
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

/// Builds a canonical [`OperationFootprintVariant::ExplainDelta`] binding ordered
/// `[before_subject, after_subject]`, [`EXPLAIN_DELTA_VERSION`], grain fields, and
/// mandatory lineage coverage.
#[must_use]
pub fn build_delta_operation_variant(
    before_subject: &EvidenceSubject,
    after_subject: &EvidenceSubject,
    grain_fields: &[String],
    selector: Option<&WhySelector>,
) -> OperationFootprintVariant {
    OperationFootprintVariant::ExplainDelta {
        spec: Box::new(DeltaComparisonSpec {
            before_subject: before_subject.clone(),
            after_subject: after_subject.clone(),
            explanation_version: EXPLAIN_DELTA_VERSION.to_owned(),
            grain_fields: grain_fields.to_vec(),
            selector: selector.cloned(),
            require_lineage: true,
        }),
    }
}

/// Pure checked admission for a two-subject per-grain `EXPLAIN DELTA` request (`F08`: `EF07`).
pub fn admit_explain_delta(
    request: &DeltaCoverageRequest<'_>,
    verifier: &dyn EvidenceVerifier,
) -> OperationAdmissionOutcome {
    let variant = build_delta_operation_variant(
        request.before_subject,
        request.after_subject,
        request.grain_fields,
        request.selector,
    );
    let op_req = OperationAdmissionRequest {
        ir: request.ir,
        variant: &variant,
        catalog: request.catalog,
        catalog_pair: request.catalog_pair,
        field_types: request.field_types,
        evidence: OperationEvidenceBundle::OrderedPair {
            before: request.before_evidence,
            after: request.after_evidence,
            observed_values_equal: request.observed_values_equal,
        },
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
    admit_operation(&op_req, verifier)
}

/// Runs per-grain Silver diff (`explain_silver_delta`) only after revalidating that `token`
/// was minted specifically for [`OperationKind::ExplainDelta`] with [`ObservationKind::Lineage`]
/// admitted, without an unsupported targeted selector, and that both `from` and `to` are
/// verified [`CheckedExecutionReceipt`]s bound to the exact ordered `[before, after]` subjects,
/// coverage decisions, manifests, witnesses, selected segments, audience, scope, trust snapshot,
/// admission policy, query IR, explanation version, and grain fields (`F08`: `EF07`).
///
/// # Errors
///
/// Returns [`CheckedDeltaError`] on token operation mismatch, missing lineage observation,
/// unsupported selector scope, ordered subject or coverage binding mismatch, version mismatch,
/// grain mismatch, checked receipt integrity failure, or underlying delta failure.
pub fn explain_checked_silver_delta(
    token: &OperationAdmissionToken,
    from: &CheckedExecutionReceipt,
    from_rows: &[Row],
    to: &CheckedExecutionReceipt,
    to_rows: &[Row],
    grain_fields: &[&str],
) -> Result<CheckedDeltaReport, CheckedDeltaError> {
    let ((before, before_binding), (after, after_binding)) = validate_delta_token(token)?;

    let requested_grain: Vec<String> = grain_fields.iter().map(|s| (*s).to_owned()).collect();
    if token.delta_grain_fields() != requested_grain.as_slice() {
        return Err(CheckedDeltaError::GrainMismatch {
            admitted: token.delta_grain_fields().to_vec(),
            requested: requested_grain,
        });
    }

    check_checked_receipt_matches_side(
        DeltaSubjectSlot::Before,
        token,
        before,
        before_binding,
        from,
    )?;
    check_checked_receipt_matches_side(DeltaSubjectSlot::After, token, after, after_binding, to)?;

    verify_checked_execution_receipt(from, from_rows).map_err(|source| {
        CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::Before,
            source,
        }
    })?;
    verify_checked_execution_receipt(to, to_rows).map_err(|source| {
        CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::After,
            source,
        }
    })?;

    let report = explain_silver_delta(
        &from.derivation_receipt,
        from_rows,
        &to.derivation_receipt,
        to_rows,
        grain_fields,
    )?;
    Ok(CheckedDeltaReport {
        token_binding_digest: token.binding_digest().to_owned(),
        footprint_digest: token.footprint_digest().to_owned(),
        decision_digests: token.decision_digests().to_vec(),
        explanation_version: EXPLAIN_DELTA_VERSION.to_owned(),
        report,
    })
}

type DeltaTokenSides<'a> = (
    (&'a EvidenceSubject, &'a AdmittedSubjectCoverageBinding),
    (&'a EvidenceSubject, &'a AdmittedSubjectCoverageBinding),
);

fn validate_delta_token(
    token: &OperationAdmissionToken,
) -> Result<DeltaTokenSides<'_>, CheckedDeltaError> {
    if token.operation() != OperationKind::ExplainDelta {
        return Err(CheckedDeltaError::OperationTokenMismatch {
            expected: OperationKind::ExplainDelta,
            observed: token.operation(),
        });
    }
    if !token
        .requested_observations()
        .contains(&ObservationKind::Lineage)
    {
        return Err(CheckedDeltaError::LineageObservationNotAdmitted {
            admitted: token.requested_observations().to_vec(),
        });
    }
    if token.explanation_version() != Some(EXPLAIN_DELTA_VERSION) {
        return Err(CheckedDeltaError::ExplanationVersionMismatch {
            expected: EXPLAIN_DELTA_VERSION,
            observed: token.explanation_version().map(str::to_owned),
        });
    }
    if let Some(selector_digest) = token.selector_digest() {
        return Err(CheckedDeltaError::UnsupportedSelectorScope {
            selector_digest: selector_digest.to_owned(),
        });
    }
    let subjects = token.ordered_subjects();
    let [before, after] = subjects else {
        return Err(CheckedDeltaError::SubjectBindingMismatch {
            field: "orderedSubjects.len",
            expected: "2".to_owned(),
            observed: subjects.len().to_string(),
        });
    };
    let bindings = token.subject_coverage_bindings();
    let [before_binding, after_binding] = bindings else {
        return Err(CheckedDeltaError::SubjectBindingMismatch {
            field: "subjectCoverageBindings.len",
            expected: "2".to_owned(),
            observed: bindings.len().to_string(),
        });
    };
    let decision_digests = token.decision_digests();
    let [before_decision, after_decision] = decision_digests else {
        return Err(CheckedDeltaError::SubjectBindingMismatch {
            field: "decisionDigests.len",
            expected: "2".to_owned(),
            observed: decision_digests.len().to_string(),
        });
    };
    check_str_binding(
        "before.decisionDigest",
        before_decision,
        before_binding.decision_digest(),
    )?;
    check_str_binding(
        "after.decisionDigest",
        after_decision,
        after_binding.decision_digest(),
    )?;
    Ok(((before, before_binding), (after, after_binding)))
}

const fn side_field(
    slot: DeltaSubjectSlot,
    before: &'static str,
    after: &'static str,
) -> &'static str {
    match slot {
        DeltaSubjectSlot::Before => before,
        DeltaSubjectSlot::After => after,
    }
}

fn check_checked_receipt_matches_side(
    slot: DeltaSubjectSlot,
    token: &OperationAdmissionToken,
    subject: &EvidenceSubject,
    binding: &AdmittedSubjectCoverageBinding,
    receipt: &CheckedExecutionReceipt,
) -> Result<(), CheckedDeltaError> {
    check_derivation_matches_subject(slot, subject, token.query_ir_digest(), receipt)?;
    check_coverage_bindings_match_side(slot, binding, receipt)?;
    check_authority_bindings_match_side(slot, token, binding, receipt)
}

fn check_derivation_matches_subject(
    slot: DeltaSubjectSlot,
    subject: &EvidenceSubject,
    expected_ir_digest: &str,
    receipt: &CheckedExecutionReceipt,
) -> Result<(), CheckedDeltaError> {
    let deriv = &receipt.derivation_receipt;
    check_str_binding(
        side_field(slot, "before.queryIrDigest", "after.queryIrDigest"),
        expected_ir_digest,
        &deriv.query_ir_digest,
    )?;
    check_str_binding(
        side_field(slot, "before.cutDigest", "after.cutDigest"),
        &subject.native_cut_digest,
        &deriv.cut_digest,
    )?;
    check_str_binding(
        side_field(slot, "before.catalogDigest", "after.catalogDigest"),
        &subject.catalog_digest,
        &deriv.catalog_digest,
    )?;
    if deriv.numeric_profile_id != subject.numeric_profile_id
        || deriv.numeric_profile_digest != subject.numeric_profile_digest
    {
        return Err(CheckedDeltaError::SubjectBindingMismatch {
            field: side_field(slot, "before.numericProfile", "after.numericProfile"),
            expected: format!(
                "{}:{}",
                subject.numeric_profile_id, subject.numeric_profile_digest
            ),
            observed: format!(
                "{}:{}",
                deriv.numeric_profile_id, deriv.numeric_profile_digest
            ),
        });
    }
    check_str_binding(
        side_field(slot, "before.executionProfile", "after.executionProfile"),
        &subject.execution_profile,
        &deriv.execution_profile,
    )
}

fn check_coverage_bindings_match_side(
    slot: DeltaSubjectSlot,
    binding: &AdmittedSubjectCoverageBinding,
    receipt: &CheckedExecutionReceipt,
) -> Result<(), CheckedDeltaError> {
    check_str_binding(
        side_field(slot, "before.footprintDigest", "after.footprintDigest"),
        binding.footprint_digest(),
        &receipt.footprint_digest,
    )?;
    check_str_binding(
        side_field(slot, "before.manifestDigest", "after.manifestDigest"),
        binding.manifest_digest(),
        &receipt.manifest_digest,
    )?;
    check_str_binding(
        side_field(slot, "before.decisionDigest", "after.decisionDigest"),
        binding.decision_digest(),
        &receipt.decision_digest,
    )?;
    check_str_binding(
        side_field(
            slot,
            "before.selectedAlternativeId",
            "after.selectedAlternativeId",
        ),
        binding.selected_alternative_id(),
        &receipt.selected_alternative_id,
    )?;
    check_slice_binding(
        side_field(
            slot,
            "before.acceptedWitnessDigests",
            "after.acceptedWitnessDigests",
        ),
        binding.accepted_witness_digests(),
        &receipt.accepted_witness_digests,
    )?;
    check_slice_binding(
        side_field(
            slot,
            "before.selectedSegmentIds",
            "after.selectedSegmentIds",
        ),
        binding.selected_segment_ids(),
        &receipt.selected_segment_ids,
    )?;
    check_slice_binding(
        side_field(
            slot,
            "before.requestedObservations",
            "after.requestedObservations",
        ),
        binding.requested_observations(),
        &receipt.requested_observations,
    )
}

fn check_authority_bindings_match_side(
    slot: DeltaSubjectSlot,
    token: &OperationAdmissionToken,
    binding: &AdmittedSubjectCoverageBinding,
    receipt: &CheckedExecutionReceipt,
) -> Result<(), CheckedDeltaError> {
    check_str_binding(
        side_field(slot, "before.audience", "after.audience"),
        token.audience(),
        &receipt.audience,
    )?;
    check_str_binding(
        side_field(slot, "before.scopeDigest", "after.scopeDigest"),
        binding.scope_digest(),
        &receipt.scope_digest,
    )?;
    check_str_binding(
        side_field(
            slot,
            "before.trustSnapshotDigest",
            "after.trustSnapshotDigest",
        ),
        token.trust_snapshot_digest(),
        &receipt.trust_snapshot_digest,
    )?;
    check_str_binding(
        side_field(
            slot,
            "before.admissionPolicyDigest",
            "after.admissionPolicyDigest",
        ),
        token.admission_policy_digest(),
        &receipt.admission_policy_digest,
    )
}

fn check_str_binding(
    field: &'static str,
    expected: &str,
    observed: &str,
) -> Result<(), CheckedDeltaError> {
    if observed != expected {
        return Err(CheckedDeltaError::SubjectBindingMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}

fn check_slice_binding<T: PartialEq + std::fmt::Debug>(
    field: &'static str,
    expected: &[T],
    observed: &[T],
) -> Result<(), CheckedDeltaError> {
    if observed != expected {
        return Err(CheckedDeltaError::SubjectBindingMismatch {
            field,
            expected: format!("{expected:?}"),
            observed: format!("{observed:?}"),
        });
    }
    Ok(())
}
