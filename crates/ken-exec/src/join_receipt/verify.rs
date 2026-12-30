//! Fail-closed structural, membership, witness, and digest verifiers for `ken.join-receipt/v1` (`V06`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{EXACT_RATIONAL_TAG, ExactInt, decode_exact_rational, domain_digest_hex};
use ken_compiler::containment::canonical_segment_rows_digest_hex;
use ken_compiler::evidence::WitnessCheckResult;
use ken_compiler::join_coverage::compute_demanded_keys_digest;
use ken_compiler::trust::ScopeBinding;
use ken_compiler::{
    CheckedJoinExecutionContext, JOIN_DECISION_DOMAIN, JOIN_EXECUTION_PROFILE_V2,
    JoinCoverageBudget, JoinDirection, JoinKeyTuple, JoinKind, JoinMatchCoverageMode,
    JoinMatchWitness, JoinObligationKind, Layer, join_match_witness_digest_hex,
    validate_join_match_witness,
};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};

use crate::anti_join::AntiJoinOutcome;
use crate::forward_join::{ForwardJoinResult, GrainKey, GrainScalar};
use crate::join_branch::JOIN_BRANCH_ID_PREFIX;
use crate::join_receipt::codec::{
    canonical_join_lineage_digest_hex, canonical_join_result_digest_hex, check_safe_u64,
    compute_join_receipt_digest_hex, decode_join_receipt_json, validate_output_rows_wire,
};
use crate::join_receipt::{
    JOIN_RECEIPT_VERSION, JoinReceipt, JoinReceiptContributor, JoinReceiptError,
    JoinReceiptEvidenceState, JoinReceiptObligation, JoinReceiptObligationStatus,
    JoinReceiptSubjectKind, build_anti_receipt_rows, build_forward_receipt_rows,
    build_receipt_obligations,
};

/// Independently verifies a [`JoinReceipt`], enforcing all structural, profile, ordering,
/// uniqueness, subject-separation, membership-rebuild, absence-basis, and digest invariants.
///
/// Fails closed on forged self-signed receipts: every digest format, sorted list invariant,
/// numeric profile commitment, coverage mode constraint, rebuilt demanded key set `K`,
/// per-row match/absence invariant, and union lineage invariant is enforced independently
/// of the receipt's own signatures/digests.
///
/// # Errors
///
/// Returns [`JoinReceiptError`] on any version, structural, membership, evidence, or digest failure.
pub fn verify_join_receipt(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    if receipt.version != JOIN_RECEIPT_VERSION {
        return Err(JoinReceiptError::UnsupportedVersion {
            found: receipt.version.clone(),
            expected: JOIN_RECEIPT_VERSION,
        });
    }

    validate_top_level_headers(receipt)?;
    validate_metadata(receipt)?;
    validate_ordered_subjects(receipt)?;
    validate_authorized_scope(receipt)?;
    validate_coverage_binding(receipt)?;
    validate_output_rows_wire(&receipt.rows)?;
    verify_digests(receipt)?;

    let (empty_bag_digest, _) =
        canonical_segment_rows_digest_hex(&[]).map_err(|err| JoinReceiptError::Codec {
            detail: format!("failed to compute canonical empty-bag digest: {err}"),
        })?;
    let match_summary = validate_and_rebuild_match_evidence(receipt, &empty_bag_digest)?;
    validate_rows_and_lineages(receipt, &match_summary, &empty_bag_digest)?;
    Ok(())
}

/// Strictly decodes `bytes` as a `ken.join-receipt/v1` JSON document and verifies it
/// with [`verify_join_receipt`].
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if strict JSON decoding or verification fails.
pub fn verify_join_receipt_json(bytes: &[u8]) -> Result<JoinReceipt, JoinReceiptError> {
    let receipt = decode_join_receipt_json(bytes)?;
    verify_join_receipt(&receipt)?;
    Ok(receipt)
}

/// Verifies `receipt` self-consistently and against an independently supplied [`JoinMatchWitness`].
///
/// Rejects witness substitution, altered demanded keys, altered per-key multiplicities, or
/// mismatched catalog/subject/predicate/scope bindings even on a forged self-signed receipt.
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if self-verification fails or any binding disagrees with `match_witness`.
pub fn verify_join_receipt_against_match_witness(
    receipt: &JoinReceipt,
    match_witness: &JoinMatchWitness,
) -> Result<(), JoinReceiptError> {
    let _normalized = verify_and_normalize_match_witness(receipt, match_witness)?;
    Ok(())
}

fn verify_and_normalize_match_witness(
    receipt: &JoinReceipt,
    match_witness: &JoinMatchWitness,
) -> Result<JoinMatchWitness, JoinReceiptError> {
    verify_join_receipt(receipt)?;
    let normalized = validate_join_match_witness(match_witness, &JoinCoverageBudget::DEFAULT)
        .map_err(|err| JoinReceiptError::EvidenceMismatch {
            field: "matchWitness".to_owned(),
            reason: format!("supplied match witness failed validation: {err}"),
        })?;
    if normalized.check_result != WitnessCheckResult::Verified {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "matchWitness.checkResult".to_owned(),
            reason: format!(
                "supplied match witness checkResult must be Verified, found {:?}",
                normalized.check_result
            ),
        });
    }
    let witness_digest = join_match_witness_digest_hex(&normalized, &JoinCoverageBudget::DEFAULT)
        .map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to compute match witness digest: {err}"),
    })?;
    check_eq(
        "coverage.matchWitnessDigest",
        &receipt.coverage.match_witness_digest,
        &witness_digest,
    )?;
    verify_match_witness_header_bindings(receipt, &normalized)?;
    verify_match_witness_coverage_bindings(receipt, &normalized)?;
    Ok(normalized)
}

fn verify_match_witness_header_bindings(
    receipt: &JoinReceipt,
    match_witness: &JoinMatchWitness,
) -> Result<(), JoinReceiptError> {
    check_eq(
        "queryIrDigest",
        &receipt.query_ir_digest,
        &match_witness.query_ir_digest,
    )?;
    check_eq(
        "relationship",
        &receipt.relationship,
        &match_witness.relationship,
    )?;
    check_eq("joinKind", &receipt.join_kind, &match_witness.join_kind)?;
    check_eq("direction", &receipt.direction, &match_witness.direction)?;
    check_eq(
        "orderedSubjects",
        &receipt.ordered_subjects,
        &match_witness.ordered_subjects,
    )?;
    check_eq(
        "baseCatalogDigest",
        &receipt.base_catalog_digest,
        &match_witness.base_catalog_digest,
    )?;
    check_eq(
        "evidenceCatalogDigest",
        &receipt.evidence_catalog_digest,
        &match_witness.evidence_catalog_digest,
    )?;
    check_eq(
        "numericProfileId",
        &receipt.numeric_profile_id,
        &match_witness.numeric_profile_id,
    )?;
    check_eq(
        "numericProfileDigest",
        &receipt.numeric_profile_digest,
        &match_witness.numeric_profile_digest,
    )?;
    check_eq(
        "executionProfile",
        &receipt.execution_profile,
        &match_witness.execution_profile,
    )?;
    check_eq("audience", &receipt.audience, &match_witness.audience)?;
    check_eq(
        "scopeDigest",
        &receipt.scope_digest,
        &match_witness.scope_digest,
    )?;
    Ok(())
}

fn verify_match_witness_coverage_bindings(
    receipt: &JoinReceipt,
    match_witness: &JoinMatchWitness,
) -> Result<(), JoinReceiptError> {
    check_eq(
        "coverage.leftPredicatesDigest",
        &receipt.coverage.left_predicates_digest,
        &match_witness.left_predicates_digest,
    )?;
    check_eq(
        "coverage.rightPredicatesDigest",
        &receipt.coverage.right_predicates_digest,
        &match_witness.right_predicates_digest,
    )?;
    check_eq(
        "coverage.keyDomains",
        &receipt.coverage.key_domains,
        &match_witness.key_domains,
    )?;
    check_eq(
        "coverage.demandedKeysDigest",
        &receipt.coverage.demanded_keys_digest,
        &match_witness.demanded_keys_digest,
    )?;
    check_eq(
        "coverage.coverageMode",
        &receipt.coverage.coverage_mode,
        &match_witness.coverage_mode,
    )?;
    check_eq(
        "coverage.leftFilteredRowCount",
        &receipt.coverage.left_filtered_row_count,
        &match_witness.left_filtered_row_count,
    )?;
    check_eq(
        "matchEvidence.witnessId",
        &receipt.match_evidence.witness_id,
        &match_witness.witness_id,
    )?;
    check_eq(
        "matchEvidence.obligationId",
        &receipt.match_evidence.obligation_id,
        &match_witness.obligation_id,
    )?;
    check_eq(
        "matchEvidence.leftInputContentDigest",
        &receipt.match_evidence.left_input_content_digest,
        &match_witness.left_input_content_digest,
    )?;
    check_eq(
        "matchEvidence.rightFullContentDigest",
        &receipt.match_evidence.right_full_content_digest,
        &match_witness.right_full_content_digest,
    )?;
    check_eq(
        "matchEvidence.rightTotalRowCount",
        &receipt.match_evidence.right_total_row_count,
        &match_witness.right_total_row_count,
    )?;
    check_eq(
        "matchEvidence.keyMultiplicities",
        &receipt.match_evidence.key_multiplicities,
        &match_witness.key_multiplicities,
    )?;
    Ok(())
}

/// Verifies `receipt` self-consistently and against the exact [`CheckedJoinExecutionContext`],
/// [`JoinMatchWitness`], and [`ForwardJoinResult`] that produced it.
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if verification fails or any binding, row value, match state,
/// absence witness, null-key explanation, or lineage reference disagrees.
pub fn verify_join_receipt_against_forward_result(
    receipt: &JoinReceipt,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    result: &ForwardJoinResult,
) -> Result<(), JoinReceiptError> {
    verify_join_receipt_against_forward_result_with_subject(
        receipt,
        checked,
        match_witness,
        result,
        &JoinReceiptSubjectKind::Observed,
    )
}

pub(crate) fn verify_hypothetical_join_receipt_against_forward_result(
    receipt: &JoinReceipt,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    result: &ForwardJoinResult,
    expected_subject_kind: &JoinReceiptSubjectKind,
) -> Result<(), JoinReceiptError> {
    if !matches!(
        expected_subject_kind,
        JoinReceiptSubjectKind::Hypothetical { .. }
    ) {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "subjectKind".to_owned(),
            reason: "hypothetical join verifier requires Hypothetical subjectKind".to_owned(),
        });
    }
    verify_join_receipt_against_forward_result_with_subject(
        receipt,
        checked,
        match_witness,
        result,
        expected_subject_kind,
    )
}

fn verify_join_receipt_against_forward_result_with_subject(
    receipt: &JoinReceipt,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    result: &ForwardJoinResult,
    expected_subject_kind: &JoinReceiptSubjectKind,
) -> Result<(), JoinReceiptError> {
    let normalized = verify_and_normalize_match_witness(receipt, match_witness)?;
    verify_receipt_against_checked_context(receipt, checked, expected_subject_kind)?;
    check_eq(
        "queryIrDigest",
        &receipt.query_ir_digest,
        &result.query_ir_digest,
    )?;
    check_eq(
        "coverage.contextBindingDigest",
        &receipt.coverage.context_binding_digest,
        &result.context_binding_digest,
    )?;
    check_eq(
        "coverage.leftWitnessDigest",
        &receipt.coverage.left_witness_digest,
        &result.left_witness_digest,
    )?;
    check_eq(
        "coverage.matchWitnessDigest",
        &receipt.coverage.match_witness_digest,
        &result.match_witness_digest,
    )?;
    check_eq("relationship", &receipt.relationship, &result.relationship)?;
    check_eq("joinKind", &receipt.join_kind, &result.kind)?;
    check_eq("direction", &receipt.direction, &result.direction)?;

    let built = build_forward_receipt_rows(result, &normalized)?;
    check_eq("rows", &receipt.rows, &built.rows)?;
    check_eq("rowLineages", &receipt.row_lineages, &built.row_lineages)?;
    check_eq("lineageRefs", &receipt.lineage_refs, &built.lineage_refs)?;
    Ok(())
}

/// Verifies `receipt` self-consistently and against the exact [`CheckedJoinExecutionContext`],
/// [`JoinMatchWitness`], and [`AntiJoinOutcome`] that produced it.
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if verification fails or any binding, row value, absence basis,
/// or left lineage reference disagrees.
pub fn verify_join_receipt_against_anti_outcome(
    receipt: &JoinReceipt,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    outcome: &AntiJoinOutcome,
) -> Result<(), JoinReceiptError> {
    verify_join_receipt_against_anti_outcome_with_subject(
        receipt,
        checked,
        match_witness,
        outcome,
        &JoinReceiptSubjectKind::Observed,
    )
}

pub(crate) fn verify_hypothetical_join_receipt_against_anti_outcome(
    receipt: &JoinReceipt,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    outcome: &AntiJoinOutcome,
    expected_subject_kind: &JoinReceiptSubjectKind,
) -> Result<(), JoinReceiptError> {
    if !matches!(
        expected_subject_kind,
        JoinReceiptSubjectKind::Hypothetical { .. }
    ) {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "subjectKind".to_owned(),
            reason: "hypothetical join verifier requires Hypothetical subjectKind".to_owned(),
        });
    }
    verify_join_receipt_against_anti_outcome_with_subject(
        receipt,
        checked,
        match_witness,
        outcome,
        expected_subject_kind,
    )
}

fn verify_join_receipt_against_anti_outcome_with_subject(
    receipt: &JoinReceipt,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    outcome: &AntiJoinOutcome,
    expected_subject_kind: &JoinReceiptSubjectKind,
) -> Result<(), JoinReceiptError> {
    let normalized = verify_and_normalize_match_witness(receipt, match_witness)?;
    verify_receipt_against_checked_context(receipt, checked, expected_subject_kind)?;
    check_eq("joinKind", &receipt.join_kind, &JoinKind::Anti)?;
    check_eq(
        "queryIrDigest",
        &receipt.query_ir_digest,
        &outcome.query_ir_digest,
    )?;
    check_eq(
        "coverage.contextBindingDigest",
        &receipt.coverage.context_binding_digest,
        &outcome.context_binding_digest,
    )?;
    check_eq(
        "coverage.matchWitnessDigest",
        &receipt.coverage.match_witness_digest,
        &outcome.match_witness_digest,
    )?;
    check_eq("relationship", &receipt.relationship, &outcome.relationship)?;
    check_eq("direction", &receipt.direction, &outcome.direction)?;

    let built = build_anti_receipt_rows(checked, outcome, &normalized)?;
    check_eq("rows", &receipt.rows, &built.rows)?;
    check_eq("rowLineages", &receipt.row_lineages, &built.row_lineages)?;
    check_eq("lineageRefs", &receipt.lineage_refs, &built.lineage_refs)?;
    Ok(())
}

fn verify_receipt_against_checked_context(
    receipt: &JoinReceipt,
    checked: &CheckedJoinExecutionContext,
    expected_subject_kind: &JoinReceiptSubjectKind,
) -> Result<(), JoinReceiptError> {
    if receipt.subject_kind != *expected_subject_kind {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "subjectKind".to_owned(),
            reason: "join receipt subjectKind did not match expected execution subject".to_owned(),
        });
    }
    check_eq(
        "coverage.contextBindingDigest",
        &receipt.coverage.context_binding_digest,
        &checked.binding_digest().to_owned(),
    )?;
    check_eq(
        "coverage.decisionDigest",
        &receipt.coverage.decision_digest,
        &checked.decision_digest().to_owned(),
    )?;
    check_eq(
        "coverage.leftWitnessDigest",
        &receipt.coverage.left_witness_digest,
        &checked.left_witness_digest().to_owned(),
    )?;
    check_eq(
        "coverage.matchWitnessDigest",
        &receipt.coverage.match_witness_digest,
        &checked.match_witness_digest().to_owned(),
    )?;
    check_eq(
        "coverage.trustSnapshotDigest",
        &receipt.coverage.trust_snapshot_digest,
        &checked.trust_snapshot_digest().to_owned(),
    )?;
    check_eq(
        "coverage.admissionPolicyDigest",
        &receipt.coverage.admission_policy_digest,
        &checked.admission_policy_digest().to_owned(),
    )?;
    check_eq(
        "populationScope",
        &receipt.population_scope,
        &checked.population_scope().to_owned(),
    )?;
    let expected_scope: Vec<String> = checked.authorized_relations().iter().cloned().collect();
    check_eq(
        "authorizedScope",
        &receipt.authorized_scope,
        &expected_scope,
    )?;
    let expected_obligations = build_receipt_obligations(checked);
    check_eq(
        "coverage.obligations",
        &receipt.coverage.obligations,
        &expected_obligations,
    )?;
    Ok(())
}

fn validate_top_level_headers(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    validate_sha256_hex(&receipt.receipt_digest, "receiptDigest")?;
    validate_sha256_hex(&receipt.result_digest, "resultDigest")?;
    validate_sha256_hex(&receipt.lineage_digest, "lineageDigest")?;
    validate_sha256_hex(&receipt.query_ir_digest, "queryIrDigest")?;
    validate_sha256_hex(&receipt.base_catalog_digest, "baseCatalogDigest")?;
    validate_sha256_hex(&receipt.evidence_catalog_digest, "evidenceCatalogDigest")?;
    validate_sha256_hex(&receipt.numeric_profile_digest, "numericProfileDigest")?;
    validate_sha256_hex(&receipt.scope_digest, "scopeDigest")?;

    let profile = parse_ratified_numeric_profile(&receipt.numeric_profile_id)?;
    let expected_numeric_digest =
        profile_digest_hex(profile).map_err(|err| JoinReceiptError::Codec {
            detail: format!("failed to digest numeric profile: {err}"),
        })?;
    if receipt.numeric_profile_digest != expected_numeric_digest {
        return Err(JoinReceiptError::StructuralViolation {
            field: "numericProfileDigest".to_owned(),
            reason: format!(
                "numericProfileDigest does not match ratified profile {:?}",
                receipt.numeric_profile_id
            ),
        });
    }

    if receipt.execution_profile != JOIN_EXECUTION_PROFILE_V2 {
        return Err(JoinReceiptError::StructuralViolation {
            field: "executionProfile".to_owned(),
            reason: format!(
                "expected {:?}, found {:?}",
                JOIN_EXECUTION_PROFILE_V2, receipt.execution_profile
            ),
        });
    }

    validate_non_blank_no_nul(&receipt.relationship, "relationship")?;
    validate_non_blank_no_nul(&receipt.audience, "audience")?;
    validate_non_blank_no_nul(&receipt.population_scope, "populationScope")?;

    let scope_binding =
        ScopeBinding::new(&receipt.audience, &receipt.population_scope).map_err(|err| {
            JoinReceiptError::StructuralViolation {
                field: "populationScope".to_owned(),
                reason: format!("invalid scope binding: {err}"),
            }
        })?;
    if scope_binding.scope_digest() != receipt.scope_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "scopeDigest".to_owned(),
            reason: format!(
                "recomputed scopeDigest {} disagreed with receipt {}",
                scope_binding.scope_digest(),
                receipt.scope_digest
            ),
        });
    }

    if matches!(receipt.join_kind, JoinKind::Inner | JoinKind::Left)
        && receipt.direction != JoinDirection::Forward
    {
        return Err(JoinReceiptError::StructuralViolation {
            field: "direction".to_owned(),
            reason: format!(
                "{:?} joins require Forward direction; only Anti joins may reverse",
                receipt.join_kind
            ),
        });
    }

    if let JoinReceiptSubjectKind::Hypothetical {
        scenario_id,
        scenario_digest,
        baseline_receipt_digest,
    } = &receipt.subject_kind
    {
        validate_non_blank_no_nul(scenario_id, "subjectKind.scenarioId")?;
        validate_sha256_hex(scenario_digest, "subjectKind.scenarioDigest")?;
        validate_sha256_hex(baseline_receipt_digest, "subjectKind.baselineReceiptDigest")?;
        if baseline_receipt_digest == &receipt.receipt_digest {
            return Err(JoinReceiptError::StructuralViolation {
                field: "subjectKind.baselineReceiptDigest".to_owned(),
                reason: "hypothetical baselineReceiptDigest must not equal receiptDigest"
                    .to_owned(),
            });
        }
    }

    Ok(())
}

fn validate_metadata(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    check_safe_u64(receipt.metadata.elapsed_ms, "metadata.elapsedMs")?;
    if receipt.metadata.invocation_id.contains('\0') {
        return Err(JoinReceiptError::StructuralViolation {
            field: "metadata.invocationId".to_owned(),
            reason: "value must not contain NUL bytes".to_owned(),
        });
    }
    if receipt.metadata.physical_plan_id.contains('\0') {
        return Err(JoinReceiptError::StructuralViolation {
            field: "metadata.physicalPlanId".to_owned(),
            reason: "value must not contain NUL bytes".to_owned(),
        });
    }
    Ok(())
}

fn validate_ordered_subjects(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    let [left, right] = &receipt.ordered_subjects;
    for (label, subj) in [("orderedSubjects[0]", left), ("orderedSubjects[1]", right)] {
        if subj.layer != Layer::Silver {
            return Err(JoinReceiptError::StructuralViolation {
                field: format!("{label}.layer"),
                reason: format!("join subjects must be Silver layer, found {:?}", subj.layer),
            });
        }
        validate_non_blank_no_nul(&subj.relation, &format!("{label}.relation"))?;
        validate_non_blank_no_nul(&subj.provider_kind, &format!("{label}.providerKind"))?;
        validate_non_blank_no_nul(&subj.namespace, &format!("{label}.namespace"))?;
        validate_sha256_hex(&subj.native_cut_digest, &format!("{label}.nativeCutDigest"))?;
        validate_non_blank_no_nul(&subj.resolver_version, &format!("{label}.resolverVersion"))?;
        validate_non_blank_no_nul(&subj.branch_id, &format!("{label}.branchId"))?;
    }

    if left.relation == right.relation {
        return Err(JoinReceiptError::StructuralViolation {
            field: "orderedSubjects".to_owned(),
            reason: format!(
                "left and right relations must be distinct Silver relations, both were {:?}",
                left.relation
            ),
        });
    }
    if left.provider_kind != right.provider_kind {
        return Err(JoinReceiptError::StructuralViolation {
            field: "orderedSubjects".to_owned(),
            reason: "left and right subjects must share the same providerKind".to_owned(),
        });
    }
    if left.namespace != right.namespace {
        return Err(JoinReceiptError::StructuralViolation {
            field: "orderedSubjects".to_owned(),
            reason: "left and right subjects must share the same namespace".to_owned(),
        });
    }
    if left.native_cut_digest != right.native_cut_digest {
        return Err(JoinReceiptError::StructuralViolation {
            field: "orderedSubjects".to_owned(),
            reason: "left and right subjects must share the same nativeCutDigest".to_owned(),
        });
    }
    if left.cut_timestamp != right.cut_timestamp {
        return Err(JoinReceiptError::StructuralViolation {
            field: "orderedSubjects".to_owned(),
            reason: "left and right subjects must share the same cutTimestamp".to_owned(),
        });
    }
    if left.resolver_version != right.resolver_version {
        return Err(JoinReceiptError::StructuralViolation {
            field: "orderedSubjects".to_owned(),
            reason: "left and right subjects must share the same resolverVersion".to_owned(),
        });
    }
    if left.branch_id != right.branch_id {
        return Err(JoinReceiptError::StructuralViolation {
            field: "orderedSubjects".to_owned(),
            reason: "left and right subjects must share the same branchId".to_owned(),
        });
    }
    match &receipt.subject_kind {
        JoinReceiptSubjectKind::Observed => {
            for (label, subj) in [("orderedSubjects[0]", left), ("orderedSubjects[1]", right)] {
                if subj.branch_id.starts_with(JOIN_BRANCH_ID_PREFIX) {
                    return Err(JoinReceiptError::StructuralViolation {
                        field: format!("{label}.branchId"),
                        reason: format!(
                            "observed join receipt must not use hypothetical branchId prefix {JOIN_BRANCH_ID_PREFIX:?}"
                        ),
                    });
                }
            }
        }
        JoinReceiptSubjectKind::Hypothetical {
            scenario_digest, ..
        } => {
            let expected_branch_id = format!("{JOIN_BRANCH_ID_PREFIX}{scenario_digest}");
            for (label, subj) in [("orderedSubjects[0]", left), ("orderedSubjects[1]", right)] {
                if subj.branch_id != expected_branch_id {
                    return Err(JoinReceiptError::StructuralViolation {
                        field: format!("{label}.branchId"),
                        reason: format!(
                            "hypothetical join receipt branchId must equal {expected_branch_id:?}, found {:?}",
                            subj.branch_id
                        ),
                    });
                }
            }
            if scenario_digest == &left.native_cut_digest {
                return Err(JoinReceiptError::StructuralViolation {
                    field: "subjectKind.scenarioDigest".to_owned(),
                    reason: "hypothetical scenarioDigest must not equal nativeCutDigest".to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn validate_authorized_scope(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    if receipt.authorized_scope.is_empty() {
        return Err(JoinReceiptError::StructuralViolation {
            field: "authorizedScope".to_owned(),
            reason: "authorizedScope must not be empty".to_owned(),
        });
    }
    for (idx, scope) in receipt.authorized_scope.iter().enumerate() {
        validate_non_blank_no_nul(scope, &format!("authorizedScope[{idx}]"))?;
    }
    validate_strictly_sorted_unique(&receipt.authorized_scope, "authorizedScope")?;
    for (idx, subj) in receipt.ordered_subjects.iter().enumerate() {
        if receipt
            .authorized_scope
            .binary_search(&subj.relation)
            .is_err()
        {
            return Err(JoinReceiptError::StructuralViolation {
                field: "authorizedScope".to_owned(),
                reason: format!(
                    "authorizedScope must include orderedSubjects[{idx}].relation {:?}",
                    subj.relation
                ),
            });
        }
    }
    Ok(())
}

fn validate_coverage_binding(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    let cov = &receipt.coverage;
    validate_sha256_hex(&cov.context_binding_digest, "coverage.contextBindingDigest")?;
    validate_sha256_hex(&cov.decision_digest, "coverage.decisionDigest")?;
    validate_sha256_hex(&cov.left_witness_digest, "coverage.leftWitnessDigest")?;
    validate_sha256_hex(&cov.match_witness_digest, "coverage.matchWitnessDigest")?;
    validate_sha256_hex(&cov.trust_snapshot_digest, "coverage.trustSnapshotDigest")?;
    validate_sha256_hex(
        &cov.admission_policy_digest,
        "coverage.admissionPolicyDigest",
    )?;
    validate_sha256_hex(&cov.left_predicates_digest, "coverage.leftPredicatesDigest")?;
    validate_sha256_hex(
        &cov.right_predicates_digest,
        "coverage.rightPredicatesDigest",
    )?;
    validate_sha256_hex(&cov.demanded_keys_digest, "coverage.demandedKeysDigest")?;
    check_safe_u64(cov.left_filtered_row_count, "coverage.leftFilteredRowCount")?;

    let expected_decision_digest = compute_expected_decision_digest(receipt)?;
    if cov.decision_digest != expected_decision_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "coverage.decisionDigest".to_owned(),
            reason: format!(
                "recomputed decisionDigest {expected_decision_digest} disagreed with receipt {}",
                cov.decision_digest
            ),
        });
    }

    validate_key_domains(cov)?;
    validate_obligations(receipt)?;
    Ok(())
}

fn compute_expected_decision_digest(receipt: &JoinReceipt) -> Result<String, JoinReceiptError> {
    let cov = &receipt.coverage;
    let payload = serde_json::json!({
        "queryIrDigest": receipt.query_ir_digest,
        "status": "established",
        "leftWitnessDigest": cov.left_witness_digest,
        "matchWitnessDigest": cov.match_witness_digest,
        "demandedKeysDigest": cov.demanded_keys_digest,
        "coverageMode": cov.coverage_mode,
        "trustSnapshotDigest": cov.trust_snapshot_digest,
        "admissionPolicyDigest": cov.admission_policy_digest,
    });
    domain_digest_hex(JOIN_DECISION_DOMAIN, &payload).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to recompute decisionDigest: {err}"),
    })
}

fn validate_key_domains(
    cov: &crate::join_receipt::JoinReceiptCoverageBinding,
) -> Result<(), JoinReceiptError> {
    if cov.key_domains.is_empty() {
        return Err(JoinReceiptError::StructuralViolation {
            field: "coverage.keyDomains".to_owned(),
            reason: "keyDomains must not be empty".to_owned(),
        });
    }
    let mut left_seen = BTreeSet::new();
    let mut right_seen = BTreeSet::new();
    for (idx, kd) in cov.key_domains.iter().enumerate() {
        validate_non_blank_no_nul(
            &kd.left_field,
            &format!("coverage.keyDomains[{idx}].leftField"),
        )?;
        validate_non_blank_no_nul(
            &kd.right_field,
            &format!("coverage.keyDomains[{idx}].rightField"),
        )?;
        validate_non_blank_no_nul(
            &kd.physical_type,
            &format!("coverage.keyDomains[{idx}].physicalType"),
        )?;
        validate_non_blank_no_nul(
            &kd.identity_domain,
            &format!("coverage.keyDomains[{idx}].identityDomain"),
        )?;
        if !left_seen.insert(kd.left_field.as_str()) {
            return Err(JoinReceiptError::StructuralViolation {
                field: format!("coverage.keyDomains[{idx}].leftField"),
                reason: format!("duplicate left key field {:?}", kd.left_field),
            });
        }
        if !right_seen.insert(kd.right_field.as_str()) {
            return Err(JoinReceiptError::StructuralViolation {
                field: format!("coverage.keyDomains[{idx}].rightField"),
                reason: format!("duplicate right key field {:?}", kd.right_field),
            });
        }
    }
    Ok(())
}

fn validate_obligations(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    let cov = &receipt.coverage;
    if cov.obligations.is_empty() {
        return Err(JoinReceiptError::StructuralViolation {
            field: "coverage.obligations".to_owned(),
            reason: "obligations must not be empty".to_owned(),
        });
    }
    let mut has_left_obl = false;
    let mut has_match_obl = false;
    let left_rel = &receipt.ordered_subjects[0].relation;
    let right_rel = &receipt.ordered_subjects[1].relation;

    for (idx, obl) in cov.obligations.iter().enumerate() {
        validate_single_obligation(obl, idx)?;
        if receipt
            .authorized_scope
            .binary_search(&obl.relation)
            .is_err()
        {
            return Err(JoinReceiptError::StructuralViolation {
                field: format!("coverage.obligations[{idx}].relation"),
                reason: format!(
                    "obligation relation {:?} is not present in authorizedScope",
                    obl.relation
                ),
            });
        }
        match obl.kind {
            JoinObligationKind::LeftPopulationCoverage => {
                if obl.relation != *left_rel {
                    return Err(JoinReceiptError::StructuralViolation {
                        field: format!("coverage.obligations[{idx}].relation"),
                        reason: format!(
                            "LeftPopulationCoverage obligation must target left subject {:?}, found {:?}",
                            left_rel, obl.relation
                        ),
                    });
                }
                if obl
                    .accepted_witness_digests
                    .binary_search(&cov.left_witness_digest)
                    .is_ok()
                {
                    has_left_obl = true;
                }
            }
            JoinObligationKind::AlignedMatchCoverage => {
                if obl.relation != *right_rel {
                    return Err(JoinReceiptError::StructuralViolation {
                        field: format!("coverage.obligations[{idx}].relation"),
                        reason: format!(
                            "AlignedMatchCoverage obligation must target right subject {:?}, found {:?}",
                            right_rel, obl.relation
                        ),
                    });
                }
                if obl.obligation_id == receipt.match_evidence.obligation_id
                    && obl
                        .accepted_witness_digests
                        .binary_search(&cov.match_witness_digest)
                        .is_ok()
                {
                    has_match_obl = true;
                }
            }
        }
    }

    if cov
        .obligations
        .windows(2)
        .any(|pair| pair[0].obligation_id >= pair[1].obligation_id)
    {
        return Err(JoinReceiptError::StructuralViolation {
            field: "coverage.obligations".to_owned(),
            reason: "obligations must be strictly sorted and unique by obligationId".to_owned(),
        });
    }

    if !has_left_obl {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "coverage.obligations".to_owned(),
            reason:
                "missing Established LeftPopulationCoverage obligation binding leftWitnessDigest"
                    .to_owned(),
        });
    }
    if !has_match_obl {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "coverage.obligations".to_owned(),
            reason:
                "missing Established AlignedMatchCoverage obligation binding matchWitnessDigest"
                    .to_owned(),
        });
    }
    Ok(())
}

fn validate_single_obligation(
    obl: &JoinReceiptObligation,
    idx: usize,
) -> Result<(), JoinReceiptError> {
    validate_non_blank_no_nul(
        &obl.obligation_id,
        &format!("coverage.obligations[{idx}].obligationId"),
    )?;
    validate_non_blank_no_nul(
        &obl.relation,
        &format!("coverage.obligations[{idx}].relation"),
    )?;
    validate_non_blank_no_nul(
        &obl.reason_code,
        &format!("coverage.obligations[{idx}].reasonCode"),
    )?;
    if obl.status != JoinReceiptObligationStatus::Established {
        return Err(JoinReceiptError::StructuralViolation {
            field: format!("coverage.obligations[{idx}].status"),
            reason: format!(
                "obligation must be Established on a join receipt, found {:?}",
                obl.status
            ),
        });
    }
    if obl.accepted_witness_digests.is_empty() {
        return Err(JoinReceiptError::StructuralViolation {
            field: format!("coverage.obligations[{idx}].acceptedWitnessDigests"),
            reason: "acceptedWitnessDigests must not be empty".to_owned(),
        });
    }
    for (w_idx, digest) in obl.accepted_witness_digests.iter().enumerate() {
        validate_sha256_hex(
            digest,
            &format!("coverage.obligations[{idx}].acceptedWitnessDigests[{w_idx}]"),
        )?;
    }
    validate_strictly_sorted_unique(
        &obl.accepted_witness_digests,
        &format!("coverage.obligations[{idx}].acceptedWitnessDigests"),
    )?;
    Ok(())
}

struct MatchEvidenceSummary<'a> {
    key_lookup: BTreeMap<&'a JoinKeyTuple, (u64, &'a str)>,
    has_positive_right_match: bool,
}

fn validate_and_rebuild_match_evidence<'a>(
    receipt: &'a JoinReceipt,
    empty_bag_digest: &str,
) -> Result<MatchEvidenceSummary<'a>, JoinReceiptError> {
    validate_match_evidence_mode(receipt, empty_bag_digest)?;

    let me = &receipt.match_evidence;
    let key_count = u64::try_from(me.key_multiplicities.len()).unwrap_or(u64::MAX);
    if key_count > receipt.coverage.left_filtered_row_count {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "matchEvidence.keyMultiplicities".to_owned(),
            reason: format!(
                "demanded key count {key_count} exceeded leftFilteredRowCount {}",
                receipt.coverage.left_filtered_row_count
            ),
        });
    }

    let expected_arity = receipt.coverage.key_domains.len();
    let mut keys = Vec::with_capacity(me.key_multiplicities.len());
    let mut lookup = BTreeMap::new();
    let mut total_right_matches: u64 = 0;
    let mut has_positive_right_match = false;

    for (idx, entry) in me.key_multiplicities.iter().enumerate() {
        validate_key_multiplicity_entry(
            receipt,
            entry,
            idx,
            expected_arity,
            empty_bag_digest,
            idx.checked_sub(1)
                .and_then(|prev| me.key_multiplicities.get(prev)),
        )?;
        total_right_matches = total_right_matches
            .checked_add(entry.right_match_count)
            .ok_or_else(|| JoinReceiptError::StructuralViolation {
                field: "matchEvidence.keyMultiplicities".to_owned(),
                reason: "sum of rightMatchCount overflowed u64".to_owned(),
            })?;
        if entry.right_match_count > 0 {
            has_positive_right_match = true;
        }
        keys.push(entry.key.clone());
        lookup.insert(
            &entry.key,
            (entry.right_match_count, entry.right_bag_digest.as_str()),
        );
    }

    if receipt.coverage.coverage_mode == JoinMatchCoverageMode::FullRightRelation
        && let Some(right_total) = me.right_total_row_count
        && total_right_matches > right_total
    {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "matchEvidence.rightTotalRowCount".to_owned(),
            reason: format!(
                "sum of rightMatchCount {total_right_matches} exceeded rightTotalRowCount {right_total}"
            ),
        });
    }

    let rebuilt_demanded_digest = compute_demanded_keys_digest(
        &receipt.ordered_subjects[0].relation,
        &receipt.ordered_subjects[1].relation,
        &receipt.coverage.key_domains,
        &receipt.coverage.left_predicates_digest,
        &keys,
    )
    .map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to rebuild demanded keys digest: {err}"),
    })?;
    if receipt.coverage.demanded_keys_digest != rebuilt_demanded_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "coverage.demandedKeysDigest".to_owned(),
            reason: format!(
                "rebuilt demandedKeysDigest {rebuilt_demanded_digest} disagreed with receipt {}",
                receipt.coverage.demanded_keys_digest
            ),
        });
    }

    Ok(MatchEvidenceSummary {
        key_lookup: lookup,
        has_positive_right_match,
    })
}

fn validate_key_multiplicity_entry(
    receipt: &JoinReceipt,
    entry: &ken_compiler::JoinKeyMultiplicity,
    idx: usize,
    expected_arity: usize,
    empty_bag_digest: &str,
    prev: Option<&ken_compiler::JoinKeyMultiplicity>,
) -> Result<(), JoinReceiptError> {
    validate_key_tuple(
        &entry.key,
        expected_arity,
        &format!("matchEvidence.keyMultiplicities[{idx}].key"),
    )?;
    check_safe_u64(
        entry.right_match_count,
        &format!("matchEvidence.keyMultiplicities[{idx}].rightMatchCount"),
    )?;
    validate_sha256_hex(
        &entry.right_bag_digest,
        &format!("matchEvidence.keyMultiplicities[{idx}].rightBagDigest"),
    )?;
    if entry.right_match_count == 0 && entry.right_bag_digest != empty_bag_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("matchEvidence.keyMultiplicities[{idx}].rightBagDigest"),
            reason: "zero-match key multiplicity must bind the canonical empty-bag digest"
                .to_owned(),
        });
    }
    if entry.right_match_count > 0 && entry.right_bag_digest == empty_bag_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("matchEvidence.keyMultiplicities[{idx}].rightBagDigest"),
            reason: "non-zero match count cannot bind the canonical empty-bag digest".to_owned(),
        });
    }
    if receipt.direction == JoinDirection::Forward && entry.right_match_count > 1 {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("matchEvidence.keyMultiplicities[{idx}].rightMatchCount"),
            reason: format!(
                "forward MANY_TO_ONE join forbids rightMatchCount {} > 1",
                entry.right_match_count
            ),
        });
    }
    if let Some(prev_entry) = prev
        && prev_entry.key >= entry.key
    {
        return Err(JoinReceiptError::StructuralViolation {
            field: "matchEvidence.keyMultiplicities".to_owned(),
            reason: "keyMultiplicities must be strictly sorted and unique by key".to_owned(),
        });
    }
    Ok(())
}

fn validate_match_evidence_mode(
    receipt: &JoinReceipt,
    empty_bag_digest: &str,
) -> Result<(), JoinReceiptError> {
    let me = &receipt.match_evidence;
    validate_non_blank_no_nul(&me.witness_id, "matchEvidence.witnessId")?;
    validate_non_blank_no_nul(&me.obligation_id, "matchEvidence.obligationId")?;
    validate_sha256_hex(
        &me.left_input_content_digest,
        "matchEvidence.leftInputContentDigest",
    )?;

    match receipt.coverage.coverage_mode {
        JoinMatchCoverageMode::FullRightRelation => {
            let Some(ref right_digest) = me.right_full_content_digest else {
                return Err(JoinReceiptError::StructuralViolation {
                    field: "matchEvidence.rightFullContentDigest".to_owned(),
                    reason: "FullRightRelation coverage requires rightFullContentDigest".to_owned(),
                });
            };
            validate_sha256_hex(right_digest, "matchEvidence.rightFullContentDigest")?;
            let Some(total) = me.right_total_row_count else {
                return Err(JoinReceiptError::StructuralViolation {
                    field: "matchEvidence.rightTotalRowCount".to_owned(),
                    reason: "FullRightRelation coverage requires rightTotalRowCount".to_owned(),
                });
            };
            check_safe_u64(total, "matchEvidence.rightTotalRowCount")?;
            if (total == 0) != (right_digest == empty_bag_digest) {
                return Err(JoinReceiptError::EvidenceMismatch {
                    field: "matchEvidence.rightFullContentDigest".to_owned(),
                    reason: "FullRightRelation rightTotalRowCount == 0 must agree with canonical empty-bag rightFullContentDigest".to_owned(),
                });
            }
        }
        JoinMatchCoverageMode::KeyScopedMultiplicities => {
            if me.right_full_content_digest.is_some() || me.right_total_row_count.is_some() {
                return Err(JoinReceiptError::StructuralViolation {
                    field: "matchEvidence.rightFullContentDigest".to_owned(),
                    reason: "KeyScopedMultiplicities must not carry full-right fields".to_owned(),
                });
            }
        }
        JoinMatchCoverageMode::EmptyLeftNoScan => {
            if receipt.coverage.left_filtered_row_count != 0
                || !me.key_multiplicities.is_empty()
                || me.right_full_content_digest.is_some()
                || me.right_total_row_count.is_some()
            {
                return Err(JoinReceiptError::StructuralViolation {
                    field: "coverage.coverageMode".to_owned(),
                    reason:
                        "EmptyLeftNoScan requires zero left rows, empty keyMultiplicities, and no full-right fields"
                            .to_owned(),
                });
            }
        }
    }

    if receipt.coverage.left_filtered_row_count == 0 && !me.key_multiplicities.is_empty() {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "matchEvidence.keyMultiplicities".to_owned(),
            reason: "zero leftFilteredRowCount cannot carry non-empty keyMultiplicities".to_owned(),
        });
    }
    Ok(())
}

struct RowLineageCheckState<'a> {
    seen_left_grains: BTreeSet<&'a GrainKey>,
    expected_left_grain_fields: Option<&'a [String]>,
    expected_right_grain_fields: Option<&'a [String]>,
    total_contributors: u64,
    null_key_contributors: u64,
}

fn validate_row_lineage_envelope(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    if receipt.row_count != receipt.rows.len() {
        return Err(JoinReceiptError::StructuralViolation {
            field: "rowCount".to_owned(),
            reason: format!(
                "rowCount {} does not match rows.len() {}",
                receipt.row_count,
                receipt.rows.len()
            ),
        });
    }
    if receipt.row_lineages.len() != receipt.rows.len() {
        return Err(JoinReceiptError::StructuralViolation {
            field: "rowLineages".to_owned(),
            reason: format!(
                "rowLineages.len() {} does not match rows.len() {}",
                receipt.row_lineages.len(),
                receipt.rows.len()
            ),
        });
    }
    if let Some(first_grouped) = receipt.row_lineages.first().map(|rl| rl.grouped)
        && receipt
            .row_lineages
            .iter()
            .any(|rl| rl.grouped != first_grouped)
    {
        return Err(JoinReceiptError::StructuralViolation {
            field: "rowLineages".to_owned(),
            reason: "rowLineages must have uniform grouped flag across all output rows".to_owned(),
        });
    }
    if (receipt.coverage.coverage_mode == JoinMatchCoverageMode::EmptyLeftNoScan
        || receipt.coverage.left_filtered_row_count == 0)
        && receipt.row_lineages.len() > 1
    {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "rowLineages".to_owned(),
            reason: format!(
                "empty left population receipt permits at most 1 grouped row, found {}",
                receipt.row_lineages.len()
            ),
        });
    }
    let row_count_u64 =
        u64::try_from(receipt.row_count).map_err(|_| JoinReceiptError::StructuralViolation {
            field: "rowCount".to_owned(),
            reason: "rowCount exceeds u64".to_owned(),
        })?;
    check_safe_u64(row_count_u64, "rowCount")
}

fn validate_rows_and_lineages(
    receipt: &JoinReceipt,
    match_summary: &MatchEvidenceSummary<'_>,
    empty_bag_digest: &str,
) -> Result<(), JoinReceiptError> {
    validate_row_lineage_envelope(receipt)?;

    let left_key_fields: Vec<&str> = receipt
        .coverage
        .key_domains
        .iter()
        .map(|kd| kd.left_field.as_str())
        .collect();
    let mut all_refs = BTreeSet::new();
    let mut state = RowLineageCheckState {
        seen_left_grains: BTreeSet::new(),
        expected_left_grain_fields: None,
        expected_right_grain_fields: None,
        total_contributors: 0,
        null_key_contributors: 0,
    };

    for (row_idx, row_lineage) in receipt.row_lineages.iter().enumerate() {
        validate_single_row_lineage(
            receipt,
            row_lineage,
            row_idx,
            &left_key_fields,
            match_summary,
            empty_bag_digest,
            &mut state,
        )?;
        all_refs.extend(row_lineage.evidence_refs.iter().cloned());
    }

    if state.total_contributors > receipt.coverage.left_filtered_row_count {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "rowLineages".to_owned(),
            reason: format!(
                "total contributors {} exceeded leftFilteredRowCount {}",
                state.total_contributors, receipt.coverage.left_filtered_row_count
            ),
        });
    }

    let key_count =
        u64::try_from(receipt.match_evidence.key_multiplicities.len()).unwrap_or(u64::MAX);
    if key_count.saturating_add(state.null_key_contributors)
        > receipt.coverage.left_filtered_row_count
    {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "rowLineages".to_owned(),
            reason: format!(
                "demanded key count {key_count} plus NullJoinKey contributors {} exceeded leftFilteredRowCount {}",
                state.null_key_contributors, receipt.coverage.left_filtered_row_count
            ),
        });
    }

    validate_string_list(&receipt.lineage_refs, "lineageRefs")?;
    let expected_lineage_refs: Vec<String> = all_refs.into_iter().collect();
    if receipt.lineage_refs != expected_lineage_refs {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: "lineageRefs".to_owned(),
            reason: "top-level lineageRefs does not equal union of rowLineages evidenceRefs"
                .to_owned(),
        });
    }

    Ok(())
}

fn validate_single_row_lineage<'a>(
    receipt: &'a JoinReceipt,
    row_lineage: &'a crate::join_receipt::JoinReceiptRowLineage,
    row_idx: usize,
    left_key_fields: &[&str],
    match_summary: &MatchEvidenceSummary<'_>,
    empty_bag_digest: &str,
    state: &mut RowLineageCheckState<'a>,
) -> Result<(), JoinReceiptError> {
    if !row_lineage.grouped && row_lineage.contributors.len() != 1 {
        return Err(JoinReceiptError::StructuralViolation {
            field: format!("rowLineages[{row_idx}].contributors"),
            reason: format!(
                "ungrouped row must have exactly 1 contributor, found {}",
                row_lineage.contributors.len()
            ),
        });
    }
    if row_lineage.grouped && row_lineage.contributors.is_empty() && receipt.row_lineages.len() > 1
    {
        return Err(JoinReceiptError::StructuralViolation {
            field: format!("rowLineages[{row_idx}].contributors"),
            reason:
                "empty-contributor grouped row is permitted only as a single scalar aggregate row"
                    .to_owned(),
        });
    }
    if (receipt.coverage.coverage_mode == JoinMatchCoverageMode::EmptyLeftNoScan
        || receipt.coverage.left_filtered_row_count == 0)
        && (!row_lineage.grouped || !row_lineage.contributors.is_empty())
    {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("rowLineages[{row_idx}]"),
            reason: "empty left population receipt cannot have non-empty contributors".to_owned(),
        });
    }

    validate_string_list(
        &row_lineage.evidence_refs,
        &format!("rowLineages[{row_idx}].evidenceRefs"),
    )?;

    let mut contributor_refs = BTreeSet::new();
    for (c_idx, contrib) in row_lineage.contributors.iter().enumerate() {
        validate_contributor(
            receipt,
            contrib,
            row_idx,
            c_idx,
            left_key_fields,
            match_summary,
            empty_bag_digest,
            state,
        )?;
        if c_idx > 0 && row_lineage.contributors[c_idx - 1].left_grain >= contrib.left_grain {
            return Err(JoinReceiptError::StructuralViolation {
                field: format!("rowLineages[{row_idx}].contributors"),
                reason: "contributors must be strictly sorted and unique by leftGrain".to_owned(),
            });
        }
        if !state.seen_left_grains.insert(&contrib.left_grain) {
            return Err(JoinReceiptError::EvidenceMismatch {
                field: format!("rowLineages[{row_idx}].contributors[{c_idx}].leftGrain"),
                reason:
                    "duplicate leftGrain across output rows violates MANY_TO_ONE / anti-join grain preservation"
                        .to_owned(),
            });
        }
        contributor_refs.extend(contrib.left_evidence_refs.iter().cloned());
        contributor_refs.extend(contrib.right_evidence_refs.iter().cloned());
    }

    validate_row_evidence_refs_union(receipt.join_kind, row_lineage, row_idx, contributor_refs)?;
    let row_contributors = u64::try_from(row_lineage.contributors.len()).unwrap_or(u64::MAX);
    state.total_contributors = state.total_contributors.saturating_add(row_contributors);
    Ok(())
}

fn validate_row_evidence_refs_union(
    join_kind: JoinKind,
    row_lineage: &crate::join_receipt::JoinReceiptRowLineage,
    row_idx: usize,
    contributor_refs: BTreeSet<String>,
) -> Result<(), JoinReceiptError> {
    if join_kind == JoinKind::Anti && row_lineage.grouped {
        if row_lineage.contributors.is_empty() && !row_lineage.evidence_refs.is_empty() {
            return Err(JoinReceiptError::StructuralViolation {
                field: format!("rowLineages[{row_idx}].evidenceRefs"),
                reason: "empty grouped anti-join row cannot carry evidenceRefs".to_owned(),
            });
        }
        if !contributor_refs.is_empty() {
            let expected: Vec<String> = contributor_refs.into_iter().collect();
            if row_lineage.evidence_refs != expected {
                return Err(JoinReceiptError::EvidenceMismatch {
                    field: format!("rowLineages[{row_idx}].evidenceRefs"),
                    reason: "row evidenceRefs disagreed with contributor union".to_owned(),
                });
            }
        }
        return Ok(());
    }
    let expected: Vec<String> = contributor_refs.into_iter().collect();
    if row_lineage.evidence_refs != expected {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("rowLineages[{row_idx}].evidenceRefs"),
            reason: "row evidenceRefs disagreed with contributor union".to_owned(),
        });
    }
    Ok(())
}

fn check_uniform_grain_fields<'a>(
    expected_slot: &mut Option<&'a [String]>,
    actual: &'a [String],
    field_path: String,
    label: &str,
) -> Result<(), JoinReceiptError> {
    match *expected_slot {
        Some(expected) if actual != expected => Err(JoinReceiptError::StructuralViolation {
            field: field_path,
            reason: format!("{label} {actual:?} disagreed with earlier {label} {expected:?}"),
        }),
        Some(_) => Ok(()),
        None => {
            *expected_slot = Some(actual);
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_contributor<'a>(
    receipt: &'a JoinReceipt,
    contrib: &'a JoinReceiptContributor,
    row_idx: usize,
    c_idx: usize,
    left_key_fields: &[&str],
    match_summary: &MatchEvidenceSummary<'_>,
    empty_bag_digest: &str,
    state: &mut RowLineageCheckState<'a>,
) -> Result<(), JoinReceiptError> {
    let prefix = format!("rowLineages[{row_idx}].contributors[{c_idx}]");
    validate_grain_key(&contrib.left_grain, &format!("{prefix}.leftGrain"))?;
    check_uniform_grain_fields(
        &mut state.expected_left_grain_fields,
        contrib.left_grain.fields.as_slice(),
        format!("{prefix}.leftGrain.fields"),
        "leftGrain.fields",
    )?;
    validate_string_list(
        &contrib.left_evidence_refs,
        &format!("{prefix}.leftEvidenceRefs"),
    )?;
    validate_string_list(
        &contrib.right_evidence_refs,
        &format!("{prefix}.rightEvidenceRefs"),
    )?;

    if receipt.join_kind == JoinKind::Anti && !contrib.right_evidence_refs.is_empty() {
        return Err(JoinReceiptError::StructuralViolation {
            field: format!("{prefix}.rightEvidenceRefs"),
            reason: "anti-join contributor must never expose right-side evidenceRefs".to_owned(),
        });
    }

    match &contrib.evidence {
        JoinReceiptEvidenceState::Matched { right_grain } => {
            if receipt.join_kind == JoinKind::Anti {
                return Err(JoinReceiptError::StructuralViolation {
                    field: format!("{prefix}.evidence"),
                    reason: "anti-join receipt cannot carry a Matched contributor".to_owned(),
                });
            }
            if !match_summary.has_positive_right_match {
                return Err(JoinReceiptError::EvidenceMismatch {
                    field: format!("{prefix}.evidence"),
                    reason: "Matched contributor contradicts matchEvidence having zero positive rightMatchCount entries".to_owned(),
                });
            }
            validate_grain_key(right_grain, &format!("{prefix}.evidence.rightGrain"))?;
            check_uniform_grain_fields(
                &mut state.expected_right_grain_fields,
                right_grain.fields.as_slice(),
                format!("{prefix}.evidence.rightGrain.fields"),
                "rightGrain.fields",
            )?;
        }
        JoinReceiptEvidenceState::VerifiedAbsence {
            demanded_key,
            match_witness_digest,
            empty_right_bag_digest,
        } => {
            validate_verified_absence_evidence(
                receipt,
                contrib,
                &prefix,
                demanded_key,
                match_witness_digest,
                empty_right_bag_digest,
                left_key_fields.len(),
                &match_summary.key_lookup,
                empty_bag_digest,
            )?;
        }
        JoinReceiptEvidenceState::NullJoinKey { null_key_fields } => {
            if receipt.join_kind == JoinKind::Inner {
                return Err(JoinReceiptError::StructuralViolation {
                    field: format!("{prefix}.evidence"),
                    reason: "inner join receipt cannot carry a NullJoinKey contributor".to_owned(),
                });
            }
            if !contrib.right_evidence_refs.is_empty() {
                return Err(JoinReceiptError::StructuralViolation {
                    field: format!("{prefix}.rightEvidenceRefs"),
                    reason: "NullJoinKey contributor must have empty rightEvidenceRefs".to_owned(),
                });
            }
            validate_null_key_fields(
                null_key_fields,
                left_key_fields,
                &format!("{prefix}.evidence.nullKeyFields"),
            )?;
            state.null_key_contributors = state.null_key_contributors.saturating_add(1);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_verified_absence_evidence(
    receipt: &JoinReceipt,
    contrib: &JoinReceiptContributor,
    prefix: &str,
    demanded_key: &JoinKeyTuple,
    match_witness_digest: &str,
    empty_right_bag_digest: &str,
    expected_key_arity: usize,
    key_lookup: &BTreeMap<&JoinKeyTuple, (u64, &str)>,
    empty_bag_digest: &str,
) -> Result<(), JoinReceiptError> {
    if receipt.join_kind == JoinKind::Inner {
        return Err(JoinReceiptError::StructuralViolation {
            field: format!("{prefix}.evidence"),
            reason: "inner join receipt cannot carry a VerifiedAbsence contributor".to_owned(),
        });
    }
    if !contrib.right_evidence_refs.is_empty() {
        return Err(JoinReceiptError::StructuralViolation {
            field: format!("{prefix}.rightEvidenceRefs"),
            reason: "VerifiedAbsence contributor must have empty rightEvidenceRefs".to_owned(),
        });
    }
    validate_sha256_hex(
        match_witness_digest,
        &format!("{prefix}.evidence.matchWitnessDigest"),
    )?;
    if match_witness_digest != receipt.coverage.match_witness_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("{prefix}.evidence.matchWitnessDigest"),
            reason: "contributor matchWitnessDigest disagreed with coverage.matchWitnessDigest"
                .to_owned(),
        });
    }
    validate_sha256_hex(
        empty_right_bag_digest,
        &format!("{prefix}.evidence.emptyRightBagDigest"),
    )?;
    if empty_right_bag_digest != empty_bag_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("{prefix}.evidence.emptyRightBagDigest"),
            reason: "emptyRightBagDigest did not match canonical empty-bag digest".to_owned(),
        });
    }
    validate_key_tuple(
        demanded_key,
        expected_key_arity,
        &format!("{prefix}.evidence.demandedKey"),
    )?;
    let Some(&(count, bag_digest)) = key_lookup.get(demanded_key) else {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("{prefix}.evidence.demandedKey"),
            reason: "VerifiedAbsence demandedKey is absent from matchEvidence.keyMultiplicities"
                .to_owned(),
        });
    };
    if count != 0 {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("{prefix}.evidence.demandedKey"),
            reason: format!(
                "VerifiedAbsence demandedKey has rightMatchCount {count} != 0 in matchEvidence"
            ),
        });
    }
    if bag_digest != empty_right_bag_digest {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: format!("{prefix}.evidence.emptyRightBagDigest"),
            reason: "VerifiedAbsence emptyRightBagDigest disagreed with keyMultiplicities"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_null_key_fields(
    null_key_fields: &[String],
    declared_left_key_fields: &[&str],
    field_path: &str,
) -> Result<(), JoinReceiptError> {
    if null_key_fields.is_empty() {
        return Err(JoinReceiptError::StructuralViolation {
            field: field_path.to_owned(),
            reason: "nullKeyFields must not be empty".to_owned(),
        });
    }
    let mut last_pos: Option<usize> = None;
    for field_name in null_key_fields {
        validate_non_blank_no_nul(field_name, field_path)?;
        let Some(pos) = declared_left_key_fields
            .iter()
            .position(|declared| *declared == field_name.as_str())
        else {
            return Err(JoinReceiptError::StructuralViolation {
                field: field_path.to_owned(),
                reason: format!(
                    "nullKeyFields entry {field_name:?} is not a declared left join key field"
                ),
            });
        };
        if let Some(prev) = last_pos
            && pos <= prev
        {
            return Err(JoinReceiptError::StructuralViolation {
                field: field_path.to_owned(),
                reason: "nullKeyFields must be unique and follow declared key-domain order"
                    .to_owned(),
            });
        }
        last_pos = Some(pos);
    }
    Ok(())
}

fn verify_digests(receipt: &JoinReceipt) -> Result<(), JoinReceiptError> {
    let expected_result = canonical_join_result_digest_hex(&receipt.rows)?;
    if receipt.result_digest != expected_result {
        return Err(JoinReceiptError::DigestMismatch {
            digest_kind: "resultDigest",
            expected: expected_result,
            found: receipt.result_digest.clone(),
        });
    }
    let expected_lineage = canonical_join_lineage_digest_hex(
        &receipt.row_lineages,
        &receipt.lineage_refs,
        &receipt.match_evidence,
    )?;
    if receipt.lineage_digest != expected_lineage {
        return Err(JoinReceiptError::DigestMismatch {
            digest_kind: "lineageDigest",
            expected: expected_lineage,
            found: receipt.lineage_digest.clone(),
        });
    }
    let expected_receipt = compute_join_receipt_digest_hex(receipt)?;
    if receipt.receipt_digest != expected_receipt {
        return Err(JoinReceiptError::DigestMismatch {
            digest_kind: "receiptDigest",
            expected: expected_receipt,
            found: receipt.receipt_digest.clone(),
        });
    }
    Ok(())
}

fn validate_key_tuple(
    tuple: &JoinKeyTuple,
    expected_arity: usize,
    field: &str,
) -> Result<(), JoinReceiptError> {
    if tuple.components.len() != expected_arity {
        return Err(JoinReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: format!(
                "key tuple arity {} did not match keyDomains length {expected_arity}",
                tuple.components.len()
            ),
        });
    }
    for (idx, comp) in tuple.components.iter().enumerate() {
        let _ = comp
            .to_canonical_value()
            .map_err(|err| JoinReceiptError::StructuralViolation {
                field: format!("{field}.components[{idx}]"),
                reason: err.to_string(),
            })?;
    }
    Ok(())
}

fn validate_grain_key(grain: &GrainKey, field: &str) -> Result<(), JoinReceiptError> {
    if grain.fields.is_empty() || grain.fields.len() != grain.values.len() {
        return Err(JoinReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "grain key must be non-empty with equal fields and values lengths".to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    for (idx, (name, val)) in grain.fields.iter().zip(&grain.values).enumerate() {
        validate_non_blank_no_nul(name, &format!("{field}.fields[{idx}]"))?;
        if !seen.insert(name.as_str()) {
            return Err(JoinReceiptError::StructuralViolation {
                field: format!("{field}.fields[{idx}]"),
                reason: format!("duplicate grain field {name:?}"),
            });
        }
        validate_grain_scalar(val, &format!("{field}.values[{idx}]"))?;
    }
    Ok(())
}

fn validate_grain_scalar(val: &GrainScalar, field: &str) -> Result<(), JoinReceiptError> {
    match val {
        GrainScalar::ExactInt(raw) => {
            let parsed =
                ExactInt::parse(raw).map_err(|err| JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: format!("invalid exact integer grain value: {err}"),
                })?;
            if parsed.as_str() != raw {
                return Err(JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: format!("non-canonical exact integer grain value {raw:?}"),
                });
            }
        }
        GrainScalar::String(s) => {
            if s.contains('\0') {
                return Err(JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: "grain string scalar must not contain NUL".to_owned(),
                });
            }
        }
        GrainScalar::Bool(_) => {}
        GrainScalar::ExactRational { num, den } => {
            let wire = serde_json::json!({
                "$type": EXACT_RATIONAL_TAG,
                "num": num,
                "den": den,
            });
            let rat = decode_exact_rational(&wire).map_err(|err| {
                JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: format!("invalid or non-canonical rational grain scalar: {err}"),
                }
            })?;
            if rat.num() != num || rat.den() != den {
                return Err(JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: "non-canonical or unreduced rational grain scalar".to_owned(),
                });
            }
        }
        GrainScalar::Binary64Finite(raw) => {
            let parsed = raw
                .parse::<f64>()
                .map_err(|_| JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: format!("invalid binary64 grain scalar {raw:?}"),
                })?;
            if !parsed.is_finite() {
                return Err(JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: "non-finite binary64 grain scalar is forbidden".to_owned(),
                });
            }
            let normalized = if parsed == 0.0 { 0.0 } else { parsed };
            if format!("{normalized}") != *raw {
                return Err(JoinReceiptError::StructuralViolation {
                    field: field.to_owned(),
                    reason: format!("non-canonical binary64 grain scalar {raw:?}"),
                });
            }
        }
    }
    Ok(())
}

fn parse_ratified_numeric_profile(id: &str) -> Result<NumericProfile, JoinReceiptError> {
    match id {
        EXACT_PROFILE_ID => Ok(NumericProfile::ExactV1),
        KEN_BINARY64_PROFILE_ID => Ok(NumericProfile::Binary64FiniteV1),
        other => Err(JoinReceiptError::StructuralViolation {
            field: "numericProfileId".to_owned(),
            reason: format!("unratified numeric profile {other:?}"),
        }),
    }
}

fn validate_non_blank_no_nul(value: &str, field: &str) -> Result<(), JoinReceiptError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(JoinReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "value must be non-blank and NUL-free".to_owned(),
        });
    }
    Ok(())
}

fn validate_strictly_sorted_unique(values: &[String], field: &str) -> Result<(), JoinReceiptError> {
    if values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(JoinReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "list must be strictly sorted and unique".to_owned(),
        });
    }
    Ok(())
}

fn validate_string_list(values: &[String], field: &str) -> Result<(), JoinReceiptError> {
    for (idx, item) in values.iter().enumerate() {
        validate_non_blank_no_nul(item, &format!("{field}[{idx}]"))?;
    }
    validate_strictly_sorted_unique(values, field)
}

fn validate_sha256_hex(value: &str, field: &str) -> Result<(), JoinReceiptError> {
    let valid = value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid {
        return Err(JoinReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "must be a lowercase 64-hex SHA-256 digest".to_owned(),
        });
    }
    Ok(())
}

fn check_eq<T: PartialEq>(field: &str, observed: &T, expected: &T) -> Result<(), JoinReceiptError> {
    if observed != expected {
        return Err(JoinReceiptError::EvidenceMismatch {
            field: field.to_owned(),
            reason: "receipt binding disagreed with verified source evidence".to_owned(),
        });
    }
    Ok(())
}
