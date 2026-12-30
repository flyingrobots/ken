//! Independently authorized, budgeted join evidence producer over a
//! [`JoinEvidenceProvider`] adapter (`RFC-11` §J04 step 2).
//!
//! Resolves the complete left bag `L`, derives `K`, and collects either full-right
//! coverage or key-scoped multiplicities (including zero-match keys). When the
//! verified complete left input `L` is provably empty, executes **zero right scans**
//! and emits an `EmptyLeftNoScan` witness while still requiring static relationship
//! authorization and left coverage.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use ken_catalog::CheckedCatalogPair;
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};

use crate::admit::{AccessDenialKind, AudienceGrant, CheckedAuthorization};
use crate::containment::{SegmentRow, canonical_segment_rows_digest_hex};
use crate::evidence::{
    AuthorityKind, AuthorityRef, COVERAGE_WITNESS_DOMAIN, CompletenessKind, CoverageWitness,
    DEFAULT_COVERAGE_CHECK_VERSION, EvidenceSubject, PopulationDomain, WitnessCheckResult,
};
use crate::ir::{Layer, SemanticType};
use crate::ir_v2::{JOIN_EXECUTION_PROFILE_V2, QueryIrV2};
use crate::join_coverage::admit::REQUIRED_JOIN_OBSERVATIONS;
use crate::join_coverage::demand::{
    ReconstructedLeftDemand, group_right_rows_by_demanded_keys, reconstruct_left_key_demand,
};
use crate::join_coverage::error::JoinCoverageError;
use crate::join_coverage::provider::{
    JoinEvidenceProvider, JoinProviderScanMode, JoinProviderScanRequest,
};
use crate::join_coverage::record::{
    JOIN_MATCH_WITNESS_DOMAIN, JoinCoverageBudget, JoinKeyDomainBinding, JoinKeyMultiplicity,
    JoinKeyTuple, JoinMatchCoverageMode, JoinMatchWitness, JoinSubjectBinding,
    compute_local_predicates_digest, join_match_witness_digest_hex, validate_subject_binding,
};
use crate::join_coverage::verifier::{JoinMatchWitnessProof, OfflineJoinWitnessVerifier};
use crate::join_typecheck::{
    JoinAuthorizationPolicy, JoinObligationKind, JoinTypeCheckContext, TypedJoinPlan,
    typecheck_query_ir_v2,
};
use crate::trust::{
    OfflineTrustVerifier, ScopeBinding, UtcTimestamp, ValidityWindow, WitnessProof,
};

/// How the authorized evidence producer authenticates emitted witnesses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinProducerSigningMode {
    /// Produce cryptographic [`crate::trust::AttestationProof`] signatures under a pinned key.
    Attested {
        /// Pinned signing key identifier.
        key_id: String,
        /// Authentication algorithm identifier (e.g. `"ken-hmac-sha256/v1"`).
        algorithm: String,
        /// Lowercase 64-hex signing key material (never logged in diagnostics).
        secret_hex: String,
    },
    /// Produce local reconstruction proofs referencing authoritative committed history.
    Reconstructed {
        /// Lowercase 64-hex authoritative cut inventory digest.
        authoritative_inventory_digest: String,
        /// Canonical verified committed prefix digests.
        verified_prefix_digests: Vec<String>,
    },
}

/// Authority and trust-horizon metadata configured on the authorized evidence producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinEvidenceProducerAuth {
    /// Registered issuer identifier.
    pub issuer_id: String,
    /// Verifier profile identifier.
    pub verifier_profile_id: String,
    /// Lowercase 64-hex digest of the pinned `ken.trust-snapshot/v1`.
    pub trust_snapshot_digest: String,
    /// Inclusive start of emitted witness effective validity window.
    pub valid_from: UtcTimestamp,
    /// Exclusive end of emitted witness effective validity window.
    pub valid_until: UtcTimestamp,
    /// Attestation or local reconstruction signing mode.
    pub signing_mode: JoinProducerSigningMode,
}

/// Input request for [`produce_join_evidence`].
#[derive(Debug, Clone, Copy)]
pub struct JoinProducerRequest<'a> {
    /// Validated `data-query-ir/v2` plan to collect evidence for.
    pub ir: &'a QueryIrV2,
    /// Validated `(wesley-data-catalog/v2, ken.evidence-catalog/v1)` catalog pair.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// Ordered left subject binding.
    pub left_subject: &'a JoinSubjectBinding,
    /// Ordered right subject binding.
    pub right_subject: &'a JoinSubjectBinding,
    /// Deny-by-default relationship authorization policy.
    pub join_authorization: &'a JoinAuthorizationPolicy,
    /// Audience entitlement, scope binding, and authorized relation allowlist.
    pub checked_authorization: &'a CheckedAuthorization,
    /// Requested right-side coverage mode (`FullRightRelation` or `KeyScopedMultiplicities`).
    /// Overridden automatically to [`JoinMatchCoverageMode::EmptyLeftNoScan`] with zero
    /// right scans whenever the verified complete filtered left input `L` is empty.
    pub desired_mode: JoinMatchCoverageMode,
    /// Enforced resource bounds (`max_distinct_keys`, `max_witness_bytes`, scan row caps).
    pub budget: JoinCoverageBudget,
    /// Issuer authority and signing credentials for the authorized producer.
    pub producer_auth: &'a JoinEvidenceProducerAuth,
    /// Cooperative cancellation token checked before and during provider scans.
    pub cancelled: &'a AtomicBool,
}

/// Complete evidence bundle produced by [`produce_join_evidence`] for offline admission.
#[derive(Debug, Clone, PartialEq)]
pub struct ProducedJoinEvidence {
    /// Statically verified `V02` join plan.
    pub typed_plan: TypedJoinPlan,
    /// F05 `ken.coverage-witness/v1` establishing complete left Silver relation coverage.
    pub left_witness: CoverageWitness,
    /// Cryptographic attestation or local reconstruction proof for `left_witness`.
    pub left_proof: WitnessProof,
    /// Verified complete left rows matching `left_witness.covered_content_digests`.
    pub left_rows: Vec<SegmentRow>,
    /// Canonical `ken.join-match-witness/v1` establishing aligned right match coverage.
    pub match_witness: JoinMatchWitness,
    /// Cryptographic attestation or local reconstruction proof for `match_witness`.
    pub match_proof: JoinMatchWitnessProof,
    /// Optional F05 full-relation right `CoverageWitness` + proof (present for `FullRightRelation`).
    pub right_full_witness: Option<(CoverageWitness, WitnessProof)>,
    /// Exact number of left provider scans performed (1 on authorized non-cancelled run).
    pub left_scan_count: usize,
    /// Exact number of right provider scans performed (0 when verified `L` is empty; 1 otherwise).
    pub right_scan_count: usize,
}

/// Runs the independently authorized, budgeted evidence producer over `provider` (`RFC-11` §J04).
///
/// Enforces static `V02` relationship typing, relationship authorization, audience entitlement,
/// subject alignment, and cancellation **before** performing any provider scan. When verified
/// complete `L` is empty, emits an `EmptyLeftNoScan` witness with **zero right scans**.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] on cancellation, static/authorization failure, provider error,
/// budget exceedance, or witness signing failure.
pub fn produce_join_evidence(
    request: &JoinProducerRequest<'_>,
    provider: &dyn JoinEvidenceProvider,
) -> Result<ProducedJoinEvidence, JoinCoverageError> {
    if request.cancelled.load(Ordering::SeqCst) {
        return Err(JoinCoverageError::Cancelled);
    }

    let (typed_plan, scope_binding, numeric_profile_digest) =
        validate_producer_preconditions(request)?;

    // Scan left Silver relation exactly once (complete population for L and K).
    let left_scan_req = JoinProviderScanRequest {
        subject: request.left_subject,
        authorized_relations: &request.checked_authorization.authorized_relations,
        mode: &JoinProviderScanMode::FullRelation,
        max_rows: request.budget.max_left_rows,
        cancelled: request.cancelled,
    };
    let left_rows = provider.scan_relation(&left_scan_req)?;
    let left_scan_count = 1usize;

    let demand = reconstruct_left_key_demand(request.ir, &typed_plan, &left_rows, &request.budget)?;
    let left_subject_ev = build_evidence_subject(
        request.left_subject,
        request.catalog_pair,
        &request.ir.numeric_profile,
        &numeric_profile_digest,
        scope_binding.scope_digest(),
    );
    let (left_witness, left_proof) = build_signed_relation_coverage_witness(
        &format!("w-left-{}", &typed_plan.query_ir_digest()[..12]),
        &left_subject_ev,
        typed_plan.left_relation(),
        &demand.left_raw_content_digest,
        request.producer_auth,
        &request.checked_authorization.audience,
    )?;

    let join = request.ir.join_node();
    let right_filters = join.right.local_filters();
    let right_predicates_digest = compute_local_predicates_digest(
        typed_plan.right_relation(),
        &right_filters,
        &request.ir.parameters,
    )?;
    let match_obligation_id = typed_plan
        .pending_obligations()
        .iter()
        .find(|o| *o.kind() == JoinObligationKind::AlignedMatchCoverage)
        .map(|o| o.id().to_owned())
        .ok_or_else(|| {
            JoinCoverageError::InvalidShape(
                "typed join plan lacked AlignedMatchCoverage obligation".to_owned(),
            )
        })?;
    let key_domains: Vec<JoinKeyDomainBinding> = typed_plan
        .resolved_key_pairs()
        .iter()
        .map(JoinKeyDomainBinding::from)
        .collect();

    // Proven empty complete left input L => ZERO right scans!
    if demand.left_filtered_row_count == 0 {
        let (match_witness, match_proof) = build_signed_match_witness(
            request,
            &typed_plan,
            &match_obligation_id,
            &numeric_profile_digest,
            scope_binding.scope_digest(),
            &demand,
            &right_predicates_digest,
            key_domains,
            JoinMatchCoverageMode::EmptyLeftNoScan,
            None,
            None,
            Vec::new(),
        )?;
        return Ok(ProducedJoinEvidence {
            typed_plan,
            left_witness,
            left_proof,
            left_rows,
            match_witness,
            match_proof,
            right_full_witness: None,
            left_scan_count,
            right_scan_count: 0,
        });
    }

    // Non-empty L: collect right-side match evidence in requested mode.
    produce_non_empty_right_evidence(
        request,
        typed_plan,
        left_witness,
        left_proof,
        left_rows,
        &demand,
        &numeric_profile_digest,
        scope_binding.scope_digest(),
        &match_obligation_id,
        &right_predicates_digest,
        key_domains,
        left_scan_count,
        provider,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper finishes non-empty left evidence collection and witness assembly"
)]
fn produce_non_empty_right_evidence(
    request: &JoinProducerRequest<'_>,
    typed_plan: TypedJoinPlan,
    left_witness: CoverageWitness,
    left_proof: WitnessProof,
    left_rows: Vec<SegmentRow>,
    demand: &ReconstructedLeftDemand,
    numeric_profile_digest: &str,
    scope_digest: &str,
    match_obligation_id: &str,
    right_predicates_digest: &str,
    key_domains: Vec<JoinKeyDomainBinding>,
    left_scan_count: usize,
    provider: &dyn JoinEvidenceProvider,
) -> Result<ProducedJoinEvidence, JoinCoverageError> {
    let right_filters = request.ir.join_node().right.local_filters();
    let right_key_specs: Vec<(String, SemanticType)> = typed_plan
        .resolved_key_pairs()
        .iter()
        .map(|p| (p.right_field.clone(), p.semantic_type))
        .collect();

    let (
        actual_mode,
        right_rows,
        right_full_digest,
        right_total_count,
        right_full_witness,
        right_scan_count,
    ) = collect_right_evidence(
        request,
        &typed_plan,
        demand,
        &right_key_specs,
        numeric_profile_digest,
        scope_digest,
        provider,
    )?;

    let grouped = group_right_rows_by_demanded_keys(
        &right_rows,
        &right_filters,
        &right_key_specs,
        typed_plan.right_relation(),
        &demand.demanded_keys,
    )?;

    let mut key_multiplicities = Vec::with_capacity(grouped.len());
    for (key, bag) in grouped {
        let (bag_digest, _) = canonical_segment_rows_digest_hex(&bag)?;
        let count = u64::try_from(bag.len()).map_err(|_| {
            JoinCoverageError::InvalidShape("right bag count exceeded u64".to_owned())
        })?;
        key_multiplicities.push(JoinKeyMultiplicity {
            key,
            right_match_count: count,
            right_bag_digest: bag_digest,
        });
    }

    let (match_witness, match_proof) = build_signed_match_witness(
        request,
        &typed_plan,
        match_obligation_id,
        numeric_profile_digest,
        scope_digest,
        demand,
        right_predicates_digest,
        key_domains,
        actual_mode,
        right_full_digest,
        right_total_count,
        key_multiplicities,
    )?;

    Ok(ProducedJoinEvidence {
        typed_plan,
        left_witness,
        left_proof,
        left_rows,
        match_witness,
        match_proof,
        right_full_witness,
        left_scan_count,
        right_scan_count,
    })
}

fn validate_producer_preconditions(
    request: &JoinProducerRequest<'_>,
) -> Result<(TypedJoinPlan, ScopeBinding, String), JoinCoverageError> {
    let scope_binding = validate_producer_authorization(request)?;
    let _ = ValidityWindow::new(
        request.producer_auth.valid_from,
        request.producer_auth.valid_until,
        "producerAuth.validityWindow",
    )?;
    validate_subject_binding(
        request.left_subject,
        "producer.leftSubject",
        &request.budget.evidence_limits,
    )?;
    validate_subject_binding(
        request.right_subject,
        "producer.rightSubject",
        &request.budget.evidence_limits,
    )?;
    if request.left_subject.branch_id != request.right_subject.branch_id {
        return Err(JoinCoverageError::InvalidShape(format!(
            "join operands must share branchId: left {:?} != right {:?}",
            request.left_subject.branch_id, request.right_subject.branch_id
        )));
    }

    let left_v2 = request.left_subject.to_join_input_subject();
    let right_v2 = request.right_subject.to_join_input_subject();
    let tc_ctx = JoinTypeCheckContext::new(
        request.catalog_pair,
        &left_v2,
        &right_v2,
        request.join_authorization,
    );
    let typed_plan = typecheck_query_ir_v2(request.ir, &tc_ctx)?;
    validate_producer_relations(request, &typed_plan)?;

    let profile = match request.ir.numeric_profile.as_str() {
        EXACT_PROFILE_ID => NumericProfile::ExactV1,
        KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
        other => {
            return Err(JoinCoverageError::InvalidShape(format!(
                "unsupported numeric profile {other:?}"
            )));
        }
    };
    let numeric_profile_digest = profile_digest_hex(profile)
        .map_err(|err| JoinCoverageError::InvalidShape(err.to_string()))?;

    Ok((typed_plan, scope_binding, numeric_profile_digest))
}

fn validate_producer_authorization(
    request: &JoinProducerRequest<'_>,
) -> Result<ScopeBinding, JoinCoverageError> {
    if request.checked_authorization.grant != AudienceGrant::Entitled {
        return Err(JoinCoverageError::ProducerAccessDenied {
            reason: AccessDenialKind::AudienceNotEntitled,
            detail: format!(
                "audience {:?} is not entitled to produce join evidence",
                request.checked_authorization.audience
            ),
        });
    }
    for obs in REQUIRED_JOIN_OBSERVATIONS {
        if !request
            .checked_authorization
            .permitted_observations
            .contains(&obs)
        {
            return Err(JoinCoverageError::ProducerAccessDenied {
                reason: AccessDenialKind::ObservationNotPermitted,
                detail: format!(
                    "required join observation {obs:?} is not permitted for audience {:?}",
                    request.checked_authorization.audience
                ),
            });
        }
    }
    Ok(request.checked_authorization.scope_binding()?)
}

fn validate_producer_relations(
    request: &JoinProducerRequest<'_>,
    typed_plan: &TypedJoinPlan,
) -> Result<(), JoinCoverageError> {
    if request.left_subject.relation != typed_plan.left_relation() {
        return Err(JoinCoverageError::InvalidShape(format!(
            "left subject relation {:?} disagreed with typed plan left relation {:?}",
            request.left_subject.relation,
            typed_plan.left_relation()
        )));
    }
    if request.right_subject.relation != typed_plan.right_relation() {
        return Err(JoinCoverageError::InvalidShape(format!(
            "right subject relation {:?} disagreed with typed plan right relation {:?}",
            request.right_subject.relation,
            typed_plan.right_relation()
        )));
    }
    if !request
        .checked_authorization
        .authorized_relations
        .contains(typed_plan.left_relation())
    {
        return Err(JoinCoverageError::ProducerAccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: format!(
                "left relation {:?} is not in authorized_relations",
                typed_plan.left_relation()
            ),
        });
    }
    if !request
        .checked_authorization
        .authorized_relations
        .contains(typed_plan.right_relation())
    {
        return Err(JoinCoverageError::ProducerAccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: format!(
                "right relation {:?} is not in authorized_relations",
                typed_plan.right_relation()
            ),
        });
    }
    Ok(())
}

#[expect(
    clippy::type_complexity,
    reason = "internal helper groups right-side scan artifacts before witness assembly"
)]
fn collect_right_evidence(
    request: &JoinProducerRequest<'_>,
    typed_plan: &TypedJoinPlan,
    demand: &ReconstructedLeftDemand,
    right_key_specs: &[(String, SemanticType)],
    numeric_profile_digest: &str,
    scope_digest: &str,
    provider: &dyn JoinEvidenceProvider,
) -> Result<
    (
        JoinMatchCoverageMode,
        Vec<SegmentRow>,
        Option<String>,
        Option<u64>,
        Option<(CoverageWitness, WitnessProof)>,
        usize,
    ),
    JoinCoverageError,
> {
    let effective_mode = match request.desired_mode {
        JoinMatchCoverageMode::FullRightRelation => JoinMatchCoverageMode::FullRightRelation,
        JoinMatchCoverageMode::KeyScopedMultiplicities | JoinMatchCoverageMode::EmptyLeftNoScan => {
            JoinMatchCoverageMode::KeyScopedMultiplicities
        }
    };

    if effective_mode == JoinMatchCoverageMode::KeyScopedMultiplicities
        && demand.demanded_keys.is_empty()
    {
        // All surviving left rows had NULL join keys; K is empty, so zero right rows are needed.
        return Ok((effective_mode, Vec::new(), None, None, None, 0));
    }

    let scan_mode = match effective_mode {
        JoinMatchCoverageMode::FullRightRelation => JoinProviderScanMode::FullRelation,
        JoinMatchCoverageMode::KeyScopedMultiplicities | JoinMatchCoverageMode::EmptyLeftNoScan => {
            let key_set: BTreeSet<JoinKeyTuple> = demand.demanded_keys.iter().cloned().collect();
            JoinProviderScanMode::KeyScoped {
                key_specs: right_key_specs.to_vec(),
                keys: key_set,
            }
        }
    };

    let right_scan_req = JoinProviderScanRequest {
        subject: request.right_subject,
        authorized_relations: &request.checked_authorization.authorized_relations,
        mode: &scan_mode,
        max_rows: request.budget.max_right_rows,
        cancelled: request.cancelled,
    };
    let right_rows = provider.scan_relation(&right_scan_req)?;

    if effective_mode == JoinMatchCoverageMode::FullRightRelation {
        let (full_digest, _) = canonical_segment_rows_digest_hex(&right_rows)?;
        let total_count = u64::try_from(right_rows.len()).map_err(|_| {
            JoinCoverageError::InvalidShape("right row count exceeded u64".to_owned())
        })?;
        let right_subject_ev = build_evidence_subject(
            request.right_subject,
            request.catalog_pair,
            &request.ir.numeric_profile,
            numeric_profile_digest,
            scope_digest,
        );
        let right_cov = build_signed_relation_coverage_witness(
            &format!("w-right-full-{}", &typed_plan.query_ir_digest()[..12]),
            &right_subject_ev,
            typed_plan.right_relation(),
            &full_digest,
            request.producer_auth,
            &request.checked_authorization.audience,
        )?;
        Ok((
            effective_mode,
            right_rows,
            Some(full_digest),
            Some(total_count),
            Some(right_cov),
            1,
        ))
    } else {
        Ok((effective_mode, right_rows, None, None, None, 1))
    }
}

fn build_evidence_subject(
    subject: &JoinSubjectBinding,
    pair: &CheckedCatalogPair,
    numeric_profile_id: &str,
    numeric_profile_digest: &str,
    scope_digest: &str,
) -> EvidenceSubject {
    EvidenceSubject {
        provider_kind: subject.provider_kind.clone(),
        namespace: subject.namespace.clone(),
        native_cut_digest: subject.native_cut_digest.clone(),
        resolver_version: subject.resolver_version.clone(),
        catalog_digest: pair.base_digest().to_owned(),
        evidence_catalog_digest: Some(pair.companion_digest().to_owned()),
        numeric_profile_id: numeric_profile_id.to_owned(),
        numeric_profile_digest: numeric_profile_digest.to_owned(),
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
        scope_digest: scope_digest.to_owned(),
    }
}

fn build_signed_relation_coverage_witness(
    witness_id: &str,
    subject: &EvidenceSubject,
    relation: &str,
    content_digest: &str,
    producer_auth: &JoinEvidenceProducerAuth,
    audience: &str,
) -> Result<(CoverageWitness, WitnessProof), JoinCoverageError> {
    let authority_kind = match &producer_auth.signing_mode {
        JoinProducerSigningMode::Attested { .. } => AuthorityKind::Attested,
        JoinProducerSigningMode::Reconstructed { .. } => AuthorityKind::Reconstructed,
    };
    let witness = CoverageWitness {
        format: COVERAGE_WITNESS_DOMAIN.to_owned(),
        witness_id: witness_id.to_owned(),
        subject: subject.clone(),
        layer: Layer::Silver,
        relation: relation.to_owned(),
        claim_kind: CompletenessKind::CompleteRelation,
        domain: PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        },
        check_result: WitnessCheckResult::Verified,
        covered_content_digests: vec![content_digest.to_owned()],
        check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
        authority_ref: AuthorityRef {
            authority_kind,
            issuer_id: producer_auth.issuer_id.clone(),
            verifier_profile_id: producer_auth.verifier_profile_id.clone(),
            trust_snapshot_digest: Some(producer_auth.trust_snapshot_digest.clone()),
            valid_from: Some(producer_auth.valid_from.to_canonical_string()),
            valid_until: Some(producer_auth.valid_until.to_canonical_string()),
        },
        instantiated_requirement_digest: None,
        derivation_digest: None,
        witness_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let proof = match &producer_auth.signing_mode {
        JoinProducerSigningMode::Attested {
            key_id,
            algorithm,
            secret_hex,
        } => WitnessProof::Attestation(OfflineTrustVerifier::sign_attestation(
            &witness,
            &producer_auth.trust_snapshot_digest,
            audience,
            key_id,
            algorithm,
            secret_hex,
        )?),
        JoinProducerSigningMode::Reconstructed {
            authoritative_inventory_digest,
            verified_prefix_digests,
        } => WitnessProof::LocalReconstruction(OfflineTrustVerifier::build_reconstruction_proof(
            &witness,
            &producer_auth.trust_snapshot_digest,
            audience,
            authoritative_inventory_digest.clone(),
            verified_prefix_digests,
            &[content_digest.to_owned()],
        )?),
    };
    Ok((witness, proof))
}

#[expect(
    clippy::too_many_arguments,
    reason = "assembles canonical JoinMatchWitness with all RFC-11 §J04 bindings"
)]
fn build_signed_match_witness(
    request: &JoinProducerRequest<'_>,
    typed_plan: &TypedJoinPlan,
    obligation_id: &str,
    numeric_profile_digest: &str,
    scope_digest: &str,
    demand: &ReconstructedLeftDemand,
    right_predicates_digest: &str,
    key_domains: Vec<JoinKeyDomainBinding>,
    coverage_mode: JoinMatchCoverageMode,
    right_full_content_digest: Option<String>,
    right_total_row_count: Option<u64>,
    key_multiplicities: Vec<JoinKeyMultiplicity>,
) -> Result<(JoinMatchWitness, JoinMatchWitnessProof), JoinCoverageError> {
    let authority_kind = match &request.producer_auth.signing_mode {
        JoinProducerSigningMode::Attested { .. } => AuthorityKind::Attested,
        JoinProducerSigningMode::Reconstructed { .. } => AuthorityKind::Reconstructed,
    };
    let mut witness = JoinMatchWitness {
        format: JOIN_MATCH_WITNESS_DOMAIN.to_owned(),
        witness_id: format!("w-match-{}", &typed_plan.query_ir_digest()[..12]),
        obligation_id: obligation_id.to_owned(),
        query_ir_digest: typed_plan.query_ir_digest().to_owned(),
        relationship: typed_plan.relationship().to_owned(),
        join_kind: typed_plan.kind(),
        direction: typed_plan.direction(),
        ordered_subjects: [request.left_subject.clone(), request.right_subject.clone()],
        base_catalog_digest: typed_plan.base_catalog_digest().to_owned(),
        evidence_catalog_digest: typed_plan.companion_digest().to_owned(),
        numeric_profile_id: request.ir.numeric_profile.clone(),
        numeric_profile_digest: numeric_profile_digest.to_owned(),
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
        audience: request.checked_authorization.audience.clone(),
        scope_digest: scope_digest.to_owned(),
        effective_valid_from: request.producer_auth.valid_from,
        effective_valid_until: request.producer_auth.valid_until,
        left_predicates_digest: demand.left_predicates_digest.clone(),
        right_predicates_digest: right_predicates_digest.to_owned(),
        key_domains,
        left_input_content_digest: demand.left_raw_content_digest.clone(),
        left_filtered_row_count: demand.left_filtered_row_count,
        demanded_keys_digest: demand.demanded_keys_digest.clone(),
        coverage_mode,
        right_full_content_digest,
        right_total_row_count,
        key_multiplicities,
        check_result: WitnessCheckResult::Verified,
        check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
        authority_ref: AuthorityRef {
            authority_kind,
            issuer_id: request.producer_auth.issuer_id.clone(),
            verifier_profile_id: request.producer_auth.verifier_profile_id.clone(),
            trust_snapshot_digest: Some(request.producer_auth.trust_snapshot_digest.clone()),
            valid_from: Some(request.producer_auth.valid_from.to_canonical_string()),
            valid_until: Some(request.producer_auth.valid_until.to_canonical_string()),
        },
        witness_digest: None,
        metadata: None,
    };

    let digest = join_match_witness_digest_hex(&witness, &request.budget)?;
    witness.witness_digest = Some(digest);

    let proof = match &request.producer_auth.signing_mode {
        JoinProducerSigningMode::Attested {
            key_id,
            algorithm,
            secret_hex,
        } => {
            JoinMatchWitnessProof::Attestation(OfflineJoinWitnessVerifier::sign_match_attestation(
                &witness,
                &request.producer_auth.trust_snapshot_digest,
                &request.checked_authorization.audience,
                key_id,
                algorithm,
                secret_hex,
                &request.budget,
            )?)
        }
        JoinProducerSigningMode::Reconstructed {
            authoritative_inventory_digest,
            verified_prefix_digests,
        } => {
            let mut right_digest_set: BTreeSet<String> = witness
                .key_multiplicities
                .iter()
                .map(|m| m.right_bag_digest.clone())
                .collect();
            if witness.coverage_mode == JoinMatchCoverageMode::FullRightRelation
                && let Some(full_digest) = &witness.right_full_content_digest
            {
                right_digest_set.insert(full_digest.clone());
            }
            let right_digests: Vec<String> = right_digest_set.into_iter().collect();
            JoinMatchWitnessProof::LocalReconstruction(
                OfflineJoinWitnessVerifier::build_match_reconstruction_proof(
                    &witness,
                    &request.producer_auth.trust_snapshot_digest,
                    &request.checked_authorization.audience,
                    authoritative_inventory_digest.clone(),
                    verified_prefix_digests,
                    &right_digests,
                    &request.budget,
                )?,
            )
        }
    };

    Ok((witness, proof))
}
