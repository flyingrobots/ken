//! Drop-to-compare data-only carrier input adapter and independent per-side
//! replay + resolution-history verification (`Z02`, `RFC 13` §4–§5).
//!
//! Extracts ONLY `.ken` v2 binary carrier payloads from either `.ken` or `.html`
//! inputs (never executing imported scripts or WebAssembly), runs independent `T09`
//! isolated verification on each side with expected outputs physically withheld,
//! and independently authenticates complete Bronze `ResolutionHistory` coverage.

use std::collections::BTreeMap;

use ken_bundle::BundleKindV2;
use ken_compiler::evidence::{
    CompletenessKind, ContentRef, CoverageManifest, EstablishmentKind, EvidenceLimits,
};
use ken_compiler::operations::{SourceHistoryRole, SourceRoleCoverageState};
use ken_compiler::trust::{
    ExpectedWitnessBinding, ManifestVerificationRequest, WitnessProof, WitnessRejectionReason,
    WitnessVerificationOutcome, trust_snapshot_digest_hex, verify_manifest_witness,
};
use ken_compiler::{DiagnosticDisclosurePolicy, Layer};
use ken_exec::{DerivationReceipt, Row};

use crate::compare::{
    CarrierDropInput, ComparisonRefusal, ComparisonSide, SideComparisonOutcome,
    SideEvaluationStatus, SidePolicyIdentity,
};
use crate::verify::evaluator::{
    EvaluatedInputs, authorized_inventory_records, build_local_reconstructed_coverage,
    build_offline_verifier,
};
use crate::verify::io::read_regular_file_bounded;
use crate::verify::{
    CarrierFormat, EvaluatorAccessTrace, REDACTED_FAILURE_DETAIL, RecipientVerifyPolicy,
    VerifyLimits, verify_carrier_bytes_with_output,
};

/// Verified semantic state retained internally for one side when T09 verification passed.
pub(crate) struct VerifiedSideState {
    pub(crate) inputs: EvaluatedInputs,
    pub(crate) policy_identity: SidePolicyIdentity,
    pub(crate) active_silver_rows: Vec<Row>,
    pub(crate) active_output_rows: Vec<Row>,
    pub(crate) active_result_digest: String,
    pub(crate) baseline_receipt: DerivationReceipt,
    pub(crate) is_counterfactual: bool,
    pub(crate) scenario_digest: Option<String>,
    pub(crate) has_verified_resolution_history: bool,
    pub(crate) used_local_reconstruction_for_history: bool,
}

/// Complete independent evaluation result for one dropped comparison side.
pub(crate) struct EvaluatedDropSide {
    pub(crate) outcome: SideComparisonOutcome,
    pub(crate) verified: Option<VerifiedSideState>,
}

/// Extracts and independently verifies a single dropped carrier side strictly as data.
///
/// Never executes imported scripts or WASM and never fails fast across sides: if this
/// side fails extraction or verification, returns an owned [`EvaluatedDropSide`] with
/// `status = Failed` so the other side can still be independently verified and retained.
#[allow(clippy::too_many_lines)]
pub(crate) fn evaluate_dropped_side(
    side: ComparisonSide,
    input: CarrierDropInput<'_>,
    policy: &RecipientVerifyPolicy,
    require_historical_trust: bool,
    limits: VerifyLimits,
) -> EvaluatedDropSide {
    let loaded_bytes;
    let (bytes, format) = match input {
        CarrierDropInput::Bytes { bytes, format } => (bytes, format),
        CarrierDropInput::Path { path, format } => {
            let max_bytes = match format {
                CarrierFormat::Ken => limits.bundle.max_carrier_bytes,
                CarrierFormat::Html | CarrierFormat::Auto => limits
                    .html
                    .max_document_bytes
                    .max(limits.bundle.max_carrier_bytes),
            };
            match read_regular_file_bounded(path, max_bytes, "carrier_file_bytes") {
                Ok(b) => {
                    loaded_bytes = b;
                    (loaded_bytes.as_slice(), format)
                }
                Err(err) => {
                    return extraction_failed_side(
                        side,
                        policy.disclosure_policy,
                        &err.to_string(),
                    );
                }
            }
        }
    };

    let (report, eval, _bundle) =
        match verify_carrier_bytes_with_output(bytes, format, policy, limits) {
            Ok(triple) => triple,
            Err(err) => {
                return extraction_failed_side(side, policy.disclosure_policy, &err.to_string());
            }
        };

    let passed = report.passed(require_historical_trust);
    let artifact_digest = Some(report.facts.byte_integrity.artifact_digest.clone());
    let carrier_sha256 = Some(report.facts.byte_integrity.carrier_sha256.clone());
    let bundle_kind = Some(report.facts.byte_integrity.bundle_kind);
    let is_counterfactual = report.facts.byte_integrity.bundle_kind == BundleKindV2::Branch;
    let scenario_digest = report.facts.replay.branch_scenario_digest.clone();
    let replayed_result_digest = report.facts.replay.replayed_result_digest.clone();
    let replayed_lineage_digest = report.facts.replay.replayed_lineage_digest.clone();
    let replayed_row_count = report.facts.replay.replayed_row_count;
    let trace = report.evaluator_access_trace.clone();
    let envelope = Some(report.carrier_envelope.clone());

    let Some(inputs) = eval.inputs else {
        return EvaluatedDropSide {
            outcome: SideComparisonOutcome {
                side,
                status: SideEvaluationStatus::Failed,
                carrier_envelope: envelope,
                artifact_digest,
                carrier_sha256,
                bundle_kind,
                is_counterfactual,
                scenario_digest,
                cut_id: None,
                replayed_result_digest,
                replayed_lineage_digest,
                replayed_row_count,
                has_verified_resolution_history: false,
                policy_identity: None,
                verification_report: Some(report),
                evaluator_access_trace: trace,
                extraction_error: None,
            },
            verified: None,
        };
    };

    let cut_id = Some(inputs.cut_id.clone());
    let policy_identity = build_side_policy_identity(&inputs);

    if !passed {
        return EvaluatedDropSide {
            outcome: SideComparisonOutcome {
                side,
                status: SideEvaluationStatus::Failed,
                carrier_envelope: envelope,
                artifact_digest,
                carrier_sha256,
                bundle_kind,
                is_counterfactual,
                scenario_digest,
                cut_id,
                replayed_result_digest,
                replayed_lineage_digest,
                replayed_row_count,
                has_verified_resolution_history: false,
                policy_identity: Some(policy_identity),
                verification_report: Some(report),
                evaluator_access_trace: trace,
                extraction_error: None,
            },
            verified: None,
        };
    }

    let Some(baseline_receipt) = eval.replayed_baseline_receipt else {
        return EvaluatedDropSide {
            outcome: SideComparisonOutcome {
                side,
                status: SideEvaluationStatus::Failed,
                carrier_envelope: envelope,
                artifact_digest,
                carrier_sha256,
                bundle_kind,
                is_counterfactual,
                scenario_digest,
                cut_id,
                replayed_result_digest,
                replayed_lineage_digest,
                replayed_row_count,
                has_verified_resolution_history: false,
                policy_identity: Some(policy_identity),
                verification_report: Some(report),
                evaluator_access_trace: trace,
                extraction_error: None,
            },
            verified: None,
        };
    };

    let (active_silver_rows, active_output_rows, active_result_digest) =
        if let Some(branch) = eval.branch {
            (
                branch.executed.branch_silver_rows,
                branch.executed.branch_rows,
                branch.result_digest,
            )
        } else {
            (
                eval.baseline_silver_rows,
                eval.replayed_baseline_rows,
                baseline_receipt.result_digest.clone(),
            )
        };

    let (has_verified_resolution_history, used_local_reconstruction_for_history) =
        verify_side_resolution_history(&inputs, policy);

    let outcome = SideComparisonOutcome {
        side,
        status: SideEvaluationStatus::Verified,
        carrier_envelope: envelope,
        artifact_digest,
        carrier_sha256,
        bundle_kind,
        is_counterfactual,
        scenario_digest: scenario_digest.clone(),
        cut_id,
        replayed_result_digest,
        replayed_lineage_digest,
        replayed_row_count,
        has_verified_resolution_history,
        policy_identity: Some(policy_identity.clone()),
        verification_report: Some(report),
        evaluator_access_trace: trace,
        extraction_error: None,
    };

    EvaluatedDropSide {
        outcome,
        verified: Some(VerifiedSideState {
            inputs,
            policy_identity,
            active_silver_rows,
            active_output_rows,
            active_result_digest,
            baseline_receipt,
            is_counterfactual,
            scenario_digest,
            has_verified_resolution_history,
            used_local_reconstruction_for_history,
        }),
    }
}

fn extraction_failed_side(
    side: ComparisonSide,
    disclosure_policy: DiagnosticDisclosurePolicy,
    raw_detail: &str,
) -> EvaluatedDropSide {
    let code = match side {
        ComparisonSide::Left => "LEFT_CARRIER_EXTRACTION_FAILED",
        ComparisonSide::Right => "RIGHT_CARRIER_EXTRACTION_FAILED",
    };
    let detail = match disclosure_policy {
        DiagnosticDisclosurePolicy::RedactedGeneric => REDACTED_FAILURE_DETAIL.to_owned(),
        DiagnosticDisclosurePolicy::FullInternal => raw_detail.to_owned(),
    };
    EvaluatedDropSide {
        outcome: SideComparisonOutcome {
            side,
            status: SideEvaluationStatus::Failed,
            carrier_envelope: None,
            artifact_digest: None,
            carrier_sha256: None,
            bundle_kind: None,
            is_counterfactual: false,
            scenario_digest: None,
            cut_id: None,
            replayed_result_digest: None,
            replayed_lineage_digest: None,
            replayed_row_count: None,
            has_verified_resolution_history: false,
            policy_identity: None,
            verification_report: None,
            evaluator_access_trace: EvaluatorAccessTrace::default(),
            extraction_error: Some(ComparisonRefusal {
                code: code.to_owned(),
                side: Some(side),
                dimension: None,
                detail,
            }),
        },
        verified: None,
    }
}

fn build_side_policy_identity(inputs: &EvaluatedInputs) -> SidePolicyIdentity {
    SidePolicyIdentity {
        provider_kind: inputs
            .bundle_coverage_manifest
            .subject
            .provider_kind
            .clone(),
        namespace: inputs.inventory.namespace.clone(),
        relation: inputs.relation.clone(),
        query_ir_digest: inputs.ir_digest.clone(),
        catalog_digest: inputs.base_catalog_digest.clone(),
        evidence_catalog_digest: inputs.evidence_catalog_digest.clone(),
        numeric_profile_id: inputs.ir.numeric_profile.clone(),
        numeric_profile_digest: inputs.numeric_profile_digest.clone(),
        execution_profile: inputs.ir.execution_profile.clone(),
        resolution_profile_digest: inputs.resolution_profile_digest.clone(),
        scope_digest: inputs.scope_binding.scope_digest().to_owned(),
    }
}

/// Independently verifies that `inputs` carries complete, authenticated Bronze
/// `ResolutionHistory` coverage covering the relation and every resolved fact (`Z02`).
///
/// Never upgrades a Silver-only manifest or fabricates missing Bronze segments.
fn verify_side_resolution_history(
    inputs: &EvaluatedInputs,
    policy: &RecipientVerifyPolicy,
) -> (bool, bool) {
    // Gate 1: Source-history role inventory must have zero Missing or Redacted entries
    // and Complete testimony for all five resolution roles on every resolved fact.
    if !source_history_is_complete(inputs) {
        return (false, false);
    }

    let Ok(bronze_digest) = inputs.source_history.canonical_digest_hex() else {
        return (false, false);
    };

    // Gate 2: Bundle coverage manifest must explicitly declare a Bronze ResolutionHistory
    // segment for this relation whose content digest matches the verified Bronze history.
    if !manifest_has_bronze_history_segment(
        &inputs.bundle_coverage_manifest,
        &inputs.relation,
        &bronze_digest,
    ) {
        return (false, false);
    }

    let inventories = authorized_inventory_records(policy, inputs);
    let Ok(verifier) = build_offline_verifier(&policy.pinned_keys, inventories) else {
        return (false, false);
    };
    let Ok(current_trust_digest) = trust_snapshot_digest_hex(&policy.current_trust_snapshot) else {
        return (false, false);
    };

    // Gate 3a: Attempt direct witness verification under the recipient's current trust snapshot.
    match verify_bronze_claim_in_manifest(
        &inputs.bundle_coverage_manifest,
        &inputs.bundle_claim_inputs,
        inputs,
        policy,
        &bronze_digest,
        &current_trust_digest,
        &verifier,
    ) {
        BronzeClaimOutcome::Verified => return (true, false),
        BronzeClaimOutcome::Rejected => return (false, false),
        BronzeClaimOutcome::PureTrustRotationRejected => {}
    }

    // Gate 3b: Direct verification failed solely due to trust-snapshot rotation AND the
    // recipient explicitly authorized local reconstruction for this pinned inventory.
    // Never enter Gate 3b on forged, revoked, expired, wrong-audience, or missing proofs.
    let Some(local_rec) = policy.local_reconstructor.as_ref() else {
        return (false, false);
    };
    if !policy
        .authorized_inventory_digests
        .contains(&inputs.inventory.digest)
    {
        return (false, false);
    }
    let Ok((local_manifest, local_claims)) =
        build_local_reconstructed_coverage(inputs, policy, local_rec, &current_trust_digest)
    else {
        return (false, false);
    };
    if verify_bronze_claim_in_manifest(
        &local_manifest,
        &local_claims,
        inputs,
        policy,
        &bronze_digest,
        &current_trust_digest,
        &verifier,
    ) == BronzeClaimOutcome::Verified
    {
        return (true, true);
    }

    (false, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BronzeClaimOutcome {
    Verified,
    PureTrustRotationRejected,
    Rejected,
}

fn source_history_is_complete(inputs: &EvaluatedInputs) -> bool {
    if inputs
        .source_history
        .entries
        .iter()
        .any(|e| e.state != SourceRoleCoverageState::Complete)
    {
        return false;
    }
    for fact_id in &inputs.competing_fact_ids {
        for role in SourceHistoryRole::ALL {
            let Some(entry) = inputs.source_history.role_entry(fact_id, role) else {
                return false;
            };
            if entry.state != SourceRoleCoverageState::Complete {
                return false;
            }
        }
    }
    true
}

fn manifest_has_bronze_history_segment(
    manifest: &CoverageManifest,
    relation: &str,
    bronze_digest: &str,
) -> bool {
    manifest.segments.iter().any(|seg| {
        seg.layer == Layer::Bronze
            && seg.relation == relation
            && seg.completeness_kind == CompletenessKind::ResolutionHistory
            && matches!(
                &seg.content_ref,
                ContentRef::Local { content_digest, .. } if content_digest == bronze_digest
            )
    })
}

fn verify_bronze_claim_in_manifest(
    manifest: &CoverageManifest,
    claim_inputs: &BTreeMap<String, ken_compiler::containment::ClaimVerificationInput>,
    inputs: &EvaluatedInputs,
    policy: &RecipientVerifyPolicy,
    bronze_digest: &str,
    current_trust_digest: &str,
    verifier: &ken_compiler::trust::OfflineTrustVerifier,
) -> BronzeClaimOutcome {
    let mut saw_pure_rotation = false;
    let mut saw_non_rotation_failure = false;

    for claim in &manifest.coverage_claims {
        let Some(seg) = manifest
            .segments
            .iter()
            .find(|s| s.segment_id == claim.segment_id)
        else {
            continue;
        };
        if seg.layer != Layer::Bronze
            || seg.relation != inputs.relation
            || seg.completeness_kind != CompletenessKind::ResolutionHistory
            || !seg.domain.unrestricted
        {
            continue;
        }
        let ContentRef::Local { content_digest, .. } = &seg.content_ref else {
            continue;
        };
        if content_digest != bronze_digest {
            continue;
        }
        let Some(ci) = claim_inputs.get(&claim.claim_id) else {
            saw_non_rotation_failure = true;
            continue;
        };
        let expected = ExpectedWitnessBinding {
            subject: manifest.subject.clone(),
            catalog_pair: inputs.catalog_pair.clone(),
            layer: Layer::Bronze,
            relation: inputs.relation.clone(),
            claim_kind: CompletenessKind::ResolutionHistory,
            temporal_axis: seg.temporal_axis.clone(),
            verifier_profile_id: ci.witness.authority_ref.verifier_profile_id.clone(),
            audience: policy.audience.clone(),
            scope_binding: Some(inputs.scope_binding.clone()),
            domain: Some(seg.domain.clone()),
            covered_content_digests: vec![bronze_digest.to_owned()],
            instantiated_requirement_digest: None,
            derivation_digest: None,
        };
        let req = ManifestVerificationRequest {
            manifest,
            claim_id: &claim.claim_id,
            witness_request: ken_compiler::trust::VerificationRequest {
                witness: &ci.witness,
                expected: &expected,
                proof: &ci.proof,
                trust_snapshot: &policy.current_trust_snapshot,
                evaluation_time: policy.evaluation_time,
                live_revocation_verified: false,
                limits: &EvidenceLimits::DEFAULT,
            },
        };
        match verify_manifest_witness(&req, verifier) {
            WitnessVerificationOutcome::Established(_) => return BronzeClaimOutcome::Verified,
            WitnessVerificationOutcome::Rejected { reasons }
                if claim.establishment_kind != EstablishmentKind::Unestablished
                    && is_pure_trust_rotation_bronze_rejection(
                        ci,
                        &reasons,
                        current_trust_digest,
                    ) =>
            {
                saw_pure_rotation = true;
            }
            WitnessVerificationOutcome::Rejected { .. }
            | WitnessVerificationOutcome::RequiresEvidence { .. } => {
                saw_non_rotation_failure = true;
            }
        }
    }

    if saw_pure_rotation && !saw_non_rotation_failure {
        BronzeClaimOutcome::PureTrustRotationRejected
    } else {
        BronzeClaimOutcome::Rejected
    }
}

/// Applies the canonical pure trust-rotation predicate (`verify/evaluator.rs::is_pure_trust_rotation_rejection`)
/// to a single candidate Bronze `ResolutionHistory` claim.
fn is_pure_trust_rotation_bronze_rejection(
    claim_input: &ken_compiler::containment::ClaimVerificationInput,
    reasons: &[WitnessRejectionReason],
    current_trust_digest: &str,
) -> bool {
    let rotated_with_proof = claim_input
        .witness
        .authority_ref
        .trust_snapshot_digest
        .as_deref()
        .is_some_and(|d| d != current_trust_digest)
        && matches!(
            claim_input.proof,
            WitnessProof::Attestation(_) | WitnessProof::LocalReconstruction(_)
        );
    rotated_with_proof
        && !reasons.is_empty()
        && reasons.contains(&WitnessRejectionReason::TrustSnapshotMismatch)
        && reasons.iter().all(|r| {
            matches!(
                r,
                WitnessRejectionReason::TrustSnapshotMismatch
                    | WitnessRejectionReason::UntrustedSigningKey { .. }
                    | WitnessRejectionReason::InvalidAttestation { .. }
                    | WitnessRejectionReason::ReconstructionFailed { .. }
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ken_compiler::containment::ClaimVerificationInput;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_WITNESS_DOMAIN, CoverageWitness,
        DEFAULT_COVERAGE_CHECK_VERSION, EvidenceSubject, PopulationDomain, WitnessCheckResult,
    };
    use ken_compiler::trust::AttestationProof;

    fn sample_claim_input(
        trust_snapshot_digest: Option<&str>,
        proof: WitnessProof,
    ) -> ClaimVerificationInput {
        let witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: "wit-bronze-1".to_owned(),
            subject: EvidenceSubject {
                provider_kind: "parley-vous".to_owned(),
                namespace: "ns".to_owned(),
                native_cut_digest: "0".repeat(64),
                resolver_version: "parley-vous/v1".to_owned(),
                catalog_digest: "1".repeat(64),
                evidence_catalog_digest: Some("2".repeat(64)),
                numeric_profile_id: "bunny.exact/v1".to_owned(),
                numeric_profile_digest: "3".repeat(64),
                execution_profile: "ken.exec/v1".to_owned(),
                scope_digest: "4".repeat(64),
            },
            layer: Layer::Bronze,
            relation: "metrics".to_owned(),
            claim_kind: CompletenessKind::ResolutionHistory,
            domain: PopulationDomain {
                equalities: vec![],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role: None,
                unrestricted: true,
            },
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec!["5".repeat(64)],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Attested,
                issuer_id: "issuer-1".to_owned(),
                verifier_profile_id: "profile-1".to_owned(),
                trust_snapshot_digest: trust_snapshot_digest.map(str::to_owned),
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: Some("6".repeat(64)),
            signatures: vec![],
            metadata: None,
        };
        ClaimVerificationInput { witness, proof }
    }

    fn sample_attestation_proof() -> WitnessProof {
        WitnessProof::Attestation(AttestationProof {
            key_id: "k1".to_owned(),
            algorithm: "hmac-sha256".to_owned(),
            signature: "a".repeat(64),
            bound_audience: "aud:test".to_owned(),
            embedded_key_material: None,
        })
    }

    #[test]
    fn pure_trust_rotation_predicate_accepts_only_rotation_compatible_rejections() {
        let current = "c".repeat(64);
        let old = "b".repeat(64);

        let rotated = sample_claim_input(Some(&old), sample_attestation_proof());
        assert!(is_pure_trust_rotation_bronze_rejection(
            &rotated,
            &[WitnessRejectionReason::TrustSnapshotMismatch],
            &current,
        ));
        assert!(is_pure_trust_rotation_bronze_rejection(
            &rotated,
            &[
                WitnessRejectionReason::TrustSnapshotMismatch,
                WitnessRejectionReason::UntrustedSigningKey {
                    issuer_id: "issuer-1".to_owned(),
                    key_id: "k1".to_owned(),
                },
            ],
            &current,
        ));

        // Forged under current trust (same snapshot digest, InvalidAttestation).
        let forged_current = sample_claim_input(Some(&current), sample_attestation_proof());
        assert!(!is_pure_trust_rotation_bronze_rejection(
            &forged_current,
            &[WitnessRejectionReason::InvalidAttestation {
                detail: "bad sig".to_owned(),
            }],
            &current,
        ));

        // Revoked key/issuer must NEVER qualify, even alongside TrustSnapshotMismatch.
        assert!(!is_pure_trust_rotation_bronze_rejection(
            &rotated,
            &[
                WitnessRejectionReason::TrustSnapshotMismatch,
                WitnessRejectionReason::KeyRevoked {
                    key_id: "k1".to_owned(),
                },
            ],
            &current,
        ));
        assert!(!is_pure_trust_rotation_bronze_rejection(
            &rotated,
            &[
                WitnessRejectionReason::TrustSnapshotMismatch,
                WitnessRejectionReason::AuthorityRevoked {
                    issuer_id: "issuer-1".to_owned(),
                },
            ],
            &current,
        ));

        // Audience or scope mismatch must NEVER qualify, even alongside TrustSnapshotMismatch.
        assert!(!is_pure_trust_rotation_bronze_rejection(
            &rotated,
            &[
                WitnessRejectionReason::TrustSnapshotMismatch,
                WitnessRejectionReason::AudienceOrScopeMismatch {
                    detail: "wrong audience",
                },
            ],
            &current,
        ));

        // Missing proof must NEVER qualify.
        let no_proof = sample_claim_input(Some(&old), WitnessProof::None);
        assert!(!is_pure_trust_rotation_bronze_rejection(
            &no_proof,
            &[WitnessRejectionReason::TrustSnapshotMismatch],
            &current,
        ));
    }
}
