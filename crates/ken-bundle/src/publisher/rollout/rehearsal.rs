//! End-to-end operational rollout and failure rehearsal helpers exercising real
//! legacy v1 (`G6`) bundle verification, [`ManagedPublicationGate`],
//! [`crate::publisher::store::PublisherStore`], authority revocation/supersession,
//! lost history recovery, and rollback traces (`RFC 12` §5–§6, `DC06`, `DC08`, `EF10`, `Z03`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bundle::{
    BUNDLE_FORMAT_VERSION, BundleError, BundleLimits, PortableBundle, verify_bundle,
};
use crate::publisher::authority::RELEASE_BLOCKED_CODE;
use crate::publisher::delivery::InstrumentedSink;
use crate::publisher::gate::{
    GateOperatorError, ManagedPublicResponse, ManagedPublicationGate, ManagedRetrySubmission,
    ManagedSubmission, PrivilegedAuditLog, PrivilegedAuditReason, SubmitterSecret,
};
use crate::publisher::policy::ReleasePolicy;
use crate::publisher::store::StoreError;

use super::catalog::{LegacyV1ReceiptAnchor, ROLLOUT_REHEARSAL_REPORT_VERSION};

/// Errors produced during operational rollout failure rehearsals (`Z03`).
#[derive(Debug, Error)]
pub enum RehearsalError {
    /// Legacy v1 (`G6`) bundle verification failed.
    #[error("legacy v1 bundle verification failed: {0}")]
    LegacyV1Bundle(#[from] BundleError),
    /// Legacy v1 bundle manifest did not match the anchored G6 receipt metadata.
    #[error("legacy v1 anchor mismatch: expected {expected}, found {found}")]
    LegacyV1AnchorMismatch {
        /// Expected anchor value.
        expected: String,
        /// Observed bundle value.
        found: String,
    },
    /// Underlying protected publisher store error.
    #[error("publisher store error during rehearsal: {0}")]
    Store(#[from] StoreError),
    /// Operator authority or rollback action failed.
    #[error("operator action failed during rehearsal: {0}")]
    Operator(#[from] GateOperatorError),
    /// A failure rehearsal unexpectedly allowed delivery or wrote recipient bytes.
    #[error("rehearsal invariant violated: {detail}")]
    InvariantViolated {
        /// Actionable violation detail.
        detail: String,
    },
}

/// Verification receipt proving a legacy v1 (`G6`) bundle remains readable unchanged (`Z03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyV1VerificationReport {
    /// Wire report version (`ken.rollout-rehearsal-report/v1`).
    pub version: String,
    /// Verified legacy bundle format version (`ken.investigation-bundle/v1`).
    pub bundle_format_version: String,
    /// Verified canonical v1 manifest digest.
    pub manifest_digest: String,
    /// Preserved historical G6 receipt document path.
    pub receipt_doc_path: String,
    /// Original `offline_complete` transport flag preserved unchanged.
    pub offline_complete: bool,
}

/// Structured report from rehearsing operator rollback / disabled publication (`DC06`, `DC08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisabledPublisherRehearsalReport {
    /// Wire report version (`ken.rollout-rehearsal-report/v1`).
    pub version: String,
    /// Store generation recorded by operator rollback (`disable_publication`).
    pub rollback_generation: u64,
    /// Uniform public refusal code emitted after disabling publication.
    pub public_refusal_code: String,
    /// Newly delivered sink bytes after disabling publication (must be `0`).
    pub new_delivered_bytes: u64,
    /// Committed exposure count observed immediately before rollback.
    pub exposures_before: usize,
    /// Committed exposure count observed after rollback and blocked submission.
    pub exposures_after: usize,
    /// Whether 100% of earlier recorded exposures survived unchanged.
    pub exposures_preserved: bool,
    /// Store `publication_enabled` flag after rollback (must be `false`).
    pub store_publication_enabled_after: bool,
}

/// Structured report from rehearsing withdrawn authority (policy supersession + issuer revocation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawnAuthorityRehearsalReport {
    /// Wire report version (`ken.rollout-rehearsal-report/v1`).
    pub version: String,
    /// Store generation after policy supersession.
    pub policy_supersession_generation: u64,
    /// Store generation after trusted issuer revocation.
    pub issuer_revocation_generation: u64,
    /// Uniform public refusal code emitted on fresh submission and retry.
    pub public_refusal_code: String,
    /// Newly delivered sink bytes across both blocked attempts (must be `0`).
    pub new_delivered_bytes: u64,
    /// Committed exposure count before authority withdrawal.
    pub exposures_before: usize,
    /// Committed exposure count after authority withdrawal and blocked attempts.
    pub exposures_after: usize,
    /// Whether 100% of earlier recorded exposures survived unchanged.
    pub exposures_preserved: bool,
    /// Whether retrying a previously committed intent also failed reauthorization cleanly.
    pub existing_retry_blocked: bool,
}

/// Structured report from rehearsing missing history refusal plus operator recovery and rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LostHistoryRehearsalReport {
    /// Wire report version (`ken.rollout-rehearsal-report/v1`).
    pub version: String,
    /// Uniform public refusal code emitted when history is missing (`RELEASE_BLOCKED`).
    pub public_refusal_code: String,
    /// Newly delivered sink bytes on missing-history refusal (must be `0`).
    pub new_delivered_bytes: u64,
    /// Surviving committed exposure count before the refusal and operator recovery.
    pub exposures_before: usize,
    /// Surviving committed exposure count after operator reconciliation and rollback.
    pub exposures_after: usize,
    /// Whether surviving exposures remained preserved.
    pub exposures_preserved: bool,
    /// Whether operator reconciliation completed before rollback.
    pub reconciled_before_rollback: bool,
    /// Store generation recorded by operator rollback.
    pub rollback_generation: u64,
    /// Store `publication_enabled` flag after rollback (must be `false`).
    pub store_publication_enabled_after: bool,
}

/// Verifies that a legacy v1 (`G6`) [`PortableBundle`] remains readable and matches its
/// [`LegacyV1ReceiptAnchor`] unchanged (`Z03`).
///
/// # Errors
///
/// Returns [`RehearsalError`] if v1 verification fails, `anchor.receipt_doc_path` is empty
/// or whitespace-only, or the bundle disagrees with `anchor`.
pub fn verify_legacy_v1_receipt_readable(
    bundle: &PortableBundle,
    anchor: &LegacyV1ReceiptAnchor,
    limits: BundleLimits,
) -> Result<LegacyV1VerificationReport, RehearsalError> {
    verify_bundle(bundle, limits)?;
    if anchor.receipt_doc_path.trim().is_empty() {
        return Err(RehearsalError::LegacyV1AnchorMismatch {
            expected: "non-empty legacy v1 receipt_doc_path".to_owned(),
            found: anchor.receipt_doc_path.clone(),
        });
    }
    if bundle.manifest.version != BUNDLE_FORMAT_VERSION
        || bundle.manifest.version != anchor.bundle_format_version
    {
        return Err(RehearsalError::LegacyV1AnchorMismatch {
            expected: anchor.bundle_format_version.clone(),
            found: bundle.manifest.version.clone(),
        });
    }
    if bundle.manifest.manifest_digest != anchor.manifest_digest {
        return Err(RehearsalError::LegacyV1AnchorMismatch {
            expected: anchor.manifest_digest.clone(),
            found: bundle.manifest.manifest_digest.clone(),
        });
    }
    Ok(LegacyV1VerificationReport {
        version: ROLLOUT_REHEARSAL_REPORT_VERSION.to_owned(),
        bundle_format_version: bundle.manifest.version.clone(),
        manifest_digest: bundle.manifest.manifest_digest.clone(),
        receipt_doc_path: anchor.receipt_doc_path.clone(),
        offline_complete: bundle.manifest.offline_complete,
    })
}

/// Rehearses operator rollback (`disable_publication`) followed by a candidate submission,
/// proving `RELEASE_BLOCKED`, `0` newly delivered bytes, and 100% exposure preservation (`DC06`, `DC08`).
///
/// # Errors
///
/// Returns [`RehearsalError`] if operator rollback fails, store inspection fails, the
/// privileged refusal cause is not [`PrivilegedAuditReason::PublicationDisabledOnStore`],
/// or the disabled publisher unexpectedly delivers bytes, loses recorded exposures, or leaves
/// `publication_enabled` active after rollback.
pub fn rehearse_disabled_publisher_preserves_exposures(
    gate: &ManagedPublicationGate,
    operator_credential: &SubmitterSecret,
    follow_up_submission: &ManagedSubmission<'_>,
    sink: &mut InstrumentedSink,
    audit_log: &mut PrivilegedAuditLog,
    audit_credential: &SubmitterSecret,
) -> Result<DisabledPublisherRehearsalReport, RehearsalError> {
    let exposures_before = gate
        .worker()
        .store()
        .read_snapshot()?
        .total_exposure_count();
    let bytes_before = sink.total_bytes_written();

    let rollback_generation = gate.rollback_as_operator(operator_credential)?;
    let outcome = gate.submit_and_deliver(follow_up_submission, sink, audit_log);
    let bytes_after = sink.total_bytes_written();
    let new_delivered_bytes = bytes_after.saturating_sub(bytes_before);

    let public_refusal_code = expect_uniform_blocked(&outcome.public_response)?;
    require_audit_reason(
        audit_log,
        audit_credential,
        &follow_up_submission.candidate.request_id,
        "disabled-publisher follow-up",
        |reason| matches!(reason, PrivilegedAuditReason::PublicationDisabledOnStore),
    )?;
    if new_delivered_bytes != 0 {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "disabled publisher delivered {new_delivered_bytes} bytes after rollback"
            ),
        });
    }

    let snap_after = gate.worker().store().read_snapshot()?;
    let exposures_after = snap_after.total_exposure_count();
    let store_publication_enabled_after = snap_after.publication_enabled();
    ensure_post_rollback_invariants(
        "rollback",
        exposures_before,
        exposures_after,
        store_publication_enabled_after,
    )?;

    Ok(DisabledPublisherRehearsalReport {
        version: ROLLOUT_REHEARSAL_REPORT_VERSION.to_owned(),
        rollback_generation,
        public_refusal_code,
        new_delivered_bytes,
        exposures_before,
        exposures_after,
        exposures_preserved: true,
        store_publication_enabled_after,
    })
}

/// Rehearses withdrawn authority (policy supersession + trusted issuer revocation) across
/// both a fresh submission and a retry of an already-committed request, proving `0` newly
/// delivered bytes and 100% exposure preservation (`DC06`, `DC08`, `EF10`).
///
/// # Errors
///
/// Returns [`RehearsalError`] if store updates fail, a privileged refusal cause is not the
/// withdrawn-authority denial or live reauthorization block, or any submission unexpectedly
/// delivers bytes.
#[expect(
    clippy::too_many_arguments,
    reason = "withdrawn-authority rehearsal binds the gate, issuer, policy, fresh and retry submissions, sink, and privileged audit authority"
)]
pub fn rehearse_withdrawn_authority_preserves_exposures(
    gate: &ManagedPublicationGate,
    issuer_to_revoke: &str,
    superseded_policy: ReleasePolicy,
    fresh_submission: &ManagedSubmission<'_>,
    retry_existing: &ManagedRetrySubmission<'_>,
    sink: &mut InstrumentedSink,
    audit_log: &mut PrivilegedAuditLog,
    audit_credential: &SubmitterSecret,
) -> Result<WithdrawnAuthorityRehearsalReport, RehearsalError> {
    let store = gate.worker().store();
    let exposures_before = store.read_snapshot()?.total_exposure_count();
    let bytes_before = sink.total_bytes_written();

    let policy_supersession_generation = store.update_policy(superseded_policy)?;
    let issuer_revocation_generation = store.revoke_trusted_issuer(issuer_to_revoke)?;

    let fresh_outcome = gate.submit_and_deliver(fresh_submission, sink, audit_log);
    let public_refusal_code = expect_uniform_blocked(&fresh_outcome.public_response)?;
    require_audit_reason(
        audit_log,
        audit_credential,
        &fresh_submission.candidate.request_id,
        "withdrawn-authority fresh submission",
        withdrawn_authority_denial,
    )?;

    let retry_outcome = gate.deliver_existing(retry_existing, sink, audit_log);
    let _retry_code = expect_uniform_blocked(&retry_outcome.public_response)?;
    require_audit_reason(
        audit_log,
        audit_credential,
        &retry_existing.handoff.request_id,
        "withdrawn-authority existing retry",
        |reason| matches!(reason, PrivilegedAuditReason::ReauthorizationBlocked { .. }),
    )?;

    let new_delivered_bytes = sink.total_bytes_written().saturating_sub(bytes_before);
    if new_delivered_bytes != 0 {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "withdrawn authority delivered {new_delivered_bytes} bytes on blocked attempts"
            ),
        });
    }

    let exposures_after = store.read_snapshot()?.total_exposure_count();
    let exposures_preserved = exposures_after == exposures_before;
    if !exposures_preserved {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "exposure count drifted after authority withdrawal: before={exposures_before}, after={exposures_after}"
            ),
        });
    }

    Ok(WithdrawnAuthorityRehearsalReport {
        version: ROLLOUT_REHEARSAL_REPORT_VERSION.to_owned(),
        policy_supersession_generation,
        issuer_revocation_generation,
        public_refusal_code,
        new_delivered_bytes,
        exposures_before,
        exposures_after,
        exposures_preserved,
        existing_retry_blocked: !retry_outcome.public_response.is_allowed(),
    })
}

/// Rehearses a missing-history refusal followed by operator reconciliation and rollback,
/// proving `RELEASE_BLOCKED`, `0` newly delivered bytes, and surviving exposure preservation (`DC06`).
///
/// # Errors
///
/// Returns [`RehearsalError`] if operator recovery/rollback fails, bytes leak on refusal,
/// the privileged refusal cause is not a missing-history review, reconciliation does not
/// verify history before rollback, recorded exposures drift, or `publication_enabled`
/// remains active after rollback.
pub fn rehearse_lost_history_and_operator_recovery(
    gate: &ManagedPublicationGate,
    operator_credential: &SubmitterSecret,
    missing_history_submission: &ManagedSubmission<'_>,
    sink: &mut InstrumentedSink,
    audit_log: &mut PrivilegedAuditLog,
    audit_credential: &SubmitterSecret,
) -> Result<LostHistoryRehearsalReport, RehearsalError> {
    let store = gate.worker().store();
    let exposures_before = store.read_snapshot()?.total_exposure_count();
    let bytes_before = sink.total_bytes_written();

    let blocked_outcome = gate.submit_and_deliver(missing_history_submission, sink, audit_log);
    let public_refusal_code = expect_uniform_blocked(&blocked_outcome.public_response)?;
    require_audit_reason(
        audit_log,
        audit_credential,
        &missing_history_submission.candidate.request_id,
        "missing-history submission",
        missing_history_review,
    )?;
    let new_delivered_bytes = sink.total_bytes_written().saturating_sub(bytes_before);
    if new_delivered_bytes != 0 {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "missing-history submission delivered {new_delivered_bytes} bytes on refusal"
            ),
        });
    }

    let reconciliation = gate.reconcile_as_operator(operator_credential)?;
    ensure_reconciled_before_rollback(
        exposures_before,
        reconciliation.store_recovery.verified_exposure_count,
        reconciliation.store_recovery.committed_generation,
    )?;

    let rollback_generation = gate.rollback_as_operator(operator_credential)?;
    let snap_after = store.read_snapshot()?;
    let exposures_after = snap_after.total_exposure_count();
    let store_publication_enabled_after = snap_after.publication_enabled();
    ensure_post_rollback_invariants(
        "lost-history recovery and rollback",
        exposures_before,
        exposures_after,
        store_publication_enabled_after,
    )?;

    Ok(LostHistoryRehearsalReport {
        version: ROLLOUT_REHEARSAL_REPORT_VERSION.to_owned(),
        public_refusal_code,
        new_delivered_bytes,
        exposures_before,
        exposures_after,
        exposures_preserved: true,
        reconciled_before_rollback: true,
        rollback_generation,
        store_publication_enabled_after,
    })
}

fn ensure_reconciled_before_rollback(
    exposures_before: usize,
    verified_exposure_count: usize,
    committed_generation: u64,
) -> Result<(), RehearsalError> {
    if verified_exposure_count != exposures_before || committed_generation < 1 {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "operator reconciliation failed before rollback: verified_exposure_count={verified_exposure_count}, exposures_before={exposures_before}, committed_generation={committed_generation}"
            ),
        });
    }
    Ok(())
}

fn ensure_post_rollback_invariants(
    context: &str,
    exposures_before: usize,
    exposures_after: usize,
    publication_enabled_after: bool,
) -> Result<(), RehearsalError> {
    if exposures_after != exposures_before {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "exposure count drifted across {context}: before={exposures_before}, after={exposures_after}"
            ),
        });
    }
    if publication_enabled_after {
        return Err(RehearsalError::InvariantViolated {
            detail: format!("store publication remained enabled after {context}"),
        });
    }
    Ok(())
}

fn require_audit_reason(
    audit_log: &PrivilegedAuditLog,
    audit_credential: &SubmitterSecret,
    request_id: &str,
    context: &str,
    expected: impl Fn(&PrivilegedAuditReason) -> bool,
) -> Result<(), RehearsalError> {
    let records = audit_log.read_authorized(audit_credential)?;
    let Some(record) = records
        .iter()
        .rev()
        .find(|record| record.request_id == request_id)
    else {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "{context} recorded no privileged audit entry for request {request_id}"
            ),
        });
    };
    if expected(&record.reason) {
        return Ok(());
    }
    Err(RehearsalError::InvariantViolated {
        detail: format!(
            "{context} refused with unexpected privileged cause {:?}",
            record.reason
        ),
    })
}

fn withdrawn_authority_denial(reason: &PrivilegedAuditReason) -> bool {
    match reason {
        PrivilegedAuditReason::ReleaseDenied { reasons, .. } => reasons.iter().any(|detail| {
            detail.contains("UntrustedIssuer")
                || detail.contains("ExplicitGrantDeny")
                || detail.contains("ExpiredGrant")
                || detail.contains("PolicyExpired")
        }),
        _ => false,
    }
}

fn missing_history_review(reason: &PrivilegedAuditReason) -> bool {
    match reason {
        PrivilegedAuditReason::ReleaseReviewRequired { reasons, .. } => reasons
            .iter()
            .any(|detail| detail.contains("MissingHistory")),
        _ => false,
    }
}

fn expect_uniform_blocked(response: &ManagedPublicResponse) -> Result<String, RehearsalError> {
    match response {
        ManagedPublicResponse::Blocked { code } if code == RELEASE_BLOCKED_CODE => Ok(code.clone()),
        ManagedPublicResponse::Blocked { code } => Err(RehearsalError::InvariantViolated {
            detail: format!("expected public refusal code {RELEASE_BLOCKED_CODE}, found {code}"),
        }),
        ManagedPublicResponse::Allowed { request_id, .. } => {
            Err(RehearsalError::InvariantViolated {
                detail: format!("rehearsal unexpectedly allowed request {request_id}"),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField, QueryIr,
        QueryNode, RelationRef, SemanticType,
    };
    use ken_numeric::EXACT_PROFILE_ID;

    use crate::bundle::export_bundle;
    use crate::publisher::authority::{
        HistoryAvailability, OverlapResolution, QueryAccessState, ReleaseAuthRequest,
        SessionExportState,
    };
    use crate::publisher::classifier::CandidateQuerySpec;
    use crate::publisher::decision::{ReleaseCoverageBinding, StagedCandidateInput};
    use crate::publisher::delivery::PublisherDeliveryWorker;
    use crate::publisher::gate::{AdapterInterface, ManagedGateConfig};
    use crate::publisher::history::{
        AudienceRecord, HistoryQueryRequest, HistoryWatermarkCheck, OverlapIndex, OverlapIndexSpec,
        SeparationEvidence,
    };
    use crate::publisher::policy::{
        AnalysisLimits, CatalogPairBinding, EffectiveInterval, FieldClassification, GrantEffect,
        RELEASE_POLICY_VERSION, ReleaseGrant, ReleaseMode, ReleasePolicySpec,
    };
    use crate::publisher::store::{CommitCandidateInput, PublisherStore, StoreInitConfig};

    use super::*;

    const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
    const POLICY_ID: &str = "pol.rehearsal-unit/v1";
    const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
    const INTERVAL_START: i64 = 1_770_000_000;
    const INTERVAL_END: i64 = 1_790_000_000;
    const DESTINATION_ID: &str = "dest.rehearsal.partner";
    const AUDIENCE_ID: &str = "aud.rehearsal.partner";
    const PRINCIPAL_ID: &str = "principal.rehearsal.publisher";
    const SUBMITTER_ID: &str = "submitter.rehearsal.publisher";
    const DOMAIN_PARTNER: &str = "dom.rehearsal.partner";

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ken-rollout-rehearsal-{label}-{}-{seq}",
                std::process::id()
            ));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if self.path.exists() {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    fn build_valid_legacy_v1_bundle() -> PortableBundle {
        let digest = "a".repeat(64);
        let files = BTreeMap::from([
            (
                "catalog.json".to_owned(),
                br#"{"format":"wesley-data-catalog/v2"}"#.to_vec(),
            ),
            (
                "cut/events.jsonl".to_owned(),
                b"{\"id\":1,\"views\":10}\n".to_vec(),
            ),
        ]);
        export_bundle(
            &digest,
            &digest,
            &digest,
            EXACT_PROFILE_ID,
            DEFAULT_EXECUTION_PROFILE,
            &digest,
            &digest,
            files,
            &[],
            BundleLimits::default(),
        )
        .unwrap_or_else(|err| panic!("export valid legacy v1 bundle: {err}"))
    }

    fn load_catalog_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(
            include_str!("../../../../../fixtures/publisher/dc03_catalog_base_v2.json"),
            include_str!("../../../../../fixtures/publisher/dc03_evidence_companion_v1.json"),
        )
        .unwrap_or_else(|err| panic!("load dc03 catalog pair: {err}"))
    }

    fn build_policy(pair: &CheckedCatalogPair) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .unwrap_or_else(|err| panic!("catalog pair binding: {err}"));
        let effective_interval = EffectiveInterval::new(INTERVAL_START, INTERVAL_END)
            .unwrap_or_else(|err| panic!("effective interval: {err}"));
        ReleasePolicy::from_spec(ReleasePolicySpec {
            version: RELEASE_POLICY_VERSION.to_owned(),
            policy_id: POLICY_ID.to_owned(),
            revision: 1,
            issuer: ISSUER_ID.to_owned(),
            effective_interval,
            permitted_principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            permitted_audiences: BTreeSet::from([AUDIENCE_ID.to_owned()]),
            permitted_purposes: BTreeSet::from(["purpose.public-report".to_owned()]),
            permitted_destinations: BTreeSet::from([DESTINATION_ID.to_owned()]),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            provider_namespaces: BTreeSet::from(["parley.rehearsal".to_owned()]),
            permitted_cut_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from(["clinic.record/v1".to_owned()]),
            exportable_fields: BTreeSet::from(["display_name".to_owned()]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
            composition_domain: DOMAIN_PARTNER.to_owned(),
            protected_facts: BTreeSet::new(),
            review_triggers: BTreeSet::new(),
            analysis_limits: AnalysisLimits {
                max_units: 1_000,
                max_cells: 64,
                max_bytes: 1_048_576,
                max_work_steps: 50_000,
            },
            field_classifications: BTreeMap::from([(
                "display_name".to_owned(),
                FieldClassification::Public,
            )]),
            restricted_aggregate: None,
            grants: vec![ReleaseGrant {
                grant_id: "grant.rehearsal.partner".to_owned(),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::PublicMaterial,
                principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
                audience: AUDIENCE_ID.to_owned(),
                purpose: "purpose.public-report".to_owned(),
                destination: DESTINATION_ID.to_owned(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair,
                scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            }],
        })
        .unwrap_or_else(|err| panic!("build policy: {err}"))
    }

    fn build_overlap_index() -> OverlapIndex {
        OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::new(),
            audiences: vec![AudienceRecord {
                audience_id: AUDIENCE_ID.to_owned(),
                aliases: BTreeSet::new(),
                composition_domains: BTreeSet::from([DOMAIN_PARTNER.to_owned()]),
                collusion_groups: BTreeSet::from(["cg.rehearsal.partner".to_owned()]),
                policy_namespaces: BTreeSet::from(["ns.rehearsal".to_owned()]),
                separation: SeparationEvidence::VerifiedDisjoint {
                    attestation_id: "att.rehearsal.partner".to_owned(),
                    attested_by: ISSUER_ID.to_owned(),
                },
            }],
            edges: Vec::new(),
        })
        .unwrap_or_else(|err| panic!("build overlap index: {err}"))
    }

    fn build_query_spec() -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: "ClinicPublicRoster".to_owned(),
            query: QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            name: "ClinicRoster".to_owned(),
                            layer: Layer::Silver,
                            schema_digest: None,
                        },
                    }),
                    fields: vec![ProjectedField {
                        alias: "label".to_owned(),
                        expr: Expr::Field {
                            field_id: "display_name".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            },
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        }
    }

    #[test]
    fn verify_legacy_v1_receipt_readable_rejects_empty_receipt_doc_path() {
        let bundle = build_valid_legacy_v1_bundle();
        let anchor = LegacyV1ReceiptAnchor {
            receipt_doc_path: String::new(),
            bundle_format_version: BUNDLE_FORMAT_VERSION.to_owned(),
            manifest_digest: bundle.manifest.manifest_digest.clone(),
        };

        let result = verify_legacy_v1_receipt_readable(&bundle, &anchor, BundleLimits::default());
        assert!(
            matches!(result, Err(RehearsalError::LegacyV1AnchorMismatch { .. })),
            "empty receipt_doc_path must fail with LegacyV1AnchorMismatch, got {result:?}"
        );
    }

    #[test]
    fn verify_legacy_v1_receipt_readable_rejects_whitespace_only_receipt_doc_path() {
        let bundle = build_valid_legacy_v1_bundle();
        let anchor = LegacyV1ReceiptAnchor {
            receipt_doc_path: "  \t\n ".to_owned(),
            bundle_format_version: BUNDLE_FORMAT_VERSION.to_owned(),
            manifest_digest: bundle.manifest.manifest_digest.clone(),
        };

        let result = verify_legacy_v1_receipt_readable(&bundle, &anchor, BundleLimits::default());
        assert!(
            matches!(result, Err(RehearsalError::LegacyV1AnchorMismatch { .. })),
            "whitespace-only receipt_doc_path must fail with LegacyV1AnchorMismatch, got {result:?}"
        );
    }

    fn build_missing_history_auth_request(pair: &CheckedCatalogPair) -> ReleaseAuthRequest {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .unwrap_or_else(|err| panic!("catalog pair binding: {err}"));
        ReleaseAuthRequest {
            policy_id: POLICY_ID.to_owned(),
            policy_revision: 1,
            principal: PRINCIPAL_ID.to_owned(),
            audience: AUDIENCE_ID.to_owned(),
            purpose: "purpose.public-report".to_owned(),
            destination: DESTINATION_ID.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair,
            provider_namespace: "parley.rehearsal".to_owned(),
            scope: "ClinicRoster".to_owned(),
            mode: ReleaseMode::PublicMaterial,
            requested_fields: BTreeSet::from(["display_name".to_owned()]),
            requested_relationships: BTreeSet::new(),
            requested_transformations: BTreeSet::from(["identity".to_owned()]),
            output_shape: "bundle.portable/v2".to_owned(),
            template: "template.ken-v2/v1".to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs: EVAL_EPOCH_SECS,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability: HistoryAvailability::Missing,
            active_review_triggers: BTreeSet::new(),
        }
    }

    #[test]
    fn rehearse_lost_history_reconciles_first_refusal_on_generation_zero_store() {
        let pair = load_catalog_pair();
        let policy = build_policy(&pair);
        let dir = TempDirGuard::new("gen0-unreconciled");
        let mut init_cfg = StoreInitConfig::new(
            "store.rehearsal.gen0",
            BTreeSet::from([ISSUER_ID.to_owned()]),
            vec![policy.clone()],
            build_overlap_index(),
        );
        init_cfg.initial_domains = BTreeSet::from([DOMAIN_PARTNER.to_owned()]);
        init_cfg.publication_enabled = true;
        let store = PublisherStore::initialize(dir.path(), init_cfg)
            .unwrap_or_else(|err| panic!("initialize gen-0 store: {err}"));

        let submitter_secret = SubmitterSecret::new("rehearsal-submitter-secret");
        let audit_secret = SubmitterSecret::new("rehearsal-audit-secret");
        let operator_secret = SubmitterSecret::new("rehearsal-operator-secret");
        let gate = ManagedPublicationGate::new(
            PublisherDeliveryWorker::new(store),
            ManagedGateConfig::opt_in()
                .with_submitter(SUBMITTER_ID, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone())
                .with_operator_secret(operator_secret.clone()),
        );

        let missing_history_auth = build_missing_history_auth_request(&pair);
        let query_spec = build_query_spec();
        let history_req = HistoryQueryRequest::from_policy(
            &policy,
            AUDIENCE_ID,
            "missing_history.ken",
            HistoryWatermarkCheck::LedgerOnly,
        );
        let empty_labels = BTreeMap::new();
        let submission = ManagedSubmission {
            interface: AdapterInterface::Cli,
            submitter_id: SUBMITTER_ID.to_owned(),
            submitter_credential: &submitter_secret,
            session_export: SessionExportState::Authorized,
            candidate: CommitCandidateInput {
                request_id: "req.rehearsal.gen0".to_owned(),
                package_id: None,
                artifact_name: "missing_history.ken".to_owned(),
                auth_request: &missing_history_auth,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query_spec),
                auxiliary_associations: &[],
                trusted_association_labels: &empty_labels,
                coverage: ReleaseCoverageBinding {
                    query_access: QueryAccessState::Established,
                    coverage_decision_digest: None,
                    footprint_digest: None,
                    operation_kind: None,
                },
                source_cut_digests: BTreeSet::from(["a".repeat(64)]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_request: &history_req,
                staged_candidate: StagedCandidateInput::NotReached,
                restricted_composition: None,
                cross_policy_comparison: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
        };
        let mut sink = InstrumentedSink::new(DESTINATION_ID);
        let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

        let result = rehearse_lost_history_and_operator_recovery(
            &gate,
            &operator_secret,
            &submission,
            &mut sink,
            &mut audit_log,
            &audit_secret,
        );
        let report = result.expect("missing-history refusal must reconcile before rollback");
        assert!(report.reconciled_before_rollback);
        assert_eq!(report.exposures_before, 0);
        assert_eq!(report.exposures_after, 0);
        // The refusal commits generation one, then rollback commits generation two.
        assert_eq!(report.rollback_generation, 2);
    }

    #[test]
    fn verify_legacy_v1_receipt_readable_accepts_non_empty_receipt_doc_path() {
        let bundle = build_valid_legacy_v1_bundle();
        let anchor = LegacyV1ReceiptAnchor {
            receipt_doc_path: "docs/topics/verification/g6-exam-receipt.md".to_owned(),
            bundle_format_version: BUNDLE_FORMAT_VERSION.to_owned(),
            manifest_digest: bundle.manifest.manifest_digest.clone(),
        };

        let report = verify_legacy_v1_receipt_readable(&bundle, &anchor, BundleLimits::default())
            .unwrap_or_else(|err| panic!("valid anchor must succeed: {err}"));
        assert_eq!(report.receipt_doc_path, anchor.receipt_doc_path);
        assert_eq!(report.manifest_digest, bundle.manifest.manifest_digest);
    }

    #[test]
    fn reconciliation_invariant_rejects_generation_zero_or_exposure_mismatch() {
        for exposures in [0, 1, 2] {
            assert!(matches!(
                ensure_reconciled_before_rollback(exposures, exposures, 0),
                Err(RehearsalError::InvariantViolated { detail })
                    if detail.ends_with("committed_generation=0")
            ));
            assert!(ensure_reconciled_before_rollback(exposures, exposures, 1).is_ok());
        }
        assert!(matches!(
            ensure_reconciled_before_rollback(2, 1, 3),
            Err(RehearsalError::InvariantViolated { .. })
        ));
    }

    #[test]
    fn post_rollback_invariants_reject_publication_still_enabled() {
        let result = ensure_post_rollback_invariants("rollback", 2, 2, true);
        assert!(
            matches!(result, Err(RehearsalError::InvariantViolated { .. })),
            "publication_enabled=true after rollback must fail with InvariantViolated, got {result:?}"
        );
    }

    #[test]
    fn post_rollback_invariants_reject_exposure_count_drift() {
        let result =
            ensure_post_rollback_invariants("lost-history recovery and rollback", 3, 2, false);
        assert!(
            matches!(result, Err(RehearsalError::InvariantViolated { .. })),
            "exposure count drift across rollback must fail with InvariantViolated, got {result:?}"
        );
    }

    #[test]
    fn post_rollback_invariants_accept_preserved_disabled_state() {
        assert!(ensure_post_rollback_invariants("rollback", 3, 3, false).is_ok());
    }
}
