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
    ManagedSubmission, PrivilegedAuditLog, SubmitterSecret,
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
/// Returns [`RehearsalError`] if v1 verification fails or the bundle disagrees with `anchor`.
pub fn verify_legacy_v1_receipt_readable(
    bundle: &PortableBundle,
    anchor: &LegacyV1ReceiptAnchor,
    limits: BundleLimits,
) -> Result<LegacyV1VerificationReport, RehearsalError> {
    verify_bundle(bundle, limits)?;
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
/// Returns [`RehearsalError`] if operator rollback fails, store inspection fails, or the
/// disabled publisher unexpectedly delivers bytes or loses recorded exposures.
pub fn rehearse_disabled_publisher_preserves_exposures(
    gate: &ManagedPublicationGate,
    operator_credential: &SubmitterSecret,
    follow_up_submission: &ManagedSubmission<'_>,
    sink: &mut InstrumentedSink,
    audit_log: &mut PrivilegedAuditLog,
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
    if new_delivered_bytes != 0 {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "disabled publisher delivered {new_delivered_bytes} bytes after rollback"
            ),
        });
    }

    let snap_after = gate.worker().store().read_snapshot()?;
    let exposures_after = snap_after.total_exposure_count();
    let exposures_preserved = exposures_after == exposures_before;
    if !exposures_preserved {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "exposure count drifted across rollback: before={exposures_before}, after={exposures_after}"
            ),
        });
    }

    Ok(DisabledPublisherRehearsalReport {
        version: ROLLOUT_REHEARSAL_REPORT_VERSION.to_owned(),
        rollback_generation,
        public_refusal_code,
        new_delivered_bytes,
        exposures_before,
        exposures_after,
        exposures_preserved,
        store_publication_enabled_after: snap_after.publication_enabled(),
    })
}

/// Rehearses withdrawn authority (policy supersession + trusted issuer revocation) across
/// both a fresh submission and a retry of an already-committed request, proving `0` newly
/// delivered bytes and 100% exposure preservation (`DC06`, `DC08`, `EF10`).
///
/// # Errors
///
/// Returns [`RehearsalError`] if store updates fail or any submission unexpectedly delivers bytes.
pub fn rehearse_withdrawn_authority_preserves_exposures(
    gate: &ManagedPublicationGate,
    issuer_to_revoke: &str,
    superseded_policy: ReleasePolicy,
    fresh_submission: &ManagedSubmission<'_>,
    retry_existing: &ManagedRetrySubmission<'_>,
    sink: &mut InstrumentedSink,
    audit_log: &mut PrivilegedAuditLog,
) -> Result<WithdrawnAuthorityRehearsalReport, RehearsalError> {
    let store = gate.worker().store();
    let exposures_before = store.read_snapshot()?.total_exposure_count();
    let bytes_before = sink.total_bytes_written();

    let policy_supersession_generation = store.update_policy(superseded_policy)?;
    let issuer_revocation_generation = store.revoke_trusted_issuer(issuer_to_revoke)?;

    let fresh_outcome = gate.submit_and_deliver(fresh_submission, sink, audit_log);
    let public_refusal_code = expect_uniform_blocked(&fresh_outcome.public_response)?;

    let retry_outcome = gate.deliver_existing(retry_existing, sink, audit_log);
    let _retry_code = expect_uniform_blocked(&retry_outcome.public_response)?;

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
/// Returns [`RehearsalError`] if operator recovery/rollback fails or bytes leak on refusal.
pub fn rehearse_lost_history_and_operator_recovery(
    gate: &ManagedPublicationGate,
    operator_credential: &SubmitterSecret,
    missing_history_submission: &ManagedSubmission<'_>,
    sink: &mut InstrumentedSink,
    audit_log: &mut PrivilegedAuditLog,
) -> Result<LostHistoryRehearsalReport, RehearsalError> {
    let store = gate.worker().store();
    let exposures_before = store.read_snapshot()?.total_exposure_count();
    let bytes_before = sink.total_bytes_written();

    let blocked_outcome = gate.submit_and_deliver(missing_history_submission, sink, audit_log);
    let public_refusal_code = expect_uniform_blocked(&blocked_outcome.public_response)?;
    let new_delivered_bytes = sink.total_bytes_written().saturating_sub(bytes_before);
    if new_delivered_bytes != 0 {
        return Err(RehearsalError::InvariantViolated {
            detail: format!(
                "missing-history submission delivered {new_delivered_bytes} bytes on refusal"
            ),
        });
    }

    let reconciliation = gate.reconcile_as_operator(operator_credential)?;
    let reconciled_before_rollback = reconciliation.store_recovery.verified_exposure_count
        == exposures_before
        && reconciliation.store_recovery.committed_generation >= 1;

    let rollback_generation = gate.rollback_as_operator(operator_credential)?;
    let snap_after = store.read_snapshot()?;
    let exposures_after = snap_after.total_exposure_count();
    let exposures_preserved = exposures_after == exposures_before;

    Ok(LostHistoryRehearsalReport {
        version: ROLLOUT_REHEARSAL_REPORT_VERSION.to_owned(),
        public_refusal_code,
        new_delivered_bytes,
        exposures_before,
        exposures_after,
        exposures_preserved,
        reconciled_before_rollback,
        rollback_generation,
        store_publication_enabled_after: snap_after.publication_enabled(),
    })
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
