//! Public redacted release responses, redacted public operational logs, and
//! strictly separated privileged audit records (`RFC 12` §6, `DC08`, `U13`).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::super::authority::RELEASE_BLOCKED_CODE;
use super::super::staging::StagedCarrierKind;
use super::config::{AdapterInterface, GateOperatorError, SubmitterSecret};

/// Wire version tag for privileged managed release audit records (`U13`, `DC08`).
pub const MANAGED_GATE_AUDIT_VERSION: &str = "ken.managed-release-audit/v1";

/// Wire version tag for public managed release responses (`U13`, `DC08`).
pub const MANAGED_PUBLIC_RESPONSE_VERSION: &str = "ken.managed-release-response/v1";

/// Uniform unprivileged public response returned by every managed publication adapter (`RFC 12` §6, `DC08`).
///
/// On any refusal (denial, review, unauthorized submitter, disabled gate, staging violation,
/// composition violation, reauthorization block, or ambiguous commit), returns ONLY
/// [`ManagedPublicResponse::Blocked`] with `code == "RELEASE_BLOCKED"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[must_use]
pub enum ManagedPublicResponse {
    /// Candidate was approved, durably committed, reauthorized, and delivered to the sink.
    Allowed {
        /// Bound publisher request identifier.
        #[serde(rename = "requestId")]
        request_id: String,
        /// Bound committed delivery intent identifier.
        #[serde(rename = "intentId")]
        intent_id: String,
        /// Bound designated delivery destination.
        destination: String,
        /// Delivered carrier format kind.
        #[serde(rename = "carrierKind")]
        carrier_kind: StagedCarrierKind,
        /// Exact committed byte length delivered.
        #[serde(rename = "byteLen")]
        byte_len: usize,
        /// Exact lowercase SHA-256 hex digest of the delivered committed bytes.
        #[serde(rename = "byteSha256")]
        byte_sha256: String,
    },
    /// Release blocked; uniform unprivileged refusal carrying zero protected details.
    Blocked {
        /// Stable public refusal code (`"RELEASE_BLOCKED"`).
        code: String,
    },
}

impl ManagedPublicResponse {
    /// Constructs the uniform unprivileged `RELEASE_BLOCKED` refusal.
    pub fn blocked() -> Self {
        Self::Blocked {
            code: RELEASE_BLOCKED_CODE.to_owned(),
        }
    }

    /// Returns `true` only when the candidate was committed and delivered.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    /// Returns the public refusal code when blocked, or `None` when allowed.
    #[must_use]
    pub fn blocked_code(&self) -> Option<&str> {
        match self {
            Self::Blocked { code } => Some(code.as_str()),
            Self::Allowed { .. } => None,
        }
    }
}

/// Strictly redacted operational log entry safe for unprivileged logs and UI consoles (`DC08`).
///
/// Deliberately excludes protected markers, field names, counts, matched keys, prior
/// releases, verdict distinctions (`Deny` vs `Review`), raw errors, paths, and credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedPublicLog {
    /// Adapter interface that handled the request.
    pub interface: AdapterInterface,
    /// Public outcome status (`"allowed"` or `"blocked"`).
    pub status: String,
    /// Stable public refusal code (`Some("RELEASE_BLOCKED")`) on block, `None` on allow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl RedactedPublicLog {
    /// Builds a redacted operational log entry for an allowed delivery.
    #[must_use]
    pub fn allowed(interface: AdapterInterface) -> Self {
        Self {
            interface,
            status: "allowed".to_owned(),
            code: None,
        }
    }

    /// Builds a redacted operational log entry for a blocked release.
    #[must_use]
    pub fn blocked(interface: AdapterInterface) -> Self {
        Self {
            interface,
            status: "blocked".to_owned(),
            code: Some(RELEASE_BLOCKED_CODE.to_owned()),
        }
    }
}

/// Detailed cause recorded strictly in privileged audit storage (`RFC 12` §6, `DC08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrivilegedAuditReason {
    /// Candidate was durably committed and delivered to the designated sink.
    Delivered {
        /// Committed delivery intent identifier.
        intent_id: String,
        /// Committed `ken.release-decision/v1` decision digest.
        decision_id: String,
        /// Committed store generation (`>= 1`).
        committed_generation: u64,
        /// Exact committed payload SHA-256 hex digest.
        final_byte_digest: String,
        /// Exact committed payload byte length.
        final_byte_len: usize,
        /// Committed exposure identifiers across all applicable domains.
        exposure_ids: BTreeSet<String>,
    },
    /// Identical committed request was already in terminal `Delivered` state.
    AlreadyDelivered {
        /// Committed delivery intent identifier.
        intent_id: String,
        /// Committed `ken.release-decision/v1` decision digest.
        decision_id: String,
        /// Exact committed payload SHA-256 hex digest.
        final_byte_digest: String,
        /// Exact committed payload byte length.
        final_byte_len: usize,
        /// Committed exposure identifiers across all applicable domains.
        exposure_ids: BTreeSet<String>,
    },
    /// Offline reader attempted to submit or approve a managed publication.
    OfflineReaderAuthorityRefused,
    /// Opt-in managed publishing gate is not enabled.
    ManagedPublishingDisabled,
    /// Submitter identity or credential failed publisher-only verification (raw credential never stored).
    UnauthorizedSubmitter {
        /// Submitted identity string (never the credential).
        submitter_id: String,
    },
    /// Existing session export authorization refused or cancelled export.
    SessionExportNotAuthorized {
        /// Privileged session refusal detail.
        detail: String,
    },
    /// Restricted aggregate mode requested without explicit operator opt-in approval.
    RestrictedAggregateNotApprovedByOperator,
    /// Protected store has managed publication disabled (initial safe state or rolled back).
    PublicationDisabledOnStore,
    /// Publisher decision returned `Deny`.
    ReleaseDenied {
        /// Committed private refusal decision digest, if recorded.
        decision_id: Option<String>,
        /// Privileged denial reason summaries.
        reasons: Vec<String>,
    },
    /// Publisher decision returned `Review`.
    ReleaseReviewRequired {
        /// Committed private refusal decision digest, if recorded.
        decision_id: Option<String>,
        /// Privileged review reason summaries.
        reasons: Vec<String>,
    },
    /// Serializable snapshot conflict prevented commit.
    SnapshotConflict {
        /// Privileged conflict summary.
        detail: String,
    },
    /// Live pre-handoff reauthorization blocked delivery while preserving exposures.
    ReauthorizationBlocked {
        /// Bound committed delivery intent identifier.
        intent_id: String,
        /// Privileged reauthorization refusal detail.
        reason: String,
    },
    /// Intent is in `AmbiguousCommit` pending explicit reconciliation.
    AmbiguousCommitBlocked {
        /// Bound committed delivery intent identifier.
        intent_id: String,
        /// Privileged ambiguity detail.
        detail: String,
    },
    /// Sink transfer was interrupted; exposure remains accounted as seen.
    InterruptedTransfer {
        /// Bound committed delivery intent identifier.
        intent_id: String,
        /// Bytes reported written before interruption.
        bytes_written: u64,
        /// Total committed payload length.
        committed_byte_len: u64,
        /// Whether recipient receipt is uncertain.
        receipt_unknown: bool,
        /// Privileged transport detail.
        detail: String,
    },
    /// Underlying delivery worker returned a typed error.
    DeliveryWorkerError {
        /// Privileged error detail.
        detail: String,
    },
    /// Post-condition guard caught a handoff lacking a matching committed delivery intent.
    MissingCommittedIntentInvariantViolation {
        /// Privileged invariant violation detail.
        detail: String,
    },
}

/// One privileged audit entry capturing detailed causes separately from recipient output (`DC08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegedAuditRecord {
    /// Audit record schema version (`ken.managed-release-audit/v1`).
    pub version: String,
    /// Monotonic 1-based record sequence number within this audit log.
    pub sequence: u64,
    /// Explicitly injected operational timestamp (UTC epoch seconds).
    pub recorded_at_epoch_secs: i64,
    /// Adapter interface that originated this request.
    pub interface: AdapterInterface,
    /// Submitter identifier presented to the gate (never a credential).
    pub submitter_id: String,
    /// Bound request identifier.
    pub request_id: String,
    /// Requested delivery destination.
    pub destination: String,
    /// Public status emitted to the caller (`"allowed"` or `"blocked"`).
    pub public_status: String,
    /// Detailed privileged reason (never exposed to unprivileged callers).
    pub reason: PrivilegedAuditReason,
}

/// Caller and request routing metadata passed when appending a [`PrivilegedAuditRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEntryMeta<'a> {
    /// Explicitly injected operational timestamp (UTC epoch seconds).
    pub recorded_at_epoch_secs: i64,
    /// Adapter interface that originated this request.
    pub interface: AdapterInterface,
    /// Submitter identifier presented to the gate (never a credential).
    pub submitter_id: &'a str,
    /// Bound request identifier.
    pub request_id: &'a str,
    /// Requested delivery destination.
    pub destination: &'a str,
}

/// Privileged audit log strictly separated from recipient output and public logs (`RFC 12` §6, `DC08`).
///
/// Inspecting recorded entries requires presenting the matching separate audit credential
/// via [`PrivilegedAuditLog::read_authorized`]. [`fmt::Debug`] deliberately redacts contents.
#[derive(Clone)]
pub struct PrivilegedAuditLog {
    audit_access_secret: SubmitterSecret,
    records: Vec<PrivilegedAuditRecord>,
}

impl PrivilegedAuditLog {
    /// Creates an empty privileged audit log protected by `audit_access_secret`.
    #[must_use]
    pub const fn new(audit_access_secret: SubmitterSecret) -> Self {
        Self {
            audit_access_secret,
            records: Vec::new(),
        }
    }

    /// Returns the count of recorded privileged audit entries without revealing details.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    /// Appends a privileged audit entry, assigning the next monotonic sequence number.
    pub fn record_entry(
        &mut self,
        meta: AuditEntryMeta<'_>,
        public_allowed: bool,
        reason: PrivilegedAuditReason,
    ) {
        let sequence = u64::try_from(self.records.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        self.records.push(PrivilegedAuditRecord {
            version: MANAGED_GATE_AUDIT_VERSION.to_owned(),
            sequence,
            recorded_at_epoch_secs: meta.recorded_at_epoch_secs,
            interface: meta.interface,
            submitter_id: meta.submitter_id.to_owned(),
            request_id: meta.request_id.to_owned(),
            destination: meta.destination.to_owned(),
            public_status: if public_allowed {
                "allowed".to_owned()
            } else {
                "blocked".to_owned()
            },
            reason,
        });
    }

    /// Reads detailed privileged audit records after verifying separate audit authority.
    ///
    /// # Errors
    ///
    /// Returns [`GateOperatorError::UnauthorizedAuditAccess`] if `credential` is blank or mismatched.
    pub fn read_authorized(
        &self,
        credential: &SubmitterSecret,
    ) -> Result<&[PrivilegedAuditRecord], GateOperatorError> {
        if self.audit_access_secret.is_blank()
            || credential.is_blank()
            || !self.audit_access_secret.ct_eq(credential)
        {
            return Err(GateOperatorError::UnauthorizedAuditAccess);
        }
        Ok(&self.records)
    }
}

impl fmt::Debug for PrivilegedAuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivilegedAuditLog")
            .field("record_count", &self.records.len())
            .field("records", &"<privileged-redacted>")
            .finish_non_exhaustive()
    }
}

/// Combined caller-visible outcome of [`super::ManagedPublicationGate::submit_and_deliver`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ManagedGateOutcome {
    /// Uniform public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Strictly redacted public operational log entry.
    pub public_log: RedactedPublicLog,
    /// Committed delivery intent identifier (present strictly when `public_response.is_allowed()`).
    pub committed_intent_id: Option<String>,
    /// Exact bytes written to the sink during this call (`0` on any pre-handoff refusal;
    /// partial bytes if an interrupted post-commit transfer reported partial delivery).
    pub delivered_bytes_count: u64,
}
