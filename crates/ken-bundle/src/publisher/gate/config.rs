//! Opt-in managed publication gate configuration, constant-time publisher-only
//! submitter verification, adapter interface classification, and operator errors
//! (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::super::delivery::DeliveryError;
use super::super::store::StoreError;

/// Redacted wrapper around a publisher submitter, auditor, or operator credential.
///
/// Implements redacted [`fmt::Debug`], intentionally omits [`Serialize`], and uses
/// constant-time byte comparison to prevent timing leakage or accidental credential
/// disclosure in logs, errors, or exported payloads.
#[derive(Clone, Eq)]
pub struct SubmitterSecret(String);

impl SubmitterSecret {
    /// Creates a new redacted secret credential wrapper.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Returns `true` iff the underlying credential string is empty or whitespace-only.
    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.0.trim().is_empty()
    }

    /// Constant-time equality comparison against another [`SubmitterSecret`].
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let a = self.0.as_bytes();
        let b = other.0.as_bytes();
        let max_len = a.len().max(b.len());
        let mut diff = usize::from(a.len() != b.len());
        for i in 0..max_len {
            let ba = a.get(i).copied().unwrap_or(0);
            let bb = b.get(i).copied().unwrap_or(0);
            diff |= usize::from(ba ^ bb);
        }
        diff == 0
    }
}

impl PartialEq for SubmitterSecret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl fmt::Debug for SubmitterSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubmitterSecret(<redacted>)")
    }
}

/// Entry-point surface submitting a candidate to the managed publication gate (`U13`, `DC08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterInterface {
    /// Opt-in `ken publish` CLI adapter.
    Cli,
    /// Workbench primary `.ken` bundle export button.
    WorkbenchPrimaryBundle,
    /// Workbench primary `.html` report export button.
    WorkbenchPrimaryHtml,
    /// Workbench secondary raw payload download button.
    WorkbenchSecondaryRawDownload,
    /// Workbench secondary table/CSV export download button.
    WorkbenchSecondaryTableDownload,
    /// Workbench secondary copy/share export action.
    WorkbenchSecondaryCopyExport,
    /// Workbench secondary counterfactual/child branch export action.
    WorkbenchSecondaryChildExport,
    /// Offline reader surface (non-authoritative; unconditionally refused by the gate).
    OfflineReader,
}

impl AdapterInterface {
    /// Stable lowercase identifier for this adapter surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::WorkbenchPrimaryBundle => "workbench_primary_bundle",
            Self::WorkbenchPrimaryHtml => "workbench_primary_html",
            Self::WorkbenchSecondaryRawDownload => "workbench_secondary_raw_download",
            Self::WorkbenchSecondaryTableDownload => "workbench_secondary_table_download",
            Self::WorkbenchSecondaryCopyExport => "workbench_secondary_copy_export",
            Self::WorkbenchSecondaryChildExport => "workbench_secondary_child_export",
            Self::OfflineReader => "offline_reader",
        }
    }

    /// Returns `true` iff this surface is an offline reader with zero publication authority.
    #[must_use]
    pub const fn is_offline_reader(self) -> bool {
        matches!(self, Self::OfflineReader)
    }

    /// Returns `true` iff this surface is any workbench export action.
    #[must_use]
    pub const fn is_workbench(self) -> bool {
        matches!(
            self,
            Self::WorkbenchPrimaryBundle
                | Self::WorkbenchPrimaryHtml
                | Self::WorkbenchSecondaryRawDownload
                | Self::WorkbenchSecondaryTableDownload
                | Self::WorkbenchSecondaryCopyExport
                | Self::WorkbenchSecondaryChildExport
        )
    }

    /// Returns `true` iff this surface is a secondary workbench export button/action.
    #[must_use]
    pub const fn is_secondary_workbench_export(self) -> bool {
        matches!(
            self,
            Self::WorkbenchSecondaryRawDownload
                | Self::WorkbenchSecondaryTableDownload
                | Self::WorkbenchSecondaryCopyExport
                | Self::WorkbenchSecondaryChildExport
        )
    }
}

/// Opt-in operator configuration for [`super::ManagedPublicationGate`] (`U13`, `DC08`).
///
/// Defaults to disabled (`enabled = false`, `allow_restricted_aggregate = false`) so
/// managed publishing stays off until an owner configures trusted policy, durable
/// storage, and authorized publisher submitters.
#[derive(Debug, Clone, Default)]
pub struct ManagedGateConfig {
    /// Master opt-in switch; stays `false` until explicitly configured.
    pub enabled: bool,
    /// Separate explicit opt-in required before admitting [`super::super::policy::ReleaseMode::RestrictedAggregate`].
    pub allow_restricted_aggregate: bool,
    /// Authorized publisher submitters (`submitter_id -> credential`) permitted to submit candidates.
    pub authorized_submitters: BTreeMap<String, SubmitterSecret>,
    /// Separate privileged audit credential required to inspect detailed refusal diagnostics.
    pub audit_access_secret: Option<SubmitterSecret>,
    /// Separate operator credential required for recovery and rollback operations.
    pub operator_secret: Option<SubmitterSecret>,
}

impl ManagedGateConfig {
    /// Constructs a safe default disabled configuration (`enabled = false`, `allow_restricted_aggregate = false`).
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Constructs an opt-in enabled configuration with restricted sums still disabled by default.
    #[must_use]
    pub fn opt_in() -> Self {
        Self {
            enabled: true,
            allow_restricted_aggregate: false,
            authorized_submitters: BTreeMap::new(),
            audit_access_secret: None,
            operator_secret: None,
        }
    }

    /// Registers an authorized publisher submitter.
    #[must_use]
    pub fn with_submitter(
        mut self,
        submitter_id: impl Into<String>,
        secret: SubmitterSecret,
    ) -> Self {
        self.authorized_submitters
            .insert(submitter_id.into(), secret);
        self
    }

    /// Configures the separate privileged audit access credential.
    #[must_use]
    pub fn with_audit_access_secret(mut self, secret: SubmitterSecret) -> Self {
        self.audit_access_secret = Some(secret);
        self
    }

    /// Configures the separate operator recovery/rollback credential.
    #[must_use]
    pub fn with_operator_secret(mut self, secret: SubmitterSecret) -> Self {
        self.operator_secret = Some(secret);
        self
    }

    /// Sets the explicit separate approval toggle for [`super::super::policy::ReleaseMode::RestrictedAggregate`].
    #[must_use]
    pub const fn with_restricted_aggregate_approved(mut self, approved: bool) -> Self {
        self.allow_restricted_aggregate = approved;
        self
    }

    /// Verifies a submitter identity and credential in constant time.
    #[must_use]
    pub fn verify_submitter(&self, submitter_id: &str, presented: &SubmitterSecret) -> bool {
        if submitter_id.trim().is_empty() || presented.is_blank() {
            return false;
        }
        self.authorized_submitters
            .get(submitter_id)
            .is_some_and(|expected| !expected.is_blank() && expected.ct_eq(presented))
    }

    /// Verifies a privileged audit credential in constant time.
    #[must_use]
    pub fn verify_audit_access(&self, presented: &SubmitterSecret) -> bool {
        if presented.is_blank() {
            return false;
        }
        self.audit_access_secret
            .as_ref()
            .is_some_and(|expected| !expected.is_blank() && expected.ct_eq(presented))
    }

    /// Verifies a privileged operator credential in constant time.
    #[must_use]
    pub fn verify_operator(&self, presented: &SubmitterSecret) -> bool {
        if presented.is_blank() {
            return false;
        }
        self.operator_secret
            .as_ref()
            .is_some_and(|expected| !expected.is_blank() && expected.ct_eq(presented))
    }
}

/// Errors returned by privileged operator or auditor actions on [`super::ManagedPublicationGate`].
#[derive(Debug, Error)]
pub enum GateOperatorError {
    /// Caller lacked valid operator authority for recovery or rollback.
    #[error("unauthorized publisher operator credential")]
    UnauthorizedOperator,
    /// Caller lacked valid separate audit authority to read privileged diagnostics.
    #[error("unauthorized privileged audit access")]
    UnauthorizedAuditAccess,
    /// Underlying delivery worker error.
    #[error("delivery worker error: {0}")]
    Delivery(#[from] DeliveryError),
    /// Underlying protected publisher store error.
    #[error("publisher store error: {0}")]
    Store(#[from] StoreError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submitter_secret_redacts_debug_and_compares_constant_time() {
        let a = SubmitterSecret::new("top-secret-token-42");
        let b = SubmitterSecret::new("top-secret-token-42");
        let c = SubmitterSecret::new("top-secret-token-43");
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
        let dbg = format!("{a:?}");
        assert!(!dbg.contains("top-secret-token-42"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn managed_gate_config_defaults_disabled_and_blocks_restricted_sums() {
        let cfg = ManagedGateConfig::disabled();
        assert!(!cfg.enabled);
        assert!(!cfg.allow_restricted_aggregate);
        assert!(!cfg.verify_submitter("any", &SubmitterSecret::new("secret")));
        assert!(!cfg.verify_audit_access(&SubmitterSecret::new("secret")));
        assert!(!cfg.verify_operator(&SubmitterSecret::new("secret")));
    }

    #[test]
    fn adapter_interface_classifies_offline_reader_and_secondary_workbench_buttons() {
        assert!(AdapterInterface::OfflineReader.is_offline_reader());
        assert!(!AdapterInterface::Cli.is_offline_reader());
        assert!(AdapterInterface::WorkbenchSecondaryRawDownload.is_secondary_workbench_export());
        assert!(!AdapterInterface::WorkbenchPrimaryBundle.is_secondary_workbench_export());
    }
}
