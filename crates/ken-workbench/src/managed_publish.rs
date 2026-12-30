//! Opt-in managed publication adapter for `ken-workbench` (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`).
//!
//! Preserves existing [`super::SqlTabSession::authorize_export`] and local inspection
//! contracts while routing EVERY workbench export entry point (primary bundle/HTML
//! exports AND every secondary download/copy/child button) through a single
//! [`ken_bundle::publisher::ManagedPublicationGate`] backed by
//! [`ken_bundle::publisher::PublisherDeliveryWorker`].

use ken_bundle::publisher::{
    AdapterInterface, AuditEntryMeta, CommitCandidateInput, DeliverySink, FaultPlan,
    ManagedPublicResponse, ManagedPublicationGate, ManagedSubmission, PrivilegedAuditLog,
    PrivilegedAuditReason, RELEASE_BLOCKED_CODE, RedactedPublicLog, SessionExportState,
    SubmitterSecret,
};
use ken_exec::ExecContext;
use serde::{Deserialize, Serialize};

use crate::sql_tab::SqlTabSession;

/// Public HTML fallback notice shown when a managed workbench export succeeds.
pub const WORKBENCH_HTML_RELEASE_APPROVED: &str = "RELEASE_APPROVED";

/// Every export button or download action surfaced by the workbench UI (`U13`, `DC08`).
///
/// Every variant routes through [`ManagedWorkbenchPublisher::publish_export`] so no
/// secondary export button can bypass session authorization or publisher accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkbenchExportAction {
    /// Primary managed `.ken` bundle export button.
    PrimaryBundleExport,
    /// Primary managed `.html` report export button.
    PrimaryHtmlExport,
    /// Secondary raw payload download button.
    SecondaryRawDownload,
    /// Secondary table/CSV export download button.
    SecondaryTableDownload,
    /// Secondary copy/share export action.
    SecondaryCopyExport,
    /// Secondary counterfactual/child branch export action.
    SecondaryChildExport,
}

impl WorkbenchExportAction {
    /// All workbench export actions in canonical order for exhaustive accounting checks.
    pub const ALL: [Self; 6] = [
        Self::PrimaryBundleExport,
        Self::PrimaryHtmlExport,
        Self::SecondaryRawDownload,
        Self::SecondaryTableDownload,
        Self::SecondaryCopyExport,
        Self::SecondaryChildExport,
    ];

    /// Maps this workbench export action to its canonical [`AdapterInterface`].
    #[must_use]
    pub const fn adapter_interface(self) -> AdapterInterface {
        match self {
            Self::PrimaryBundleExport => AdapterInterface::WorkbenchPrimaryBundle,
            Self::PrimaryHtmlExport => AdapterInterface::WorkbenchPrimaryHtml,
            Self::SecondaryRawDownload => AdapterInterface::WorkbenchSecondaryRawDownload,
            Self::SecondaryTableDownload => AdapterInterface::WorkbenchSecondaryTableDownload,
            Self::SecondaryCopyExport => AdapterInterface::WorkbenchSecondaryCopyExport,
            Self::SecondaryChildExport => AdapterInterface::WorkbenchSecondaryChildExport,
        }
    }
}

/// Request submitted from a workbench export button to [`ManagedWorkbenchPublisher`].
#[derive(Debug, Clone)]
pub struct WorkbenchManagedPublishRequest<'a> {
    /// Workbench export button or secondary download action invoked.
    pub action: WorkbenchExportAction,
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time.
    pub submitter_credential: &'a SubmitterSecret,
    /// Complete transactional candidate submitted to the shared managed worker.
    pub candidate: CommitCandidateInput<'a>,
}

/// Public UI-visible outcome returned by [`ManagedWorkbenchPublisher::publish_export`].
///
/// Never carries protected markers, denial/review distinctions, counts, keys, prior
/// releases, or internal error strings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct WorkbenchPublishOutcome {
    /// Uniform public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Strictly redacted workbench operational log entry.
    pub public_log: RedactedPublicLog,
    /// `true` strictly when committed bytes were delivered to the authorized sink.
    pub download_bytes_exposed: bool,
    /// Uniform HTML fallback notice (`"RELEASE_BLOCKED"` on refusal; `"RELEASE_APPROVED"` on allow).
    pub html_fallback_notice: String,
    /// Bound committed delivery intent identifier (present strictly on `Allowed`).
    pub committed_intent_id: Option<String>,
    /// Bytes delivered to the sink during this action (`0` on pre-handoff refusals;
    /// partial bytes if an interrupted post-commit transfer reported partial delivery).
    pub delivered_bytes_count: u64,
}

/// Opt-in workbench managed publication adapter (`RFC 12` §6, `DC08`, `U13`).
///
/// Stays disabled until an owner explicitly attaches a configured [`ManagedPublicationGate`].
#[derive(Debug, Clone)]
pub struct ManagedWorkbenchPublisher {
    gate: Option<ManagedPublicationGate>,
}

impl ManagedWorkbenchPublisher {
    /// Creates a disabled workbench publisher (safe intermediate state).
    #[must_use]
    pub const fn disabled() -> Self {
        Self { gate: None }
    }

    /// Creates an opt-in workbench publisher routed through `gate`.
    #[must_use]
    pub const fn enabled(gate: ManagedPublicationGate) -> Self {
        Self { gate: Some(gate) }
    }

    /// Returns `true` iff a managed gate is attached and enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.gate
            .as_ref()
            .is_some_and(ManagedPublicationGate::is_enabled)
    }

    /// Routes a workbench export action (primary OR secondary) through existing
    /// [`SqlTabSession::authorize_export`] and the single [`ManagedPublicationGate`].
    pub fn publish_export<S: DeliverySink>(
        &self,
        session: &SqlTabSession,
        exec_ctx: &ExecContext,
        request: &WorkbenchManagedPublishRequest<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> WorkbenchPublishOutcome {
        self.publish_export_with_faults(
            session,
            exec_ctx,
            request,
            &FaultPlan::none(),
            sink,
            audit_log,
        )
    }

    /// Like [`Self::publish_export`], forwarding an explicit [`FaultPlan`] for commit-boundary tests.
    pub fn publish_export_with_faults<S: DeliverySink>(
        &self,
        session: &SqlTabSession,
        exec_ctx: &ExecContext,
        request: &WorkbenchManagedPublishRequest<'_>,
        fault_plan: &FaultPlan,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> WorkbenchPublishOutcome {
        let interface = request.action.adapter_interface();
        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: request.candidate.recorded_at_epoch_secs,
            interface,
            submitter_id: &request.submitter_id,
            request_id: &request.candidate.request_id,
            destination: &request.candidate.auth_request.destination,
        };

        // Preserve existing session export authorization (`E23`) unconditionally for EVERY button.
        if let Err(err) = session.authorize_export(exec_ctx) {
            audit_log.record_entry(
                meta,
                false,
                PrivilegedAuditReason::SessionExportNotAuthorized {
                    detail: err.to_string(),
                },
            );
            return blocked_workbench_outcome(interface);
        }

        let Some(gate) = &self.gate else {
            audit_log.record_entry(
                meta,
                false,
                PrivilegedAuditReason::ManagedPublishingDisabled,
            );
            return blocked_workbench_outcome(interface);
        };

        let submission = ManagedSubmission {
            interface,
            submitter_id: request.submitter_id.clone(),
            submitter_credential: request.submitter_credential,
            session_export: SessionExportState::Authorized,
            candidate: request.candidate.clone(),
        };
        let outcome = gate.submit_with_faults_and_deliver(&submission, fault_plan, sink, audit_log);
        let allowed = outcome.public_response.is_allowed();
        WorkbenchPublishOutcome {
            public_response: outcome.public_response,
            public_log: outcome.public_log,
            download_bytes_exposed: allowed,
            html_fallback_notice: if allowed {
                WORKBENCH_HTML_RELEASE_APPROVED.to_owned()
            } else {
                RELEASE_BLOCKED_CODE.to_owned()
            },
            committed_intent_id: outcome.committed_intent_id,
            delivered_bytes_count: outcome.delivered_bytes_count,
        }
    }
}

fn blocked_workbench_outcome(interface: AdapterInterface) -> WorkbenchPublishOutcome {
    WorkbenchPublishOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(interface),
        download_bytes_exposed: false,
        html_fallback_notice: RELEASE_BLOCKED_CODE.to_owned(),
        committed_intent_id: None,
        delivered_bytes_count: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workbench_publisher_defaults_disabled() {
        let publisher = ManagedWorkbenchPublisher::disabled();
        assert!(!publisher.is_enabled());
    }

    #[test]
    fn workbench_export_actions_map_distinct_interfaces() {
        let mapped: std::collections::BTreeSet<AdapterInterface> = WorkbenchExportAction::ALL
            .iter()
            .map(|a| a.adapter_interface())
            .collect();
        assert_eq!(mapped.len(), WorkbenchExportAction::ALL.len());
        assert!(
            mapped
                .iter()
                .all(|i| i.is_workbench() && !i.is_offline_reader())
        );
    }
}
