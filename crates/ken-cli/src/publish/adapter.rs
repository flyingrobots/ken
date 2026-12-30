//! Programmatic opt-in `ken-cli` managed publication adapter routing requests through
//! [`ken_bundle::publisher::ManagedPublicationGate`] (`RFC 12` §6, `DC08`, `U13`).

use ken_bundle::publisher::{
    AdapterInterface, AuditEntryMeta, CommitCandidateInput, DeliverySink, FaultPlan,
    ManagedPublicResponse, ManagedPublicationGate, ManagedSubmission, PrivilegedAuditLog,
    PrivilegedAuditReason, PublisherDeliveryWorker, PublisherStore, RedactedPublicLog,
    SessionExportState, SubmitterSecret,
};
use ken_canon::canonicalize_value_jcs;

use super::config::{ManagedPublishCliConfig, ManagedPublishCliError};

/// Static canonical JCS JSON for uniform public refusal (`RELEASE_BLOCKED`).
pub const CANONICAL_BLOCKED_JSON: &str = "{\"code\":\"RELEASE_BLOCKED\",\"status\":\"blocked\"}";

/// Programmatic submission request for [`ManagedCliPublisher`].
#[derive(Debug, Clone)]
pub struct CliManagedPublishRequest<'a> {
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time.
    pub submitter_credential: &'a SubmitterSecret,
    /// Existing session export authorization state (`E23`).
    pub session_export: SessionExportState,
    /// Complete transactional candidate submitted to the shared managed worker.
    pub candidate: CommitCandidateInput<'a>,
}

/// Caller-visible CLI outcome from [`ManagedCliPublisher::publish`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct CliPublishOutcome {
    /// Uniform public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Strictly redacted CLI operational log entry.
    pub public_log: RedactedPublicLog,
    /// Canonical RFC 8785 JCS JSON string emitted to stdout.
    pub stdout_json: String,
    /// Process exit code (`0` on allow, `1` on block).
    pub exit_code: u8,
    /// Committed delivery intent identifier (present strictly on `Allowed`).
    pub committed_intent_id: Option<String>,
    /// Bytes written to the sink during this call (`0` on pre-handoff refusals;
    /// may report partial bytes on an interrupted post-commit transfer).
    pub delivered_bytes_count: u64,
}

/// Opt-in CLI managed publication adapter (`RFC 12` §6, `DC08`, `U13`).
///
/// Stays disabled until an owner explicitly attaches a configured [`ManagedPublicationGate`].
#[derive(Debug, Clone)]
pub struct ManagedCliPublisher {
    gate: Option<ManagedPublicationGate>,
}

impl ManagedCliPublisher {
    /// Creates a disabled CLI managed publisher (safe intermediate state).
    #[must_use]
    pub const fn disabled() -> Self {
        Self { gate: None }
    }

    /// Creates an opt-in CLI managed publisher backed by `gate`.
    #[must_use]
    pub const fn enabled(gate: ManagedPublicationGate) -> Self {
        Self { gate: Some(gate) }
    }

    /// Opens the configured protected store and builds a [`ManagedCliPublisher`].
    ///
    /// # Errors
    ///
    /// Returns [`ManagedPublishCliError`] if the store cannot be opened safely.
    pub fn from_config(config: &ManagedPublishCliConfig) -> Result<Self, ManagedPublishCliError> {
        let store = PublisherStore::open(&config.store_root)
            .map_err(|_| ManagedPublishCliError::StoreUnavailable)?;
        let worker = PublisherDeliveryWorker::new(store);
        let gate = ManagedPublicationGate::new(worker, config.to_gate_config());
        Ok(Self::enabled(gate))
    }

    /// Returns `true` iff a managed gate is attached and enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.gate
            .as_ref()
            .is_some_and(ManagedPublicationGate::is_enabled)
    }

    /// Borrows the underlying [`ManagedPublicationGate`], if configured.
    #[must_use]
    pub const fn gate(&self) -> Option<&ManagedPublicationGate> {
        self.gate.as_ref()
    }

    /// Routes a CLI managed publication request through the single [`ManagedPublicationGate`].
    pub fn publish<S: DeliverySink>(
        &self,
        request: &CliManagedPublishRequest<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> CliPublishOutcome {
        self.publish_with_faults(request, &FaultPlan::none(), sink, audit_log)
    }

    /// Like [`Self::publish`], forwarding an explicit [`FaultPlan`] for commit-boundary tests.
    pub fn publish_with_faults<S: DeliverySink>(
        &self,
        request: &CliManagedPublishRequest<'_>,
        fault_plan: &FaultPlan,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> CliPublishOutcome {
        let Some(gate) = &self.gate else {
            audit_log.record_entry(
                AuditEntryMeta {
                    recorded_at_epoch_secs: request.candidate.recorded_at_epoch_secs,
                    interface: AdapterInterface::Cli,
                    submitter_id: &request.submitter_id,
                    request_id: &request.candidate.request_id,
                    destination: &request.candidate.auth_request.destination,
                },
                false,
                PrivilegedAuditReason::ManagedPublishingDisabled,
            );
            return blocked_cli_outcome();
        };

        let submission = ManagedSubmission {
            interface: AdapterInterface::Cli,
            submitter_id: request.submitter_id.clone(),
            submitter_credential: request.submitter_credential,
            session_export: request.session_export,
            candidate: request.candidate.clone(),
        };
        let outcome = gate.submit_with_faults_and_deliver(&submission, fault_plan, sink, audit_log);
        let allowed = outcome.public_response.is_allowed();
        let stdout_json = encode_public_response_jcs(&outcome.public_response);
        CliPublishOutcome {
            public_response: outcome.public_response,
            public_log: outcome.public_log,
            stdout_json,
            exit_code: u8::from(!allowed),
            committed_intent_id: outcome.committed_intent_id,
            delivered_bytes_count: outcome.delivered_bytes_count,
        }
    }
}

fn blocked_cli_outcome() -> CliPublishOutcome {
    CliPublishOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(AdapterInterface::Cli),
        stdout_json: CANONICAL_BLOCKED_JSON.to_owned(),
        exit_code: 1,
        committed_intent_id: None,
        delivered_bytes_count: 0,
    }
}

fn encode_public_response_jcs(response: &ManagedPublicResponse) -> String {
    if !response.is_allowed() {
        return CANONICAL_BLOCKED_JSON.to_owned();
    }
    serde_json::to_value(response)
        .ok()
        .and_then(|val| canonicalize_value_jcs(&val).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| CANONICAL_BLOCKED_JSON.to_owned())
}
