//! This module owns the single opt-in managed publication gate routing both
//! `ken-cli` and `ken-workbench` adapters through [`super::delivery::PublisherDeliveryWorker`]
//! with publisher-only submission, uniform [`super::authority::RELEASE_BLOCKED_CODE`]
//! refusals, redacted public logs, separate privileged audit access, and atomic
//! recipient file delivery (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`).
//!
//! **Safe intermediate state:** Managed publishing stays off by default until an
//! operator configures trusted policy, durable storage (`publication_enabled = true`),
//! and authorized submitters. [`super::policy::ReleaseMode::RestrictedAggregate`]
//! remains disabled until explicitly approved on [`ManagedGateConfig`].

pub mod audit;
pub mod config;
pub mod engine;
pub mod file_sink;

pub use audit::{
    AuditEntryMeta, MANAGED_GATE_AUDIT_VERSION, MANAGED_PUBLIC_RESPONSE_VERSION,
    ManagedGateOutcome, ManagedPublicResponse, PrivilegedAuditLog, PrivilegedAuditReason,
    PrivilegedAuditRecord, RedactedPublicLog,
};
pub use config::{AdapterInterface, GateOperatorError, ManagedGateConfig, SubmitterSecret};
pub use engine::{ManagedPublicationGate, ManagedRetrySubmission, ManagedSubmission};
pub use file_sink::{AtomicFileDeliverySink, InterfaceSinkTrace, TracingDeliverySink};
