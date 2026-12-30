//! Opt-in managed publication CLI adapter (`ken publish`) routing submissions through
//! the same [`ken_bundle::publisher::ManagedPublicationGate`] and
//! [`ken_bundle::publisher::PublisherDeliveryWorker`] as `ken-workbench`
//! (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`).
//!
//! Remains strictly distinct from offline local inspection (`verify`, `ask`, `compare`)
//! and local connected reading (`reader`), which have zero authority to approve new
//! publications or spend privacy budget.

pub mod adapter;
pub mod config;
pub mod submission;

pub use adapter::{CliManagedPublishRequest, CliPublishOutcome, ManagedCliPublisher};
pub use config::{
    DEFAULT_MAX_CONFIG_BYTES, DEFAULT_MAX_CREDENTIAL_BYTES, DEFAULT_MAX_REQUEST_BYTES,
    MANAGED_PUBLISH_CONFIG_VERSION, MANAGED_PUBLISH_REQUEST_VERSION, ManagedPublishCliConfig,
    ManagedPublishCliError, ManagedPublishLimits, load_managed_publish_config_path,
    load_secret_credential_path, parse_managed_publish_config_json,
};
pub use submission::{
    CliSubmissionOutcome, append_privileged_audit_records_path, read_privileged_audit_records_path,
    run_cli_submission_from_path, run_cli_submission_from_path_at,
};
