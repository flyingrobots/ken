//! Strict opt-in managed publication configuration (`ken.managed-publish-config/v1`)
//! and safe bounded file I/O (`O_NOFOLLOW | O_NONBLOCK`, symlink/FIFO rejection, byte caps)
//! (`RFC 12` §6, `DC08`, `U13`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ken_bundle::publisher::{ManagedGateConfig, SubmitterSecret};
use ken_canon::decode_strict_json;
use serde::Deserialize;
use thiserror::Error;

use crate::verify::VerifyError;
use crate::verify::io::read_regular_file_bounded;

/// Wire version tag for opt-in CLI managed publishing configuration (`U13`).
pub const MANAGED_PUBLISH_CONFIG_VERSION: &str = "ken.managed-publish-config/v1";

/// Wire version tag for CLI managed publication submission requests (`U13`).
pub const MANAGED_PUBLISH_REQUEST_VERSION: &str = "ken.managed-publish-request/v1";

/// Default upper bound for managed publication config JSON files (256 KiB).
pub const DEFAULT_MAX_CONFIG_BYTES: usize = 256 * 1024;

/// Default upper bound for managed publication request JSON files (4 MiB).
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Default upper bound for operator/submitter/audit credential files (16 KiB).
pub const DEFAULT_MAX_CREDENTIAL_BYTES: usize = 16 * 1024;

/// Explicit byte ceilings enforced on CLI managed publication inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedPublishLimits {
    /// Maximum size of a `ken.managed-publish-config/v1` JSON file.
    pub max_config_bytes: usize,
    /// Maximum size of a `ken.managed-publish-request/v1` JSON file.
    pub max_request_bytes: usize,
    /// Maximum size of a credential file.
    pub max_credential_bytes: usize,
    /// Maximum size of a referenced base or companion catalog JSON file.
    pub max_catalog_bytes: usize,
    /// Maximum size of a privileged audit JSONL file.
    pub max_audit_log_bytes: usize,
}

impl Default for ManagedPublishLimits {
    fn default() -> Self {
        Self {
            max_config_bytes: DEFAULT_MAX_CONFIG_BYTES,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_credential_bytes: DEFAULT_MAX_CREDENTIAL_BYTES,
            max_catalog_bytes: 4 * 1024 * 1024,
            max_audit_log_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Typed errors for CLI managed publication config/file-IO validation.
#[derive(Debug, Error)]
pub enum ManagedPublishCliError {
    /// File path failed `O_NOFOLLOW | O_NONBLOCK` or regular-file safety checks.
    #[error("unsafe file path ({reason})")]
    UnsafePath {
        /// Safe generic reason without echoing protected content.
        reason: &'static str,
    },
    /// Input file exceeded its explicit byte ceiling.
    #[error("input exceeded byte ceiling ({kind}: limit={limit})")]
    LimitExceeded {
        /// Limit category name.
        kind: &'static str,
        /// Configured maximum bytes.
        limit: usize,
    },
    /// Configuration failed strict schema validation.
    #[error("invalid managed publish configuration: {detail}")]
    InvalidConfig {
        /// Structural validation detail.
        detail: String,
    },
    /// Submission request failed strict schema validation.
    #[error("invalid managed publish request: {detail}")]
    InvalidRequest {
        /// Structural validation detail.
        detail: String,
    },
    /// Protected publisher store error.
    #[error("publisher store unavailable")]
    StoreUnavailable,
    /// Operator or audit authorization failed.
    #[error("unauthorized privileged access")]
    Unauthorized,
    /// Request was already delivered previously; requested `--out` file was not created.
    #[error("request was already delivered; target output file was not created")]
    AlreadyDeliveredTargetMissing,
    /// Generic I/O error without leaking file payloads.
    #[error("file i/o error")]
    Io,
}

/// Parsed opt-in configuration for `ken publish` (`ken.managed-publish-config/v1`).
#[derive(Debug, Clone)]
pub struct ManagedPublishCliConfig {
    /// Master opt-in switch (`false` by default).
    pub enabled: bool,
    /// Filesystem root of the protected [`ken_bundle::publisher::PublisherStore`].
    pub store_root: PathBuf,
    /// Explicit separate operator opt-in for restricted exact sums (`false` by default).
    pub allow_restricted_aggregate: bool,
    /// Authorized publisher submitters (`submitter_id -> SubmitterSecret`).
    pub authorized_submitters: BTreeMap<String, SubmitterSecret>,
    /// Separate privileged audit access credential.
    pub audit_access_secret: Option<SubmitterSecret>,
    /// Separate operator recovery/rollback credential.
    pub operator_secret: Option<SubmitterSecret>,
}

impl ManagedPublishCliConfig {
    /// Converts this CLI configuration into a [`ManagedGateConfig`].
    #[must_use]
    pub fn to_gate_config(&self) -> ManagedGateConfig {
        ManagedGateConfig {
            enabled: self.enabled,
            allow_restricted_aggregate: self.allow_restricted_aggregate,
            authorized_submitters: self.authorized_submitters.clone(),
            audit_access_secret: self.audit_access_secret.clone(),
            operator_secret: self.operator_secret.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireManagedPublishConfig {
    version: String,
    enabled: bool,
    store_root: String,
    #[serde(default)]
    allow_restricted_aggregate: bool,
    #[serde(default)]
    authorized_submitters: BTreeMap<String, String>,
    #[serde(default)]
    audit_access_secret: Option<String>,
    #[serde(default)]
    operator_secret: Option<String>,
}

/// Strictly parses a `ken.managed-publish-config/v1` JSON string.
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on invalid JSON, duplicate keys, unknown fields,
/// NUL bytes, or unsupported version.
pub fn parse_managed_publish_config_json(
    raw: &str,
) -> Result<ManagedPublishCliConfig, ManagedPublishCliError> {
    if raw.contains('\0') {
        return Err(ManagedPublishCliError::InvalidConfig {
            detail: "configuration must not contain NUL bytes".to_owned(),
        });
    }
    let val =
        decode_strict_json(raw.as_bytes()).map_err(|_| ManagedPublishCliError::InvalidConfig {
            detail: "invalid strict JSON in managed publish configuration".to_owned(),
        })?;
    let wire: WireManagedPublishConfig =
        serde_json::from_value(val).map_err(|_| ManagedPublishCliError::InvalidConfig {
            detail: "configuration did not match ken.managed-publish-config/v1 schema".to_owned(),
        })?;
    if wire.version != MANAGED_PUBLISH_CONFIG_VERSION {
        return Err(ManagedPublishCliError::InvalidConfig {
            detail: format!(
                "unsupported config version (expected {MANAGED_PUBLISH_CONFIG_VERSION})"
            ),
        });
    }
    if wire.store_root.trim().is_empty() {
        return Err(ManagedPublishCliError::InvalidConfig {
            detail: "storeRoot must be non-empty".to_owned(),
        });
    }
    let mut authorized_submitters = BTreeMap::new();
    for (id, secret) in wire.authorized_submitters {
        if id.trim().is_empty() || secret.trim().is_empty() {
            return Err(ManagedPublishCliError::InvalidConfig {
                detail: "authorizedSubmitters keys and secrets must be non-empty".to_owned(),
            });
        }
        if secret.trim() != secret {
            return Err(ManagedPublishCliError::InvalidConfig {
                detail: "authorizedSubmitters secrets must not have leading or trailing whitespace"
                    .to_owned(),
            });
        }
        authorized_submitters.insert(id, SubmitterSecret::new(secret));
    }
    let audit_access_secret =
        parse_optional_config_secret(wire.audit_access_secret, "auditAccessSecret")?;
    let operator_secret = parse_optional_config_secret(wire.operator_secret, "operatorSecret")?;

    Ok(ManagedPublishCliConfig {
        enabled: wire.enabled,
        store_root: PathBuf::from(wire.store_root),
        allow_restricted_aggregate: wire.allow_restricted_aggregate,
        authorized_submitters,
        audit_access_secret,
        operator_secret,
    })
}

fn parse_optional_config_secret(
    raw: Option<String>,
    field_name: &'static str,
) -> Result<Option<SubmitterSecret>, ManagedPublishCliError> {
    match raw {
        None => Ok(None),
        Some(secret) if secret.is_empty() => Ok(None),
        Some(secret) if secret.trim() != secret => Err(ManagedPublishCliError::InvalidConfig {
            detail: format!("{field_name} must not have leading or trailing whitespace"),
        }),
        Some(secret) => Ok(Some(SubmitterSecret::new(secret))),
    }
}

/// Reads and strictly parses a `ken.managed-publish-config/v1` file using bounded
/// `O_NOFOLLOW | O_NONBLOCK` I/O.
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unsafe path, size overrun, or invalid config.
pub fn load_managed_publish_config_path(
    path: &Path,
    limits: ManagedPublishLimits,
) -> Result<ManagedPublishCliConfig, ManagedPublishCliError> {
    let bytes = read_regular_file_bounded(path, limits.max_config_bytes, "managed_config_bytes")
        .map_err(|e| map_verify_io_err(&e))?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| ManagedPublishCliError::InvalidConfig {
        detail: "configuration file was not valid UTF-8".to_owned(),
    })?;
    let cfg = parse_managed_publish_config_json(raw)?;
    validate_store_root_not_symlink(&cfg.store_root)?;
    Ok(cfg)
}

/// Reads a trimmed secret credential file using bounded `O_NOFOLLOW | O_NONBLOCK` I/O.
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unsafe path, size overrun, invalid UTF-8, or blank secret.
pub fn load_secret_credential_path(
    path: &Path,
    limits: ManagedPublishLimits,
) -> Result<SubmitterSecret, ManagedPublishCliError> {
    let bytes =
        read_regular_file_bounded(path, limits.max_credential_bytes, "credential_file_bytes")
            .map_err(|e| map_verify_io_err(&e))?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| ManagedPublishCliError::InvalidConfig {
        detail: "credential file was not valid UTF-8".to_owned(),
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ManagedPublishCliError::InvalidConfig {
            detail: "credential file must contain a non-empty secret".to_owned(),
        });
    }
    Ok(SubmitterSecret::new(trimmed))
}

pub(crate) fn map_verify_io_err(err: &VerifyError) -> ManagedPublishCliError {
    match err {
        VerifyError::UnsafeFilePath { reason, .. } => ManagedPublishCliError::UnsafePath { reason },
        VerifyError::LimitExceeded { kind, limit, .. } => ManagedPublishCliError::LimitExceeded {
            kind,
            limit: *limit,
        },
        _ => ManagedPublishCliError::Io,
    }
}

fn validate_store_root_not_symlink(store_root: &Path) -> Result<(), ManagedPublishCliError> {
    if let Ok(meta) = fs::symlink_metadata(store_root)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "storeRoot must be a real directory, not a symlink or file",
        });
    }
    Ok(())
}
