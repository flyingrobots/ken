//! Strict local provider configuration (`ken.local-provider-config/v1`) and
//! pre-read local authorization checks (`RFC 13` §5, `PR08`, `T13`).
//!
//! Configuration is strictly local and opt-in: embedded endpoints inside an
//! imported carrier are never read, and automatic discovery is intentionally
//! unsupported. Credentials are wrapped in [`SecretCredential`] with redacted
//! formatting and never serialized into reports or exported carriers.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ken_canon::decode_strict_json;
use ken_history::{CutFileSource, PARLEY_PROVIDER_KIND};
use serde::{Deserialize, Serialize};

use crate::reader::{ConnectedReadLimits, ReaderError};
use crate::verify::io::read_regular_file_bounded;

/// Wire version tag for local provider configuration files (`PR08`, `T13`).
pub const LOCAL_PROVIDER_CONFIG_VERSION: &str = "ken.local-provider-config/v1";

/// Redacted wrapper around a local provider credential token.
///
/// Implements redacted [`std::fmt::Debug`] and intentionally omits [`Serialize`]
/// so credential material cannot accidentally serialize into outward reports or
/// exported carriers.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretCredential(String);

impl SecretCredential {
    /// Creates a new redacted credential wrapper.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Borrows the raw credential string strictly for in-process local authority checks.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretCredential(<redacted>)")
    }
}

/// Configured file entry for the local Parley-vous provider adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalProviderFileSpec {
    /// Normalized relative logical file name inside the Parley-vous store.
    pub logical_name: String,
    /// File source kind (`history` or `receipt`).
    pub source: CutFileSource,
}

/// Local authority grants evaluated before touching any live Parley-vous source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSourceAuthority {
    /// Local operator principal identifier (never disclosed on denial or exported).
    pub principal: String,
    /// Namespaces permitted for live source inspection.
    pub granted_namespaces: BTreeSet<String>,
    /// Relations permitted for live source inspection.
    pub granted_relations: BTreeSet<String>,
    /// Authorization scopes permitted for live source inspection.
    pub granted_scopes: BTreeSet<String>,
    /// Master toggle allowing live fresh-cut reads under current local authority.
    pub allow_fresh_cut_read: bool,
    /// Optional local credential presented by the local caller.
    pub credential: Option<SecretCredential>,
    /// Optional expected active credential configured by the local authority.
    pub expected_credential: Option<SecretCredential>,
}

/// Explicit local-only configuration selecting the single Parley-vous provider adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProviderConfig {
    /// Local provider configuration identifier (private; never disclosed on denial).
    pub provider_id: String,
    /// Provider kind (must equal `"parley-vous"`).
    pub provider_kind: String,
    /// Local filesystem root directory of the Parley-vous store (private coordinate).
    pub root_path: PathBuf,
    /// Logical namespace served by this local Parley-vous store.
    pub namespace: String,
    /// Explicitly configured files to inspect (zero automatic discovery).
    pub files: Vec<LocalProviderFileSpec>,
    /// Current local authority grants and credential material.
    pub authority: LocalSourceAuthority,
}

impl LocalProviderConfig {
    /// Returns the resolved filesystem paths of all explicitly configured source files
    /// under [`Self::root_path`].
    #[must_use]
    pub fn configured_file_paths(&self) -> Vec<PathBuf> {
        self.files
            .iter()
            .map(|spec| {
                let mut path = self.root_path.clone();
                for seg in spec.logical_name.split('/') {
                    if !seg.is_empty() {
                        path.push(seg);
                    }
                }
                path
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireLocalSourceAuthority {
    principal: String,
    #[serde(default)]
    granted_namespaces: Vec<String>,
    #[serde(default)]
    granted_relations: Vec<String>,
    #[serde(default)]
    granted_scopes: Vec<String>,
    allow_fresh_cut_read: bool,
    #[serde(default)]
    credential: Option<String>,
    #[serde(default)]
    expected_credential: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireLocalProviderConfig {
    version: String,
    provider_id: String,
    provider_kind: String,
    root_path: String,
    namespace: String,
    files: Vec<LocalProviderFileSpec>,
    authority: WireLocalSourceAuthority,
}

/// Validates structural invariants of an in-memory [`LocalProviderConfig`].
///
/// Enforces single-provider scope (`provider_kind == "parley-vous"`), non-empty
/// identifiers, safe relative POSIX logical file names, and duplicate-free file lists.
///
/// # Errors
///
/// Returns [`ReaderError::InvalidProviderConfig`] on any structural violation.
pub fn validate_local_provider_config(config: &LocalProviderConfig) -> Result<(), ReaderError> {
    if config.provider_kind != PARLEY_PROVIDER_KIND {
        return Err(ReaderError::InvalidProviderConfig {
            detail: format!(
                "unsupported providerKind {:?}; only {:?} is supported (no automatic discovery)",
                config.provider_kind, PARLEY_PROVIDER_KIND
            ),
        });
    }
    if config.provider_id.trim().is_empty() || config.provider_id.as_bytes().contains(&0) {
        return Err(ReaderError::InvalidProviderConfig {
            detail: "providerId must be non-empty and NUL-free".to_owned(),
        });
    }
    if config.namespace.trim().is_empty() || config.namespace.as_bytes().contains(&0) {
        return Err(ReaderError::InvalidProviderConfig {
            detail: "namespace must be non-empty and NUL-free".to_owned(),
        });
    }
    if config.root_path.as_os_str().is_empty()
        || config.root_path.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(ReaderError::InvalidProviderConfig {
            detail: "rootPath must be non-empty and NUL-free".to_owned(),
        });
    }
    if config.authority.principal.trim().is_empty()
        || config.authority.principal.as_bytes().contains(&0)
    {
        return Err(ReaderError::InvalidProviderConfig {
            detail: "authority.principal must be non-empty and NUL-free".to_owned(),
        });
    }
    if config.files.is_empty() {
        return Err(ReaderError::InvalidProviderConfig {
            detail:
                "files must list at least one explicit Parley-vous file (no automatic discovery)"
                    .to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    for spec in &config.files {
        validate_safe_logical_name(&spec.logical_name)?;
        if !seen.insert(spec.logical_name.as_str()) {
            return Err(ReaderError::InvalidProviderConfig {
                detail: format!(
                    "duplicate logicalName {:?} in provider config",
                    spec.logical_name
                ),
            });
        }
    }
    Ok(())
}

/// Parses and validates a `ken.local-provider-config/v1` JSON document.
///
/// # Errors
///
/// Returns [`ReaderError::InvalidProviderConfig`] on size overrun, strict JSON
/// decode failure, unsupported version/provider kind, or unsafe file paths.
pub fn parse_local_provider_config_json(
    bytes: &[u8],
    limits: ConnectedReadLimits,
) -> Result<LocalProviderConfig, ReaderError> {
    if bytes.len() > limits.max_provider_config_bytes {
        return Err(ReaderError::InvalidProviderConfig {
            detail: format!(
                "provider config exceeds limit: {} > {}",
                bytes.len(),
                limits.max_provider_config_bytes
            ),
        });
    }
    let val = decode_strict_json(bytes).map_err(|e| ReaderError::InvalidProviderConfig {
        detail: format!("strict JSON decode failed: {e}"),
    })?;
    let wire: WireLocalProviderConfig =
        serde_json::from_value(val).map_err(|e| ReaderError::InvalidProviderConfig {
            detail: format!("invalid local provider config schema: {e}"),
        })?;
    if wire.version != LOCAL_PROVIDER_CONFIG_VERSION {
        return Err(ReaderError::InvalidProviderConfig {
            detail: format!(
                "unsupported provider config version {:?}; expected {:?}",
                wire.version, LOCAL_PROVIDER_CONFIG_VERSION
            ),
        });
    }
    let config = LocalProviderConfig {
        provider_id: wire.provider_id,
        provider_kind: wire.provider_kind,
        root_path: PathBuf::from(wire.root_path),
        namespace: wire.namespace,
        files: wire.files,
        authority: LocalSourceAuthority {
            principal: wire.authority.principal,
            granted_namespaces: wire.authority.granted_namespaces.into_iter().collect(),
            granted_relations: wire.authority.granted_relations.into_iter().collect(),
            granted_scopes: wire.authority.granted_scopes.into_iter().collect(),
            allow_fresh_cut_read: wire.authority.allow_fresh_cut_read,
            credential: wire.authority.credential.map(SecretCredential::new),
            expected_credential: wire
                .authority
                .expected_credential
                .map(SecretCredential::new),
        },
    };
    validate_local_provider_config(&config)?;
    Ok(config)
}

/// Loads and validates a `ken.local-provider-config/v1` JSON file under
/// `O_NOFOLLOW | O_NONBLOCK` and bounded byte limits.
///
/// # Errors
///
/// Returns [`ReaderError`] on unsafe path, limit overrun, I/O error, or schema failure.
pub fn load_local_provider_config_path(
    path: &Path,
    limits: ConnectedReadLimits,
) -> Result<LocalProviderConfig, ReaderError> {
    let bytes = read_regular_file_bounded(
        path,
        limits.max_provider_config_bytes,
        "provider_config_bytes",
    )?;
    parse_local_provider_config_json(&bytes, limits)
}

/// Evaluates current local authority BEFORE touching any live source bytes.
///
/// Returns `true` strictly when:
/// - `allow_fresh_cut_read` is enabled,
/// - `pinned_namespace`, `pinned_relation`, and `pinned_scope` are all granted,
/// - and any required credential matches in constant time and is non-empty.
///
/// Deliberately returns only a boolean so callers cannot accidentally leak private
/// coordinates, principals, or credentials into denial diagnostics.
#[must_use]
pub fn is_local_source_authorized(
    config: &LocalProviderConfig,
    pinned_namespace: &str,
    pinned_relation: &str,
    pinned_scope: &str,
) -> bool {
    let auth = &config.authority;
    if !auth.allow_fresh_cut_read {
        return false;
    }
    if !auth.granted_namespaces.contains(pinned_namespace) {
        return false;
    }
    if !auth.granted_relations.contains(pinned_relation) {
        return false;
    }
    if !auth.granted_scopes.contains(pinned_scope) {
        return false;
    }
    if let Some(expected) = auth.expected_credential.as_ref() {
        let Some(actual) = auth.credential.as_ref() else {
            return false;
        };
        if actual.as_str().trim().is_empty()
            || !constant_time_eq(actual.as_str().as_bytes(), expected.as_str().as_bytes())
        {
            return false;
        }
    } else if let Some(actual) = auth.credential.as_ref()
        && actual.as_str().trim().is_empty()
    {
        return false;
    }
    true
}

/// Validates a relative POSIX logical file name against traversal, absolute paths,
/// backslashes, and NUL bytes.
pub(crate) fn validate_safe_logical_name(name: &str) -> Result<(), ReaderError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(ReaderError::InvalidProviderConfig {
            detail: format!("unsafe logicalName {name:?} in provider config"),
        });
    }
    if name
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ReaderError::InvalidProviderConfig {
            detail: format!("unsafe path segment in logicalName {name:?}"),
        });
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
