//! Bundle manifest construction, integrity verification, and safe bounded extraction (`W02`, `E24`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};

use ken_canon::{CanonError, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::v2::{
    BUNDLE_V2_FORMAT_VERSION, BundleLimitsV2, BundleManifestV2, BundleV2Error, PortableBundleV2,
    load_and_verify_v2_from_dir, parse_manifest_v2_bytes, verify_bundle_v2,
};

/// Wire version tag for portable investigation bundles.
pub const BUNDLE_FORMAT_VERSION: &str = "ken.investigation-bundle/v1";

/// Domain separator for canonical bundle manifest digests.
pub const BUNDLE_MANIFEST_DOMAIN: &str = "ken.investigation-bundle/v1";

/// Bounded extraction limits enforced during export, verification, and import (`W02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleLimits {
    /// Maximum number of entries allowed in a bundle.
    pub max_entries: usize,
    /// Maximum size in bytes of any single entry.
    pub max_entry_bytes: usize,
    /// Maximum combined size in bytes across all embedded entries.
    pub max_total_bytes: usize,
}

impl Default for BundleLimits {
    fn default() -> Self {
        Self {
            max_entries: 64,
            max_entry_bytes: 16 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Manifest entry describing an embedded or external bundle dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleEntrySpec {
    /// Safe relative POSIX path within the bundle.
    pub path: String,
    /// Lowercase hex SHA-256 of the raw entry bytes (empty only when external & unknown).
    pub sha256: String,
    /// Byte length of the entry.
    pub size_bytes: usize,
    /// True when the dependency is explicitly external (not embedded locally).
    pub external: bool,
}

/// Canonical manifest committing to every identity and entry in a [`PortableBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleManifest {
    /// Bundle format version (`ken.investigation-bundle/v1`).
    pub version: String,
    /// Canonical SHA-256 hex digest of this manifest.
    pub manifest_digest: String,
    /// Pinned provider cut digest.
    pub cut_digest: String,
    /// Pinned catalog digest.
    pub catalog_digest: String,
    /// Pinned typed query IR digest.
    pub query_ir_digest: String,
    /// Selected numeric profile identifier.
    pub numeric_profile: String,
    /// Selected execution semantic profile identifier.
    pub execution_profile: String,
    /// Expected canonical result digest.
    pub expected_result_digest: String,
    /// Canonical lineage commitment digest.
    pub lineage_digest: String,
    /// True iff every dependency is embedded locally (no external references).
    pub offline_complete: bool,
    /// Sorted list of manifest entries.
    pub entries: Vec<BundleEntrySpec>,
}

/// Self-contained portable investigation bundle containing manifest and embedded bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableBundle {
    /// Verified manifest committing to identities and entry hashes.
    pub manifest: BundleManifest,
    /// Embedded `(relative_path, raw_bytes)` entries.
    pub files: Vec<(String, Vec<u8>)>,
}

/// Errors produced by bundle export, verification, or offline import.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// Bundle version tag did not match [`BUNDLE_FORMAT_VERSION`].
    #[error("unsupported bundle version {found:?}; expected {BUNDLE_FORMAT_VERSION:?}")]
    UnsupportedVersion {
        /// Version string encountered.
        found: String,
    },
    /// Archive path attempted traversal, absolute addressing, or forbidden characters.
    #[error("unsafe bundle path {path:?}: {reason}")]
    UnsafePath {
        /// Rejected path string.
        path: String,
        /// Rejection reason.
        reason: &'static str,
    },
    /// Duplicate entry path appeared in the manifest or embedded files.
    #[error("duplicate bundle entry {path:?}")]
    DuplicateEntry {
        /// Duplicated path string.
        path: String,
    },
    /// Bundle exceeded a configured count or byte size limit.
    #[error("bundle limit exceeded for {kind}: limit {limit}, actual {actual}")]
    LimitExceeded {
        /// Limit kind (`entries`, `entry_bytes`, `total_bytes`).
        kind: &'static str,
        /// Configured limit.
        limit: usize,
        /// Actual observed value.
        actual: usize,
    },
    /// A required embedded dependency declared in the manifest was absent.
    #[error("missing embedded bundle dependency {path:?}")]
    MissingDependency {
        /// Missing path string.
        path: String,
    },
    /// An embedded file was present that was not declared in the manifest.
    #[error("unexpected undeclared bundle entry {path:?}")]
    UnexpectedEntry {
        /// Unexpected path string.
        path: String,
    },
    /// Embedded entry bytes did not match the manifest SHA-256 digest (`E24`).
    #[error("tampered bundle entry {path:?}: expected sha256 {expected}, actual {actual}")]
    TamperedContent {
        /// Tampered entry path.
        path: String,
        /// Digest recorded in manifest.
        expected: String,
        /// Recomputed SHA-256 digest.
        actual: String,
    },
    /// Embedded entry byte length did not match the manifest.
    #[error("bundle entry size mismatch for {path:?}: expected {expected}, actual {actual}")]
    SizeMismatch {
        /// Entry path.
        path: String,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// Recomputed manifest digest did not match `manifest.manifest_digest` (`E24`).
    #[error("bundle manifest digest mismatch: expected {expected}, actual {actual}")]
    ManifestDigestMismatch {
        /// Digest stored in the manifest.
        expected: String,
        /// Recomputed canonical manifest digest.
        actual: String,
    },
    /// Filesystem I/O failure during import or offline load.
    #[error("bundle I/O error: {0}")]
    Io(String),
    /// Canonical JCS framing failure.
    #[error("canonical bundle encoding failed: {0}")]
    Canon(#[from] CanonError),
}

/// Exports a canonical [`PortableBundle`] binding query, cut, catalog, profiles,
/// result, lineage, embedded files, and any explicit external references.
///
/// # Errors
///
/// Returns [`BundleError`] on unsafe paths, duplicate entries, exceeded limits,
/// or canonical digesting failure.
#[allow(clippy::too_many_arguments)]
pub fn export_bundle(
    cut_digest: &str,
    catalog_digest: &str,
    query_ir_digest: &str,
    numeric_profile: &str,
    execution_profile: &str,
    expected_result_digest: &str,
    lineage_digest: &str,
    embedded_files: BTreeMap<String, Vec<u8>>,
    external_refs: &[String],
    limits: BundleLimits,
) -> Result<PortableBundle, BundleError> {
    let total_entries = embedded_files.len() + external_refs.len();
    if total_entries > limits.max_entries {
        return Err(BundleError::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: total_entries,
        });
    }

    let mut seen_paths = BTreeSet::new();
    let mut entries = Vec::with_capacity(total_entries);
    let mut files = Vec::with_capacity(embedded_files.len());
    let mut total_bytes = 0usize;

    for (path, bytes) in embedded_files {
        validate_safe_path(&path)?;
        if !seen_paths.insert(path.clone()) {
            return Err(BundleError::DuplicateEntry { path });
        }
        if bytes.len() > limits.max_entry_bytes {
            return Err(BundleError::LimitExceeded {
                kind: "entry_bytes",
                limit: limits.max_entry_bytes,
                actual: bytes.len(),
            });
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > limits.max_total_bytes {
            return Err(BundleError::LimitExceeded {
                kind: "total_bytes",
                limit: limits.max_total_bytes,
                actual: total_bytes,
            });
        }
        let sha256 = sha256_hex(&bytes);
        entries.push(BundleEntrySpec {
            path: path.clone(),
            sha256,
            size_bytes: bytes.len(),
            external: false,
        });
        files.push((path, bytes));
    }

    for ext in external_refs {
        validate_safe_path(ext)?;
        if !seen_paths.insert(ext.clone()) {
            return Err(BundleError::DuplicateEntry { path: ext.clone() });
        }
        entries.push(BundleEntrySpec {
            path: ext.clone(),
            sha256: String::new(),
            size_bytes: 0,
            external: true,
        });
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let offline_complete = external_refs.is_empty();

    let manifest_digest = compute_manifest_digest(
        cut_digest,
        catalog_digest,
        query_ir_digest,
        numeric_profile,
        execution_profile,
        expected_result_digest,
        lineage_digest,
        offline_complete,
        &entries,
    )?;

    let manifest = BundleManifest {
        version: BUNDLE_FORMAT_VERSION.to_owned(),
        manifest_digest,
        cut_digest: cut_digest.to_owned(),
        catalog_digest: catalog_digest.to_owned(),
        query_ir_digest: query_ir_digest.to_owned(),
        numeric_profile: numeric_profile.to_owned(),
        execution_profile: execution_profile.to_owned(),
        expected_result_digest: expected_result_digest.to_owned(),
        lineage_digest: lineage_digest.to_owned(),
        offline_complete,
        entries,
    };

    Ok(PortableBundle { manifest, files })
}

/// Verifies a [`PortableBundle`] before any extraction or replay (`W02`, `E24`).
///
/// # Errors
///
/// Returns [`BundleError`] on unsupported version, unsafe paths, duplicate entries,
/// exceeded limits, tampered manifest or file bytes, missing dependencies, or
/// undeclared extra files.
pub fn verify_bundle(bundle: &PortableBundle, limits: BundleLimits) -> Result<(), BundleError> {
    let m = &bundle.manifest;
    if m.version != BUNDLE_FORMAT_VERSION {
        return Err(BundleError::UnsupportedVersion {
            found: m.version.clone(),
        });
    }
    if m.entries.len() > limits.max_entries {
        return Err(BundleError::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: m.entries.len(),
        });
    }

    let mut manifest_map = BTreeMap::new();
    for entry in &m.entries {
        validate_safe_path(&entry.path)?;
        if manifest_map.insert(entry.path.as_str(), entry).is_some() {
            return Err(BundleError::DuplicateEntry {
                path: entry.path.clone(),
            });
        }
    }

    let expected_manifest_digest = compute_manifest_digest(
        &m.cut_digest,
        &m.catalog_digest,
        &m.query_ir_digest,
        &m.numeric_profile,
        &m.execution_profile,
        &m.expected_result_digest,
        &m.lineage_digest,
        m.offline_complete,
        &m.entries,
    )?;
    if m.manifest_digest != expected_manifest_digest {
        return Err(BundleError::ManifestDigestMismatch {
            expected: m.manifest_digest.clone(),
            actual: expected_manifest_digest,
        });
    }

    let mut file_map = BTreeMap::new();
    let mut total_bytes = 0usize;
    for (path, bytes) in &bundle.files {
        validate_safe_path(path)?;
        if file_map.insert(path.as_str(), bytes.as_slice()).is_some() {
            return Err(BundleError::DuplicateEntry { path: path.clone() });
        }
        if bytes.len() > limits.max_entry_bytes {
            return Err(BundleError::LimitExceeded {
                kind: "entry_bytes",
                limit: limits.max_entry_bytes,
                actual: bytes.len(),
            });
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > limits.max_total_bytes {
            return Err(BundleError::LimitExceeded {
                kind: "total_bytes",
                limit: limits.max_total_bytes,
                actual: total_bytes,
            });
        }
        if !manifest_map.contains_key(path.as_str()) {
            return Err(BundleError::UnexpectedEntry { path: path.clone() });
        }
    }

    for entry in &m.entries {
        if entry.external {
            continue;
        }
        let Some(bytes) = file_map.get(entry.path.as_str()) else {
            return Err(BundleError::MissingDependency {
                path: entry.path.clone(),
            });
        };
        if bytes.len() != entry.size_bytes {
            return Err(BundleError::SizeMismatch {
                path: entry.path.clone(),
                expected: entry.size_bytes,
                actual: bytes.len(),
            });
        }
        let actual_sha = sha256_hex(bytes);
        if actual_sha != entry.sha256 {
            return Err(BundleError::TamperedContent {
                path: entry.path.clone(),
                expected: entry.sha256.clone(),
                actual: actual_sha,
            });
        }
    }

    Ok(())
}

/// Verifies `bundle` and safely extracts its embedded files into `dest_dir` (`W02`).
///
/// Nothing is written to `dest_dir` unless [`verify_bundle`] succeeds completely.
///
/// # Errors
///
/// Returns [`BundleError`] on any verification or filesystem failure.
pub fn import_bundle_to_dir(
    bundle: &PortableBundle,
    dest_dir: &Path,
    limits: BundleLimits,
) -> Result<BundleManifest, BundleError> {
    verify_bundle(bundle, limits)?;
    fs::create_dir_all(dest_dir).map_err(|e| BundleError::Io(e.to_string()))?;
    for (rel, bytes) in &bundle.files {
        let target = dest_dir.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| BundleError::Io(e.to_string()))?;
        }
        fs::write(&target, bytes).map_err(|e| BundleError::Io(e.to_string()))?;
    }
    Ok(bundle.manifest.clone())
}

/// Loads embedded entries referenced by `manifest` from `src_dir` and verifies
/// the reconstructed [`PortableBundle`] for relocated offline replay (`W02`).
///
/// # Errors
///
/// Returns [`BundleError`] on unsafe paths, missing files, exceeded limits, or
/// integrity mismatches.
pub fn load_and_verify_from_dir(
    src_dir: &Path,
    manifest: &BundleManifest,
    limits: BundleLimits,
) -> Result<PortableBundle, BundleError> {
    if manifest.entries.len() > limits.max_entries {
        return Err(BundleError::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: manifest.entries.len(),
        });
    }
    let mut files = Vec::new();
    for entry in &manifest.entries {
        validate_safe_path(&entry.path)?;
        if entry.external {
            continue;
        }
        let target = src_dir.join(&entry.path);
        if !target.exists() {
            return Err(BundleError::MissingDependency {
                path: entry.path.clone(),
            });
        }
        let bytes = fs::read(&target).map_err(|e| BundleError::Io(e.to_string()))?;
        files.push((entry.path.clone(), bytes));
    }
    let bundle = PortableBundle {
        manifest: manifest.clone(),
        files,
    };
    verify_bundle(&bundle, limits)?;
    Ok(bundle)
}

fn validate_safe_path(path: &str) -> Result<(), BundleError> {
    if path.is_empty() {
        return Err(BundleError::UnsafePath {
            path: path.to_owned(),
            reason: "path must not be empty",
        });
    }
    if path.contains('\0') {
        return Err(BundleError::UnsafePath {
            path: path.to_owned(),
            reason: "path must not contain NUL byte",
        });
    }
    if path.contains('\\') {
        return Err(BundleError::UnsafePath {
            path: path.to_owned(),
            reason: "path must use POSIX '/' separators only",
        });
    }
    if path.starts_with('/') {
        return Err(BundleError::UnsafePath {
            path: path.to_owned(),
            reason: "absolute paths are forbidden",
        });
    }
    for comp in Path::new(path).components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(BundleError::UnsafePath {
                    path: path.to_owned(),
                    reason: "traversal and prefix components are forbidden",
                });
            }
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
fn compute_manifest_digest(
    cut_digest: &str,
    catalog_digest: &str,
    query_ir_digest: &str,
    numeric_profile: &str,
    execution_profile: &str,
    expected_result_digest: &str,
    lineage_digest: &str,
    offline_complete: bool,
    entries: &[BundleEntrySpec],
) -> Result<String, BundleError> {
    let payload = json!({
        "catalogDigest": catalog_digest,
        "cutDigest": cut_digest,
        "entries": entries,
        "executionProfile": execution_profile,
        "expectedResultDigest": expected_result_digest,
        "lineageDigest": lineage_digest,
        "numericProfile": numeric_profile,
        "offlineComplete": offline_complete,
        "queryIrDigest": query_ir_digest,
        "version": BUNDLE_FORMAT_VERSION,
    });
    Ok(domain_digest_hex(BUNDLE_MANIFEST_DOMAIN, &payload)?)
}

/// Supported portable investigation bundle format versions for explicit dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BundleVersion {
    /// Legacy v1 transport bundle (`ken.investigation-bundle/v1`).
    V1,
    /// Role-bound v2 investigation bundle (`ken.investigation-bundle/v2`).
    V2,
}

/// Version-dispatched manifest preserving v1 transport compatibility while making v2 opt-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionedManifest {
    /// Legacy v1 manifest (`ken.investigation-bundle/v1`).
    V1(Box<BundleManifest>),
    /// Role-bound v2 manifest (`ken.investigation-bundle/v2`).
    V2(Box<BundleManifestV2>),
}

/// Version-dispatched portable investigation bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionedBundle {
    /// Legacy v1 transport bundle.
    V1(Box<PortableBundle>),
    /// Role-bound v2 investigation bundle.
    V2(Box<PortableBundleV2>),
}

/// Inspects the `"version"` field of raw manifest JSON bytes under `max_manifest_bytes`
/// without dispatching into v1 or v2 parsing yet.
///
/// # Errors
///
/// Returns [`BundleV2Error`] if the payload exceeds `max_manifest_bytes`, fails strict
/// JSON decoding, omits `"version"`, or declares an unsupported version string.
pub fn inspect_manifest_version(
    manifest_json: &[u8],
    max_manifest_bytes: usize,
) -> Result<BundleVersion, BundleV2Error> {
    if manifest_json.len() > max_manifest_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "manifest_bytes",
            limit: max_manifest_bytes,
            actual: manifest_json.len(),
        });
    }
    let value = decode_strict_json(manifest_json)?;
    let Some(version) = value.get("version").and_then(serde_json::Value::as_str) else {
        return Err(BundleV2Error::ManifestParse(
            "manifest object must contain string field \"version\"".to_owned(),
        ));
    };
    match version {
        BUNDLE_FORMAT_VERSION => Ok(BundleVersion::V1),
        BUNDLE_V2_FORMAT_VERSION => Ok(BundleVersion::V2),
        other => Err(BundleV2Error::UnsupportedVersion {
            found: other.to_owned(),
        }),
    }
}

/// Parses raw manifest JSON bytes into a [`VersionedManifest`] by dispatching on `"version"`.
///
/// Preserves v1 manifest parsing while routing v2 through strict role-bound validation.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on size limit violation, unsupported version, or schema failure.
pub fn parse_versioned_manifest(
    manifest_json: &[u8],
    limits: BundleLimitsV2,
) -> Result<VersionedManifest, BundleV2Error> {
    match inspect_manifest_version(manifest_json, limits.max_manifest_bytes)? {
        BundleVersion::V1 => {
            let value = decode_strict_json(manifest_json)?;
            let manifest: BundleManifest = serde_json::from_value(value)
                .map_err(|e| BundleV2Error::ManifestParse(e.to_string()))?;
            Ok(VersionedManifest::V1(Box::new(manifest)))
        }
        BundleVersion::V2 => Ok(VersionedManifest::V2(Box::new(parse_manifest_v2_bytes(
            manifest_json,
            limits,
        )?))),
    }
}

/// Verifies a [`VersionedBundle`] using the exact verifier for its format version.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on any v1 or v2 verification failure.
pub fn verify_versioned_bundle(
    bundle: &VersionedBundle,
    v1_limits: BundleLimits,
    v2_limits: BundleLimitsV2,
) -> Result<(), BundleV2Error> {
    match bundle {
        VersionedBundle::V1(b) => Ok(verify_bundle(b, v1_limits)?),
        VersionedBundle::V2(b) => {
            let _ = verify_bundle_v2(b, v2_limits)?;
            Ok(())
        }
    }
}

/// Loads and verifies a relocated bundle directory by dispatching on `manifest_json`'s
/// `"version"` field (`v1` preserves existing transport loading; `v2` enforces role-bound
/// checks and symlink/undeclared-file rejection).
///
/// # Errors
///
/// Returns [`BundleV2Error`] on dispatch, manifest parsing, loading, or verification failure.
pub fn load_and_verify_versioned_from_dir(
    src_dir: &Path,
    manifest_json: &[u8],
    v1_limits: BundleLimits,
    v2_limits: BundleLimitsV2,
) -> Result<VersionedBundle, BundleV2Error> {
    match parse_versioned_manifest(manifest_json, v2_limits)? {
        VersionedManifest::V1(manifest) => Ok(VersionedBundle::V1(Box::new(
            load_and_verify_from_dir(src_dir, &manifest, v1_limits)?,
        ))),
        VersionedManifest::V2(manifest) => Ok(VersionedBundle::V2(Box::new(
            load_and_verify_v2_from_dir(src_dir, &manifest, v2_limits)?,
        ))),
    }
}
