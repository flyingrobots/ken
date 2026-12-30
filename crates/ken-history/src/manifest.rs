//! Committed Parley-vous cut manifest capture, serialization, and verification.
//!
//! A [`CutManifest`] freezes a named set of Parley-vous receipt and history file
//! prefixes as `(logical_name, source, byte_len, line_count, sha256)` entries
//! bound by a domain-separated SHA-256 digest (`SHA256(domain || 0x00 || JCS(payload))`).
//!
//! Verification fails closed on tampered manifests, missing prefixes, truncated
//! prefixes, digest mismatches, line-count mismatches, or unterminated trailing
//! fragments. Appending new bytes beyond a committed prefix does not invalidate
//! verification; the extra length is surfaced on [`VerifiedCutEntry::appended_bytes`].

use std::collections::BTreeSet;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use parley_vous_core::digest::sha256_hex;
use parley_vous_core::location::normalise;
use parley_vous_core::port::{ByteWindow, EntryKind, Environment, Filesystem, FsErrorKind};
use parley_vous_core::read::{
    CHUNK_BYTES, LocateOptions, Source, Where, locate_receipt_files, split_lines,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

/// Canonical manifest format identifier.
pub const CUT_MANIFEST_FORMAT: &str = "ken-cut-manifest/v1";

/// Domain separator for cut manifest digest computation.
pub const CUT_MANIFEST_DOMAIN: &str = "ken-cut-manifest/v1";

/// Provider kind tag for Parley-vous cuts.
pub const PARLEY_PROVIDER_KIND: &str = "parley-vous";

/// Kind of file committed in a Parley-vous cut manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutFileSource {
    /// A per-run receipt file (`<run>.jsonl`).
    Receipt,
    /// A shared history stream segment.
    History,
}

impl From<Source> for CutFileSource {
    fn from(value: Source) -> Self {
        match value {
            Source::Receipt => Self::Receipt,
            Source::History => Self::History,
        }
    }
}

impl From<CutFileSource> for Source {
    fn from(value: CutFileSource) -> Self {
        match value {
            CutFileSource::Receipt => Self::Receipt,
            CutFileSource::History => Self::History,
        }
    }
}

/// One committed file prefix inside a [`CutManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutFileEntry {
    /// Normalized, relative logical name independent of physical mount root.
    pub logical_name: String,
    /// Whether this entry is a receipt file or a shared history segment.
    pub source: CutFileSource,
    /// Exact committed prefix length in bytes.
    pub byte_len: u64,
    /// Number of complete `\n`-terminated lines in the committed prefix.
    pub line_count: u64,
    /// Lowercase hex SHA-256 over the committed prefix bytes.
    pub sha256: String,
}

/// Committed, relocation-invariant Parley-vous cut manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutManifest {
    /// Format identifier; must equal [`CUT_MANIFEST_FORMAT`].
    pub format: String,
    /// Provider kind tag; must equal [`PARLEY_PROVIDER_KIND`].
    pub provider_kind: String,
    /// Logical namespace for this cut.
    pub namespace: String,
    /// Committed file prefix entries, strictly sorted by `logical_name`.
    pub entries: Vec<CutFileEntry>,
    /// Lowercase hex SHA-256 over `domain_framed_bytes(CUT_MANIFEST_DOMAIN, JCS(payload))`.
    pub digest: String,
}

/// Input specification for capturing a single file into a [`CutManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureInput {
    /// Relative logical name recorded in the manifest.
    pub logical_name: String,
    /// Physical path in the [`Filesystem`] port to read from.
    pub path: String,
    /// Whether the file is a receipt or a history segment.
    pub source: CutFileSource,
}

/// Verification receipt for one committed file prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCutEntry {
    /// Logical name verified.
    pub logical_name: String,
    /// File source kind.
    pub source: CutFileSource,
    /// Committed prefix byte length that matched.
    pub committed_bytes: u64,
    /// Total file size observed during verification.
    pub observed_bytes: u64,
    /// Number of bytes appended after the committed prefix (`0` if exact match).
    pub appended_bytes: u64,
    /// Number of complete lines verified in the committed prefix.
    pub line_count: u64,
    /// Verified lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Verification result for a complete [`CutManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCut {
    /// Verified manifest digest.
    pub digest: String,
    /// Logical namespace.
    pub namespace: String,
    /// Verified entries in canonical sorted order.
    pub entries: Vec<VerifiedCutEntry>,
}

/// Typed errors emitted during cut manifest capture, parsing, or verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CutManifestError {
    /// The manifest namespace was empty or whitespace-only.
    #[error("cut manifest namespace must be non-empty")]
    InvalidNamespace,

    /// A logical entry name was empty, absolute, or contained unsafe segments.
    #[error("invalid logical name `{name}` in cut manifest")]
    InvalidLogicalName {
        /// The rejected logical name.
        name: String,
    },

    /// A logical name appeared more than once.
    #[error("duplicate logical name `{name}` in cut manifest")]
    DuplicateLogicalName {
        /// The duplicated logical name.
        name: String,
    },

    /// Manifest format identifier is unsupported.
    #[error("unsupported cut manifest format `{found}` (expected `{CUT_MANIFEST_FORMAT}`)")]
    UnsupportedFormat {
        /// Found format string.
        found: String,
    },

    /// Manifest provider kind is unsupported.
    #[error("unsupported provider kind `{found}` (expected `{PARLEY_PROVIDER_KIND}`)")]
    UnsupportedProvider {
        /// Found provider kind string.
        found: String,
    },

    /// A manifest entries array was not strictly sorted by `logical_name`.
    #[error("cut manifest entries must be strictly sorted by logical_name")]
    UnsortedEntries,

    /// A SHA-256 digest string was not 64 lowercase hexadecimal digits.
    #[error("invalid sha256 hex digest `{value}`{}", logical_name.as_deref().map_or_else(String::new, |n| format!(" for `{n}`")))]
    InvalidDigestHex {
        /// Entry name, if this digest belonged to an entry.
        logical_name: Option<String>,
        /// The malformed digest string.
        value: String,
    },

    /// The stored manifest digest did not match the recomputed digest.
    #[error("cut manifest digest mismatch: expected `{expected}`, got `{actual}`")]
    ManifestDigestMismatch {
        /// Expected digest stored in the manifest.
        expected: String,
        /// Recomputed canonical digest.
        actual: String,
    },

    /// A file prefix committed in the manifest is missing from the filesystem.
    #[error("missing committed prefix `{logical_name}`")]
    MissingPrefix {
        /// Missing entry name.
        logical_name: String,
    },

    /// A file is shorter than its committed prefix length.
    #[error(
        "truncated committed prefix `{logical_name}`: expected at least {expected_bytes} bytes, found {actual_bytes}"
    )]
    TruncatedPrefix {
        /// Truncated entry name.
        logical_name: String,
        /// Committed prefix length.
        expected_bytes: u64,
        /// Actual observed file size.
        actual_bytes: u64,
    },

    /// A file's committed prefix bytes do not match the committed SHA-256 digest.
    #[error(
        "tampered committed prefix `{logical_name}`: expected sha256 `{expected_sha256}`, got `{actual_sha256}`"
    )]
    TamperedPrefix {
        /// Tampered entry name.
        logical_name: String,
        /// Expected SHA-256 digest.
        expected_sha256: String,
        /// Actual SHA-256 digest of the observed prefix bytes.
        actual_sha256: String,
    },

    /// A committed prefix's complete line count did not match the manifest.
    #[error(
        "line count mismatch for `{logical_name}`: expected {expected_lines}, got {actual_lines}"
    )]
    LineCountMismatch {
        /// Entry name with mismatched line count.
        logical_name: String,
        /// Expected line count.
        expected_lines: u64,
        /// Actual line count in the prefix.
        actual_lines: u64,
    },

    /// A file ended with an unterminated trailing fragment (spec §5.4).
    #[error(
        "unterminated trailing fragment in `{logical_name}` ({trailing_bytes} bytes without newline)"
    )]
    UnterminatedPrefix {
        /// Entry name containing the unterminated tail.
        logical_name: String,
        /// Length of the unterminated trailing fragment in bytes.
        trailing_bytes: u64,
    },

    /// File discovery through `parley-vous-core` reported an error or incomplete listing.
    #[error("failed to locate parley-vous files: {message}")]
    Locate {
        /// Error description.
        message: String,
    },

    /// Underlying filesystem port error.
    #[error("filesystem error for `{logical_name}`: {message}")]
    Filesystem {
        /// Entry name being accessed.
        logical_name: String,
        /// Error description.
        message: String,
    },

    /// Path was not a regular file.
    #[error("expected regular file for `{logical_name}`")]
    NotAFile {
        /// Entry name that was not a regular file.
        logical_name: String,
    },

    /// Canonical JSON decoding or framing error from `ken-canon`.
    #[error(transparent)]
    Canonical(#[from] ken_canon::CanonError),

    /// JSON serialization failure.
    #[error("manifest serialization failed: {0}")]
    Serialize(String),
}

/// Captures a committed [`CutManifest`] from explicit files read via a `parley-vous-core` [`Filesystem`] port.
///
/// # Errors
///
/// Returns [`CutManifestError`] if the namespace or any logical name is invalid or duplicated,
/// a file is missing or unreadable, a file is not a regular file, or a file ends with an
/// unterminated trailing fragment.
pub fn capture_manifest(
    fs: &impl Filesystem,
    namespace: &str,
    inputs: &[CaptureInput],
) -> Result<CutManifest, CutManifestError> {
    validate_namespace(namespace)?;

    let mut seen = BTreeSet::new();
    let mut entries = Vec::with_capacity(inputs.len());

    for input in inputs {
        let logical_name = validate_logical_name(&input.logical_name)?;
        if !seen.insert(logical_name.clone()) {
            return Err(CutManifestError::DuplicateLogicalName { name: logical_name });
        }

        let norm_path = normalise("/", &input.path).map_err(|e| CutManifestError::Filesystem {
            logical_name: logical_name.clone(),
            message: e.to_string(),
        })?;

        let meta = fs.metadata(&norm_path).map_err(|e| match e.kind() {
            FsErrorKind::NotFound => CutManifestError::MissingPrefix {
                logical_name: logical_name.clone(),
            },
            _ => CutManifestError::Filesystem {
                logical_name: logical_name.clone(),
                message: e.to_string(),
            },
        })?;
        if meta.kind() != EntryKind::File {
            return Err(CutManifestError::NotAFile { logical_name });
        }

        let bytes = read_prefix_bytes(fs, &norm_path, meta.byte_len(), &logical_name)?;
        let split = split_lines(&bytes);
        if let Some(tail) = split.unterminated {
            return Err(CutManifestError::UnterminatedPrefix {
                logical_name,
                trailing_bytes: u64::try_from(tail.bytes.len()).unwrap_or(u64::MAX),
            });
        }

        let byte_len = u64::try_from(bytes.len()).map_err(|_| CutManifestError::Filesystem {
            logical_name: logical_name.clone(),
            message: "byte length overflows u64".to_owned(),
        })?;
        let line_count =
            u64::try_from(split.lines.len()).map_err(|_| CutManifestError::Filesystem {
                logical_name: logical_name.clone(),
                message: "line count overflows u64".to_owned(),
            })?;

        entries.push(CutFileEntry {
            logical_name,
            source: input.source,
            byte_len,
            line_count,
            sha256: sha256_hex(&bytes),
        });
    }

    entries.sort_by(|a, b| a.logical_name.cmp(&b.logical_name));

    let digest = compute_manifest_digest(
        CUT_MANIFEST_FORMAT,
        PARLEY_PROVIDER_KIND,
        namespace,
        &entries,
    )?;

    Ok(CutManifest {
        format: CUT_MANIFEST_FORMAT.to_owned(),
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: namespace.to_owned(),
        entries,
        digest,
    })
}

/// Discovers Parley-vous receipt and history files via [`locate_receipt_files`] and captures
/// a committed [`CutManifest`].
///
/// Fails closed if location discovery reports any problem (for example an unreadable directory).
///
/// # Errors
///
/// Returns [`CutManifestError`] if location discovery fails or capturing any discovered file fails.
pub fn capture_manifest_from_located(
    fs: &impl Filesystem,
    env: &impl Environment,
    namespace: &str,
    options: &LocateOptions,
) -> Result<CutManifest, CutManifestError> {
    let located = locate_receipt_files(fs, env, options).map_err(|e| CutManifestError::Locate {
        message: e.to_string(),
    })?;
    if !located.problems.is_empty() {
        let joined = located
            .problems
            .iter()
            .map(|d| d.problem.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CutManifestError::Locate { message: joined });
    }

    let mut inputs = Vec::with_capacity(located.files.len());
    for file in located.files {
        let (source, prefix) = match file.kind {
            Where::Repo => (CutFileSource::Receipt, "repo"),
            Where::State => (CutFileSource::Receipt, "state"),
            Where::History => (CutFileSource::History, "history"),
        };
        let file_name = file
            .path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CutManifestError::InvalidLogicalName {
                name: file.path.clone(),
            })?;
        inputs.push(CaptureInput {
            logical_name: format!("{prefix}/{file_name}"),
            path: file.path,
            source,
        });
    }

    capture_manifest(fs, namespace, &inputs)
}

/// Verifies a [`CutManifest`] against files rooted at `root` through a `parley-vous-core`
/// [`Filesystem`] port.
///
/// Rejects tampered manifests, invalid metadata, missing prefixes, truncated prefixes,
/// hash mismatches, line-count mismatches, and unterminated committed prefixes.
/// Bytes appended beyond `entry.byte_len` are permitted and reported in
/// [`VerifiedCutEntry::appended_bytes`].
///
/// # Errors
///
/// Returns [`CutManifestError`] on the first integrity or structural failure.
pub fn verify_manifest(
    fs: &impl Filesystem,
    root: &str,
    manifest: &CutManifest,
) -> Result<VerifiedCut, CutManifestError> {
    validate_manifest_integrity(manifest)?;

    let norm_root = normalise("/", root).map_err(|e| CutManifestError::Filesystem {
        logical_name: "/".to_owned(),
        message: e.to_string(),
    })?;

    let mut verified_entries = Vec::with_capacity(manifest.entries.len());

    for entry in &manifest.entries {
        let path = normalise(&norm_root, &entry.logical_name).map_err(|e| {
            CutManifestError::Filesystem {
                logical_name: entry.logical_name.clone(),
                message: e.to_string(),
            }
        })?;

        let meta = fs.metadata(&path).map_err(|e| match e.kind() {
            FsErrorKind::NotFound => CutManifestError::MissingPrefix {
                logical_name: entry.logical_name.clone(),
            },
            _ => CutManifestError::Filesystem {
                logical_name: entry.logical_name.clone(),
                message: e.to_string(),
            },
        })?;
        if meta.kind() != EntryKind::File {
            return Err(CutManifestError::NotAFile {
                logical_name: entry.logical_name.clone(),
            });
        }

        let observed_bytes = meta.byte_len();
        if observed_bytes < entry.byte_len {
            return Err(CutManifestError::TruncatedPrefix {
                logical_name: entry.logical_name.clone(),
                expected_bytes: entry.byte_len,
                actual_bytes: observed_bytes,
            });
        }

        let prefix_bytes = read_prefix_bytes(fs, &path, entry.byte_len, &entry.logical_name)?;
        let actual_len = u64::try_from(prefix_bytes.len()).unwrap_or(u64::MAX);
        if actual_len < entry.byte_len {
            return Err(CutManifestError::TruncatedPrefix {
                logical_name: entry.logical_name.clone(),
                expected_bytes: entry.byte_len,
                actual_bytes: actual_len,
            });
        }

        let actual_sha256 = sha256_hex(&prefix_bytes);
        if actual_sha256 != entry.sha256 {
            return Err(CutManifestError::TamperedPrefix {
                logical_name: entry.logical_name.clone(),
                expected_sha256: entry.sha256.clone(),
                actual_sha256,
            });
        }

        let split = split_lines(&prefix_bytes);
        if let Some(tail) = split.unterminated {
            return Err(CutManifestError::UnterminatedPrefix {
                logical_name: entry.logical_name.clone(),
                trailing_bytes: u64::try_from(tail.bytes.len()).unwrap_or(u64::MAX),
            });
        }

        let actual_lines = u64::try_from(split.lines.len()).unwrap_or(u64::MAX);
        if actual_lines != entry.line_count {
            return Err(CutManifestError::LineCountMismatch {
                logical_name: entry.logical_name.clone(),
                expected_lines: entry.line_count,
                actual_lines,
            });
        }

        verified_entries.push(VerifiedCutEntry {
            logical_name: entry.logical_name.clone(),
            source: entry.source,
            committed_bytes: entry.byte_len,
            observed_bytes,
            appended_bytes: observed_bytes.saturating_sub(entry.byte_len),
            line_count: entry.line_count,
            sha256: entry.sha256.clone(),
        });
    }

    Ok(VerifiedCut {
        digest: manifest.digest.clone(),
        namespace: manifest.namespace.clone(),
        entries: verified_entries,
    })
}

/// Strictly parses a [`CutManifest`] from JSON and validates its metadata, ordering, and digest.
///
/// Uses [`ken_canon::decode_strict_json`] so duplicate keys, NUL bytes, invalid UTF-8, and
/// unsafe untagged integers are rejected.
///
/// # Errors
///
/// Returns [`CutManifestError`] if strict JSON decoding fails, the schema does not match
/// [`CutManifest`], or any manifest invariant fails.
pub fn parse_manifest_json(json: &str) -> Result<CutManifest, CutManifestError> {
    let value = decode_strict_json(json.as_bytes())?;
    let manifest: CutManifest =
        serde_json::from_value(value).map_err(|e| CutManifestError::Serialize(e.to_string()))?;
    validate_manifest_integrity(&manifest)?;
    Ok(manifest)
}

/// Serializes a validated [`CutManifest`] to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`CutManifestError`] if manifest integrity validation or canonicalization fails.
pub fn serialize_manifest_jcs(manifest: &CutManifest) -> Result<String, CutManifestError> {
    validate_manifest_integrity(manifest)?;
    let value =
        serde_json::to_value(manifest).map_err(|e| CutManifestError::Serialize(e.to_string()))?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|e| CutManifestError::Serialize(e.to_string()))
}

pub(crate) fn validate_namespace(namespace: &str) -> Result<(), CutManifestError> {
    if namespace.trim().is_empty() {
        return Err(CutManifestError::InvalidNamespace);
    }
    Ok(())
}

pub(crate) fn validate_logical_name(name: &str) -> Result<String, CutManifestError> {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return Err(CutManifestError::InvalidLogicalName {
            name: name.to_owned(),
        });
    }
    let segments: Vec<&str> = name.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(CutManifestError::InvalidLogicalName {
            name: name.to_owned(),
        });
    }
    let normalised = normalise("/", name).map_err(|_| CutManifestError::InvalidLogicalName {
        name: name.to_owned(),
    })?;
    let trimmed = normalised.strip_prefix('/').unwrap_or(&normalised);
    if trimmed.is_empty() || trimmed != name {
        return Err(CutManifestError::InvalidLogicalName {
            name: name.to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_sha256_hex(
    logical_name: Option<&str>,
    value: &str,
) -> Result<(), CutManifestError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CutManifestError::InvalidDigestHex {
            logical_name: logical_name.map(str::to_owned),
            value: value.to_owned(),
        });
    }
    Ok(())
}

/// Validates the structural integrity, ordering, and domain-separated digest of a
/// [`CutManifest`] without touching source storage.
///
/// Checks format, provider kind, namespace, lowercase 64-hex digests, strictly sorted
/// unique logical names, and recomputed canonical `CUT_MANIFEST_DOMAIN` digest. A
/// structurally valid empty manifest (`entries.is_empty()`) passes integrity validation
/// so coverage callers can classify omitted files as incomplete prefix evidence.
///
/// # Errors
///
/// Returns [`CutManifestError`] if metadata, entry names, entry ordering, digest format,
/// or the recomputed manifest digest is invalid.
pub fn validate_manifest_integrity(manifest: &CutManifest) -> Result<(), CutManifestError> {
    if manifest.format != CUT_MANIFEST_FORMAT {
        return Err(CutManifestError::UnsupportedFormat {
            found: manifest.format.clone(),
        });
    }
    if manifest.provider_kind != PARLEY_PROVIDER_KIND {
        return Err(CutManifestError::UnsupportedProvider {
            found: manifest.provider_kind.clone(),
        });
    }
    validate_namespace(&manifest.namespace)?;
    validate_sha256_hex(None, &manifest.digest)?;

    let mut prev: Option<&str> = None;
    for entry in &manifest.entries {
        validate_logical_name(&entry.logical_name)?;
        validate_sha256_hex(Some(&entry.logical_name), &entry.sha256)?;
        if let Some(p) = prev {
            match p.cmp(&entry.logical_name) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => {
                    return Err(CutManifestError::DuplicateLogicalName {
                        name: entry.logical_name.clone(),
                    });
                }
                std::cmp::Ordering::Greater => {
                    return Err(CutManifestError::UnsortedEntries);
                }
            }
        }
        prev = Some(&entry.logical_name);
    }

    let expected_digest = compute_manifest_digest(
        &manifest.format,
        &manifest.provider_kind,
        &manifest.namespace,
        &manifest.entries,
    )?;
    if manifest.digest != expected_digest {
        return Err(CutManifestError::ManifestDigestMismatch {
            expected: manifest.digest.clone(),
            actual: expected_digest,
        });
    }

    Ok(())
}

fn compute_manifest_digest(
    format: &str,
    provider_kind: &str,
    namespace: &str,
    entries: &[CutFileEntry],
) -> Result<String, CutManifestError> {
    let entries_val =
        serde_json::to_value(entries).map_err(|e| CutManifestError::Serialize(e.to_string()))?;
    let mut payload = Map::new();
    payload.insert("entries".to_owned(), entries_val);
    payload.insert("format".to_owned(), Value::String(format.to_owned()));
    payload.insert("namespace".to_owned(), Value::String(namespace.to_owned()));
    payload.insert(
        "provider_kind".to_owned(),
        Value::String(provider_kind.to_owned()),
    );
    Ok(domain_digest_hex(
        CUT_MANIFEST_DOMAIN,
        &Value::Object(payload),
    )?)
}

pub(crate) fn read_prefix_bytes(
    fs: &impl Filesystem,
    path: &str,
    len: u64,
    logical_name: &str,
) -> Result<Vec<u8>, CutManifestError> {
    let capacity = usize::try_from(len).map_err(|_| CutManifestError::Filesystem {
        logical_name: logical_name.to_owned(),
        message: "prefix length exceeds addressable memory".to_owned(),
    })?;
    let mut out = Vec::with_capacity(capacity);
    let mut offset = 0u64;
    let chunk_cap = u64::from(CHUNK_BYTES);

    while offset < len {
        let remaining = len - offset;
        let to_read = u32::try_from(remaining.min(chunk_cap)).unwrap_or(CHUNK_BYTES);
        let chunk = fs
            .read_at(path, ByteWindow::new(offset, to_read))
            .map_err(|e| match e.kind() {
                FsErrorKind::NotFound => CutManifestError::MissingPrefix {
                    logical_name: logical_name.to_owned(),
                },
                _ => CutManifestError::Filesystem {
                    logical_name: logical_name.to_owned(),
                    message: e.to_string(),
                },
            })?;
        if chunk.is_empty() {
            break;
        }
        offset = offset.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        out.extend_from_slice(&chunk);
    }

    Ok(out)
}
