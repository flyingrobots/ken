//! Deterministic JSONL scanning, `(run, seq)` conflict detection, and
//! relocation-invariant cut identity hashing (`G2B-2`: `L04`–`L06`, `E05`, `E07`).
//!
//! Uses `parley-vous-core`'s [`split_lines`] and [`scan_line`] rules for line framing
//! and envelope extraction, and `ken-canon`'s strict JSON decoder, RFC 8785 JCS
//! canonicalizer, and domain-separated SHA-256 framing for conflict detection and
//! cut identity.

use std::collections::BTreeMap;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use parley_vous_core::digest::sha256_hex;
use parley_vous_core::location::normalise;
use parley_vous_core::port::{ByteWindow, EntryKind, Filesystem, FsErrorKind};
use parley_vous_core::read::{
    CHUNK_BYTES, DefectCode, LineBuffer, LineOutcome, RawLine, scan_line, split_lines,
};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::manifest::{
    CutFileEntry, CutManifest, CutManifestError, PARLEY_PROVIDER_KIND, VerifiedCut,
    VerifiedCutEntry, validate_manifest_integrity,
};

/// Domain separator for relocation-invariant cut identity hashing.
pub const CUT_IDENTITY_DOMAIN: &str = "ken-cut-identity/v1";

/// One deterministically scanned Parley-vous JSONL record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedRecord {
    /// Logical (relocation-invariant) source file name.
    pub logical_name: String,
    /// 1-based line number within the source file.
    pub line: u64,
    /// Run identifier from the Parley-vous record envelope.
    pub run: String,
    /// Sequence number from the Parley-vous record envelope.
    pub seq: u64,
    /// Lowercase hex SHA-256 over the raw line bytes (excluding `\n`).
    pub raw_sha256: String,
    /// Lowercase hex SHA-256 over the RFC 8785 JCS canonicalized JSON bytes.
    pub canonical_sha256: String,
    /// Strictly decoded JSON value of the record.
    pub value: Value,
}

/// Deterministic scan result over a verified [`CutManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedCut {
    /// Provider kind tag (`"parley-vous"`).
    pub provider_kind: String,
    /// Logical namespace of the cut.
    pub namespace: String,
    /// Digest of the verified [`CutManifest`].
    pub manifest_digest: String,
    /// Relocation-invariant cut identity digest (`SHA256(domain || 0x00 || JCS(payload))`).
    pub cut_id: String,
    /// All unique records ordered deterministically by `(run, seq)`.
    pub records: Vec<ScannedRecord>,
    /// Number of blank lines ignored during scanning.
    pub skipped_blank_lines: u64,
    /// Number of idempotent duplicate `(run, seq)` records with identical canonical bytes.
    pub deduplicated_records: u64,
}

/// Typed errors emitted during deterministic JSONL scanning or cut identity computation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScanError {
    /// Two records share the same `(run, seq)` identity with different canonical payloads (`E05`).
    #[error(
        "conflicting record for ({run}, {seq}) in `{logical_name}:{line}`: expected sha256 `{existing_sha256}`, got `{conflicting_sha256}`"
    )]
    ConflictingRecord {
        /// Conflicting run identifier.
        run: String,
        /// Conflicting sequence number.
        seq: u64,
        /// Canonical SHA-256 of the first seen record.
        existing_sha256: String,
        /// Canonical SHA-256 of the conflicting record.
        conflicting_sha256: String,
        /// Logical file name containing the conflicting line.
        logical_name: String,
        /// 1-based line number of the conflicting record.
        line: u64,
    },

    /// A non-blank line failed `parley-vous-core` line validation.
    #[error("invalid JSONL line in `{logical_name}:{line}` ({code}): {problem}")]
    InvalidLine {
        /// Logical file name containing the invalid line.
        logical_name: String,
        /// 1-based line number.
        line: u64,
        /// Parley-vous defect code string.
        code: String,
        /// Human-readable defect description.
        problem: String,
    },

    /// A JSONL slice ended with an unterminated trailing fragment.
    #[error(
        "unterminated trailing fragment in `{logical_name}` ({trailing_bytes} bytes without newline)"
    )]
    UnterminatedFragment {
        /// Logical file name.
        logical_name: String,
        /// Number of trailing bytes without a terminating newline.
        trailing_bytes: u64,
    },

    /// Cut manifest verification failed before scanning.
    #[error(transparent)]
    Manifest(#[from] CutManifestError),

    /// Strict JSON decoding or canonicalization failed.
    #[error(transparent)]
    Canonical(#[from] ken_canon::CanonError),

    /// Underlying filesystem or path error.
    #[error("filesystem error for `{logical_name}`: {message}")]
    Filesystem {
        /// Logical entry name.
        logical_name: String,
        /// Error description.
        message: String,
    },

    /// JSON serialization failure.
    #[error("cut identity serialization failed: {0}")]
    Serialize(String),

    /// Scanned unique record count exceeded the caller's configured limit.
    #[error("scanned record count exceeded limit: observed {observed} > max {max}")]
    RecordLimitExceeded {
        /// Observed unique record count when scanning stopped.
        observed: usize,
        /// Configured maximum unique records allowed.
        max: usize,
    },

    /// Cooperative cancellation terminated scanning before completion (`RFC 13`).
    #[error("cut scanning cancelled")]
    Cancelled,
}

/// Deterministically scans a complete JSONL byte slice using `parley-vous-core` line rules.
///
/// Blank lines are skipped and counted. Any non-blank defect or unterminated trailing
/// fragment fails closed. Duplicate `(run, seq)` records with identical RFC 8785 JCS
/// canonical bytes are deduplicated; differing payloads return [`ScanError::ConflictingRecord`].
///
/// Returns `(records_sorted_by_run_seq, skipped_blank_lines)`.
///
/// # Errors
///
/// Returns [`ScanError`] on unterminated fragments, invalid lines, strict JSON decoding
/// errors, or conflicting `(run, seq)` records.
pub fn scan_jsonl_slice(
    logical_name: &str,
    bytes: &[u8],
) -> Result<(Vec<ScannedRecord>, u64), ScanError> {
    let split = split_lines(bytes);
    if let Some(tail) = split.unterminated {
        return Err(ScanError::UnterminatedFragment {
            logical_name: logical_name.to_owned(),
            trailing_bytes: u64::try_from(tail.bytes.len()).unwrap_or(u64::MAX),
        });
    }

    let mut by_key: BTreeMap<(String, u64), ScannedRecord> = BTreeMap::new();
    let mut skipped_blank_lines = 0u64;

    for raw_line in split.lines {
        match scan_line(logical_name, raw_line.n, &raw_line.bytes) {
            LineOutcome::Defect(defect) if defect.code == DefectCode::Blank => {
                skipped_blank_lines = skipped_blank_lines.saturating_add(1);
            }
            LineOutcome::Defect(defect) => {
                return Err(ScanError::InvalidLine {
                    logical_name: logical_name.to_owned(),
                    line: u64::try_from(raw_line.n).unwrap_or(u64::MAX),
                    code: defect.code.as_str().to_owned(),
                    problem: defect.problem,
                });
            }
            LineOutcome::Record(rec) => {
                let value = decode_strict_json(rec.raw.as_bytes())?;
                let canonical_bytes = canonicalize_value_jcs(&value)?;
                let canonical_sha256 = sha256_hex(&canonical_bytes);
                let raw_sha256 = sha256_hex(&raw_line.bytes);
                let candidate = ScannedRecord {
                    logical_name: logical_name.to_owned(),
                    line: u64::try_from(raw_line.n).unwrap_or(u64::MAX),
                    run: rec.run,
                    seq: rec.seq,
                    raw_sha256,
                    canonical_sha256,
                    value,
                };
                let key = (candidate.run.clone(), candidate.seq);
                if let Some(existing) = by_key.get(&key) {
                    if existing.canonical_sha256 != candidate.canonical_sha256 {
                        return Err(ScanError::ConflictingRecord {
                            run: candidate.run,
                            seq: candidate.seq,
                            existing_sha256: existing.canonical_sha256.clone(),
                            conflicting_sha256: candidate.canonical_sha256,
                            logical_name: logical_name.to_owned(),
                            line: candidate.line,
                        });
                    }
                } else {
                    by_key.insert(key, candidate);
                }
            }
        }
    }

    Ok((by_key.into_values().collect(), skipped_blank_lines))
}

struct BoundedScanState {
    merged: BTreeMap<(String, u64), ScannedRecord>,
    max_records: usize,
    skipped_blank_lines: u64,
    deduplicated_records: u64,
}

impl BoundedScanState {
    fn new(max_records: usize) -> Self {
        Self {
            merged: BTreeMap::new(),
            max_records,
            skipped_blank_lines: 0,
            deduplicated_records: 0,
        }
    }

    fn ingest_line(&mut self, logical_name: &str, raw_line: &RawLine) -> Result<(), ScanError> {
        match scan_line(logical_name, raw_line.n, &raw_line.bytes) {
            LineOutcome::Defect(defect) if defect.code == DefectCode::Blank => {
                self.skipped_blank_lines = self.skipped_blank_lines.saturating_add(1);
                Ok(())
            }
            LineOutcome::Defect(defect) => Err(ScanError::InvalidLine {
                logical_name: logical_name.to_owned(),
                line: u64::try_from(raw_line.n).unwrap_or(u64::MAX),
                code: defect.code.as_str().to_owned(),
                problem: defect.problem,
            }),
            LineOutcome::Record(rec) => {
                let key = (rec.run.clone(), rec.seq);
                if !self.merged.contains_key(&key) && self.merged.len() >= self.max_records {
                    return Err(ScanError::RecordLimitExceeded {
                        observed: self.merged.len().saturating_add(1),
                        max: self.max_records,
                    });
                }
                let value = decode_strict_json(rec.raw.as_bytes())?;
                let canonical_bytes = canonicalize_value_jcs(&value)?;
                let canonical_sha256 = sha256_hex(&canonical_bytes);
                let raw_sha256 = sha256_hex(&raw_line.bytes);
                let line = u64::try_from(raw_line.n).unwrap_or(u64::MAX);
                if let Some(existing) = self.merged.get(&key) {
                    if existing.canonical_sha256 != canonical_sha256 {
                        return Err(ScanError::ConflictingRecord {
                            run: rec.run,
                            seq: rec.seq,
                            existing_sha256: existing.canonical_sha256.clone(),
                            conflicting_sha256: canonical_sha256,
                            logical_name: logical_name.to_owned(),
                            line,
                        });
                    }
                    self.deduplicated_records = self.deduplicated_records.saturating_add(1);
                } else {
                    self.merged.insert(
                        key,
                        ScannedRecord {
                            logical_name: logical_name.to_owned(),
                            line,
                            run: rec.run,
                            seq: rec.seq,
                            raw_sha256,
                            canonical_sha256,
                            value,
                        },
                    );
                }
                Ok(())
            }
        }
    }
}

fn precheck_manifest_entries(
    fs: &impl Filesystem,
    norm_root: &str,
    entries: &[CutFileEntry],
    is_cancelled: &impl Fn() -> bool,
) -> Result<Vec<(String, u64)>, ScanError> {
    let mut checked = Vec::with_capacity(entries.len());
    for entry in entries {
        if is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        let path = normalise(norm_root, &entry.logical_name).map_err(|e| {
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
        if is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        if meta.kind() != EntryKind::File {
            return Err(CutManifestError::NotAFile {
                logical_name: entry.logical_name.clone(),
            }
            .into());
        }
        let observed_bytes = meta.byte_len();
        if observed_bytes < entry.byte_len {
            return Err(CutManifestError::TruncatedPrefix {
                logical_name: entry.logical_name.clone(),
                expected_bytes: entry.byte_len,
                actual_bytes: observed_bytes,
            }
            .into());
        }
        checked.push((path, observed_bytes));
    }
    Ok(checked)
}

fn scan_entry_bounded(
    fs: &impl Filesystem,
    path: &str,
    entry: &CutFileEntry,
    observed_bytes: u64,
    state: &mut BoundedScanState,
    is_cancelled: &impl Fn() -> bool,
) -> Result<VerifiedCutEntry, ScanError> {
    let mut line_buffer = LineBuffer::new();
    let mut raw_prefix = Vec::new();
    let mut offset = 0u64;
    let chunk_cap = u64::from(CHUNK_BYTES);

    while offset < entry.byte_len {
        if is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        let remaining = entry.byte_len - offset;
        let to_read = u32::try_from(remaining.min(chunk_cap)).unwrap_or(CHUNK_BYTES);
        let chunk = fs
            .read_at(path, ByteWindow::new(offset, to_read))
            .map_err(|e| match e.kind() {
                FsErrorKind::NotFound => CutManifestError::MissingPrefix {
                    logical_name: entry.logical_name.clone(),
                },
                _ => CutManifestError::Filesystem {
                    logical_name: entry.logical_name.clone(),
                    message: e.to_string(),
                },
            })?;
        if is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        if chunk.is_empty() {
            break;
        }
        offset = offset.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        raw_prefix.extend_from_slice(&chunk);
        for raw_line in line_buffer.push(&chunk) {
            if is_cancelled() {
                return Err(ScanError::Cancelled);
            }
            state.ingest_line(&entry.logical_name, &raw_line)?;
        }
    }

    if is_cancelled() {
        return Err(ScanError::Cancelled);
    }

    if offset < entry.byte_len {
        return Err(CutManifestError::TruncatedPrefix {
            logical_name: entry.logical_name.clone(),
            expected_bytes: entry.byte_len,
            actual_bytes: offset,
        }
        .into());
    }

    let actual_sha256 = sha256_hex(&raw_prefix);
    if actual_sha256 != entry.sha256 {
        return Err(CutManifestError::TamperedPrefix {
            logical_name: entry.logical_name.clone(),
            expected_sha256: entry.sha256.clone(),
            actual_sha256,
        }
        .into());
    }

    if let Some(tail) = line_buffer.rest() {
        return Err(CutManifestError::UnterminatedPrefix {
            logical_name: entry.logical_name.clone(),
            trailing_bytes: u64::try_from(tail.bytes.len()).unwrap_or(u64::MAX),
        }
        .into());
    }

    let actual_lines = u64::try_from(line_buffer.count()).unwrap_or(u64::MAX);
    if actual_lines != entry.line_count {
        return Err(CutManifestError::LineCountMismatch {
            logical_name: entry.logical_name.clone(),
            expected_lines: entry.line_count,
            actual_lines,
        }
        .into());
    }

    Ok(VerifiedCutEntry {
        logical_name: entry.logical_name.clone(),
        source: entry.source,
        committed_bytes: entry.byte_len,
        observed_bytes,
        appended_bytes: observed_bytes.saturating_sub(entry.byte_len),
        line_count: entry.line_count,
        sha256: entry.sha256.clone(),
    })
}

/// Verifies a [`CutManifest`] and streams its committed prefixes in bounded chunks while
/// enforcing `max_records` and checking cooperative cancellation `is_cancelled` between
/// files, chunks, and records (`RFC 13`).
///
/// Missing or truncated prefixes are rejected via metadata pre-check before reading file
/// contents. If `is_cancelled()` returns `true`, scanning stops immediately without
/// reading remaining chunks or subsequent files and returns [`ScanError::Cancelled`].
///
/// # Errors
///
/// Returns [`ScanError`] if cooperative cancellation fires ([`ScanError::Cancelled`]),
/// manifest integrity or prefix verification fails ([`ScanError::Manifest`]), any file
/// fails scanning, unique records exceed `max_records` ([`ScanError::RecordLimitExceeded`]),
/// or two records share `(run, seq)` with conflicting canonical payloads.
pub fn verify_and_scan_cut_with_limit_cancellable(
    fs: &impl Filesystem,
    root: &str,
    manifest: &CutManifest,
    max_records: usize,
    is_cancelled: impl Fn() -> bool,
) -> Result<(VerifiedCut, ScannedCut), ScanError> {
    if is_cancelled() {
        return Err(ScanError::Cancelled);
    }
    validate_manifest_integrity(manifest)?;
    let norm_root = normalise("/", root).map_err(|e| ScanError::Filesystem {
        logical_name: "/".to_owned(),
        message: e.to_string(),
    })?;

    let entry_meta = precheck_manifest_entries(fs, &norm_root, &manifest.entries, &is_cancelled)?;
    let mut state = BoundedScanState::new(max_records);
    let mut verified_entries = Vec::with_capacity(manifest.entries.len());

    for (entry, (path, observed_bytes)) in manifest.entries.iter().zip(entry_meta) {
        if is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        let verified_entry =
            scan_entry_bounded(fs, &path, entry, observed_bytes, &mut state, &is_cancelled)?;
        verified_entries.push(verified_entry);
    }

    if is_cancelled() {
        return Err(ScanError::Cancelled);
    }

    let records: Vec<ScannedRecord> = state.merged.into_values().collect();
    let cut_id = compute_cut_identity(
        PARLEY_PROVIDER_KIND,
        &manifest.namespace,
        &manifest.digest,
        &records,
    )?;

    let verified_cut = VerifiedCut {
        digest: manifest.digest.clone(),
        namespace: manifest.namespace.clone(),
        entries: verified_entries,
    };
    let scanned_cut = ScannedCut {
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: manifest.namespace.clone(),
        manifest_digest: manifest.digest.clone(),
        cut_id,
        records,
        skipped_blank_lines: state.skipped_blank_lines,
        deduplicated_records: state.deduplicated_records,
    };
    Ok((verified_cut, scanned_cut))
}

/// Verifies a [`CutManifest`] and streams its committed prefixes in bounded chunks while
/// enforcing `max_records`, returning both the [`VerifiedCut`] receipt and [`ScannedCut`].
///
/// Missing or truncated prefixes are rejected via metadata pre-check before reading file
/// contents. Once the number of unique `(run, seq)` records would exceed `max_records`,
/// scanning stops immediately without reading remaining chunks or subsequent files and
/// returns [`ScanError::RecordLimitExceeded`].
///
/// # Errors
///
/// Returns [`ScanError`] if manifest integrity or prefix verification fails
/// ([`ScanError::Manifest`]), any file fails scanning, unique records exceed `max_records`
/// ([`ScanError::RecordLimitExceeded`]), or two records share `(run, seq)` with conflicting
/// canonical payloads.
pub fn verify_and_scan_cut_with_limit(
    fs: &impl Filesystem,
    root: &str,
    manifest: &CutManifest,
    max_records: usize,
) -> Result<(VerifiedCut, ScannedCut), ScanError> {
    verify_and_scan_cut_with_limit_cancellable(fs, root, manifest, max_records, || false)
}

/// Verifies a [`CutManifest`] against `root`, deterministically streams each committed
/// prefix in bounded chunks, enforces `max_records` while scanning, rejects conflicting
/// `(run, seq)` records across all files (`E05`), and computes a relocation-invariant cut
/// identity (`E07`).
///
/// Missing or truncated prefixes are rejected via metadata pre-check before reading file
/// contents. Once the number of unique `(run, seq)` records would exceed `max_records`,
/// scanning stops immediately without reading remaining chunks or subsequent files and
/// returns [`ScanError::RecordLimitExceeded`].
///
/// # Errors
///
/// Returns [`ScanError`] if manifest verification fails, any file fails scanning,
/// unique records exceed `max_records`, or two records share `(run, seq)` with
/// conflicting canonical payloads.
pub fn scan_verified_cut_with_limit(
    fs: &impl Filesystem,
    root: &str,
    manifest: &CutManifest,
    max_records: usize,
) -> Result<ScannedCut, ScanError> {
    verify_and_scan_cut_with_limit(fs, root, manifest, max_records).map(|(_, scanned)| scanned)
}

/// Verifies a [`CutManifest`] against `root`, deterministically scans each committed
/// prefix, rejects conflicting `(run, seq)` records across all files (`E05`), and
/// computes a relocation-invariant cut identity (`E07`).
///
/// Only the committed byte prefix (`entry.committed_bytes`) is scanned; any bytes
/// appended after the cut was frozen are ignored.
///
/// # Errors
///
/// Returns [`ScanError`] if manifest verification fails, any file fails scanning,
/// or two records share `(run, seq)` with conflicting canonical payloads.
pub fn scan_verified_cut(
    fs: &impl Filesystem,
    root: &str,
    manifest: &CutManifest,
) -> Result<ScannedCut, ScanError> {
    scan_verified_cut_with_limit(fs, root, manifest, usize::MAX)
}

/// Computes the relocation-invariant domain-separated SHA-256 cut identity over
/// `provider_kind`, `namespace`, `manifest_digest`, and the sorted `(run, seq, canonical_sha256)`
/// record digests.
///
/// Physical mount roots and file paths are excluded so relocating a verified cut
/// yields the exact same `cut_id` (`E07`).
///
/// # Errors
///
/// Returns [`ScanError`] if canonicalization or framing fails.
pub fn compute_cut_identity(
    provider_kind: &str,
    namespace: &str,
    manifest_digest: &str,
    records: &[ScannedRecord],
) -> Result<String, ScanError> {
    let mut sorted: Vec<(&str, u64, &str)> = records
        .iter()
        .map(|r| (r.run.as_str(), r.seq, r.canonical_sha256.as_str()))
        .collect();
    sorted.sort_unstable();

    let rec_values: Vec<Value> = sorted
        .into_iter()
        .map(|(run, seq, sha)| {
            let mut obj = Map::new();
            obj.insert("canonical_sha256".to_owned(), Value::String(sha.to_owned()));
            obj.insert("run".to_owned(), Value::String(run.to_owned()));
            obj.insert("seq".to_owned(), Value::from(seq));
            Value::Object(obj)
        })
        .collect();

    let mut payload = Map::new();
    payload.insert(
        "manifest_digest".to_owned(),
        Value::String(manifest_digest.to_owned()),
    );
    payload.insert("namespace".to_owned(), Value::String(namespace.to_owned()));
    payload.insert(
        "provider_kind".to_owned(),
        Value::String(provider_kind.to_owned()),
    );
    payload.insert("records".to_owned(), Value::Array(rec_values));

    Ok(domain_digest_hex(
        CUT_IDENTITY_DOMAIN,
        &Value::Object(payload),
    )?)
}
