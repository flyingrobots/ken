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
use parley_vous_core::port::Filesystem;
use parley_vous_core::read::{DefectCode, LineOutcome, scan_line, split_lines};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::manifest::{
    CutManifest, CutManifestError, PARLEY_PROVIDER_KIND, read_prefix_bytes, verify_manifest,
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
    #[error("unterminated trailing fragment in `{logical_name}` ({trailing_bytes} bytes without newline)")]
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
    let verified = verify_manifest(fs, root, manifest)?;
    let norm_root = normalise("/", root).map_err(|e| ScanError::Filesystem {
        logical_name: "/".to_owned(),
        message: e.to_string(),
    })?;

    let mut merged: BTreeMap<(String, u64), ScannedRecord> = BTreeMap::new();
    let mut skipped_blank_lines = 0u64;
    let mut deduplicated_records = 0u64;

    for entry in &verified.entries {
        let path = normalise(&norm_root, &entry.logical_name).map_err(|e| {
            ScanError::Filesystem {
                logical_name: entry.logical_name.clone(),
                message: e.to_string(),
            }
        })?;
        let prefix =
            read_prefix_bytes(fs, &path, entry.committed_bytes, &entry.logical_name)?;
        let (records, blanks) = scan_jsonl_slice(&entry.logical_name, &prefix)?;
        skipped_blank_lines = skipped_blank_lines.saturating_add(blanks);

        for rec in records {
            let key = (rec.run.clone(), rec.seq);
            if let Some(existing) = merged.get(&key) {
                if existing.canonical_sha256 != rec.canonical_sha256 {
                    return Err(ScanError::ConflictingRecord {
                        run: rec.run,
                        seq: rec.seq,
                        existing_sha256: existing.canonical_sha256.clone(),
                        conflicting_sha256: rec.canonical_sha256,
                        logical_name: rec.logical_name,
                        line: rec.line,
                    });
                }
                deduplicated_records = deduplicated_records.saturating_add(1);
            } else {
                merged.insert(key, rec);
            }
        }
    }

    let records: Vec<ScannedRecord> = merged.into_values().collect();
    let cut_id = compute_cut_identity(
        PARLEY_PROVIDER_KIND,
        &verified.namespace,
        &verified.digest,
        &records,
    )?;

    Ok(ScannedCut {
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: verified.namespace,
        manifest_digest: verified.digest,
        cut_id,
        records,
        skipped_blank_lines,
        deduplicated_records,
    })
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
