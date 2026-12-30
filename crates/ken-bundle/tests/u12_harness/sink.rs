//! Private file-backed recording sink for `U12` (`DC07`).
//!
//! Enforces the Safe Intermediate State invariant ("The harness cannot access a real
//! recipient") by refusing URL schemes, network endpoints, email addresses, and path
//! traversal, while persisting every transfer attempt and exact written bytes durably
//! (`flush` + `sync_all`) to a restricted (`0o600`) local JSONL recording file inside
//! the per-test scratch directory.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ken_bundle::publisher::{DeliverySink, SinkDeliveryRequest, SinkWriteOutcome};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Test-only deterministic fault mode for [`PrivateRecordingSink`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PrivateSinkMode {
    /// Write and durably accept all committed bytes.
    AcceptFull,
    /// Durably write `bytes_to_write` prefix bytes and return `PartialTransferInterrupted`.
    InterruptAfterBytes {
        bytes_to_write: usize,
        detail: String,
    },
    /// Durably write `bytes_to_write` prefix bytes and return `TransportFailureUnknownReceipt`.
    FailUnknownReceiptAfterBytes {
        bytes_to_write: usize,
        detail: String,
    },
    /// Durably write `bytes_to_write` prefix bytes, sync to disk, and immediately terminate the
    /// worker OS process with `std::process::exit(exit_code)` BEFORE returning to the worker!
    HardCrashAfterBytes {
        bytes_to_write: usize,
        exit_code: i32,
    },
}

/// Persisted record of one transfer attempt observed by [`PrivateRecordingSink`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedSinkEntry {
    pub worker_pid: u32,
    pub sink_call_index: usize,
    pub intent_id: String,
    pub request_id: String,
    pub destination: String,
    pub worker_attempt_number: u64,
    pub expected_sha256: String,
    pub total_byte_len: usize,
    pub bytes_written: usize,
    pub written_bytes_sha256: String,
    pub written_bytes_hex: String,
    pub outcome_kind: String,
    pub hard_crash_exit_code: Option<i32>,
}

/// Read-only view of all bytes recorded across process restarts in the private recording sink.
#[derive(Debug, Clone, Default)]
pub struct PrivateSinkSnapshot {
    pub entries: Vec<PersistedSinkEntry>,
}

impl PrivateSinkSnapshot {
    pub fn load(log_path: &Path) -> Result<Self, String> {
        if !log_path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(log_path)
            .map_err(|err| format!("read private sink log {}: {err}", log_path.display()))?;
        let mut entries = Vec::new();
        for (line_no, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: PersistedSinkEntry = serde_json::from_str(trimmed).map_err(|err| {
                format!(
                    "parse private sink entry line {} in {}: {err}",
                    line_no + 1,
                    log_path.display()
                )
            })?;
            entries.push(entry);
        }
        Ok(Self { entries })
    }

    pub fn call_count(&self) -> usize {
        self.entries.len()
    }

    pub fn total_bytes_written(&self) -> u64 {
        self.entries.iter().fold(0u64, |acc, e| {
            acc.saturating_add(u64::try_from(e.bytes_written).unwrap_or(u64::MAX))
        })
    }

    pub fn bytes_written_for_request(&self, request_id: &str) -> u64 {
        self.entries
            .iter()
            .filter(|e| e.request_id == request_id)
            .fold(0u64, |acc, e| {
                acc.saturating_add(u64::try_from(e.bytes_written).unwrap_or(u64::MAX))
            })
    }

    pub fn accepted_bytes_for_request(&self, request_id: &str) -> Option<Vec<u8>> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.request_id == request_id && e.outcome_kind == "accepted")
            .and_then(|e| hex::decode(&e.written_bytes_hex).ok())
    }
}

/// Validates that a sink destination identifier cannot point to a real external recipient,
/// network URL, email address, or filesystem path outside the private recording sandbox.
fn validate_private_destination(destination_id: &str) -> Result<(), String> {
    let trimmed = destination_id.trim();
    if trimmed.is_empty() {
        return Err("disallowed empty destination for private recording sink".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    for forbidden_prefix in [
        "http://", "https://", "ftp://", "sftp://", "ssh://", "mailto:", "file://", "tcp://",
        "ws://", "wss://",
    ] {
        if lower.starts_with(forbidden_prefix) {
            return Err(format!(
                "disallowed real recipient endpoint {destination_id:?}: private recording sink cannot access external recipients"
            ));
        }
    }
    if trimmed.contains("://")
        || trimmed.contains('@')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return Err(format!(
            "disallowed destination {destination_id:?}: must be a logical private recording identifier"
        ));
    }
    Ok(())
}

/// Private file-backed recording sink that persists exact written bytes across process exits
/// and refuses any real recipient endpoint.
pub struct PrivateRecordingSink {
    destination_id: String,
    log_path: PathBuf,
    mode: PrivateSinkMode,
}

impl PrivateRecordingSink {
    pub fn open(
        destination_id: impl Into<String>,
        log_path: impl AsRef<Path>,
        mode: PrivateSinkMode,
    ) -> Result<Self, String> {
        let destination_id = destination_id.into();
        validate_private_destination(&destination_id)?;
        let log_path = log_path.as_ref().to_path_buf();
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create private sink parent dir: {err}"))?;
        }
        Ok(Self {
            destination_id,
            log_path,
            mode,
        })
    }

    fn append_entry_synced(&self, entry: &PersistedSinkEntry) {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&self.log_path)
            .expect("open private recording sink log");
        let line = serde_json::to_string(entry).expect("serialize private sink entry");
        file.write_all(line.as_bytes())
            .expect("write private sink entry");
        file.write_all(b"\n").expect("write newline");
        file.flush().expect("flush private sink entry");
        file.sync_all().expect("sync private sink entry");
    }
}

impl DeliverySink for PrivateRecordingSink {
    fn destination_id(&self) -> &str {
        &self.destination_id
    }

    fn write_committed_bytes(&mut self, request: &SinkDeliveryRequest<'_>) -> SinkWriteOutcome {
        let existing_calls =
            PrivateSinkSnapshot::load(&self.log_path).map_or(0, |snap| snap.entries.len());
        let sink_call_index = existing_calls.saturating_add(1);
        let full_len = request.bytes.len();

        let (written_len, outcome_kind, hard_crash_exit_code, outcome) = match &self.mode {
            PrivateSinkMode::AcceptFull => {
                let n = u64::try_from(full_len).unwrap_or(u64::MAX);
                (
                    full_len,
                    "accepted".to_owned(),
                    None,
                    SinkWriteOutcome::Accepted { bytes_written: n },
                )
            }
            PrivateSinkMode::InterruptAfterBytes {
                bytes_to_write,
                detail,
            } => {
                let clipped = (*bytes_to_write).min(full_len);
                let n = u64::try_from(clipped).unwrap_or(u64::MAX);
                (
                    clipped,
                    "partial_transfer_interrupted".to_owned(),
                    None,
                    SinkWriteOutcome::PartialTransferInterrupted {
                        bytes_written: n,
                        detail: detail.clone(),
                    },
                )
            }
            PrivateSinkMode::FailUnknownReceiptAfterBytes {
                bytes_to_write,
                detail,
            } => {
                let clipped = (*bytes_to_write).min(full_len);
                let n = u64::try_from(clipped).unwrap_or(u64::MAX);
                (
                    clipped,
                    "transport_failure_unknown_receipt".to_owned(),
                    None,
                    SinkWriteOutcome::TransportFailureUnknownReceipt {
                        bytes_written: n,
                        detail: detail.clone(),
                    },
                )
            }
            PrivateSinkMode::HardCrashAfterBytes {
                bytes_to_write,
                exit_code,
            } => {
                let clipped = (*bytes_to_write).min(full_len);
                let n = u64::try_from(clipped).unwrap_or(u64::MAX);
                (
                    clipped,
                    "hard_crash_mid_write".to_owned(),
                    Some(*exit_code),
                    SinkWriteOutcome::PartialTransferInterrupted {
                        bytes_written: n,
                        detail: format!("hard crash mid-write exit={exit_code}"),
                    },
                )
            }
        };

        let written_slice = request.bytes.get(..written_len).unwrap_or(&[]);
        let entry = PersistedSinkEntry {
            worker_pid: std::process::id(),
            sink_call_index,
            intent_id: request.intent_id.to_owned(),
            request_id: request.request_id.to_owned(),
            destination: request.destination.to_owned(),
            worker_attempt_number: request.attempt_number,
            expected_sha256: request.final_byte_digest.to_owned(),
            total_byte_len: full_len,
            bytes_written: written_len,
            written_bytes_sha256: hex::encode(Sha256::digest(written_slice)),
            written_bytes_hex: hex::encode(written_slice),
            outcome_kind,
            hard_crash_exit_code,
        };
        self.append_entry_synced(&entry);

        if let Some(code) = hard_crash_exit_code {
            // Simulate abrupt OS process termination mid-write: zero Rust destructors run,
            // finalize_interrupted_transfer never executes, and zero in-memory state survives!
            std::process::exit(code);
        }

        outcome
    }
}

/// Asserts that an existing private recording sink log file is not a symlink and,
/// on Unix platforms, has restricted `0o600` owner-only permissions.
pub fn assert_private_sink_log_permissions(log_path: &Path) {
    let meta = fs::symlink_metadata(log_path).unwrap_or_else(|err| {
        panic!(
            "read symlink metadata for private sink log {}: {err}",
            log_path.display()
        )
    });
    assert!(
        !meta.file_type().is_symlink(),
        "private sink log {} must not be a symlink",
        log_path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "private sink log {} must have 0o600 permissions, observed {mode:#o}",
            log_path.display()
        );
    }
}
