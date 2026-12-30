//! Atomic recipient file delivery sink and per-interface sink trace recorder
//! (`RFC 12` §5–§6, `DC08`, `U13`).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::v2::sha256_hex;

use super::super::delivery::{DeliverySink, SinkDeliveryRequest, SinkWriteOutcome};
use super::super::store::fs_ops::sync_directory;
use super::config::AdapterInterface;

static ATOMIC_SINK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Per-interface sink trace capturing every handoff attempt across an adapter boundary (`U13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceSinkTrace {
    /// Adapter interface that drove this sink.
    pub interface: AdapterInterface,
    /// Bound destination identifier advertised by the sink.
    pub destination_id: String,
    /// Total sink write invocations observed.
    pub call_count: usize,
    /// Total cumulative bytes written across all sink invocations.
    pub total_bytes_written: u64,
    /// SHA-256 hex digests of payloads observed on each write invocation.
    pub attempt_digests: Vec<String>,
    /// Byte lengths of accepted deliveries.
    pub accepted_byte_lengths: Vec<usize>,
    /// SHA-256 hex digests of accepted deliveries.
    pub accepted_sha256s: Vec<String>,
    /// Committed delivery intent identifiers observed on accepted deliveries.
    pub accepted_intent_ids: Vec<String>,
    /// Whether a watched recipient output path existed immediately before the first sink write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_file_existed_before_write: Option<bool>,
}

/// Wrapper around any [`DeliverySink`] recording a deterministic [`InterfaceSinkTrace`].
#[derive(Debug, Clone)]
pub struct TracingDeliverySink<S> {
    inner: S,
    watched_path: Option<PathBuf>,
    trace: InterfaceSinkTrace,
}

impl<S: DeliverySink> TracingDeliverySink<S> {
    /// Wraps `inner` with per-interface sink tracing.
    #[must_use]
    pub fn new(interface: AdapterInterface, inner: S) -> Self {
        let destination_id = inner.destination_id().to_owned();
        Self {
            inner,
            watched_path: None,
            trace: InterfaceSinkTrace {
                interface,
                destination_id,
                call_count: 0,
                total_bytes_written: 0,
                attempt_digests: Vec::new(),
                accepted_byte_lengths: Vec::new(),
                accepted_sha256s: Vec::new(),
                accepted_intent_ids: Vec::new(),
                recipient_file_existed_before_write: None,
            },
        }
    }

    /// Wraps `inner` and records whether `watched_path` existed before the first sink write.
    #[must_use]
    pub fn with_watched_path(
        interface: AdapterInterface,
        inner: S,
        watched_path: impl Into<PathBuf>,
    ) -> Self {
        let mut s = Self::new(interface, inner);
        s.watched_path = Some(watched_path.into());
        s
    }

    /// Borrows the accumulated per-interface sink trace.
    #[must_use]
    pub const fn trace(&self) -> &InterfaceSinkTrace {
        &self.trace
    }

    /// Borrows the wrapped sink.
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// Consumes the tracer and returns the wrapped sink.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: DeliverySink> DeliverySink for TracingDeliverySink<S> {
    fn destination_id(&self) -> &str {
        self.inner.destination_id()
    }

    fn write_committed_bytes(&mut self, request: &SinkDeliveryRequest<'_>) -> SinkWriteOutcome {
        if self.trace.recipient_file_existed_before_write.is_none()
            && let Some(watched) = &self.watched_path
        {
            self.trace.recipient_file_existed_before_write =
                Some(fs::symlink_metadata(watched).is_ok());
        }
        self.trace.call_count = self.trace.call_count.saturating_add(1);
        self.trace
            .attempt_digests
            .push(request.final_byte_digest.to_owned());

        let outcome = self.inner.write_committed_bytes(request);
        match &outcome {
            SinkWriteOutcome::Accepted { bytes_written } => {
                self.trace.total_bytes_written = self
                    .trace
                    .total_bytes_written
                    .saturating_add(*bytes_written);
                self.trace.accepted_byte_lengths.push(request.bytes.len());
                self.trace
                    .accepted_sha256s
                    .push(request.final_byte_digest.to_owned());
                self.trace
                    .accepted_intent_ids
                    .push(request.intent_id.to_owned());
            }
            SinkWriteOutcome::PartialTransferInterrupted { bytes_written, .. }
            | SinkWriteOutcome::TransportFailureUnknownReceipt { bytes_written, .. } => {
                self.trace.total_bytes_written = self
                    .trace
                    .total_bytes_written
                    .saturating_add(*bytes_written);
            }
        }
        outcome
    }
}

/// Safe atomic filesystem delivery sink creating zero recipient-visible files until
/// [`DeliverySink::write_committed_bytes`] is invoked after durable commit and live
/// pre-handoff reauthorization (`RFC 12` §5–§6, `DC08`, `U13`).
///
/// Enforces:
/// - Zero filesystem writes or temp files before commit + live reauthorization.
/// - Refuses to overwrite any existing file, symlink, FIFO, or directory at `output_path`.
/// - Uses opaque temp filenames (never embedding request IDs, destinations, or markers).
/// - Verifies `sha256(request.bytes) == request.final_byte_digest` before writing.
#[derive(Debug, Clone)]
pub struct AtomicFileDeliverySink {
    destination_id: String,
    output_path: PathBuf,
    write_invocations: usize,
    bytes_written_total: u64,
    delivered_sha256: Option<String>,
}

impl AtomicFileDeliverySink {
    /// Creates an atomic file delivery sink targeting `output_path` without touching the filesystem.
    #[must_use]
    pub fn new(destination_id: impl Into<String>, output_path: impl Into<PathBuf>) -> Self {
        Self {
            destination_id: destination_id.into(),
            output_path: output_path.into(),
            write_invocations: 0,
            bytes_written_total: 0,
            delivered_sha256: None,
        }
    }

    /// Target recipient output path.
    #[must_use]
    pub fn output_path(&self) -> &Path {
        &self.output_path
    }

    /// Number of sink write attempts received.
    #[must_use]
    pub const fn write_invocations(&self) -> usize {
        self.write_invocations
    }

    /// Cumulative committed bytes written to disk.
    #[must_use]
    pub const fn bytes_written_total(&self) -> u64 {
        self.bytes_written_total
    }

    /// SHA-256 hex digest of the delivered recipient file, if completed.
    #[must_use]
    pub fn delivered_sha256(&self) -> Option<&str> {
        self.delivered_sha256.as_deref()
    }
}

impl DeliverySink for AtomicFileDeliverySink {
    fn destination_id(&self) -> &str {
        &self.destination_id
    }

    fn write_committed_bytes(&mut self, request: &SinkDeliveryRequest<'_>) -> SinkWriteOutcome {
        self.write_invocations = self.write_invocations.saturating_add(1);

        let actual_sha = sha256_hex(request.bytes);
        if actual_sha != request.final_byte_digest {
            return SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written: 0,
                detail: "committed payload digest mismatch before file sink write".to_owned(),
            };
        }

        if let Err(detail) = validate_target_path_available(&self.output_path) {
            return SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written: 0,
                detail,
            };
        }

        let parent = match self.output_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let seq = ATOMIC_SINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".ken-pub-{}-{seq}.tmp", std::process::id()));

        if let Err(detail) =
            write_and_publish_atomic(&tmp_path, &self.output_path, parent, request.bytes)
        {
            let _ = fs::remove_file(&tmp_path);
            return SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written: 0,
                detail,
            };
        }

        let written = u64::try_from(request.bytes.len()).unwrap_or(u64::MAX);
        self.bytes_written_total = self.bytes_written_total.saturating_add(written);
        self.delivered_sha256 = Some(actual_sha);
        SinkWriteOutcome::Accepted {
            bytes_written: written,
        }
    }
}

fn validate_target_path_available(output_path: &Path) -> Result<(), String> {
    if output_path.as_os_str().is_empty() {
        return Err("output path must not be empty".to_owned());
    }
    match fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err("refusing to write to symbolic link target".to_owned())
            } else {
                Err("refusing to overwrite existing output path".to_owned())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let parent = match output_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let parent_meta = fs::metadata(parent)
                .map_err(|_| "output parent directory is unavailable".to_owned())?;
            if !parent_meta.is_dir() {
                return Err("output parent path is not a directory".to_owned());
            }
            Ok(())
        }
        Err(_) => Err("unable to inspect output path safely".to_owned()),
    }
}

fn write_and_publish_atomic(
    tmp_path: &Path,
    output_path: &Path,
    parent: &Path,
    bytes: &[u8],
) -> Result<(), String> {
    let mut file = create_exclusive_temp_file(tmp_path)?;
    file.write_all(bytes)
        .map_err(|_| "failed writing staged delivery temp file".to_owned())?;
    file.sync_all()
        .map_err(|_| "failed syncing staged delivery temp file".to_owned())?;
    drop(file);

    // `hard_link` atomically creates `output_path` ONLY if it does not exist, closing
    // TOCTOU overwrite races against symlinks or concurrent pre-existing files.
    fs::hard_link(tmp_path, output_path).map_err(|_| {
        "refusing to overwrite existing output path during atomic publish".to_owned()
    })?;
    // Once `hard_link` succeeds, 100% of committed bytes are durably published at `output_path`;
    // temp-file cleanup and parent directory sync are best-effort so a completed publish is
    // never misreported as a zero-byte partial failure.
    let _ = fs::remove_file(tmp_path);
    let _ = sync_directory(parent);
    Ok(())
}

#[cfg(unix)]
fn create_exclusive_temp_file(path: &Path) -> Result<File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "failed creating exclusive delivery temp file".to_owned())
}

#[cfg(not(unix))]
fn create_exclusive_temp_file(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "failed creating exclusive delivery temp file".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ken-file-sink-{label}-{}-{seq}",
                std::process::id()
            ));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if self.path.exists() {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    fn list_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read temp dir")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn atomic_file_delivery_sink_publishes_committed_bytes_cleanly() {
        let dir = TempDirGuard::new("publish");
        let output_path = dir.path().join("recipient-report.ken");
        let payload = b"committed-immutable-payload-bytes";
        let digest = sha256_hex(payload);

        let mut sink = AtomicFileDeliverySink::new("dest.unit.file", &output_path);
        assert!(!output_path.exists());
        assert_eq!(list_entries(dir.path()), Vec::<String>::new());

        let outcome = sink.write_committed_bytes(&SinkDeliveryRequest {
            intent_id: "intent.unit.1",
            request_id: "req.unit.1",
            destination: "dest.unit.file",
            attempt_number: 1,
            final_byte_digest: &digest,
            bytes: payload,
        });

        let expected_len = u64::try_from(payload.len()).expect("payload len fits u64");
        assert_eq!(
            outcome,
            SinkWriteOutcome::Accepted {
                bytes_written: expected_len,
            }
        );
        assert_eq!(sink.write_invocations(), 1);
        assert_eq!(sink.bytes_written_total(), expected_len);
        assert_eq!(sink.delivered_sha256(), Some(digest.as_str()));
        assert_eq!(
            fs::read(&output_path).expect("read published file"),
            payload
        );
        assert_eq!(
            list_entries(dir.path()),
            vec!["recipient-report.ken".to_owned()]
        );
    }

    #[test]
    fn atomic_file_delivery_sink_refuses_digest_mismatch_and_existing_target() {
        let dir = TempDirGuard::new("refuse");
        let output_path = dir.path().join("existing.ken");
        let payload = b"committed-bytes";
        let digest = sha256_hex(payload);

        let mut sink = AtomicFileDeliverySink::new("dest.unit.file", &output_path);

        // Digest mismatch writes zero files.
        let mismatch = sink.write_committed_bytes(&SinkDeliveryRequest {
            intent_id: "intent.unit.2",
            request_id: "req.unit.2",
            destination: "dest.unit.file",
            attempt_number: 1,
            final_byte_digest: &"0".repeat(64),
            bytes: payload,
        });
        assert!(matches!(
            mismatch,
            SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written: 0,
                ..
            }
        ));
        assert_eq!(list_entries(dir.path()), Vec::<String>::new());

        // Pre-existing target file is never overwritten and leaves no temp files behind.
        fs::write(&output_path, b"pre-existing-content").expect("seed existing file");
        let overwrite = sink.write_committed_bytes(&SinkDeliveryRequest {
            intent_id: "intent.unit.3",
            request_id: "req.unit.3",
            destination: "dest.unit.file",
            attempt_number: 1,
            final_byte_digest: &digest,
            bytes: payload,
        });
        assert!(matches!(
            overwrite,
            SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written: 0,
                ..
            }
        ));
        assert_eq!(
            fs::read(&output_path).expect("read untouched file"),
            b"pre-existing-content"
        );
        assert_eq!(list_entries(dir.path()), vec!["existing.ken".to_owned()]);
    }
}
