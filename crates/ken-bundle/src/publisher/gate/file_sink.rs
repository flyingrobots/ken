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

    fn write_committed_bytes_with_dir_sync<F>(
        &mut self,
        request: &SinkDeliveryRequest<'_>,
        dir_sync: F,
    ) -> SinkWriteOutcome
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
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

        let written = u64::try_from(request.bytes.len()).unwrap_or(u64::MAX);
        match write_and_publish_atomic_with_dir_sync(
            &tmp_path,
            &self.output_path,
            parent,
            request.bytes,
            dir_sync,
        ) {
            Ok(()) => {
                self.bytes_written_total = self.bytes_written_total.saturating_add(written);
                self.delivered_sha256 = Some(actual_sha);
                SinkWriteOutcome::Accepted {
                    bytes_written: written,
                }
            }
            Err(AtomicPublishError::PreLink(detail)) => {
                SinkWriteOutcome::PartialTransferInterrupted {
                    bytes_written: 0,
                    detail,
                }
            }
            Err(AtomicPublishError::PostLinkSync(detail)) => {
                self.bytes_written_total = self.bytes_written_total.saturating_add(written);
                SinkWriteOutcome::TransportFailureUnknownReceipt {
                    bytes_written: written,
                    detail,
                }
            }
        }
    }
}

impl DeliverySink for AtomicFileDeliverySink {
    fn destination_id(&self) -> &str {
        &self.destination_id
    }

    fn write_committed_bytes(&mut self, request: &SinkDeliveryRequest<'_>) -> SinkWriteOutcome {
        self.write_committed_bytes_with_dir_sync(request, sync_output_parent_dir)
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

struct OwnedTempFileGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> OwnedTempFileGuard<'a> {
    const fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OwnedTempFileGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AtomicPublishError {
    PreLink(String),
    PostLinkSync(String),
}

fn sync_output_parent_dir(parent: &Path) -> Result<(), String> {
    sync_directory(parent)
        .map_err(|_| "failed syncing output parent directory after atomic publish".to_owned())
}

fn write_and_publish_atomic_with_dir_sync<F>(
    tmp_path: &Path,
    output_path: &Path,
    parent: &Path,
    bytes: &[u8],
    dir_sync: F,
) -> Result<(), AtomicPublishError>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let file = create_exclusive_temp_file(tmp_path).map_err(AtomicPublishError::PreLink)?;
    let mut temp_guard = OwnedTempFileGuard::new(tmp_path);
    {
        let mut file = file;
        file.write_all(bytes).map_err(|_| {
            AtomicPublishError::PreLink("failed writing staged delivery temp file".to_owned())
        })?;
        file.sync_all().map_err(|_| {
            AtomicPublishError::PreLink("failed syncing staged delivery temp file".to_owned())
        })?;
    }

    // `hard_link` atomically creates `output_path` ONLY if it does not exist, closing
    // TOCTOU overwrite races against symlinks or concurrent pre-existing files.
    fs::hard_link(tmp_path, output_path).map_err(|_| {
        AtomicPublishError::PreLink(
            "refusing to overwrite existing output path during atomic publish".to_owned(),
        )
    })?;
    // Once `hard_link` succeeds, 100% of committed bytes are linked at `output_path`.
    // Temp-file cleanup is best-effort, while parent directory sync failure is surfaced
    // as `PostLinkSync` so callers never mistake an unsynced publish for durable acceptance
    // or a zero-byte pre-link failure.
    let _ = fs::remove_file(tmp_path);
    temp_guard.disarm();
    dir_sync(parent).map_err(AtomicPublishError::PostLinkSync)?;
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

    #[test]
    fn atomic_file_delivery_sink_preserves_preexisting_temp_file_on_collision() {
        let dir = TempDirGuard::new("tmp-collision");
        let output_path = dir.path().join("recipient-report.ken");
        let payload = b"committed-bytes-should-not-delete-foreign-tmp";
        let digest = sha256_hex(payload);
        let sentinel = b"unowned-preexisting-temp-file";

        let start_seq = ATOMIC_SINK_TMP_SEQ.load(Ordering::Relaxed);
        let pid = std::process::id();
        let precreated: Vec<PathBuf> = (start_seq..start_seq + 64)
            .map(|seq| {
                let path = dir.path().join(format!(".ken-pub-{pid}-{seq}.tmp"));
                fs::write(&path, sentinel).expect("seed preexisting temp file");
                path
            })
            .collect();

        let mut sink = AtomicFileDeliverySink::new("dest.unit.file", &output_path);
        let outcome = sink.write_committed_bytes(&SinkDeliveryRequest {
            intent_id: "intent.unit.collision",
            request_id: "req.unit.collision",
            destination: "dest.unit.file",
            attempt_number: 1,
            final_byte_digest: &digest,
            bytes: payload,
        });

        let after_seq = ATOMIC_SINK_TMP_SEQ.load(Ordering::Relaxed);
        assert!(
            after_seq > start_seq && after_seq <= start_seq + 64,
            "expected sink temp sequence to fall within precreated range"
        );
        assert!(matches!(
            outcome,
            SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written: 0,
                ..
            }
        ));
        assert!(!output_path.exists());
        for path in &precreated {
            assert!(
                path.exists(),
                "preexisting unowned temp file {} must not be unlinked on create_new collision",
                path.display()
            );
            assert_eq!(
                fs::read(path).expect("read preexisting temp file"),
                sentinel
            );
        }
    }

    #[test]
    fn write_and_publish_atomic_cleans_up_owned_temp_file_on_hard_link_failure() {
        let dir = TempDirGuard::new("hard-link-cleanup");
        let output_path = dir.path().join("already-present.ken");
        let tmp_path = dir.path().join(".ken-pub-owned.tmp");
        fs::write(&output_path, b"pre-existing-output").expect("seed existing output");

        let mut dir_sync_called = false;
        let err = write_and_publish_atomic_with_dir_sync(
            &tmp_path,
            &output_path,
            dir.path(),
            b"new-payload",
            |_| {
                dir_sync_called = true;
                Ok(())
            },
        )
        .expect_err("hard_link must fail when output_path already exists");
        assert!(matches!(
            err,
            AtomicPublishError::PreLink(ref detail)
            if detail.contains("refusing to overwrite existing output path")
        ));
        assert!(
            !dir_sync_called,
            "parent dir sync must not run when hard_link fails"
        );
        assert!(
            !tmp_path.exists(),
            "exclusively created temp file must be cleaned up when hard_link fails"
        );
        assert_eq!(
            fs::read(&output_path).expect("read untouched output"),
            b"pre-existing-output"
        );
    }

    #[test]
    fn atomic_file_delivery_sink_maps_pre_link_failure_to_zero_byte_partial_interruption() {
        let dir = TempDirGuard::new("pre-link-fail");
        let output_path = dir.path().join("recipient-report.ken");
        let payload = b"committed-payload-blocked-before-link";
        let digest = sha256_hex(payload);

        // Pre-seed the next temp-file sequence range so `create_new` fails pre-link inside
        // `write_and_publish_atomic_with_dir_sync` while target path validation still passes.
        let start_seq = ATOMIC_SINK_TMP_SEQ.load(Ordering::Relaxed);
        let pid = std::process::id();
        for seq in start_seq..start_seq + 64 {
            let path = dir.path().join(format!(".ken-pub-{pid}-{seq}.tmp"));
            fs::write(&path, b"preexisting-tmp").expect("seed preexisting temp file");
        }

        let mut dir_sync_called = false;
        let mut sink = AtomicFileDeliverySink::new("dest.unit.file", &output_path);
        let outcome = sink.write_committed_bytes_with_dir_sync(
            &SinkDeliveryRequest {
                intent_id: "intent.unit.prelink",
                request_id: "req.unit.prelink",
                destination: "dest.unit.file",
                attempt_number: 1,
                final_byte_digest: &digest,
                bytes: payload,
            },
            |_| {
                dir_sync_called = true;
                Err("dir sync must not be reached on pre-link failure".to_owned())
            },
        );

        assert!(matches!(
            outcome,
            SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written: 0,
                ..
            }
        ));
        assert!(!dir_sync_called);
        assert_eq!(sink.write_invocations(), 1);
        assert_eq!(sink.bytes_written_total(), 0);
        assert_eq!(sink.delivered_sha256(), None);
        assert!(!output_path.exists());
    }

    #[test]
    fn atomic_file_delivery_sink_reports_unknown_receipt_when_post_link_dir_sync_fails() {
        let dir = TempDirGuard::new("post-link-dir-sync-fail");
        let output_path = dir.path().join("recipient-report.ken");
        let payload = b"committed-payload-linked-before-dir-sync-failure";
        let digest = sha256_hex(payload);
        let expected_len = u64::try_from(payload.len()).expect("payload len fits u64");

        let mut sink = AtomicFileDeliverySink::new("dest.unit.file", &output_path);
        let outcome = sink.write_committed_bytes_with_dir_sync(
            &SinkDeliveryRequest {
                intent_id: "intent.unit.dirsync",
                request_id: "req.unit.dirsync",
                destination: "dest.unit.file",
                attempt_number: 1,
                final_byte_digest: &digest,
                bytes: payload,
            },
            |_| Err("simulated parent directory sync failure".to_owned()),
        );

        assert_eq!(
            outcome,
            SinkWriteOutcome::TransportFailureUnknownReceipt {
                bytes_written: expected_len,
                detail: "simulated parent directory sync failure".to_owned(),
            }
        );
        assert_eq!(sink.write_invocations(), 1);
        assert_eq!(sink.bytes_written_total(), expected_len);
        assert_eq!(sink.delivered_sha256(), None);
        assert_eq!(
            fs::read(&output_path).expect("linked file remains at output_path"),
            payload
        );
        assert_eq!(
            list_entries(dir.path()),
            vec!["recipient-report.ken".to_owned()]
        );
    }
}
