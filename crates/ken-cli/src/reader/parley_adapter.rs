//! Concrete read-only local filesystem Parley-vous provider adapter
//! (`RFC 13` §5, `PR08`, `T13`).
//!
//! Strictly implements the single Parley-vous provider scope:
//! - Zero automatic discovery (reads only explicitly configured files).
//! - Zero mutation (read-only bounded `O_NOFOLLOW | O_NONBLOCK` opens).
//! - Verifies the pinned investigation's [`CutManifest`] prefix FIRST before
//!   capturing any newer live cut.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use ken_history::{
    CaptureInput, CutManifest, CutManifestError, ScanError, capture_manifest,
    scan_verified_cut_with_limit, verify_manifest,
};
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, UnixNanos};

use crate::reader::ConnectedReadLimits;
use crate::reader::config::{
    LocalProviderConfig, LocalProviderFileSpec, validate_safe_logical_name,
};
use crate::reader::port::{ParleyLiveSnapshot, ParleySourceError, ParleySourcePort};
use crate::verify::VerifyError;
use crate::verify::io::read_regular_file_bounded;

/// Virtual mount root inside [`MemoryFilesystem`] for bounded live cut inspection.
const VIRTUAL_LIVE_ROOT: &str = "/live";

/// In-memory loaded live source files prepared for prefix verification and capture.
struct LoadedLiveFiles {
    fs_mem: MemoryFilesystem,
    live_files: BTreeMap<String, Vec<u8>>,
    capture_inputs: Vec<CaptureInput>,
}

/// Single read-only local Parley-vous provider adapter (`PR08`, `T13`).
#[derive(Debug, Clone)]
pub struct LocalParleyProviderAdapter {
    root_path: PathBuf,
    namespace: String,
    files: Vec<LocalProviderFileSpec>,
}

impl LocalParleyProviderAdapter {
    /// Builds a read-only local Parley-vous adapter from validated local configuration.
    #[must_use]
    pub fn from_config(config: &LocalProviderConfig) -> Self {
        Self {
            root_path: config.root_path.clone(),
            namespace: config.namespace.clone(),
            files: config.files.clone(),
        }
    }

    fn load_configured_files_into_memory(
        &self,
        pinned_manifest: &CutManifest,
        limits: ConnectedReadLimits,
    ) -> Result<LoadedLiveFiles, ParleySourceError> {
        let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut live_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut capture_inputs = Vec::with_capacity(self.files.len());
        let mut total_bytes: usize = 0;

        for spec in &self.files {
            let is_pinned_file = pinned_manifest
                .entries
                .iter()
                .any(|e| e.logical_name == spec.logical_name);
            let file_path =
                resolve_safe_child_path(&self.root_path, &spec.logical_name, is_pinned_file)?;
            let remaining = limits.max_total_source_bytes.saturating_sub(total_bytes);
            let total_cap_is_tighter = remaining < limits.max_source_file_bytes;
            let (read_limit, limit_kind) = if total_cap_is_tighter {
                (remaining, "total_source_bytes")
            } else {
                (limits.max_source_file_bytes, "source_file_bytes")
            };
            let bytes = read_source_file(&file_path, read_limit, limit_kind, is_pinned_file)
                .map_err(|err| match err {
                    ParleySourceError::LimitExceeded {
                        kind: "total_source_bytes",
                        actual,
                        ..
                    } if total_cap_is_tighter => ParleySourceError::LimitExceeded {
                        kind: "total_source_bytes",
                        limit: limits.max_total_source_bytes,
                        actual: total_bytes.saturating_add(actual),
                    },
                    other => other,
                })?;

            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > limits.max_total_source_bytes {
                return Err(ParleySourceError::LimitExceeded {
                    kind: "total_source_bytes",
                    limit: limits.max_total_source_bytes,
                    actual: total_bytes,
                });
            }

            let virtual_path = format!("{VIRTUAL_LIVE_ROOT}/{}", spec.logical_name);
            if let Some((parent, _)) = virtual_path.rsplit_once('/')
                && !parent.is_empty()
            {
                fs_mem
                    .create_dir_all(parent, Access::Default)
                    .map_err(|e| ParleySourceError::Disconnected {
                        internal_detail: e.to_string(),
                    })?;
            }
            fs_mem
                .create_new(&virtual_path, &bytes, Access::Default)
                .map_err(|e| ParleySourceError::Disconnected {
                    internal_detail: e.to_string(),
                })?;

            capture_inputs.push(CaptureInput {
                logical_name: spec.logical_name.clone(),
                path: virtual_path,
                source: spec.source,
            });
            live_files.insert(spec.logical_name.clone(), bytes);
        }
        Ok(LoadedLiveFiles {
            fs_mem,
            live_files,
            capture_inputs,
        })
    }
}

fn read_source_file(
    file_path: &Path,
    max_file_bytes: usize,
    limit_kind: &'static str,
    is_pinned_file: bool,
) -> Result<Vec<u8>, ParleySourceError> {
    match read_regular_file_bounded(file_path, max_file_bytes, limit_kind) {
        Ok(b) => Ok(b),
        Err(VerifyError::LimitExceeded {
            kind,
            limit,
            actual,
        }) => Err(ParleySourceError::LimitExceeded {
            kind,
            limit,
            actual,
        }),
        Err(VerifyError::UnsafeFilePath { .. }) => Err(ParleySourceError::Diverged {
            code: "UNSAFE_SOURCE_FILE",
            internal_detail: "source entry is symlink or non-regular file".to_owned(),
        }),
        Err(VerifyError::Io(detail)) => {
            if is_pinned_file {
                Err(ParleySourceError::Diverged {
                    code: "MISSING_PINNED_PREFIX",
                    internal_detail: detail,
                })
            } else {
                Err(ParleySourceError::Disconnected {
                    internal_detail: detail,
                })
            }
        }
        Err(other) => Err(ParleySourceError::Disconnected {
            internal_detail: other.to_string(),
        }),
    }
}

impl ParleySourcePort for LocalParleyProviderAdapter {
    fn inspect_against_pinned(
        &self,
        pinned_manifest: &CutManifest,
        limits: ConnectedReadLimits,
    ) -> Result<ParleyLiveSnapshot, ParleySourceError> {
        if self.namespace != pinned_manifest.namespace {
            return Err(ParleySourceError::Diverged {
                code: "NAMESPACE_MISMATCH",
                internal_detail: "configured provider namespace disagreed with pinned cut"
                    .to_owned(),
            });
        }

        check_root_directory(&self.root_path)?;

        // Ensure every file committed in the pinned manifest is included in the configured
        // local file list; never silently drop a pinned file.
        let mut configured_by_name: BTreeMap<&str, &LocalProviderFileSpec> = BTreeMap::new();
        for spec in &self.files {
            validate_safe_logical_name(&spec.logical_name).map_err(|_| {
                ParleySourceError::Diverged {
                    code: "UNSAFE_LOGICAL_PATH",
                    internal_detail: "provider file path rejected".to_owned(),
                }
            })?;
            configured_by_name.insert(spec.logical_name.as_str(), spec);
        }

        for pinned_entry in &pinned_manifest.entries {
            let Some(spec) = configured_by_name.get(pinned_entry.logical_name.as_str()) else {
                return Err(ParleySourceError::Diverged {
                    code: "MISSING_PINNED_PREFIX",
                    internal_detail: "pinned file absent from local provider file list".to_owned(),
                });
            };
            if spec.source != pinned_entry.source {
                return Err(ParleySourceError::Diverged {
                    code: "SOURCE_KIND_MISMATCH",
                    internal_detail:
                        "configured provider file source disagreed with pinned manifest entry"
                            .to_owned(),
                });
            }
        }

        let LoadedLiveFiles {
            fs_mem,
            live_files,
            capture_inputs,
        } = self.load_configured_files_into_memory(pinned_manifest, limits)?;

        // Step 1 (mandatory): Verify the pinned investigation's committed prefix FIRST
        // before capturing or returning any advanced live cut (`RFC 13` §5, `#105`).
        let pinned_prefix_check = verify_manifest(&fs_mem, VIRTUAL_LIVE_ROOT, pinned_manifest)
            .map_err(|e| map_manifest_err(&e))?;
        scan_verified_cut_with_limit(
            &fs_mem,
            VIRTUAL_LIVE_ROOT,
            pinned_manifest,
            limits.max_source_records,
        )
        .map_err(map_scan_err)?;

        // Step 2: Capture and deterministically scan the complete live cut.
        let live_manifest = capture_manifest(&fs_mem, &self.namespace, &capture_inputs)
            .map_err(|e| map_manifest_err(&e))?;
        scan_verified_cut_with_limit(
            &fs_mem,
            VIRTUAL_LIVE_ROOT,
            &live_manifest,
            limits.max_source_records,
        )
        .map_err(map_scan_err)?;

        let appended_bytes_on_pinned_files = pinned_prefix_check
            .entries
            .iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.appended_bytes));

        let pinned_names: BTreeSet<&str> = pinned_manifest
            .entries
            .iter()
            .map(|e| e.logical_name.as_str())
            .collect();
        let new_file_count = live_manifest
            .entries
            .iter()
            .filter(|e| !pinned_names.contains(e.logical_name.as_str()))
            .count();

        Ok(ParleyLiveSnapshot {
            live_manifest,
            pinned_prefix_check,
            live_files,
            appended_bytes_on_pinned_files,
            new_file_count,
        })
    }
}

fn check_root_directory(root_path: &Path) -> Result<(), ParleySourceError> {
    let meta = fs::symlink_metadata(root_path).map_err(|e| ParleySourceError::Disconnected {
        internal_detail: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(ParleySourceError::Diverged {
            code: "UNSAFE_ROOT_SYMLINK",
            internal_detail: "configured provider root must not be a symlink".to_owned(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(ParleySourceError::Disconnected {
            internal_detail: "configured provider root is not a directory".to_owned(),
        });
    }
    Ok(())
}

/// Resolves `logical_name` under `root_path`, verifying that no intermediate
/// directory component inside `root_path` is a symlink.
fn resolve_safe_child_path(
    root_path: &Path,
    logical_name: &str,
    is_pinned_file: bool,
) -> Result<PathBuf, ParleySourceError> {
    let mut cur = root_path.to_path_buf();
    let segments: Vec<&str> = logical_name.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let is_last = idx + 1 == segments.len();
        if !is_last {
            let meta = match fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) => {
                    if is_pinned_file {
                        return Err(ParleySourceError::Diverged {
                            code: "MISSING_PINNED_PREFIX",
                            internal_detail: e.to_string(),
                        });
                    }
                    return Err(ParleySourceError::Disconnected {
                        internal_detail: e.to_string(),
                    });
                }
            };
            if meta.file_type().is_symlink() {
                return Err(ParleySourceError::Diverged {
                    code: "UNSAFE_SOURCE_SYMLINK",
                    internal_detail: "intermediate directory inside source root is a symlink"
                        .to_owned(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(ParleySourceError::Disconnected {
                    internal_detail: "intermediate path inside source root is not a directory"
                        .to_owned(),
                });
            }
        }
    }
    Ok(cur)
}

fn map_manifest_err(err: &CutManifestError) -> ParleySourceError {
    let code = match err {
        CutManifestError::MissingPrefix { .. } => "MISSING_PINNED_PREFIX",
        CutManifestError::TruncatedPrefix { .. } => "TRUNCATED_PINNED_PREFIX",
        CutManifestError::TamperedPrefix { .. } => "TAMPERED_PINNED_PREFIX",
        CutManifestError::LineCountMismatch { .. } => "LINE_COUNT_MISMATCH",
        CutManifestError::UnterminatedPrefix { .. } => "UNTERMINATED_LIVE_FRAGMENT",
        _ => "MANIFEST_VERIFICATION_FAILED",
    };
    ParleySourceError::Diverged {
        code,
        internal_detail: err.to_string(),
    }
}

fn map_scan_err(err: ScanError) -> ParleySourceError {
    match err {
        ScanError::RecordLimitExceeded { observed, max } => ParleySourceError::LimitExceeded {
            kind: "source_records",
            limit: max,
            actual: observed,
        },
        ScanError::ConflictingRecord { .. } => ParleySourceError::Diverged {
            code: "CONFLICTING_LIVE_RECORD",
            internal_detail: "conflicting (run, seq) record in live source".to_owned(),
        },
        ScanError::Manifest(ref m) => map_manifest_err(m),
        other => ParleySourceError::Diverged {
            code: "LIVE_SCAN_FAILED",
            internal_detail: other.to_string(),
        },
    }
}
