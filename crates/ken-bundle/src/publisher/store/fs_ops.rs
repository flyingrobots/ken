//! Restricted filesystem primitives, bounded reads, synced atomic writes,
//! and cross-connection exclusive lock files (`RFC 12` §5, `U09`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use super::error::StoreError;
use super::records::StoreLimits;

/// Exclusive writer lock guard backed by atomic `O_CREAT | O_EXCL` on `<root>/store.lock`.
///
/// Works across independent `PublisherStore` handles in the same process and across
/// separate OS processes without `unsafe`. `Drop` performs best-effort lockfile cleanup.
pub(crate) struct StoreLockGuard {
    lock_path: PathBuf,
}

impl StoreLockGuard {
    /// Acquires `<root>/store.lock` exclusively with bounded retries.
    pub(crate) fn acquire(root: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        let lock_path = root.join("store.lock");
        let max_attempts = limits.max_lock_wait_attempts.max(1);
        for attempt in 0..max_attempts {
            match create_restricted_exclusive_file(&lock_path) {
                Ok(mut file) => {
                    let meta = format!("pid={}\n", std::process::id());
                    file.write_all(meta.as_bytes())
                        .map_err(|source| StoreError::Io {
                            operation: "write_lock_metadata",
                            path: lock_path.clone(),
                            source,
                        })?;
                    file.sync_all().map_err(|source| StoreError::Io {
                        operation: "sync_lock_file",
                        path: lock_path.clone(),
                        source,
                    })?;
                    return Ok(Self { lock_path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if attempt.saturating_add(1) < max_attempts && limits.lock_retry_delay_ms > 0 {
                        thread::sleep(Duration::from_millis(limits.lock_retry_delay_ms));
                    }
                }
                Err(source) => {
                    return Err(StoreError::Io {
                        operation: "acquire_store_lock",
                        path: lock_path,
                        source,
                    });
                }
            }
        }
        Err(StoreError::LockAcquisitionTimeout {
            path: lock_path,
            attempts: max_attempts,
        })
    }
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Creates a directory (and missing parents) with `0o700` restricted permissions on Unix.
pub(crate) fn create_restricted_dir(path: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(path).map_err(|source| StoreError::Io {
        operation: "create_restricted_dir",
        path: path.to_path_buf(),
        source,
    })?;
    set_restricted_dir_permissions(path)
}

#[cfg(unix)]
pub(crate) fn set_restricted_dir_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| StoreError::Io {
        operation: "chmod_restricted_dir",
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
pub(crate) fn set_restricted_dir_permissions(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn set_restricted_file_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| StoreError::Io {
        operation: "chmod_restricted_file",
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
pub(crate) fn set_restricted_file_permissions(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(unix)]
fn create_restricted_exclusive_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_restricted_exclusive_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// Verifies on Unix that `path` has no group or world permission bits (`mode & 0o077 == 0`).
#[cfg(unix)]
pub(crate) fn verify_restricted_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path).map_err(|source| StoreError::Io {
        operation: "stat_restricted_path",
        path: path.to_path_buf(),
        source,
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(StoreError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn verify_restricted_permissions(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

/// Reads a file into memory enforcing `max_bytes` both before allocation and during streaming.
pub(crate) fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, StoreError> {
    let file = File::open(path).map_err(|source| StoreError::Io {
        operation: "open_for_read",
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| StoreError::Io {
        operation: "stat_for_read",
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > max_bytes {
        return Err(StoreError::SizeLimitExceeded {
            path: path.to_path_buf(),
            observed_bytes: meta.len(),
            max_bytes,
        });
    }
    let cap_plus_one = max_bytes.saturating_add(1);
    let initial_cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    let mut reader = file.take(cap_plus_one);
    reader
        .read_to_end(&mut buf)
        .map_err(|source| StoreError::Io {
            operation: "read_bounded_file",
            path: path.to_path_buf(),
            source,
        })?;
    let observed = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if observed > max_bytes {
        return Err(StoreError::SizeLimitExceeded {
            path: path.to_path_buf(),
            observed_bytes: observed,
            max_bytes,
        });
    }
    Ok(buf)
}

/// Writes `bytes` to `path` with restricted `0o600` permissions, flushing and `sync_all`.
pub(crate) fn write_file_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|source| StoreError::Io {
        operation: "create_for_write",
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes).map_err(|source| StoreError::Io {
        operation: "write_all",
        path: path.to_path_buf(),
        source,
    })?;
    file.flush().map_err(|source| StoreError::Io {
        operation: "flush",
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| StoreError::Io {
        operation: "sync_all",
        path: path.to_path_buf(),
        source,
    })?;
    set_restricted_file_permissions(path)?;
    Ok(())
}

/// Atomically publishes `bytes` to `dest_path` by writing and syncing `temp_path`,
/// renaming `temp_path -> dest_path`, and syncing the destination directory.
pub(crate) fn write_atomic_file_synced(
    temp_path: &Path,
    dest_path: &Path,
    bytes: &[u8],
) -> Result<(), StoreError> {
    write_file_synced(temp_path, bytes)?;
    fs::rename(temp_path, dest_path).map_err(|source| StoreError::Io {
        operation: "atomic_rename",
        path: dest_path.to_path_buf(),
        source,
    })?;
    if let Some(parent) = dest_path.parent() {
        sync_directory(parent)?;
    }
    Ok(())
}

/// Calls `sync_all` on a directory handle where supported by the OS.
pub(crate) fn sync_directory(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let handle = File::open(dir).map_err(|source| StoreError::Io {
            operation: "open_dir_for_sync",
            path: dir.to_path_buf(),
            source,
        })?;
        handle.sync_all().map_err(|source| StoreError::Io {
            operation: "sync_dir",
            path: dir.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Lists regular file names directly inside `dir` in deterministic sorted order.
pub(crate) fn list_sorted_filenames(dir: &Path) -> Result<Vec<String>, StoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| StoreError::Io {
        operation: "read_dir",
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| StoreError::Io {
            operation: "read_dir_entry",
            path: dir.to_path_buf(),
            source,
        })?;
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}
