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
/// separate OS processes in pure safe Rust 1.88 (`#![forbid(unsafe_code)]`). `Drop`
/// performs best-effort lockfile cleanup on normal exit and unwinds.
///
/// **Stale-lock boundary (`SIGKILL` / power loss):** Because POSIX `O_CREAT | O_EXCL`
/// lock files are not kernel-released upon uncatchable termination (`SIGKILL` or abrupt
/// host power loss), a crashed writer can leave `<root>/store.lock` on disk. Live
/// transactional operations and `PublisherStore::open_and_recover` intentionally never
/// break a lock automatically so mutual exclusion with a live writer is never weakened;
/// operators recovering after confirmed process death must invoke
/// `PublisherStore::break_stale_lock` explicitly.
pub(crate) struct StoreLockGuard {
    lock_path: PathBuf,
}

impl StoreLockGuard {
    /// Acquires `<root>/store.lock` exclusively with bounded retries.
    ///
    /// Fails closed immediately if `<root>/store.lock` is a symbolic link or non-regular file.
    pub(crate) fn acquire(root: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        let lock_path = root.join("store.lock");
        let max_attempts = limits.max_lock_wait_attempts.max(1);
        for attempt in 0..max_attempts {
            match create_restricted_exclusive_file(&lock_path) {
                Ok(mut file) => {
                    // Instantiate the RAII guard immediately so any subsequent write/sync
                    // error cleans up `store.lock` on drop instead of leaking a stale lock.
                    let guard = Self {
                        lock_path: lock_path.clone(),
                    };
                    let meta = format!("pid={}\n", std::process::id());
                    file.write_all(meta.as_bytes())
                        .map_err(|source| StoreError::Io {
                            operation: "write_lock_metadata",
                            path: lock_path.clone(),
                            source,
                        })?;
                    file.sync_all().map_err(|source| StoreError::Io {
                        operation: "sync_lock_file",
                        path: lock_path,
                        source,
                    })?;
                    return Ok(guard);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    match fs::symlink_metadata(&lock_path) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.is_file() {
                                return Err(StoreError::DisallowedFileType {
                                    path: lock_path,
                                    detail: "store.lock must be a regular file, not a symlink or special file"
                                        .to_owned(),
                                });
                            }
                        }
                        Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => {
                            continue;
                        }
                        Err(source) => {
                            return Err(StoreError::Io {
                                operation: "stat_store_lock",
                                path: lock_path,
                                source,
                            });
                        }
                    }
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

/// Removes a regular-file `<root>/store.lock` after an operator confirms no live writer
/// process exists (e.g., following `SIGKILL` or power loss).
///
/// Rejects symlinks or non-regular files rather than unlinking them silently.
pub(crate) fn remove_stale_lock_file(root: &Path) -> Result<bool, StoreError> {
    let lock_path = root.join("store.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(StoreError::DisallowedFileType {
                    path: lock_path,
                    detail: "store.lock must be a regular file, not a symlink or special file"
                        .to_owned(),
                });
            }
            fs::remove_file(&lock_path).map_err(|source| StoreError::Io {
                operation: "remove_stale_lock_file",
                path: lock_path,
                source,
            })?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(StoreError::Io {
            operation: "stat_stale_lock_file",
            path: lock_path,
            source,
        }),
    }
}

/// Creates a directory (and missing parents) with `0o700` restricted permissions on Unix,
/// rejecting symbolic links and non-directory targets.
pub(crate) fn create_restricted_dir(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StoreError::DisallowedFileType {
                    path: path.to_path_buf(),
                    detail: "restricted store directory path must be a real directory, not a symlink or file"
                        .to_owned(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(path).map_err(|source| StoreError::Io {
                operation: "create_restricted_dir",
                path: path.to_path_buf(),
                source,
            })?;
        }
        Err(source) => {
            return Err(StoreError::Io {
                operation: "stat_restricted_dir",
                path: path.to_path_buf(),
                source,
            });
        }
    }
    set_restricted_dir_permissions(path)?;
    verify_restricted_dir_mode(path)
}

#[cfg(unix)]
pub(crate) fn set_restricted_dir_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).map_err(|source| StoreError::Io {
        operation: "stat_restricted_dir",
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StoreError::DisallowedFileType {
            path: path.to_path_buf(),
            detail: "cannot set restricted directory permissions on symlink or non-directory"
                .to_owned(),
        });
    }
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

fn verify_restricted_dir_mode(path: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|source| StoreError::Io {
        operation: "verify_restricted_dir",
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StoreError::DisallowedFileType {
            path: path.to_path_buf(),
            detail: "restricted store directory must be a non-symlink directory".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(StoreError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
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

/// Verifies that `path` is not a symbolic link and (on Unix) has no group or world
/// permission bits (`mode & 0o077 == 0`).
pub(crate) fn verify_restricted_permissions(path: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|source| StoreError::Io {
        operation: "stat_restricted_path",
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::DisallowedFileType {
            path: path.to_path_buf(),
            detail: "symbolic links are disallowed inside the restricted store".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(StoreError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    Ok(())
}

/// Reads a regular, non-symlink, restricted-permission file into memory enforcing
/// `max_bytes` both before allocation and during streaming.
pub(crate) fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, StoreError> {
    let link_meta = fs::symlink_metadata(path).map_err(|source| StoreError::Io {
        operation: "lstat_for_read",
        path: path.to_path_buf(),
        source,
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(StoreError::DisallowedFileType {
            path: path.to_path_buf(),
            detail: "store record or blob must be a regular non-symlink file".to_owned(),
        });
    }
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
    if !meta.is_file() {
        return Err(StoreError::DisallowedFileType {
            path: path.to_path_buf(),
            detail: "opened store file descriptor was not a regular file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(StoreError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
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

/// Writes `bytes` to `path` with restricted `0o600` permissions via `create_new`,
/// rejecting symlinks, flushing, syncing, and enforcing fd-based permissions.
pub(crate) fn write_file_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(StoreError::DisallowedFileType {
                    path: path.to_path_buf(),
                    detail:
                        "cannot overwrite symbolic link or non-regular file in restricted store"
                            .to_owned(),
                });
            }
            fs::remove_file(path).map_err(|source| StoreError::Io {
                operation: "remove_stale_temp_for_write",
                path: path.to_path_buf(),
                source,
            })?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(StoreError::Io {
                operation: "lstat_for_write",
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let mut file = create_restricted_exclusive_file(path).map_err(|source| StoreError::Io {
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| StoreError::Io {
                operation: "fchmod_restricted_file",
                path: path.to_path_buf(),
                source,
            })?;
    }
    file.sync_all().map_err(|source| StoreError::Io {
        operation: "sync_all",
        path: path.to_path_buf(),
        source,
    })?;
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
