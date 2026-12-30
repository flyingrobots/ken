//! Safe bounded file I/O (`O_NOFOLLOW | O_NONBLOCK`) and data-only carrier
//! extraction for `.ken` and `.html` carriers (`RFC 13` §4, `PR05`, `T09`).

use std::fs::{self, File, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use ken_bundle::{
    CARRIER_MAGIC, HtmlCarrierProfile, PortableBundleV2, decode_carrier_v2, decode_html_carrier_v2,
};
use sha2::{Digest, Sha256};

use crate::verify::{CarrierEnvelope, CarrierFormat, CarrierKind, VerifyError, VerifyLimits};

/// Platform `O_NOFOLLOW` open flag for symlink-safe file opens on Unix without `libc`.
#[cfg(unix)]
pub(crate) const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0o400_000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        0x2_0000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos"
    )))]
    {
        0
    }
};

/// Platform `O_NONBLOCK` open flag for nonblocking file opens on Unix without `libc`.
#[cfg(unix)]
pub(crate) const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0o4000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        0x0080
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos"
    )))]
    {
        0
    }
};

/// Platform `ELOOP` errno returned when `open(2)` with `O_NOFOLLOW` encounters a symlink.
#[cfg(unix)]
const UNIX_ELOOP: Option<i32> = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(62)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        Some(40)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        )
    )))]
    {
        None
    }
};

/// Reads a regular file from `path` under `O_NOFOLLOW | O_NONBLOCK` and `max_bytes`.
///
/// Rejects symlinks and non-regular files both before opening and on the opened
/// file descriptor to close TOCTOU races, and caps total bytes read before allocation.
///
/// # Errors
///
/// Returns [`VerifyError`] on symlink/non-regular file rejection, limit overrun, or I/O error.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    limit_kind: &'static str,
) -> Result<Vec<u8>, VerifyError> {
    let meta = fs::symlink_metadata(path).map_err(|e| VerifyError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(VerifyError::UnsafeFilePath {
            path: path.display().to_string(),
            reason: "path must not be a symlink",
        });
    }
    if !meta.file_type().is_file() {
        return Err(VerifyError::UnsafeFilePath {
            path: path.display().to_string(),
            reason: "path must be a regular file",
        });
    }
    check_file_len(meta.len(), max_bytes, limit_kind)?;

    let file = open_regular_nofollow(path)?;
    let opened_meta = file
        .metadata()
        .map_err(|e| VerifyError::Io(e.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(VerifyError::UnsafeFilePath {
            path: path.display().to_string(),
            reason: "opened descriptor must be a regular file",
        });
    }
    check_file_len(opened_meta.len(), max_bytes, limit_kind)?;

    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| VerifyError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(VerifyError::LimitExceeded {
            kind: limit_kind,
            limit: max_bytes,
            actual: buf.len(),
        });
    }
    Ok(buf)
}

/// Extracts and byte-verifies either a `.ken` binary v2 carrier or an `.html`
/// (`ken.html-carrier/v1`) carrier strictly as data without executing any scripts or WASM.
///
/// # Errors
///
/// Returns [`VerifyError`] on limit overrun or transport verification failure.
pub fn extract_carrier_bytes(
    bytes: &[u8],
    format: CarrierFormat,
    limits: VerifyLimits,
) -> Result<(PortableBundleV2, CarrierEnvelope, String), VerifyError> {
    let resolved_kind = match format {
        CarrierFormat::Ken => CarrierKind::Ken,
        CarrierFormat::Html => CarrierKind::Html,
        CarrierFormat::Auto => {
            if bytes.get(..CARRIER_MAGIC.len()) == Some(CARRIER_MAGIC.as_slice()) {
                CarrierKind::Ken
            } else {
                CarrierKind::Html
            }
        }
    };

    match resolved_kind {
        CarrierKind::Ken => {
            let bundle = decode_carrier_v2(bytes, limits.bundle)?;
            let carrier_sha256 = hex::encode(Sha256::digest(bytes));
            let envelope = CarrierEnvelope {
                carrier_kind: CarrierKind::Ken,
                shell_digest: None,
                distribution_digest: None,
            };
            Ok((bundle, envelope, carrier_sha256))
        }
        CarrierKind::Html => {
            let effective_limits = crate::verify::effective_html_limits(limits);
            let decoded = decode_html_carrier_v2(bytes, HtmlCarrierProfile::V1, effective_limits)?;
            let envelope = CarrierEnvelope {
                carrier_kind: CarrierKind::Html,
                shell_digest: Some(decoded.extracted.shell_digest),
                distribution_digest: Some(decoded.extracted.distribution_digest),
            };
            Ok((decoded.bundle, envelope, decoded.extracted.carrier_sha256))
        }
    }
}

fn check_file_len(
    raw_len: u64,
    max_bytes: usize,
    limit_kind: &'static str,
) -> Result<(), VerifyError> {
    let len = usize::try_from(raw_len).map_err(|_| VerifyError::LimitExceeded {
        kind: limit_kind,
        limit: max_bytes,
        actual: usize::MAX,
    })?;
    if len > max_bytes {
        return Err(VerifyError::LimitExceeded {
            kind: limit_kind,
            limit: max_bytes,
            actual: len,
        });
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> Result<File, VerifyError> {
    #[cfg(unix)]
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if UNIX_ELOOP.is_some() && e.raw_os_error() == UNIX_ELOOP {
                VerifyError::UnsafeFilePath {
                    path: path.display().to_string(),
                    reason: "path must not be a symlink",
                }
            } else {
                VerifyError::Io(e.to_string())
            }
        })?;
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|e| VerifyError::Io(e.to_string()))?;
    Ok(file)
}
