//! Bounded `.ken` binary investigation carrier codec (`RFC 13` §4, `PR04`).
//!
//! # Wire format (`.ken`, wire version 2)
//!
//! All multi-byte integers are unsigned big-endian (network byte order):
//!
//! - `[0..8]`   `magic`: 8 bytes (`b"KENBUND\0"`)
//! - `[8..10]`  `wire_version`: `u16 = 2`
//! - `[10..12]` `flags`: `u16 = 0` (any non-zero bit rejected fail-closed)
//! - `[12..16]` `manifest_len`: `u32` (byte length of canonical JCS UTF-8 manifest)
//! - `[16..20]` `payload_count`: `u32` (number of embedded payloads following)
//! - `[20 .. 20 + manifest_len]`: exact RFC 8785 JCS UTF-8 bytes of `BundleManifestV2`
//! - Repeated `payload_count` times in canonical manifest order of embedded entries:
//!   - `path_len`: `u16`
//!   - `path_bytes`: `[u8; path_len]` (UTF-8 safe relative POSIX path)
//!   - `data_len`: `u64`
//!   - `data_bytes`: `[u8; data_len]` (exact raw entry bytes)
//! - Zero trailing bytes permitted.
//!
//! Every count and byte length is checked against [`BundleLimitsV2`] and remaining
//! input length *before* any allocation.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use ken_canon::MAX_SAFE_INT;

use crate::v2::{
    BundleEntryV2, BundleLimitsV2, BundleV2Error, EntryAvailabilityV2, PortableBundleV2,
    encode_manifest_v2_jcs, parse_manifest_v2_bytes, sha256_hex, validate_safe_path_v2,
    verify_bundle_v2,
};

/// 8-byte magic prefix identifying a `.ken` investigation carrier.
pub const CARRIER_MAGIC: &[u8; 8] = b"KENBUND\0";

/// Wire version tag for v2 `.ken` binary carriers (`RFC 13` §4).
pub const CARRIER_WIRE_VERSION_V2: u16 = 2;

/// Fixed byte length of the `.ken` carrier header.
pub const CARRIER_HEADER_LEN: usize = 20;

/// Minimum wire byte length of one framed embedded payload entry:
/// 2-byte `path_len` + at least 1 byte of non-empty path + 8-byte `data_len`.
const MIN_PAYLOAD_FRAME_BYTES: usize = 11;

/// Peeks the wire version from a `.ken` carrier prefix without allocating.
///
/// # Errors
///
/// Returns [`BundleV2Error::TruncatedCarrier`] if fewer than 10 bytes are available
/// or [`BundleV2Error::InvalidCarrierMagic`] if the magic header does not match.
pub fn inspect_carrier_version(bytes: &[u8]) -> Result<u16, BundleV2Error> {
    let prefix = bytes.get(..10).ok_or(BundleV2Error::TruncatedCarrier {
        context: "carrier header version",
        expected: 10,
        available: bytes.len(),
    })?;
    if prefix.get(..8) != Some(CARRIER_MAGIC.as_slice()) {
        return Err(BundleV2Error::InvalidCarrierMagic);
    }
    read_be_u16(prefix, 8, "wire_version")
}

/// Encodes a verified [`PortableBundleV2`] into canonical `.ken` carrier bytes.
///
/// Re-verifies `bundle` against `limits` and checks the exact output byte budget
/// before allocating the output buffer.
///
/// # Errors
///
/// Returns [`BundleV2Error`] if verification fails or any framing limit is exceeded.
pub fn encode_carrier_v2(
    bundle: &PortableBundleV2,
    limits: BundleLimitsV2,
) -> Result<Vec<u8>, BundleV2Error> {
    verify_bundle_v2(bundle, limits)?;
    let manifest_bytes = encode_manifest_v2_jcs(&bundle.manifest)?;
    if manifest_bytes.len() > limits.max_manifest_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "manifest_bytes",
            limit: limits.max_manifest_bytes,
            actual: manifest_bytes.len(),
        });
    }
    let manifest_len_u32 =
        u32::try_from(manifest_bytes.len()).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "manifest_bytes",
            limit: limits.max_manifest_bytes,
            actual: manifest_bytes.len(),
        })?;
    let payload_count_u32 =
        u32::try_from(bundle.files.len()).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: bundle.files.len(),
        })?;

    let mut total_size = checked_add_limit(
        CARRIER_HEADER_LEN,
        manifest_bytes.len(),
        "carrier_bytes",
        limits.max_carrier_bytes,
    )?;
    for (path, data) in &bundle.files {
        let _ = u16::try_from(path.len()).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "path_bytes",
            limit: limits.max_path_bytes,
            actual: path.len(),
        })?;
        let frame_overhead =
            checked_add_limit(2, path.len(), "carrier_bytes", limits.max_carrier_bytes)?;
        let frame_header =
            checked_add_limit(frame_overhead, 8, "carrier_bytes", limits.max_carrier_bytes)?;
        let frame_total = checked_add_limit(
            frame_header,
            data.len(),
            "carrier_bytes",
            limits.max_carrier_bytes,
        )?;
        total_size = checked_add_limit(
            total_size,
            frame_total,
            "carrier_bytes",
            limits.max_carrier_bytes,
        )?;
    }

    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(CARRIER_MAGIC);
    out.extend_from_slice(&CARRIER_WIRE_VERSION_V2.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&manifest_len_u32.to_be_bytes());
    out.extend_from_slice(&payload_count_u32.to_be_bytes());
    out.extend_from_slice(&manifest_bytes);

    for (path, data) in &bundle.files {
        let path_len_u16 = u16::try_from(path.len()).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "path_bytes",
            limit: limits.max_path_bytes,
            actual: path.len(),
        })?;
        let data_len_u64 = u64::try_from(data.len()).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "entry_bytes",
            limit: limits.max_entry_bytes,
            actual: data.len(),
        })?;
        out.extend_from_slice(&path_len_u16.to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(&data_len_u64.to_be_bytes());
        out.extend_from_slice(data);
    }

    Ok(out)
}

/// Parsed `.ken` binary carrier header fields.
struct CarrierHeader {
    /// Byte length of the canonical JCS manifest payload.
    manifest_len: usize,
    /// Number of embedded entry payloads following the manifest.
    payload_count: usize,
}

/// Decodes and fully verifies a `.ken` v2 carrier from a byte slice under `limits`.
///
/// All header, manifest, entry-count, path, entry-byte, and total-byte bounds are
/// enforced *before* allocating the corresponding structures.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on any framing, bound, ordering, path, role,
/// integrity, external-smuggling, trailing-byte, or cycle violation.
pub fn decode_carrier_v2(
    bytes: &[u8],
    limits: BundleLimitsV2,
) -> Result<PortableBundleV2, BundleV2Error> {
    let header = parse_carrier_header(bytes, limits)?;
    let manifest_end = CARRIER_HEADER_LEN.checked_add(header.manifest_len).ok_or(
        BundleV2Error::TruncatedCarrier {
            context: "manifest payload",
            expected: header.manifest_len,
            available: bytes.len().saturating_sub(CARRIER_HEADER_LEN),
        },
    )?;
    let manifest_slice =
        bytes
            .get(CARRIER_HEADER_LEN..manifest_end)
            .ok_or(BundleV2Error::TruncatedCarrier {
                context: "manifest payload",
                expected: header.manifest_len,
                available: bytes.len().saturating_sub(CARRIER_HEADER_LEN),
            })?;

    let manifest = parse_manifest_v2_bytes(manifest_slice, limits)?;
    let canonical_manifest = encode_manifest_v2_jcs(&manifest)?;
    if manifest_slice != canonical_manifest.as_slice() {
        return Err(BundleV2Error::NonCanonicalManifestBytes);
    }

    let manifest_by_path: BTreeMap<&str, &BundleEntryV2> = manifest
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();
    let files = decode_carrier_payloads(
        bytes,
        manifest_end,
        header.payload_count,
        &manifest_by_path,
        limits,
    )?;

    let bundle = PortableBundleV2 { manifest, files };
    verify_bundle_v2(&bundle, limits)?;
    Ok(bundle)
}

fn parse_carrier_header(
    bytes: &[u8],
    limits: BundleLimitsV2,
) -> Result<CarrierHeader, BundleV2Error> {
    if bytes.len() > limits.max_carrier_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "carrier_bytes",
            limit: limits.max_carrier_bytes,
            actual: bytes.len(),
        });
    }
    if bytes.len() < CARRIER_HEADER_LEN {
        return Err(BundleV2Error::TruncatedCarrier {
            context: "carrier header",
            expected: CARRIER_HEADER_LEN,
            available: bytes.len(),
        });
    }
    if bytes.get(..8) != Some(CARRIER_MAGIC.as_slice()) {
        return Err(BundleV2Error::InvalidCarrierMagic);
    }
    let wire_version = read_be_u16(bytes, 8, "wire_version")?;
    if wire_version != CARRIER_WIRE_VERSION_V2 {
        return Err(BundleV2Error::UnsupportedCarrierVersion {
            found: wire_version,
        });
    }
    let flags = read_be_u16(bytes, 10, "flags")?;
    if flags != 0 {
        return Err(BundleV2Error::UnsupportedCarrierFlags { flags });
    }
    let manifest_len_u32 = read_be_u32(bytes, 12, "manifest_len")?;
    let payload_count_u32 = read_be_u32(bytes, 16, "payload_count")?;

    let manifest_len =
        usize::try_from(manifest_len_u32).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "manifest_bytes",
            limit: limits.max_manifest_bytes,
            actual: usize::MAX,
        })?;
    if manifest_len == 0 {
        return Err(BundleV2Error::MalformedCarrier {
            detail: "manifest_len must not be zero".to_owned(),
        });
    }
    if manifest_len > limits.max_manifest_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "manifest_bytes",
            limit: limits.max_manifest_bytes,
            actual: manifest_len,
        });
    }
    let payload_count =
        usize::try_from(payload_count_u32).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: usize::MAX,
        })?;
    if payload_count > limits.max_entries {
        return Err(BundleV2Error::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: payload_count,
        });
    }
    Ok(CarrierHeader {
        manifest_len,
        payload_count,
    })
}

fn decode_carrier_payloads(
    bytes: &[u8],
    start_offset: usize,
    payload_count: usize,
    manifest_by_path: &BTreeMap<&str, &BundleEntryV2>,
    limits: BundleLimitsV2,
) -> Result<Vec<(String, Vec<u8>)>, BundleV2Error> {
    let expected_embedded_count = manifest_by_path
        .values()
        .filter(|entry| matches!(entry.availability, EntryAvailabilityV2::Embedded))
        .count();
    if payload_count != expected_embedded_count {
        return Err(BundleV2Error::MalformedCarrier {
            detail: format!(
                "carrier payload_count {payload_count} does not match manifest embedded entry count {expected_embedded_count}"
            ),
        });
    }
    let remaining =
        bytes
            .len()
            .checked_sub(start_offset)
            .ok_or(BundleV2Error::TruncatedCarrier {
                context: "carrier payloads",
                expected: 0,
                available: 0,
            })?;
    let min_payload_bytes = payload_count.checked_mul(MIN_PAYLOAD_FRAME_BYTES).ok_or(
        BundleV2Error::TruncatedCarrier {
            context: "carrier payloads",
            expected: usize::MAX,
            available: remaining,
        },
    )?;
    if min_payload_bytes > remaining {
        return Err(BundleV2Error::TruncatedCarrier {
            context: "carrier payloads",
            expected: min_payload_bytes,
            available: remaining,
        });
    }

    let mut offset = start_offset;
    let mut files = Vec::with_capacity(payload_count);
    let mut seen_paths = BTreeSet::new();
    let mut total_payload_bytes: usize = 0;
    let mut prev_order: Option<(&str, &str)> = None;

    for _ in 0..payload_count {
        let (path_str, next_offset) = read_payload_path(bytes, offset, limits.max_path_bytes)?;
        let (data_slice, data_len_u64, after_data) =
            read_payload_data(bytes, next_offset, &mut total_payload_bytes, limits)?;
        offset = after_data;

        if !seen_paths.insert(path_str.to_owned()) {
            return Err(BundleV2Error::DuplicatePath {
                path: path_str.to_owned(),
            });
        }
        let Some(entry) = manifest_by_path.get(path_str) else {
            return Err(BundleV2Error::UnexpectedEntry {
                path: path_str.to_owned(),
            });
        };
        if matches!(entry.availability, EntryAvailabilityV2::External { .. }) {
            return Err(BundleV2Error::ExternalEntryHasPayload {
                path: path_str.to_owned(),
            });
        }
        let order_key = (entry.role.as_str(), entry.path.as_str());
        if let Some(prev) = prev_order
            && order_key <= prev
        {
            return Err(BundleV2Error::NonCanonicalOrder {
                detail: format!(
                    "carrier payload {:?} appears out of canonical order",
                    entry.path
                ),
            });
        }
        prev_order = Some(order_key);

        if data_len_u64 != entry.size_bytes {
            return Err(BundleV2Error::SizeMismatch {
                path: path_str.to_owned(),
                expected: entry.size_bytes,
                actual: data_len_u64,
            });
        }
        let actual_sha = sha256_hex(data_slice);
        if actual_sha != entry.sha256 {
            return Err(BundleV2Error::TamperedContent {
                path: path_str.to_owned(),
                expected: entry.sha256.clone(),
                actual: actual_sha,
            });
        }
        files.push((path_str.to_owned(), data_slice.to_vec()));
    }

    if offset != bytes.len() {
        return Err(BundleV2Error::TrailingCarrierBytes {
            extra_bytes: bytes.len().saturating_sub(offset),
        });
    }
    Ok(files)
}

fn read_payload_path(
    bytes: &[u8],
    offset: usize,
    max_path_bytes: usize,
) -> Result<(&str, usize), BundleV2Error> {
    let path_len = usize::from(read_be_u16(bytes, offset, "entry path_len")?);
    let path_start = offset
        .checked_add(2)
        .ok_or(BundleV2Error::MalformedCarrier {
            detail: "offset overflow reading path_len".to_owned(),
        })?;
    if path_len == 0 {
        return Err(BundleV2Error::UnsafePath {
            path: String::new(),
            reason: "path must not be empty",
        });
    }
    if path_len > max_path_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "path_bytes",
            limit: max_path_bytes,
            actual: path_len,
        });
    }
    let path_end = path_start
        .checked_add(path_len)
        .ok_or(BundleV2Error::MalformedCarrier {
            detail: "offset overflow reading path_bytes".to_owned(),
        })?;
    let path_slice = bytes
        .get(path_start..path_end)
        .ok_or(BundleV2Error::TruncatedCarrier {
            context: "entry path",
            expected: path_len,
            available: bytes.len().saturating_sub(path_start),
        })?;
    let path_str = std::str::from_utf8(path_slice).map_err(|_| BundleV2Error::UnsafePath {
        path: String::from_utf8_lossy(path_slice).into_owned(),
        reason: "entry path is not valid UTF-8",
    })?;
    validate_safe_path_v2(path_str, max_path_bytes)?;
    Ok((path_str, path_end))
}

fn read_payload_data<'a>(
    bytes: &'a [u8],
    offset: usize,
    total_payload_bytes: &mut usize,
    limits: BundleLimitsV2,
) -> Result<(&'a [u8], u64, usize), BundleV2Error> {
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    let data_len_u64 = read_be_u64(bytes, offset, "entry data_len")?;
    let data_start = offset
        .checked_add(8)
        .ok_or(BundleV2Error::MalformedCarrier {
            detail: "offset overflow reading data_len".to_owned(),
        })?;
    if data_len_u64 > max_safe {
        return Err(BundleV2Error::LimitExceeded {
            kind: "entry_bytes",
            limit: limits.max_entry_bytes,
            actual: usize::try_from(data_len_u64).unwrap_or(usize::MAX),
        });
    }
    let data_len = usize::try_from(data_len_u64).map_err(|_| BundleV2Error::LimitExceeded {
        kind: "entry_bytes",
        limit: limits.max_entry_bytes,
        actual: usize::MAX,
    })?;
    if data_len > limits.max_entry_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "entry_bytes",
            limit: limits.max_entry_bytes,
            actual: data_len,
        });
    }
    *total_payload_bytes = checked_add_limit(
        *total_payload_bytes,
        data_len,
        "total_bytes",
        limits.max_total_bytes,
    )?;
    let data_end = data_start
        .checked_add(data_len)
        .ok_or(BundleV2Error::TruncatedCarrier {
            context: "entry payload",
            expected: data_len,
            available: bytes.len().saturating_sub(data_start),
        })?;
    let data_slice = bytes
        .get(data_start..data_end)
        .ok_or(BundleV2Error::TruncatedCarrier {
            context: "entry payload",
            expected: data_len,
            available: bytes.len().saturating_sub(data_start),
        })?;
    Ok((data_slice, data_len_u64, data_end))
}

/// Decodes and verifies a `.ken` v2 carrier from a bounded [`Read`] stream.
///
/// Reads at most `limits.max_carrier_bytes + 1` bytes before failing closed.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on I/O failure, size limit overflow, or decode/verification failure.
pub fn decode_carrier_v2_reader<R: Read>(
    reader: R,
    limits: BundleLimitsV2,
) -> Result<PortableBundleV2, BundleV2Error> {
    let cap = u64::try_from(limits.max_carrier_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| BundleV2Error::Io(e.to_string()))?;
    if buf.len() > limits.max_carrier_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "carrier_bytes",
            limit: limits.max_carrier_bytes,
            actual: buf.len(),
        });
    }
    decode_carrier_v2(&buf, limits)
}

/// Encodes `bundle` as a `.ken` v2 carrier and writes it to `path`.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on verification, limit, or filesystem I/O failure.
pub fn write_carrier_v2_to_path(
    bundle: &PortableBundleV2,
    path: &Path,
    limits: BundleLimitsV2,
) -> Result<(), BundleV2Error> {
    let bytes = encode_carrier_v2(bundle, limits)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    }
    fs::write(path, bytes).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    Ok(())
}

/// Reads and verifies a `.ken` v2 carrier from `path` under `limits`.
///
/// Rejects symlinks at `path` and checks file metadata size before reading.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on symlink rejection, size limit overflow, I/O error,
/// or carrier verification failure.
pub fn read_carrier_v2_from_path(
    path: &Path,
    limits: BundleLimitsV2,
) -> Result<PortableBundleV2, BundleV2Error> {
    let meta = fs::symlink_metadata(path).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(BundleV2Error::CycleDetected {
            detail: format!("carrier path {} must not be a symlink", path.display()),
        });
    }
    let file_len = usize::try_from(meta.len()).map_err(|_| BundleV2Error::LimitExceeded {
        kind: "carrier_bytes",
        limit: limits.max_carrier_bytes,
        actual: usize::MAX,
    })?;
    if file_len > limits.max_carrier_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "carrier_bytes",
            limit: limits.max_carrier_bytes,
            actual: file_len,
        });
    }
    let file = File::open(path).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    decode_carrier_v2_reader(file, limits)
}

fn checked_add_limit(
    lhs: usize,
    rhs: usize,
    kind: &'static str,
    limit: usize,
) -> Result<usize, BundleV2Error> {
    let sum = lhs.checked_add(rhs).ok_or(BundleV2Error::LimitExceeded {
        kind,
        limit,
        actual: usize::MAX,
    })?;
    if sum > limit {
        return Err(BundleV2Error::LimitExceeded {
            kind,
            limit,
            actual: sum,
        });
    }
    Ok(sum)
}

fn read_be_u16(bytes: &[u8], offset: usize, context: &'static str) -> Result<u16, BundleV2Error> {
    let end = offset
        .checked_add(2)
        .ok_or(BundleV2Error::MalformedCarrier {
            detail: format!("offset overflow reading {context}"),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or(BundleV2Error::TruncatedCarrier {
            context,
            expected: 2,
            available: bytes.len().saturating_sub(offset),
        })?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| BundleV2Error::MalformedCarrier {
            detail: format!("failed to decode u16 for {context}"),
        })?;
    Ok(u16::from_be_bytes(arr))
}

fn read_be_u32(bytes: &[u8], offset: usize, context: &'static str) -> Result<u32, BundleV2Error> {
    let end = offset
        .checked_add(4)
        .ok_or(BundleV2Error::MalformedCarrier {
            detail: format!("offset overflow reading {context}"),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or(BundleV2Error::TruncatedCarrier {
            context,
            expected: 4,
            available: bytes.len().saturating_sub(offset),
        })?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| BundleV2Error::MalformedCarrier {
            detail: format!("failed to decode u32 for {context}"),
        })?;
    Ok(u32::from_be_bytes(arr))
}

fn read_be_u64(bytes: &[u8], offset: usize, context: &'static str) -> Result<u64, BundleV2Error> {
    let end = offset
        .checked_add(8)
        .ok_or(BundleV2Error::MalformedCarrier {
            detail: format!("offset overflow reading {context}"),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or(BundleV2Error::TruncatedCarrier {
            context,
            expected: 8,
            available: bytes.len().saturating_sub(offset),
        })?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| BundleV2Error::MalformedCarrier {
            detail: format!("failed to decode u64 for {context}"),
        })?;
    Ok(u64::from_be_bytes(arr))
}
