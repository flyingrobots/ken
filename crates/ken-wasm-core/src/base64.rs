//! Bounded strict RFC 4648 base64 encoder and decoder for WASM carrier payloads.
//!
//! Enforces decoded byte caps *before* allocating the output buffer and rejects
//! whitespace, invalid alphabet bytes, malformed padding, and non-zero trailing
//! pad bits.

#![deny(clippy::arithmetic_side_effects)]

use crate::protocol::{WasmAdapterError, WasmErrorCode};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` into canonical RFC 4648 standard base64 with `=` padding.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    let cap = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(cap);
    for chunk in input.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, usize::from);
        let b2 = chunk.get(2).copied().map_or(0, usize::from);

        out.push(char::from(ALPHABET[b0 >> 2]));
        out.push(char::from(ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]));
        if chunk.len() > 1 {
            out.push(char::from(ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[b2 & 0x3f]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Strictly decodes RFC 4648 standard base64 while enforcing `max_decoded_bytes`
/// prior to allocating the output buffer.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] with [`WasmErrorCode::LimitExceeded`] if the exact
/// decoded size exceeds `max_decoded_bytes`, or [`WasmErrorCode::MalformedCarrier`]
/// on invalid length, characters, padding, or non-zero pad bits.
pub fn decode_base64_bounded(
    input: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, WasmAdapterError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "carrier base64 length must be a multiple of 4",
        ));
    }

    let pad = match (bytes.get(bytes.len().saturating_sub(2)), bytes.last()) {
        (Some(b'='), Some(b'=')) => 2usize,
        (_, Some(b'=')) => 1usize,
        _ => 0usize,
    };
    let groups = bytes.len() / 4;
    let raw_len = groups.checked_mul(3).ok_or_else(|| {
        WasmAdapterError::new(WasmErrorCode::LimitExceeded, "decoded size overflow")
    })?;
    let decoded_len = raw_len.checked_sub(pad).ok_or_else(|| {
        WasmAdapterError::new(WasmErrorCode::MalformedCarrier, "invalid base64 padding")
    })?;
    if decoded_len > max_decoded_bytes {
        return Err(WasmAdapterError::new(
            WasmErrorCode::LimitExceeded,
            format!(
                "decoded carrier size {decoded_len} exceeds max_carrier_bytes {max_decoded_bytes}"
            ),
        ));
    }

    let mut out = Vec::with_capacity(decoded_len);
    let last_group = groups.saturating_sub(1);
    let (chunks, _rem) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        decode_quad(chunk, idx == last_group, &mut out)?;
    }
    Ok(out)
}

fn decode_quad(chunk: &[u8], is_last: bool, out: &mut Vec<u8>) -> Result<(), WasmAdapterError> {
    let c0 = decode_sextet(chunk[0])?;
    let c1 = decode_sextet(chunk[1])?;
    let b2_pad = chunk[2] == b'=';
    let b3_pad = chunk[3] == b'=';

    if (b2_pad || b3_pad) && !is_last {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "base64 padding permitted only in final quartet",
        ));
    }
    if b2_pad && !b3_pad {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "malformed base64 padding sequence",
        ));
    }

    out.push((c0 << 2) | (c1 >> 4));
    match (b2_pad, b3_pad) {
        (true, true) => {
            if (c1 & 0x0f) != 0 {
                return Err(WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    "non-zero canonical base64 pad bits",
                ));
            }
        }
        (false, true) => {
            let c2 = decode_sextet(chunk[2])?;
            if (c2 & 0x03) != 0 {
                return Err(WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    "non-zero canonical base64 pad bits",
                ));
            }
            out.push(((c1 & 0x0f) << 4) | (c2 >> 2));
        }
        (false, false) => {
            let c2 = decode_sextet(chunk[2])?;
            let c3 = decode_sextet(chunk[3])?;
            out.push(((c1 & 0x0f) << 4) | (c2 >> 2));
            out.push(((c2 & 0x03) << 6) | c3);
        }
        (true, false) => {
            return Err(WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                "malformed base64 padding sequence",
            ));
        }
    }
    Ok(())
}

fn decode_sextet(byte: u8) -> Result<u8, WasmAdapterError> {
    match byte {
        b'A'..=b'Z' => Ok(byte.saturating_sub(b'A')),
        b'a'..=b'z' => Ok(byte.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Ok(byte.saturating_sub(b'0').saturating_add(52)),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "invalid base64 character in carrier payload",
        )),
    }
}
