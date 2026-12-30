//! Strict bounded RFC 4648 standard base64 encoder and decoder (`RFC 13` §4, `T06`).
//!
//! Enforces encoded and decoded byte caps *before* allocation, strips only the
//! five WHATWG ASCII whitespace characters (`\t`, `\n`, `\x0c`, `\r`, `' '`),
//! and rejects truncated inputs, illegal padding, and non-zero trailing pad bits.

#![deny(clippy::arithmetic_side_effects)]

use super::HtmlCarrierError;

/// Standard RFC 4648 base64 encoding alphabet.
const ENCODE_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Returns `true` iff `byte` is one of the five WHATWG ASCII whitespace bytes.
#[must_use]
pub(crate) const fn is_whatwg_ascii_whitespace(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

/// Encodes `input` into canonical RFC 4648 standard base64 without whitespace,
/// enforcing `max_encoded_bytes` before allocation.
pub(crate) fn encode_base64_standard(
    input: &[u8],
    max_encoded_bytes: usize,
) -> Result<String, HtmlCarrierError> {
    let encoded_len = encoded_len_checked(input.len(), max_encoded_bytes)?;
    let mut out = String::with_capacity(encoded_len);
    for chunk in input.chunks(3) {
        let b0 = u32::from(*chunk.first().unwrap_or(&0));
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        push_table_char(&mut out, (triple >> 18) & 0x3F)?;
        push_table_char(&mut out, (triple >> 12) & 0x3F)?;
        if chunk.len() > 1 {
            push_table_char(&mut out, (triple >> 6) & 0x3F)?;
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            push_table_char(&mut out, triple & 0x3F)?;
        } else {
            out.push('=');
        }
    }
    Ok(out)
}

/// Decodes strict RFC 4648 standard base64 bytes, checking both `max_encoded_bytes`
/// and exact `max_decoded_bytes` *before* allocating the decoded output buffer.
pub(crate) fn decode_base64_bounded(
    raw: &[u8],
    max_encoded_bytes: usize,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, HtmlCarrierError> {
    if raw.len() > max_encoded_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "encoded_payload_bytes",
            limit: max_encoded_bytes,
            actual: raw.len(),
        });
    }

    let decoded_len = prescan_and_measure_decoded_len(raw, max_decoded_bytes)?;
    let mut out = Vec::with_capacity(decoded_len);
    let mut quartet = [0u8; 4];
    let mut q_len: usize = 0;

    for &byte in raw {
        if is_whatwg_ascii_whitespace(byte) {
            continue;
        }
        if let Some(slot) = quartet.get_mut(q_len) {
            *slot = byte;
        }
        q_len = q_len
            .checked_add(1)
            .ok_or(HtmlCarrierError::InvalidEncoding {
                detail: "quartet index overflow".to_owned(),
            })?;
        if q_len == 4 {
            decode_quartet(quartet, &mut out)?;
            q_len = 0;
        }
    }

    Ok(out)
}

/// Computes `ceil(raw_len / 3) * 4` using checked arithmetic and verifies it fits `max_encoded_bytes`.
fn encoded_len_checked(
    raw_len: usize,
    max_encoded_bytes: usize,
) -> Result<usize, HtmlCarrierError> {
    let groups = raw_len.div_ceil(3);
    let encoded_len = groups
        .checked_mul(4)
        .ok_or(HtmlCarrierError::LimitExceeded {
            kind: "encoded_payload_bytes",
            limit: max_encoded_bytes,
            actual: usize::MAX,
        })?;
    if encoded_len > max_encoded_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "encoded_payload_bytes",
            limit: max_encoded_bytes,
            actual: encoded_len,
        });
    }
    Ok(encoded_len)
}

/// Appends one alphabet character for a 6-bit index without panicking.
fn push_table_char(out: &mut String, idx: u32) -> Result<(), HtmlCarrierError> {
    let idx_usize = usize::try_from(idx).map_err(|_| HtmlCarrierError::InvalidEncoding {
        detail: "base64 table index out of range".to_owned(),
    })?;
    let ch = ENCODE_TABLE
        .get(idx_usize)
        .copied()
        .ok_or(HtmlCarrierError::InvalidEncoding {
            detail: "base64 table lookup out of range".to_owned(),
        })?;
    out.push(char::from(ch));
    Ok(())
}

/// Zero-allocation pass verifying base64 alphabet, padding placement, truncation,
/// and exact decoded byte budget prior to output allocation.
fn prescan_and_measure_decoded_len(
    raw: &[u8],
    max_decoded_bytes: usize,
) -> Result<usize, HtmlCarrierError> {
    let mut non_ws: usize = 0;
    let mut pad_count: usize = 0;

    for &byte in raw {
        if is_whatwg_ascii_whitespace(byte) {
            continue;
        }
        if byte == b'=' {
            pad_count = pad_count
                .checked_add(1)
                .ok_or(HtmlCarrierError::InvalidEncoding {
                    detail: "excessive base64 padding".to_owned(),
                })?;
        } else {
            if pad_count > 0 {
                return Err(HtmlCarrierError::InvalidEncoding {
                    detail: "padding '=' appeared before end of base64 payload".to_owned(),
                });
            }
            let _ = decode_symbol(byte)?;
        }
        non_ws = non_ws
            .checked_add(1)
            .ok_or(HtmlCarrierError::LimitExceeded {
                kind: "encoded_payload_bytes",
                limit: usize::MAX,
                actual: usize::MAX,
            })?;
    }

    if non_ws == 0 {
        return Err(HtmlCarrierError::EmptyPayload);
    }
    if !non_ws.is_multiple_of(4) {
        return Err(HtmlCarrierError::TruncatedEncoding { length: non_ws });
    }
    if pad_count > 2 {
        return Err(HtmlCarrierError::InvalidEncoding {
            detail: format!("invalid base64 padding count {pad_count}"),
        });
    }

    let quartets = non_ws / 4;
    let full_decoded = quartets
        .checked_mul(3)
        .ok_or(HtmlCarrierError::LimitExceeded {
            kind: "decoded_payload_bytes",
            limit: max_decoded_bytes,
            actual: usize::MAX,
        })?;
    let decoded_len =
        full_decoded
            .checked_sub(pad_count)
            .ok_or(HtmlCarrierError::InvalidEncoding {
                detail: "base64 padding exceeded payload length".to_owned(),
            })?;
    if decoded_len > max_decoded_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "decoded_payload_bytes",
            limit: max_decoded_bytes,
            actual: decoded_len,
        });
    }
    Ok(decoded_len)
}

/// Decodes one validated 4-symbol base64 quartet, rejecting non-zero trailing pad bits.
fn decode_quartet(quartet: [u8; 4], out: &mut Vec<u8>) -> Result<(), HtmlCarrierError> {
    let v0 = decode_symbol(quartet[0])?;
    let v1 = decode_symbol(quartet[1])?;
    match (quartet[2], quartet[3]) {
        (b'=', b'=') => {
            if (v1 & 0x0F) != 0 {
                return Err(HtmlCarrierError::InvalidEncoding {
                    detail: "non-zero trailing bits before '==' padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        (c2, b'=') => {
            let v2 = decode_symbol(c2)?;
            if (v2 & 0x03) != 0 {
                return Err(HtmlCarrierError::InvalidEncoding {
                    detail: "non-zero trailing bits before '=' padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        (c2, c3) => {
            let v2 = decode_symbol(c2)?;
            let v3 = decode_symbol(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Ok(())
}

/// Maps one RFC 4648 standard base64 digit byte to its 6-bit value.
fn decode_symbol(byte: u8) -> Result<u8, HtmlCarrierError> {
    match byte {
        b'A'..=b'Z' => byte.checked_sub(b'A').ok_or_else(invalid_symbol_err),
        b'a'..=b'z' => byte
            .checked_sub(b'a')
            .and_then(|v| v.checked_add(26))
            .ok_or_else(invalid_symbol_err),
        b'0'..=b'9' => byte
            .checked_sub(b'0')
            .and_then(|v| v.checked_add(52))
            .ok_or_else(invalid_symbol_err),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(HtmlCarrierError::InvalidEncoding {
            detail: format!("invalid base64 byte 0x{other:02x}"),
        }),
    }
}

/// Helper producing a generic invalid-symbol error for unreachable arithmetic fallbacks.
fn invalid_symbol_err() -> HtmlCarrierError {
    HtmlCarrierError::InvalidEncoding {
        detail: "invalid base64 digit".to_owned(),
    }
}
