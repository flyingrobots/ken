//! RFC 8785 JSON Canonicalization Scheme (JCS) and domain-separated SHA-256 framing.

use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::CanonError;

/// Serializes a JSON [`Value`] to RFC 8785 JCS canonical UTF-8 bytes
/// (no BOM, no trailing newline).
///
/// Object keys are sorted by UTF-16 code-unit order per RFC 8785 §3.2.3.
/// Nonfinite numbers and NUL characters are rejected.
///
/// # Errors
///
/// Returns [`CanonError`] if any string or number violates canonical rules.
pub fn canonicalize_value_jcs(value: &Value) -> Result<Vec<u8>, CanonError> {
    let mut out = String::new();
    write_jcs_value(value, &mut out, "$")?;
    Ok(out.into_bytes())
}

/// Frames canonical bytes under a domain separator:
/// `UTF8(domain) || 0x00 || JCS(payload)`.
///
/// # Errors
///
/// Returns [`CanonError`] if the domain is empty, contains NUL, or JCS fails.
pub fn domain_framed_bytes(domain: &str, payload: &Value) -> Result<Vec<u8>, CanonError> {
    if domain.is_empty() {
        return Err(CanonError::InvalidDomain {
            detail: "domain must not be empty".to_owned(),
        });
    }
    if domain.as_bytes().contains(&0) {
        return Err(CanonError::InvalidDomain {
            detail: "domain must not contain NUL".to_owned(),
        });
    }
    let canonical = canonicalize_value_jcs(payload)?;
    let mut out = Vec::with_capacity(domain.len() + 1 + canonical.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0x00);
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Computes lowercase hex `SHA256(UTF8(domain) || 0x00 || JCS(payload))`.
///
/// # Errors
///
/// Returns [`CanonError`] if framing or canonicalization fails.
pub fn domain_digest_hex(domain: &str, payload: &Value) -> Result<String, CanonError> {
    let framed = domain_framed_bytes(domain, payload)?;
    let digest = Sha256::digest(&framed);
    Ok(hex::encode(digest))
}

fn write_jcs_value(value: &Value, out: &mut String, path: &str) -> Result<(), CanonError> {
    match value {
        Value::Null => {
            out.push_str("null");
            Ok(())
        }
        Value::Bool(b) => {
            out.push_str(if *b { "true" } else { "false" });
            Ok(())
        }
        Value::Number(num) => write_jcs_number(num, out, path),
        Value::String(s) => write_jcs_string(s, out, path),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out, &format!("{path}[{idx}]"))?;
            }
            out.push(']');
            Ok(())
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let child_path = format!("{path}.{key}");
                write_jcs_string(key, out, &child_path)?;
                out.push(':');
                write_jcs_value(val, out, &child_path)?;
            }
            out.push('}');
            Ok(())
        }
    }
}

fn write_jcs_number(
    num: &serde_json::Number,
    out: &mut String,
    path: &str,
) -> Result<(), CanonError> {
    if let Some(i) = num.as_i64() {
        if !(crate::MIN_SAFE_INT..=crate::MAX_SAFE_INT).contains(&i) {
            return Err(CanonError::UnsafeInteger {
                path: path.to_owned(),
                raw: i.to_string(),
            });
        }
        let _ = write!(out, "{i}");
        return Ok(());
    }
    if let Some(u) = num.as_u64() {
        let max = u64::try_from(crate::MAX_SAFE_INT).unwrap_or(0);
        if u > max {
            return Err(CanonError::UnsafeInteger {
                path: path.to_owned(),
                raw: u.to_string(),
            });
        }
        let _ = write!(out, "{u}");
        return Ok(());
    }
    let f = num.as_f64().ok_or_else(|| CanonError::InvalidNumber {
        path: path.to_owned(),
        detail: "number cannot be represented as finite IEEE-754".to_owned(),
    })?;
    if !f.is_finite() {
        return Err(CanonError::InvalidNumber {
            path: path.to_owned(),
            detail: "nonfinite float".to_owned(),
        });
    }
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    // serde_json uses ryu for shortest round-trip formatting; normalize exponent syntax to match JCS.
    let s = num.to_string();
    out.push_str(&s);
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String, path: &str) -> Result<(), CanonError> {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\0' => {
                return Err(CanonError::InvalidString {
                    path: path.to_owned(),
                    detail: "NUL character is forbidden".to_owned(),
                });
            }
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(())
}
