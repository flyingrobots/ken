//! Strict JSON wire decoder rejecting duplicate keys, invalid UTF-8, NULs,
//! lone surrogates, excessive nesting, and unsafe untagged integers.

use std::collections::BTreeSet;

use serde_json::{Map, Number, Value};

use crate::CanonError;

/// Maximum safe IEEE-754 binary64 integer (`2^53 - 1`).
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
/// Minimum safe IEEE-754 binary64 integer (`-(2^53 - 1)`).
pub const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;
/// Maximum allowed JSON container nesting depth.
const MAX_DEPTH: usize = 64;

/// Decodes strict JSON UTF-8 bytes into a [`Value`].
///
/// Rejects:
/// - invalid UTF-8 bytes
/// - duplicate object keys
/// - trailing non-whitespace bytes
/// - NUL (`\u0000`) and unpaired UTF-16 surrogates in strings
/// - untagged integers outside `[MIN_SAFE_INT, MAX_SAFE_INT]`
/// - nesting deeper than 64 levels
///
/// # Errors
///
/// Returns [`CanonError`] on any lexical or structural violation.
pub fn decode_strict_json(bytes: &[u8]) -> Result<Value, CanonError> {
    let text = std::str::from_utf8(bytes).map_err(|err| CanonError::InvalidUtf8 {
        detail: err.to_string(),
    })?;
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value("$", 0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CanonError::InvalidJson {
            path: "$".to_owned(),
            detail: format!("trailing byte at offset {}", parser.pos),
        });
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self, path: &str) -> Result<u8, CanonError> {
        let byte = self.peek().ok_or_else(|| CanonError::InvalidJson {
            path: path.to_owned(),
            detail: "unexpected end of input".to_owned(),
        })?;
        self.pos += 1;
        Ok(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, path: &str, depth: usize) -> Result<Value, CanonError> {
        if depth > MAX_DEPTH {
            return Err(CanonError::InvalidJson {
                path: path.to_owned(),
                detail: format!("nesting depth exceeds {MAX_DEPTH}"),
            });
        }
        match self.peek() {
            Some(b'{') => self.parse_object(path, depth),
            Some(b'[') => self.parse_array(path, depth),
            Some(b'"') => self.parse_string(path).map(Value::String),
            Some(b't') => self.parse_literal(b"true", Value::Bool(true), path),
            Some(b'f') => self.parse_literal(b"false", Value::Bool(false), path),
            Some(b'n') => self.parse_literal(b"null", Value::Null, path),
            Some(b'-' | b'0'..=b'9') => self.parse_number(path),
            Some(b) => Err(CanonError::InvalidJson {
                path: path.to_owned(),
                detail: format!("unexpected byte 0x{b:02x}"),
            }),
            None => Err(CanonError::InvalidJson {
                path: path.to_owned(),
                detail: "unexpected end of input".to_owned(),
            }),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        val: Value,
        path: &str,
    ) -> Result<Value, CanonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(CanonError::InvalidJson {
                path: path.to_owned(),
                detail: "invalid literal token".to_owned(),
            })
        }
    }

    fn parse_object(&mut self, path: &str, depth: usize) -> Result<Value, CanonError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = Map::new();
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CanonError::InvalidJson {
                    path: path.to_owned(),
                    detail: "expected object key string".to_owned(),
                });
            }
            let key = self.parse_string(path)?;
            if !seen.insert(key.clone()) {
                return Err(CanonError::DuplicateKey {
                    path: path.to_owned(),
                    key,
                });
            }
            self.skip_ws();
            if self.next_byte(path)? != b':' {
                return Err(CanonError::InvalidJson {
                    path: path.to_owned(),
                    detail: "expected ':' after object key".to_owned(),
                });
            }
            self.skip_ws();
            let child_path = format!("{path}.{key}");
            let value = self.parse_value(&child_path, depth + 1)?;
            map.insert(key, value);
            self.skip_ws();
            match self.next_byte(path)? {
                b',' => {}
                b'}' => return Ok(Value::Object(map)),
                other => {
                    return Err(CanonError::InvalidJson {
                        path: path.to_owned(),
                        detail: format!("expected ',' or '}}', found 0x{other:02x}"),
                    });
                }
            }
        }
    }

    fn parse_array(&mut self, path: &str, depth: usize) -> Result<Value, CanonError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        let mut idx = 0usize;
        loop {
            self.skip_ws();
            let child_path = format!("{path}[{idx}]");
            items.push(self.parse_value(&child_path, depth + 1)?);
            idx += 1;
            self.skip_ws();
            match self.next_byte(path)? {
                b',' => {}
                b']' => return Ok(Value::Array(items)),
                other => {
                    return Err(CanonError::InvalidJson {
                        path: path.to_owned(),
                        detail: format!("expected ',' or ']', found 0x{other:02x}"),
                    });
                }
            }
        }
    }

    fn parse_string(&mut self, path: &str) -> Result<String, CanonError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        loop {
            let byte = self.next_byte(path)?;
            match byte {
                b'"' => return Ok(out),
                0x00 => {
                    return Err(CanonError::InvalidString {
                        path: path.to_owned(),
                        detail: "NUL byte is forbidden".to_owned(),
                    });
                }
                0x01..=0x1F => {
                    return Err(CanonError::InvalidString {
                        path: path.to_owned(),
                        detail: format!("unescaped control character 0x{byte:02x}"),
                    });
                }
                b'\\' => {
                    let esc = self.next_byte(path)?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4(path)?;
                            if code == 0 {
                                return Err(CanonError::InvalidString {
                                    path: path.to_owned(),
                                    detail: "NUL escape \\u0000 is forbidden".to_owned(),
                                });
                            }
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be immediately followed by low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(CanonError::InvalidString {
                                        path: path.to_owned(),
                                        detail: "unpaired high surrogate".to_owned(),
                                    });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4(path)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(CanonError::InvalidString {
                                        path: path.to_owned(),
                                        detail: "invalid low surrogate".to_owned(),
                                    });
                                }
                                let scalar = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    CanonError::InvalidString {
                                        path: path.to_owned(),
                                        detail: "invalid surrogate pair".to_owned(),
                                    }
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(CanonError::InvalidString {
                                    path: path.to_owned(),
                                    detail: "unpaired low surrogate".to_owned(),
                                });
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    CanonError::InvalidString {
                                        path: path.to_owned(),
                                        detail: "invalid Unicode scalar".to_owned(),
                                    }
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(CanonError::InvalidJson {
                                path: path.to_owned(),
                                detail: format!("invalid escape \\{}", char::from(other)),
                            });
                        }
                    }
                }
                0x20..=0x7F => out.push(char::from(byte)),
                _ => {
                    // Valid UTF-8 multibyte sequence guaranteed by initial check.
                    let start = self.pos - 1;
                    let ch = std::str::from_utf8(&self.bytes[start..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| CanonError::InvalidUtf8 {
                            detail: "invalid multibyte sequence".to_owned(),
                        })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }

    fn parse_hex4(&mut self, path: &str) -> Result<u16, CanonError> {
        let slice =
            self.bytes
                .get(self.pos..self.pos + 4)
                .ok_or_else(|| CanonError::InvalidJson {
                    path: path.to_owned(),
                    detail: "truncated \\u escape".to_owned(),
                })?;
        let text = std::str::from_utf8(slice).map_err(|_| CanonError::InvalidJson {
            path: path.to_owned(),
            detail: "invalid \\u escape bytes".to_owned(),
        })?;
        let val = u16::from_str_radix(text, 16).map_err(|_| CanonError::InvalidJson {
            path: path.to_owned(),
            detail: format!("invalid hex escape \\u{text}"),
        })?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self, path: &str) -> Result<Value, CanonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CanonError::InvalidNumber {
                    path: path.to_owned(),
                    detail: "missing integer digits".to_owned(),
                });
            }
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(CanonError::InvalidNumber {
                    path: path.to_owned(),
                    detail: "missing fractional digits".to_owned(),
                });
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(CanonError::InvalidNumber {
                    path: path.to_owned(),
                    detail: "missing exponent digits".to_owned(),
                });
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            CanonError::InvalidUtf8 {
                detail: err.to_string(),
            }
        })?;
        if is_float {
            let parsed: f64 = raw.parse().map_err(|_| CanonError::InvalidNumber {
                path: path.to_owned(),
                detail: format!("invalid float token {raw}"),
            })?;
            if !parsed.is_finite() {
                return Err(CanonError::InvalidNumber {
                    path: path.to_owned(),
                    detail: format!("nonfinite float token {raw}"),
                });
            }
            let normalized = if parsed == 0.0 { 0.0 } else { parsed };
            let num = Number::from_f64(normalized).ok_or_else(|| CanonError::InvalidNumber {
                path: path.to_owned(),
                detail: format!("nonfinite float token {raw}"),
            })?;
            Ok(Value::Number(num))
        } else {
            let parsed: i64 = raw.parse().map_err(|_| CanonError::UnsafeInteger {
                path: path.to_owned(),
                raw: raw.to_owned(),
            })?;
            if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&parsed) {
                return Err(CanonError::UnsafeInteger {
                    path: path.to_owned(),
                    raw: raw.to_owned(),
                });
            }
            Ok(Value::Number(Number::from(parsed)))
        }
    }
}
