//! Strict JSON decoder for `ken.expected-result/v1` under [`ken_numeric::NumericProfile::Binary64FiniteV1`].
//!
//! Enforces every `ken-canon` strict JSON rule (UTF-8, no trailing bytes, bounded depth,
//! no duplicate keys, no NUL/control bytes, no lone surrogates, safe-range integers in
//! metadata fields such as `rowCount` and in any nested structure) while permitting
//! lossless canonical RFC 8785 positional binary64 numbers above `2^53 - 1` (e.g.
//! `10000000000000000` for `1e16` up to `100000000000000000000` for `1e20`) strictly
//! directly at `$.rows[*].fields.<key>`, verified via exact RFC 8785 JCS round-trip.

use std::collections::BTreeSet;

use ken_canon::{MAX_SAFE_INT, MIN_SAFE_INT, canonicalize_value_jcs};
use serde_json::{Map, Number, Value as JsonValue};

/// Maximum allowed JSON container nesting depth (mirrors `ken-canon`).
const STRICT_JSON_MAX_DEPTH: usize = 64;

/// Structural position inside an `ExpectedResult` JSON document so canonical RFC 8785
/// binary64 numbers above `2^53 - 1` are permitted ONLY directly at `$.rows[*].fields.<key>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedResultJsonPos {
    Root,
    RowsArray,
    RowObject,
    RowFieldsObject,
    RowFieldValue,
    Strict,
}

/// Strictly decodes `expectedResult` UTF-8 JSON bytes under `Binary64FiniteV1`.
///
/// # Errors
///
/// Returns an actionable error string on invalid UTF-8, trailing bytes, excessive
/// nesting, duplicate keys, NUL/control bytes, lone surrogates, nonfinite floats,
/// non-canonical/lossy integers, or unsafe metadata integers.
pub(crate) fn decode_expected_result_strict_binary64(bytes: &[u8]) -> Result<JsonValue, String> {
    let text = std::str::from_utf8(bytes).map_err(|err| format!("invalid UTF-8: {err}"))?;
    let mut parser = StrictExpectedResultParser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value("$", 0, ExpectedResultJsonPos::Root)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing byte at offset {}", parser.pos));
    }
    Ok(value)
}

struct StrictExpectedResultParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl StrictExpectedResultParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self, path: &str) -> Result<u8, String> {
        let byte = self
            .peek()
            .ok_or_else(|| format!("unexpected end of input at {path}"))?;
        self.pos = self.pos.saturating_add(1);
        Ok(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn parse_value(
        &mut self,
        path: &str,
        depth: usize,
        ctx: ExpectedResultJsonPos,
    ) -> Result<JsonValue, String> {
        if depth > STRICT_JSON_MAX_DEPTH {
            return Err(format!(
                "nesting depth exceeds {STRICT_JSON_MAX_DEPTH} at {path}"
            ));
        }
        match self.peek() {
            Some(b'{') => self.parse_object(path, depth, ctx),
            Some(b'[') => self.parse_array(path, depth, ctx),
            Some(b'"') => self.parse_string(path).map(JsonValue::String),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true), path),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false), path),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null, path),
            Some(b'-' | b'0'..=b'9') => {
                self.parse_number(path, ctx == ExpectedResultJsonPos::RowFieldValue)
            }
            Some(b) => Err(format!("unexpected byte 0x{b:02x} at {path}")),
            None => Err(format!("unexpected end of input at {path}")),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        val: JsonValue,
        path: &str,
    ) -> Result<JsonValue, String> {
        let end = self.pos.saturating_add(expected.len());
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(val)
        } else {
            Err(format!("invalid literal token at {path}"))
        }
    }

    fn parse_object(
        &mut self,
        path: &str,
        depth: usize,
        ctx: ExpectedResultJsonPos,
    ) -> Result<JsonValue, String> {
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        let mut map = Map::new();
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonValue::Object(map));
        }
        let next_depth = depth.saturating_add(1);
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at {path}"));
            }
            let key = self.parse_string(path)?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate key {key:?} at {path}"));
            }
            self.skip_ws();
            if self.next_byte(path)? != b':' {
                return Err(format!("expected ':' after object key at {path}"));
            }
            self.skip_ws();
            let child_ctx = match (ctx, key.as_str()) {
                (ExpectedResultJsonPos::Root, "rows") => ExpectedResultJsonPos::RowsArray,
                (ExpectedResultJsonPos::RowObject, "fields") => {
                    ExpectedResultJsonPos::RowFieldsObject
                }
                (ExpectedResultJsonPos::RowFieldsObject, _) => ExpectedResultJsonPos::RowFieldValue,
                _ => ExpectedResultJsonPos::Strict,
            };
            let child_path = format!("{path}.{key}");
            let value = self.parse_value(&child_path, next_depth, child_ctx)?;
            map.insert(key, value);
            self.skip_ws();
            match self.next_byte(path)? {
                b',' => {}
                b'}' => return Ok(JsonValue::Object(map)),
                other => {
                    return Err(format!(
                        "expected ',' or '}}', found 0x{other:02x} at {path}"
                    ));
                }
            }
        }
    }

    fn parse_array(
        &mut self,
        path: &str,
        depth: usize,
        ctx: ExpectedResultJsonPos,
    ) -> Result<JsonValue, String> {
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonValue::Array(items));
        }
        let elem_ctx = match ctx {
            ExpectedResultJsonPos::RowsArray => ExpectedResultJsonPos::RowObject,
            _ => ExpectedResultJsonPos::Strict,
        };
        let next_depth = depth.saturating_add(1);
        let mut idx = 0usize;
        loop {
            self.skip_ws();
            let child_path = format!("{path}[{idx}]");
            items.push(self.parse_value(&child_path, next_depth, elem_ctx)?);
            idx = idx.saturating_add(1);
            self.skip_ws();
            match self.next_byte(path)? {
                b',' => {}
                b']' => return Ok(JsonValue::Array(items)),
                other => {
                    return Err(format!(
                        "expected ',' or ']', found 0x{other:02x} at {path}"
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self, path: &str) -> Result<String, String> {
        self.pos = self.pos.saturating_add(1);
        let mut out = String::new();
        loop {
            let byte = self.next_byte(path)?;
            match byte {
                b'"' => return Ok(out),
                0x00 => return Err(format!("NUL byte is forbidden at {path}")),
                0x01..=0x1F => {
                    return Err(format!(
                        "unescaped control character 0x{byte:02x} at {path}"
                    ));
                }
                b'\\' => self.parse_escape(path, &mut out)?,
                0x20..=0x7F => out.push(char::from(byte)),
                _ => {
                    let start = self.pos.saturating_sub(1);
                    let ch = self
                        .text
                        .get(start..)
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| format!("invalid multibyte UTF-8 sequence at {path}"))?;
                    self.pos = start.saturating_add(ch.len_utf8());
                    out.push(ch);
                }
            }
        }
    }

    fn parse_escape(&mut self, path: &str, out: &mut String) -> Result<(), String> {
        match self.next_byte(path)? {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => self.parse_unicode_escape(path, out)?,
            other => {
                return Err(format!("invalid escape \\{} at {path}", char::from(other)));
            }
        }
        Ok(())
    }

    fn parse_unicode_escape(&mut self, path: &str, out: &mut String) -> Result<(), String> {
        let code = self.parse_hex4(path)?;
        if code == 0 {
            return Err(format!("NUL escape \\u0000 is forbidden at {path}"));
        }
        if (0xD800..=0xDBFF).contains(&code) {
            let esc_end = self.pos.saturating_add(2);
            if self.bytes.get(self.pos..esc_end) != Some(b"\\u") {
                return Err(format!("unpaired high surrogate at {path}"));
            }
            self.pos = esc_end;
            let low = self.parse_hex4(path)?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(format!("invalid low surrogate at {path}"));
            }
            let scalar = 0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
            let ch = char::from_u32(scalar)
                .ok_or_else(|| format!("invalid surrogate pair at {path}"))?;
            out.push(ch);
        } else if (0xDC00..=0xDFFF).contains(&code) {
            return Err(format!("unpaired low surrogate at {path}"));
        } else {
            let ch = char::from_u32(u32::from(code))
                .ok_or_else(|| format!("invalid Unicode scalar at {path}"))?;
            out.push(ch);
        }
        Ok(())
    }

    fn parse_hex4(&mut self, path: &str) -> Result<u16, String> {
        let end = self.pos.saturating_add(4);
        let text = self
            .text
            .get(self.pos..end)
            .ok_or_else(|| format!("truncated \\u escape at {path}"))?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid hex escape \\u{text} at {path}"));
        }
        let val = u16::from_str_radix(text, 16)
            .map_err(|_| format!("invalid hex escape \\u{text} at {path}"))?;
        self.pos = end;
        Ok(val)
    }

    fn parse_number(
        &mut self,
        path: &str,
        allow_canonical_binary64_int: bool,
    ) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        match self.peek() {
            Some(b'0') => self.pos = self.pos.saturating_add(1),
            Some(b'1'..=b'9') => {
                self.pos = self.pos.saturating_add(1);
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos = self.pos.saturating_add(1);
                }
            }
            _ => return Err(format!("missing integer digits at {path}")),
        }
        let is_float = self.scan_fraction_and_exponent(path)?;
        let raw = self
            .text
            .get(start..self.pos)
            .ok_or_else(|| format!("invalid number slice at {path}"))?;
        if is_float {
            return parse_finite_f64_number(raw, path);
        }
        if let Ok(parsed) = raw.parse::<i64>()
            && (MIN_SAFE_INT..=MAX_SAFE_INT).contains(&parsed)
        {
            return Ok(JsonValue::Number(Number::from(parsed)));
        }
        if !allow_canonical_binary64_int {
            return Err(format!(
                "unsafe untagged integer {raw} at {path}; use tagged exact integer encoding"
            ));
        }
        let num_val = parse_finite_f64_number(raw, path)?;
        let canonical = canonicalize_value_jcs(&num_val).map_err(|e| {
            format!("failed to verify canonical binary64 token {raw} at {path}: {e}")
        })?;
        if canonical.as_slice() != raw.as_bytes() {
            return Err(format!(
                "unsafe non-canonical integer {raw} at {path}; outside IEEE-754 safe range"
            ));
        }
        Ok(num_val)
    }

    fn scan_fraction_and_exponent(&mut self, path: &str) -> Result<bool, String> {
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
            if self.pos == frac_start {
                return Err(format!("missing fractional digits at {path}"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
            if self.pos == exp_start {
                return Err(format!("missing exponent digits at {path}"));
            }
        }
        Ok(is_float)
    }
}

fn parse_finite_f64_number(raw: &str, path: &str) -> Result<JsonValue, String> {
    let parsed: f64 = raw
        .parse()
        .map_err(|_| format!("invalid binary64 token {raw} at {path}"))?;
    if !parsed.is_finite() {
        return Err(format!("nonfinite binary64 token {raw} at {path}"));
    }
    let normalized = if parsed == 0.0 { 0.0 } else { parsed };
    let num = Number::from_f64(normalized)
        .ok_or_else(|| format!("nonfinite binary64 token {raw} at {path}"))?;
    Ok(JsonValue::Number(num))
}

#[cfg(test)]
mod tests {
    use super::decode_expected_result_strict_binary64;
    use ken_canon::canonicalize_value_jcs;

    #[test]
    fn accepts_canonical_positional_binary64_integers_only_at_row_fields() {
        let input = r#"{"version":"ken.expected-result/v1","resultDigest":"abc","rowCount":1,"rows":[{"evidenceRefs":[],"fields":{"a":10000000000000000,"b":-9007199254740992,"c":100000000000000000000,"label":"café 🚀"}}]}"#;
        let val = decode_expected_result_strict_binary64(input.as_bytes())
            .expect("canonical binary64 expected result must decode");
        assert_eq!(val["rows"][0]["fields"]["a"].as_f64(), Some(1e16));
        assert_eq!(
            val["rows"][0]["fields"]["b"].as_f64(),
            Some(-9_007_199_254_740_992.0)
        );
        assert_eq!(val["rows"][0]["fields"]["c"].as_f64(), Some(1e20));
        assert_eq!(val["rows"][0]["fields"]["label"].as_str(), Some("café 🚀"));
        let jcs = canonicalize_value_jcs(&val).expect("round-trip JCS");
        assert!(
            std::str::from_utf8(&jcs)
                .expect("utf8")
                .contains(r#""a":10000000000000000"#)
        );
    }

    #[test]
    fn rejects_lossy_and_non_canonical_binary64_integers() {
        for raw in [
            "9007199254740993",
            "10000000000000001",
            "1000000000000000000000",
        ] {
            let doc = format!(r#"{{"rows":[{{"fields":{{"v":{raw}}}}}]}}"#);
            let err = decode_expected_result_strict_binary64(doc.as_bytes())
                .expect_err("lossy or non-canonical positional integer must fail");
            assert!(
                err.contains("non-canonical"),
                "unexpected error for {raw}: {err}"
            );
        }
    }

    #[test]
    fn rejects_unsafe_integers_outside_direct_row_fields() {
        let cases = [
            r#"{"rowCount":10000000000000000,"rows":[]}"#,
            r#"{"rows":[{"fields":{"nested":{"v":10000000000000000}}}]}"#,
            r#"{"rows":[{"fields":{"arr":[10000000000000000]}}]}"#,
        ];
        for doc in cases {
            let err = decode_expected_result_strict_binary64(doc.as_bytes())
                .expect_err("unsafe integer outside $.rows[*].fields.<key> must fail");
            assert!(err.contains("unsafe untagged integer"), "{doc}: {err}");
        }
    }

    #[test]
    fn rejects_duplicate_keys_nuls_lone_surrogates_and_signed_hex_escapes() {
        let cases = [
            r#"{"a":1,"a":2}"#,
            "{\"a\":\"\0\"}",
            r#"{"a":"\u0000"}"#,
            r#"{"a":"\uD800"}"#,
            r#"{"a":"\uDC00"}"#,
            r#"{"a":"\u+041"}"#,
            r#"{"a":1} trailing"#,
        ];
        for doc in cases {
            assert!(
                decode_expected_result_strict_binary64(doc.as_bytes()).is_err(),
                "expected strict rejection for {doc:?}"
            );
        }
    }
}
