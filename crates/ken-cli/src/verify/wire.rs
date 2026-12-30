//! Strict (`#[serde(deny_unknown_fields)]`) wire schemas for v2 bundle payload entries
//! and recipient verification policy files (`PR05`, `T09`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{
    EXACT_INT_TAG, EXACT_RATIONAL_TAG, ExactInt, MAX_SAFE_INT, MIN_SAFE_INT,
    canonicalize_value_jcs, decode_exact_int, decode_exact_rational, decode_strict_json,
    encode_exact_int,
};
use ken_compiler::DiagnosticDisclosurePolicy;
use ken_compiler::evidence::{CoverageWitness, ObservationKind};
use ken_compiler::trust::{
    AttestationProof, ReconstructionProof, TrustSnapshot, UtcTimestamp, WitnessProof,
    validate_trust_snapshot,
};
use ken_exec::{Row, Value, canonical_result_digest_hex};
use ken_history::{AuthoritativeInventory, CutManifest, ScenarioResolutionBudget};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactBudget, ExactTracker, NumericProfile};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value as JsonValue, json};

use crate::verify::{
    DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST, HistoricalTrustMode, HistoricalTrustPolicy,
    LocalReconstructorPolicy, PinnedKeyMaterial, RecipientVerifyPolicy, VERIFY_POLICY_VERSION,
    VerifyError, VerifyLimits,
};

/// Wire format tag for pinned Parley-vous cut metadata stored in `PinnedInput`.
pub const PINNED_PARLEY_CUT_FORMAT: &str = "ken.pinned-parley-cut/v1";

/// Wire format tag for coverage claim witness/proof bundles stored in `PinnedInput`.
pub const COVERAGE_CLAIM_PROOFS_FORMAT: &str = "ken.coverage-claim-proofs/v1";

/// Wire version tag for canonical expected result commitments stored in `ExpectedResult`.
pub const EXPECTED_RESULT_VERSION: &str = "ken.expected-result/v1";

/// Wire payload for `BundleRoleV2::NumericProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NumericProfileEntry {
    /// Ratified numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub profile: String,
    /// Optional declared profile digest (independently recomputed and verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_digest: Option<String>,
}

/// Wire payload for `BundleRoleV2::ExecutionProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecutionProfileEntry {
    /// Execution semantic profile identifier (must equal `"ken.exec/v1"`).
    pub profile: String,
}

/// Wire payload for `BundleRoleV2::ResolutionProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolutionProfileEntry {
    /// Optional format tag (must equal `"ken.resolution-profile/v1"` when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Pinned Parley-vous resolver version identifier (e.g. `"ken.resolver/v1"`).
    pub resolver_version: String,
}

/// Wire payload for pinned Parley-vous authoritative inventory and cut manifest in `PinnedInput`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinnedParleyCutEntry {
    /// Format tag (must equal [`PINNED_PARLEY_CUT_FORMAT`]).
    pub format: String,
    /// Pinned authoritative cut inventory.
    pub inventory: AuthoritativeInventory,
    /// Captured cut manifest listing logical Bronze files and SHA-256 digests.
    pub manifest: CutManifest,
}

/// Tagged wire encoding of [`WitnessProof`] for serialization inside `PinnedInput`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum WireWitnessProof {
    /// No proof material provided.
    None,
    /// Cryptographic attestation proof.
    Attestation {
        /// Attestation proof payload.
        attestation: AttestationProof,
    },
    /// Authoritative local source reconstruction proof.
    LocalReconstruction {
        /// Local reconstruction proof payload.
        reconstruction: ReconstructionProof,
    },
    /// Local history unavailable offline.
    HistoryUnavailable {
        /// Diagnostic detail.
        detail: String,
    },
}

impl From<WireWitnessProof> for WitnessProof {
    fn from(value: WireWitnessProof) -> Self {
        match value {
            WireWitnessProof::None => Self::None,
            WireWitnessProof::Attestation { attestation } => Self::Attestation(attestation),
            WireWitnessProof::LocalReconstruction { reconstruction } => {
                Self::LocalReconstruction(reconstruction)
            }
            WireWitnessProof::HistoryUnavailable { detail } => Self::HistoryUnavailable { detail },
        }
    }
}

impl From<&WitnessProof> for WireWitnessProof {
    fn from(value: &WitnessProof) -> Self {
        match value {
            WitnessProof::None => Self::None,
            WitnessProof::Attestation(attestation) => Self::Attestation {
                attestation: attestation.clone(),
            },
            WitnessProof::LocalReconstruction(reconstruction) => Self::LocalReconstruction {
                reconstruction: reconstruction.clone(),
            },
            WitnessProof::HistoryUnavailable { detail } => Self::HistoryUnavailable {
                detail: detail.clone(),
            },
        }
    }
}

/// Single claim witness/proof pair inside [`CoverageClaimProofsEntry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageClaimProofEntry {
    /// Manifest claim identifier (`CoverageClaim::claim_id`).
    pub claim_id: String,
    /// Canonical `ken.coverage-witness/v1` record.
    pub witness: CoverageWitness,
    /// Accompanying attestation or reconstruction proof.
    pub proof: WireWitnessProof,
}

/// Wire payload carrying coverage claim witnesses and proofs inside `PinnedInput`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageClaimProofsEntry {
    /// Format tag (must equal [`COVERAGE_CLAIM_PROOFS_FORMAT`]).
    pub format: String,
    /// Ordered claim witness/proof bindings.
    pub claims: Vec<CoverageClaimProofEntry>,
}

/// Single claimed output row inside [`ExpectedResultEntry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedRowEntry {
    /// Canonical row field map (G0 tagged exact integers/rationals, strings, bools, finite floats, nulls).
    pub fields: BTreeMap<String, JsonValue>,
    /// Native evidence references backing this row.
    pub evidence_refs: Vec<String>,
}

/// Wire payload for `BundleRoleV2::ExpectedResult` (withheld from evaluator until comparison).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedResultEntry {
    /// Version tag (must equal [`EXPECTED_RESULT_VERSION`]).
    pub version: String,
    /// Claimed lowercase 64-hex `ken.derivation-result/v1` digest (independently recomputed on verify).
    pub result_digest: String,
    /// Claimed output row count.
    pub row_count: usize,
    /// Claimed ordered output rows.
    pub rows: Vec<ExpectedRowEntry>,
}

/// Encodes canonical [`Row`]s into an [`ExpectedResultEntry`] with computed `resultDigest`.
///
/// # Errors
///
/// Returns [`VerifyError::InvalidPolicy`] if encoding any exact value or digest fails.
pub fn encode_rows_to_expected_result(rows: &[Row]) -> Result<ExpectedResultEntry, VerifyError> {
    let result_digest =
        canonical_result_digest_hex(rows).map_err(|e| VerifyError::InvalidPolicy {
            detail: format!("failed to compute canonical result digest: {e}"),
        })?;
    let mut encoded_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = BTreeMap::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), encode_row_value(v)?);
        }
        let evidence_refs: Vec<String> = row
            .evidence_refs
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        encoded_rows.push(ExpectedRowEntry {
            fields,
            evidence_refs,
        });
    }
    Ok(ExpectedResultEntry {
        version: EXPECTED_RESULT_VERSION.to_owned(),
        result_digest,
        row_count: encoded_rows.len(),
        rows: encoded_rows,
    })
}

/// Strictly decodes an [`ExpectedResultEntry`] JSON payload under [`NumericProfile::ExactV1`]
/// (rejecting all bare integers outside `[MIN_SAFE_INT, MAX_SAFE_INT]` everywhere) and parses
/// its rows into typed [`Row`]s.
///
/// # Errors
///
/// Returns an actionable error description string if strict JSON decoding, version check,
/// row count, value decoding, or internal `resultDigest` recomputation fails.
pub fn decode_expected_result_json(
    bytes: &[u8],
    budget: ExactBudget,
) -> Result<(ExpectedResultEntry, Vec<Row>, String), String> {
    decode_expected_result_json_for_profile(bytes, NumericProfile::ExactV1, budget)
}

/// Strictly decodes an [`ExpectedResultEntry`] JSON payload under `numeric_profile` and
/// parses its rows into typed [`Row`]s.
///
/// Enforces all strict JSON checks (UTF-8, no trailing bytes, bounded depth, no duplicate
/// keys, no NUL/control bytes, no lone surrogates, safe-range integers in metadata fields
/// such as `rowCount`). Under [`NumericProfile::Binary64FiniteV1`], canonical RFC 8785
/// positional binary64 numbers above `2^53 - 1` (e.g. `10000000000000000` for `1e16` up to
/// `100000000000000000000` for `1e20`) are accepted inside `$.rows[*].fields.<key>` when
/// they round-trip losslessly through IEEE-754 `f64` and RFC 8785 JCS; under
/// [`NumericProfile::ExactV1`], untagged integers outside `[MIN_SAFE_INT, MAX_SAFE_INT]`
/// remain strictly rejected everywhere.
///
/// # Errors
///
/// Returns an actionable error description string if strict JSON decoding, version check,
/// row count, value decoding, or internal `resultDigest` recomputation fails.
pub fn decode_expected_result_json_for_profile(
    bytes: &[u8],
    numeric_profile: NumericProfile,
    budget: ExactBudget,
) -> Result<(ExpectedResultEntry, Vec<Row>, String), String> {
    let value = match numeric_profile {
        NumericProfile::ExactV1 => {
            decode_strict_json(bytes).map_err(|e| format!("strict JSON decode failed: {e}"))?
        }
        NumericProfile::Binary64FiniteV1 => decode_expected_result_strict_binary64(bytes)
            .map_err(|e| format!("strict JSON decode failed: {e}"))?,
    };
    let entry: ExpectedResultEntry =
        serde_json::from_value(value).map_err(|e| format!("invalid expectedResult schema: {e}"))?;
    if entry.version != EXPECTED_RESULT_VERSION {
        return Err(format!(
            "unsupported expectedResult version {:?}; expected {:?}",
            entry.version, EXPECTED_RESULT_VERSION
        ));
    }
    if entry.row_count != entry.rows.len() {
        return Err(format!(
            "expectedResult rowCount {} disagreed with rows.len() {}",
            entry.row_count,
            entry.rows.len()
        ));
    }
    let mut tracker = ExactTracker::new(budget);
    let mut rows = Vec::with_capacity(entry.rows.len());
    for (idx, row_in) in entry.rows.iter().enumerate() {
        let mut fields = BTreeMap::new();
        for (k, v) in &row_in.fields {
            let decoded = decode_row_value(v, &mut tracker)
                .map_err(|e| format!("expectedResult rows[{idx}].fields[{k:?}]: {e}"))?;
            fields.insert(k.clone(), decoded);
        }
        rows.push(Row::with_evidence(fields, row_in.evidence_refs.clone()));
    }
    let recomputed_digest = canonical_result_digest_hex(&rows)
        .map_err(|e| format!("failed to recompute expectedResult digest: {e}"))?;
    Ok((entry, rows, recomputed_digest))
}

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

fn decode_expected_result_strict_binary64(bytes: &[u8]) -> Result<JsonValue, String> {
    let text = std::str::from_utf8(bytes).map_err(|err| format!("invalid UTF-8: {err}"))?;
    let mut parser = StrictExpectedResultParser {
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
        self.pos += 1;
        Ok(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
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
        self.pos += 1;
        self.skip_ws();
        let mut map = Map::new();
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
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
            let value = self.parse_value(&child_path, depth + 1, child_ctx)?;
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
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        let elem_ctx = match ctx {
            ExpectedResultJsonPos::RowsArray => ExpectedResultJsonPos::RowObject,
            _ => ExpectedResultJsonPos::Strict,
        };
        let mut idx = 0usize;
        loop {
            self.skip_ws();
            let child_path = format!("{path}[{idx}]");
            items.push(self.parse_value(&child_path, depth + 1, elem_ctx)?);
            idx += 1;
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
        self.pos += 1;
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
                    let tail = self
                        .bytes
                        .get(start..)
                        .ok_or_else(|| format!("invalid UTF-8 slice at {path}"))?;
                    let ch = std::str::from_utf8(tail)
                        .ok()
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
            b'u' => {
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
                    let scalar =
                        0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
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
            }
            other => {
                return Err(format!("invalid escape \\{} at {path}", char::from(other)));
            }
        }
        Ok(())
    }

    fn parse_hex4(&mut self, path: &str) -> Result<u16, String> {
        let end = self.pos.saturating_add(4);
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| format!("truncated \\u escape at {path}"))?;
        let text = std::str::from_utf8(slice)
            .map_err(|_| format!("invalid \\u escape bytes at {path}"))?;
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
            _ => return Err(format!("missing integer digits at {path}")),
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
                return Err(format!("missing fractional digits at {path}"));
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
                return Err(format!("missing exponent digits at {path}"));
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| format!("invalid number slice at {path}"))?;
        let raw =
            std::str::from_utf8(slice).map_err(|err| format!("invalid UTF-8 number: {err}"))?;
        if is_float {
            let parsed: f64 = raw
                .parse()
                .map_err(|_| format!("invalid float token {raw} at {path}"))?;
            if !parsed.is_finite() {
                return Err(format!("nonfinite float token {raw} at {path}"));
            }
            let normalized = if parsed == 0.0 { 0.0 } else { parsed };
            let num = Number::from_f64(normalized)
                .ok_or_else(|| format!("nonfinite float token {raw} at {path}"))?;
            return Ok(JsonValue::Number(num));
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

        let parsed: f64 = raw
            .parse()
            .map_err(|_| format!("invalid binary64 token {raw} at {path}"))?;
        if !parsed.is_finite() {
            return Err(format!("nonfinite binary64 token {raw} at {path}"));
        }
        let normalized = if parsed == 0.0 { 0.0 } else { parsed };
        let num = Number::from_f64(normalized)
            .ok_or_else(|| format!("nonfinite binary64 token {raw} at {path}"))?;
        let canonical = canonicalize_value_jcs(&JsonValue::Number(num.clone())).map_err(|e| {
            format!("failed to verify canonical binary64 token {raw} at {path}: {e}")
        })?;
        if canonical.as_slice() != raw.as_bytes() {
            return Err(format!(
                "unsafe non-canonical integer {raw} at {path}; outside IEEE-754 safe range"
            ));
        }
        Ok(JsonValue::Number(num))
    }
}

fn encode_row_value(value: &Value) -> Result<JsonValue, VerifyError> {
    match value {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::String(s) => Ok(JsonValue::String(s.clone())),
        Value::ExactInt(i) => {
            let exact = ExactInt::parse(&i.to_canonical_string()).map_err(|e| {
                VerifyError::InvalidPolicy {
                    detail: format!("exact int encoding failed: {e}"),
                }
            })?;
            Ok(encode_exact_int(&exact))
        }
        Value::ExactRational(r) => Ok(json!({
            "$type": EXACT_RATIONAL_TAG,
            "num": r.num_string(),
            "den": r.den_string(),
        })),
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(VerifyError::InvalidPolicy {
                    detail: "nonfinite float cannot be encoded in expectedResult".to_owned(),
                });
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            serde_json::Number::from_f64(normalized)
                .map(JsonValue::Number)
                .ok_or_else(|| VerifyError::InvalidPolicy {
                    detail: "nonfinite float encoding failed".to_owned(),
                })
        }
    }
}

fn decode_row_value(value: &JsonValue, tracker: &mut ExactTracker) -> Result<Value, String> {
    match value {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(b) => Ok(Value::Bool(*b)),
        JsonValue::String(s) => Ok(Value::String(s.clone())),
        JsonValue::Number(n) => decode_binary64_number(n),
        JsonValue::Object(obj) => decode_tagged_object_value(obj, value, tracker),
        other @ JsonValue::Array(_) => Err(format!("unsupported expectedResult value {other}")),
    }
}

fn decode_binary64_number(n: &serde_json::Number) -> Result<Value, String> {
    // `encode_row_value` and `ken_exec::receipt::encode_value` always tag `ExactInt` as
    // `ken.int/v1` and `ExactRational` as `ken.rational/v1`; only `Binary64Finite` is
    // encoded as a bare JSON number, and RFC 8785 JCS serializes integer-valued floats
    // (e.g. `15.0`, `0.0`) without a fractional part (`15`, `0`).
    if let Some(i) = n.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(format!("untagged integer {i} outside IEEE-754 safe range"));
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "value is strictly within ±(2^53 - 1) so f64 representation is exact"
        )]
        return Ok(Value::Binary64Finite(i as f64));
    }
    if let Some(u) = n.as_u64() {
        let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
        if u > max_safe {
            return Err(format!("untagged integer {u} outside IEEE-754 safe range"));
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "value is strictly within 0..=(2^53 - 1) so f64 representation is exact"
        )]
        return Ok(Value::Binary64Finite(u as f64));
    }
    let Some(f) = n.as_f64() else {
        return Err(format!("unsupported JSON number {n}"));
    };
    if !f.is_finite() {
        return Err("nonfinite float rejected".to_owned());
    }
    Ok(Value::Binary64Finite(if f == 0.0 { 0.0 } else { f }))
}

fn decode_tagged_object_value(
    obj: &Map<String, JsonValue>,
    raw: &JsonValue,
    tracker: &mut ExactTracker,
) -> Result<Value, String> {
    let Some(tag) = obj.get("$type").and_then(JsonValue::as_str) else {
        return Err("object value must carry a G0 $type tag".to_owned());
    };
    match tag {
        EXACT_INT_TAG => {
            let parsed = decode_exact_int(raw).map_err(|e| format!("invalid ken.int/v1: {e}"))?;
            let bi = ExactBigInt::parse_str(parsed.as_str(), tracker)
                .map_err(|e| format!("invalid exact int value: {e}"))?;
            Ok(Value::ExactInt(bi))
        }
        EXACT_RATIONAL_TAG => {
            let parsed =
                decode_exact_rational(raw).map_err(|e| format!("invalid ken.rational/v1: {e}"))?;
            let num = ExactBigInt::parse_str(parsed.num(), tracker)
                .map_err(|e| format!("invalid rational numerator: {e}"))?;
            let den = ExactBigInt::parse_str(parsed.den(), tracker)
                .map_err(|e| format!("invalid rational denominator: {e}"))?;
            let rat = ExactBigRational::from_ints(&num, &den, tracker)
                .map_err(|e| format!("invalid rational value: {e}"))?;
            Ok(Value::ExactRational(rat))
        }
        other => Err(format!("unsupported G0 value tag {other:?}")),
    }
}

/// Wire disclosure policy tag for recipient policy JSON files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum WireDisclosurePolicy {
    /// Redact internal details in recipient-visible diagnostics.
    RedactedGeneric,
    /// Emit full internal diagnostics for trusted operators.
    FullInternal,
}

/// Wire historical trust policy section inside [`VerifyPolicyFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireHistoricalTrustPolicy {
    /// Mode (`deny` or `allowPinned`).
    mode: HistoricalTrustMode,
    /// Authorized historical `ken.trust-snapshot/v1` digests.
    #[serde(default)]
    authorized_snapshot_digests: Vec<String>,
    /// Explicit UTC timestamp for historical coverage checks (`YYYY-MM-DDTHH:MM:SSZ`).
    evaluation_time: String,
    /// Pinned historical verification keys held by the recipient.
    #[serde(default)]
    pinned_keys: Vec<PinnedKeyMaterial>,
}

/// Strict wire schema for `ken verify --policy <POLICY_JSON>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifyPolicyFile {
    /// Must equal [`VERIFY_POLICY_VERSION`].
    version: String,
    /// Recipient audience identifier.
    audience: String,
    /// Recipient authorization scope string.
    authorization_scope: String,
    /// Allowed catalog relation names.
    allowed_relations: Vec<String>,
    /// Allowed observation kinds.
    allowed_observations: Vec<ObservationKind>,
    /// Explicit UTC timestamp for current admission (`YYYY-MM-DDTHH:MM:SSZ`).
    evaluation_time: String,
    /// Recipient's own pinned current `ken.trust-snapshot/v1`.
    current_trust_snapshot: TrustSnapshot,
    /// Optional lowercase 64-hex admission policy digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admission_policy_digest: Option<String>,
    /// Recipient's own pinned verification keys.
    #[serde(default)]
    pinned_keys: Vec<PinnedKeyMaterial>,
    /// Optional lowercase 64-hex digests of recipient-trusted authoritative cut inventories
    /// authorized for `LocalReconstruction` verification (defaults empty, fail-closed).
    #[serde(default)]
    authorized_inventory_digests: Vec<String>,
    /// Optional recipient local reconstructor identity authorized in `current_trust_snapshot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_reconstructor: Option<LocalReconstructorPolicy>,
    /// Separate historical trust verification policy.
    historical_trust: WireHistoricalTrustPolicy,
    /// Diagnostic disclosure policy (`redactedGeneric` or `fullInternal`).
    #[serde(default)]
    disclosure_policy: Option<WireDisclosurePolicy>,
}

/// Parses and validates a recipient verification policy JSON document under `limits`.
///
/// # Errors
///
/// Returns [`VerifyError::InvalidPolicy`] on strict JSON decode, version, timestamp,
/// trust snapshot, or digest validation failure.
pub fn parse_verify_policy_json(
    bytes: &[u8],
    limits: VerifyLimits,
) -> Result<RecipientVerifyPolicy, VerifyError> {
    if bytes.len() > limits.max_policy_bytes {
        return Err(VerifyError::LimitExceeded {
            kind: "policy_file_bytes",
            limit: limits.max_policy_bytes,
            actual: bytes.len(),
        });
    }
    let val = decode_strict_json(bytes).map_err(|e| VerifyError::InvalidPolicy {
        detail: format!("strict JSON decode failed: {e}"),
    })?;
    let wire: VerifyPolicyFile =
        serde_json::from_value(val).map_err(|e| VerifyError::InvalidPolicy {
            detail: format!("invalid verify policy schema: {e}"),
        })?;
    if wire.version != VERIFY_POLICY_VERSION {
        return Err(VerifyError::InvalidPolicy {
            detail: format!(
                "unsupported verify policy version {:?}; expected {:?}",
                wire.version, VERIFY_POLICY_VERSION
            ),
        });
    }
    if wire.audience.trim().is_empty() || wire.audience.as_bytes().contains(&0) {
        return Err(VerifyError::InvalidPolicy {
            detail: "audience must be non-empty and NUL-free".to_owned(),
        });
    }
    if wire.authorization_scope.trim().is_empty()
        || wire.authorization_scope.as_bytes().contains(&0)
    {
        return Err(VerifyError::InvalidPolicy {
            detail: "authorizationScope must be non-empty and NUL-free".to_owned(),
        });
    }
    let evaluation_time = UtcTimestamp::parse_in_context(&wire.evaluation_time, "$.evaluationTime")
        .map_err(|e| VerifyError::InvalidPolicy {
            detail: format!("invalid evaluationTime: {e}"),
        })?;
    let hist_evaluation_time = UtcTimestamp::parse_in_context(
        &wire.historical_trust.evaluation_time,
        "$.historicalTrust.evaluationTime",
    )
    .map_err(|e| VerifyError::InvalidPolicy {
        detail: format!("invalid historicalTrust.evaluationTime: {e}"),
    })?;
    validate_trust_snapshot(
        &wire.current_trust_snapshot,
        &ken_compiler::evidence::EvidenceLimits::DEFAULT,
    )
    .map_err(|e| VerifyError::InvalidPolicy {
        detail: format!("invalid currentTrustSnapshot: {e}"),
    })?;
    let authorized_inventory_digests = parse_hex64_digest_set(
        wire.authorized_inventory_digests,
        "authorizedInventoryDigest",
    )?;
    let authorized_snapshot_digests = parse_hex64_digest_set(
        wire.historical_trust.authorized_snapshot_digests,
        "authorizedSnapshotDigest",
    )?;
    let disclosure_policy = match wire.disclosure_policy {
        Some(WireDisclosurePolicy::RedactedGeneric) | None => {
            DiagnosticDisclosurePolicy::RedactedGeneric
        }
        Some(WireDisclosurePolicy::FullInternal) => DiagnosticDisclosurePolicy::FullInternal,
    };

    let admission_policy_digest = match wire.admission_policy_digest {
        Some(d) => {
            if d.len() != 64 || !d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(VerifyError::InvalidPolicy {
                    detail: format!("invalid admissionPolicyDigest {d:?}"),
                });
            }
            d
        }
        None => DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
    };

    Ok(RecipientVerifyPolicy {
        audience: wire.audience,
        authorization_scope: wire.authorization_scope,
        allowed_relations: wire.allowed_relations.into_iter().collect(),
        allowed_observations: wire.allowed_observations.into_iter().collect(),
        evaluation_time,
        current_trust_snapshot: wire.current_trust_snapshot,
        admission_policy_digest,
        pinned_keys: wire.pinned_keys,
        authorized_inventory_digests,
        local_reconstructor: wire.local_reconstructor,
        historical_trust: HistoricalTrustPolicy {
            mode: wire.historical_trust.mode,
            authorized_snapshot_digests,
            evaluation_time: hist_evaluation_time,
            pinned_keys: wire.historical_trust.pinned_keys,
        },
        disclosure_policy,
        exact_budget: ExactBudget::default(),
        scenario_budget: ScenarioResolutionBudget::default(),
    })
}

fn parse_hex64_digest_set(
    digests: Vec<String>,
    field_label: &str,
) -> Result<BTreeSet<String>, VerifyError> {
    let mut out = BTreeSet::new();
    for d in digests {
        if d.len() != 64 || !d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(VerifyError::InvalidPolicy {
                detail: format!("invalid {field_label} {d:?}"),
            });
        }
        out.insert(d);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests fail loudly on invariant violations"
)]
mod tests {
    use super::*;

    fn binary64_expected_result_jcs(val: f64) -> Vec<u8> {
        let row = Row::with_evidence(
            BTreeMap::from([
                ("group".to_owned(), Value::String("g1".to_owned())),
                ("total".to_owned(), Value::Binary64Finite(val)),
            ]),
            Vec::new(),
        );
        let entry = encode_rows_to_expected_result(&[row]).expect("encode expected result");
        let json_val = serde_json::to_value(&entry).expect("to json value");
        canonicalize_value_jcs(&json_val).expect("canonicalize jcs")
    }

    #[test]
    fn cr8_exact_v1_rejects_untagged_unsafe_integer_everywhere() {
        let jcs_1e16 = binary64_expected_result_jcs(1e16);
        let text = std::str::from_utf8(&jcs_1e16).expect("utf8");
        assert!(text.contains("10000000000000000"));

        let err = decode_expected_result_json(&jcs_1e16, ExactBudget::default())
            .expect_err("ExactV1 MUST reject bare 10000000000000000");
        assert!(
            err.contains("unsafe untagged integer"),
            "expected unsafe untagged integer error, got {err}"
        );
    }

    #[test]
    fn cr8_binary64_accepts_canonical_large_ints_and_rejects_lossy_or_metadata_unsafe_ints() {
        for val in [1e16_f64, -1e16_f64, 1e20_f64, 9_007_199_254_740_992.0_f64] {
            let bytes = binary64_expected_result_jcs(val);
            let (entry, rows, digest) = decode_expected_result_json_for_profile(
                &bytes,
                NumericProfile::Binary64FiniteV1,
                ExactBudget::default(),
            )
            .expect("canonical RFC 8785 binary64 ExpectedResult must decode");
            assert_eq!(entry.result_digest, digest);
            assert_eq!(
                rows[0].fields.get("total"),
                Some(&Value::Binary64Finite(val))
            );
        }

        // Lossy / non-canonical integer `10000000000000001` (silently rounds to 1e16 in f64) MUST be rejected.
        let jcs_1e16 = String::from_utf8(binary64_expected_result_jcs(1e16)).expect("utf8");
        let lossy = jcs_1e16.replace("10000000000000000", "10000000000000001");
        let err_lossy = decode_expected_result_json_for_profile(
            lossy.as_bytes(),
            NumericProfile::Binary64FiniteV1,
            ExactBudget::default(),
        )
        .expect_err("non-canonical precision-losing integer MUST be rejected");
        assert!(err_lossy.contains("non-canonical"), "got {err_lossy}");

        // Unsafe integer in metadata (`rowCount`) MUST still be rejected even under Binary64FiniteV1.
        let bad_row_count = jcs_1e16.replace("\"rowCount\":1", "\"rowCount\":10000000000000000");
        let err_meta = decode_expected_result_json_for_profile(
            bad_row_count.as_bytes(),
            NumericProfile::Binary64FiniteV1,
            ExactBudget::default(),
        )
        .expect_err("unsafe integer in rowCount metadata MUST be rejected");
        assert!(
            err_meta.contains("unsafe untagged integer"),
            "got {err_meta}"
        );

        // Duplicate keys MUST still be rejected under Binary64FiniteV1.
        let dup_key = r#"{"version":"ken.expected-result/v1","version":"ken.expected-result/v1","resultDigest":"00","rowCount":0,"rows":[]}"#;
        let err_dup = decode_expected_result_json_for_profile(
            dup_key.as_bytes(),
            NumericProfile::Binary64FiniteV1,
            ExactBudget::default(),
        )
        .expect_err("duplicate keys MUST be rejected");
        assert!(err_dup.contains("duplicate key"), "got {err_dup}");
    }
}
