//! Strict (`#[serde(deny_unknown_fields)]`) wire schemas for v2 bundle payload entries
//! and recipient verification policy files (`PR05`, `T09`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{
    EXACT_INT_TAG, EXACT_RATIONAL_TAG, ExactInt, MAX_SAFE_INT, MIN_SAFE_INT, decode_exact_int,
    decode_exact_rational, decode_strict_json, encode_exact_int,
};
use ken_compiler::DiagnosticDisclosurePolicy;
use ken_compiler::evidence::{CoverageWitness, ObservationKind};
use ken_compiler::trust::{
    AttestationProof, ReconstructionProof, TrustSnapshot, UtcTimestamp, WitnessProof,
    validate_trust_snapshot,
};
use ken_exec::{Row, Value, canonical_result_digest_hex};
use ken_history::{AuthoritativeInventory, CutManifest, ScenarioResolutionBudget};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactBudget, ExactTracker};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue, json};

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

/// Strictly decodes an [`ExpectedResultEntry`] JSON payload and parses its rows into typed [`Row`]s.
///
/// # Errors
///
/// Returns an actionable error description string if strict JSON decoding, version check,
/// row count, value decoding, or internal `resultDigest` recomputation fails.
pub fn decode_expected_result_json(
    bytes: &[u8],
    budget: ExactBudget,
) -> Result<(ExpectedResultEntry, Vec<Row>, String), String> {
    let value = decode_strict_json(bytes).map_err(|e| format!("strict JSON decode failed: {e}"))?;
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
