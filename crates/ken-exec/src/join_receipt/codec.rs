//! Strict G0 JSON codec and domain-separated digest computation for `ken.join-receipt/v1` (`V06`).

use ken_canon::{MAX_SAFE_INT, canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use ken_compiler::{JoinDirection, JoinKind, JoinSubjectBinding};
use serde::Serialize;
use serde_json::{Value as JsonValue, json};

use crate::join_receipt::{
    JOIN_RECEIPT_DOMAIN, JOIN_RECEIPT_LINEAGE_DOMAIN, JOIN_RECEIPT_RESULT_DOMAIN,
    JOIN_RECEIPT_VERSION, JoinReceipt, JoinReceiptCoverageBinding, JoinReceiptError,
    JoinReceiptMatchEvidence, JoinReceiptOutputRow, JoinReceiptRowLineage, JoinReceiptSubjectKind,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SemanticJoinReceiptPayload<'a> {
    version: &'a str,
    result_digest: &'a str,
    lineage_digest: &'a str,
    subject_kind: &'a JoinReceiptSubjectKind,
    query_ir_digest: &'a str,
    ordered_subjects: &'a [JoinSubjectBinding; 2],
    base_catalog_digest: &'a str,
    evidence_catalog_digest: &'a str,
    numeric_profile_id: &'a str,
    numeric_profile_digest: &'a str,
    execution_profile: &'a str,
    relationship: &'a str,
    join_kind: JoinKind,
    direction: JoinDirection,
    audience: &'a str,
    population_scope: &'a str,
    scope_digest: &'a str,
    authorized_scope: &'a [String],
    coverage: &'a JoinReceiptCoverageBinding,
    match_evidence: &'a JoinReceiptMatchEvidence,
    row_count: usize,
    rows: &'a [JoinReceiptOutputRow],
    row_lineages: &'a [JoinReceiptRowLineage],
    lineage_refs: &'a [String],
}

impl<'a> SemanticJoinReceiptPayload<'a> {
    fn from_receipt(receipt: &'a JoinReceipt) -> Self {
        Self {
            version: &receipt.version,
            result_digest: &receipt.result_digest,
            lineage_digest: &receipt.lineage_digest,
            subject_kind: &receipt.subject_kind,
            query_ir_digest: &receipt.query_ir_digest,
            ordered_subjects: &receipt.ordered_subjects,
            base_catalog_digest: &receipt.base_catalog_digest,
            evidence_catalog_digest: &receipt.evidence_catalog_digest,
            numeric_profile_id: &receipt.numeric_profile_id,
            numeric_profile_digest: &receipt.numeric_profile_digest,
            execution_profile: &receipt.execution_profile,
            relationship: &receipt.relationship,
            join_kind: receipt.join_kind,
            direction: receipt.direction,
            audience: &receipt.audience,
            population_scope: &receipt.population_scope,
            scope_digest: &receipt.scope_digest,
            authorized_scope: &receipt.authorized_scope,
            coverage: &receipt.coverage,
            match_evidence: &receipt.match_evidence,
            row_count: receipt.row_count,
            rows: &receipt.rows,
            row_lineages: &receipt.row_lineages,
            lineage_refs: &receipt.lineage_refs,
        }
    }
}

/// Computes the canonical SHA-256 hex digest of ordered typed output rows under
/// [`JOIN_RECEIPT_RESULT_DOMAIN`] (`ken.join-receipt-result/v1`).
///
/// Commits strictly to row count, row order, column names, and G0 canonical typed
/// values (`ken.int/v1`, `ken.rational/v1`, normalized finite binary64, strings,
/// booleans, and nulls), excluding all lineage and evidence references.
///
/// # Errors
///
/// Returns [`JoinReceiptError::Codec`] if row count exceeds the IEEE-754 safe integer
/// range, any value fails canonical encoding, or JCS framing fails.
pub fn canonical_join_result_digest_hex(
    rows: &[JoinReceiptOutputRow],
) -> Result<String, JoinReceiptError> {
    let row_count = u64::try_from(rows.len()).map_err(|_| JoinReceiptError::Codec {
        detail: "row count exceeds u64".to_owned(),
    })?;
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    if row_count > max_safe {
        return Err(JoinReceiptError::Codec {
            detail: format!("row count {row_count} exceeds IEEE-754 safe integer bound"),
        });
    }
    let rows_val = serde_json::to_value(rows).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to serialize join receipt rows: {err}"),
    })?;
    let payload = json!({
        "rowCount": row_count,
        "rows": rows_val,
    });
    domain_digest_hex(JOIN_RECEIPT_RESULT_DOMAIN, &payload).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to digest join receipt rows: {err}"),
    })
}

/// Computes the canonical SHA-256 hex digest of matched and absent join lineage under
/// [`JOIN_RECEIPT_LINEAGE_DOMAIN`] (`ken.join-receipt-lineage/v1`).
///
/// Commits to ordered per-row matched/absent lineage, merged `lineage_refs`, and
/// reconstructible `match_evidence` (`K` multiplicities and bag digests).
///
/// # Errors
///
/// Returns [`JoinReceiptError::Codec`] if serialization or JCS framing fails.
pub fn canonical_join_lineage_digest_hex(
    row_lineages: &[JoinReceiptRowLineage],
    lineage_refs: &[String],
    match_evidence: &JoinReceiptMatchEvidence,
) -> Result<String, JoinReceiptError> {
    let row_lineages_val =
        serde_json::to_value(row_lineages).map_err(|err| JoinReceiptError::Codec {
            detail: format!("failed to serialize join receipt row lineages: {err}"),
        })?;
    let match_evidence_val =
        serde_json::to_value(match_evidence).map_err(|err| JoinReceiptError::Codec {
            detail: format!("failed to serialize join receipt match evidence: {err}"),
        })?;
    let payload = json!({
        "lineageRefs": lineage_refs,
        "matchEvidence": match_evidence_val,
        "rowLineages": row_lineages_val,
    });
    domain_digest_hex(JOIN_RECEIPT_LINEAGE_DOMAIN, &payload).map_err(|err| {
        JoinReceiptError::Codec {
            detail: format!("failed to digest join receipt lineage: {err}"),
        }
    })
}

/// Returns the canonical RFC 8785 JCS UTF-8 payload bytes hashed under
/// [`JOIN_RECEIPT_DOMAIN`] (excluding `receiptDigest` and non-semantic `metadata`).
///
/// # Errors
///
/// Returns [`JoinReceiptError::Codec`] if serialization or JCS canonicalization fails.
pub fn canonical_join_receipt_payload_bytes(
    receipt: &JoinReceipt,
) -> Result<Vec<u8>, JoinReceiptError> {
    let payload = SemanticJoinReceiptPayload::from_receipt(receipt);
    let value = serde_json::to_value(&payload).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to serialize join receipt semantic payload: {err}"),
    })?;
    canonicalize_value_jcs(&value).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to canonicalize join receipt semantic payload: {err}"),
    })
}

/// Computes the canonical SHA-256 hex digest of `receipt`'s semantic payload under
/// [`JOIN_RECEIPT_DOMAIN`] (excluding `receiptDigest` and non-semantic `metadata`).
///
/// # Errors
///
/// Returns [`JoinReceiptError::Codec`] if serialization or JCS framing fails.
pub fn compute_join_receipt_digest_hex(receipt: &JoinReceipt) -> Result<String, JoinReceiptError> {
    let payload = SemanticJoinReceiptPayload::from_receipt(receipt);
    let value = serde_json::to_value(&payload).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to serialize join receipt semantic payload: {err}"),
    })?;
    domain_digest_hex(JOIN_RECEIPT_DOMAIN, &value).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to digest join receipt semantic payload: {err}"),
    })
}

/// Encodes a complete [`JoinReceipt`] (including `receiptDigest` and `metadata`) into
/// RFC 8785 JCS canonical UTF-8 JSON bytes.
///
/// # Errors
///
/// Returns [`JoinReceiptError::Codec`] if serialization or JCS canonicalization fails.
pub fn encode_join_receipt_json(receipt: &JoinReceipt) -> Result<Vec<u8>, JoinReceiptError> {
    let value = serde_json::to_value(receipt).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to serialize join receipt: {err}"),
    })?;
    canonicalize_value_jcs(&value).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to canonicalize join receipt JSON: {err}"),
    })
}

/// Strictly decodes a `ken.join-receipt/v1` JSON document using G0 strict JSON rules.
///
/// Rejects duplicate object keys, invalid UTF-8, NUL bytes, unsafe untagged integers
/// outside IEEE-754 safe range, unknown fields, and unsupported receipt versions
/// (including legacy `ken.derivation-receipt/v1` receipts).
///
/// # Errors
///
/// Returns [`JoinReceiptError::UnsupportedVersion`] for wrong receipt versions or
/// [`JoinReceiptError::Codec`] on any strict JSON or schema decoding violation.
pub fn decode_join_receipt_json(bytes: &[u8]) -> Result<JoinReceipt, JoinReceiptError> {
    let value = decode_strict_json(bytes).map_err(|err| JoinReceiptError::Codec {
        detail: format!("strict JSON decode failed: {err}"),
    })?;
    let Some(obj) = value.as_object() else {
        return Err(JoinReceiptError::Codec {
            detail: "join receipt JSON root must be an object".to_owned(),
        });
    };
    let Some(version_val) = obj.get("version") else {
        return Err(JoinReceiptError::Codec {
            detail: "join receipt JSON is missing required field \"version\"".to_owned(),
        });
    };
    let Some(version_str) = version_val.as_str() else {
        return Err(JoinReceiptError::Codec {
            detail: "join receipt field \"version\" must be a string".to_owned(),
        });
    };
    if version_str != JOIN_RECEIPT_VERSION {
        return Err(JoinReceiptError::UnsupportedVersion {
            found: version_str.to_owned(),
            expected: JOIN_RECEIPT_VERSION,
        });
    }
    if let Some(subj_obj) = obj.get("subjectKind").and_then(JsonValue::as_object)
        && subj_obj.get("kind").and_then(JsonValue::as_str) == Some("observed")
        && subj_obj.len() != 1
    {
        return Err(JoinReceiptError::Codec {
            detail: "observed subjectKind must not carry additional fields".to_owned(),
        });
    }
    validate_strict_scalar_objects(obj)?;
    serde_json::from_value::<JoinReceipt>(value).map_err(|err| JoinReceiptError::Codec {
        detail: format!("join receipt schema decode failed: {err}"),
    })
}

fn validate_strict_scalar_objects(
    root: &serde_json::Map<String, JsonValue>,
) -> Result<(), JoinReceiptError> {
    if let Some(mults) = root
        .get("matchEvidence")
        .and_then(JsonValue::as_object)
        .and_then(|me| me.get("keyMultiplicities"))
        .and_then(JsonValue::as_array)
    {
        for (m_idx, entry) in mults.iter().enumerate() {
            if let Some(key_val) = entry.as_object().and_then(|o| o.get("key")) {
                validate_join_key_tuple_json(
                    key_val,
                    &format!("matchEvidence.keyMultiplicities[{m_idx}].key"),
                )?;
            }
        }
    }

    if let Some(lineages) = root.get("rowLineages").and_then(JsonValue::as_array) {
        for (r_idx, row) in lineages.iter().enumerate() {
            let Some(contribs) = row
                .as_object()
                .and_then(|o| o.get("contributors"))
                .and_then(JsonValue::as_array)
            else {
                continue;
            };
            for (c_idx, contrib) in contribs.iter().enumerate() {
                let Some(c_obj) = contrib.as_object() else {
                    continue;
                };
                let prefix = format!("rowLineages[{r_idx}].contributors[{c_idx}]");
                if let Some(lg) = c_obj.get("leftGrain") {
                    validate_grain_key_json(lg, &format!("{prefix}.leftGrain"))?;
                }
                if let Some(ev) = c_obj.get("evidence").and_then(JsonValue::as_object) {
                    if let Some(rg) = ev.get("rightGrain") {
                        validate_grain_key_json(rg, &format!("{prefix}.evidence.rightGrain"))?;
                    }
                    if let Some(dk) = ev.get("demandedKey") {
                        validate_join_key_tuple_json(
                            dk,
                            &format!("{prefix}.evidence.demandedKey"),
                        )?;
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_join_key_tuple_json(val: &JsonValue, path: &str) -> Result<(), JoinReceiptError> {
    if let Some(comps) = val
        .as_object()
        .and_then(|o| o.get("components"))
        .and_then(JsonValue::as_array)
    {
        for (idx, comp) in comps.iter().enumerate() {
            validate_two_key_object(comp, "kind", "value", &format!("{path}.components[{idx}]"))?;
        }
    }
    Ok(())
}

fn validate_grain_key_json(val: &JsonValue, path: &str) -> Result<(), JoinReceiptError> {
    if let Some(vals) = val
        .as_object()
        .and_then(|o| o.get("values"))
        .and_then(JsonValue::as_array)
    {
        for (idx, item) in vals.iter().enumerate() {
            let item_path = format!("{path}.values[{idx}]");
            let obj = validate_two_key_object(item, "kind", "value", &item_path)?;
            if obj.get("kind").and_then(JsonValue::as_str) == Some("exact_rational")
                && let Some(rat_val) = obj.get("value")
            {
                let _ =
                    validate_two_key_object(rat_val, "num", "den", &format!("{item_path}.value"))?;
            }
        }
    }
    Ok(())
}

fn validate_two_key_object<'a>(
    val: &'a JsonValue,
    key_a: &str,
    key_b: &str,
    path: &str,
) -> Result<&'a serde_json::Map<String, JsonValue>, JoinReceiptError> {
    let Some(obj) = val.as_object() else {
        return Err(JoinReceiptError::Codec {
            detail: format!("{path}: expected JSON object with keys \"{key_a}\" and \"{key_b}\""),
        });
    };
    if obj.len() != 2 || !obj.contains_key(key_a) || !obj.contains_key(key_b) {
        return Err(JoinReceiptError::Codec {
            detail: format!("{path}: object must contain only keys \"{key_a}\" and \"{key_b}\""),
        });
    }
    Ok(obj)
}

/// Converts a JSON value to a deterministic error detail if safe integer bounds fail.
pub(crate) fn check_safe_u64(value: u64, field: &str) -> Result<(), JoinReceiptError> {
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    if value > max_safe {
        return Err(JoinReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: format!("integer {value} exceeds IEEE-754 safe integer bound {max_safe}"),
        });
    }
    Ok(())
}

/// Ensures every key/value inside `rows` serializes cleanly under G0 canonical rules.
pub(crate) fn validate_output_rows_wire(
    rows: &[JoinReceiptOutputRow],
) -> Result<(), JoinReceiptError> {
    for (row_idx, row) in rows.iter().enumerate() {
        for (col, val) in &row.fields {
            if col.trim().is_empty() || col.contains('\0') {
                return Err(JoinReceiptError::StructuralViolation {
                    field: format!("rows[{row_idx}].fields"),
                    reason: "column name must be non-blank and NUL-free".to_owned(),
                });
            }
            let ctx = format!("rows[{row_idx}].fields.{col}");
            let _: JsonValue =
                val.to_wire_json(&ctx)
                    .map_err(|err| JoinReceiptError::StructuralViolation {
                        field: ctx,
                        reason: err.to_string(),
                    })?;
        }
    }
    Ok(())
}
