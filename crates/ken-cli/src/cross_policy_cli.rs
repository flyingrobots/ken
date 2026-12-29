//! CLI helper for opt-in cross-contract / cross-numeric-policy `explain-delta`.

use ken_delta::{CrossPolicyOptions, explain_cross_policy_delta};
use ken_exec::{DerivationReceipt, Row};
use serde_json::Value as JsonValue;

/// Runs opt-in cross-policy delta attribution and returns the JSON payload before JCS encoding.
pub(crate) fn run_cross_policy(
    from_receipt: &DerivationReceipt,
    from_rows: &[Row],
    to_receipt: &DerivationReceipt,
    to_rows: &[Row],
    grain_fields: &[&str],
    allow_cross_policy: bool,
) -> Result<JsonValue, (&'static str, String)> {
    let options = if allow_cross_policy {
        CrossPolicyOptions::all()
    } else {
        CrossPolicyOptions::strict()
    };
    let report = explain_cross_policy_delta(
        from_receipt,
        from_rows,
        to_receipt,
        to_rows,
        grain_fields,
        options,
    )
    .map_err(|e| {
        if allow_cross_policy {
            ("DELTA_ERROR", e.to_string())
        } else {
            ("CONTRACT_MISMATCH", e.to_string())
        }
    })?;
    Ok(report.to_json_value())
}
