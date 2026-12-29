//! `ken rehearse --cut <CUT> --overlay <OVERLAY>` subcommand (`RFC 09`, `B02`; `RFC 13`, `PR01`).
//!
//! Performs **Filter result rows** (`ken.rehearsal-receipt/v1`) over supplied baseline
//! rows and a verified receipt. Distinct from **Retract source assertion**
//! (`ken.assertion-overlay/v1`), which requires committed source history replay.

use std::collections::BTreeMap;
use std::fs;

use ken_canon::canonicalize_value_jcs;
use ken_exec::{
    CounterfactualOverlay, DerivationReceipt, ExecutionMetadata, REHEARSAL_RECEIPT_VERSION,
    RESULT_FILTER_OPERATION_LABEL, Row, Value, rehearse_counterfactual,
};
use ken_history::{ASSERTION_OVERLAY_VERSION, RETRACT_SOURCE_ASSERTION_LABEL};
use ken_numeric::{ExactBigInt, ExactBudget, ExactTracker};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CutFile {
    receipt: DerivationReceipt,
    rows: Vec<RowInput>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RowInput {
    fields: BTreeMap<String, JsonValue>,
    #[serde(default)]
    evidence_refs: Vec<String>,
}

/// Executes `ken rehearse --cut <CUT> --overlay <OVERLAY>` (or `--help`) and returns canonical JCS JSON.
///
/// # Errors
///
/// Returns `(&'static str, String)` on CLI usage, I/O, JSON decoding, baseline
/// verification, or rehearsal failures.
pub fn run_rehearse(args: &[String]) -> Result<String, (&'static str, String)> {
    if is_help_requested(args) {
        let help = json!({
            "command": "rehearse",
            "operationKind": RESULT_FILTER_OPERATION_LABEL,
            "wireFormat": REHEARSAL_RECEIPT_VERSION,
            "usage": "ken rehearse --cut <CUT> --overlay <OVERLAY>",
            "summary": "Filters supplied baseline result rows whose evidence references intersect the overlay without re-running Bronze-to-Silver resolution; whole grouped rows are dropped rather than recomputed from source history.",
            "distinctFrom": {
                "operationKind": RETRACT_SOURCE_ASSERTION_LABEL,
                "wireFormat": ASSERTION_OVERLAY_VERSION,
                "note": "Source-assertion retraction requires committed source history replay and never substitutes for result-row filtering."
            }
        });
        let bytes = canonicalize_value_jcs(&help).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        return String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()));
    }

    let (cut_path, overlay_path) = parse_rehearse_args(args)?;
    let cut: CutFile = load_json(&cut_path)?;
    let overlay: CounterfactualOverlay = load_json(&overlay_path)?;

    let tracker = ExactTracker::new(ExactBudget::default());
    let rows = decode_rows(&cut.rows, &tracker)?;

    let metadata = ExecutionMetadata {
        invocation_id: format!("rehearsal:{}", overlay.scenario_id),
        physical_plan_id: "ken-exec/rehearsal/v1".to_owned(),
        elapsed_ms: 0,
        cache_hit: false,
    };

    let outcome = rehearse_counterfactual(&cut.receipt, &rows, &overlay, metadata)
        .map_err(|e| ("REHEARSAL_ERROR", e.to_string()))?;

    let payload =
        serde_json::to_value(&outcome.receipt).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))
}

fn is_help_requested(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return true,
            "--cut" | "--overlay" => i += 2,
            _ => i += 1,
        }
    }
    false
}

fn parse_rehearse_args(args: &[String]) -> Result<(String, String), (&'static str, String)> {
    let mut cut = None;
    let mut overlay = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--cut" => cut = Some(val.clone()),
            "--overlay" => overlay = Some(val.clone()),
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }
    let cut = cut.ok_or_else(|| ("USAGE", "missing required --cut".to_owned()))?;
    let overlay = overlay.ok_or_else(|| ("USAGE", "missing required --overlay".to_owned()))?;
    Ok((cut, overlay))
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &str) -> Result<T, (&'static str, String)> {
    let raw = fs::read_to_string(path).map_err(|e| ("IO_ERROR", format!("{path}: {e}")))?;
    serde_json::from_str(&raw).map_err(|e| ("INVALID_JSON", format!("{path}: {e}")))
}

fn decode_rows(
    inputs: &[RowInput],
    tracker: &ExactTracker,
) -> Result<Vec<Row>, (&'static str, String)> {
    let mut out = Vec::with_capacity(inputs.len());
    for item in inputs {
        let mut fields = BTreeMap::new();
        for (k, v) in &item.fields {
            let val = match v {
                JsonValue::Null => Value::Null,
                JsonValue::Bool(b) => Value::Bool(*b),
                JsonValue::String(s) => Value::String(s.clone()),
                JsonValue::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        let bi = ExactBigInt::from_i128(i128::from(i), tracker)
                            .map_err(|e| ("NUMERIC_ERROR", e.to_string()))?;
                        Value::ExactInt(bi)
                    } else if let Some(f) = n.as_f64() {
                        Value::Binary64Finite(if f == 0.0 { 0.0 } else { f })
                    } else {
                        return Err(("INVALID_ROW", format!("unsupported number in field {k:?}")));
                    }
                }
                other => {
                    return Err((
                        "INVALID_ROW",
                        format!("unsupported JSON value in field {k:?}: {other}"),
                    ));
                }
            };
            fields.insert(k.clone(), val);
        }
        out.push(Row::with_evidence(fields, item.evidence_refs.clone()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_flag_is_not_matched_in_filename_value_position() {
        let args = vec![
            "--cut".to_owned(),
            "nonexistent_cut.json".to_owned(),
            "--overlay".to_owned(),
            "-h".to_owned(),
        ];
        let err = run_rehearse(&args).expect_err("must treat -h as overlay path, not --help");
        assert_eq!(err.0, "IO_ERROR");
    }
}
