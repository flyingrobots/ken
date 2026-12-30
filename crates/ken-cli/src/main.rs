//! `ken` CLI exposing `explain-delta` (`X4`, `X01`), `check-sql`, `rehearse`, `why` (`P4`, `W01`, `E23`), `verify` (`PR05`, `T09`), `reader` (`PR08`, `T13`), `ask` (`EF02`, `EF07`, `Z01`), and `compare` (`PR05` / `PR08`, `Z02`).

#![forbid(unsafe_code)]

mod ask_cmd;
mod compare_cmd;
mod cross_policy_cli;
mod reader_cmd;
mod rehearsal_cmd;
mod sql_cmd;
mod verify_cmd;
mod why;

use std::collections::BTreeMap;
use std::fs;
use std::process::ExitCode;

use ken_canon::canonicalize_value_jcs;
use ken_delta::{
    DeltaReport, OrderStatKind, explain_avg_delta, explain_order_stat_delta, explain_silver_delta,
    reconcile_additive_count, reconcile_additive_sum, refuse_unsupported_decomposition,
    validate_delta_contract,
};
use ken_exec::{
    DerivationReceipt, REHEARSAL_RECEIPT_VERSION, RESULT_FILTER_OPERATION_LABEL, Row, Value,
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
pub(crate) struct RowInput {
    pub(crate) fields: BTreeMap<String, JsonValue>,
    #[serde(default)]
    pub(crate) evidence_refs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QueryFile {
    mode: String,
    #[serde(default)]
    grain_fields: Vec<String>,
    #[serde(default)]
    group_field: Option<String>,
    #[serde(default)]
    measure_field: Option<String>,
    #[serde(default)]
    measure: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("verify") {
        return match verify_cmd::run_verify(&args[1..]) {
            Ok(outcome) => {
                println!("{}", outcome.stdout_json);
                if outcome.success {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err((code, msg)) => {
                let err_json = json!({
                    "error": code,
                    "message": msg,
                });
                eprintln!("{err_json}");
                ExitCode::FAILURE
            }
        };
    }
    if args.first().map(String::as_str) == Some("reader") {
        return match reader_cmd::run_reader(&args[1..]) {
            Ok(outcome) => {
                println!("{}", outcome.stdout_json);
                if outcome.success {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err((code, msg)) => {
                let err_json = json!({
                    "error": code,
                    "message": msg,
                });
                eprintln!("{err_json}");
                ExitCode::FAILURE
            }
        };
    }
    if args.first().map(String::as_str) == Some("ask") {
        return match ask_cmd::run_ask(&args[1..]) {
            Ok(outcome) => {
                println!("{}", outcome.stdout_json);
                if outcome.success {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err((code, msg)) => {
                let err_json = json!({
                    "error": code,
                    "message": msg,
                });
                eprintln!("{err_json}");
                ExitCode::FAILURE
            }
        };
    }
    if args.first().map(String::as_str) == Some("compare") {
        return match compare_cmd::run_compare(&args[1..]) {
            Ok(outcome) => {
                println!("{}", outcome.stdout_json);
                if outcome.success {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err((code, msg)) => {
                let err_json = json!({
                    "error": code,
                    "message": msg,
                });
                eprintln!("{err_json}");
                ExitCode::FAILURE
            }
        };
    }
    match run(&args) {
        Ok(json_out) => {
            println!("{json_out}");
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            let err_json = json!({
                "error": code,
                "message": msg,
            });
            eprintln!("{err_json}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run(args: &[String]) -> Result<String, (&'static str, String)> {
    let Some(cmd) = args.first() else {
        return Err((
            "USAGE",
            "usage: ken <explain-delta|check-sql|rehearse|why|verify|reader|ask|compare> ... (run `ken --help` for commands)"
                .to_owned(),
        ));
    };
    if cmd == "--help" || cmd == "-h" {
        return Ok(json!({
            "usage": "ken explain-delta --from <CUT_A> --to <CUT_B> --query <QUERY> [--allow-cross-policy] | ken check-sql --sql <SQL> [--catalog <CATALOG_JSON>] | ken rehearse --cut <CUT> --overlay <OVERLAY> | ken why ... | ken verify --carrier <PATH> --policy <POLICY_JSON> [--format auto|ken|html] [--require-historical-trust] | ken reader --carrier <PATH> --policy <POLICY_JSON> [--provider-config <CONFIG_JSON>] [--format auto|ken|html] [--export-fresh <OUT_KEN_PATH>] [--require-historical-trust] | ken ask --carrier <PATH> --sql <SQL> [--params <JSON>] [--params-file <PATH>] [--format auto|ken|html] [--preview] [--fact-selector <ID>] | ken compare --left <PATH> --right <PATH> --policy <POLICY_JSON> [--left-format auto|ken|html] [--right-format auto|ken|html] [--policy-mapping <MAPPING_JSON>] [--require-historical-trust]",
            "commands": ["explain-delta", "check-sql", "rehearse", "why", "verify", "reader", "ask", "compare"],
            "commandOperations": {
                "rehearse": {
                    "operationKind": RESULT_FILTER_OPERATION_LABEL,
                    "wireFormat": REHEARSAL_RECEIPT_VERSION,
                    "distinctFrom": {
                        "operationKind": RETRACT_SOURCE_ASSERTION_LABEL,
                        "wireFormat": ASSERTION_OVERLAY_VERSION
                    }
                }
            }
        })
        .to_string());
    }
    if cmd == "check-sql" {
        return sql_cmd::run_check_sql(&args[1..]);
    }
    if cmd == "rehearse" {
        return rehearsal_cmd::run_rehearse(&args[1..]);
    }
    if cmd == "why" {
        return why::run_why(&args[1..]);
    }
    if cmd != "explain-delta" {
        return Err(("UNKNOWN_COMMAND", format!("unknown command {cmd:?}")));
    }

    let (from_path, to_path, query_path, allow_cross_policy) =
        parse_explain_delta_args(&args[1..])?;
    let from_cut: CutFile = load_json(&from_path)?;
    let to_cut: CutFile = load_json(&to_path)?;
    let query: QueryFile = load_json(&query_path)?;

    let mut tracker = ExactTracker::new(ExactBudget::default());
    let from_rows = decode_rows(&from_cut.rows, &tracker)?;
    let to_rows = decode_rows(&to_cut.rows, &tracker)?;

    if !allow_cross_policy {
        validate_delta_contract(&from_cut.receipt, &to_cut.receipt)
            .map_err(|e| ("CONTRACT_MISMATCH", e.to_string()))?;
    }

    let grain_refs: Vec<&str> = query.grain_fields.iter().map(String::as_str).collect();
    let payload = if query.mode == "cross_policy" || (allow_cross_policy && query.mode == "silver")
    {
        cross_policy_cli::run_cross_policy(
            &from_cut.receipt,
            &from_rows,
            &to_cut.receipt,
            &to_rows,
            &grain_refs,
            allow_cross_policy,
        )?
    } else if allow_cross_policy {
        return Err((
            "INVALID_MODE",
            format!(
                "--allow-cross-policy is supported only for \"silver\" and \"cross_policy\" modes, got {:?}",
                query.mode
            ),
        ));
    } else {
        match query.mode.as_str() {
            "silver" => {
                let report = explain_silver_delta(
                    &from_cut.receipt,
                    &from_rows,
                    &to_cut.receipt,
                    &to_rows,
                    &grain_refs,
                )
                .map_err(|e| ("DELTA_ERROR", e.to_string()))?;
                encode_silver_report(&report)
            }
            "additive_sum" => {
                let group_field = req_field(query.group_field.as_deref(), "groupField")?;
                let measure_field = req_field(query.measure_field.as_deref(), "measureField")?;
                let report = reconcile_additive_sum(
                    &from_rows,
                    &to_rows,
                    &grain_refs,
                    group_field,
                    measure_field,
                    |_| true,
                    &mut tracker,
                )
                .map_err(|e| ("DELTA_ERROR", e.to_string()))?;
                json!({
                    "mode": "additive_sum",
                    "fromDerivationDigest": from_cut.receipt.derivation_digest,
                    "toDerivationDigest": to_cut.receipt.derivation_digest,
                    "allReconciled": report.all_reconciled,
                    "contributionCount": report.contributions.len(),
                    "groups": report.group_reconciliations.iter().map(|g| json!({
                        "groupKey": g.group_key,
                        "beforeTotal": g.before_total.as_ref().map(ExactBigInt::to_canonical_string),
                        "afterTotal": g.after_total.as_ref().map(ExactBigInt::to_canonical_string),
                        "expectedDelta": g.expected_delta.to_canonical_string(),
                        "sumOfContributions": g.sum_of_contributions.to_canonical_string(),
                        "reconciled": g.reconciled,
                    })).collect::<Vec<_>>(),
                })
            }
            "additive_count" => {
                let group_field = req_field(query.group_field.as_deref(), "groupField")?;
                let report = reconcile_additive_count(
                    &from_rows,
                    &to_rows,
                    &grain_refs,
                    group_field,
                    |_| true,
                    &mut tracker,
                )
                .map_err(|e| ("DELTA_ERROR", e.to_string()))?;
                json!({
                    "mode": "additive_count",
                    "fromDerivationDigest": from_cut.receipt.derivation_digest,
                    "toDerivationDigest": to_cut.receipt.derivation_digest,
                    "allReconciled": report.all_reconciled,
                    "contributionCount": report.contributions.len(),
                    "groups": report.group_reconciliations.iter().map(|g| json!({
                        "groupKey": g.group_key,
                        "beforeTotal": g.before_total.as_ref().map(ExactBigInt::to_canonical_string),
                        "afterTotal": g.after_total.as_ref().map(ExactBigInt::to_canonical_string),
                        "expectedDelta": g.expected_delta.to_canonical_string(),
                        "sumOfContributions": g.sum_of_contributions.to_canonical_string(),
                        "reconciled": g.reconciled,
                    })).collect::<Vec<_>>(),
                })
            }
            "avg" => {
                let measure_field = req_field(query.measure_field.as_deref(), "measureField")?;
                let delta = explain_avg_delta(&from_rows, &to_rows, measure_field, &mut tracker)
                    .map_err(|e| ("DELTA_ERROR", e.to_string()))?;
                json!({
                    "mode": "avg",
                    "fromDerivationDigest": from_cut.receipt.derivation_digest,
                    "toDerivationDigest": to_cut.receipt.derivation_digest,
                    "beforeNumerator": delta.before_numerator.to_canonical_string(),
                    "beforeDenominator": delta.before_denominator.to_canonical_string(),
                    "afterNumerator": delta.after_numerator.to_canonical_string(),
                    "afterDenominator": delta.after_denominator.to_canonical_string(),
                    "numeratorDelta": delta.numerator_delta.to_canonical_string(),
                    "denominatorDelta": delta.denominator_delta.to_canonical_string(),
                    "beforeAvg": delta.before_avg.map(|r| format!("{}/{}", r.num_string(), r.den_string())),
                    "afterAvg": delta.after_avg.map(|r| format!("{}/{}", r.num_string(), r.den_string())),
                    "hasUniquePerRowAttribution": delta.has_unique_per_row_attribution,
                })
            }
            "median" | "min" | "max" => {
                let kind = match query.mode.as_str() {
                    "median" => OrderStatKind::Median,
                    "min" => OrderStatKind::Min,
                    _ => OrderStatKind::Max,
                };
                let measure_field = req_field(query.measure_field.as_deref(), "measureField")?;
                let delta = explain_order_stat_delta(
                    kind,
                    &from_rows,
                    &to_rows,
                    &grain_refs,
                    measure_field,
                    &mut tracker,
                )
                .map_err(|e| ("DELTA_ERROR", e.to_string()))?;
                json!({
                    "mode": query.mode,
                    "fromDerivationDigest": from_cut.receipt.derivation_digest,
                    "toDerivationDigest": to_cut.receipt.derivation_digest,
                    "beforeValue": delta.before_value.as_ref().map(fmt_val),
                    "afterValue": delta.after_value.as_ref().map(fmt_val),
                    "addedContributors": delta.added_contributors,
                    "removedContributors": delta.removed_contributors,
                    "changedContributors": delta.changed_contributors,
                    "hasUniquePerRowAttribution": delta.has_unique_per_row_attribution,
                })
            }
            "unsupported" => {
                let measure = query.measure.as_deref().unwrap_or("unknown");
                let reason = query
                    .reason
                    .as_deref()
                    .unwrap_or("measure lacks a lawful per-row decomposition");
                let refused = refuse_unsupported_decomposition(
                    measure,
                    &from_cut.receipt,
                    &to_cut.receipt,
                    reason,
                );
                json!({
                    "code": refused.code,
                    "measure": refused.measure,
                    "fromDerivationDigest": refused.from_derivation_digest,
                    "toDerivationDigest": refused.to_derivation_digest,
                    "reason": refused.reason,
                })
            }
            other => return Err(("INVALID_MODE", format!("unsupported query mode {other:?}"))),
        }
    };

    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))
}

fn parse_explain_delta_args(
    args: &[String],
) -> Result<(String, String, String, bool), (&'static str, String)> {
    let mut from = None;
    let mut to = None;
    let mut query = None;
    let mut allow_cross_policy = false;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--allow-cross-policy" {
            allow_cross_policy = true;
            i += 1;
            continue;
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--from" => from = Some(val.clone()),
            "--to" => to = Some(val.clone()),
            "--query" => query = Some(val.clone()),
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }
    let from = from.ok_or_else(|| ("USAGE", "missing required --from".to_owned()))?;
    let to = to.ok_or_else(|| ("USAGE", "missing required --to".to_owned()))?;
    let query = query.ok_or_else(|| ("USAGE", "missing required --query".to_owned()))?;
    Ok((from, to, query, allow_cross_policy))
}

pub(crate) fn load_json<T: for<'de> Deserialize<'de>>(
    path: &str,
) -> Result<T, (&'static str, String)> {
    let raw = fs::read_to_string(path).map_err(|e| ("IO_ERROR", format!("{path}: {e}")))?;
    serde_json::from_str(&raw).map_err(|e| ("INVALID_JSON", format!("{path}: {e}")))
}

fn req_field<'a>(opt: Option<&'a str>, name: &str) -> Result<&'a str, (&'static str, String)> {
    opt.ok_or_else(|| ("INVALID_QUERY", format!("missing required field {name:?}")))
}

pub(crate) fn decode_rows(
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

fn encode_silver_report(report: &DeltaReport) -> JsonValue {
    json!({
        "version": report.version,
        "deltaDigest": report.delta_digest,
        "fromCutDigest": report.from_cut_digest,
        "toCutDigest": report.to_cut_digest,
        "fromDerivationDigest": report.from_derivation_digest,
        "toDerivationDigest": report.to_derivation_digest,
        "isZeroDelta": report.is_zero_delta,
        "transitionCount": report.transitions.len(),
        "transitions": report.transitions.iter().map(|t| json!({
            "grainKey": t.grain_key,
            "kind": format!("{:?}", t.kind),
            "beforeEvidence": t.before_evidence,
            "afterEvidence": t.after_evidence,
        })).collect::<Vec<_>>(),
    })
}

fn fmt_val(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        Value::ExactInt(i) => i.to_canonical_string(),
        Value::ExactRational(r) => format!("{}/{}", r.num_string(), r.den_string()),
        Value::Binary64Finite(f) => f.to_string(),
    }
}
