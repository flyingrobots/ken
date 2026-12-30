//! `ken ask --carrier <PATH> --sql <SQL> [--params <JSON>] [--params-file <PATH>] [--format auto|ken|html] [--preview] [--fact-selector <ID>]`
//! subcommand (`Z01`, `RFC 10`, `EF02`, `EF07`).

use std::collections::BTreeMap;
use std::path::Path;

use ken_canon::canonicalize_value_jcs;
use ken_cli::ask::{
    DEFAULT_MAX_PARAMS_JSON_BYTES, OFFLINE_QUESTION_REPORT_VERSION, OfflineQuestionLimits,
    OfflineQuestionRequest, ask_carrier_path, parse_typed_parameters_json,
};
use ken_cli::verify::CarrierFormat;
use ken_cli::verify::io::read_regular_file_bounded;
use ken_wasm_core::ReaderCoverageStatus;
use serde_json::json;

/// Outcome of executing `ken ask`.
pub struct AskCliOutcome {
    /// Canonical RFC 8785 JCS JSON report written to stdout.
    pub stdout_json: String,
    /// `true` iff the question achieved `Established` coverage locally.
    pub success: bool,
}

/// Executes `ken ask` strictly offline against a `.ken` or `.html` portable carrier.
///
/// # Errors
///
/// Returns `(&'static str, String)` on CLI usage, unsafe file path (`O_NOFOLLOW`),
/// invalid parameters JSON, or corrupt carrier errors.
pub fn run_ask(args: &[String]) -> Result<AskCliOutcome, (&'static str, String)> {
    if is_help_requested(args) {
        let help = json!({
            "command": "ask",
            "usage": "ken ask --carrier <PATH> --sql <SQL> [--params <JSON>] [--params-file <PATH>] [--format auto|ken|html] [--preview] [--fact-selector <ID>]",
            "reportVersion": OFFLINE_QUESTION_REPORT_VERSION,
            "summary": "Evaluates a previously unseen SQL question strictly offline against a portable .ken or .html carrier using fresh footprint derivation and multi-segment coverage admission, preserving the parent carrier unchanged."
        });
        let bytes = canonicalize_value_jcs(&help).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        return Ok(AskCliOutcome {
            stdout_json,
            success: true,
        });
    }

    let opts = parse_ask_args(args)?;
    let parameters = match (&opts.params_json, &opts.params_file) {
        (Some(_), Some(_)) => {
            return Err((
                "USAGE",
                "specify at most one of --params or --params-file".to_owned(),
            ));
        }
        (Some(raw), None) => {
            parse_typed_parameters_json(raw).map_err(|e| ("PARAMS_ERROR", e.to_string()))?
        }
        (None, Some(path)) => {
            let bytes = read_regular_file_bounded(
                Path::new(path),
                DEFAULT_MAX_PARAMS_JSON_BYTES,
                "params_file_bytes",
            )
            .map_err(|e| ("PARAMS_ERROR", e.to_string()))?;
            let raw = std::str::from_utf8(&bytes)
                .map_err(|e| ("PARAMS_ERROR", format!("invalid UTF-8 in params file: {e}")))?;
            parse_typed_parameters_json(raw).map_err(|e| ("PARAMS_ERROR", e.to_string()))?
        }
        (None, None) => BTreeMap::new(),
    };

    let request = OfflineQuestionRequest {
        sql: opts.sql,
        parameters,
        preview: opts.preview,
        fact_selector: opts.fact_selector,
    };

    let record = ask_carrier_path(
        Path::new(&opts.carrier_path),
        opts.format,
        &request,
        OfflineQuestionLimits::default(),
    )
    .map_err(|e| ("ASK_ERROR", e.to_string()))?;

    let success =
        record.evidence_coverage_status == ReaderCoverageStatus::Established && !record.is_preview;
    let payload = serde_json::to_value(&record).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;

    Ok(AskCliOutcome {
        stdout_json,
        success,
    })
}

struct AskCliArgs {
    carrier_path: String,
    sql: String,
    params_json: Option<String>,
    params_file: Option<String>,
    format: CarrierFormat,
    preview: bool,
    fact_selector: Vec<String>,
}

fn is_help_requested(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return true,
            "--carrier" | "--sql" | "--params" | "--params-file" | "--format"
            | "--fact-selector" => i += 2,
            _ => i += 1,
        }
    }
    false
}

fn parse_ask_args(args: &[String]) -> Result<AskCliArgs, (&'static str, String)> {
    let mut carrier_path = None;
    let mut sql = None;
    let mut params_json = None;
    let mut params_file = None;
    let mut format = CarrierFormat::Auto;
    let mut preview = false;
    let mut fact_selector = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--preview" {
            preview = true;
            i += 1;
            continue;
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--carrier" => carrier_path = Some(val.clone()),
            "--sql" => sql = Some(val.clone()),
            "--params" => params_json = Some(val.clone()),
            "--params-file" => params_file = Some(val.clone()),
            "--fact-selector" => fact_selector.push(val.clone()),
            "--format" => {
                format = match val.as_str() {
                    "auto" => CarrierFormat::Auto,
                    "ken" => CarrierFormat::Ken,
                    "html" => CarrierFormat::Html,
                    other => {
                        return Err((
                            "USAGE",
                            format!("unsupported --format {other:?}; expected auto, ken, or html"),
                        ));
                    }
                };
            }
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }

    let carrier_path =
        carrier_path.ok_or_else(|| ("USAGE", "missing required --carrier".to_owned()))?;
    let sql = sql.ok_or_else(|| ("USAGE", "missing required --sql".to_owned()))?;
    Ok(AskCliArgs {
        carrier_path,
        sql,
        params_json,
        params_file,
        format,
        preview,
        fact_selector,
    })
}
