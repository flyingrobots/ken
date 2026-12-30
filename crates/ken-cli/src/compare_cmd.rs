//! `ken compare --left <PATH> --right <PATH> --policy <POLICY_JSON> [--left-format auto|ken|html] [--right-format auto|ken|html] [--policy-mapping <MAPPING_JSON>] [--require-historical-trust]`
//! subcommand (`Z02`, `RFC 13` §4–§5, `PR05` / `PR08`).

use std::path::Path;

use ken_canon::canonicalize_value_jcs;
use ken_cli::compare::{
    COMPARISON_REPORT_VERSION, ComparisonOptions, DEFAULT_MAX_POLICY_MAPPING_BYTES,
    POLICY_MAPPING_VERSION, compare_carriers_path, load_policy_mapping_path,
};
use ken_cli::verify::{
    CarrierFormat, VERIFY_POLICY_VERSION, VerifyLimits, load_verify_policy_path,
};
use serde_json::json;

/// Outcome of executing `ken compare`.
pub struct CompareCliOutcome {
    /// Canonical RFC 8785 JCS JSON output written to stdout.
    pub stdout_json: String,
    /// `true` iff both sides verified and comparison succeeded (`Reconciled` or `CrossPolicyMapped`).
    pub success: bool,
}

/// Executes `ken compare` and returns either a structured canonical JSON report (with its
/// exit-code pass flag) or a fatal CLI/policy/mapping error tuple.
///
/// # Errors
///
/// Returns `(&'static str, String)` on CLI usage, unsafe policy/mapping file path
/// (`O_NOFOLLOW`), or invalid recipient policy / malformed mapping JSON.
pub fn run_compare(args: &[String]) -> Result<CompareCliOutcome, (&'static str, String)> {
    if is_help_requested(args) {
        let help = json!({
            "command": "compare",
            "usage": "ken compare --left <PATH> --right <PATH> --policy <POLICY_JSON> [--left-format auto|ken|html] [--right-format auto|ken|html] [--policy-mapping <MAPPING_JSON>] [--require-historical-trust]",
            "reportVersion": COMPARISON_REPORT_VERSION,
            "policyVersion": VERIFY_POLICY_VERSION,
            "policyMappingVersion": POLICY_MAPPING_VERSION,
            "summary": "Privately compares two local .ken or .html investigation carriers strictly offline and strictly as data (zero viewer script/WASM execution), reauthorizing both sides, deriving a fresh two-sided footprint, and dispatching to ken-delta without discarding valid originals."
        });
        let bytes = canonicalize_value_jcs(&help).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        let text = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        return Ok(CompareCliOutcome {
            stdout_json: text,
            success: true,
        });
    }

    let opts = parse_compare_args(args)?;
    let limits = VerifyLimits::default();
    let policy = load_verify_policy_path(Path::new(&opts.policy_path), limits)
        .map_err(|e| ("POLICY_ERROR", e.to_string()))?;
    let policy_mapping = match opts.policy_mapping_path.as_deref() {
        Some(path) => Some(
            load_policy_mapping_path(Path::new(path), DEFAULT_MAX_POLICY_MAPPING_BYTES)
                .map_err(|e| ("POLICY_MAPPING_ERROR", e.to_string()))?,
        ),
        None => None,
    };

    let report = compare_carriers_path(
        Path::new(&opts.left_path),
        opts.left_format,
        Path::new(&opts.right_path),
        opts.right_format,
        &policy,
        &ComparisonOptions {
            require_historical_trust: opts.require_historical_trust,
            policy_mapping,
            limits,
        },
    )
    .map_err(|e| ("COMPARE_ERROR", e.to_string()))?;

    let success = report.succeeded();
    let payload = serde_json::to_value(&report).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;

    Ok(CompareCliOutcome {
        stdout_json,
        success,
    })
}

struct CompareCliArgs {
    left_path: String,
    right_path: String,
    policy_path: String,
    left_format: CarrierFormat,
    right_format: CarrierFormat,
    policy_mapping_path: Option<String>,
    require_historical_trust: bool,
}

fn is_help_requested(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return true,
            "--left" | "--right" | "--policy" | "--left-format" | "--right-format"
            | "--policy-mapping" => {
                i += 2;
            }
            _ => i += 1,
        }
    }
    false
}

fn parse_format(flag: &str, raw: &str) -> Result<CarrierFormat, (&'static str, String)> {
    match raw {
        "auto" => Ok(CarrierFormat::Auto),
        "ken" => Ok(CarrierFormat::Ken),
        "html" => Ok(CarrierFormat::Html),
        other => Err((
            "USAGE",
            format!("unsupported {flag} {other:?}; expected auto, ken, or html"),
        )),
    }
}

fn parse_compare_args(args: &[String]) -> Result<CompareCliArgs, (&'static str, String)> {
    let mut left_path = None;
    let mut right_path = None;
    let mut policy_path = None;
    let mut left_format = CarrierFormat::Auto;
    let mut right_format = CarrierFormat::Auto;
    let mut policy_mapping_path = None;
    let mut require_historical_trust = false;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--require-historical-trust" {
            require_historical_trust = true;
            i += 1;
            continue;
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--left" => left_path = Some(val.clone()),
            "--right" => right_path = Some(val.clone()),
            "--policy" => policy_path = Some(val.clone()),
            "--left-format" => left_format = parse_format("--left-format", val)?,
            "--right-format" => right_format = parse_format("--right-format", val)?,
            "--policy-mapping" => policy_mapping_path = Some(val.clone()),
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }

    let left_path = left_path.ok_or_else(|| ("USAGE", "missing required --left".to_owned()))?;
    let right_path = right_path.ok_or_else(|| ("USAGE", "missing required --right".to_owned()))?;
    let policy_path =
        policy_path.ok_or_else(|| ("USAGE", "missing required --policy".to_owned()))?;

    Ok(CompareCliArgs {
        left_path,
        right_path,
        policy_path,
        left_format,
        right_format,
        policy_mapping_path,
        require_historical_trust,
    })
}
