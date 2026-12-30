//! `ken verify --carrier <PATH> --policy <POLICY_JSON> [--format auto|ken|html] [--require-historical-trust]`
//! subcommand (`RFC 13` §4, `PR05`, `T09`).

use std::path::Path;

use ken_canon::canonicalize_value_jcs;
use ken_cli::verify::{
    CarrierFormat, REDACTED_FAILURE_DETAIL, VERIFICATION_REPORT_VERSION, VERIFY_POLICY_VERSION,
    VerifyLimits, load_verify_policy_path, verify_carrier_path,
};
use ken_compiler::DiagnosticDisclosurePolicy;
use serde_json::json;

/// Outcome of executing `ken verify`.
pub struct VerifyCliOutcome {
    /// Canonical RFC 8785 JCS JSON output written to stdout.
    pub stdout_json: String,
    /// `true` iff verification passed under the requested historical-trust policy.
    pub success: bool,
}

/// Executes `ken verify` and returns either a structured canonical JSON report (with its
/// exit-code pass flag) or a fatal CLI/transport/policy error tuple.
///
/// # Errors
///
/// Returns `(&'static str, String)` on CLI usage, unsafe file path (`O_NOFOLLOW`),
/// resource-limit overrun, invalid recipient policy, or unreadable/corrupt carrier.
pub fn run_verify(args: &[String]) -> Result<VerifyCliOutcome, (&'static str, String)> {
    if is_help_requested(args) {
        let help = json!({
            "command": "verify",
            "usage": "ken verify --carrier <PATH> --policy <POLICY_JSON> [--format auto|ken|html] [--require-historical-trust]",
            "reportVersion": VERIFICATION_REPORT_VERSION,
            "policyVersion": VERIFY_POLICY_VERSION,
            "summary": "Independently verifies either a .ken v2 binary carrier or an inert .html (ken.html-carrier/v1) carrier offline under recipient-controlled authority with expected outputs withheld from the evaluator."
        });
        let bytes = canonicalize_value_jcs(&help).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        let text = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        return Ok(VerifyCliOutcome {
            stdout_json: text,
            success: true,
        });
    }

    let opts = parse_verify_args(args)?;
    let limits = VerifyLimits::default();
    let policy = load_verify_policy_path(Path::new(&opts.policy_path), limits)
        .map_err(|e| ("POLICY_ERROR", e.to_string()))?;
    let report = verify_carrier_path(Path::new(&opts.carrier_path), opts.format, &policy, limits)
        .map_err(|e| {
        let detail = match policy.disclosure_policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => REDACTED_FAILURE_DETAIL.to_owned(),
            DiagnosticDisclosurePolicy::FullInternal => e.to_string(),
        };
        ("VERIFY_ERROR", detail)
    })?;

    let success = report.passed(opts.require_historical_trust);
    let payload = serde_json::to_value(&report).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;

    Ok(VerifyCliOutcome {
        stdout_json,
        success,
    })
}

/// Parsed CLI arguments for `ken verify`.
struct VerifyCliArgs {
    /// Path to the `.ken` or `.html` carrier file.
    carrier_path: String,
    /// Path to the recipient verification policy JSON file.
    policy_path: String,
    /// Explicit or auto-detected carrier format.
    format: CarrierFormat,
    /// Whether missing/withheld historical trust should fail the CLI exit code.
    require_historical_trust: bool,
}

/// Returns `true` when `--help` or `-h` appears as a flag rather than a flag value.
fn is_help_requested(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return true,
            "--carrier" | "--policy" | "--format" => i += 2,
            _ => i += 1,
        }
    }
    false
}

fn parse_verify_args(args: &[String]) -> Result<VerifyCliArgs, (&'static str, String)> {
    let mut carrier_path = None;
    let mut policy_path = None;
    let mut format = CarrierFormat::Auto;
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
            "--carrier" => carrier_path = Some(val.clone()),
            "--policy" => policy_path = Some(val.clone()),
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
    let policy_path =
        policy_path.ok_or_else(|| ("USAGE", "missing required --policy".to_owned()))?;
    Ok(VerifyCliArgs {
        carrier_path,
        policy_path,
        format,
        require_historical_trust,
    })
}
