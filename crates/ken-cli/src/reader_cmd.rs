//! `ken reader --carrier <PATH> --policy <POLICY_JSON> [--provider-config <CONFIG_JSON>] [--format auto|ken|html] [--export-fresh <OUT_KEN_PATH>] [--require-historical-trust]`
//! subcommand (`RFC 13` §5, `PR08`, `T13`).

use std::path::{Path, PathBuf};

use ken_canon::canonicalize_value_jcs;
use ken_cli::reader::{
    CONNECTED_READ_REPORT_VERSION, ConnectedReadLimits, LOCAL_PROVIDER_CONFIG_VERSION,
    ReadComparePathOptions, load_local_provider_config_path,
    read_and_compare_carrier_path_with_options,
};
use ken_cli::verify::{CarrierFormat, VERIFY_POLICY_VERSION, load_verify_policy_path};
use serde_json::json;

/// Outcome of executing `ken reader`.
pub struct ReaderCliOutcome {
    /// Canonical RFC 8785 JCS JSON output written to stdout.
    pub stdout_json: String,
    /// `true` iff offline verification passed and live source comparison succeeded (or ran offline-only).
    pub success: bool,
}

/// Executes `ken reader` and returns either a structured canonical JSON report (with its
/// exit-code pass flag) or a fatal CLI/transport/policy/config error tuple.
///
/// # Errors
///
/// Returns `(&'static str, String)` on CLI usage, unsafe file path (`O_NOFOLLOW`),
/// invalid policy/config, unchecked carrier refusal, or export-overwrite refusal.
pub fn run_reader(args: &[String]) -> Result<ReaderCliOutcome, (&'static str, String)> {
    if is_help_requested(args) {
        let help = json!({
            "command": "reader",
            "usage": "ken reader --carrier <PATH> --policy <POLICY_JSON> [--provider-config <CONFIG_JSON>] [--format auto|ken|html] [--export-fresh <OUT_KEN_PATH>] [--require-historical-trust]",
            "reportVersion": CONNECTED_READ_REPORT_VERSION,
            "policyVersion": VERIFY_POLICY_VERSION,
            "providerConfigVersion": LOCAL_PROVIDER_CONFIG_VERSION,
            "summary": "Separately launched trusted reader: imports checked .ken or .html carriers strictly as data (zero viewer script/WASM execution) and optionally compares against one locally configured and locally authorized Parley-vous source without mutating the pinned investigation."
        });
        let bytes = canonicalize_value_jcs(&help).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        let text = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
        return Ok(ReaderCliOutcome {
            stdout_json: text,
            success: true,
        });
    }

    let opts = parse_reader_args(args)?;
    let limits = ConnectedReadLimits::default();
    let policy = load_verify_policy_path(Path::new(&opts.policy_path), limits.verify)
        .map_err(|e| ("POLICY_ERROR", e.to_string()))?;
    let provider_config = match opts.provider_config_path.as_deref() {
        Some(path) => Some(
            load_local_provider_config_path(Path::new(path), limits)
                .map_err(|e| ("PROVIDER_CONFIG_ERROR", e.to_string()))?,
        ),
        None => None,
    };

    let mut protected_input_paths = vec![PathBuf::from(&opts.policy_path)];
    if let Some(path) = opts.provider_config_path.as_deref() {
        protected_input_paths.push(PathBuf::from(path));
    }

    let options = ReadComparePathOptions {
        format: opts.format,
        require_historical_trust: opts.require_historical_trust,
        export_fresh_path: opts.export_fresh_path.as_deref().map(Path::new),
        protected_input_paths,
        limits,
    };

    let report = read_and_compare_carrier_path_with_options(
        Path::new(&opts.carrier_path),
        &policy,
        provider_config.as_ref(),
        &options,
    )
    .map_err(|e| ("READER_ERROR", e.to_string()))?;

    let success = report.passed(opts.require_historical_trust);
    let payload = serde_json::to_value(&report).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;

    Ok(ReaderCliOutcome {
        stdout_json,
        success,
    })
}

struct ReaderCliArgs {
    carrier_path: String,
    policy_path: String,
    provider_config_path: Option<String>,
    format: CarrierFormat,
    export_fresh_path: Option<String>,
    require_historical_trust: bool,
}

fn is_help_requested(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return true,
            "--carrier" | "--policy" | "--provider-config" | "--format" | "--export-fresh" => {
                i += 2;
            }
            _ => i += 1,
        }
    }
    false
}

fn parse_reader_args(args: &[String]) -> Result<ReaderCliArgs, (&'static str, String)> {
    let mut carrier_path = None;
    let mut policy_path = None;
    let mut provider_config_path = None;
    let mut format = CarrierFormat::Auto;
    let mut export_fresh_path = None;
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
            "--provider-config" => provider_config_path = Some(val.clone()),
            "--export-fresh" => export_fresh_path = Some(val.clone()),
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

    Ok(ReaderCliArgs {
        carrier_path,
        policy_path,
        provider_config_path,
        format,
        export_fresh_path,
        require_historical_trust,
    })
}
