//! `ken publish <submit|recover|rollback|audit>` subcommand (`RFC 12` §6, `DC08`, `U13`).

use std::path::Path;

use ken_bundle::publisher::{ManagedPublicationGate, PublisherDeliveryWorker, PublisherStore};
use ken_canon::canonicalize_value_jcs;
use ken_cli::publish::{
    MANAGED_PUBLISH_CONFIG_VERSION, MANAGED_PUBLISH_REQUEST_VERSION, ManagedPublishLimits,
    load_managed_publish_config_path, load_secret_credential_path,
    read_privileged_audit_records_path, run_cli_submission_from_path,
};
use serde_json::json;

/// Outcome of executing `ken publish`.
pub struct PublishCliOutcome {
    /// Canonical RFC 8785 JCS JSON output written to stdout.
    pub stdout_json: String,
    /// `true` iff the operation succeeded (or `--help` was printed).
    pub success: bool,
}

/// Executes `ken publish` subcommands (`submit`, `recover`, `rollback`, `audit`).
///
/// # Errors
///
/// Returns `(&'static str, String)` on CLI usage or unsafe path errors (never echoing
/// protected markers or secret credentials).
pub fn run_publish(args: &[String]) -> Result<PublishCliOutcome, (&'static str, String)> {
    let Some(subcmd) = args.first().map(String::as_str) else {
        return render_help();
    };
    if subcmd == "--help" || subcmd == "-h" {
        return render_help();
    }
    match subcmd {
        "submit" => run_submit(&args[1..]),
        "recover" => run_recover(&args[1..]),
        "rollback" => run_rollback(&args[1..]),
        "audit" => run_audit(&args[1..]),
        other => Err((
            "USAGE",
            format!(
                "unknown publish subcommand {other:?}; expected submit, recover, rollback, or audit"
            ),
        )),
    }
}

fn render_help() -> Result<PublishCliOutcome, (&'static str, String)> {
    let help = json!({
        "command": "publish",
        "usage": "ken publish submit --config <CONFIG_JSON> --request <REQUEST_JSON> --out <RECIPIENT_FILE> [--submitter-credential-file <CRED_PATH>] [--audit-log <AUDIT_LOG_PATH>] | ken publish recover --config <CONFIG_JSON> --operator-credential-file <CRED_PATH> | ken publish rollback --config <CONFIG_JSON> --operator-credential-file <CRED_PATH> | ken publish audit --config <CONFIG_JSON> --audit-credential-file <CRED_PATH> --audit-log <AUDIT_LOG_PATH> [--request-id <ID>]",
        "configVersion": MANAGED_PUBLISH_CONFIG_VERSION,
        "requestVersion": MANAGED_PUBLISH_REQUEST_VERSION,
        "summary": "Opt-in managed publication CLI adapter routing submissions through the single authorized release gate and delivery worker; emits uniform RELEASE_BLOCKED on refusal and separates privileged audit access from recipient output."
    });
    let bytes = canonicalize_value_jcs(&help).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    Ok(PublishCliOutcome {
        stdout_json,
        success: true,
    })
}

fn run_submit(args: &[String]) -> Result<PublishCliOutcome, (&'static str, String)> {
    let mut config_path = None;
    let mut request_path = None;
    let mut out_path = None;
    let mut cred_path = None;
    let mut audit_log_path = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--help" || flag == "-h" {
            return render_help();
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--config" => config_path = Some(val.clone()),
            "--request" => request_path = Some(val.clone()),
            "--out" => out_path = Some(val.clone()),
            "--submitter-credential-file" => cred_path = Some(val.clone()),
            "--audit-log" => audit_log_path = Some(val.clone()),
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }

    let config_path =
        config_path.ok_or_else(|| ("USAGE", "missing required --config".to_owned()))?;
    let request_path =
        request_path.ok_or_else(|| ("USAGE", "missing required --request".to_owned()))?;
    let out_path = out_path.ok_or_else(|| ("USAGE", "missing required --out".to_owned()))?;

    let limits = ManagedPublishLimits::default();
    let config = load_managed_publish_config_path(Path::new(&config_path), limits)
        .map_err(|e| ("CONFIG_ERROR", e.to_string()))?;
    let cred = match cred_path.as_deref() {
        Some(p) => Some(
            load_secret_credential_path(Path::new(p), limits)
                .map_err(|e| ("CREDENTIAL_ERROR", e.to_string()))?,
        ),
        None => None,
    };

    let outcome = run_cli_submission_from_path(
        &config,
        Path::new(&request_path),
        Path::new(&out_path),
        cred.as_ref(),
        audit_log_path.as_deref().map(Path::new),
        limits,
    )
    .map_err(|e| ("PUBLISH_ERROR", e.to_string()))?;

    if let Some(warning) = outcome.audit_export_error.as_deref() {
        let warn_json = json!({
            "warning": "AUDIT_EXPORT_FAILED",
            "message": warning,
        });
        eprintln!("{warn_json}");
    }

    Ok(PublishCliOutcome {
        stdout_json: outcome.stdout_json,
        success: outcome.success,
    })
}

fn run_recover(args: &[String]) -> Result<PublishCliOutcome, (&'static str, String)> {
    let (config_path, cred_path) = match parse_operator_args(args)? {
        OperatorArgs::Help => return render_help(),
        OperatorArgs::Run {
            config_path,
            cred_path,
        } => (config_path, cred_path),
    };
    let limits = ManagedPublishLimits::default();
    let config = load_managed_publish_config_path(Path::new(&config_path), limits)
        .map_err(|e| ("CONFIG_ERROR", e.to_string()))?;
    let operator_cred = load_secret_credential_path(Path::new(&cred_path), limits)
        .map_err(|e| ("CREDENTIAL_ERROR", e.to_string()))?;
    if !config.to_gate_config().verify_operator(&operator_cred) {
        return Err(("UNAUTHORIZED", "unauthorized publisher operator".to_owned()));
    }
    let (_worker, report) = PublisherDeliveryWorker::open_and_reconcile(&config.store_root)
        .map_err(|e| ("RECOVER_ERROR", e.to_string()))?;
    let payload = serde_json::to_value(&report).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    Ok(PublishCliOutcome {
        stdout_json,
        success: true,
    })
}

fn run_rollback(args: &[String]) -> Result<PublishCliOutcome, (&'static str, String)> {
    let (config_path, cred_path) = match parse_operator_args(args)? {
        OperatorArgs::Help => return render_help(),
        OperatorArgs::Run {
            config_path,
            cred_path,
        } => (config_path, cred_path),
    };
    let limits = ManagedPublishLimits::default();
    let config = load_managed_publish_config_path(Path::new(&config_path), limits)
        .map_err(|e| ("CONFIG_ERROR", e.to_string()))?;
    let operator_cred = load_secret_credential_path(Path::new(&cred_path), limits)
        .map_err(|e| ("CREDENTIAL_ERROR", e.to_string()))?;
    if !config.to_gate_config().verify_operator(&operator_cred) {
        return Err(("UNAUTHORIZED", "unauthorized publisher operator".to_owned()));
    }
    let store = PublisherStore::open(&config.store_root)
        .map_err(|_| ("STORE_ERROR", "publisher store unavailable".to_owned()))?;
    let gate = ManagedPublicationGate::new(
        PublisherDeliveryWorker::new(store.clone()),
        config.to_gate_config(),
    );
    let generation = gate
        .rollback_as_operator(&operator_cred)
        .map_err(|e| ("ROLLBACK_ERROR", e.to_string()))?;
    let snap = store
        .read_snapshot()
        .map_err(|_| ("STORE_ERROR", "publisher store unavailable".to_owned()))?;
    let payload = json!({
        "action": "rollback",
        "publicationEnabled": snap.publication_enabled(),
        "committedGeneration": generation,
        "preservedExposureCount": snap.total_exposure_count(),
        "preservedDecisionCount": snap.decisions().len(),
    });
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    Ok(PublishCliOutcome {
        stdout_json,
        success: true,
    })
}

fn run_audit(args: &[String]) -> Result<PublishCliOutcome, (&'static str, String)> {
    let mut config_path = None;
    let mut cred_path = None;
    let mut audit_log_path = None;
    let mut request_id_filter = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--help" || flag == "-h" {
            return render_help();
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--config" => config_path = Some(val.clone()),
            "--audit-credential-file" => cred_path = Some(val.clone()),
            "--audit-log" => audit_log_path = Some(val.clone()),
            "--request-id" => request_id_filter = Some(val.clone()),
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }

    let config_path =
        config_path.ok_or_else(|| ("USAGE", "missing required --config".to_owned()))?;
    let cred_path = cred_path.ok_or_else(|| {
        (
            "USAGE",
            "missing required --audit-credential-file".to_owned(),
        )
    })?;
    let audit_log_path =
        audit_log_path.ok_or_else(|| ("USAGE", "missing required --audit-log".to_owned()))?;

    let limits = ManagedPublishLimits::default();
    let config = load_managed_publish_config_path(Path::new(&config_path), limits)
        .map_err(|e| ("CONFIG_ERROR", e.to_string()))?;
    let audit_cred = load_secret_credential_path(Path::new(&cred_path), limits)
        .map_err(|e| ("CREDENTIAL_ERROR", e.to_string()))?;
    let mut records = read_privileged_audit_records_path(
        &config,
        Path::new(&audit_log_path),
        &audit_cred,
        limits,
    )
    .map_err(|e| ("AUDIT_ERROR", e.to_string()))?;
    if let Some(filter) = request_id_filter.as_deref() {
        records.retain(|r| r.request_id == filter);
    }
    let payload = json!({
        "recordCount": records.len(),
        "records": records,
    });
    let bytes = canonicalize_value_jcs(&payload).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    let stdout_json = String::from_utf8(bytes).map_err(|e| ("CANON_ERROR", e.to_string()))?;
    Ok(PublishCliOutcome {
        stdout_json,
        success: true,
    })
}

enum OperatorArgs {
    Help,
    Run {
        config_path: String,
        cred_path: String,
    },
}

fn parse_operator_args(args: &[String]) -> Result<OperatorArgs, (&'static str, String)> {
    let mut config_path = None;
    let mut cred_path = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--help" || flag == "-h" {
            return Ok(OperatorArgs::Help);
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| ("USAGE", format!("missing value for flag {flag}")))?;
        match flag {
            "--config" => config_path = Some(val.clone()),
            "--operator-credential-file" => cred_path = Some(val.clone()),
            other => return Err(("USAGE", format!("unknown flag {other:?}"))),
        }
        i += 2;
    }
    let config_path =
        config_path.ok_or_else(|| ("USAGE", "missing required --config".to_owned()))?;
    let cred_path = cred_path.ok_or_else(|| {
        (
            "USAGE",
            "missing required --operator-credential-file".to_owned(),
        )
    })?;
    Ok(OperatorArgs::Run {
        config_path,
        cred_path,
    })
}
