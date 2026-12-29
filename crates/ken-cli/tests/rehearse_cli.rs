//! Integration tests for `ken rehearse --cut <CUT> --overlay <OVERLAY>`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use ken_canon::domain_digest_hex;
use ken_exec::{
    DERIVATION_RECEIPT_DOMAIN, DERIVATION_RECEIPT_VERSION, DerivationReceipt, ExecutionMetadata,
    Row, Value, canonical_result_digest_hex,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, NumericProfile, profile_digest_hex,
};
use serde_json::{Value as JsonValue, json};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ken-rehearse-cli-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn build_valid_receipt(rows: &[Row], cut_digest: &str) -> DerivationReceipt {
    let numeric_profile_digest = profile_digest_hex(NumericProfile::ExactV1).expect("profile");
    let result_digest = canonical_result_digest_hex(rows).expect("result digest");
    let authorized_scope = vec!["repos".to_owned()];
    let lineage_refs = vec!["ev:1".to_owned(), "ev:2".to_owned()];
    let payload = json!({
        "authorizedScope": authorized_scope,
        "catalogDigest": "cat-cli-1",
        "cutDigest": cut_digest,
        "executionProfile": "ken.exec/v1",
        "lineageRefs": lineage_refs,
        "numericProfileDigest": numeric_profile_digest,
        "numericProfileId": EXACT_PROFILE_ID,
        "queryIrDigest": "ir-cli-1",
        "resultDigest": result_digest,
        "version": DERIVATION_RECEIPT_VERSION,
    });
    let derivation_digest =
        domain_digest_hex(DERIVATION_RECEIPT_DOMAIN, &payload).expect("derivation digest");

    DerivationReceipt {
        version: DERIVATION_RECEIPT_VERSION.to_owned(),
        derivation_digest,
        result_digest,
        query_ir_digest: "ir-cli-1".to_owned(),
        cut_digest: cut_digest.to_owned(),
        catalog_digest: "cat-cli-1".to_owned(),
        numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
        numeric_profile_digest,
        execution_profile: "ken.exec/v1".to_owned(),
        authorized_scope,
        lineage_refs,
        row_count: rows.len(),
        metadata: ExecutionMetadata {
            invocation_id: "inv-1".to_owned(),
            physical_plan_id: "p1".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    }
}

#[test]
fn cli_rehearse_emits_counterfactual_receipt_without_mutating_cut() {
    let dir = temp_dir("basic");
    let cut_path = dir.join("cut.json");
    let overlay_path = dir.join("overlay.json");

    let tracker = ExactTracker::new(ExactBudget::default());
    let rows = vec![
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("ken".to_owned())),
                (
                    "score".to_owned(),
                    Value::ExactInt(ExactBigInt::from_i128(10, &tracker).expect("10")),
                ),
            ]),
            vec!["ev:1".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("echo".to_owned())),
                (
                    "score".to_owned(),
                    Value::ExactInt(ExactBigInt::from_i128(20, &tracker).expect("20")),
                ),
            ]),
            vec!["ev:2".to_owned()],
        ),
    ];
    let receipt = build_valid_receipt(&rows, "cut-cli-pinned");

    let cut_json = json!({
        "receipt": receipt,
        "rows": [
            { "fields": { "repo": "ken", "score": 10 }, "evidenceRefs": ["ev:1"] },
            { "fields": { "repo": "echo", "score": 20 }, "evidenceRefs": ["ev:2"] }
        ]
    });
    let original_cut_bytes = serde_json::to_vec_pretty(&cut_json).expect("serialize cut");
    fs::write(&cut_path, &original_cut_bytes).expect("write cut");

    let overlay_json = json!({
        "scenarioId": "drop-ev2",
        "retractEvidenceRefs": ["ev:2"],
        "policyOverrides": { "trust": "strict" },
        "note": "Counterfactual without ev:2"
    });
    fs::write(
        &overlay_path,
        serde_json::to_vec_pretty(&overlay_json).expect("serialize overlay"),
    )
    .expect("write overlay");

    let output = Command::new(env!("CARGO_BIN_EXE_ken"))
        .args([
            "rehearse",
            "--cut",
            cut_path.to_str().expect("cut path utf8"),
            "--overlay",
            overlay_path.to_str().expect("overlay path utf8"),
        ])
        .output()
        .expect("run ken rehearse");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: JsonValue = serde_json::from_slice(&output.stdout).expect("parse json output");
    assert_eq!(parsed["isCounterfactual"], true);
    assert_eq!(parsed["scenarioId"], "drop-ev2");
    assert_eq!(parsed["cutDigest"], "cut-cli-pinned");
    assert_ne!(parsed["overlayDigest"], parsed["cutDigest"]);
    assert_eq!(parsed["baselineRowCount"], 2);
    assert_eq!(parsed["rehearsedRowCount"], 1);
    assert_eq!(parsed["retractedRowCount"], 1);
    assert_eq!(parsed["resultsChanged"], true);

    // Original cut file on disk is completely unchanged.
    let after_cut_bytes = fs::read(&cut_path).expect("read cut after");
    assert_eq!(after_cut_bytes, original_cut_bytes);
}

#[test]
fn cli_help_lists_rehearse() {
    let output = Command::new(env!("CARGO_BIN_EXE_ken"))
        .arg("--help")
        .output()
        .expect("run ken --help");
    assert!(output.status.success());
    let parsed: JsonValue = serde_json::from_slice(&output.stdout).expect("parse help json");
    let commands = parsed["commands"].as_array().expect("commands array");
    assert!(commands.iter().any(|c| c == "rehearse"));
}
