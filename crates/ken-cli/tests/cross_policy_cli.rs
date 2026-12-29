//! Integration tests for opt-in cross-policy `ken explain-delta` CLI mode.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value as JsonValue, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ken-cli-xpolicy-{}-{label}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_json(dir: &std::path::Path, name: &str, val: &JsonValue) -> String {
    let path = dir.join(name);
    fs::write(&path, serde_json::to_string_pretty(val).unwrap()).unwrap();
    path.to_str().unwrap().to_owned()
}

fn receipt(cut: &str, cat: &str, profile_id: &str, profile_digest: &str) -> JsonValue {
    json!({
        "version": "ken.derivation-receipt/v1",
        "derivationDigest": format!("drv-{cut}-{cat}-{profile_id}"),
        "resultDigest": format!("res-{cut}"),
        "queryIrDigest": "ir-1",
        "cutDigest": cut,
        "catalogDigest": cat,
        "numericProfileId": profile_id,
        "numericProfileDigest": profile_digest,
        "executionProfile": "ken.exec/v1",
        "authorizedScope": ["items"],
        "lineageRefs": ["ev-1"],
        "rowCount": 1,
        "metadata": {
            "invocationId": "inv-1",
            "physicalPlanId": "plan-1",
            "elapsedMs": 0,
            "cacheHit": false
        }
    })
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ken"))
        .args(args)
        .output()
        .expect("run ken binary")
}

#[test]
fn cli_refuses_mismatch_by_default_and_attributes_with_explicit_opt_in() {
    let dir = scratch_dir("opt-in");

    let cut_a = json!({
        "receipt": receipt("cut-a", "cat-v1", "bunny.exact/v1", "pdig-exact"),
        "rows": [
            { "fields": { "id": "r1", "val": 10 }, "evidenceRefs": ["ev-1"] }
        ]
    });
    let cut_cat = json!({
        "receipt": receipt("cut-a", "cat-v2", "bunny.exact/v1", "pdig-exact"),
        "rows": [
            { "fields": { "id": "r1", "val": 12 }, "evidenceRefs": ["ev-1"] }
        ]
    });
    let cut_num = json!({
        "receipt": receipt("cut-b", "cat-v1", "ken.binary64.finite/v1", "pdig-f64"),
        "rows": [
            { "fields": { "id": "r1", "val": 10.5 }, "evidenceRefs": ["ev-2"] }
        ]
    });

    let fa = write_json(&dir, "a.json", &cut_a);
    let fcat = write_json(&dir, "cat.json", &cut_cat);
    let fnum = write_json(&dir, "num.json", &cut_num);
    let q_silver = write_json(
        &dir,
        "q_silver.json",
        &json!({ "mode": "silver", "grainFields": ["id"] }),
    );
    let q_cross = write_json(
        &dir,
        "q_cross.json",
        &json!({ "mode": "cross_policy", "grainFields": ["id"] }),
    );

    // Default mode still refuses mismatched catalogDigest.
    let err_cat = run_cli(&[
        "explain-delta",
        "--from",
        &fa,
        "--to",
        &fcat,
        "--query",
        &q_silver,
    ]);
    assert!(!err_cat.status.success());
    let parsed_err: JsonValue = serde_json::from_slice(&err_cat.stderr).unwrap();
    assert_eq!(parsed_err["error"], json!("CONTRACT_MISMATCH"));

    // Default mode without --allow-cross-policy refuses mismatched numericProfileDigest
    // even when query mode is "cross_policy".
    let err_num = run_cli(&[
        "explain-delta",
        "--from",
        &fa,
        "--to",
        &fnum,
        "--query",
        &q_cross,
    ]);
    assert!(!err_num.status.success());
    let parsed_err_num: JsonValue = serde_json::from_slice(&err_num.stderr).unwrap();
    assert_eq!(parsed_err_num["error"], json!("CONTRACT_MISMATCH"));

    // Explicit opt-in attributes revised catalog definition cleanly.
    let ok_cat = run_cli(&[
        "explain-delta",
        "--from",
        &fa,
        "--to",
        &fcat,
        "--query",
        &q_cross,
        "--allow-cross-policy",
    ]);
    assert!(ok_cat.status.success());
    let parsed_cat: JsonValue = serde_json::from_slice(&ok_cat.stdout).unwrap();
    assert_eq!(parsed_cat["version"], json!("ken.cross-policy-delta/v1"));
    assert_eq!(parsed_cat["hasDefinitionChange"], json!(true));
    assert_eq!(parsed_cat["hasNumericProfileChange"], json!(false));
    assert_eq!(parsed_cat["hasObservationDelta"], json!(false));
    assert_eq!(parsed_cat["attributions"], json!(["definition_change"]));

    // Explicit opt-in on silver mode attributes mixed observation + numeric profile shift.
    let ok_num = run_cli(&[
        "explain-delta",
        "--from",
        &fa,
        "--to",
        &fnum,
        "--query",
        &q_silver,
        "--allow-cross-policy",
    ]);
    assert!(ok_num.status.success());
    let parsed_num: JsonValue = serde_json::from_slice(&ok_num.stdout).unwrap();
    assert_eq!(parsed_num["hasNumericProfileChange"], json!(true));
    assert_eq!(parsed_num["hasObservationDelta"], json!(true));
    assert_eq!(parsed_num["hasDefinitionChange"], json!(false));
    assert_eq!(
        parsed_num["attributions"],
        json!(["observation_delta", "numeric_profile_change"])
    );
}
