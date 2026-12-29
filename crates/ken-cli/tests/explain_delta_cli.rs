//! Integration tests for `ken explain-delta` CLI subcommand (`X4`: `X01`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value as JsonValue, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("ken-cli-x4-{}-{label}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_json(dir: &std::path::Path, name: &str, val: &JsonValue) -> String {
    let path = dir.join(name);
    fs::write(&path, serde_json::to_string_pretty(val).unwrap()).unwrap();
    path.to_str().unwrap().to_owned()
}

fn receipt(cut: &str, cat: &str) -> JsonValue {
    json!({
        "version": "ken.derivation-receipt/v1",
        "derivationDigest": format!("drv-{cut}-{cat}"),
        "resultDigest": format!("res-{cut}"),
        "queryIrDigest": "ir-1",
        "cutDigest": cut,
        "catalogDigest": cat,
        "numericProfileId": "bunny.exact/v1",
        "numericProfileDigest": "pdig-exact",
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

fn run_cli(from: &str, to: &str, query: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ken"))
        .args([
            "explain-delta",
            "--from",
            from,
            "--to",
            to,
            "--query",
            query,
        ])
        .output()
        .expect("run ken binary")
}

#[test]
fn cli_handles_identical_additive_nonlinear_and_mismatched_inputs() {
    let dir = scratch_dir("all");

    let cut_a = json!({
        "receipt": receipt("cut-a", "cat-1"),
        "rows": [
            { "fields": { "id": "r1", "grp": "g1", "val": 10 }, "evidenceRefs": ["ev-1"] },
            { "fields": { "id": "r2", "grp": "g1", "val": 20 }, "evidenceRefs": ["ev-2"] }
        ]
    });
    let cut_b = json!({
        "receipt": receipt("cut-b", "cat-1"),
        "rows": [
            { "fields": { "id": "r1", "grp": "g1", "val": 15 }, "evidenceRefs": ["ev-1b"] },
            { "fields": { "id": "r2", "grp": "g2", "val": 20 }, "evidenceRefs": ["ev-2"] }
        ]
    });
    let cut_mismatch = json!({
        "receipt": receipt("cut-c", "cat-DIFFERENT"),
        "rows": []
    });

    let fa = write_json(&dir, "a.json", &cut_a);
    let fb = write_json(&dir, "b.json", &cut_b);
    let fc = write_json(&dir, "c.json", &cut_mismatch);

    // 1. Identical cuts -> zero delta.
    let q_silver = write_json(
        &dir,
        "q_silver.json",
        &json!({
            "mode": "silver",
            "grainFields": ["id"]
        }),
    );
    let out_id = run_cli(&fa, &fa, &q_silver);
    assert!(out_id.status.success());
    let parsed_id: JsonValue = serde_json::from_slice(&out_id.stdout).unwrap();
    assert_eq!(parsed_id["isZeroDelta"], json!(true));
    assert_eq!(parsed_id["transitionCount"], json!(0));

    // 2. Additive SUM with group move -> reconciled exact debit/credit.
    let q_sum = write_json(
        &dir,
        "q_sum.json",
        &json!({
            "mode": "additive_sum",
            "grainFields": ["id"],
            "groupField": "grp",
            "measureField": "val"
        }),
    );
    let out_sum = run_cli(&fa, &fb, &q_sum);
    assert!(out_sum.status.success());
    let parsed_sum: JsonValue = serde_json::from_slice(&out_sum.stdout).unwrap();
    assert_eq!(parsed_sum["allReconciled"], json!(true));

    // 3. Nonlinear AVG -> numerator/denominator deltas, no unique attribution.
    let q_avg = write_json(
        &dir,
        "q_avg.json",
        &json!({
            "mode": "avg",
            "measureField": "val"
        }),
    );
    let out_avg = run_cli(&fa, &fb, &q_avg);
    assert!(out_avg.status.success());
    let parsed_avg: JsonValue = serde_json::from_slice(&out_avg.stdout).unwrap();
    assert_eq!(parsed_avg["hasUniquePerRowAttribution"], json!(false));
    assert_eq!(parsed_avg["numeratorDelta"], json!("5"));

    // 4. Unsupported decomposition -> DECOMPOSITION_UNSUPPORTED.
    let q_unsup = write_json(
        &dir,
        "q_unsup.json",
        &json!({
            "mode": "unsupported",
            "measure": "p99",
            "reason": "no exact decomposition"
        }),
    );
    let out_unsup = run_cli(&fa, &fb, &q_unsup);
    assert!(out_unsup.status.success());
    let parsed_unsup: JsonValue = serde_json::from_slice(&out_unsup.stdout).unwrap();
    assert_eq!(parsed_unsup["code"], json!("DECOMPOSITION_UNSUPPORTED"));

    // 5. Mismatched catalog -> non-zero exit with CONTRACT_MISMATCH.
    let out_err = run_cli(&fa, &fc, &q_silver);
    assert!(!out_err.status.success());
    let parsed_err: JsonValue = serde_json::from_slice(&out_err.stderr).unwrap();
    assert_eq!(parsed_err["error"], json!("CONTRACT_MISMATCH"));
}
