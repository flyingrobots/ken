//! Integration tests for `ken why <result>` CLI subcommand (`P4`, `W01`, `E23`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_canon::domain_digest_hex;
use ken_exec::{
    DERIVATION_RECEIPT_DOMAIN, DERIVATION_RECEIPT_VERSION, Row, Value, canonical_result_digest_hex,
};
use ken_numeric::{ExactBigInt, ExactBudget, ExactTracker};
use serde_json::{Value as JsonValue, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("ken-cli-why-{}-{label}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_json(dir: &std::path::Path, name: &str, val: &JsonValue) -> String {
    let path = dir.join(name);
    fs::write(&path, serde_json::to_string_pretty(val).unwrap()).unwrap();
    path.to_str().unwrap().to_owned()
}

fn build_verified_result_json(
    cut_digest: &str,
    evidence: &JsonValue,
    exclusions: &JsonValue,
) -> JsonValue {
    let tracker = ExactTracker::new(ExactBudget::default());

    let mut f1 = BTreeMap::new();
    f1.insert("id".to_owned(), Value::String("r1".to_owned()));
    f1.insert(
        "amount".to_owned(),
        Value::ExactInt(ExactBigInt::from_i128(42, &tracker).unwrap()),
    );
    let first_row = Row::with_evidence(f1, vec!["ev-public-1".to_owned()]);

    let mut f2 = BTreeMap::new();
    f2.insert("id".to_owned(), Value::String("r2".to_owned()));
    f2.insert(
        "amount".to_owned(),
        Value::ExactInt(ExactBigInt::from_i128(99, &tracker).unwrap()),
    );
    let second_row = Row::with_evidence(f2, vec!["ev-secret-2".to_owned()]);

    let rows = vec![first_row, second_row];
    let result_digest = canonical_result_digest_hex(&rows).unwrap();
    let lineage_refs = vec!["ev-public-1".to_owned(), "ev-secret-2".to_owned()];
    let authorized_scope = vec!["items".to_owned()];

    let receipt_payload = json!({
        "authorizedScope": authorized_scope,
        "catalogDigest": "cat-1",
        "cutDigest": cut_digest,
        "executionProfile": "ken.exec/v1",
        "lineageRefs": lineage_refs,
        "numericProfileDigest": "pdig-exact",
        "numericProfileId": "bunny.exact/v1",
        "queryIrDigest": "ir-1",
        "resultDigest": result_digest,
        "version": DERIVATION_RECEIPT_VERSION,
    });
    let derivation_digest = domain_digest_hex(DERIVATION_RECEIPT_DOMAIN, &receipt_payload).unwrap();

    json!({
        "receipt": {
            "version": DERIVATION_RECEIPT_VERSION,
            "derivationDigest": derivation_digest,
            "resultDigest": result_digest,
            "queryIrDigest": "ir-1",
            "cutDigest": cut_digest,
            "catalogDigest": "cat-1",
            "numericProfileId": "bunny.exact/v1",
            "numericProfileDigest": "pdig-exact",
            "executionProfile": "ken.exec/v1",
            "authorizedScope": authorized_scope,
            "lineageRefs": lineage_refs,
            "rowCount": 2,
            "metadata": {
                "invocationId": "inv-1",
                "physicalPlanId": "plan-1",
                "elapsedMs": 1,
                "cacheHit": false
            }
        },
        "rows": [
            { "fields": { "id": "r1", "amount": 42 }, "evidenceRefs": ["ev-public-1"] },
            { "fields": { "id": "r2", "amount": 99 }, "evidenceRefs": ["ev-secret-2"] }
        ],
        "evidence": evidence,
        "exclusions": exclusions
    })
}

fn run_why(extra_args: &[&str]) -> std::process::Output {
    let mut args = vec!["why"];
    args.extend_from_slice(extra_args);
    Command::new(env!("CARGO_BIN_EXE_ken"))
        .args(args)
        .output()
        .expect("run ken why binary")
}

#[test]
fn why_authorized_human_and_json_show_observations_corrections_retractions_and_exclusions() {
    let dir = scratch_dir("authorized");
    let evidence = json!([
        {
            "factId": "fact-1",
            "disposition": "asserted",
            "winner": { "run": "r1", "seq": 2 },
            "winningEvidenceSha256": "sha-win-1",
            "considered": [
                { "run": "r1", "seq": 1 },
                { "run": "r1", "seq": 2 }
            ],
            "retracted": [
                { "run": "r1", "seq": 0 }
            ],
            "evidenceRefs": ["ev-public-1"]
        },
        {
            "factId": "fact-2",
            "disposition": "tombstoned",
            "winner": { "run": "r2", "seq": 1 },
            "considered": [
                { "run": "r2", "seq": 1 }
            ],
            "retracted": [],
            "evidenceRefs": ["ev-secret-2"]
        }
    ]);
    let exclusions = json!([
        {
            "subject": "fact-3",
            "reason": "outside effective window",
            "evidenceRef": "ev-public-1"
        }
    ]);
    let payload = build_verified_result_json("cut-why-1", &evidence, &exclusions);
    let path = write_json(&dir, "result.json", &payload);

    // Human-readable output (default authorized from receipt).
    let out_human = run_why(&[&path]);
    assert!(
        out_human.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_human.stderr)
    );
    let stdout_human = String::from_utf8(out_human.stdout).unwrap();
    assert!(stdout_human.contains("Derivation Receipt Verified"));
    assert!(stdout_human.contains("fact fact-1 [asserted] winner=r1:2"));
    assert!(stdout_human.contains("corrections (superseded): r1:1"));
    assert!(stdout_human.contains("retracted: r1:0"));
    assert!(stdout_human.contains("fact fact-2 [tombstoned] winner=r2:1"));
    assert!(stdout_human.contains("fact-3: outside effective window"));
    assert!(stdout_human.contains("ev-public-1"));
    assert!(stdout_human.contains("ev-secret-2"));

    // Deterministic JSON output with explicit full scope.
    let out_json_1 = run_why(&[
        &path,
        "--scope",
        "ev-public-1",
        "--scope",
        "ev-secret-2",
        "--json",
    ]);
    let out_json_2 = run_why(&[&path, "--scope", "ev-secret-2,ev-public-1", "--json"]);
    assert!(out_json_1.status.success());
    assert!(out_json_2.status.success());
    assert_eq!(out_json_1.stdout, out_json_2.stdout);

    let parsed: JsonValue = serde_json::from_slice(&out_json_1.stdout).unwrap();
    assert_eq!(parsed["version"], json!("ken.why/v1"));
    assert_eq!(parsed["receiptVerified"], json!(true));
    assert_eq!(parsed["allAuthorized"], json!(true));
    assert_eq!(parsed["observations"][0]["superseded"], json!(["r1:1"]));
    assert_eq!(parsed["observations"][0]["retracted"], json!(["r1:0"]));
    assert_eq!(
        parsed["observations"][1]["disposition"],
        json!("tombstoned")
    );
    assert_eq!(parsed["exclusions"][0]["subject"], json!("fact-3"));
}

#[test]
fn why_redacts_and_refuses_unauthorized_evidence_e23() {
    let dir = scratch_dir("unauth");
    let evidence = json!([
        {
            "factId": "fact-2",
            "disposition": "asserted",
            "winner": { "run": "r2", "seq": 1 },
            "winningEvidenceSha256": "secret-sha-value",
            "considered": [{ "run": "r2", "seq": 1 }],
            "retracted": [],
            "evidenceRefs": ["ev-secret-2"]
        }
    ]);
    let exclusions = json!([
        {
            "subject": "fact-9",
            "reason": "restricted",
            "evidenceRef": "ev-secret-2"
        }
    ]);
    let payload = build_verified_result_json("cut-why-2", &evidence, &exclusions);
    let path = write_json(&dir, "result.json", &payload);

    // Partial scope -> redaction mode (exit 0, no secret ID leaked).
    let out_redact = run_why(&[&path, "--scope", "ev-public-1", "--json"]);
    assert!(out_redact.status.success());
    let stdout_redact = String::from_utf8(out_redact.stdout).unwrap();
    assert!(!stdout_redact.contains("ev-secret-2"));
    assert!(!stdout_redact.contains("secret-sha-value"));
    assert!(stdout_redact.contains("<unauthorized>"));
    let parsed: JsonValue = serde_json::from_str(&stdout_redact).unwrap();
    assert_eq!(parsed["allAuthorized"], json!(false));

    // Partial scope with --refuse-unauthorized -> non-zero exit with E23.
    let out_refuse = run_why(&[&path, "--scope", "ev-public-1", "--refuse-unauthorized"]);
    assert!(!out_refuse.status.success());
    let stderr_refuse = String::from_utf8(out_refuse.stderr).unwrap();
    assert!(!stderr_refuse.contains("ev-secret-2"));
    let err_json: JsonValue = serde_json::from_str(&stderr_refuse).unwrap();
    assert_eq!(err_json["error"], json!("UNAUTHORIZED_LINEAGE"));
    assert!(err_json["message"].as_str().unwrap().contains("E23"));
}

#[test]
fn why_rejects_tampered_receipt() {
    let dir = scratch_dir("tampered");
    let mut payload = build_verified_result_json("cut-why-3", &json!([]), &json!([]));
    payload["receipt"]["derivationDigest"] = json!("deadbeef");
    let path = write_json(&dir, "tampered.json", &payload);

    let out = run_why(&[&path, "--json"]);
    assert!(!out.status.success());
    let err_json: JsonValue = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err_json["error"], json!("RECEIPT_MISMATCH"));
}
