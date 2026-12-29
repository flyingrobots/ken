//! Integration tests for `ken check-sql` CLI subcommand.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value as JsonValue, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("ken-cli-sql-{}-{label}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_catalog(dir: &std::path::Path) -> String {
    let path = dir.join("catalog.json");
    let catalog = json!({
        "relations": {
            "daily_traffic": {
                "grain": ["day", "repo"],
                "fields": {
                    "day": {
                        "quantityKind": "DateDay",
                        "unit": "date",
                        "temporalRole": "event_time",
                        "law": "non_additive",
                        "additiveAcross": []
                    },
                    "repo": {
                        "quantityKind": "RepoId",
                        "unit": "id",
                        "law": "non_additive",
                        "additiveAcross": []
                    },
                    "views": {
                        "quantityKind": "PageViewCount",
                        "unit": "count",
                        "law": "sum",
                        "additiveAcross": ["day", "repo"]
                    },
                    "unique_visitors": {
                        "quantityKind": "UniqueVisitorCount",
                        "unit": "count",
                        "law": "non_additive",
                        "additiveAcross": []
                    }
                }
            }
        }
    });
    fs::write(&path, serde_json::to_string_pretty(&catalog).unwrap()).unwrap();
    path.to_str().unwrap().to_owned()
}

fn run_check_sql(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ken"))
        .arg("check-sql")
        .args(args)
        .output()
        .expect("run ken binary")
}

#[test]
fn check_sql_emits_e042_for_non_additive_sum_and_accepts_valid_sql() {
    let dir = scratch_dir("e042");
    let cat = write_catalog(&dir);

    // 1. Non-additive SUM fails with E042 before any history I/O.
    let bad = run_check_sql(&[
        "--sql",
        "SELECT SUM(unique_visitors) FROM daily_traffic",
        "--catalog",
        &cat,
    ]);
    assert!(!bad.status.success());
    let bad_json: JsonValue = serde_json::from_slice(&bad.stderr).unwrap();
    assert_eq!(bad_json["error"], json!("E042"));
    assert!(
        bad_json["message"].as_str().unwrap().contains("E042"),
        "expected E042 in message: {bad_json}"
    );

    // 2. Additive SUM with GROUP BY passes.
    let good = run_check_sql(&[
        "--sql",
        "SELECT repo, SUM(views) AS total_views FROM daily_traffic GROUP BY repo",
        "--catalog",
        &cat,
    ]);
    assert!(good.status.success());
    let good_json: JsonValue = serde_json::from_slice(&good.stdout).unwrap();
    assert_eq!(good_json["status"], json!("ok"));
    assert_eq!(good_json["queryIrDigest"].as_str().unwrap().len(), 64);

    // 3. Parsing without catalog returns canonical IR.
    let parse_only = run_check_sql(&["--sql", "SELECT * FROM daily_traffic WHERE views > 0"]);
    assert!(parse_only.status.success());
    let parse_json: JsonValue = serde_json::from_slice(&parse_only.stdout).unwrap();
    assert_eq!(parse_json["status"], json!("ok"));
    assert_eq!(parse_json["ir"]["version"], json!("data-query-ir/v1"));

    // 4. Malformed SQL returns SQL_PARSE_ERROR.
    let invalid = run_check_sql(&["--sql", "SELECT FROM"]);
    assert!(!invalid.status.success());
    let invalid_json: JsonValue = serde_json::from_slice(&invalid.stderr).unwrap();
    assert_eq!(invalid_json["error"], json!("SQL_PARSE_ERROR"));
}
