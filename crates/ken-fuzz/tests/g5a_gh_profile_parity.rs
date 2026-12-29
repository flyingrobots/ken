//! Integration tests for frozen `gh-profile` SQLite parity runner (`G5a`: `D08`, `Q11`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

use ken_canon::domain_digest_hex;
use ken_catalog::load_catalog_v2_json;
use ken_compiler::{
    AdmittedPlan, AggregateOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
    GroupKey, Layer, LiteralValue, Measure, NullsOrder, ProjectedField, QueryIr, QueryNode,
    RelationRef, SemanticType, SortDirection, SortKey, query_ir_digest_hex,
};
use ken_exec::{
    ExecContext, ExecutionMetadata, InMemoryCutProvider, Row, Value, emit_derivation_receipt,
    eval_gold_ratio, execute_query, verify_derivation_receipt,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactTracker};
use serde_json::Value as JsonValue;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/gh-profile")
        .join(name)
}

fn load_json(name: &str) -> JsonValue {
    let raw = std::fs::read_to_string(fixture_path(name)).expect("fixture must exist");
    serde_json::from_str(&raw).expect("fixture must be valid JSON")
}

fn field(id: &str, ty: SemanticType) -> Expr {
    Expr::Field {
        field_id: id.to_owned(),
        semantic_type: ty,
    }
}

fn scan_repo_daily() -> QueryNode {
    QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: "gh_profile_repo_daily".to_owned(),
            schema_digest: None,
        },
    }
}

fn to_rows(cut: &JsonValue) -> Vec<Row> {
    let tracker = ExactTracker::new(ExactBudget::default());
    let arr = cut["rows"].as_array().expect("rows array");
    arr.iter()
        .map(|item| {
            let mut fields = BTreeMap::new();
            for col in ["day", "repo", "observed_at"] {
                fields.insert(
                    col.to_owned(),
                    Value::String(item[col].as_str().unwrap().to_owned()),
                );
            }
            for col in [
                "commits",
                "views",
                "clones",
                "unique_visitors",
                "unique_cloners",
            ] {
                let val = match item.get(col) {
                    Some(JsonValue::Number(n)) => Value::ExactInt(
                        ExactBigInt::from_i128(i128::from(n.as_i64().unwrap()), &tracker).unwrap(),
                    ),
                    Some(JsonValue::Null) | None => Value::Null,
                    other => panic!("unexpected value for {col}: {other:?}"),
                };
                fields.insert(col.to_owned(), val);
            }
            let evidence = item["evidenceRefs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect();
            Row::with_evidence(fields, evidence)
        })
        .collect()
}

fn run_sqlite(cut: &JsonValue, sql: &str) -> Vec<JsonValue> {
    let mut script = String::from(
        "CREATE TABLE gh_profile_repo_daily (\
         day TEXT, repo TEXT, observed_at TEXT, \
         commits INTEGER, views INTEGER, clones INTEGER, \
         unique_visitors INTEGER, unique_cloners INTEGER);\n",
    );
    for item in cut["rows"].as_array().unwrap() {
        let day = item["day"].as_str().unwrap();
        let repo = item["repo"].as_str().unwrap();
        let observed_at = item["observed_at"].as_str().unwrap();
        let commits = item["commits"].as_i64().unwrap();
        let views = item["views"].as_i64().unwrap();
        let clones = item["clones"]
            .as_i64()
            .map_or_else(|| "NULL".to_owned(), |v| v.to_string());
        let uv = item["unique_visitors"].as_i64().unwrap();
        let uc = item["unique_cloners"].as_i64().unwrap();
        let _ = writeln!(
            script,
            "INSERT INTO gh_profile_repo_daily VALUES ('{day}', '{repo}', '{observed_at}', {commits}, {views}, {clones}, {uv}, {uc});"
        );
    }
    script.push_str(sql);
    script.push('\n');

    let output = Command::new("sqlite3")
        .args(["-json", ":memory:"])
        .arg(script)
        .output()
        .expect("sqlite3 oracle must be available");
    assert!(
        output.status.success(),
        "sqlite3 failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(stdout.trim()).expect("sqlite3 must emit valid JSON")
}

fn assert_rows_match_sqlite(ken_rows: &[Row], sqlite_rows: &[JsonValue]) {
    assert_eq!(ken_rows.len(), sqlite_rows.len(), "row count mismatch");
    for (idx, (kr, sr)) in ken_rows.iter().zip(sqlite_rows.iter()).enumerate() {
        let obj = sr.as_object().expect("sqlite row object");
        for (col, kval) in &kr.fields {
            let sval = obj
                .get(col)
                .unwrap_or_else(|| panic!("row {idx} missing column {col}"));
            let ok = match (kval, sval) {
                (Value::Null, JsonValue::Null) => true,
                (Value::String(ks), JsonValue::String(ss)) => ks == ss,
                (Value::ExactInt(ki), JsonValue::Number(sn)) => sn
                    .as_i64()
                    .is_some_and(|n| ki.to_canonical_string() == n.to_string()),
                _ => false,
            };
            assert!(ok, "row {idx} col {col}: ken={kval:?}, sqlite={sval:?}");
        }
    }
}

fn rollup_ir() -> QueryIr {
    let group = QueryNode::Group {
        input: Box::new(scan_repo_daily()),
        keys: vec![GroupKey {
            alias: "repo".to_owned(),
            expr: field("repo", SemanticType::String),
        }],
        measures: vec![
            Measure {
                alias: "total_commits".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(field("commits", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            },
            Measure {
                alias: "total_views".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(field("views", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            },
            Measure {
                alias: "total_clones".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(field("clones", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            },
            Measure {
                alias: "day_rows".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            },
        ],
    };
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Sort {
            input: Box::new(group),
            keys: vec![SortKey {
                expr: field("repo", SemanticType::String),
                direction: SortDirection::Asc,
                nulls: NullsOrder::First,
            }],
        },
    }
}

fn high_traffic_ir() -> QueryIr {
    let filter = QueryNode::Filter {
        input: Box::new(scan_repo_daily()),
        predicate: Expr::Compare {
            cmp: CompareOp::Gte,
            left: Box::new(field("views", SemanticType::ExactInt)),
            right: Box::new(Expr::Literal {
                value: LiteralValue::ExactInt("100".to_owned()),
            }),
        },
    };
    let project = QueryNode::Project {
        input: Box::new(filter),
        fields: vec![
            ProjectedField {
                alias: "day".to_owned(),
                expr: field("day", SemanticType::String),
                semantic_type: SemanticType::String,
            },
            ProjectedField {
                alias: "repo".to_owned(),
                expr: field("repo", SemanticType::String),
                semantic_type: SemanticType::String,
            },
            ProjectedField {
                alias: "views".to_owned(),
                expr: field("views", SemanticType::ExactInt),
                semantic_type: SemanticType::ExactInt,
            },
        ],
    };
    let sort = QueryNode::Sort {
        input: Box::new(project),
        keys: vec![
            SortKey {
                expr: field("views", SemanticType::ExactInt),
                direction: SortDirection::Desc,
                nulls: NullsOrder::Last,
            },
            SortKey {
                expr: field("repo", SemanticType::String),
                direction: SortDirection::Asc,
                nulls: NullsOrder::First,
            },
        ],
    };
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Limit {
            input: Box::new(sort),
            count: 5,
        },
    }
}

#[test]
fn g5a_frozen_gh_profile_cut_matches_rebuilt_sqlite_and_captured_digests() {
    let catalog_raw = std::fs::read_to_string(fixture_path("catalog_v2.json")).unwrap();
    let catalog = load_catalog_v2_json(&catalog_raw).expect("valid gh-profile catalog v2");
    let catalog_digest = domain_digest_hex(
        "wesley-data-catalog/v2",
        &serde_json::from_str::<JsonValue>(&catalog_raw).unwrap(),
    )
    .unwrap();
    assert_eq!(catalog.relations.len(), 3);

    let cut = load_json("frozen_cut.json");
    let cut_digest = domain_digest_hex("ken.frozen-cut/v1", &cut).unwrap();
    let rows = to_rows(&cut);

    let mut provider = InMemoryCutProvider::new();
    provider.insert(&cut_digest, "gh_profile_repo_daily", rows.clone());
    let ctx = ExecContext::with_scopes(["gh_profile_repo_daily"]);

    // Query 1: per-repo rollup (additive sums + count).
    let ir1 = rollup_ir();
    let p1 = AdmittedPlan {
        query_ir_digest: query_ir_digest_hex(&ir1).unwrap(),
        cut_digest: cut_digest.clone(),
        catalog_digest: catalog_digest.clone(),
        obligations: Vec::new(),
    };
    let ken_rollup = execute_query(&p1, &ir1, &provider, &ctx).unwrap();
    let sql_rollup = run_sqlite(
        &cut,
        "SELECT repo, SUM(commits) AS total_commits, SUM(views) AS total_views, SUM(clones) AS total_clones, COUNT(*) AS day_rows FROM gh_profile_repo_daily GROUP BY repo ORDER BY repo ASC;",
    );
    assert_rows_match_sqlite(&ken_rollup, &sql_rollup);
    let rec1 = emit_derivation_receipt(
        &p1,
        &ir1,
        &ctx,
        &ken_rollup,
        ExecutionMetadata {
            invocation_id: "g5a-rollup".to_owned(),
            physical_plan_id: "ref-exec".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    )
    .unwrap();
    verify_derivation_receipt(&rec1, &ken_rollup).unwrap();

    // Query 2: high-traffic day filter.
    let ir2 = high_traffic_ir();
    let p2 = AdmittedPlan {
        query_ir_digest: query_ir_digest_hex(&ir2).unwrap(),
        cut_digest: cut_digest.clone(),
        catalog_digest,
        obligations: Vec::new(),
    };
    let ken_ht = execute_query(&p2, &ir2, &provider, &ctx).unwrap();
    let sql_ht = run_sqlite(
        &cut,
        "SELECT day, repo, views FROM gh_profile_repo_daily WHERE views >= 100 ORDER BY views DESC, repo ASC LIMIT 5;",
    );
    assert_rows_match_sqlite(&ken_ht, &sql_ht);
    let rec2 = emit_derivation_receipt(
        &p2,
        &ir2,
        &ctx,
        &ken_ht,
        ExecutionMetadata {
            invocation_id: "g5a-ht".to_owned(),
            physical_plan_id: "ref-exec".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    )
    .unwrap();
    verify_derivation_receipt(&rec2, &ken_ht).unwrap();

    // Query 3: Gold clone_to_view_ratio across non-null cohorts:
    // (30+60+15+10+25) / (120+240+90+70+100) = 140 / 620 = 7 / 31.
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let ratio = eval_gold_ratio(&rows, "clones", "views", &mut tracker).unwrap();
    let seven = ExactBigInt::from_i128(7, &tracker).unwrap();
    let thirty_one = ExactBigInt::from_i128(31, &tracker).unwrap();
    assert_eq!(
        ratio,
        Value::ExactRational(ExactBigRational::from_ints(&seven, &thirty_one, &tracker).unwrap())
    );

    // Compare against captured expected outputs (no live DB, zero skipped checks).
    let expected = load_json("parity_expected.json");
    assert_eq!(expected["liveDatabaseUsed"].as_bool(), Some(false));
    assert_eq!(expected["skippedOracleChecks"].as_u64(), Some(0));
    assert_eq!(expected["cutDigest"].as_str(), Some(cut_digest.as_str()));
    assert_eq!(
        expected["queries"]["repo_rollup"]["resultDigest"].as_str(),
        Some(rec1.result_digest.as_str())
    );
    assert_eq!(
        expected["queries"]["repo_rollup"]["derivationDigest"].as_str(),
        Some(rec1.derivation_digest.as_str())
    );
    assert_eq!(
        expected["queries"]["high_traffic"]["resultDigest"].as_str(),
        Some(rec2.result_digest.as_str())
    );
    assert_eq!(
        expected["queries"]["high_traffic"]["derivationDigest"].as_str(),
        Some(rec2.derivation_digest.as_str())
    );
    assert_eq!(
        expected["queries"]["clone_to_view_ratio"]["exact"].as_str(),
        Some("7/31")
    );
}
