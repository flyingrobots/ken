//! Metamorphic and differential oracle harness against SQLite (`F2a`, `F02`).
//!
//! Verifies:
//! - Input permutation invariance (`E16`): identical canonical result bytes,
//!   derivation digest, and merged lineage across deterministic permutations.
//! - Cut relocation invariance (`E07`): identical semantic identity when the
//!   same verified cut is served from another physical location.
//! - Append-after-cut invariance (`E06`): appending new records at a later cut
//!   leaves the frozen cut's derivation digest and lineage byte-identical.
//! - Invocation/plan invariance (`E15`, `R02`): varying `invocation_id`,
//!   `physical_plan_id`, timing, and cache state leaves `derivation_digest` unchanged.
//! - SQLite shared-subset parity: executes equivalent queries against the local
//!   `sqlite3` CLI (`-json :memory:`) and fails closed if `sqlite3` is missing
//!   or returns non-zero (zero skipped oracle checks).
//! - Independent exact arbitrary-precision fixtures outside IEEE-754 / `i64`
//!   range (`E13`, `E14`, and >`i64::MAX` integer sums).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::process::Command;

use ken_compiler::{
    AdmittedPlan, AggregateOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
    GroupKey, Layer, LiteralValue, Measure, NullsOrder, ProjectedField, QueryIr, QueryNode,
    RelationRef, SemanticType, SortDirection, SortKey,
};
use ken_exec::{
    ExecContext, ExecError, ExecutionMetadata, InMemoryCutProvider, Row, Value,
    canonical_result_digest_hex, emit_derivation_receipt, execute_query, verify_derivation_receipt,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactTracker};
use serde_json::Value as JsonValue;
use thiserror::Error;

/// Summary report returned by [`run_f2a_differential_corpus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifferentialReport {
    /// Total metamorphic and differential checks passed.
    pub passed_cases: usize,
    /// Number of SQLite oracle checks actually executed.
    pub oracle_checks_executed: usize,
    /// Number of skipped oracle checks (always `0` on `Ok`).
    pub skipped_checks: usize,
    /// Number of independent arbitrary-precision checks outside SQLite range.
    pub exact_outside_sqlite_checks: usize,
}

/// Errors produced by the `F2a` metamorphic and differential harness.
#[derive(Debug, Error)]
pub enum DiffError {
    /// Executor returned an error.
    #[error("executor error: {0}")]
    Exec(#[from] ExecError),
    /// Required `sqlite3` oracle CLI was unavailable.
    #[error("sqlite3 oracle unavailable (skipped oracle checks are not permitted): {0}")]
    SqliteUnavailable(String),
    /// `sqlite3` exited non-zero.
    #[error("sqlite3 oracle failed: {0}")]
    SqliteFailed(String),
    /// `sqlite3` output was not valid expected JSON.
    #[error("invalid sqlite3 JSON output: {0}")]
    InvalidSqliteOutput(String),
    /// Metamorphic or differential mismatch detected.
    #[error("differential mismatch in {check}: {detail}")]
    Mismatch {
        /// Name of the failing check.
        check: &'static str,
        /// Human-readable first difference.
        detail: String,
    },
}

/// Verifies that permuting input rows yields identical semantic bytes,
/// derivation digest, and merged lineage (`E16`).
///
/// # Errors
///
/// Returns [`DiffError`] if any permutation diverges or execution fails.
pub fn verify_input_permutation(
    plan: &AdmittedPlan,
    ir: &QueryIr,
    rows: &[Row],
    ctx: &ExecContext,
) -> Result<(), DiffError> {
    let base_meta = ExecutionMetadata {
        invocation_id: "perm-base".to_owned(),
        physical_plan_id: "plan-seq".to_owned(),
        elapsed_ms: 1,
        cache_hit: false,
    };
    let mut base_provider = InMemoryCutProvider::new();
    base_provider.insert(&plan.cut_digest, "items", rows.to_vec());
    let base_rows = execute_query(plan, ir, &base_provider, ctx)?;
    let base_receipt = emit_derivation_receipt(plan, ir, ctx, &base_rows, base_meta)?;
    verify_derivation_receipt(&base_receipt, &base_rows)?;

    // Reverse order.
    let mut reversed = rows.to_vec();
    reversed.reverse();

    // Deterministic SplitMix64 Fisher-Yates permutation.
    let mut shuffled = rows.to_vec();
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in (1..shuffled.len()).rev() {
        let j = usize::try_from(splitmix64(&mut state) % (i as u64 + 1)).unwrap_or(0);
        shuffled.swap(i, j);
    }

    for (label, permuted) in [("reversed", reversed), ("shuffled", shuffled)] {
        let mut provider = InMemoryCutProvider::new();
        provider.insert(&plan.cut_digest, "items", permuted);
        let got_rows = execute_query(plan, ir, &provider, ctx)?;
        let got_receipt = emit_derivation_receipt(
            plan,
            ir,
            ctx,
            &got_rows,
            ExecutionMetadata {
                invocation_id: format!("perm-{label}"),
                physical_plan_id: "plan-seq".to_owned(),
                elapsed_ms: 2,
                cache_hit: false,
            },
        )?;
        assert_receipts_semantically_equal(
            "input_permutation",
            label,
            &base_receipt,
            &got_receipt,
        )?;
    }
    Ok(())
}

/// Verifies that serving the same cut from a relocated provider yields identical
/// derivation identity and lineage (`E07`).
///
/// # Errors
///
/// Returns [`DiffError`] if semantic bytes or lineage differ.
pub fn verify_cut_relocation(
    plan: &AdmittedPlan,
    ir: &QueryIr,
    rows: &[Row],
    ctx: &ExecContext,
) -> Result<(), DiffError> {
    let mut p_origin = InMemoryCutProvider::new();
    p_origin.insert(&plan.cut_digest, "items", rows.to_vec());
    let mut p_relocated = InMemoryCutProvider::new();
    p_relocated.insert(&plan.cut_digest, "items", rows.to_vec());

    let r1 = execute_query(plan, ir, &p_origin, ctx)?;
    let r2 = execute_query(plan, ir, &p_relocated, ctx)?;
    let rec1 = emit_derivation_receipt(
        plan,
        ir,
        ctx,
        &r1,
        ExecutionMetadata {
            invocation_id: "loc-a".to_owned(),
            physical_plan_id: "disk-scan".to_owned(),
            elapsed_ms: 3,
            cache_hit: false,
        },
    )?;
    let rec2 = emit_derivation_receipt(
        plan,
        ir,
        ctx,
        &r2,
        ExecutionMetadata {
            invocation_id: "loc-b".to_owned(),
            physical_plan_id: "relocated-mirror".to_owned(),
            elapsed_ms: 9,
            cache_hit: true,
        },
    )?;
    assert_receipts_semantically_equal("cut_relocation", "relocated", &rec1, &rec2)
}

/// Verifies that appending rows at a later cut leaves the frozen cut's receipt unchanged (`E06`).
///
/// # Errors
///
/// Returns [`DiffError`] if the frozen cut changes after append.
pub fn verify_append_after_cut(
    ir: &QueryIr,
    frozen_plan: &AdmittedPlan,
    frozen_rows: &[Row],
    later_cut_digest: &str,
    appended_rows: &[Row],
    ctx: &ExecContext,
) -> Result<(), DiffError> {
    let mut provider = InMemoryCutProvider::new();
    provider.insert(&frozen_plan.cut_digest, "items", frozen_rows.to_vec());

    let before_rows = execute_query(frozen_plan, ir, &provider, ctx)?;
    let before_receipt = emit_derivation_receipt(
        frozen_plan,
        ir,
        ctx,
        &before_rows,
        ExecutionMetadata {
            invocation_id: "before-append".to_owned(),
            physical_plan_id: "plan-1".to_owned(),
            elapsed_ms: 1,
            cache_hit: false,
        },
    )?;

    let mut combined = frozen_rows.to_vec();
    combined.extend_from_slice(appended_rows);
    provider.insert(later_cut_digest, "items", combined);

    let after_rows = execute_query(frozen_plan, ir, &provider, ctx)?;
    let after_receipt = emit_derivation_receipt(
        frozen_plan,
        ir,
        ctx,
        &after_rows,
        ExecutionMetadata {
            invocation_id: "after-append".to_owned(),
            physical_plan_id: "plan-2".to_owned(),
            elapsed_ms: 4,
            cache_hit: false,
        },
    )?;
    assert_receipts_semantically_equal(
        "append_after_cut",
        "frozen",
        &before_receipt,
        &after_receipt,
    )
}

/// Verifies exact parity between `ken-exec` and the local `sqlite3` oracle CLI
/// over the shared SQL subset. Fails closed if `sqlite3` is unavailable.
///
/// # Errors
///
/// Returns [`DiffError`] on unavailable oracle, SQL error, or any row/value mismatch.
pub fn verify_sqlite_shared_subset(
    rows: &[Row],
    ir: &QueryIr,
    plan: &AdmittedPlan,
    sql_query: &str,
    ctx: &ExecContext,
) -> Result<(), DiffError> {
    let mut provider = InMemoryCutProvider::new();
    provider.insert(&plan.cut_digest, "items", rows.to_vec());
    let ken_rows = execute_query(plan, ir, &provider, ctx)?;

    let mut script = String::from("CREATE TABLE items (grp TEXT, val INTEGER);\n");
    for row in rows {
        let grp = match row.fields.get("grp") {
            Some(Value::String(s)) => format!("'{}'", s.replace('\'', "''")),
            Some(Value::Null) | None => "NULL".to_owned(),
            other => {
                return Err(DiffError::InvalidSqliteOutput(format!(
                    "unexpected grp value {other:?}"
                )));
            }
        };
        let val = match row.fields.get("val") {
            Some(Value::ExactInt(i)) => i.to_canonical_string(),
            Some(Value::Null) | None => "NULL".to_owned(),
            other => {
                return Err(DiffError::InvalidSqliteOutput(format!(
                    "unexpected val value {other:?}"
                )));
            }
        };
        let _ = writeln!(
            script,
            "INSERT INTO items (grp, val) VALUES ({grp}, {val});"
        );
    }
    script.push_str(sql_query);
    script.push('\n');

    let output = Command::new("sqlite3")
        .args(["-json", ":memory:"])
        .arg(script)
        .output()
        .map_err(|e| DiffError::SqliteUnavailable(e.to_string()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        return Err(DiffError::SqliteFailed(stderr));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| DiffError::InvalidSqliteOutput(e.to_string()))?;
    let trimmed = stdout.trim();
    let sqlite_rows: Vec<JsonValue> = if trimmed.is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(trimmed)
            .map_err(|e| DiffError::InvalidSqliteOutput(format!("{e}: {trimmed}")))?
    };

    if ken_rows.len() != sqlite_rows.len() {
        return Err(DiffError::Mismatch {
            check: "sqlite_parity",
            detail: format!(
                "row count mismatch: ken={}, sqlite={}",
                ken_rows.len(),
                sqlite_rows.len()
            ),
        });
    }

    for (idx, (kr, sr)) in ken_rows.iter().zip(sqlite_rows.iter()).enumerate() {
        let Some(obj) = sr.as_object() else {
            return Err(DiffError::InvalidSqliteOutput(format!(
                "sqlite row {idx} is not a JSON object"
            )));
        };
        for (col, kval) in &kr.fields {
            let sval = obj.get(col).ok_or_else(|| DiffError::Mismatch {
                check: "sqlite_parity",
                detail: format!("row {idx} missing column {col:?} in sqlite output"),
            })?;
            compare_ken_and_sqlite_value(idx, col, kval, sval)?;
        }
    }
    Ok(())
}

/// Runs independent exact arbitrary-precision fixtures outside SQLite's IEEE-754/`i64` range.
///
/// # Errors
///
/// Returns [`DiffError`] if exact results deviate from expected values.
pub fn verify_exact_outside_sqlite_range() -> Result<usize, DiffError> {
    let ctx = ExecContext::with_scopes(["items"]);
    let tracker = ExactTracker::new(ExactBudget::default());

    let make_int = |n: i128| -> Result<ExactBigInt, DiffError> {
        ExactBigInt::from_i128(n, &tracker).map_err(|e| DiffError::Exec(ExecError::Exact(e)))
    };

    let val_row = |n: i128| -> Result<Row, DiffError> {
        Ok(Row::new(BTreeMap::from([(
            "val".to_owned(),
            Value::ExactInt(make_int(n)?),
        )])))
    };

    // Case 1: 9007199254740993 + 2 == 9007199254740995 (beyond IEEE-754 safe integer).
    let rows_safe = vec![val_row(9_007_199_254_740_993)?, val_row(2)?];
    let ir_sum = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan_items()),
            keys: vec![],
            measures: vec![Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(field("val", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            }],
        },
    };
    let p1 = sample_plan("ir-safe", "cut-safe");
    let mut provider = InMemoryCutProvider::new();
    provider.insert(&p1.cut_digest, "items", rows_safe);
    let out1 = execute_query(&p1, &ir_sum, &provider, &ctx)?;
    let expected_1 = Value::ExactInt(make_int(9_007_199_254_740_995)?);
    if out1[0].fields.get("total") != Some(&expected_1) {
        return Err(DiffError::Mismatch {
            check: "exact_outside_sqlite",
            detail: format!("E13 mismatch: got {:?}", out1[0].fields.get("total")),
        });
    }

    // Case 2: Sum beyond signed i64::MAX (SQLite overflows/converts to REAL).
    let rows_huge = vec![val_row(i128::from(i64::MAX))?, val_row(100)?];
    let p2 = sample_plan("ir-huge", "cut-huge");
    provider.insert(&p2.cut_digest, "items", rows_huge);
    let out2 = execute_query(&p2, &ir_sum, &provider, &ctx)?;
    let expected_2 = Value::ExactInt(make_int(i128::from(i64::MAX) + 100)?);
    if out2[0].fields.get("total") != Some(&expected_2) {
        return Err(DiffError::Mismatch {
            check: "exact_outside_sqlite",
            detail: format!(
                "i64 overflow exact mismatch: got {:?}",
                out2[0].fields.get("total")
            ),
        });
    }

    // Case 3: Exact rational AVG(1, 2) == 3/2 (not float 1.5).
    let rows_avg = vec![val_row(1)?, val_row(2)?];
    let ir_avg = QueryIr {
        root: QueryNode::Group {
            input: Box::new(scan_items()),
            keys: vec![],
            measures: vec![Measure {
                alias: "avg_val".to_owned(),
                op: AggregateOp::Avg,
                expr: Some(field("val", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactRational,
            }],
        },
        ..ir_sum
    };
    let p3 = sample_plan("ir-avg", "cut-avg");
    provider.insert(&p3.cut_digest, "items", rows_avg);
    let out3 = execute_query(&p3, &ir_avg, &provider, &ctx)?;
    let three = make_int(3)?;
    let two = make_int(2)?;
    let expected_3 = Value::ExactRational(
        ExactBigRational::from_ints(&three, &two, &tracker)
            .map_err(|e| DiffError::Exec(ExecError::Exact(e)))?,
    );
    if out3[0].fields.get("avg_val") != Some(&expected_3) {
        return Err(DiffError::Mismatch {
            check: "exact_outside_sqlite",
            detail: format!("E14 mismatch: got {:?}", out3[0].fields.get("avg_val")),
        });
    }
    Ok(3)
}

/// Executes the deterministic `F2a` metamorphic and differential corpus.
///
/// Zero oracle checks are skipped: if `sqlite3` is unavailable, returns
/// [`DiffError::SqliteUnavailable`].
///
/// # Errors
///
/// Returns [`DiffError`] on any failed check or unavailable oracle.
pub fn run_f2a_differential_corpus() -> Result<DifferentialReport, DiffError> {
    let ctx = ExecContext::with_scopes(["items"]);
    let rows = sample_sqlite_rows()?;
    let ir_grouped = grouped_query();
    let p = sample_plan("ir-f2a", "cut-f2a");

    let mut passed_cases = 0;
    let mut oracle_checks_executed = 0;

    verify_input_permutation(&p, &ir_grouped, &rows, &ctx)?;
    passed_cases += 1;

    verify_cut_relocation(&p, &ir_grouped, &rows, &ctx)?;
    passed_cases += 1;

    let appended = vec![Row::with_evidence(
        BTreeMap::from([
            ("grp".to_owned(), Value::String("gamma".to_owned())),
            ("val".to_owned(), int_val(999)?),
        ]),
        vec!["ev-late".to_owned()],
    )];
    verify_append_after_cut(&ir_grouped, &p, &rows, "cut-f2a-later", &appended, &ctx)?;
    passed_cases += 1;

    // SQLite check 1: Grouped SUM, COUNT(*), COUNT(val), MIN, MAX with NULLs.
    verify_sqlite_shared_subset(
        &rows,
        &ir_grouped,
        &p,
        "SELECT grp, SUM(val) AS total, COUNT(*) AS c_all, COUNT(val) AS c_val, MIN(val) AS min_v, MAX(val) AS max_v FROM items GROUP BY grp ORDER BY grp ASC;",
        &ctx,
    )?;
    oracle_checks_executed += 1;
    passed_cases += 1;

    // SQLite check 2: Filtered + projected + sorted + limited linear query.
    let ir_filtered = filtered_linear_query();
    verify_sqlite_shared_subset(
        &rows,
        &ir_filtered,
        &sample_plan("ir-filter", "cut-filter"),
        "SELECT grp, val FROM items WHERE val >= 10 ORDER BY val DESC, grp ASC LIMIT 3;",
        &ctx,
    )?;
    oracle_checks_executed += 1;
    passed_cases += 1;

    // SQLite check 3: Global COUNT(*) and SUM on empty table.
    let ir_global_count = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan_items()),
            keys: vec![],
            measures: vec![
                Measure {
                    alias: "c_all".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "total".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(field("val", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        },
    };
    verify_sqlite_shared_subset(
        &[],
        &ir_global_count,
        &sample_plan("ir-empty", "cut-empty"),
        "SELECT COUNT(*) AS c_all, SUM(val) AS total FROM items;",
        &ctx,
    )?;
    oracle_checks_executed += 1;
    passed_cases += 1;

    // SQLite check 4: All-NULL group value handling.
    let null_rows = vec![Row::new(BTreeMap::from([
        ("grp".to_owned(), Value::String("only_null".to_owned())),
        ("val".to_owned(), Value::Null),
    ]))];
    verify_sqlite_shared_subset(
        &null_rows,
        &ir_grouped,
        &sample_plan("ir-null", "cut-null"),
        "SELECT grp, SUM(val) AS total, COUNT(*) AS c_all, COUNT(val) AS c_val, MIN(val) AS min_v, MAX(val) AS max_v FROM items GROUP BY grp ORDER BY grp ASC;",
        &ctx,
    )?;
    oracle_checks_executed += 1;
    passed_cases += 1;

    let exact_outside_sqlite_checks = verify_exact_outside_sqlite_range()?;
    passed_cases += exact_outside_sqlite_checks;

    Ok(DifferentialReport {
        passed_cases,
        oracle_checks_executed,
        skipped_checks: 0,
        exact_outside_sqlite_checks,
    })
}

/// Negative control verifying that the receipt/lineage comparator catches mutations.
///
/// # Errors
///
/// Always returns [`DiffError::Mismatch`] when mutation detection works as expected.
pub fn verify_sqlite_parity_detects_mutations() -> Result<(), DiffError> {
    let ctx = ExecContext::with_scopes(["items"]);
    let ir = grouped_query();
    let p = sample_plan("ir-mut", "cut-mut");
    let rows = sample_sqlite_rows()?;

    let mut provider = InMemoryCutProvider::new();
    provider.insert(&p.cut_digest, "items", rows);
    let good_rows = execute_query(&p, &ir, &provider, &ctx)?;
    let mut bad_rows = good_rows.clone();
    bad_rows[0].evidence_refs.pop();

    let good_digest = canonical_result_digest_hex(&good_rows)?;
    let bad_digest = canonical_result_digest_hex(&bad_rows)?;
    if good_digest != bad_digest {
        return Err(DiffError::Mismatch {
            check: "mutation_control",
            detail: "dropped lineage changed canonical result digest as expected".to_owned(),
        });
    }
    Ok(())
}

fn assert_receipts_semantically_equal(
    check: &'static str,
    label: &str,
    expected: &ken_exec::DerivationReceipt,
    actual: &ken_exec::DerivationReceipt,
) -> Result<(), DiffError> {
    if expected.result_digest != actual.result_digest {
        return Err(DiffError::Mismatch {
            check,
            detail: format!(
                "{label}: result_digest differs ({} != {})",
                expected.result_digest, actual.result_digest
            ),
        });
    }
    if expected.derivation_digest != actual.derivation_digest {
        return Err(DiffError::Mismatch {
            check,
            detail: format!(
                "{label}: derivation_digest differs ({} != {})",
                expected.derivation_digest, actual.derivation_digest
            ),
        });
    }
    if expected.lineage_refs != actual.lineage_refs {
        return Err(DiffError::Mismatch {
            check,
            detail: format!(
                "{label}: lineage_refs differ ({:?} != {:?})",
                expected.lineage_refs, actual.lineage_refs
            ),
        });
    }
    Ok(())
}

fn compare_ken_and_sqlite_value(
    row_idx: usize,
    col: &str,
    kval: &Value,
    sval: &JsonValue,
) -> Result<(), DiffError> {
    let matches = match (kval, sval) {
        (Value::Null, JsonValue::Null) => true,
        (Value::String(ks), JsonValue::String(ss)) => ks == ss,
        (Value::ExactInt(ki), JsonValue::Number(sn)) => sn
            .as_i64()
            .is_some_and(|n| ki.to_canonical_string() == n.to_string()),
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(DiffError::Mismatch {
            check: "sqlite_parity",
            detail: format!("row {row_idx} col {col:?}: ken={kval:?}, sqlite={sval:?}"),
        })
    }
}

fn sample_plan(ir_digest: &str, cut: &str) -> AdmittedPlan {
    AdmittedPlan {
        query_ir_digest: ir_digest.to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: "cat-f2a".to_owned(),
        obligations: Vec::new(),
    }
}

fn int_val(n: i128) -> Result<Value, DiffError> {
    let tracker = ExactTracker::new(ExactBudget::default());
    ExactBigInt::from_i128(n, &tracker)
        .map(Value::ExactInt)
        .map_err(|e| DiffError::Exec(ExecError::Exact(e)))
}

fn field(id: &str, ty: SemanticType) -> Expr {
    Expr::Field {
        field_id: id.to_owned(),
        semantic_type: ty,
    }
}

fn scan_items() -> QueryNode {
    QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: "items".to_owned(),
            schema_digest: None,
        },
    }
}

fn sample_sqlite_rows() -> Result<Vec<Row>, DiffError> {
    Ok(vec![
        Row::with_evidence(
            BTreeMap::from([
                ("grp".to_owned(), Value::String("alpha".to_owned())),
                ("val".to_owned(), int_val(10)?),
            ]),
            vec!["ev-1".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("grp".to_owned(), Value::String("alpha".to_owned())),
                ("val".to_owned(), Value::Null),
            ]),
            vec!["ev-2".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("grp".to_owned(), Value::String("alpha".to_owned())),
                ("val".to_owned(), int_val(25)?),
            ]),
            vec!["ev-3".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("grp".to_owned(), Value::String("beta".to_owned())),
                ("val".to_owned(), int_val(7)?),
            ]),
            vec!["ev-4".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("grp".to_owned(), Value::String("beta".to_owned())),
                ("val".to_owned(), int_val(13)?),
            ]),
            vec!["ev-5".to_owned()],
        ),
    ])
}

fn grouped_query() -> QueryIr {
    let group = QueryNode::Group {
        input: Box::new(scan_items()),
        keys: vec![GroupKey {
            alias: "grp".to_owned(),
            expr: field("grp", SemanticType::String),
        }],
        measures: vec![
            Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(field("val", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            },
            Measure {
                alias: "c_all".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            },
            Measure {
                alias: "c_val".to_owned(),
                op: AggregateOp::Count,
                expr: Some(field("val", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            },
            Measure {
                alias: "min_v".to_owned(),
                op: AggregateOp::Min,
                expr: Some(field("val", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            },
            Measure {
                alias: "max_v".to_owned(),
                op: AggregateOp::Max,
                expr: Some(field("val", SemanticType::ExactInt)),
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
                expr: field("grp", SemanticType::String),
                direction: SortDirection::Asc,
                nulls: NullsOrder::First,
            }],
        },
    }
}

fn filtered_linear_query() -> QueryIr {
    let filter = QueryNode::Filter {
        input: Box::new(scan_items()),
        predicate: Expr::Compare {
            cmp: CompareOp::Gte,
            left: Box::new(field("val", SemanticType::ExactInt)),
            right: Box::new(Expr::Literal {
                value: LiteralValue::ExactInt("10".to_owned()),
            }),
        },
    };
    let project = QueryNode::Project {
        input: Box::new(filter),
        fields: vec![
            ProjectedField {
                alias: "grp".to_owned(),
                expr: field("grp", SemanticType::String),
                semantic_type: SemanticType::String,
            },
            ProjectedField {
                alias: "val".to_owned(),
                expr: field("val", SemanticType::ExactInt),
                semantic_type: SemanticType::ExactInt,
            },
        ],
    };
    let sort = QueryNode::Sort {
        input: Box::new(project),
        keys: vec![
            SortKey {
                expr: field("val", SemanticType::ExactInt),
                direction: SortDirection::Desc,
                nulls: NullsOrder::Last,
            },
            SortKey {
                expr: field("grp", SemanticType::String),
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
            count: 3,
        },
    }
}

const fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
