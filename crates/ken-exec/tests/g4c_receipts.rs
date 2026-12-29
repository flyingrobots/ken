//! Integration tests for canonical derivation receipts and lineage (`G4c`: `Q09`, `Q11`, `R02`, `E15`).

use std::collections::BTreeMap;

use ken_compiler::{
    AdmittedPlan, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, GroupKey,
    Layer, Measure, QueryIr, QueryNode, RelationRef, SemanticType,
};
use ken_exec::{
    DERIVATION_RECEIPT_VERSION, ExecContext, ExecError, ExecutionMetadata, InMemoryCutProvider,
    Row, Value, canonical_result_digest_hex, emit_derivation_receipt, execute_query,
    verify_derivation_receipt,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID,
};

fn plan(ir_digest: &str, cut: &str, catalog: &str) -> AdmittedPlan {
    AdmittedPlan {
        query_ir_digest: ir_digest.to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: catalog.to_owned(),
        obligations: Vec::new(),
    }
}

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn sample_ir(profile: &str) -> QueryIr {
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: profile.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "repos".to_owned(),
                    schema_digest: None,
                },
            }),
            keys: vec![GroupKey {
                alias: "repo".to_owned(),
                expr: Expr::Field {
                    field_id: "repo".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![Measure {
                alias: "total_stars".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "stars".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        },
    }
}

fn sample_provider() -> InMemoryCutProvider {
    let mut provider = InMemoryCutProvider::new();
    provider.insert(
        "cut-1",
        "repos",
        vec![
            Row::with_evidence(
                BTreeMap::from([
                    ("repo".to_owned(), Value::String("ken".to_owned())),
                    ("stars".to_owned(), int_val(10)),
                ]),
                vec!["ev-b".to_owned(), "ev-a".to_owned()],
            ),
            Row::with_evidence(
                BTreeMap::from([
                    ("repo".to_owned(), Value::String("ken".to_owned())),
                    ("stars".to_owned(), int_val(5)),
                ]),
                vec!["ev-a".to_owned(), "ev-c".to_owned()],
            ),
        ],
    );
    provider
}

#[test]
fn e15_different_invocation_ids_and_physical_plans_yield_identical_derivation_digest() {
    let provider = sample_provider();
    let ir = sample_ir(EXACT_PROFILE_ID);
    let p = plan("ir-1", "cut-1", "cat-1");
    let ctx = ExecContext::with_scopes(["repos"]);
    let rows = execute_query(&p, &ir, &provider, &ctx).unwrap();

    let meta_a = ExecutionMetadata {
        invocation_id: "inv-0001".to_owned(),
        physical_plan_id: "hash-agg-v1".to_owned(),
        elapsed_ms: 12,
        cache_hit: false,
    };
    let meta_b = ExecutionMetadata {
        invocation_id: "inv-9999".to_owned(),
        physical_plan_id: "sort-agg-v2".to_owned(),
        elapsed_ms: 487,
        cache_hit: true,
    };

    let receipt_a = emit_derivation_receipt(&p, &ir, &ctx, &rows, meta_a).unwrap();
    let receipt_b = emit_derivation_receipt(&p, &ir, &ctx, &rows, meta_b).unwrap();

    assert_eq!(receipt_a.version, DERIVATION_RECEIPT_VERSION);
    assert_eq!(receipt_a.derivation_digest, receipt_b.derivation_digest);
    assert_eq!(receipt_a.result_digest, receipt_b.result_digest);
    assert_ne!(receipt_a.derivation_digest, receipt_a.result_digest);
    assert_eq!(receipt_a.lineage_refs, vec!["ev-a", "ev-b", "ev-c"]);
    assert_eq!(receipt_a.authorized_scope, vec!["repos"]);
    assert_eq!(receipt_a.row_count, 1);
    assert_ne!(
        receipt_a.metadata.invocation_id,
        receipt_b.metadata.invocation_id
    );

    verify_derivation_receipt(&receipt_a, &rows).unwrap();
    verify_derivation_receipt(&receipt_b, &rows).unwrap();
}

#[test]
fn r02_changed_cut_catalog_profile_scope_or_exec_profile_alters_derivation_digest() {
    let provider = sample_provider();
    let base_ir = sample_ir(EXACT_PROFILE_ID);
    let base_plan = plan("ir-1", "cut-1", "cat-1");
    let base_ctx = ExecContext::with_scopes(["repos"]);
    let rows = execute_query(&base_plan, &base_ir, &provider, &base_ctx).unwrap();
    let meta = ExecutionMetadata {
        invocation_id: "inv-1".to_owned(),
        physical_plan_id: "plan-1".to_owned(),
        elapsed_ms: 5,
        cache_hit: false,
    };
    let base =
        emit_derivation_receipt(&base_plan, &base_ir, &base_ctx, &rows, meta.clone()).unwrap();

    // Changed cut.
    let diff_cut = emit_derivation_receipt(
        &plan("ir-1", "cut-2", "cat-1"),
        &base_ir,
        &base_ctx,
        &rows,
        meta.clone(),
    )
    .unwrap();
    assert_ne!(base.derivation_digest, diff_cut.derivation_digest);
    assert_eq!(base.result_digest, diff_cut.result_digest);

    // Changed catalog.
    let diff_catalog = emit_derivation_receipt(
        &plan("ir-1", "cut-1", "cat-2"),
        &base_ir,
        &base_ctx,
        &rows,
        meta.clone(),
    )
    .unwrap();
    assert_ne!(base.derivation_digest, diff_catalog.derivation_digest);

    // Changed numeric profile.
    let diff_num = emit_derivation_receipt(
        &base_plan,
        &sample_ir(KEN_BINARY64_PROFILE_ID),
        &base_ctx,
        &rows,
        meta.clone(),
    )
    .unwrap();
    assert_ne!(base.derivation_digest, diff_num.derivation_digest);

    // Changed execution profile.
    let mut exec_ir = base_ir.clone();
    exec_ir.execution_profile = "ken.exec/v2".to_owned();
    let diff_exec =
        emit_derivation_receipt(&base_plan, &exec_ir, &base_ctx, &rows, meta.clone()).unwrap();
    assert_ne!(base.derivation_digest, diff_exec.derivation_digest);

    // Changed authorized scope.
    let wider_ctx = ExecContext::with_scopes(["repos", "issues"]);
    let diff_scope =
        emit_derivation_receipt(&base_plan, &base_ir, &wider_ctx, &rows, meta).unwrap();
    assert_ne!(base.derivation_digest, diff_scope.derivation_digest);
}

#[test]
fn q09_q11_tampered_rows_or_digest_fail_verification_and_zero_normalized() {
    let base_ir = sample_ir(EXACT_PROFILE_ID);
    let base_plan = plan("ir-1", "cut-1", "cat-1");
    let ctx = ExecContext::with_scopes(["repos"]);
    let rows = vec![Row::with_evidence(
        BTreeMap::from([("x".to_owned(), Value::Binary64Finite(-0.0))]),
        vec!["ev-2".to_owned(), "ev-1".to_owned()],
    )];
    let norm_rows = vec![Row::with_evidence(
        BTreeMap::from([("x".to_owned(), Value::Binary64Finite(0.0))]),
        vec!["ev-1".to_owned(), "ev-2".to_owned()],
    )];
    assert_eq!(
        canonical_result_digest_hex(&rows).unwrap(),
        canonical_result_digest_hex(&norm_rows).unwrap()
    );

    let meta = ExecutionMetadata {
        invocation_id: "inv-1".to_owned(),
        physical_plan_id: "plan-1".to_owned(),
        elapsed_ms: 1,
        cache_hit: false,
    };
    let receipt = emit_derivation_receipt(&base_plan, &base_ir, &ctx, &rows, meta).unwrap();

    // Tampered rows fail verification.
    let tampered_rows = vec![Row::with_evidence(
        BTreeMap::from([("x".to_owned(), Value::Binary64Finite(1.0))]),
        vec!["ev-1".to_owned(), "ev-2".to_owned()],
    )];
    assert!(matches!(
        verify_derivation_receipt(&receipt, &tampered_rows),
        Err(ExecError::ReceiptMismatch { .. })
    ));

    // Tampered derivation digest fails verification.
    let mut tampered_receipt = receipt;
    tampered_receipt.derivation_digest = "00".repeat(32);
    assert!(matches!(
        verify_derivation_receipt(&tampered_receipt, &rows),
        Err(ExecError::ReceiptMismatch { .. })
    ));
}
