//! Integration tests for lineage inspector, `EXPLAIN DELTA` view, and G6 exam probes
//! (`G6c`: `W01`, `W02`, `Q10`, `E21`–`E24`).

use std::collections::{BTreeMap, BTreeSet};

use ken_bundle::{BundleError, BundleLimits, export_bundle, verify_bundle};
use ken_compiler::{
    AdmittedPlan, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer,
    Measure, QueryIr, QueryNode, RelationRef, SemanticType,
};
use ken_delta::TransitionKind;
use ken_exec::{
    DerivationReceipt, ExecContext, ExecError, ExecutionMetadata, InMemoryCutProvider, Row, Value,
    execute_with_budget,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactError, ExactTracker};
use ken_workbench::{
    InspectorError, REDACTED_EVIDENCE, build_explain_delta_view, inspect_lineage,
};

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn receipt(cut: &str) -> DerivationReceipt {
    DerivationReceipt {
        version: "ken.derivation-receipt/v1".to_owned(),
        derivation_digest: format!("drv-{cut}"),
        result_digest: format!("res-{cut}"),
        query_ir_digest: "ir-g6c".to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: "cat-g6c".to_owned(),
        numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
        numeric_profile_digest: "pdig-exact".to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        authorized_scope: vec!["items".to_owned()],
        lineage_refs: Vec::new(),
        row_count: 0,
        metadata: ExecutionMetadata {
            invocation_id: "inv-g6c".to_owned(),
            physical_plan_id: "plan-g6c".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    }
}

#[test]
fn w01_e23_lineage_inspector_and_explain_delta_view_redact_unauthorized_evidence() {
    let r_a = receipt("cut-a");
    let r_b = receipt("cut-b");
    let before = vec![Row::with_evidence(
        BTreeMap::from([
            ("id".to_owned(), Value::String("r1".to_owned())),
            ("val".to_owned(), int_val(10)),
        ]),
        vec!["ev-public".to_owned(), "ev-secret".to_owned()],
    )];
    let after = vec![Row::with_evidence(
        BTreeMap::from([
            ("id".to_owned(), Value::String("r1".to_owned())),
            ("val".to_owned(), int_val(25)),
        ]),
        vec!["ev-public".to_owned()],
    )];

    let auth = BTreeSet::from(["ev-public".to_owned()]);

    // Strict mode refuses unauthorized lineage (E23).
    assert_eq!(
        inspect_lineage("cut-a", 0, &before[0], &auth, true),
        Err(InspectorError::UnauthorizedLineage)
    );

    // Non-strict mode explicitly redacts unauthorized IDs without leaking them.
    let view = inspect_lineage("cut-a", 0, &before[0], &auth, false).unwrap();
    assert!(!view.all_authorized);
    assert_eq!(view.links[0].evidence_ref, "ev-public");
    assert!(view.links[0].authorized);
    assert_eq!(view.links[1].evidence_ref, REDACTED_EVIDENCE);
    assert!(!view.links[1].authorized);

    // EXPLAIN DELTA view links transitions only to authorized evidence.
    let delta_view =
        build_explain_delta_view(&r_a, &before, &r_b, &after, &["id"], &auth).unwrap();
    assert!(!delta_view.is_zero_delta);
    assert_eq!(delta_view.transitions.len(), 1);
    assert_eq!(delta_view.transitions[0].kind, TransitionKind::ChangedValue);
    assert_eq!(
        delta_view.transitions[0].before_evidence,
        vec!["ev-public", REDACTED_EVIDENCE]
    );
    assert_eq!(delta_view.transitions[0].after_evidence, vec!["ev-public"]);
}

#[test]
fn g6_exam_e21_budget_exhaustion_and_e24_tampered_bundle_fail_closed() {
    // E21: Budget exhausted mid-query yields typed failure.
    let rows: Vec<Row> = (0..6)
        .map(|i| Row::new(BTreeMap::from([("v".to_owned(), int_val(i))])))
        .collect();
    let mut provider = InMemoryCutProvider::new();
    provider.insert("cut-e21", "nums", rows);
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "nums".to_owned(),
                    schema_digest: None,
                },
            }),
            keys: vec![],
            measures: vec![Measure {
                alias: "s".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "v".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        },
    };
    let plan = AdmittedPlan {
        query_ir_digest: "ir".to_owned(),
        cut_digest: "cut-e21".to_owned(),
        catalog_digest: "cat".to_owned(),
        obligations: Vec::new(),
    };
    let ctx = ExecContext::with_scopes(["nums"]);
    let tight = ExactBudget {
        max_ops: 2,
        ..ExactBudget::default()
    };
    assert!(matches!(
        execute_with_budget(&plan, &ir, &provider, &ctx, tight),
        Err(ExecError::Exact(ExactError::BudgetExceeded {
            kind: "ops",
            ..
        }))
    ));

    // E24: Tampered portable bundle fails verification.
    let limits = BundleLimits::default();
    let files = BTreeMap::from([("query.ir.json".to_owned(), br#"{"v":1}"#.to_vec())]);
    let mut bundle = export_bundle(
        "c",
        "k",
        "q",
        EXACT_PROFILE_ID,
        DEFAULT_EXECUTION_PROFILE,
        "r",
        "l",
        files,
        &[],
        limits,
    )
    .unwrap();
    bundle.files[0].1[0] ^= 0xFF;
    assert!(matches!(
        verify_bundle(&bundle, limits),
        Err(BundleError::TamperedContent { .. })
    ));
}
