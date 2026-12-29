//! Integration tests for nonlinear measure delta reporting (`X3`: `X03`, `E20`).

use std::collections::BTreeMap;

use ken_delta::{
    CODE_DECOMPOSITION_UNSUPPORTED, DeltaError, OrderStatKind, explain_avg_delta,
    explain_order_stat_delta, explain_rank_boundary_delta, refuse_unsupported_decomposition,
};
use ken_exec::{DerivationReceipt, ExecutionMetadata, Row, Value};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactError, ExactTracker,
};

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn exact(n: i128) -> ExactBigInt {
    let tracker = ExactTracker::new(ExactBudget::default());
    ExactBigInt::from_i128(n, &tracker).unwrap()
}

fn rat(num: i128, den: i128) -> ExactBigRational {
    let tracker = ExactTracker::new(ExactBudget::default());
    let n = ExactBigInt::from_i128(num, &tracker).unwrap();
    let d = ExactBigInt::from_i128(den, &tracker).unwrap();
    ExactBigRational::from_ints(&n, &d, &tracker).unwrap()
}

fn mk_row(id: &str, val: i128) -> Row {
    Row::new(BTreeMap::from([
        ("id".to_owned(), Value::String(id.to_owned())),
        ("val".to_owned(), int_val(val)),
    ]))
}

fn dummy_receipt(drv: &str) -> DerivationReceipt {
    DerivationReceipt {
        version: "ken.derivation-receipt/v1".to_owned(),
        derivation_digest: drv.to_owned(),
        result_digest: format!("res-{drv}"),
        query_ir_digest: "ir-1".to_owned(),
        cut_digest: format!("cut-{drv}"),
        catalog_digest: "cat-1".to_owned(),
        numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
        numeric_profile_digest: "pdig-1".to_owned(),
        execution_profile: "ken.exec/v1".to_owned(),
        authorized_scope: vec!["items".to_owned()],
        lineage_refs: Vec::new(),
        row_count: 0,
        metadata: ExecutionMetadata {
            invocation_id: "inv-1".to_owned(),
            physical_plan_id: "plan-1".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    }
}

#[test]
fn x03_avg_delta_reports_numerator_and_denominator_without_fake_attribution() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let before = vec![mk_row("a", 1), mk_row("b", 2)]; // 3/2
    let after = vec![mk_row("a", 1), mk_row("b", 2), mk_row("c", 9)]; // 12/3 = 4/1

    let delta = explain_avg_delta(&before, &after, "val", &mut tracker).unwrap();
    assert_eq!(delta.before_numerator, exact(3));
    assert_eq!(delta.before_denominator, exact(2));
    assert_eq!(delta.after_numerator, exact(12));
    assert_eq!(delta.after_denominator, exact(3));
    assert_eq!(delta.numerator_delta, exact(9));
    assert_eq!(delta.denominator_delta, exact(1));
    assert_eq!(delta.before_avg, Some(rat(3, 2)));
    assert_eq!(delta.after_avg, Some(rat(4, 1)));
    assert!(!delta.has_unique_per_row_attribution);

    // Empty denominator yields None, not fabricated zero.
    let empty_delta = explain_avg_delta(&[], &after, "val", &mut tracker).unwrap();
    assert_eq!(empty_delta.before_avg, None);
    assert_eq!(empty_delta.after_avg, Some(rat(4, 1)));
}

#[test]
fn e20_median_min_max_report_contributors_and_no_unique_attribution() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let before = vec![mk_row("a", 10), mk_row("b", 20), mk_row("c", 30)];
    let after = vec![mk_row("a", 10), mk_row("b", 25), mk_row("d", 100)];

    let med = explain_order_stat_delta(
        OrderStatKind::Median,
        &before,
        &after,
        &["id"],
        "val",
        &mut tracker,
    )
    .unwrap();
    assert_eq!(med.before_value, Some(int_val(20)));
    assert_eq!(med.after_value, Some(int_val(25)));
    assert_eq!(med.added_contributors, vec!["id=d"]);
    assert_eq!(med.removed_contributors, vec!["id=c"]);
    assert_eq!(med.changed_contributors, vec!["id=b"]);
    assert!(!med.has_unique_per_row_attribution);

    let max = explain_order_stat_delta(
        OrderStatKind::Max,
        &before,
        &after,
        &["id"],
        "val",
        &mut tracker,
    )
    .unwrap();
    assert_eq!(max.before_value, Some(int_val(30)));
    assert_eq!(max.after_value, Some(int_val(100)));
    assert!(!max.has_unique_per_row_attribution);

    let min = explain_order_stat_delta(
        OrderStatKind::Min,
        &before,
        &after,
        &["id"],
        "val",
        &mut tracker,
    )
    .unwrap();
    assert_eq!(min.before_value, Some(int_val(10)));
    assert_eq!(min.after_value, Some(int_val(10)));
    assert!(!min.has_unique_per_row_attribution);
}

#[test]
fn x03_rank_boundary_unsupported_decomposition_and_budget_failure() {
    let before_rank = vec!["a".to_owned(), "b".to_owned(), "c".to_owned()];
    let after_rank = vec!["b".to_owned(), "a".to_owned(), "d".to_owned()];
    let rb = explain_rank_boundary_delta(&before_rank, &after_rank, 3);
    assert_eq!(rb.entered, vec!["d"]);
    assert_eq!(rb.exited, vec!["c"]);
    assert_eq!(rb.reordered, vec!["a", "b"]);

    let from = dummy_receipt("drv-1");
    let to = dummy_receipt("drv-2");
    let refused = refuse_unsupported_decomposition(
        "approx_quantile_p99",
        &from,
        &to,
        "no exact decomposition defined",
    );
    assert_eq!(refused.code, CODE_DECOMPOSITION_UNSUPPORTED);
    assert_eq!(refused.from_derivation_digest, "drv-1");
    assert_eq!(refused.to_derivation_digest, "drv-2");

    // Budget exhaustion fails closed on MEDIAN contributor retention.
    let mut tiny = ExactTracker::new(ExactBudget {
        max_retained_values: 2,
        ..ExactBudget::default()
    });
    let before = vec![mk_row("a", 1), mk_row("b", 2), mk_row("c", 3)];
    assert!(matches!(
        explain_order_stat_delta(
            OrderStatKind::Median,
            &before,
            &before,
            &["id"],
            "val",
            &mut tiny
        ),
        Err(DeltaError::Exact(ExactError::BudgetExceeded {
            kind: "retained_values",
            ..
        }))
    ));
}
