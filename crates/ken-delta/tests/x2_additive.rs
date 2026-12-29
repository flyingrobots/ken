//! Integration tests for exact debit/credit reconciliation (`X2`: `X02`, `E17`–`E19`).

use std::collections::BTreeMap;

use ken_delta::{
    ContributionKind, ContributionReason, reconcile_additive_count, reconcile_additive_sum,
};
use ken_exec::{Row, Value};
use ken_numeric::{ExactBigInt, ExactBudget, ExactTracker};

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn exact(n: i128) -> ExactBigInt {
    let tracker = ExactTracker::new(ExactBudget::default());
    ExactBigInt::from_i128(n, &tracker).unwrap()
}

fn mk_row(id: &str, group: &str, val: i128, evidence: &[&str]) -> Row {
    Row::with_evidence(
        BTreeMap::from([
            ("id".to_owned(), Value::String(id.to_owned())),
            ("grp".to_owned(), Value::String(group.to_owned())),
            ("val".to_owned(), int_val(val)),
        ]),
        evidence.iter().map(|s| (*s).to_owned()).collect(),
    )
}

fn where_gte_100(row: &Row) -> bool {
    match row.fields.get("val") {
        Some(Value::ExactInt(i)) => i.cmp(&exact(100)).is_ge(),
        _ => false,
    }
}

#[test]
fn e17_where_boundary_crossing_emits_exact_debit_and_credit() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    // Row r1 crosses BELOW WHERE >= 100 (120 -> 80) => WhereExited debit -120.
    // Row r2 crosses ABOVE WHERE >= 100 (50 -> 150) => WhereEntered credit +150.
    let before = vec![
        mk_row("r1", "alpha", 120, &["ev-1"]),
        mk_row("r2", "alpha", 50, &["ev-2"]),
    ];
    let after = vec![
        mk_row("r1", "alpha", 80, &["ev-1b"]),
        mk_row("r2", "alpha", 150, &["ev-2b"]),
    ];

    let report = reconcile_additive_sum(
        &before,
        &after,
        &["id"],
        "grp",
        "val",
        where_gte_100,
        &mut tracker,
    )
    .unwrap();
    assert!(report.all_reconciled);
    assert_eq!(report.group_reconciliations.len(), 1);
    let grp = &report.group_reconciliations[0];
    assert_eq!(grp.group_key, "alpha");
    assert_eq!(grp.before_total, Some(exact(120)));
    assert_eq!(grp.after_total, Some(exact(150)));
    assert_eq!(grp.expected_delta, exact(30));
    assert_eq!(grp.sum_of_contributions, exact(30));

    assert!(report.contributions.iter().any(|c| {
        c.grain_key == "id=r1"
            && c.kind == ContributionKind::Debit
            && c.reason == ContributionReason::WhereExited
            && c.delta == exact(-120)
    }));
    assert!(report.contributions.iter().any(|c| {
        c.grain_key == "id=r2"
            && c.kind == ContributionKind::Credit
            && c.reason == ContributionReason::WhereEntered
            && c.delta == exact(150)
    }));
}

#[test]
fn e18_group_move_debits_old_group_and_credits_new_group() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let before = vec![mk_row("r1", "old_g", 200, &["ev-1"])];
    let after = vec![mk_row("r1", "new_g", 200, &["ev-2"])];

    let report = reconcile_additive_sum(
        &before,
        &after,
        &["id"],
        "grp",
        "val",
        where_gte_100,
        &mut tracker,
    )
    .unwrap();
    assert!(report.all_reconciled);
    assert_eq!(report.group_reconciliations.len(), 2);

    let old_rec = report
        .group_reconciliations
        .iter()
        .find(|g| g.group_key == "old_g")
        .unwrap();
    assert_eq!(old_rec.before_total, Some(exact(200)));
    assert_eq!(old_rec.after_total, None);
    assert_eq!(old_rec.sum_of_contributions, exact(-200));

    let new_rec = report
        .group_reconciliations
        .iter()
        .find(|g| g.group_key == "new_g")
        .unwrap();
    assert_eq!(new_rec.before_total, None);
    assert_eq!(new_rec.after_total, Some(exact(200)));
    assert_eq!(new_rec.sum_of_contributions, exact(200));

    assert!(report.contributions.iter().any(|c| {
        c.group_key == "old_g"
            && c.kind == ContributionKind::Debit
            && c.reason == ContributionReason::GroupMoveDebit
            && c.delta == exact(-200)
    }));
    assert!(report.contributions.iter().any(|c| {
        c.group_key == "new_g"
            && c.kind == ContributionKind::Credit
            && c.reason == ContributionReason::GroupMoveCredit
            && c.delta == exact(200)
    }));
}

#[test]
fn e19_same_value_different_evidence_has_zero_numeric_delta() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let before = vec![mk_row("r1", "alpha", 150, &["ev-old"])];
    let after = vec![mk_row("r1", "alpha", 150, &["ev-new"])];

    let report = reconcile_additive_sum(
        &before,
        &after,
        &["id"],
        "grp",
        "val",
        where_gte_100,
        &mut tracker,
    )
    .unwrap();
    assert!(report.all_reconciled);
    assert_eq!(report.contributions.len(), 1);
    assert_eq!(report.contributions[0].kind, ContributionKind::EvidenceOnly);
    assert_eq!(
        report.contributions[0].reason,
        ContributionReason::EvidenceChanged
    );
    assert_eq!(report.contributions[0].delta, exact(0));
    assert_eq!(report.group_reconciliations[0].expected_delta, exact(0));

    // Also verify COUNT reconciliation with group move + arrival + removal.
    let c_before = vec![
        mk_row("a", "g1", 100, &["e1"]),
        mk_row("b", "g1", 120, &["e2"]),
    ];
    let c_after = vec![
        mk_row("b", "g2", 120, &["e2"]),
        mk_row("c", "g2", 130, &["e3"]),
    ];
    let count_report = reconcile_additive_count(
        &c_before,
        &c_after,
        &["id"],
        "grp",
        where_gte_100,
        &mut tracker,
    )
    .unwrap();
    assert!(count_report.all_reconciled);
    let g1 = count_report
        .group_reconciliations
        .iter()
        .find(|g| g.group_key == "g1")
        .unwrap();
    assert_eq!(g1.before_total, Some(exact(2)));
    assert_eq!(g1.after_total, None);
    assert_eq!(g1.sum_of_contributions, exact(-2));
    let g2 = count_report
        .group_reconciliations
        .iter()
        .find(|g| g.group_key == "g2")
        .unwrap();
    assert_eq!(g2.before_total, None);
    assert_eq!(g2.after_total, Some(exact(2)));
    assert_eq!(g2.sum_of_contributions, exact(2));
}
