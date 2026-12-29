//! Integration tests for `EXPLAIN DELTA` contract validation and Silver diff (`X1`: `X01`, `X02`, `E19`).

use std::collections::BTreeMap;

use ken_delta::{
    DeltaError, EXPLAIN_DELTA_VERSION, TransitionKind, explain_silver_delta,
    validate_delta_contract,
};
use ken_exec::{DerivationReceipt, ExecutionMetadata, Row, Value};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn receipt(
    cut: &str,
    ir: &str,
    cat: &str,
    profile: &str,
    exec_p: &str,
    scope: &[&str],
) -> DerivationReceipt {
    DerivationReceipt {
        version: "ken.derivation-receipt/v1".to_owned(),
        derivation_digest: format!("drv-{cut}-{ir}-{cat}-{profile}"),
        result_digest: format!("res-{cut}"),
        query_ir_digest: ir.to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: cat.to_owned(),
        numeric_profile_id: profile.to_owned(),
        numeric_profile_digest: format!("pdig-{profile}"),
        execution_profile: exec_p.to_owned(),
        authorized_scope: scope.iter().map(|s| (*s).to_owned()).collect(),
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

fn row(day: &str, repo: &str, views: i128, evidence: &[&str]) -> Row {
    Row::with_evidence(
        BTreeMap::from([
            ("day".to_owned(), Value::String(day.to_owned())),
            ("repo".to_owned(), Value::String(repo.to_owned())),
            ("views".to_owned(), int_val(views)),
        ]),
        evidence.iter().map(|s| (*s).to_owned()).collect(),
    )
}

#[test]
fn x01_same_cut_yields_zero_delta_and_incompatible_inputs_refuse() {
    let r_a = receipt(
        "cut-1",
        "ir-1",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["repos"],
    );
    let rows = vec![row("2026-01-01", "ken", 10, &["ev-1"])];

    let report = explain_silver_delta(&r_a, &rows, &r_a, &rows, &["day", "repo"]).unwrap();
    assert_eq!(report.version, EXPLAIN_DELTA_VERSION);
    assert!(report.is_zero_delta);
    assert_eq!(report.transitions, []);

    // Incompatible query IR.
    let diff_ir = receipt(
        "cut-2",
        "ir-2",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["repos"],
    );
    assert!(matches!(
        validate_delta_contract(&r_a, &diff_ir),
        Err(DeltaError::IncompatibleQuery { .. })
    ));

    // Incompatible catalog.
    let diff_cat = receipt(
        "cut-2",
        "ir-1",
        "cat-2",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["repos"],
    );
    assert!(matches!(
        validate_delta_contract(&r_a, &diff_cat),
        Err(DeltaError::IncompatibleCatalog { .. })
    ));

    // Incompatible numeric profile.
    let diff_num = receipt(
        "cut-2",
        "ir-1",
        "cat-1",
        "ken.binary64.finite/v1",
        "ken.exec/v1",
        &["repos"],
    );
    assert!(matches!(
        validate_delta_contract(&r_a, &diff_num),
        Err(DeltaError::IncompatibleNumericProfile { .. })
    ));

    // Incompatible execution profile.
    let diff_exec = receipt(
        "cut-2",
        "ir-1",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v2",
        &["repos"],
    );
    assert!(matches!(
        validate_delta_contract(&r_a, &diff_exec),
        Err(DeltaError::IncompatibleExecutionProfile { .. })
    ));

    // Incompatible authorized scope.
    let diff_scope = receipt(
        "cut-2",
        "ir-1",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["issues", "repos"],
    );
    assert!(matches!(
        validate_delta_contract(&r_a, &diff_scope),
        Err(DeltaError::IncompatibleScope { .. })
    ));
}

#[test]
fn x02_e19_classifies_absent_present_value_and_evidence_transitions() {
    let from = receipt(
        "cut-1",
        "ir-1",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["repos"],
    );
    let to = receipt(
        "cut-2",
        "ir-1",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["repos"],
    );

    let before = vec![
        // Unchanged row (value + evidence identical).
        row("2026-01-01", "unchanged", 10, &["ev-u"]),
        // Present -> absent (e.g. winning tombstone).
        row("2026-01-01", "removed", 20, &["ev-r1"]),
        // Value changed.
        row("2026-01-01", "updated", 30, &["ev-up1"]),
        // E19: same value, different winning evidence.
        row("2026-01-01", "re_evidenced", 40, &["ev-old"]),
    ];
    let after = vec![
        row("2026-01-01", "unchanged", 10, &["ev-u"]),
        // Absent -> present (new arrival or retraction restoration).
        row("2026-01-01", "added", 50, &["ev-a1"]),
        row("2026-01-01", "updated", 35, &["ev-up2"]),
        row("2026-01-01", "re_evidenced", 40, &["ev-new"]),
    ];

    let report = explain_silver_delta(&from, &before, &to, &after, &["day", "repo"]).unwrap();
    assert!(!report.is_zero_delta);
    assert_eq!(report.transitions.len(), 4);

    let by_kind: Vec<(&str, TransitionKind)> = report
        .transitions
        .iter()
        .map(|t| (t.grain_key.as_str(), t.kind))
        .collect();
    assert_eq!(
        by_kind,
        vec![
            ("day=2026-01-01|repo=added", TransitionKind::AbsentToPresent),
            (
                "day=2026-01-01|repo=re_evidenced",
                TransitionKind::ChangedEvidenceOnly
            ),
            (
                "day=2026-01-01|repo=removed",
                TransitionKind::PresentToAbsent
            ),
            ("day=2026-01-01|repo=updated", TransitionKind::ChangedValue),
        ]
    );
    assert_eq!(report.transitions[1].before_evidence, vec!["ev-old"]);
    assert_eq!(report.transitions[1].after_evidence, vec!["ev-new"]);
    assert_eq!(
        report.transitions[1].before_fields,
        report.transitions[1].after_fields
    );
}

#[test]
fn x02_rejects_duplicate_and_missing_grain_fields() {
    let from = receipt(
        "cut-1",
        "ir-1",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["repos"],
    );
    let to = receipt(
        "cut-2",
        "ir-1",
        "cat-1",
        EXACT_PROFILE_ID,
        "ken.exec/v1",
        &["repos"],
    );

    let dup = vec![
        row("2026-01-01", "ken", 10, &["ev-1"]),
        row("2026-01-01", "ken", 20, &["ev-2"]),
    ];
    assert!(matches!(
        explain_silver_delta(&from, &dup, &to, &[], &["day", "repo"]),
        Err(DeltaError::DuplicateGrain { side: "from", .. })
    ));

    let missing = vec![Row::new(BTreeMap::from([(
        "day".to_owned(),
        Value::String("2026-01-01".to_owned()),
    )]))];
    assert!(matches!(
        explain_silver_delta(&from, &missing, &to, &[], &["day", "repo"]),
        Err(DeltaError::MissingGrainField {
            side: "from",
            field_id
        }) if field_id == "repo"
    ));
}
