//! Integration tests for opt-in cross-contract and cross-numeric-policy `EXPLAIN DELTA`.

use std::collections::BTreeMap;

use ken_delta::{
    AttributionCategory, CROSS_POLICY_DELTA_VERSION, ContractDimension, CrossPolicyOptions,
    DeltaError, TransitionKind, explain_cross_policy_delta, validate_delta_contract,
};
use ken_exec::{DerivationReceipt, ExecutionMetadata, Row, Value};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID,
};

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn receipt(
    cut: &str,
    ir: &str,
    cat: &str,
    profile_id: &str,
    profile_digest: &str,
    exec_p: &str,
    scope: &[&str],
) -> DerivationReceipt {
    DerivationReceipt {
        version: "ken.derivation-receipt/v1".to_owned(),
        derivation_digest: format!("drv-{cut}-{ir}-{cat}-{profile_id}-{profile_digest}"),
        result_digest: format!("res-{cut}"),
        query_ir_digest: ir.to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: cat.to_owned(),
        numeric_profile_id: profile_id.to_owned(),
        numeric_profile_digest: profile_digest.to_owned(),
        execution_profile: exec_p.to_owned(),
        authorized_scope: scope.iter().map(|s| (*s).to_owned()).collect(),
        lineage_refs: Vec::new(),
        row_count: 1,
        metadata: ExecutionMetadata {
            invocation_id: "inv-1".to_owned(),
            physical_plan_id: "plan-1".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    }
}

fn int_row(repo: &str, metric: i128, evidence: &[&str]) -> Row {
    Row::with_evidence(
        BTreeMap::from([
            ("repo".to_owned(), Value::String(repo.to_owned())),
            ("metric".to_owned(), int_val(metric)),
        ]),
        evidence.iter().map(|s| (*s).to_owned()).collect(),
    )
}

fn f64_row(repo: &str, metric: f64, evidence: &[&str]) -> Row {
    Row::with_evidence(
        BTreeMap::from([
            ("repo".to_owned(), Value::String(repo.to_owned())),
            ("metric".to_owned(), Value::Binary64Finite(metric)),
        ]),
        evidence.iter().map(|s| (*s).to_owned()).collect(),
    )
}

#[test]
fn strict_options_still_refuse_catalog_and_numeric_profile_mismatches() {
    let base = receipt(
        "cut-1",
        "ir-1",
        "cat-v1",
        EXACT_PROFILE_ID,
        "pdig-exact-v1",
        "ken.exec/v1",
        &["repos"],
    );
    let revised_cat = receipt(
        "cut-1",
        "ir-1",
        "cat-v2",
        EXACT_PROFILE_ID,
        "pdig-exact-v1",
        "ken.exec/v1",
        &["repos"],
    );
    let shifted_profile = receipt(
        "cut-1",
        "ir-1",
        "cat-v1",
        KEN_BINARY64_PROFILE_ID,
        "pdig-f64-v1",
        "ken.exec/v1",
        &["repos"],
    );
    let rows = vec![int_row("ken", 10, &["ev-1"])];

    assert!(matches!(
        validate_delta_contract(&base, &revised_cat),
        Err(DeltaError::IncompatibleCatalog { .. })
    ));
    assert!(matches!(
        explain_cross_policy_delta(
            &base,
            &rows,
            &revised_cat,
            &rows,
            &["repo"],
            CrossPolicyOptions::strict(),
        ),
        Err(DeltaError::IncompatibleCatalog { .. })
    ));
    assert!(matches!(
        explain_cross_policy_delta(
            &base,
            &rows,
            &shifted_profile,
            &rows,
            &["repo"],
            CrossPolicyOptions::default(),
        ),
        Err(DeltaError::IncompatibleNumericProfile { .. })
    ));
    // Catalog-only opt-in still refuses numeric profile changes.
    assert!(matches!(
        explain_cross_policy_delta(
            &base,
            &rows,
            &shifted_profile,
            &rows,
            &["repo"],
            CrossPolicyOptions::catalog_only(),
        ),
        Err(DeltaError::IncompatibleNumericProfile { .. })
    ));
    // Numeric-profile-only opt-in still refuses catalog changes.
    assert!(matches!(
        explain_cross_policy_delta(
            &base,
            &rows,
            &revised_cat,
            &rows,
            &["repo"],
            CrossPolicyOptions::numeric_profile_only(),
        ),
        Err(DeltaError::IncompatibleCatalog { .. })
    ));
}

#[test]
fn attributes_revised_metric_law_without_conflating_observation_deltas() {
    let from = receipt(
        "cut-1",
        "ir-1",
        "cat-metric-law-v1",
        EXACT_PROFILE_ID,
        "pdig-exact-v1",
        "ken.exec/v1",
        &["repos"],
    );
    let to = receipt(
        "cut-1",
        "ir-1",
        "cat-metric-law-v2",
        EXACT_PROFILE_ID,
        "pdig-exact-v1",
        "ken.exec/v1",
        &["repos"],
    );

    let before = vec![
        int_row("ken", 10, &["ev-1"]),
        int_row("wesley", 20, &["ev-2"]),
    ];
    let after = vec![
        int_row("ken", 12, &["ev-1"]),
        int_row("wesley", 20, &["ev-2"]),
    ];

    let report = explain_cross_policy_delta(
        &from,
        &before,
        &to,
        &after,
        &["repo"],
        CrossPolicyOptions::catalog_only(),
    )
    .unwrap();

    assert_eq!(report.version, CROSS_POLICY_DELTA_VERSION);
    assert!(!report.is_contract_compatible);
    assert!(!report.is_zero_delta);
    assert!(report.has_definition_change);
    assert!(!report.has_numeric_profile_change);
    assert!(!report.has_observation_delta);
    assert_eq!(
        report.attributions,
        vec![AttributionCategory::DefinitionChange]
    );
    assert_eq!(report.policy_changes.len(), 1);
    assert_eq!(
        report.policy_changes[0].dimension,
        ContractDimension::Catalog
    );
    assert_eq!(report.changed_value_count, 1);
    assert_eq!(report.transitions.len(), 1);
    assert_eq!(report.transitions[0].kind, TransitionKind::ChangedValue);
    assert_eq!(report.transitions[0].changed_fields, vec!["metric"]);
    assert_eq!(
        report.transitions[0].attributions,
        vec![AttributionCategory::DefinitionChange]
    );
}

#[test]
fn attributes_exact_vs_binary64_numeric_profile_shift_deterministically() {
    let from = receipt(
        "cut-1",
        "ir-1",
        "cat-v1",
        EXACT_PROFILE_ID,
        "pdig-exact-v1",
        "ken.exec/v1",
        &["repos"],
    );
    let to = receipt(
        "cut-1",
        "ir-1",
        "cat-v1",
        KEN_BINARY64_PROFILE_ID,
        "pdig-binary64-v1",
        "ken.exec/v1",
        &["repos"],
    );

    let before = vec![int_row("ken", 10, &["ev-1"])];
    let after = vec![f64_row("ken", 10.0, &["ev-1"])];

    let report_1 = explain_cross_policy_delta(
        &from,
        &before,
        &to,
        &after,
        &["repo"],
        CrossPolicyOptions::numeric_profile_only(),
    )
    .unwrap();
    let report_2 = explain_cross_policy_delta(
        &from,
        &before,
        &to,
        &after,
        &["repo"],
        CrossPolicyOptions::numeric_profile_only(),
    )
    .unwrap();

    assert!(report_1.has_numeric_profile_change);
    assert!(!report_1.has_definition_change);
    assert!(!report_1.has_observation_delta);
    assert_eq!(
        report_1.attributions,
        vec![AttributionCategory::NumericProfileChange]
    );
    assert_eq!(report_1.policy_changes.len(), 2);
    assert_eq!(
        report_1.policy_changes[0].dimension,
        ContractDimension::NumericProfileId
    );
    assert_eq!(report_1.policy_changes[0].from, EXACT_PROFILE_ID);
    assert_eq!(report_1.policy_changes[0].to, KEN_BINARY64_PROFILE_ID);
    assert_eq!(
        report_1.policy_changes[1].dimension,
        ContractDimension::NumericProfileDigest
    );
    assert_eq!(report_1.delta_digest, report_2.delta_digest);
    assert_eq!(
        report_1.to_canonical_jcs().unwrap(),
        report_2.to_canonical_jcs().unwrap()
    );
}

#[test]
fn separates_mixed_observation_definition_and_numeric_policy_changes() {
    let from = receipt(
        "cut-1",
        "ir-1",
        "cat-v1",
        EXACT_PROFILE_ID,
        "pdig-exact-v1",
        "ken.exec/v1",
        &["repos"],
    );
    let to = receipt(
        "cut-2",
        "ir-2",
        "cat-v2",
        KEN_BINARY64_PROFILE_ID,
        "pdig-binary64-v1",
        "ken.exec/v1",
        &["repos"],
    );

    let before = vec![
        int_row("ken", 10, &["ev-1"]),
        int_row("evidence_only", 5, &["ev-old"]),
    ];
    let after = vec![
        f64_row("ken", 12.5, &["ev-1b"]),
        int_row("evidence_only", 5, &["ev-new"]),
    ];

    let report = explain_cross_policy_delta(
        &from,
        &before,
        &to,
        &after,
        &["repo"],
        CrossPolicyOptions::all(),
    )
    .unwrap();

    assert!(report.has_observation_delta);
    assert!(report.has_definition_change);
    assert!(report.has_numeric_profile_change);
    assert!(!report.has_execution_profile_change);
    assert!(!report.has_scope_change);
    assert_eq!(
        report.attributions,
        vec![
            AttributionCategory::ObservationDelta,
            AttributionCategory::DefinitionChange,
            AttributionCategory::NumericProfileChange,
        ]
    );
    assert_eq!(report.changed_evidence_only_count, 1);
    assert_eq!(report.changed_value_count, 1);
    let ev_only = report
        .transitions
        .iter()
        .find(|t| t.grain_key == "repo=evidence_only")
        .unwrap();
    assert_eq!(
        ev_only.attributions,
        vec![AttributionCategory::ObservationDelta]
    );
}
