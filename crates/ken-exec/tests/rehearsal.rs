//! Integration tests for counterfactual rehearsal and non-mutating policy branching (`RFC 09`, `B02`).

use std::collections::BTreeMap;

use ken_compiler::{
    AdmittedPlan, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Layer, QueryIr, QueryNode,
    RelationRef,
};
use ken_exec::{
    CounterfactualOverlay, ExecContext, ExecError, ExecutionMetadata, Row, Value,
    compute_overlay_digest, emit_derivation_receipt, rehearse_counterfactual,
    rehearse_with_policy_filter, verify_derivation_receipt, verify_rehearsal_receipt,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};

fn sample_plan_and_ir() -> (AdmittedPlan, QueryIr, ExecContext) {
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: "repos".to_owned(),
                schema_digest: None,
            },
        },
    };
    let plan = AdmittedPlan {
        query_ir_digest: "ir-rehearsal-1".to_owned(),
        cut_digest: "cut-pinned-sha256".to_owned(),
        catalog_digest: "cat-1".to_owned(),
        obligations: Vec::new(),
    };
    let ctx = ExecContext::with_scopes(["repos"]);
    (plan, ir, ctx)
}

fn meta(invocation_id: &str, elapsed_ms: u64) -> ExecutionMetadata {
    ExecutionMetadata {
        invocation_id: invocation_id.to_owned(),
        physical_plan_id: "plan-a".to_owned(),
        elapsed_ms,
        cache_hit: false,
    }
}

fn sample_rows() -> Vec<Row> {
    let tracker = ExactTracker::new(ExactBudget::default());
    let ten = ExactBigInt::from_i128(10, &tracker).unwrap_or_else(|_| ExactBigInt::zero());
    let twenty = ExactBigInt::from_i128(20, &tracker).unwrap_or_else(|_| ExactBigInt::zero());
    let thirty = ExactBigInt::from_i128(30, &tracker).unwrap_or_else(|_| ExactBigInt::zero());
    vec![
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("ken".to_owned())),
                ("tier".to_owned(), Value::String("gold".to_owned())),
                ("score".to_owned(), Value::ExactInt(ten)),
            ]),
            vec!["ev:1".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("echo".to_owned())),
                ("tier".to_owned(), Value::String("sandbox".to_owned())),
                ("score".to_owned(), Value::ExactInt(twenty)),
            ]),
            vec!["ev:2".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("warp".to_owned())),
                ("tier".to_owned(), Value::String("gold".to_owned())),
                ("score".to_owned(), Value::ExactInt(thirty)),
            ]),
            vec!["ev:3".to_owned()],
        ),
    ]
}

#[test]
fn retraction_preserves_baseline_and_separates_overlay_digest() {
    let (plan, ir, ctx) = sample_plan_and_ir();
    let baseline_rows = sample_rows();
    let baseline_snapshot = baseline_rows.clone();
    let baseline_receipt =
        emit_derivation_receipt(&plan, &ir, &ctx, &baseline_rows, meta("base-1", 12))
            .expect("baseline receipt");
    let baseline_receipt_snapshot = baseline_receipt.clone();

    let overlay = CounterfactualOverlay::new("retract-ev2")
        .with_retraction("ev:2")
        .with_policy_override("trust_mode", "strict")
        .with_note("Drop sandbox testimony to check impact");

    let outcome =
        rehearse_counterfactual(&baseline_receipt, &baseline_rows, &overlay, meta("r1", 5))
            .expect("rehearsal succeeds");

    // Baseline is completely unmutated and still verifies cleanly.
    assert_eq!(baseline_rows, baseline_snapshot);
    assert_eq!(baseline_receipt, baseline_receipt_snapshot);
    verify_derivation_receipt(&baseline_receipt, &baseline_rows).expect("baseline still valid");

    // Counterfactual receipt labels itself and separates overlayDigest from cutDigest.
    let r = &outcome.receipt;
    assert!(r.is_counterfactual);
    assert_eq!(r.scenario_id, "retract-ev2");
    assert_eq!(r.cut_digest, baseline_receipt.cut_digest);
    assert_ne!(r.overlay_digest, r.cut_digest);
    assert_eq!(
        r.overlay_digest,
        compute_overlay_digest(&overlay).expect("digest")
    );
    assert_eq!(
        r.baseline_derivation_digest,
        baseline_receipt.derivation_digest
    );
    assert_eq!(r.baseline_row_count, 3);
    assert_eq!(r.rehearsed_row_count, 2);
    assert_eq!(r.retracted_row_count, 1);
    assert_eq!(r.lineage_refs, vec!["ev:1".to_owned(), "ev:3".to_owned()]);
    assert!(r.results_changed);
    assert_eq!(outcome.rehearsed_rows.len(), 2);

    verify_rehearsal_receipt(r, &outcome.rehearsed_rows).expect("rehearsal receipt valid");
}

#[test]
fn exclude_field_equals_and_policy_predicate_compose() {
    let (plan, ir, ctx) = sample_plan_and_ir();
    let baseline_rows = sample_rows();
    let baseline_receipt =
        emit_derivation_receipt(&plan, &ir, &ctx, &baseline_rows, meta("base-2", 4))
            .expect("baseline receipt");

    let overlay = CounterfactualOverlay::new("policy-gold-only")
        .with_exclude_field_equals("tier", "sandbox")
        .with_policy_override("min_score", "20");

    let outcome = rehearse_with_policy_filter(
        &baseline_receipt,
        &baseline_rows,
        &overlay,
        |row| !matches!(row.fields.get("repo"), Some(Value::String(s)) if s == "ken"),
        meta("r2", 8),
    )
    .expect("rehearsal succeeds");

    assert_eq!(outcome.rehearsed_rows.len(), 1);
    assert_eq!(outcome.receipt.retracted_row_count, 2);
    assert_eq!(outcome.receipt.lineage_refs, vec!["ev:3".to_owned()]);
    verify_rehearsal_receipt(&outcome.receipt, &outcome.rehearsed_rows).expect("valid");
}

#[test]
fn rehearsal_digest_ignores_non_semantic_metadata() {
    let (plan, ir, ctx) = sample_plan_and_ir();
    let baseline_rows = sample_rows();
    let baseline_receipt =
        emit_derivation_receipt(&plan, &ir, &ctx, &baseline_rows, meta("base-3", 1))
            .expect("baseline receipt");
    let overlay = CounterfactualOverlay::new("noop-scenario");

    let a = rehearse_counterfactual(&baseline_receipt, &baseline_rows, &overlay, meta("m1", 10))
        .expect("a");
    let b = rehearse_counterfactual(&baseline_receipt, &baseline_rows, &overlay, meta("m2", 999))
        .expect("b");

    assert_eq!(a.receipt.rehearsal_digest, b.receipt.rehearsal_digest);
    assert_eq!(a.receipt.overlay_digest, b.receipt.overlay_digest);
    assert!(!a.receipt.results_changed);
}

#[test]
fn rejects_tampered_baseline_empty_scenario_and_tampered_rehearsal_receipt() {
    let (plan, ir, ctx) = sample_plan_and_ir();
    let baseline_rows = sample_rows();
    let mut tampered_baseline =
        emit_derivation_receipt(&plan, &ir, &ctx, &baseline_rows, meta("base-4", 1))
            .expect("baseline receipt");
    let valid_baseline = tampered_baseline.clone();
    tampered_baseline.cut_digest = "tampered-cut".to_owned();

    let overlay = CounterfactualOverlay::new("s1").with_retraction("ev:1");
    let err = rehearse_counterfactual(&tampered_baseline, &baseline_rows, &overlay, meta("x", 0));
    assert!(matches!(err, Err(ExecError::ReceiptMismatch { .. })));

    let empty_scenario = CounterfactualOverlay::new("   ");
    let err = rehearse_counterfactual(
        &valid_baseline,
        &baseline_rows,
        &empty_scenario,
        meta("x", 0),
    );
    assert!(matches!(err, Err(ExecError::ReceiptMismatch { .. })));

    let outcome = rehearse_counterfactual(&valid_baseline, &baseline_rows, &overlay, meta("x", 0))
        .expect("valid rehearsal");
    let mut bad_receipt = outcome.receipt.clone();
    bad_receipt.is_counterfactual = false;
    assert!(matches!(
        verify_rehearsal_receipt(&bad_receipt, &outcome.rehearsed_rows),
        Err(ExecError::ReceiptMismatch { .. })
    ));

    let mut bad_overlay = outcome.receipt;
    bad_overlay.overlay_digest = "0000".to_owned();
    assert!(matches!(
        verify_rehearsal_receipt(&bad_overlay, &outcome.rehearsed_rows),
        Err(ExecError::ReceiptMismatch { .. })
    ));
}
