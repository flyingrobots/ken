//! Zero-I/O obligation admission tests (`G3c`: `S05`, `Q01`, `E09`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_compiler::{
    AdmissionOutcome, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
    FieldMeta, GroupKey, Layer, Measure, MeasureLaw, ObligationEvidence, ObligationStatus,
    QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType, admit_query, run_if_admitted,
};
use ken_numeric::EXACT_PROFILE_ID;

fn catalog() -> BTreeMap<String, RelationMeta> {
    let fields = BTreeMap::from([
        (
            "day".to_owned(),
            FieldMeta {
                field_id: "day".to_owned(),
                quantity_kind: "DateDay".to_owned(),
                unit: "date".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        ),
        (
            "repo".to_owned(),
            FieldMeta {
                field_id: "repo".to_owned(),
                quantity_kind: "RepoId".to_owned(),
                unit: "id".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        ),
        (
            "views".to_owned(),
            FieldMeta {
                field_id: "views".to_owned(),
                quantity_kind: "PageViewCount".to_owned(),
                unit: "count".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::Sum,
                additive_across: ["day", "repo"].into_iter().map(str::to_owned).collect(),
            },
        ),
        (
            "unique_visitors".to_owned(),
            FieldMeta {
                field_id: "unique_visitors".to_owned(),
                quantity_kind: "UniqueVisitorCount".to_owned(),
                unit: "count".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        ),
    ]);

    BTreeMap::from([(
        "traffic_daily".to_owned(),
        RelationMeta {
            name: "traffic_daily".to_owned(),
            grain: vec!["day".to_owned(), "repo".to_owned()],
            fields,
        },
    )])
}

fn sum_query(field_id: &str) -> QueryIr {
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        parameters: BTreeMap::new(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "traffic_daily".to_owned(),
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
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: field_id.to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        },
    }
}

#[test]
fn static_e042_rejection_refuses_before_any_provider_scan() {
    let scans = AtomicUsize::new(0);
    let outcome = admit_query(
        &sum_query("unique_visitors"),
        &catalog(),
        "cut-aaa",
        "cat-111",
        &[],
        &BTreeSet::new(),
    )
    .expect("valid IR");

    let executed = run_if_admitted(&outcome, |_| {
        scans.fetch_add(1, Ordering::SeqCst);
        true
    });
    assert_eq!(executed, None);
    assert_eq!(scans.load(Ordering::SeqCst), 0);
    match outcome {
        AdmissionOutcome::Refused { obligations, .. } => {
            assert_eq!(obligations[0].status, ObligationStatus::Rejected);
        }
        AdmissionOutcome::Admitted(_) => panic!("must refuse E042"),
    }
}

#[test]
fn absent_and_wrong_cut_evidence_refuse_before_io() {
    let required = BTreeSet::from(["views".to_owned()]);
    let scans = AtomicUsize::new(0);

    // Absent evidence -> refused, zero scans.
    let absent = admit_query(
        &sum_query("views"),
        &catalog(),
        "cut-aaa",
        "cat-111",
        &[],
        &required,
    )
    .unwrap();
    assert!(run_if_admitted(&absent, |_| scans.fetch_add(1, Ordering::SeqCst)).is_none());
    assert_eq!(scans.load(Ordering::SeqCst), 0);

    // Wrong cut digest -> refused, zero scans.
    let wrong_cut = vec![ObligationEvidence {
        obligation_id: "disjointness:views:day".to_owned(),
        cut_digest: "cut-bbb".to_owned(),
        catalog_digest: "cat-111".to_owned(),
        verifier: "ken-verifier/v1".to_owned(),
        evidence_digest: "sha256:abc".to_owned(),
    }];
    let refused = admit_query(
        &sum_query("views"),
        &catalog(),
        "cut-aaa",
        "cat-111",
        &wrong_cut,
        &required,
    )
    .unwrap();
    assert!(run_if_admitted(&refused, |_| scans.fetch_add(1, Ordering::SeqCst)).is_none());
    assert_eq!(scans.load(Ordering::SeqCst), 0);

    // Exact cut + catalog + obligation match -> admitted, scan runs once.
    let good = vec![ObligationEvidence {
        obligation_id: "disjointness:views:day".to_owned(),
        cut_digest: "cut-aaa".to_owned(),
        catalog_digest: "cat-111".to_owned(),
        verifier: "ken-verifier/v1".to_owned(),
        evidence_digest: "sha256:abc".to_owned(),
    }];
    let admitted = admit_query(
        &sum_query("views"),
        &catalog(),
        "cut-aaa",
        "cat-111",
        &good,
        &required,
    )
    .unwrap();
    let res = run_if_admitted(&admitted, |plan| {
        scans.fetch_add(1, Ordering::SeqCst);
        plan.cut_digest.clone()
    });
    assert_eq!(res.as_deref(), Some("cut-aaa"));
    assert_eq!(scans.load(Ordering::SeqCst), 1);
}
