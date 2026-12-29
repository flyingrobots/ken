//! Acceptance probes `E09`–`E12` for semantic type checking (`S02`–`S04`).

use std::collections::BTreeMap;

use ken_compiler::{
    AggregateOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, ERR_NON_ADDITIVE_SUM,
    Expr, FieldMeta, GroupKey, Layer, Measure, MeasureLaw, QueryIr, QueryNode, RatioCohort,
    RelationMeta, RelationRef, SemanticType, TemporalRole, TypeCheckError, ZeroDenominatorPolicy,
    rollup_ratio_cohorts, typecheck_query_ir,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};

fn field(
    id: &str,
    kind: &str,
    unit: &str,
    currency: Option<&str>,
    temporal_role: Option<TemporalRole>,
    law: MeasureLaw,
    additive_across: &[&str],
) -> (String, FieldMeta) {
    (
        id.to_owned(),
        FieldMeta {
            field_id: id.to_owned(),
            quantity_kind: kind.to_owned(),
            unit: unit.to_owned(),
            currency: currency.map(str::to_owned),
            temporal_role,
            law,
            additive_across: additive_across.iter().copied().map(str::to_owned).collect(),
        },
    )
}

fn catalog() -> BTreeMap<String, RelationMeta> {
    let fields = BTreeMap::from([
        field(
            "day",
            "DateDay",
            "date",
            None,
            Some(TemporalRole::EventTime),
            MeasureLaw::NonAdditive,
            &[],
        ),
        field(
            "observed_day",
            "DateDay",
            "date",
            None,
            Some(TemporalRole::ObservationTime),
            MeasureLaw::NonAdditive,
            &[],
        ),
        field(
            "repo",
            "RepoId",
            "id",
            None,
            None,
            MeasureLaw::NonAdditive,
            &[],
        ),
        field(
            "views",
            "PageViewCount",
            "count",
            None,
            None,
            MeasureLaw::Sum,
            &["day", "repo"],
        ),
        field(
            "unique_visitors",
            "UniqueVisitorCount",
            "count",
            None,
            None,
            MeasureLaw::NonAdditive,
            &[],
        ),
        field(
            "payload_bytes",
            "PayloadSize",
            "bytes",
            None,
            None,
            MeasureLaw::Sum,
            &["day", "repo"],
        ),
        field(
            "latency_ms",
            "Latency",
            "ms",
            None,
            None,
            MeasureLaw::NonAdditive,
            &[],
        ),
        field(
            "revenue_usd",
            "Revenue",
            "money",
            Some("USD"),
            None,
            MeasureLaw::Sum,
            &["day", "repo"],
        ),
        field(
            "revenue_eur",
            "Revenue",
            "money",
            Some("EUR"),
            None,
            MeasureLaw::Sum,
            &["day", "repo"],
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

fn wrap_query(root: QueryNode) -> QueryIr {
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        root,
        parameters: BTreeMap::new(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
    }
}

fn scan_traffic() -> QueryNode {
    QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: "traffic_daily".to_owned(),
            schema_digest: None,
        },
    }
}

#[test]
fn e09_summing_daily_unique_visitors_fails_e042() {
    let ir = wrap_query(QueryNode::Group {
        input: Box::new(scan_traffic()),
        keys: vec![GroupKey {
            alias: "repo".to_owned(),
            expr: Expr::Field {
                field_id: "repo".to_owned(),
                semantic_type: SemanticType::String,
            },
        }],
        measures: vec![Measure {
            alias: "total_visitors".to_owned(),
            op: AggregateOp::Sum,
            expr: Some(Expr::Field {
                field_id: "unique_visitors".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            semantic_type: SemanticType::ExactInt,
        }],
    });
    let err = typecheck_query_ir(&ir, &catalog()).expect_err("must reject E042");
    assert!(matches!(err, TypeCheckError::NonAdditiveSum { .. }));
    assert!(err.to_string().contains(ERR_NON_ADDITIVE_SUM));

    // Additive measure across declared dimensions passes.
    let valid_ir = wrap_query(QueryNode::Group {
        input: Box::new(scan_traffic()),
        keys: vec![GroupKey {
            alias: "repo".to_owned(),
            expr: Expr::Field {
                field_id: "repo".to_owned(),
                semantic_type: SemanticType::String,
            },
        }],
        measures: vec![Measure {
            alias: "total_views".to_owned(),
            op: AggregateOp::Sum,
            expr: Some(Expr::Field {
                field_id: "views".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            semantic_type: SemanticType::ExactInt,
        }],
    });
    assert!(typecheck_query_ir(&valid_ir, &catalog()).is_ok());
}

#[test]
fn e10_bytes_vs_ms_and_usd_vs_eur_reject() {
    let unit_ir = wrap_query(QueryNode::Filter {
        input: Box::new(scan_traffic()),
        predicate: Expr::Compare {
            cmp: CompareOp::Gt,
            left: Box::new(Expr::Field {
                field_id: "payload_bytes".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            right: Box::new(Expr::Field {
                field_id: "latency_ms".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
        },
    });
    assert!(matches!(
        typecheck_query_ir(&unit_ir, &catalog()),
        Err(TypeCheckError::UnitMismatch { .. })
    ));

    let currency_ir = wrap_query(QueryNode::Filter {
        input: Box::new(scan_traffic()),
        predicate: Expr::Compare {
            cmp: CompareOp::Eq,
            left: Box::new(Expr::Field {
                field_id: "revenue_usd".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            right: Box::new(Expr::Field {
                field_id: "revenue_eur".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
        },
    });
    assert!(matches!(
        typecheck_query_ir(&currency_ir, &catalog()),
        Err(TypeCheckError::CurrencyMismatch { .. })
    ));
}

#[test]
fn e11_event_vs_observation_time_rejects() {
    let temporal_ir = wrap_query(QueryNode::Filter {
        input: Box::new(scan_traffic()),
        predicate: Expr::Compare {
            cmp: CompareOp::Eq,
            left: Box::new(Expr::Field {
                field_id: "day".to_owned(),
                semantic_type: SemanticType::Timestamp,
            }),
            right: Box::new(Expr::Field {
                field_id: "observed_day".to_owned(),
                semantic_type: SemanticType::Timestamp,
            }),
        },
    });
    assert!(matches!(
        typecheck_query_ir(&temporal_ir, &catalog()),
        Err(TypeCheckError::TemporalRoleMismatch { .. })
    ));
}

#[test]
fn e12_cohort_ratio_rollup_merges_sufficient_statistics() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let cohorts = vec![
        RatioCohort {
            numerator: ExactBigInt::from_i128(1, &tracker).unwrap(),
            denominator: ExactBigInt::from_i128(2, &tracker).unwrap(),
        },
        RatioCohort {
            numerator: ExactBigInt::from_i128(9, &tracker).unwrap(),
            denominator: ExactBigInt::from_i128(10, &tracker).unwrap(),
        },
    ];
    let ratio = rollup_ratio_cohorts(&cohorts, ZeroDenominatorPolicy::Null, &mut tracker)
        .expect("valid rollup")
        .expect("non-zero denominator");
    // 1/2 + 9/10 => (1 + 9) / (2 + 10) = 10/12 = 5/6 (not 0.7).
    assert_eq!(
        format!("{}/{}", ratio.num_string(), ratio.den_string()),
        "5/6"
    );

    let zero_den = vec![RatioCohort {
        numerator: ExactBigInt::zero(),
        denominator: ExactBigInt::zero(),
    }];
    assert_eq!(
        rollup_ratio_cohorts(&zero_den, ZeroDenominatorPolicy::Null, &mut tracker).unwrap(),
        None
    );
}
