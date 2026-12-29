//! Integration tests for `Group` aggregations and resource budgets (`G4b`: `Q06`–`Q08`, `E12`–`E14`, `E21`).

use std::collections::BTreeMap;

use ken_compiler::{
    AdmittedPlan, AggregateOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
    GroupKey, Layer, LiteralValue, Measure, NullsOrder, ProjectedField, QueryIr, QueryNode,
    RelationRef, SemanticType, SortDirection, SortKey,
};
use ken_exec::{
    ExecContext, ExecError, InMemoryCutProvider, Row, Value, eval_gold_ratio, execute_query,
    execute_with_budget,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactError, ExactTracker,
    KEN_BINARY64_PROFILE_ID,
};

fn plan(cut: &str) -> AdmittedPlan {
    AdmittedPlan {
        query_ir_digest: "ir-digest-g4b".to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: "cat-digest-g4b".to_owned(),
        obligations: Vec::new(),
    }
}

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn rat_val(num: i128, den: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    let n = ExactBigInt::from_i128(num, &tracker).unwrap();
    let d = ExactBigInt::from_i128(den, &tracker).unwrap();
    Value::ExactRational(ExactBigRational::from_ints(&n, &d, &tracker).unwrap())
}

fn field_expr(id: &str, ty: SemanticType) -> Expr {
    Expr::Field {
        field_id: id.to_owned(),
        semantic_type: ty,
    }
}

fn scan(name: &str) -> QueryNode {
    QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: name.to_owned(),
            schema_digest: None,
        },
    }
}

#[test]
fn e13_q06_exact_group_aggregations() {
    // E13: 9007199254740993 + 2 == 9007199254740995 (beyond 2^53 - 1).
    let rows_e13 = vec![
        Row::new(BTreeMap::from([
            ("g".to_owned(), Value::String("big".to_owned())),
            ("v".to_owned(), int_val(9_007_199_254_740_993)),
        ])),
        Row::new(BTreeMap::from([
            ("g".to_owned(), Value::String("big".to_owned())),
            ("v".to_owned(), int_val(2)),
        ])),
    ];
    let mut provider = InMemoryCutProvider::new();
    provider.insert("cut-1", "metrics", rows_e13);

    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan("metrics")),
            keys: vec![GroupKey {
                alias: "g".to_owned(),
                expr: field_expr("g", SemanticType::String),
            }],
            measures: vec![
                Measure {
                    alias: "s".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "c_all".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "c_v".to_owned(),
                    op: AggregateOp::Count,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "min_v".to_owned(),
                    op: AggregateOp::Min,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "max_v".to_owned(),
                    op: AggregateOp::Max,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        },
    };

    let ctx = ExecContext::with_scopes(["metrics"]);
    let out = execute_query(&plan("cut-1"), &ir, &provider, &ctx).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].fields.get("s"),
        Some(&int_val(9_007_199_254_740_995))
    );
    assert_eq!(out[0].fields.get("c_all"), Some(&int_val(2)));
    assert_eq!(out[0].fields.get("c_v"), Some(&int_val(2)));
    assert_eq!(out[0].fields.get("min_v"), Some(&int_val(2)));
    assert_eq!(
        out[0].fields.get("max_v"),
        Some(&int_val(9_007_199_254_740_993))
    );
}

#[test]
fn e14_exact_avg_and_even_median_with_nulls() {
    let mut provider = InMemoryCutProvider::new();
    let ctx = ExecContext::with_scopes(["metrics"]);
    // E14: AVG(1, 2) == 3/2 and even MEDIAN(1, 2) == 3/2; NULL row ignored by SUM/AVG/MEDIAN/COUNT(v).
    let rows_e14 = vec![
        Row::new(BTreeMap::from([("v".to_owned(), int_val(1))])),
        Row::new(BTreeMap::from([("v".to_owned(), Value::Null)])),
        Row::new(BTreeMap::from([("v".to_owned(), int_val(2))])),
    ];
    provider.insert("cut-2", "metrics", rows_e14);

    let ir_e14 = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan("metrics")),
            keys: vec![],
            measures: vec![
                Measure {
                    alias: "avg_v".to_owned(),
                    op: AggregateOp::Avg,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactRational,
                },
                Measure {
                    alias: "med_v".to_owned(),
                    op: AggregateOp::Median,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactRational,
                },
                Measure {
                    alias: "c_all".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "c_v".to_owned(),
                    op: AggregateOp::Count,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        },
    };
    let out14 = execute_query(&plan("cut-2"), &ir_e14, &provider, &ctx).unwrap();
    assert_eq!(out14.len(), 1);
    assert_eq!(out14[0].fields.get("avg_v"), Some(&rat_val(3, 2)));
    assert_eq!(out14[0].fields.get("med_v"), Some(&rat_val(3, 2)));
    assert_eq!(out14[0].fields.get("c_all"), Some(&int_val(3)));
    assert_eq!(out14[0].fields.get("c_v"), Some(&int_val(2)));
}

#[test]
fn q06_odd_median_and_empty_global_vs_keyed_groups() {
    let rows = vec![
        Row::new(BTreeMap::from([("v".to_owned(), int_val(10))])),
        Row::new(BTreeMap::from([("v".to_owned(), int_val(30))])),
        Row::new(BTreeMap::from([("v".to_owned(), int_val(20))])),
    ];
    let mut provider = InMemoryCutProvider::new();
    provider.insert("cut-odd", "nums", rows);
    provider.insert("cut-empty", "nums", vec![]);

    let global_ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan("nums")),
            keys: vec![],
            measures: vec![
                Measure {
                    alias: "med".to_owned(),
                    op: AggregateOp::Median,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "s".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(field_expr("v", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "c".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        },
    };
    let ctx = ExecContext::with_scopes(["nums"]);
    let odd_out = execute_query(&plan("cut-odd"), &global_ir, &provider, &ctx).unwrap();
    assert_eq!(odd_out[0].fields.get("med"), Some(&int_val(20)));

    let empty_global = execute_query(&plan("cut-empty"), &global_ir, &provider, &ctx).unwrap();
    assert_eq!(empty_global.len(), 1);
    assert_eq!(empty_global[0].fields.get("c"), Some(&int_val(0)));
    assert_eq!(empty_global[0].fields.get("s"), Some(&Value::Null));
    assert_eq!(empty_global[0].fields.get("med"), Some(&Value::Null));

    // Keyed group over empty input emits 0 rows.
    let keyed_ir = QueryIr {
        root: QueryNode::Group {
            input: Box::new(scan("nums")),
            keys: vec![GroupKey {
                alias: "k".to_owned(),
                expr: field_expr("k", SemanticType::String),
            }],
            measures: vec![Measure {
                alias: "c".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        },
        ..global_ir
    };
    let empty_keyed = execute_query(&plan("cut-empty"), &keyed_ir, &provider, &ctx).unwrap();
    assert_eq!(empty_keyed, []);
}

#[test]
fn q07_binary64_group_aggregations_normalize_zero_and_reject_overflow() {
    let rows = vec![
        Row::new(BTreeMap::from([(
            "v".to_owned(),
            Value::Binary64Finite(-0.0),
        )])),
        Row::new(BTreeMap::from([(
            "v".to_owned(),
            Value::Binary64Finite(0.0),
        )])),
        Row::new(BTreeMap::from([(
            "v".to_owned(),
            Value::Binary64Finite(3.0),
        )])),
        Row::new(BTreeMap::from([(
            "v".to_owned(),
            Value::Binary64Finite(1.0),
        )])),
    ];
    let mut provider = InMemoryCutProvider::new();
    provider.insert("cut-b64", "measurements", rows);

    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan("measurements")),
            keys: vec![],
            measures: vec![
                Measure {
                    alias: "s".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(field_expr("v", SemanticType::Binary64Finite)),
                    semantic_type: SemanticType::Binary64Finite,
                },
                Measure {
                    alias: "a".to_owned(),
                    op: AggregateOp::Avg,
                    expr: Some(field_expr("v", SemanticType::Binary64Finite)),
                    semantic_type: SemanticType::Binary64Finite,
                },
                Measure {
                    alias: "m".to_owned(),
                    op: AggregateOp::Median,
                    expr: Some(field_expr("v", SemanticType::Binary64Finite)),
                    semantic_type: SemanticType::Binary64Finite,
                },
            ],
        },
    };
    let ctx = ExecContext::with_scopes(["measurements"]);
    let out = execute_query(&plan("cut-b64"), &ir, &provider, &ctx).unwrap();
    assert_eq!(out[0].fields.get("s"), Some(&Value::Binary64Finite(4.0)));
    assert_eq!(out[0].fields.get("a"), Some(&Value::Binary64Finite(1.0)));
    assert_eq!(out[0].fields.get("m"), Some(&Value::Binary64Finite(0.5)));

    // Negative zero only -> normalized to +0.0.
    provider.insert(
        "cut-nz",
        "measurements",
        vec![Row::new(BTreeMap::from([(
            "v".to_owned(),
            Value::Binary64Finite(-0.0),
        )]))],
    );
    let nz_out = execute_query(&plan("cut-nz"), &ir, &provider, &ctx).unwrap();
    match nz_out[0].fields.get("s") {
        Some(Value::Binary64Finite(f)) => assert_eq!(f.to_bits(), 0.0_f64.to_bits()),
        other => panic!("expected +0.0, got {other:?}"),
    }

    // Overflow in binary64 SUM rejected as nonfinite.
    provider.insert(
        "cut-ovf",
        "measurements",
        vec![
            Row::new(BTreeMap::from([(
                "v".to_owned(),
                Value::Binary64Finite(f64::MAX),
            )])),
            Row::new(BTreeMap::from([(
                "v".to_owned(),
                Value::Binary64Finite(f64::MAX),
            )])),
        ],
    );
    assert!(matches!(
        execute_query(&plan("cut-ovf"), &ir, &provider, &ctx),
        Err(ExecError::Binary64(_))
    ));
}

fn q08_pipeline_ir() -> QueryIr {
    let filter = QueryNode::Filter {
        input: Box::new(scan("repos")),
        predicate: Expr::Compare {
            cmp: CompareOp::Gte,
            left: Box::new(field_expr("stars", SemanticType::ExactInt)),
            right: Box::new(Expr::Literal {
                value: LiteralValue::ExactInt("10".to_owned()),
            }),
        },
    };
    let group = QueryNode::Group {
        input: Box::new(filter),
        keys: vec![GroupKey {
            alias: "repo".to_owned(),
            expr: field_expr("repo", SemanticType::String),
        }],
        measures: vec![Measure {
            alias: "total_stars".to_owned(),
            op: AggregateOp::Sum,
            expr: Some(field_expr("stars", SemanticType::ExactInt)),
            semantic_type: SemanticType::ExactInt,
        }],
    };
    let project = QueryNode::Project {
        input: Box::new(group),
        fields: vec![
            ProjectedField {
                alias: "repo".to_owned(),
                expr: field_expr("repo", SemanticType::String),
                semantic_type: SemanticType::String,
            },
            ProjectedField {
                alias: "total_stars".to_owned(),
                expr: Expr::AggregateRef {
                    alias: "total_stars".to_owned(),
                    agg: AggregateOp::Sum,
                    semantic_type: SemanticType::ExactInt,
                },
                semantic_type: SemanticType::ExactInt,
            },
        ],
    };
    let sort = QueryNode::Sort {
        input: Box::new(project),
        keys: vec![SortKey {
            expr: field_expr("total_stars", SemanticType::ExactInt),
            direction: SortDirection::Desc,
            nulls: NullsOrder::Last,
        }],
    };
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Limit {
            input: Box::new(sort),
            count: 2,
        },
    }
}

#[test]
fn q08_full_pipeline_with_aggregate_ref_and_merged_lineage() {
    let rows = vec![
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("ken".to_owned())),
                ("stars".to_owned(), int_val(10)),
            ]),
            vec!["ev-2".to_owned(), "ev-1".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("ken".to_owned())),
                ("stars".to_owned(), int_val(15)),
            ]),
            vec!["ev-1".to_owned(), "ev-3".to_owned()],
        ),
        Row::with_evidence(
            BTreeMap::from([
                ("repo".to_owned(), Value::String("bunny".to_owned())),
                ("stars".to_owned(), int_val(40)),
            ]),
            vec!["ev-9".to_owned()],
        ),
    ];
    let mut rev_rows = rows.clone();
    rev_rows.reverse();

    let mut p1 = InMemoryCutProvider::new();
    p1.insert("cut-1", "repos", rows);
    let mut p2 = InMemoryCutProvider::new();
    p2.insert("cut-1", "repos", rev_rows);

    let ir = q08_pipeline_ir();
    let ctx = ExecContext::with_scopes(["repos"]);
    let r1 = execute_query(&plan("cut-1"), &ir, &p1, &ctx).unwrap();
    let r2 = execute_query(&plan("cut-1"), &ir, &p2, &ctx).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(
        r1[0].fields.get("repo"),
        Some(&Value::String("bunny".to_owned()))
    );
    assert_eq!(r1[0].fields.get("total_stars"), Some(&int_val(40)));
    assert_eq!(
        r1[1].fields.get("repo"),
        Some(&Value::String("ken".to_owned()))
    );
    assert_eq!(r1[1].fields.get("total_stars"), Some(&int_val(25)));
    assert_eq!(r1[1].evidence_refs, vec!["ev-1", "ev-2", "ev-3"]);
}

#[test]
fn e12_gold_ratio_rollup_and_zero_denominator() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let cohorts = vec![
        Row::new(BTreeMap::from([
            ("num".to_owned(), int_val(1)),
            ("den".to_owned(), int_val(2)),
        ])),
        Row::new(BTreeMap::from([
            ("num".to_owned(), int_val(9)),
            ("den".to_owned(), int_val(10)),
        ])),
    ];
    let ratio = eval_gold_ratio(&cohorts, "num", "den", &mut tracker).unwrap();
    assert_eq!(ratio, rat_val(5, 6));

    let zero_den = vec![Row::new(BTreeMap::from([
        ("num".to_owned(), int_val(0)),
        ("den".to_owned(), int_val(0)),
    ]))];
    assert_eq!(
        eval_gold_ratio(&zero_den, "num", "den", &mut tracker).unwrap(),
        Value::Null
    );
}

#[test]
fn e21_budget_exhausted_mid_query_returns_typed_failure() {
    let rows: Vec<Row> = (0..10)
        .map(|i| Row::new(BTreeMap::from([("v".to_owned(), int_val(i))])))
        .collect();
    let mut provider = InMemoryCutProvider::new();
    provider.insert("cut-b", "nums", rows);

    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan("nums")),
            keys: vec![],
            measures: vec![Measure {
                alias: "s".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(field_expr("v", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactInt,
            }],
        },
    };
    let ctx = ExecContext::with_scopes(["nums"]);

    // Ops budget exhausted mid-query.
    let ops_budget = ExactBudget {
        max_ops: 3,
        ..ExactBudget::default()
    };
    assert!(matches!(
        execute_with_budget(&plan("cut-b"), &ir, &provider, &ctx, ops_budget),
        Err(ExecError::Exact(ExactError::BudgetExceeded {
            kind: "ops",
            ..
        }))
    ));

    // Retained values budget exhausted mid-query on MEDIAN.
    let med_ir = QueryIr {
        root: QueryNode::Group {
            input: Box::new(scan("nums")),
            keys: vec![],
            measures: vec![Measure {
                alias: "m".to_owned(),
                op: AggregateOp::Median,
                expr: Some(field_expr("v", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactRational,
            }],
        },
        ..ir
    };
    let ret_budget = ExactBudget {
        max_retained_values: 4,
        ..ExactBudget::default()
    };
    assert!(matches!(
        execute_with_budget(&plan("cut-b"), &med_ir, &provider, &ctx, ret_budget),
        Err(ExecError::Exact(ExactError::BudgetExceeded {
            kind: "retained_values",
            ..
        }))
    ));
}

#[test]
fn refuses_unratified_statistics_unknown_profiles_and_cross_profile_mixing() {
    let mut provider = InMemoryCutProvider::new();
    provider.insert(
        "cut-1",
        "nums",
        vec![Row::new(BTreeMap::from([(
            "v".to_owned(),
            Value::Binary64Finite(1.5),
        )]))],
    );
    let ctx = ExecContext::with_scopes(["nums"]);

    let corr_ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan("nums")),
            keys: vec![],
            measures: vec![Measure {
                alias: "c".to_owned(),
                op: AggregateOp::Correlation,
                expr: Some(field_expr("v", SemanticType::Binary64Finite)),
                semantic_type: SemanticType::Binary64Finite,
            }],
        },
    };
    assert!(matches!(
        execute_query(&plan("cut-1"), &corr_ir, &provider, &ctx),
        Err(ExecError::Profile(_))
    ));

    let bad_profile = QueryIr {
        numeric_profile: "float32.fast/v0".to_owned(),
        root: QueryNode::Group {
            input: Box::new(scan("nums")),
            keys: vec![],
            measures: vec![Measure {
                alias: "s".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(field_expr("v", SemanticType::Binary64Finite)),
                semantic_type: SemanticType::Binary64Finite,
            }],
        },
        ..corr_ir.clone()
    };
    assert!(matches!(
        execute_query(&plan("cut-1"), &bad_profile, &provider, &ctx),
        Err(ExecError::UnsupportedNumericProfile { .. })
    ));

    // Binary64Finite value passed to exact SUM must fail closed with TypeMismatch.
    let mixed_ir = QueryIr {
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        ..bad_profile
    };
    assert!(matches!(
        execute_query(&plan("cut-1"), &mixed_ir, &provider, &ctx),
        Err(ExecError::TypeMismatch { .. })
    ));
}
