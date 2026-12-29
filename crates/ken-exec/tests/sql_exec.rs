//! Integration tests verifying SQL-lowered `QueryIr` matches `ken-exec` results.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::{
    AdmissionOutcome, AggregateOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
    Expr, FieldMeta, GroupKey, Layer, LiteralValue, Measure, MeasureLaw, NullsOrder, QueryIr,
    QueryNode, RelationMeta, RelationRef, SemanticType, SortDirection, SortKey, TemporalRole,
    admit_query, parse_sql_to_ir,
};
use ken_exec::{ExecContext, InMemoryCutProvider, Row, Value, execute_query};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};

fn catalog() -> BTreeMap<String, RelationMeta> {
    let fields = BTreeMap::from([
        (
            "day".to_owned(),
            FieldMeta {
                field_id: "day".to_owned(),
                quantity_kind: "DateDay".to_owned(),
                unit: "date".to_owned(),
                currency: None,
                temporal_role: Some(TemporalRole::EventTime),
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
    ]);
    BTreeMap::from([(
        "daily_traffic".to_owned(),
        RelationMeta {
            name: "daily_traffic".to_owned(),
            grain: vec!["day".to_owned(), "repo".to_owned()],
            fields,
        },
    )])
}

fn provider() -> InMemoryCutProvider {
    let tracker = ExactTracker::new(ExactBudget::default());
    let mk_row = |day: &str, repo: &str, views: i128| {
        Row::new(BTreeMap::from([
            ("day".to_owned(), Value::String(day.to_owned())),
            ("repo".to_owned(), Value::String(repo.to_owned())),
            (
                "views".to_owned(),
                Value::ExactInt(ExactBigInt::from_i128(views, &tracker).unwrap()),
            ),
        ]))
    };
    let mut p = InMemoryCutProvider::new();
    p.insert(
        "cut-1",
        "daily_traffic",
        vec![
            mk_row("2026-01-01", "ken", 10),
            mk_row("2026-01-02", "ken", 25),
            mk_row("2026-01-01", "graft", 5),
            mk_row("2026-01-02", "graft", 40),
            mk_row("2026-01-01", "bijou", 3),
        ],
    );
    p
}

#[test]
fn sql_grouped_query_matches_manual_query_ir_execution() {
    let sql = "SELECT repo, SUM(views) AS total_views FROM daily_traffic WHERE views >= 5 GROUP BY repo ORDER BY total_views DESC LIMIT 2";
    let sql_ir = parse_sql_to_ir(sql).unwrap();

    let manual_ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Limit {
            count: 2,
            input: Box::new(QueryNode::Sort {
                keys: vec![SortKey {
                    expr: Expr::AggregateRef {
                        alias: "total_views".to_owned(),
                        agg: AggregateOp::Sum,
                        semantic_type: SemanticType::ExactInt,
                    },
                    direction: SortDirection::Desc,
                    nulls: NullsOrder::First,
                }],
                input: Box::new(QueryNode::Group {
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
                    input: Box::new(QueryNode::Filter {
                        predicate: Expr::Compare {
                            cmp: CompareOp::Gte,
                            left: Box::new(Expr::Field {
                                field_id: "views".to_owned(),
                                semantic_type: SemanticType::String,
                            }),
                            right: Box::new(Expr::Literal {
                                value: LiteralValue::ExactInt("5".to_owned()),
                            }),
                        },
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "daily_traffic".to_owned(),
                                schema_digest: None,
                            },
                        }),
                    }),
                }),
            }),
        },
    };

    let cat = catalog();
    let prov = provider();
    let ctx = ExecContext::with_scopes(["daily_traffic"]);

    let AdmissionOutcome::Admitted(sql_plan) =
        admit_query(&sql_ir, &cat, "cut-1", "cat-1", &[], &BTreeSet::new()).unwrap()
    else {
        panic!("expected sql query to be admitted");
    };
    let AdmissionOutcome::Admitted(manual_plan) =
        admit_query(&manual_ir, &cat, "cut-1", "cat-1", &[], &BTreeSet::new()).unwrap()
    else {
        panic!("expected manual query to be admitted");
    };

    let sql_rows = execute_query(&sql_plan, &sql_ir, &prov, &ctx).unwrap();
    let manual_rows = execute_query(&manual_plan, &manual_ir, &prov, &ctx).unwrap();

    assert_eq!(sql_rows, manual_rows);
    assert_eq!(sql_rows.len(), 2);
    assert_eq!(
        sql_rows[0].fields["repo"],
        Value::String("graft".to_owned())
    );
    assert_eq!(sql_rows[1].fields["repo"], Value::String("ken".to_owned()));
}
