//! Integration tests for the SQL frontend (`parse_sql_to_ir`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_compiler::{
    AdmissionOutcome, AggregateOp, CompareOp, ERR_NON_ADDITIVE_SUM, Expr, FieldMeta, Layer,
    LiteralValue, MeasureLaw, NullsOrder, QueryNode, RelationMeta, SortDirection, SqlError,
    TemporalRole, TypeCheckError, admit_query, parse_sql_to_ir, query_ir_digest_hex,
    run_if_admitted, typecheck_query_ir,
};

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

fn daily_traffic_catalog() -> BTreeMap<String, RelationMeta> {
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
            "repo",
            "RepoId",
            "id",
            None,
            None,
            MeasureLaw::NonAdditive,
            &[],
        ),
        field(
            "region",
            "RegionCode",
            "code",
            None,
            None,
            MeasureLaw::NonAdditive,
            &[],
        ),
        field(
            "path",
            "UrlPath",
            "path",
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

#[test]
fn select_sum_unique_visitors_fails_e042_without_history_io() {
    let ir = parse_sql_to_ir("SELECT SUM(unique_visitors) FROM daily_traffic")
        .expect("SQL should parse cleanly into QueryIr");

    let catalog = daily_traffic_catalog();
    let err = typecheck_query_ir(&ir, &catalog).expect_err("must reject E042");
    assert!(matches!(err, TypeCheckError::NonAdditiveSum { .. }));
    assert!(err.to_string().contains(ERR_NON_ADDITIVE_SUM));

    // Admission gate must refuse prior to invoking history provider closure.
    let outcome = admit_query(&ir, &catalog, "cut-1", "cat-1", &[], &BTreeSet::new())
        .expect("admission should evaluate cleanly");
    assert!(matches!(outcome, AdmissionOutcome::Refused { .. }));

    let io_calls = AtomicUsize::new(0);
    let ran = run_if_admitted(&outcome, |_plan| {
        io_calls.fetch_add(1, Ordering::SeqCst);
    });
    assert!(ran.is_none());
    assert_eq!(io_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn full_select_where_group_order_limit_lowers_and_typechecks() {
    let sql = "
        -- aggregate additive views per repo
        SELECT repo, SUM(views) AS total_views
        FROM silver.daily_traffic
        WHERE views >= 10 AND region IN ('us', 'eu') AND path LIKE '/docs%'
        GROUP BY repo
        ORDER BY total_views DESC NULLS LAST
        LIMIT 5;
    ";
    let ir = parse_sql_to_ir(sql).expect("valid SQL parses");
    typecheck_query_ir(&ir, &daily_traffic_catalog()).expect("additive sum typechecks");
    assert_eq!(query_ir_digest_hex(&ir).unwrap().len(), 64);

    let QueryNode::Limit { input, count } = &ir.root else {
        panic!("expected Limit root, got {:?}", ir.root);
    };
    assert_eq!(*count, 5);

    let QueryNode::Sort { input, keys } = input.as_ref() else {
        panic!("expected Sort under Limit");
    };
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].direction, SortDirection::Desc);
    assert_eq!(keys[0].nulls, NullsOrder::Last);
    assert!(matches!(
        &keys[0].expr,
        Expr::AggregateRef {
            alias,
            agg: AggregateOp::Sum,
            ..
        } if alias == "total_views"
    ));

    let QueryNode::Group {
        input,
        keys,
        measures,
    } = input.as_ref()
    else {
        panic!("expected Group under Sort");
    };
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].alias, "repo");
    assert_eq!(measures.len(), 1);
    assert_eq!(measures[0].alias, "total_views");
    assert_eq!(measures[0].op, AggregateOp::Sum);

    let QueryNode::Filter { input, predicate } = input.as_ref() else {
        panic!("expected Filter under Group");
    };
    assert!(matches!(predicate, Expr::Boolean { .. }));

    let QueryNode::Scan { relation } = input.as_ref() else {
        panic!("expected Scan under Filter");
    };
    assert_eq!(relation.layer, Layer::Silver);
    assert_eq!(relation.name, "daily_traffic");
}

#[test]
fn select_star_with_rich_where_predicates() {
    let sql = "SELECT * FROM bronze.raw_events WHERE (a <> -42 OR b IS NOT NULL) AND NOT (c NOT IN (1, 2) AND d ILIKE '%foo%')";
    let ir = parse_sql_to_ir(sql).expect("valid SQL parses");
    let QueryNode::Filter { input, predicate } = &ir.root else {
        panic!("expected Filter");
    };
    assert!(matches!(
        input.as_ref(),
        QueryNode::Scan { relation } if relation.layer == Layer::Bronze && relation.name == "raw_events"
    ));
    assert!(matches!(predicate, Expr::Boolean { .. }));

    // Check negative integer literal canonicalization
    let neg = parse_sql_to_ir("SELECT * FROM events WHERE delta = -000").unwrap();
    let QueryNode::Filter { predicate, .. } = neg.root else {
        panic!("expected Filter");
    };
    assert!(matches!(
        predicate,
        Expr::Compare {
            cmp: CompareOp::Eq,
            right,
            ..
        } if matches!(*right, Expr::Literal { value: LiteralValue::ExactInt(ref s) } if s == "0")
    ));
}

#[test]
fn rejects_unratified_stats_and_invalid_sql() {
    assert!(matches!(
        parse_sql_to_ir("SELECT CORRELATION(views) FROM daily_traffic"),
        Err(SqlError::Ir(_))
    ));
    assert!(matches!(parse_sql_to_ir("   "), Err(SqlError::EmptyInput)));
    assert!(matches!(
        parse_sql_to_ir("SELECT SUM(*) FROM daily_traffic"),
        Err(SqlError::InvalidAggregateArity { .. })
    ));
    assert!(matches!(
        parse_sql_to_ir("SELECT * FROM unknown_layer.daily_traffic"),
        Err(SqlError::InvalidLayer { .. })
    ));
    assert!(matches!(
        parse_sql_to_ir("SELECT FOO(views) FROM daily_traffic"),
        Err(SqlError::UnsupportedFeature { .. })
    ));
    assert!(matches!(
        parse_sql_to_ir("SELECT * FROM daily_traffic WHERE name = 'unterminated"),
        Err(SqlError::UnterminatedString { .. })
    ));
}
