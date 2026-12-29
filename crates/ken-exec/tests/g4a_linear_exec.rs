//! Integration tests for the linear reference executor (`G4a`: `Q02`–`Q05`, `R03`, `E16`).

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::{
    AdmittedPlan, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer,
    LiteralValue, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType,
    SortDirection, SortKey,
};
use ken_exec::{ExecContext, ExecError, InMemoryCutProvider, Row, Value, execute_linear};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};

fn plan(cut: &str) -> AdmittedPlan {
    AdmittedPlan {
        query_ir_digest: "ir-digest".to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: "cat-digest".to_owned(),
        obligations: Vec::new(),
    }
}

fn int_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn sample_rows() -> Vec<Row> {
    vec![
        Row::new(BTreeMap::from([
            ("repo".to_owned(), Value::String("ken".to_owned())),
            ("stars".to_owned(), int_val(50)),
        ])),
        Row::new(BTreeMap::from([
            ("repo".to_owned(), Value::String("wesley".to_owned())),
            ("stars".to_owned(), int_val(100)),
        ])),
        Row::new(BTreeMap::from([
            ("repo".to_owned(), Value::String("parley".to_owned())),
            ("stars".to_owned(), Value::Null),
        ])),
        Row::new(BTreeMap::from([
            ("repo".to_owned(), Value::String("bunny".to_owned())),
            ("stars".to_owned(), int_val(100)),
        ])),
    ]
}

fn top_repos_query() -> QueryIr {
    let scan = QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: "repos".to_owned(),
            schema_digest: None,
        },
    };
    let filter = QueryNode::Filter {
        input: Box::new(scan),
        predicate: Expr::Compare {
            cmp: CompareOp::Ne,
            left: Box::new(Expr::Field {
                field_id: "repo".to_owned(),
                semantic_type: SemanticType::String,
            }),
            right: Box::new(Expr::Literal {
                value: LiteralValue::String("excluded".to_owned()),
            }),
        },
    };
    let project = QueryNode::Project {
        input: Box::new(filter),
        fields: vec![
            ProjectedField {
                alias: "repo".to_owned(),
                expr: Expr::Field {
                    field_id: "repo".to_owned(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            },
            ProjectedField {
                alias: "stars".to_owned(),
                expr: Expr::Field {
                    field_id: "stars".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
                semantic_type: SemanticType::ExactInt,
            },
        ],
    };
    let sort = QueryNode::Sort {
        input: Box::new(project),
        keys: vec![SortKey {
            expr: Expr::Field {
                field_id: "stars".to_owned(),
                semantic_type: SemanticType::ExactInt,
            },
            direction: SortDirection::Desc,
            nulls: NullsOrder::Last,
        }],
    };
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        root: QueryNode::Limit {
            input: Box::new(sort),
            count: 4,
        },
        parameters: BTreeMap::new(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
    }
}

#[test]
fn e16_scan_order_permutation_yields_identical_sorted_output() {
    let forward = sample_rows();
    let mut reversed = sample_rows();
    reversed.reverse();

    let mut p1 = InMemoryCutProvider::new();
    p1.insert("cut-1", "repos", forward);
    let mut p2 = InMemoryCutProvider::new();
    p2.insert("cut-1", "repos", reversed);

    let ctx = ExecContext::with_scopes(["repos"]);
    let r1 = execute_linear(&plan("cut-1"), &top_repos_query(), &p1, &ctx).unwrap();
    let r2 = execute_linear(&plan("cut-1"), &top_repos_query(), &p2, &ctx).unwrap();
    assert_eq!(r1, r2);

    // Stars desc with tie-break on canonical row key and NULLs last.
    let names: Vec<&str> = r1
        .iter()
        .map(|row| match row.fields.get("repo") {
            Some(Value::String(s)) => s.as_str(),
            _ => panic!("expected string repo"),
        })
        .collect();
    assert_eq!(names, vec!["bunny", "wesley", "ken", "parley"]);
}

#[test]
fn r03_denied_scope_unavailable_history_and_cancellation() {
    let mut provider = InMemoryCutProvider::new();
    provider.insert("cut-1", "repos", sample_rows());

    // Denied scope.
    let no_scope = ExecContext::with_scopes(BTreeSet::<String>::new());
    assert_eq!(
        execute_linear(&plan("cut-1"), &top_repos_query(), &provider, &no_scope),
        Err(ExecError::ScopeDenied {
            relation: "repos".to_owned()
        })
    );

    // Unavailable history.
    let ok_scope = ExecContext::with_scopes(["repos"]);
    assert_eq!(
        execute_linear(
            &plan("missing-cut"),
            &top_repos_query(),
            &provider,
            &ok_scope
        ),
        Err(ExecError::HistoryUnavailable {
            cut_digest: "missing-cut".to_owned(),
            relation: "repos".to_owned()
        })
    );

    // Cooperative cancellation.
    let cancelled = ExecContext::with_scopes(["repos"]);
    cancelled.cancel();
    assert_eq!(
        execute_linear(&plan("cut-1"), &top_repos_query(), &provider, &cancelled),
        Err(ExecError::Cancelled)
    );
}
