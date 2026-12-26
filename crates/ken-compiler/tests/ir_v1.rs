//! Integration tests for `data-query-ir/v1` canonical identity and validation (`R01`, `R02`).

use std::collections::BTreeMap;

use ken_compiler::{
    AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
    GroupKey, IrError, Layer, LiteralValue, Measure, NullsOrder, ProjectedField, QueryIr,
    QueryNode, RelationRef, SemanticType, SortDirection, SortKey, decode_query_ir_json,
    query_ir_digest_hex,
};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};

fn filter_predicate(left_first: bool) -> Expr {
    let a = Expr::Compare {
        cmp: CompareOp::Eq,
        left: Box::new(Expr::Field {
            field_id: "repo".to_owned(),
            semantic_type: SemanticType::String,
        }),
        right: Box::new(Expr::Literal {
            value: LiteralValue::String("flyingrobots/ken".to_owned()),
        }),
    };
    let b = Expr::Compare {
        cmp: CompareOp::Gte,
        left: Box::new(Expr::Field {
            field_id: "stars".to_owned(),
            semantic_type: SemanticType::ExactInt,
        }),
        right: Box::new(Expr::Literal {
            value: LiteralValue::ExactInt("10".to_owned()),
        }),
    };
    Expr::Boolean {
        bool_op: BooleanOp::And,
        args: if left_first { vec![a, b] } else { vec![b, a] },
    }
}

fn sample_ir(left_first: bool) -> QueryIr {
    let scan = QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: "gh_repos".to_owned(),
            schema_digest: None,
        },
    };
    let filter = QueryNode::Filter {
        input: Box::new(scan),
        predicate: filter_predicate(left_first),
    };
    let group = QueryNode::Group {
        input: Box::new(filter),
        keys: vec![GroupKey {
            alias: "repo".to_owned(),
            expr: Expr::Field {
                field_id: "repo".to_owned(),
                semantic_type: SemanticType::String,
            },
        }],
        measures: vec![Measure {
            alias: "total_stars".to_owned(),
            op: AggregateOp::Sum,
            expr: Some(Expr::Field {
                field_id: "stars".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            semantic_type: SemanticType::ExactInt,
        }],
    };
    let project = QueryNode::Project {
        input: Box::new(group),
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
            expr: Expr::Field {
                field_id: "total_stars".to_owned(),
                semantic_type: SemanticType::ExactInt,
            },
            direction: SortDirection::Desc,
            nulls: NullsOrder::Last,
        }],
    };
    let limit = QueryNode::Limit {
        input: Box::new(sort),
        count: 25,
    };

    let mut parameters = BTreeMap::new();
    parameters.insert(
        "min_stars".to_owned(),
        LiteralValue::ExactInt("10".to_owned()),
    );

    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        root: limit,
        parameters,
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
    }
}

#[test]
fn equivalent_frontends_hash_identically_regardless_of_formatting() {
    let ir = sample_ir(true);
    let expected = query_ir_digest_hex(&ir).expect("valid IR");

    // Different formatting and top-level object key order.
    let raw = r#"{
        "executionProfile": "ken.exec/v1",
        "numericProfile": "bunny.exact/v1",
        "parameters": { "min_stars": { "kind": "exact_int", "value": "10" } },
        "root": {
            "count": 25,
            "input": {
                "input": {
                    "fields": [
                        { "alias": "repo", "expr": { "field_id": "repo", "op": "field", "semantic_type": "string" }, "semanticType": "string" },
                        { "alias": "total_stars", "expr": { "agg": "SUM", "alias": "total_stars", "op": "aggregate_ref", "semantic_type": "exact_int" }, "semanticType": "exact_int" }
                    ],
                    "input": {
                        "input": {
                            "input": { "op": "scan", "relation": { "layer": "silver", "name": "gh_repos" } },
                            "op": "filter",
                            "predicate": {
                                "args": [
                                    { "cmp": "eq", "left": { "field_id": "repo", "op": "field", "semantic_type": "string" }, "op": "compare", "right": { "op": "literal", "value": { "kind": "string", "value": "flyingrobots/ken" } } },
                                    { "cmp": "gte", "left": { "field_id": "stars", "op": "field", "semantic_type": "exact_int" }, "op": "compare", "right": { "op": "literal", "value": { "kind": "exact_int", "value": "10" } } }
                                ],
                                "bool_op": "and",
                                "op": "boolean"
                            }
                        },
                        "keys": [
                            { "alias": "repo", "expr": { "field_id": "repo", "op": "field", "semantic_type": "string" } }
                        ],
                        "measures": [
                            { "alias": "total_stars", "expr": { "field_id": "stars", "op": "field", "semantic_type": "exact_int" }, "op": "SUM", "semanticType": "exact_int" }
                        ],
                        "op": "group"
                    },
                    "op": "project"
                },
                "keys": [
                    { "direction": "desc", "expr": { "field_id": "total_stars", "op": "field", "semantic_type": "exact_int" }, "nulls": "last" }
                ],
                "op": "sort"
            },
            "op": "limit"
        },
        "version": "data-query-ir/v1"
    }"#;

    let decoded = decode_query_ir_json(raw).expect("valid JSON IR");
    let got = query_ir_digest_hex(&decoded).expect("digest");
    assert_eq!(got, expected);
}

#[test]
fn expression_order_and_profiles_change_digest() {
    let base = query_ir_digest_hex(&sample_ir(true)).unwrap();
    let reordered = query_ir_digest_hex(&sample_ir(false)).unwrap();
    assert_ne!(base, reordered, "must not reorder commutative expressions");

    let mut diff_profile = sample_ir(true);
    diff_profile.numeric_profile = KEN_BINARY64_PROFILE_ID.to_owned();
    assert_ne!(base, query_ir_digest_hex(&diff_profile).unwrap());

    let mut diff_param = sample_ir(true);
    diff_param.parameters.insert(
        "min_stars".to_owned(),
        LiteralValue::ExactInt("11".to_owned()),
    );
    assert_ne!(base, query_ir_digest_hex(&diff_param).unwrap());

    let mut diff_nulls = sample_ir(true);
    if let QueryNode::Sort { keys, .. } = diff_nulls.root.input_mut() {
        keys[0].nulls = NullsOrder::First;
    }
    assert_ne!(base, query_ir_digest_hex(&diff_nulls).unwrap());
}

#[test]
fn rejects_unknown_operators_unknown_fields_and_duplicate_keys() {
    let unknown_op = r#"{
        "version": "data-query-ir/v1",
        "numericProfile": "bunny.exact/v1",
        "executionProfile": "ken.exec/v1",
        "root": { "op": "eval_js", "code": "1+1" }
    }"#;
    assert!(matches!(
        decode_query_ir_json(unknown_op),
        Err(IrError::InvalidShape(_))
    ));

    let unknown_field = r#"{
        "version": "data-query-ir/v1",
        "numericProfile": "bunny.exact/v1",
        "executionProfile": "ken.exec/v1",
        "extra": true,
        "root": { "op": "scan", "relation": { "layer": "silver", "name": "gh_repos" } }
    }"#;
    assert!(matches!(
        decode_query_ir_json(unknown_field),
        Err(IrError::InvalidShape(_))
    ));

    let dup_key = r#"{
        "version": "data-query-ir/v1",
        "version": "data-query-ir/v1",
        "numericProfile": "bunny.exact/v1",
        "executionProfile": "ken.exec/v1",
        "root": { "op": "scan", "relation": { "layer": "silver", "name": "gh_repos" } }
    }"#;
    assert!(matches!(
        decode_query_ir_json(dup_key),
        Err(IrError::Canon(_))
    ));
}

#[test]
fn rejects_unratified_statistics_bad_versions_and_malformed_literals() {
    let mut bad_version = sample_ir(true);
    bad_version.version = "data-query-ir/v99".to_owned();
    assert!(matches!(
        query_ir_digest_hex(&bad_version),
        Err(IrError::UnsupportedVersion { .. })
    ));

    let mut bad_profile = sample_ir(true);
    bad_profile.numeric_profile = "float32.fast/v0".to_owned();
    assert!(matches!(
        query_ir_digest_hex(&bad_profile),
        Err(IrError::UnsupportedNumericProfile { .. })
    ));

    let correlation_ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "metrics".to_owned(),
                    schema_digest: None,
                },
            }),
            keys: vec![],
            measures: vec![Measure {
                alias: "corr".to_owned(),
                op: AggregateOp::Correlation,
                expr: None,
                semantic_type: SemanticType::Binary64Finite,
            }],
        },
    };
    assert!(matches!(
        query_ir_digest_hex(&correlation_ir),
        Err(IrError::Profile(_))
    ));

    let nan_ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::from([(
            "bad".to_owned(),
            LiteralValue::Binary64Finite(f64::NAN),
        )]),
        root: QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Bronze,
                name: "events".to_owned(),
                schema_digest: None,
            },
        },
    };
    assert_eq!(query_ir_digest_hex(&nan_ir), Err(IrError::NonFiniteLiteral));

    let neg_zero_ir = QueryIr {
        parameters: BTreeMap::from([(
            "z".to_owned(),
            LiteralValue::Binary64Finite(-0.0),
        )]),
        ..nan_ir.clone()
    };
    let pos_zero_ir = QueryIr {
        parameters: BTreeMap::from([(
            "z".to_owned(),
            LiteralValue::Binary64Finite(0.0),
        )]),
        ..nan_ir
    };
    assert_eq!(
        query_ir_digest_hex(&neg_zero_ir).unwrap(),
        query_ir_digest_hex(&pos_zero_ir).unwrap()
    );
}

#[test]
fn rejects_duplicate_aliases_and_invalid_boolean_arity() {
    let dup_project = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Project {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "repos".to_owned(),
                    schema_digest: None,
                },
            }),
            fields: vec![
                ProjectedField {
                    alias: "x".to_owned(),
                    expr: Expr::Literal {
                        value: LiteralValue::Bool(true),
                    },
                    semantic_type: SemanticType::Bool,
                },
                ProjectedField {
                    alias: "x".to_owned(),
                    expr: Expr::Literal {
                        value: LiteralValue::Bool(false),
                    },
                    semantic_type: SemanticType::Bool,
                },
            ],
        },
    };
    assert!(matches!(
        query_ir_digest_hex(&dup_project),
        Err(IrError::DuplicateAlias {
            context: "project",
            ..
        })
    ));

    let bad_not = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Filter {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "repos".to_owned(),
                    schema_digest: None,
                },
            }),
            predicate: Expr::Boolean {
                bool_op: BooleanOp::Not,
                args: vec![],
            },
        },
    };
    assert!(matches!(
        query_ir_digest_hex(&bad_not),
        Err(IrError::InvalidBooleanArity { op: "not", .. })
    ));
}

trait InputMut {
    fn input_mut(&mut self) -> &mut QueryNode;
}

impl InputMut for QueryNode {
    fn input_mut(&mut self) -> &mut QueryNode {
        match self {
            Self::Limit { input, .. }
            | Self::Sort { input, .. }
            | Self::Project { input, .. }
            | Self::Group { input, .. }
            | Self::Filter { input, .. } => input.as_mut(),
            Self::Scan { .. } => panic!("scan has no input"),
        }
    }
}
