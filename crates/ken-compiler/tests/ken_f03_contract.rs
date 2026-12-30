//! Contract tests for `F03` — normalizing typed population constraints without narrowing unsafely (`EF02`, `EF03`).
//!
//! Structured into `ken_f03_contract::golden` and `ken_f03_contract::boundary` so
//! `cargo test --test ken_f03_contract`, `cargo test ken_f03_contract::golden`, and
//! `cargo test ken_f03_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f03_contract {
    use std::cmp::Ordering;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_canon::{ExactInt, ExactRational};
    use ken_compiler::domain::{
        DemandSatisfiability, DischargeRefusal, DischargeVerdict, DomainBudget, DomainError,
        DomainNormalization, SliceSpec, WideningReason, check_slice_discharge, enumerate_iso_days,
        evaluate_population_domain, exact_int_next, solve_demand_from_json, solve_query_demand,
    };
    use ken_compiler::evidence::{
        CanonicalValue, CompletenessKind, EvidenceLimits, EvidenceSubject, FieldEquality,
        FieldInterval, FieldKeySet, FieldNullConstraint, NullConstraintKind, ObservationKind,
        PlanStrategy, PopulationDomain, TemporalAxis, footprint_digest_hex,
        validate_evidence_footprint,
    };
    use ken_compiler::footprint::{FootprintError, FootprintRequest};
    use ken_compiler::{
        AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
        FieldMeta, GroupKey, Layer, LiteralValue, Measure, MeasureLaw, ProjectedField, QueryIr,
        QueryNode, RelationMeta, RelationRef, SemanticType, SortDirection, SortKey, TemporalRole,
        TypeCheckError, parse_sql_to_ir,
    };
    use ken_numeric::EXACT_PROFILE_ID;
    use serde::Deserialize;
    use serde_json::Value;

    const RFC10_TWO_DAY_KEN_SQL: &str = "\
        SELECT repo, SUM(views) AS views \
        FROM gh_profile_repo_daily \
        WHERE repo = 'flyingrobots/ken' \
          AND day >= '2026-01-01' AND day < '2026-01-03' \
        GROUP BY repo";

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn gh_profile_catalog() -> BTreeMap<String, RelationMeta> {
        let path = repo_root().join("fixtures/gh-profile/catalog_v2.json");
        let raw = fs::read_to_string(&path).expect("read catalog_v2.json");
        let doc: Value = serde_json::from_str(&raw).expect("parse catalog_v2.json");
        let mut out = BTreeMap::new();
        for rel in doc["relations"].as_array().expect("relations array") {
            let name = rel["name"].as_str().expect("relation name").to_owned();
            let grain: Vec<String> = rel["grain"]
                .as_array()
                .expect("grain array")
                .iter()
                .map(|g| g.as_str().expect("grain str").to_owned())
                .collect();
            let mut fields = BTreeMap::new();
            for field in rel["fields"].as_array().expect("fields array") {
                let field_id = field["id"].as_str().expect("field id").to_owned();
                let st = &field["semanticType"];
                let law = match st["law"].as_str().expect("law") {
                    "SUM" => MeasureLaw::Sum,
                    "RATIO" => MeasureLaw::Ratio,
                    _ => MeasureLaw::NonAdditive,
                };
                let temporal_role = st["temporalRole"].as_str().map(|r| match r {
                    "EVENT_TIME" => TemporalRole::EventTime,
                    "OBSERVATION_TIME" => TemporalRole::ObservationTime,
                    other => panic!("unexpected temporalRole {other}"),
                });
                let additive_across = st["additiveAcross"]
                    .as_array()
                    .expect("additiveAcross")
                    .iter()
                    .map(|d| d.as_str().expect("dim").to_owned())
                    .collect();
                fields.insert(
                    field_id.clone(),
                    FieldMeta {
                        field_id,
                        quantity_kind: st["quantityKind"]
                            .as_str()
                            .expect("quantityKind")
                            .to_owned(),
                        unit: st["unit"].as_str().expect("unit").to_owned(),
                        currency: st["currency"].as_str().map(str::to_owned),
                        temporal_role,
                        law,
                        additive_across,
                    },
                );
            }
            out.insert(
                name.clone(),
                RelationMeta {
                    name,
                    grain,
                    fields,
                },
            );
        }
        out
    }

    fn sample_subject() -> EvidenceSubject {
        EvidenceSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: "flyingrobots/ken".to_owned(),
            native_cut_digest: "a".repeat(64),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: "b".repeat(64),
            evidence_catalog_digest: Some("c".repeat(64)),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: "d".repeat(64),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: "e".repeat(64),
        }
    }

    fn solve_sql(sql: &str) -> DomainNormalization {
        let catalog = gh_profile_catalog();
        let subject = sample_subject();
        let ir = parse_sql_to_ir(sql).expect("parse SQL");
        let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
        let norm = solve_query_demand(&ir, &req, &DomainBudget::DEFAULT).expect("solve demand");
        assert_valid_footprint(&norm);
        norm
    }

    fn assert_valid_footprint(norm: &DomainNormalization) {
        validate_evidence_footprint(&norm.footprint, &EvidenceLimits::DEFAULT)
            .expect("normalized footprint must validate cleanly");
        let recomputed = footprint_digest_hex(&norm.footprint).expect("recompute digest");
        assert_eq!(norm.footprint_digest, recomputed);
        assert_eq!(
            norm.footprint.footprint_digest.as_deref(),
            Some(recomputed.as_str())
        );
    }

    fn two_day_ken_event_time_slice() -> SliceSpec {
        SliceSpec {
            relation: "gh_profile_repo_daily".to_owned(),
            layer: Layer::Silver,
            domain: PopulationDomain {
                equalities: vec![FieldEquality {
                    field_id: "repo".to_owned(),
                    value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                }],
                key_sets: vec![],
                intervals: vec![FieldInterval {
                    field_id: "day".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                    upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
                }],
                null_constraints: vec![],
                temporal_role: Some(TemporalRole::EventTime),
                unrestricted: false,
            },
            temporal_axis: Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            }),
        }
    }

    fn full_relation_slice() -> SliceSpec {
        SliceSpec {
            relation: "gh_profile_repo_daily".to_owned(),
            layer: Layer::Silver,
            domain: PopulationDomain {
                equalities: vec![],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role: None,
                unrestricted: true,
            },
            temporal_axis: None,
        }
    }

    // -----------------------------------------------------------------------
    // Independent 3-valued SQL reference evaluator for brute-force oracle.
    // Shares ZERO normalization logic with `ken_compiler::domain`.
    // -----------------------------------------------------------------------

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TriBool {
        True,
        False,
        Unknown,
    }

    fn oracle_eval_expr_value(
        expr: &Expr,
        row: &BTreeMap<String, CanonicalValue>,
    ) -> CanonicalValue {
        match expr {
            Expr::Field { field_id, .. } => {
                row.get(field_id).cloned().unwrap_or(CanonicalValue::Null)
            }
            Expr::Literal { value } => match value {
                LiteralValue::Null => CanonicalValue::Null,
                LiteralValue::Bool(b) => CanonicalValue::Bool(*b),
                LiteralValue::String(s) => CanonicalValue::String(s.clone()),
                LiteralValue::ExactInt(s) => {
                    CanonicalValue::ExactInt(ExactInt::parse(s).expect("valid int literal"))
                }
                LiteralValue::ExactRational(s) => {
                    let (n, d) = s.split_once('/').expect("rat");
                    let ni: i128 = n.parse().expect("num");
                    let di: i128 = d.parse().expect("den");
                    CanonicalValue::ExactRational(
                        ExactRational::from_i128(ni, di).expect("valid rat"),
                    )
                }
                LiteralValue::Binary64Finite(f) => {
                    CanonicalValue::Binary64Finite(if *f == 0.0 { 0.0 } else { *f })
                }
            },
            _ => match oracle_eval_pred(expr, row) {
                TriBool::True => CanonicalValue::Bool(true),
                TriBool::False => CanonicalValue::Bool(false),
                TriBool::Unknown => CanonicalValue::Null,
            },
        }
    }

    fn oracle_like(text: &str, pattern: &str, case_insensitive: bool) -> bool {
        let t: Vec<char> = if case_insensitive {
            text.to_lowercase().chars().collect()
        } else {
            text.chars().collect()
        };
        let p: Vec<char> = if case_insensitive {
            pattern.to_lowercase().chars().collect()
        } else {
            pattern.chars().collect()
        };
        let (mut ti, mut pi) = (0usize, 0usize);
        let (mut star_pi, mut match_ti) = (None, 0usize);
        while ti < t.len() {
            if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
                ti += 1;
                pi += 1;
            } else if pi < p.len() && p[pi] == '%' {
                star_pi = Some(pi);
                match_ti = ti;
                pi += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                match_ti += 1;
                ti = match_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '%' {
            pi += 1;
        }
        pi == p.len()
    }

    fn oracle_eval_pred(expr: &Expr, row: &BTreeMap<String, CanonicalValue>) -> TriBool {
        match expr {
            Expr::Field { field_id, .. } => match row.get(field_id) {
                Some(CanonicalValue::Bool(true)) => TriBool::True,
                Some(CanonicalValue::Bool(false)) => TriBool::False,
                _ => TriBool::Unknown,
            },
            Expr::Literal { value } => match value {
                LiteralValue::Bool(true) => TriBool::True,
                LiteralValue::Bool(false) => TriBool::False,
                _ => TriBool::Unknown,
            },
            Expr::Compare { cmp, left, right } => oracle_eval_compare(*cmp, left, right, row),
            Expr::Boolean { bool_op, args } => oracle_eval_boolean(*bool_op, args, row),
            Expr::IsNull { input, negated } => {
                let is_null = matches!(oracle_eval_expr_value(input, row), CanonicalValue::Null);
                tri_bool(if *negated { !is_null } else { is_null })
            }
            Expr::In {
                input,
                values,
                negated,
            } => oracle_eval_in(input, values, *negated, row),
            Expr::Like {
                input,
                pattern,
                case_insensitive,
                negated,
            } => match oracle_eval_expr_value(input, row) {
                CanonicalValue::Null => TriBool::Unknown,
                CanonicalValue::String(text) => {
                    let m = oracle_like(&text, pattern, *case_insensitive);
                    tri_bool(if *negated { !m } else { m })
                }
                other => panic!("LIKE on non-string {other:?}"),
            },
            Expr::AggregateRef { .. } => panic!("AggregateRef not valid in pre-group scan oracle"),
        }
    }

    const fn tri_bool(b: bool) -> TriBool {
        if b { TriBool::True } else { TriBool::False }
    }

    fn oracle_compare_values(a: &CanonicalValue, b: &CanonicalValue) -> Option<Ordering> {
        match (a, b) {
            (CanonicalValue::Bool(x), CanonicalValue::Bool(y)) => Some(x.cmp(y)),
            (CanonicalValue::String(x), CanonicalValue::String(y)) => Some(x.cmp(y)),
            (CanonicalValue::ExactInt(x), CanonicalValue::ExactInt(y)) => {
                let xi: i128 = x.as_str().parse().expect("oracle ExactInt fits i128");
                let yi: i128 = y.as_str().parse().expect("oracle ExactInt fits i128");
                Some(xi.cmp(&yi))
            }
            (CanonicalValue::ExactRational(x), CanonicalValue::ExactRational(y)) => {
                let xn: i128 = x.num().parse().expect("oracle rational num fits i128");
                let xd: i128 = x.den().parse().expect("oracle rational den fits i128");
                let yn: i128 = y.num().parse().expect("oracle rational num fits i128");
                let yd: i128 = y.den().parse().expect("oracle rational den fits i128");
                assert!(
                    xd > 0 && yd > 0,
                    "oracle rational denominators must be positive"
                );
                let lhs = xn
                    .checked_mul(yd)
                    .expect("oracle rational cross-mul fits i128");
                let rhs = yn
                    .checked_mul(xd)
                    .expect("oracle rational cross-mul fits i128");
                Some(lhs.cmp(&rhs))
            }
            (CanonicalValue::Binary64Finite(x), CanonicalValue::Binary64Finite(y)) => {
                if !x.is_finite() || !y.is_finite() {
                    return None;
                }
                let nx = if *x == 0.0 { 0.0 } else { *x };
                let ny = if *y == 0.0 { 0.0 } else { *y };
                nx.partial_cmp(&ny)
            }
            _ => None,
        }
    }

    fn oracle_eval_compare(
        cmp: CompareOp,
        left: &Expr,
        right: &Expr,
        row: &BTreeMap<String, CanonicalValue>,
    ) -> TriBool {
        let l = oracle_eval_expr_value(left, row);
        let r = oracle_eval_expr_value(right, row);
        if matches!(l, CanonicalValue::Null) || matches!(r, CanonicalValue::Null) {
            return TriBool::Unknown;
        }
        let ord = oracle_compare_values(&l, &r).expect("comparable values");
        tri_bool(match cmp {
            CompareOp::Eq => ord == Ordering::Equal,
            CompareOp::Ne => ord != Ordering::Equal,
            CompareOp::Lt => ord == Ordering::Less,
            CompareOp::Lte => ord != Ordering::Greater,
            CompareOp::Gt => ord == Ordering::Greater,
            CompareOp::Gte => ord != Ordering::Less,
        })
    }

    fn oracle_eval_boolean(
        bool_op: BooleanOp,
        args: &[Expr],
        row: &BTreeMap<String, CanonicalValue>,
    ) -> TriBool {
        match bool_op {
            BooleanOp::Not => match oracle_eval_pred(&args[0], row) {
                TriBool::True => TriBool::False,
                TriBool::False => TriBool::True,
                TriBool::Unknown => TriBool::Unknown,
            },
            BooleanOp::And => {
                let mut saw_unknown = false;
                for arg in args {
                    match oracle_eval_pred(arg, row) {
                        TriBool::False => return TriBool::False,
                        TriBool::Unknown => saw_unknown = true,
                        TriBool::True => {}
                    }
                }
                if saw_unknown {
                    TriBool::Unknown
                } else {
                    TriBool::True
                }
            }
            BooleanOp::Or => {
                let mut saw_unknown = false;
                for arg in args {
                    match oracle_eval_pred(arg, row) {
                        TriBool::True => return TriBool::True,
                        TriBool::Unknown => saw_unknown = true,
                        TriBool::False => {}
                    }
                }
                if saw_unknown {
                    TriBool::Unknown
                } else {
                    TriBool::False
                }
            }
        }
    }

    fn oracle_eval_in(
        input: &Expr,
        values: &[Expr],
        negated: bool,
        row: &BTreeMap<String, CanonicalValue>,
    ) -> TriBool {
        let cand = oracle_eval_expr_value(input, row);
        if matches!(cand, CanonicalValue::Null) {
            return TriBool::Unknown;
        }
        let mut found = false;
        for v in values {
            let item = oracle_eval_expr_value(v, row);
            if !matches!(item, CanonicalValue::Null)
                && oracle_compare_values(&cand, &item) == Some(Ordering::Equal)
            {
                found = true;
                break;
            }
        }
        tri_bool(if negated { !found } else { found })
    }

    fn oracle_passes(expr: &Expr, row: &BTreeMap<String, CanonicalValue>) -> bool {
        oracle_eval_pred(expr, row) == TriBool::True
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DomainFixtureFile {
        cases: Vec<DomainFixtureCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DomainFixtureCase {
        id: String,
        sql: String,
        expected: DomainFixtureExpected,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DomainFixtureExpected {
        satisfiable: bool,
        unrestricted: bool,
        widened: bool,
        first_widening_reason: Option<String>,
        temporal_role: Option<TemporalRole>,
        cell_count: usize,
        completeness_kind: CompletenessKind,
        equalities: BTreeMap<String, String>,
        day_interval: Option<ExpectedDayInterval>,
        enumerated_days: Option<Vec<String>>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExpectedDayInterval {
        lower_inclusive: String,
        upper_exclusive: String,
    }

    fn widening_reason_tag(reason: &WideningReason) -> &'static str {
        match reason {
            WideningReason::UnsupportedLike { .. } => "unsupported_like",
            WideningReason::UnsupportedDisjunction => "unsupported_disjunction",
            WideningReason::UnsupportedNegation => "unsupported_negation",
            WideningReason::UnsupportedInequality { .. } => "unsupported_inequality",
            WideningReason::UnsupportedNegatedIn { .. } => "unsupported_negated_in",
            WideningReason::MixedTemporalBasis { .. } => "mixed_temporal_basis",
            WideningReason::PostGroupPredicate => "post_group_predicate",
            WideningReason::PostLimitPredicate => "post_limit_predicate",
            WideningReason::ComputedAliasOperand { .. } => "computed_alias_operand",
            WideningReason::CrossFieldPredicate => "cross_field_predicate",
            WideningReason::NonLiteralOperand => "non_literal_operand",
            WideningReason::StrictBoundRelaxedToHalfOpen { .. } => {
                "strict_bound_relaxed_to_half_open"
            }
            WideningReason::ClosedUpperBoundWidened { .. } => "closed_upper_bound_widened",
            WideningReason::UnrepresentableBound { .. } => "unrepresentable_bound",
            WideningReason::TypeMismatch { .. } => "type_mismatch",
            WideningReason::BudgetExceeded { .. } => "budget_exceeded",
            WideningReason::CellSplitBudgetExceeded { .. } => "cell_split_budget_exceeded",
        }
    }

    mod golden {
        use super::*;

        #[test]
        fn two_day_ken_query_requires_exact_jan_1_through_jan_2_repository_slice() {
            // Oracle: RFC 10 (EF02) + Issue #85 golden acceptance — two-day KEN query
            // requires exactly repo = 'flyingrobots/ken' and day in [2026-01-01, 2026-01-03).
            let catalog = gh_profile_catalog();
            let norm = solve_sql(RFC10_TWO_DAY_KEN_SQL);
            let demand = &norm.scan_demand;

            assert_eq!(demand.satisfiability, DemandSatisfiability::Satisfiable);
            assert!(!demand.widened);
            assert_eq!(demand.widening_reasons.len(), 0);
            assert!(!demand.domain.unrestricted);
            assert_eq!(demand.domain.temporal_role, Some(TemporalRole::EventTime));
            assert_eq!(
                demand.domain.equalities,
                vec![FieldEquality {
                    field_id: "repo".to_owned(),
                    value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                }]
            );
            assert_eq!(
                demand.domain.intervals,
                vec![FieldInterval {
                    field_id: "day".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                    upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
                }]
            );
            assert_eq!(demand.domain.key_sets.len(), 0);
            assert_eq!(demand.domain.null_constraints.len(), 0);
            assert_eq!(demand.cells.len(), 1);
            assert_eq!(demand.cells[0].kind, CompletenessKind::CompleteRange);

            assert_eq!(norm.footprint.alternatives.len(), 2);
            assert_eq!(
                norm.footprint.alternatives[0].strategy,
                PlanStrategy::PartitionedCoverage
            );
            assert_eq!(
                norm.footprint.alternatives[1].strategy,
                PlanStrategy::FullScan
            );

            assert_eq!(
                enumerate_iso_days("2026-01-01", "2026-01-03", 32).expect("enumerate Jan 1..Jan 3"),
                vec!["2026-01-01", "2026-01-02"]
            );
            assert_eq!(
                matched_repo_day_pairs(demand),
                BTreeSet::from([
                    (
                        "\"flyingrobots/ken\"".to_owned(),
                        "\"2026-01-01\"".to_owned()
                    ),
                    (
                        "\"flyingrobots/ken\"".to_owned(),
                        "\"2026-01-02\"".to_owned()
                    ),
                ])
            );

            let two_day_slice = two_day_ken_event_time_slice();
            assert_eq!(
                check_slice_discharge(demand, &two_day_slice, &catalog).expect("check discharge"),
                DischargeVerdict::Discharged
            );

            let three_day_norm = solve_sql(
                "SELECT repo, SUM(views) AS views \
                 FROM gh_profile_repo_daily \
                 WHERE repo = 'flyingrobots/ken' \
                   AND day >= '2026-01-01' AND day < '2026-01-04' \
                 GROUP BY repo",
            );
            let verdict =
                check_slice_discharge(&three_day_norm.scan_demand, &two_day_slice, &catalog)
                    .expect("check 3-day vs 2-day");
            assert!(
                matches!(
                    verdict,
                    DischargeVerdict::Refused(DischargeRefusal::DemandWiderThanSlice { ref field_id, .. })
                        if field_id == "day"
                ),
                "2-day slice must NOT discharge 3-day query; got {verdict:?}"
            );
        }

        fn matched_repo_day_pairs(
            demand: &ken_compiler::domain::ScanDemand,
        ) -> BTreeSet<(String, String)> {
            let candidate_repos = [
                CanonicalValue::String("flyingrobots/ken".to_owned()),
                CanonicalValue::String("flyingrobots/wesley".to_owned()),
                CanonicalValue::Null,
            ];
            let candidate_days = [
                CanonicalValue::String("2025-12-31".to_owned()),
                CanonicalValue::String("2026-01-01".to_owned()),
                CanonicalValue::String("2026-01-02".to_owned()),
                CanonicalValue::String("2026-01-03".to_owned()),
                CanonicalValue::String("2026-01-04".to_owned()),
                CanonicalValue::Null,
            ];
            let mut matched = BTreeSet::new();
            for repo in &candidate_repos {
                for day in &candidate_days {
                    let row = BTreeMap::from([
                        ("repo".to_owned(), repo.clone()),
                        ("day".to_owned(), day.clone()),
                    ]);
                    if demand.contains_row(&row) {
                        matched.insert((
                            repo.to_wire_json("r").unwrap().to_string(),
                            day.to_wire_json("d").unwrap().to_string(),
                        ));
                    }
                }
            }
            matched
        }

        #[test]
        fn boundary_inclusion_variants_and_leap_years_normalize_canonically() {
            // Oracle: ISO-8601 calendar day discrete successor semantics (EF02 / EF03).
            let half_open = solve_sql(RFC10_TWO_DAY_KEN_SQL);
            let closed_upper = solve_sql(
                "SELECT repo, SUM(views) AS views \
                 FROM gh_profile_repo_daily \
                 WHERE repo = 'flyingrobots/ken' \
                   AND day >= '2026-01-01' AND day <= '2026-01-02' \
                 GROUP BY repo",
            );
            let strict_lower_and_closed_upper = solve_sql(
                "SELECT repo, SUM(views) AS views \
                 FROM gh_profile_repo_daily \
                 WHERE repo = 'flyingrobots/ken' \
                   AND day > '2025-12-31' AND day <= '2026-01-02' \
                 GROUP BY repo",
            );
            let flipped_operands = solve_sql(
                "SELECT repo, SUM(views) AS views \
                 FROM gh_profile_repo_daily \
                 WHERE 'flyingrobots/ken' = repo \
                   AND '2026-01-01' <= day AND '2026-01-03' > day \
                 GROUP BY repo",
            );

            assert_eq!(
                half_open.scan_demand.domain,
                closed_upper.scan_demand.domain
            );
            assert_eq!(
                half_open.scan_demand.domain,
                strict_lower_and_closed_upper.scan_demand.domain
            );
            assert_eq!(
                half_open.scan_demand.domain,
                flipped_operands.scan_demand.domain
            );
            assert!(!closed_upper.scan_demand.widened);
            assert!(!strict_lower_and_closed_upper.scan_demand.widened);

            // Leap year 2024 vs non-leap year 2026: closed upper bound steps to exact next day.
            let leap = solve_sql(
                "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily \
                 WHERE day >= '2024-02-28' AND day <= '2024-02-28' GROUP BY repo",
            );
            assert_eq!(
                leap.scan_demand.domain.intervals,
                vec![FieldInterval {
                    field_id: "day".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String("2024-02-28".to_owned())),
                    upper_exclusive: Some(CanonicalValue::String("2024-02-29".to_owned())),
                }]
            );
            assert_eq!(
                enumerate_iso_days("2024-02-28", "2024-02-29", 10).unwrap(),
                vec!["2024-02-28"]
            );
            let leap_two = solve_sql(
                "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily \
                 WHERE day >= '2024-02-28' AND day <= '2024-02-29' GROUP BY repo",
            );
            assert_eq!(
                leap_two.scan_demand.domain.intervals,
                vec![FieldInterval {
                    field_id: "day".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String("2024-02-28".to_owned())),
                    upper_exclusive: Some(CanonicalValue::String("2024-03-01".to_owned())),
                }]
            );
            let non_leap = solve_sql(
                "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily \
                 WHERE day >= '2026-02-27' AND day <= '2026-02-28' GROUP BY repo",
            );
            assert_eq!(
                non_leap.scan_demand.domain.intervals,
                vec![FieldInterval {
                    field_id: "day".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String("2026-02-27".to_owned())),
                    upper_exclusive: Some(CanonicalValue::String("2026-03-01".to_owned())),
                }]
            );
        }

        #[test]
        fn finite_key_sets_split_into_disjoint_cells_and_intersect_with_intervals() {
            // Oracle: RFC 10 Section 3 — intersect equality, finite key sets and half-open intervals;
            // split finite sets into disjoint cells subject to budget.
            let norm = solve_sql(
                "SELECT repo, SUM(views) AS views \
                 FROM gh_profile_repo_daily \
                 WHERE repo IN ('flyingrobots/wesley', 'flyingrobots/ken', 'flyingrobots/ken') \
                   AND day IN ('2025-12-31', '2026-01-01', '2026-01-02', '2026-01-03') \
                   AND day >= '2026-01-01' AND day < '2026-01-03' \
                 GROUP BY repo",
            );
            let demand = &norm.scan_demand;
            assert!(!demand.widened);
            // 2 unique repos x 2 days inside [2026-01-01, 2026-01-03) = 4 disjoint cells.
            assert_eq!(demand.cells.len(), 4);
            let mut pairs = BTreeSet::new();
            for cell in &demand.cells {
                assert_eq!(cell.domain.key_sets.len(), 0);
                assert_eq!(cell.domain.equalities.len(), 2);
                let day = cell
                    .domain
                    .equalities
                    .iter()
                    .find(|e| e.field_id == "day")
                    .unwrap();
                let repo = cell
                    .domain
                    .equalities
                    .iter()
                    .find(|e| e.field_id == "repo")
                    .unwrap();
                pairs.insert((
                    repo.value.to_wire_json("r").unwrap().to_string(),
                    day.value.to_wire_json("d").unwrap().to_string(),
                ));
            }
            assert_eq!(pairs.len(), 4, "all four split cells must be distinct");
        }

        #[test]
        fn null_constraints_stay_separate_and_three_valued_comparisons_are_exact() {
            // Oracle: RFC 10 Section 3 & SQL 3-valued logic — NULL kept separate from value domains.
            let is_null =
                solve_sql("SELECT repo FROM gh_profile_repo_daily WHERE observed_at IS NULL");
            assert_eq!(
                is_null.scan_demand.domain.null_constraints,
                vec![FieldNullConstraint {
                    field_id: "observed_at".to_owned(),
                    constraint: NullConstraintKind::IsNull,
                }]
            );
            assert!(is_null.scan_demand.contains_row(&BTreeMap::from([(
                "observed_at".to_owned(),
                CanonicalValue::Null
            )])));
            assert!(!is_null.scan_demand.contains_row(&BTreeMap::from([(
                "observed_at".to_owned(),
                CanonicalValue::String("2026-01-01T00:00:00Z".to_owned())
            )])));

            let is_not_null =
                solve_sql("SELECT repo FROM gh_profile_repo_daily WHERE observed_at IS NOT NULL");
            assert_eq!(
                is_not_null.scan_demand.domain.null_constraints,
                vec![FieldNullConstraint {
                    field_id: "observed_at".to_owned(),
                    constraint: NullConstraintKind::IsNotNull,
                }]
            );
            assert!(!is_not_null.scan_demand.contains_row(&BTreeMap::from([(
                "observed_at".to_owned(),
                CanonicalValue::Null
            )])));

            // Contradiction: IS NULL AND value comparison -> Unsatisfiable (0 rows).
            let contradiction = solve_sql(
                "SELECT repo FROM gh_profile_repo_daily \
                 WHERE day IS NULL AND day >= '2026-01-01'",
            );
            assert!(matches!(
                contradiction.scan_demand.satisfiability,
                DemandSatisfiability::Unsatisfiable { .. }
            ));
            assert_eq!(contradiction.scan_demand.cells.len(), 0);

            // 3-valued logic: `day = NULL` is UNKNOWN (never TRUE) -> Unsatisfiable.
            let eq_null = solve_sql("SELECT repo FROM gh_profile_repo_daily WHERE day = NULL");
            assert!(matches!(
                eq_null.scan_demand.satisfiability,
                DemandSatisfiability::Unsatisfiable { .. }
            ));

            // `IN ('2026-01-01', NULL)` drops NULL and yields exact equality on '2026-01-01'.
            let in_with_null = solve_sql(
                "SELECT repo FROM gh_profile_repo_daily WHERE day IN ('2026-01-01', NULL)",
            );
            assert_eq!(
                in_with_null.scan_demand.satisfiability,
                DemandSatisfiability::Satisfiable
            );
            assert_eq!(
                in_with_null.scan_demand.domain.equalities,
                vec![FieldEquality {
                    field_id: "day".to_owned(),
                    value: CanonicalValue::String("2026-01-01".to_owned()),
                }]
            );
        }

        #[test]
        fn ef02_ef03_fixture_file_cases_match_normalized_demands() {
            // Oracle: fixtures/footprint/ef02_ef03_domain_cases.json
            let path = repo_root().join("fixtures/footprint/ef02_ef03_domain_cases.json");
            let raw = fs::read_to_string(&path).expect("read fixture");
            let fixture: DomainFixtureFile = serde_json::from_str(&raw).expect("parse fixture");
            assert!(!fixture.cases.is_empty());

            for case in &fixture.cases {
                let norm = solve_sql(&case.sql);
                let d = &norm.scan_demand;
                let is_sat = matches!(d.satisfiability, DemandSatisfiability::Satisfiable);
                assert_eq!(is_sat, case.expected.satisfiable, "{}", case.id);
                assert_eq!(
                    d.domain.unrestricted, case.expected.unrestricted,
                    "{}",
                    case.id
                );
                assert_eq!(d.widened, case.expected.widened, "{}", case.id);
                assert_eq!(
                    d.first_widening_reason()
                        .map(|e| widening_reason_tag(&e.reason)),
                    case.expected.first_widening_reason.as_deref(),
                    "{}",
                    case.id
                );
                assert_eq!(
                    d.domain.temporal_role, case.expected.temporal_role,
                    "{}",
                    case.id
                );
                assert_eq!(d.cells.len(), case.expected.cell_count, "{}", case.id);
                assert_eq!(
                    d.cells[0].kind, case.expected.completeness_kind,
                    "{}",
                    case.id
                );
                for (field, val) in &case.expected.equalities {
                    assert!(
                        d.domain.equalities.contains(&FieldEquality {
                            field_id: field.clone(),
                            value: CanonicalValue::String(val.clone()),
                        }),
                        "missing expected equality {field}={val} in {}",
                        case.id
                    );
                }
                if let Some(exp_iv) = &case.expected.day_interval {
                    assert_eq!(
                        d.domain.intervals,
                        vec![FieldInterval {
                            field_id: "day".to_owned(),
                            lower_inclusive: Some(CanonicalValue::String(
                                exp_iv.lower_inclusive.clone()
                            )),
                            upper_exclusive: Some(CanonicalValue::String(
                                exp_iv.upper_exclusive.clone()
                            )),
                        }],
                        "{}",
                        case.id
                    );
                    if let Some(exp_days) = &case.expected.enumerated_days {
                        let actual_days = enumerate_iso_days(
                            &exp_iv.lower_inclusive,
                            &exp_iv.upper_exclusive,
                            64,
                        )
                        .expect("enumerate days");
                        assert_eq!(&actual_days, exp_days, "{}", case.id);
                    }
                }
            }
        }
    }

    mod boundary {
        use super::*;

        fn observation_time_two_day_slice() -> SliceSpec {
            SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: PopulationDomain {
                    equalities: vec![FieldEquality {
                        field_id: "repo".to_owned(),
                        value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                    }],
                    key_sets: vec![],
                    intervals: vec![FieldInterval {
                        field_id: "observed_at".to_owned(),
                        lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                        upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
                    }],
                    null_constraints: vec![],
                    temporal_role: Some(TemporalRole::ObservationTime),
                    unrestricted: false,
                },
                temporal_axis: Some(TemporalAxis {
                    field_id: "observed_at".to_owned(),
                    temporal_role: TemporalRole::ObservationTime,
                }),
            }
        }

        #[test]
        fn mixed_time_basis_cannot_discharge_the_slice() {
            // Oracle: Issue #85 boundary acceptance & RFC 10 EF03 — mixed temporal roles fail.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();

            // 1. EVENT_TIME query cannot be discharged by an OBSERVATION_TIME slice.
            let event_query = solve_sql(RFC10_TWO_DAY_KEN_SQL);
            let observation_slice = observation_time_two_day_slice();
            let verdict =
                check_slice_discharge(&event_query.scan_demand, &observation_slice, &catalog)
                    .expect("discharge check");
            assert!(
                matches!(
                    verdict,
                    DischargeVerdict::Refused(DischargeRefusal::MixedTemporalBasis {
                        demand_role: TemporalRole::EventTime,
                        slice_role: TemporalRole::ObservationTime,
                    })
                ),
                "OBSERVATION_TIME slice must not discharge EVENT_TIME demand; got {verdict:?}"
            );

            // 2. OBSERVATION_TIME query cannot be discharged by an EVENT_TIME slice.
            let obs_query = solve_sql(
                "SELECT repo, SUM(views) AS views \
                 FROM gh_profile_repo_daily \
                 WHERE repo = 'flyingrobots/ken' \
                   AND observed_at >= '2026-01-01T00:00:00Z' \
                   AND observed_at < '2026-01-03T00:00:00Z' \
                 GROUP BY repo",
            );
            assert_eq!(
                obs_query.scan_demand.domain.temporal_role,
                Some(TemporalRole::ObservationTime)
            );
            let event_slice = two_day_ken_event_time_slice();
            let verdict2 = check_slice_discharge(&obs_query.scan_demand, &event_slice, &catalog)
                .expect("discharge check");
            assert!(
                matches!(
                    verdict2,
                    DischargeVerdict::Refused(DischargeRefusal::MixedTemporalBasis {
                        demand_role: TemporalRole::ObservationTime,
                        slice_role: TemporalRole::EventTime,
                    })
                ),
                "EVENT_TIME slice must not discharge OBSERVATION_TIME demand; got {verdict2:?}"
            );

            // 3. Single query mixing EVENT_TIME (day) and OBSERVATION_TIME (observed_at)
            // widens temporal axes and cannot be discharged by the two-day EVENT_TIME slice.
            let mixed_query = solve_sql(
                "SELECT repo, SUM(views) AS views \
                 FROM gh_profile_repo_daily \
                 WHERE repo = 'flyingrobots/ken' \
                   AND day >= '2026-01-01' AND day < '2026-01-03' \
                   AND observed_at >= '2026-01-01T00:00:00Z' \
                   AND observed_at < '2026-01-03T00:00:00Z' \
                 GROUP BY repo",
            );
            assert!(mixed_query.scan_demand.widened);
            assert!(matches!(
                mixed_query
                    .scan_demand
                    .first_widening_reason()
                    .map(|e| &e.reason),
                Some(WideningReason::MixedTemporalBasis { .. })
            ));
            assert_eq!(mixed_query.scan_demand.domain.temporal_role, None);
            assert_eq!(mixed_query.scan_demand.domain.intervals.len(), 0);
            let verdict3 = check_slice_discharge(&mixed_query.scan_demand, &event_slice, &catalog)
                .expect("discharge check");
            assert!(
                matches!(
                    verdict3,
                    DischargeVerdict::Refused(DischargeRefusal::DemandWiderThanSlice { .. })
                ),
                "two-day EVENT_TIME slice must not discharge mixed-time-basis demand; got {verdict3:?}"
            );

            // 4. Direct comparison of EVENT_TIME and OBSERVATION_TIME fields is refused statically.
            let direct_mix_ir =
                parse_sql_to_ir("SELECT repo FROM gh_profile_repo_daily WHERE day >= observed_at")
                    .expect("parse SQL");
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let err = solve_query_demand(&direct_mix_ir, &req, &DomainBudget::DEFAULT)
                .expect_err("direct comparison of EVENT_TIME and OBSERVATION_TIME must fail");
            assert!(matches!(
                err,
                DomainError::Footprint(FootprintError::TypeCheck(
                    TypeCheckError::TemporalRoleMismatch { .. }
                ))
            ));

            // 5. Bronze raw slice cannot discharge a Silver resolved demand.
            let mut bronze_slice = two_day_ken_event_time_slice();
            bronze_slice.layer = Layer::Bronze;
            let verdict5 = check_slice_discharge(&event_query.scan_demand, &bronze_slice, &catalog)
                .expect("discharge check");
            assert!(matches!(
                verdict5,
                DischargeVerdict::Refused(DischargeRefusal::LayerMismatch {
                    demand_layer: Layer::Silver,
                    slice_layer: Layer::Bronze,
                })
            ));
        }

        #[test]
        fn unsupported_like_narrowing_requires_full_input_and_never_evaluates_as_true_for_all_rows()
        {
            // Oracle: Issue #85 boundary acceptance & known failure mode — LIKE widens to full
            // input and retains the residual predicate so non-matching rows are still filtered out.
            let catalog = gh_profile_catalog();
            let like_queries = [
                "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily WHERE repo LIKE 'flyingrobots/%' GROUP BY repo",
                "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily WHERE repo ILIKE 'flyingrobots/ken' GROUP BY repo",
                "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily WHERE repo NOT LIKE 'other/%' GROUP BY repo",
                "SELECT repo, SUM(views) AS views FROM gh_profile_repo_daily WHERE repo LIKE 'flyingrobots/ken' GROUP BY repo",
            ];

            let narrowed_slice = two_day_ken_event_time_slice();
            let full_slice = full_relation_slice();

            for sql in like_queries {
                let norm = solve_sql(sql);
                let demand = &norm.scan_demand;

                assert_eq!(demand.satisfiability, DemandSatisfiability::Satisfiable);
                assert!(
                    demand.domain.unrestricted,
                    "LIKE must require full input: {sql}"
                );
                assert!(demand.widened, "LIKE must mark widened=true: {sql}");
                assert!(
                    matches!(
                        demand.first_widening_reason().map(|e| &e.reason),
                        Some(WideningReason::UnsupportedLike { .. })
                    ),
                    "first widening reason must be UnsupportedLike for {sql}"
                );
                assert_eq!(demand.cells.len(), 1);
                assert_eq!(demand.cells[0].kind, CompletenessKind::CompleteRelation);
                assert_eq!(norm.footprint.alternatives.len(), 1);
                assert_eq!(
                    norm.footprint.alternatives[0].strategy,
                    PlanStrategy::FullScan
                );
                assert!(
                    !demand.residual_predicates.is_empty(),
                    "widened LIKE predicate MUST remain in residual_predicates: {sql}"
                );

                // Narrowed slice CANNOT discharge LIKE demand; full relation slice CAN.
                let v_narrow =
                    check_slice_discharge(demand, &narrowed_slice, &catalog).expect("check narrow");
                assert!(matches!(
                    v_narrow,
                    DischargeVerdict::Refused(DischargeRefusal::DemandWiderThanSlice { .. })
                ));
                assert_eq!(
                    check_slice_discharge(demand, &full_slice, &catalog).expect("check full"),
                    DischargeVerdict::Discharged
                );
            }

            // Known failure mode check: widened LIKE demand accepts every row as a coverage
            // candidate, while its retained residual predicate STILL rejects non-matching rows!
            let prefix_norm = solve_sql(like_queries[0]);
            let matching_row = BTreeMap::from([(
                "repo".to_owned(),
                CanonicalValue::String("flyingrobots/ken".to_owned()),
            )]);
            let non_matching_row = BTreeMap::from([(
                "repo".to_owned(),
                CanonicalValue::String("other-org/repo".to_owned()),
            )]);
            let null_row = BTreeMap::from([("repo".to_owned(), CanonicalValue::Null)]);

            // Coverage domain is a safe superset (includes all three rows):
            assert!(prefix_norm.scan_demand.contains_row(&matching_row));
            assert!(prefix_norm.scan_demand.contains_row(&non_matching_row));
            assert!(prefix_norm.scan_demand.contains_row(&null_row));

            // Residual predicate evaluation MUST NOT treat the widened predicate as true for all rows:
            assert!(
                prefix_norm
                    .scan_demand
                    .residual_predicates
                    .iter()
                    .all(|r| oracle_passes(&r.predicate, &matching_row))
            );
            assert!(
                !prefix_norm
                    .scan_demand
                    .residual_predicates
                    .iter()
                    .all(|r| oracle_passes(&r.predicate, &non_matching_row)),
                "non-matching row must be rejected by retained residual LIKE predicate"
            );
            assert!(
                !prefix_norm
                    .scan_demand
                    .residual_predicates
                    .iter()
                    .all(|r| oracle_passes(&r.predicate, &null_row)),
                "NULL row must be rejected by retained residual LIKE predicate"
            );
        }

        fn make_query(root: QueryNode) -> QueryIr {
            QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root,
            }
        }

        fn scan_daily() -> QueryNode {
            QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "gh_profile_repo_daily".to_owned(),
                    schema_digest: None,
                },
            }
        }

        #[test]
        fn post_group_and_post_limit_predicates_never_push_down_to_narrow_scan() {
            // Oracle: Issue #85 Approach & RFC 10 Section 3 — never push post-aggregation
            // (or post-limit) predicates below Group/Limit without a proven rule.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);

            let having_ir = make_query(QueryNode::Filter {
                input: Box::new(QueryNode::Group {
                    input: Box::new(scan_daily()),
                    keys: vec![GroupKey {
                        alias: "repo".to_owned(),
                        expr: field("repo", SemanticType::String),
                    }],
                    measures: vec![Measure {
                        alias: "total_views".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(field("views", SemanticType::ExactInt)),
                        semantic_type: SemanticType::ExactInt,
                    }],
                }),
                predicate: Expr::Boolean {
                    bool_op: BooleanOp::And,
                    args: vec![
                        cmp_lit(
                            "repo",
                            SemanticType::String,
                            CompareOp::Eq,
                            LiteralValue::String("flyingrobots/ken".to_owned()),
                        ),
                        Expr::Compare {
                            cmp: CompareOp::Gt,
                            left: Box::new(Expr::AggregateRef {
                                alias: "total_views".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            }),
                            right: Box::new(lit(LiteralValue::ExactInt("100".to_owned()))),
                        },
                    ],
                },
            });
            let norm = solve_query_demand(&having_ir, &req, &DomainBudget::DEFAULT)
                .expect("solve post-group");
            assert!(norm.scan_demand.domain.unrestricted);
            assert!(norm.scan_demand.widened);
            assert!(matches!(
                norm.scan_demand.first_widening_reason().map(|e| &e.reason),
                Some(WideningReason::PostGroupPredicate)
            ));
            assert_eq!(norm.scan_demand.residual_predicates.len(), 1);
            assert!(norm.scan_demand.residual_predicates[0].post_group);

            let post_limit_ir = make_query(QueryNode::Filter {
                input: Box::new(QueryNode::Limit {
                    input: Box::new(QueryNode::Sort {
                        input: Box::new(scan_daily()),
                        keys: vec![SortKey {
                            expr: field("views", SemanticType::ExactInt),
                            direction: SortDirection::Desc,
                            nulls: ken_compiler::NullsOrder::Last,
                        }],
                    }),
                    count: 5,
                }),
                predicate: cmp_lit(
                    "repo",
                    SemanticType::String,
                    CompareOp::Eq,
                    LiteralValue::String("flyingrobots/ken".to_owned()),
                ),
            });
            let norm_limit = solve_query_demand(&post_limit_ir, &req, &DomainBudget::DEFAULT)
                .expect("solve post-limit");
            assert!(norm_limit.scan_demand.domain.unrestricted);
            assert!(norm_limit.scan_demand.widened);
            assert!(matches!(
                norm_limit
                    .scan_demand
                    .first_widening_reason()
                    .map(|e| &e.reason),
                Some(WideningReason::PostLimitPredicate)
            ));
        }

        #[test]
        fn pure_project_rename_narrows_safely_while_computed_alias_widens() {
            // Oracle: alias provenance soundness — pure rename resolves to base column;
            // computed expression alias must widen instead of mapping onto base column.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);

            let rename_ir = make_query(QueryNode::Filter {
                input: Box::new(QueryNode::Project {
                    input: Box::new(scan_daily()),
                    fields: vec![ProjectedField {
                        alias: "repo".to_owned(),
                        expr: field("day", SemanticType::String),
                        semantic_type: SemanticType::String,
                    }],
                }),
                predicate: cmp_lit(
                    "repo",
                    SemanticType::String,
                    CompareOp::Eq,
                    LiteralValue::String("2026-01-01".to_owned()),
                ),
            });
            let norm_rename =
                solve_query_demand(&rename_ir, &req, &DomainBudget::DEFAULT).expect("solve rename");
            assert_eq!(
                norm_rename.scan_demand.domain.equalities,
                vec![FieldEquality {
                    field_id: "day".to_owned(),
                    value: CanonicalValue::String("2026-01-01".to_owned()),
                }]
            );
            assert_eq!(
                norm_rename.scan_demand.domain.temporal_role,
                Some(TemporalRole::EventTime)
            );

            let computed_ir = make_query(QueryNode::Filter {
                input: Box::new(QueryNode::Project {
                    input: Box::new(scan_daily()),
                    fields: vec![ProjectedField {
                        alias: "is_self_eq".to_owned(),
                        expr: Expr::Compare {
                            cmp: CompareOp::Eq,
                            left: Box::new(field("repo", SemanticType::String)),
                            right: Box::new(field("repo", SemanticType::String)),
                        },
                        semantic_type: SemanticType::Bool,
                    }],
                }),
                predicate: cmp_lit(
                    "is_self_eq",
                    SemanticType::Bool,
                    CompareOp::Eq,
                    LiteralValue::Bool(true),
                ),
            });
            let norm_computed = solve_query_demand(&computed_ir, &req, &DomainBudget::DEFAULT)
                .expect("solve computed");
            assert!(norm_computed.scan_demand.domain.unrestricted);
            assert!(norm_computed.scan_demand.widened);
            assert!(matches!(
                norm_computed
                    .scan_demand
                    .first_widening_reason()
                    .map(|e| &e.reason),
                Some(WideningReason::ComputedAliasOperand { .. })
            ));
        }

        #[test]
        fn dense_bounds_relax_safely_and_explicit_budget_caps_work_without_dropping_rows() {
            // Oracle: RFC 10 Section 3 — explicit complexity budget + safe relaxation on dense axes.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);

            let dense_ir = make_query(QueryNode::Filter {
                input: Box::new(scan_daily()),
                predicate: Expr::Boolean {
                    bool_op: BooleanOp::And,
                    args: vec![
                        cmp_lit(
                            "clone_to_view_ratio",
                            SemanticType::ExactRational,
                            CompareOp::Gt,
                            LiteralValue::ExactRational("1/2".to_owned()),
                        ),
                        cmp_lit(
                            "clone_to_view_ratio",
                            SemanticType::ExactRational,
                            CompareOp::Lte,
                            LiteralValue::ExactRational("3/4".to_owned()),
                        ),
                    ],
                },
            });
            let dense_norm =
                solve_query_demand(&dense_ir, &req, &DomainBudget::DEFAULT).expect("solve dense");
            assert!(dense_norm.scan_demand.widened);
            assert_eq!(
                dense_norm.scan_demand.domain.intervals,
                vec![FieldInterval {
                    field_id: "clone_to_view_ratio".to_owned(),
                    lower_inclusive: Some(CanonicalValue::ExactRational(
                        ExactRational::from_i128(1, 2).unwrap()
                    )),
                    upper_exclusive: None,
                }]
            );
            assert!(dense_norm.scan_demand.contains_row(&BTreeMap::from([(
                "clone_to_view_ratio".to_owned(),
                CanonicalValue::ExactRational(ExactRational::from_i128(3, 4).unwrap())
            )])));

            let tight_budget = DomainBudget {
                max_key_set_members: 2,
                max_cells: 2,
                ..DomainBudget::DEFAULT
            };
            let big_in_ir = parse_sql_to_ir(
                "SELECT repo FROM gh_profile_repo_daily WHERE repo IN ('a', 'b', 'c')",
            )
            .expect("parse SQL");
            let norm_budget =
                solve_query_demand(&big_in_ir, &req, &tight_budget).expect("solve tight budget");
            assert!(norm_budget.scan_demand.domain.unrestricted);
            assert!(norm_budget.scan_demand.widened);
            assert!(matches!(
                norm_budget
                    .scan_demand
                    .first_widening_reason()
                    .map(|e| &e.reason),
                Some(WideningReason::BudgetExceeded { limit, .. })
                    if limit == "maxKeySetMembers"
            ));

            let split_cap_ir = parse_sql_to_ir(
                "SELECT repo FROM gh_profile_repo_daily \
                 WHERE repo IN ('a', 'b') AND clones IN (1, 2)",
            )
            .expect("parse SQL");
            let norm_cap =
                solve_query_demand(&split_cap_ir, &req, &tight_budget).expect("solve split cap");
            assert!(norm_cap.scan_demand.cells.len() <= tight_budget.max_cells);
            for r in ["a", "b"] {
                for c in ["1", "2"] {
                    let row = BTreeMap::from([
                        ("repo".to_owned(), CanonicalValue::String(r.to_owned())),
                        (
                            "clones".to_owned(),
                            CanonicalValue::ExactInt(ExactInt::parse(c).unwrap()),
                        ),
                    ]);
                    assert!(norm_cap.scan_demand.contains_row(&row));
                }
            }
        }

        #[test]
        fn fuzz_and_stress_normalized_supersets_never_miss_any_candidate_over_tiny_domains_including_null()
         {
            // Oracle: Issue #85 Test Plan & Risks — compare normalized supersets with brute-force
            // 3-valued evaluation over tiny domains including NULL. Refuse certification on ANY
            // missing candidate in the superset oracle!
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let universe = build_tiny_universe();
            let predicates = build_seeded_predicates(0xF03E_F02E_2026_0103, 180);

            let (mut non_empty, mut empty, mut widened, mut exact_narrowed) = (0, 0, 0, 0);
            for (label, predicate) in &predicates {
                let ir = make_query(QueryNode::Filter {
                    input: Box::new(scan_daily()),
                    predicate: predicate.clone(),
                });
                let norm = solve_query_demand(&ir, &req, &DomainBudget::DEFAULT)
                    .unwrap_or_else(|e| panic!("solver failed on {label}: {e}"));
                assert_valid_footprint(&norm);
                let demand = &norm.scan_demand;

                if demand.widened {
                    widened += 1;
                } else if matches!(demand.satisfiability, DemandSatisfiability::Satisfiable)
                    && !demand.domain.unrestricted
                {
                    exact_narrowed += 1;
                }

                let passing = verify_superset_oracle(label, predicate, demand, &universe);
                if passing > 0 {
                    non_empty += 1;
                } else {
                    empty += 1;
                }
            }

            assert!(
                non_empty >= 50,
                "expected >= 50 non-empty cases, got {non_empty}"
            );
            assert!(empty >= 10, "expected >= 10 empty cases, got {empty}");
            assert!(widened >= 30, "expected >= 30 widened cases, got {widened}");
            assert!(
                exact_narrowed >= 15,
                "expected >= 15 exact narrowed cases, got {exact_narrowed}"
            );
        }

        fn verify_superset_oracle(
            label: &str,
            predicate: &Expr,
            demand: &ken_compiler::domain::ScanDemand,
            universe: &[BTreeMap<String, CanonicalValue>],
        ) -> usize {
            let mut passing_count = 0usize;
            for row in universe {
                let brute_passes = oracle_passes(predicate, row);
                let in_demand = demand.contains_row(row);

                let matching_cells = demand
                    .cells
                    .iter()
                    .filter(|c| evaluate_population_domain(row, &c.domain))
                    .count();
                assert!(
                    matching_cells <= 1,
                    "cells are NOT mutually disjoint in {label} on row {row:?}: {matching_cells} cells matched"
                );
                if matches!(demand.satisfiability, DemandSatisfiability::Satisfiable) {
                    assert_eq!(
                        in_demand,
                        matching_cells == 1,
                        "demand.contains_row disagrees with cell union in {label} on row {row:?}"
                    );
                }

                if brute_passes {
                    passing_count += 1;
                    assert!(
                        in_demand,
                        "UNSOUND NARROWING in {label}: brute-force passing row {row:?} is MISSING from normalized demand {:?}",
                        demand.domain
                    );
                }

                let in_demand_and_residuals = in_demand
                    && demand
                        .residual_predicates
                        .iter()
                        .all(|r| oracle_passes(&r.predicate, row));
                assert_eq!(
                    in_demand_and_residuals, brute_passes,
                    "demand + residual predicates disagree with brute-force in {label} on row {row:?}"
                );
            }
            passing_count
        }

        fn build_tiny_universe() -> Vec<BTreeMap<String, CanonicalValue>> {
            let days = [
                CanonicalValue::Null,
                CanonicalValue::String("2025-12-31".to_owned()),
                CanonicalValue::String("2026-01-01".to_owned()),
                CanonicalValue::String("2026-01-02".to_owned()),
                CanonicalValue::String("2026-01-03".to_owned()),
            ];
            let repos = [
                CanonicalValue::Null,
                CanonicalValue::String("flyingrobots/ken".to_owned()),
                CanonicalValue::String("flyingrobots/wesley".to_owned()),
                CanonicalValue::String("other/app".to_owned()),
            ];
            let views = [
                CanonicalValue::Null,
                CanonicalValue::ExactInt(ExactInt::parse("-1").unwrap()),
                CanonicalValue::ExactInt(ExactInt::parse("0").unwrap()),
                CanonicalValue::ExactInt(ExactInt::parse("1").unwrap()),
                CanonicalValue::ExactInt(ExactInt::parse("2").unwrap()),
            ];
            let ratios = [
                CanonicalValue::Null,
                CanonicalValue::ExactRational(ExactRational::from_i128(0, 1).unwrap()),
                CanonicalValue::ExactRational(ExactRational::from_i128(1, 2).unwrap()),
                CanonicalValue::ExactRational(ExactRational::from_i128(1, 1).unwrap()),
            ];

            let mut universe = Vec::with_capacity(5 * 4 * 5 * 4);
            for d in &days {
                for r in &repos {
                    for v in &views {
                        for q in &ratios {
                            let obs = if matches!(d, CanonicalValue::Null) {
                                CanonicalValue::Null
                            } else {
                                CanonicalValue::String("2026-01-02T00:00:00Z".to_owned())
                            };
                            universe.push(BTreeMap::from([
                                ("day".to_owned(), d.clone()),
                                ("repo".to_owned(), r.clone()),
                                ("views".to_owned(), v.clone()),
                                ("clone_to_view_ratio".to_owned(), q.clone()),
                                ("observed_at".to_owned(), obs),
                            ]));
                        }
                    }
                }
            }
            assert_eq!(universe.len(), 5 * 4 * 5 * 4);
            universe
        }

        fn build_seeded_predicates(seed: u64, count: usize) -> Vec<(String, Expr)> {
            let mut atoms = build_day_and_repo_atoms();
            atoms.extend(build_numeric_and_widening_atoms());

            let mut rng = seed;
            let mut next_usize = |bound: usize| -> usize {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                usize::try_from(rng % u64::try_from(bound).unwrap()).unwrap()
            };

            let mut predicates: Vec<(String, Expr)> = atoms
                .iter()
                .enumerate()
                .map(|(i, a)| (format!("single_atom_{i}"), a.clone()))
                .collect();
            for case_idx in 0..count {
                let arity = 2 + next_usize(3);
                let args = (0..arity)
                    .map(|_| atoms[next_usize(atoms.len())].clone())
                    .collect();
                predicates.push((
                    format!("seed_{seed:#x}_case_{case_idx}"),
                    Expr::Boolean {
                        bool_op: BooleanOp::And,
                        args,
                    },
                ));
            }
            predicates
        }

        fn build_day_and_repo_atoms() -> Vec<Expr> {
            let s = |v: &str| LiteralValue::String(v.to_owned());
            vec![
                cmp_lit("day", SemanticType::String, CompareOp::Gte, s("2026-01-01")),
                cmp_lit("day", SemanticType::String, CompareOp::Lt, s("2026-01-03")),
                cmp_lit("day", SemanticType::String, CompareOp::Lte, s("2026-01-02")),
                cmp_lit("day", SemanticType::String, CompareOp::Gt, s("2025-12-31")),
                cmp_lit("day", SemanticType::String, CompareOp::Eq, s("2026-01-01")),
                cmp_lit("day", SemanticType::String, CompareOp::Ne, s("2026-01-02")),
                cmp_lit(
                    "day",
                    SemanticType::String,
                    CompareOp::Eq,
                    LiteralValue::Null,
                ),
                Expr::IsNull {
                    input: Box::new(field("day", SemanticType::String)),
                    negated: false,
                },
                Expr::IsNull {
                    input: Box::new(field("day", SemanticType::String)),
                    negated: true,
                },
                Expr::In {
                    input: Box::new(field("day", SemanticType::String)),
                    values: vec![
                        lit(s("2026-01-01")),
                        lit(s("2026-01-03")),
                        lit(LiteralValue::Null),
                    ],
                    negated: false,
                },
                Expr::In {
                    input: Box::new(field("day", SemanticType::String)),
                    values: vec![lit(s("2026-01-01"))],
                    negated: true,
                },
                cmp_lit(
                    "repo",
                    SemanticType::String,
                    CompareOp::Eq,
                    s("flyingrobots/ken"),
                ),
                cmp_lit(
                    "repo",
                    SemanticType::String,
                    CompareOp::Gte,
                    s("flyingrobots/ken"),
                ),
                cmp_lit(
                    "repo",
                    SemanticType::String,
                    CompareOp::Lte,
                    s("flyingrobots/ken"),
                ),
                cmp_lit(
                    "repo",
                    SemanticType::String,
                    CompareOp::Gt,
                    s("flyingrobots/ken"),
                ),
                Expr::Like {
                    input: Box::new(field("repo", SemanticType::String)),
                    pattern: "flyingrobots/%".to_owned(),
                    case_insensitive: false,
                    negated: false,
                },
                Expr::Like {
                    input: Box::new(field("repo", SemanticType::String)),
                    pattern: "FLYINGROBOTS/%".to_owned(),
                    case_insensitive: true,
                    negated: false,
                },
                Expr::Like {
                    input: Box::new(field("repo", SemanticType::String)),
                    pattern: "other/%".to_owned(),
                    case_insensitive: false,
                    negated: true,
                },
                Expr::In {
                    input: Box::new(field("repo", SemanticType::String)),
                    values: vec![lit(s("flyingrobots/ken")), lit(s("flyingrobots/wesley"))],
                    negated: false,
                },
            ]
        }

        fn build_numeric_and_widening_atoms() -> Vec<Expr> {
            let int = |v: &str| LiteralValue::ExactInt(v.to_owned());
            let rat = |v: &str| LiteralValue::ExactRational(v.to_owned());
            let s = |v: &str| LiteralValue::String(v.to_owned());
            vec![
                cmp_lit("views", SemanticType::ExactInt, CompareOp::Gt, int("0")),
                cmp_lit("views", SemanticType::ExactInt, CompareOp::Lte, int("1")),
                cmp_lit("views", SemanticType::ExactInt, CompareOp::Lt, int("1")),
                Expr::Compare {
                    cmp: CompareOp::Lte,
                    left: Box::new(lit(int("0"))),
                    right: Box::new(field("views", SemanticType::ExactInt)),
                },
                Expr::IsNull {
                    input: Box::new(field("views", SemanticType::ExactInt)),
                    negated: false,
                },
                cmp_lit(
                    "clone_to_view_ratio",
                    SemanticType::ExactRational,
                    CompareOp::Gt,
                    rat("0/1"),
                ),
                cmp_lit(
                    "clone_to_view_ratio",
                    SemanticType::ExactRational,
                    CompareOp::Lte,
                    rat("1/2"),
                ),
                cmp_lit(
                    "clone_to_view_ratio",
                    SemanticType::ExactRational,
                    CompareOp::Gte,
                    rat("1/2"),
                ),
                cmp_lit(
                    "observed_at",
                    SemanticType::Timestamp,
                    CompareOp::Gte,
                    s("2026-01-01T00:00:00Z"),
                ),
                Expr::Boolean {
                    bool_op: BooleanOp::Or,
                    args: vec![
                        cmp_lit(
                            "repo",
                            SemanticType::String,
                            CompareOp::Eq,
                            s("flyingrobots/ken"),
                        ),
                        Expr::IsNull {
                            input: Box::new(field("repo", SemanticType::String)),
                            negated: false,
                        },
                    ],
                },
                Expr::Boolean {
                    bool_op: BooleanOp::Not,
                    args: vec![cmp_lit(
                        "views",
                        SemanticType::ExactInt,
                        CompareOp::Eq,
                        int("0"),
                    )],
                },
            ]
        }

        #[test]
        fn discrete_step_json_entry_and_enumeration_limits_hold_at_boundaries() {
            // Oracle: arbitrary-precision integer stepping, ISO day bounds, and JSON entrypoint.
            let step = |s: &str| {
                exact_int_next(&ExactInt::parse(s).unwrap())
                    .unwrap()
                    .as_str()
                    .to_owned()
            };
            assert_eq!(step("-100"), "-99");
            assert_eq!(step("-10"), "-9");
            assert_eq!(step("-2"), "-1");
            assert_eq!(step("-1"), "0");
            assert_eq!(step("0"), "1");
            assert_eq!(step("9"), "10");
            assert_eq!(step("999"), "1000");
            assert_eq!(step("9007199254740993"), "9007199254740994");

            assert!(matches!(
                enumerate_iso_days("2026-02-29", "2026-03-01", 10),
                Err(DomainError::InvalidIsoDay { .. })
            ));
            assert!(matches!(
                enumerate_iso_days("2026-01-01", "2026-01-10", 3),
                Err(DomainError::EnumerationLimitExceeded { max: 3, .. })
            ));

            // JSON entry point matches typed IR normalization identically.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let ir = parse_sql_to_ir(RFC10_TWO_DAY_KEN_SQL).expect("parse SQL");
            let ir_json = serde_json::to_string(&ir).expect("serialize IR");
            let from_json =
                solve_demand_from_json(&ir_json, &req, &DomainBudget::DEFAULT).expect("from json");
            let from_ir = solve_query_demand(&ir, &req, &DomainBudget::DEFAULT).expect("from ir");
            assert_eq!(from_json.footprint_digest, from_ir.footprint_digest);
            assert_eq!(from_json.scan_demand.domain, from_ir.scan_demand.domain);
        }

        #[test]
        fn c5_rejects_empty_non_unrestricted_slice_and_null_or_type_mismatched_slice_predicates() {
            // Oracle: Baker Street C-5 (F03) — `parse_slice_axes` must reject malformed
            // non-unrestricted slices with empty constraints, NULL values in value predicates,
            // mismatched or heterogeneous value types, empty key sets, and inverted intervals.
            let catalog = gh_profile_catalog();
            let norm = solve_sql(RFC10_TWO_DAY_KEN_SQL);
            let demand = &norm.scan_demand;

            for (label, domain) in c5_malformed_slice_domains() {
                let slice = SliceSpec {
                    relation: "gh_profile_repo_daily".to_owned(),
                    layer: Layer::Silver,
                    domain,
                    temporal_axis: None,
                };
                let result = check_slice_discharge(demand, &slice, &catalog);
                assert!(
                    matches!(result, Err(DomainError::InvalidSlice { .. })),
                    "malformed slice `{label}` must return Err(DomainError::InvalidSlice), got {result:?}"
                );
            }

            // Positive control: valid constrained and unrestricted slices continue to discharge.
            assert_eq!(
                check_slice_discharge(demand, &two_day_ken_event_time_slice(), &catalog)
                    .expect("valid constrained slice"),
                DischargeVerdict::Discharged
            );
            assert_eq!(
                check_slice_discharge(demand, &full_relation_slice(), &catalog)
                    .expect("valid unrestricted slice"),
                DischargeVerdict::Discharged
            );
        }

        fn empty_domain(temporal_role: Option<TemporalRole>) -> PopulationDomain {
            PopulationDomain {
                equalities: vec![],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role,
                unrestricted: false,
            }
        }

        fn eq_domain(field_id: &str, value: CanonicalValue) -> PopulationDomain {
            PopulationDomain {
                equalities: vec![FieldEquality {
                    field_id: field_id.to_owned(),
                    value,
                }],
                ..empty_domain(None)
            }
        }

        fn ks_domain(field_id: &str, values: Vec<CanonicalValue>) -> PopulationDomain {
            PopulationDomain {
                key_sets: vec![FieldKeySet {
                    field_id: field_id.to_owned(),
                    values,
                }],
                ..empty_domain(None)
            }
        }

        fn iv_domain(
            field_id: &str,
            lower_inclusive: Option<CanonicalValue>,
            upper_exclusive: Option<CanonicalValue>,
        ) -> PopulationDomain {
            PopulationDomain {
                intervals: vec![FieldInterval {
                    field_id: field_id.to_owned(),
                    lower_inclusive,
                    upper_exclusive,
                }],
                ..empty_domain(None)
            }
        }

        fn c5_malformed_slice_domains() -> Vec<(&'static str, PopulationDomain)> {
            let int = |v: &str| CanonicalValue::ExactInt(ExactInt::parse(v).unwrap());
            let s = |v: &str| CanonicalValue::String(v.to_owned());

            vec![
                ("empty non-unrestricted slice", empty_domain(None)),
                (
                    "empty non-unrestricted slice with temporal_role only",
                    empty_domain(Some(TemporalRole::EventTime)),
                ),
                ("null equality", eq_domain("repo", CanonicalValue::Null)),
                (
                    "null member in key_set",
                    ks_domain("repo", vec![s("flyingrobots/ken"), CanonicalValue::Null]),
                ),
                ("empty key_set values", ks_domain("repo", vec![])),
                (
                    "null lower interval bound",
                    iv_domain("day", Some(CanonicalValue::Null), Some(s("2026-01-03"))),
                ),
                (
                    "null upper interval bound",
                    iv_domain("day", Some(s("2026-01-01")), Some(CanonicalValue::Null)),
                ),
                (
                    "type mismatch in equality on demand field (int for string)",
                    eq_domain("repo", int("42")),
                ),
                (
                    "type mismatch in equality on demand measure field (string for int)",
                    eq_domain("views", s("42")),
                ),
                (
                    "type mismatch in equality on non-demand catalog field (bool for int)",
                    eq_domain("clones", CanonicalValue::Bool(true)),
                ),
                (
                    "heterogeneous key_set (string and int)",
                    ks_domain("repo", vec![s("flyingrobots/ken"), int("1")]),
                ),
                (
                    "type mismatch in key_set (strings for int field)",
                    ks_domain("views", vec![s("1"), s("2")]),
                ),
                (
                    "heterogeneous interval bounds (string lower, int upper)",
                    iv_domain("day", Some(s("2026-01-01")), Some(int("20260103"))),
                ),
                (
                    "type mismatch in interval (strings for int field)",
                    iv_domain("views", Some(s("1")), Some(s("10"))),
                ),
                (
                    "inverted interval (lower > upper)",
                    iv_domain("day", Some(s("2026-01-03")), Some(s("2026-01-01"))),
                ),
                (
                    "empty degenerate half-open interval (lower == upper)",
                    iv_domain("day", Some(s("2026-01-01")), Some(s("2026-01-01"))),
                ),
            ]
        }

        fn field(name: &str, ty: SemanticType) -> Expr {
            Expr::Field {
                field_id: name.to_owned(),
                semantic_type: ty,
            }
        }

        fn lit(value: LiteralValue) -> Expr {
            Expr::Literal { value }
        }

        fn cmp_lit(name: &str, ty: SemanticType, cmp: CompareOp, value: LiteralValue) -> Expr {
            Expr::Compare {
                cmp,
                left: Box::new(field(name, ty)),
                right: Box::new(lit(value)),
            }
        }

        fn contradictory_slice_domains() -> Vec<(&'static str, PopulationDomain)> {
            let int = |v: &str| CanonicalValue::ExactInt(ExactInt::parse(v).unwrap());
            let s = |v: &str| CanonicalValue::String(v.to_owned());
            let eq = |f: &str, v: CanonicalValue| FieldEquality {
                field_id: f.to_owned(),
                value: v,
            };
            let iv =
                |f: &str, lo: Option<CanonicalValue>, hi: Option<CanonicalValue>| FieldInterval {
                    field_id: f.to_owned(),
                    lower_inclusive: lo,
                    upper_exclusive: hi,
                };
            let nc = |f: &str, constraint: NullConstraintKind| FieldNullConstraint {
                field_id: f.to_owned(),
                constraint,
            };

            vec![
                (
                    "conflicting equalities on repo",
                    PopulationDomain {
                        equalities: vec![
                            eq("repo", s("flyingrobots/ken")),
                            eq("repo", s("flyingrobots/wesley")),
                        ],
                        ..empty_domain(None)
                    },
                ),
                (
                    "equality and IS NULL on repo",
                    PopulationDomain {
                        equalities: vec![eq("repo", s("flyingrobots/ken"))],
                        null_constraints: vec![nc("repo", NullConstraintKind::IsNull)],
                        ..empty_domain(None)
                    },
                ),
                (
                    "IS NULL and IS NOT NULL on repo",
                    PopulationDomain {
                        null_constraints: vec![
                            nc("repo", NullConstraintKind::IsNull),
                            nc("repo", NullConstraintKind::IsNotNull),
                        ],
                        ..empty_domain(None)
                    },
                ),
                (
                    "disjoint intervals on day",
                    PopulationDomain {
                        intervals: vec![
                            iv("day", Some(s("2026-01-01")), Some(s("2026-01-03"))),
                            iv("day", Some(s("2026-01-05")), Some(s("2026-01-07"))),
                        ],
                        ..empty_domain(Some(TemporalRole::EventTime))
                    },
                ),
                (
                    "equality disjoint from key_set on repo",
                    PopulationDomain {
                        equalities: vec![eq("repo", s("other/app"))],
                        key_sets: vec![FieldKeySet {
                            field_id: "repo".to_owned(),
                            values: vec![s("flyingrobots/ken"), s("flyingrobots/wesley")],
                        }],
                        ..empty_domain(None)
                    },
                ),
                (
                    "equality outside interval on views",
                    PopulationDomain {
                        equalities: vec![eq("views", int("10"))],
                        intervals: vec![iv("views", Some(int("1")), Some(int("5")))],
                        ..empty_domain(None)
                    },
                ),
                (
                    "interval and IS NULL on day",
                    PopulationDomain {
                        intervals: vec![iv("day", Some(s("2026-01-01")), Some(s("2026-01-03")))],
                        null_constraints: vec![nc("day", NullConstraintKind::IsNull)],
                        ..empty_domain(Some(TemporalRole::EventTime))
                    },
                ),
            ]
        }

        #[test]
        fn cb2_rejects_contradictory_slice_predicates_even_for_unsatisfiable_demands() {
            // Oracle: CB-2 — contradictory SliceSpec constraints yield an empty axis and must be
            // rejected with Err(DomainError::InvalidSlice) so they can never vacuously discharge
            // either satisfiable or unsatisfiable demands.
            let catalog = gh_profile_catalog();
            let sat_norm = solve_sql(RFC10_TWO_DAY_KEN_SQL);
            let unsat_same_field = solve_sql(
                "SELECT repo FROM gh_profile_repo_daily \
                 WHERE repo = 'flyingrobots/ken' AND repo = 'flyingrobots/wesley'",
            );
            let unsat_false = solve_sql("SELECT repo FROM gh_profile_repo_daily WHERE FALSE");

            for (demand_label, demand) in [
                ("satisfiable", &sat_norm.scan_demand),
                ("unsat_same_field", &unsat_same_field.scan_demand),
                ("unsat_where_false", &unsat_false.scan_demand),
            ] {
                for (slice_label, domain) in contradictory_slice_domains() {
                    let slice = SliceSpec {
                        relation: "gh_profile_repo_daily".to_owned(),
                        layer: Layer::Silver,
                        domain,
                        temporal_axis: None,
                    };
                    let result = check_slice_discharge(demand, &slice, &catalog);
                    assert!(
                        matches!(result, Err(DomainError::InvalidSlice { .. })),
                        "contradictory slice `{slice_label}` against `{demand_label}` demand \
                         must return Err(DomainError::InvalidSlice), got {result:?}"
                    );
                }
            }
        }

        #[test]
        fn cr6_unsatisfiable_demand_discharged_consistently_regardless_of_contradiction_location() {
            // Oracle: CR-6 — every Unsatisfiable demand admits zero rows, so any valid
            // non-contradictory slice on the matching relation/layer/temporal basis discharges it
            // regardless of whether the contradiction was constant FALSE, on another field, or on
            // the slice's own field.
            let catalog = gh_profile_catalog();
            let unsat_where_false = solve_sql("SELECT repo FROM gh_profile_repo_daily WHERE FALSE");
            let unsat_const_cmp = solve_sql("SELECT repo FROM gh_profile_repo_daily WHERE 1 = 2");
            let unsat_other_field =
                solve_sql("SELECT repo FROM gh_profile_repo_daily WHERE views > 10 AND views < 5");
            let unsat_same_field = solve_sql(
                "SELECT repo FROM gh_profile_repo_daily \
                 WHERE repo = 'flyingrobots/ken' AND repo = 'flyingrobots/wesley'",
            );

            let repo_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: eq_domain(
                    "repo",
                    CanonicalValue::String("flyingrobots/ken".to_owned()),
                ),
                temporal_axis: None,
            };
            let two_day_slice = two_day_ken_event_time_slice();

            for (label, norm) in [
                ("where_false", &unsat_where_false),
                ("const_1_eq_2", &unsat_const_cmp),
                ("other_field_views", &unsat_other_field),
                ("same_field_repo", &unsat_same_field),
            ] {
                assert!(matches!(
                    norm.scan_demand.satisfiability,
                    DemandSatisfiability::Unsatisfiable { .. }
                ));
                assert_eq!(
                    check_slice_discharge(&norm.scan_demand, &repo_slice, &catalog)
                        .expect("discharge check against repo slice"),
                    DischargeVerdict::Discharged,
                    "valid repo slice must discharge unsatisfiable demand `{label}`"
                );
                assert_eq!(
                    check_slice_discharge(&norm.scan_demand, &two_day_slice, &catalog)
                        .expect("discharge check against two-day slice"),
                    DischargeVerdict::Discharged,
                    "valid two-day slice must discharge unsatisfiable demand `{label}`"
                );
            }

            // Relation, layer, and temporal basis mismatches must STILL be refused before Discharged.
            let mut wrong_rel_slice = repo_slice.clone();
            wrong_rel_slice.relation = "other_relation".to_owned();
            assert!(matches!(
                check_slice_discharge(&unsat_where_false.scan_demand, &wrong_rel_slice, &catalog)
                    .expect("relation mismatch"),
                DischargeVerdict::Refused(DischargeRefusal::RelationMismatch { .. })
            ));

            let mut bronze_slice = repo_slice;
            bronze_slice.layer = Layer::Bronze;
            assert!(matches!(
                check_slice_discharge(&unsat_where_false.scan_demand, &bronze_slice, &catalog)
                    .expect("layer mismatch"),
                DischargeVerdict::Refused(DischargeRefusal::LayerMismatch { .. })
            ));

            let mut unsat_with_event_role = unsat_where_false.scan_demand.clone();
            unsat_with_event_role.domain.temporal_role = Some(TemporalRole::EventTime);
            let obs_slice = observation_time_two_day_slice();
            assert!(matches!(
                check_slice_discharge(&unsat_with_event_role, &obs_slice, &catalog)
                    .expect("temporal basis mismatch"),
                DischargeVerdict::Refused(DischargeRefusal::MixedTemporalBasis {
                    demand_role: TemporalRole::EventTime,
                    slice_role: TemporalRole::ObservationTime,
                })
            ));
        }

        #[test]
        fn cr7_slice_discharge_checks_against_normalized_widened_dense_domain() {
            // Oracle: CR-7 — dense-bound lowering widens `ratio > 1/2 AND ratio <= 3/4` to
            // `[1/2, +inf)` and `ratio <= 3/4` to `IS NOT NULL`; check_slice_discharge and
            // demand.axes must stay consistent with the normalized demand.domain so bounded slices
            // excluding widened values are refused.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let rat = |n: i128, d: i128| {
                CanonicalValue::ExactRational(ExactRational::from_i128(n, d).unwrap())
            };

            // Case 1: ratio > 1/2 AND ratio <= 3/4 -> normalized to [1/2, +inf).
            let dense_ir = make_query(QueryNode::Filter {
                input: Box::new(scan_daily()),
                predicate: Expr::Boolean {
                    bool_op: BooleanOp::And,
                    args: vec![
                        cmp_lit(
                            "clone_to_view_ratio",
                            SemanticType::ExactRational,
                            CompareOp::Gt,
                            LiteralValue::ExactRational("1/2".to_owned()),
                        ),
                        cmp_lit(
                            "clone_to_view_ratio",
                            SemanticType::ExactRational,
                            CompareOp::Lte,
                            LiteralValue::ExactRational("3/4".to_owned()),
                        ),
                    ],
                },
            });
            let dense_norm =
                solve_query_demand(&dense_ir, &req, &DomainBudget::DEFAULT).expect("solve dense");
            let demand = &dense_norm.scan_demand;

            let row_two = BTreeMap::from([("clone_to_view_ratio".to_owned(), rat(2, 1))]);
            let row_half = BTreeMap::from([("clone_to_view_ratio".to_owned(), rat(1, 2))]);
            assert!(demand.contains_row(&row_two));
            assert!(demand.contains_row(&row_half));
            let axis = demand
                .axes
                .get("clone_to_view_ratio")
                .expect("ratio axis present");
            assert!(
                axis.contains_value(&rat(2, 1)),
                "demand.axes must match widened demand.domain and include 2/1"
            );
            assert!(
                axis.contains_value(&rat(1, 2)),
                "demand.axes must match widened demand.domain and include 1/2"
            );
            // Residual predicate still rejects ratio=2 and ratio=1/2 at execution time.
            assert!(
                !demand
                    .residual_predicates
                    .iter()
                    .all(|r| oracle_passes(&r.predicate, &row_two))
            );
            assert!(
                !demand
                    .residual_predicates
                    .iter()
                    .all(|r| oracle_passes(&r.predicate, &row_half))
            );

            // Slice [0, 1) excludes ratio=2 -> MUST be refused!
            let bounded_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: iv_domain("clone_to_view_ratio", Some(rat(0, 1)), Some(rat(1, 1))),
                temporal_axis: None,
            };
            assert!(
                matches!(
                    check_slice_discharge(demand, &bounded_slice, &catalog)
                        .expect("discharge check [0, 1)"),
                    DischargeVerdict::Refused(DischargeRefusal::DemandWiderThanSlice {
                        ref field_id,
                        ..
                    }) if field_id == "clone_to_view_ratio"
                ),
                "slice [0, 1) must NOT discharge widened demand [1/2, +inf)"
            );

            // Slice [3/5, +inf) excludes widened lower endpoint 1/2 -> MUST be refused!
            let tighter_lower_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: iv_domain("clone_to_view_ratio", Some(rat(3, 5)), None),
                temporal_axis: None,
            };
            assert!(matches!(
                check_slice_discharge(demand, &tighter_lower_slice, &catalog)
                    .expect("discharge check [3/5, +inf)"),
                DischargeVerdict::Refused(DischargeRefusal::DemandWiderThanSlice {
                    ref field_id,
                    ..
                }) if field_id == "clone_to_view_ratio"
            ));

            // Slice [0, +inf) covers [1/2, +inf) -> MUST discharge!
            let unbounded_upper_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: iv_domain("clone_to_view_ratio", Some(rat(0, 1)), None),
                temporal_axis: None,
            };
            assert_eq!(
                check_slice_discharge(demand, &unbounded_upper_slice, &catalog)
                    .expect("discharge check [0, +inf)"),
                DischargeVerdict::Discharged
            );
        }

        #[test]
        fn cr7_upper_only_closed_dense_bound_widens_to_not_null_for_discharge() {
            // Oracle: CR-7 — upper-only closed dense bound (`<= 3/4`) widens to IS NOT NULL;
            // bounded slice `[0, 1)` must be refused while `IS NOT NULL` discharges it.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let rat = |n: i128, d: i128| {
                CanonicalValue::ExactRational(ExactRational::from_i128(n, d).unwrap())
            };
            let bounded_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: iv_domain("clone_to_view_ratio", Some(rat(0, 1)), Some(rat(1, 1))),
                temporal_axis: None,
            };

            let upper_only_ir = make_query(QueryNode::Filter {
                input: Box::new(scan_daily()),
                predicate: cmp_lit(
                    "clone_to_view_ratio",
                    SemanticType::ExactRational,
                    CompareOp::Lte,
                    LiteralValue::ExactRational("3/4".to_owned()),
                ),
            });
            let upper_only_norm = solve_query_demand(&upper_only_ir, &req, &DomainBudget::DEFAULT)
                .expect("solve upper-only dense");
            assert!(matches!(
                check_slice_discharge(&upper_only_norm.scan_demand, &bounded_slice, &catalog)
                    .expect("discharge check upper-only vs [0, 1)"),
                DischargeVerdict::Refused(DischargeRefusal::DemandWiderThanSlice {
                    ref field_id,
                    ..
                }) if field_id == "clone_to_view_ratio"
            ));
            let not_null_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: PopulationDomain {
                    null_constraints: vec![FieldNullConstraint {
                        field_id: "clone_to_view_ratio".to_owned(),
                        constraint: NullConstraintKind::IsNotNull,
                    }],
                    ..empty_domain(None)
                },
                temporal_axis: None,
            };
            assert_eq!(
                check_slice_discharge(&upper_only_norm.scan_demand, &not_null_slice, &catalog)
                    .expect("discharge check upper-only vs IS NOT NULL"),
                DischargeVerdict::Discharged
            );
            let upper_only_axis = upper_only_norm
                .scan_demand
                .axes
                .get("clone_to_view_ratio")
                .expect("upper-only ratio axis present");
            assert!(upper_only_axis.contains_value(&rat(2, 1)));
            assert!(!upper_only_axis.contains_value(&CanonicalValue::Null));
        }

        #[test]
        fn cr7_strict_lower_dense_bound_relaxes_to_half_open_for_discharge() {
            // Oracle: CR-7 — strict lower + open upper (`> 1/2 AND < 3/4`) relaxes to `[1/2, 3/4)`;
            // slices missing `1/2` must be refused while `[1/2, 3/4)` discharges it.
            let catalog = gh_profile_catalog();
            let subject = sample_subject();
            let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
            let rat = |n: i128, d: i128| {
                CanonicalValue::ExactRational(ExactRational::from_i128(n, d).unwrap())
            };

            let strict_lower_open_upper_ir = make_query(QueryNode::Filter {
                input: Box::new(scan_daily()),
                predicate: Expr::Boolean {
                    bool_op: BooleanOp::And,
                    args: vec![
                        cmp_lit(
                            "clone_to_view_ratio",
                            SemanticType::ExactRational,
                            CompareOp::Gt,
                            LiteralValue::ExactRational("1/2".to_owned()),
                        ),
                        cmp_lit(
                            "clone_to_view_ratio",
                            SemanticType::ExactRational,
                            CompareOp::Lt,
                            LiteralValue::ExactRational("3/4".to_owned()),
                        ),
                    ],
                },
            });
            let strict_lower_norm =
                solve_query_demand(&strict_lower_open_upper_ir, &req, &DomainBudget::DEFAULT)
                    .expect("solve strict lower + open upper");
            let strict_axis = strict_lower_norm
                .scan_demand
                .axes
                .get("clone_to_view_ratio")
                .expect("strict lower ratio axis present");
            assert!(strict_axis.contains_value(&rat(1, 2)));
            assert!(!strict_axis.contains_value(&rat(3, 4)));
            let exact_half_open_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: iv_domain("clone_to_view_ratio", Some(rat(1, 2)), Some(rat(3, 4))),
                temporal_axis: None,
            };
            assert_eq!(
                check_slice_discharge(
                    &strict_lower_norm.scan_demand,
                    &exact_half_open_slice,
                    &catalog
                )
                .expect("discharge check [1/2, 3/4)"),
                DischargeVerdict::Discharged
            );
            let misses_half_slice = SliceSpec {
                relation: "gh_profile_repo_daily".to_owned(),
                layer: Layer::Silver,
                domain: iv_domain("clone_to_view_ratio", Some(rat(5, 8)), Some(rat(3, 4))),
                temporal_axis: None,
            };
            assert!(matches!(
                check_slice_discharge(&strict_lower_norm.scan_demand, &misses_half_slice, &catalog)
                    .expect("discharge check [5/8, 3/4)"),
                DischargeVerdict::Refused(DischargeRefusal::DemandWiderThanSlice {
                    ref field_id,
                    ..
                }) if field_id == "clone_to_view_ratio"
            ));
        }
    }
}
