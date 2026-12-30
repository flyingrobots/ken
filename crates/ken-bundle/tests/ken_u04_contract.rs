//! Contract tests for `U04` — residual membership classes across exact sums
//! (`RFC 12` §4, `DC04`).
//!
//! Structured into `ken_u04_contract::golden` and `ken_u04_contract::boundary` so
//! `cargo test --test ken_u04_contract`, `cargo test ken_u04_contract::golden`, and
//! `cargo test ken_u04_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_u04_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_bundle::publisher::{
        AnalysisLimits, CellResolutionRequest, CheckedCellContributions, ContributionRecord,
        ExactContributionBounds, KnownUnitDisclosure, ModeledCell, ModeledCellRole,
        PreaggregationMode, ProtectedUnitKey, ProtectionUnitSpec, PublicReleaseStatus,
        RELEASE_BLOCKED_CODE, ReleasePolicy, ReleaseVerdict, ResidualClassError,
        ResidualClassOutcome, ResidualClassReason, ResidualClassRequest, SourceFanout,
        UnitKeyValue, UnitMapping, UnitResolutionOutcome, evaluate_residual_classes,
        parse_release_policy_json, resolve_cell_contributions,
    };
    use serde::Deserialize;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn default_limits() -> AnalysisLimits {
        AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16_777_216,
            max_work_steps: 100_000,
        }
    }

    fn sample_cut() -> String {
        "a".repeat(64)
    }

    fn buyer_spec() -> ProtectionUnitSpec {
        ProtectionUnitSpec::new("domain.buyer.synthetic", vec!["buyer_id".to_owned()])
            .expect("valid buyer unit spec")
    }

    fn buyer_key(id: &str) -> ProtectedUnitKey {
        ProtectedUnitKey::new(
            "domain.buyer.synthetic",
            vec![UnitKeyValue::String(id.to_owned())],
        )
        .expect("valid buyer key")
    }

    fn resolve_buyer_cell(
        cell_id: &str,
        cut_digest: &str,
        measure_name: &str,
        time_basis: &str,
        min_distinct_units: u64,
        bounds: ExactContributionBounds,
        units: &[(&str, i128)],
    ) -> CheckedCellContributions {
        let records = units
            .iter()
            .enumerate()
            .map(|(idx, (buyer_id, amt))| ContributionRecord {
                grain_id: format!("{cell_id}.grain.{idx}"),
                mapping: UnitMapping::Resolved(BTreeMap::from([(
                    "buyer_id".to_owned(),
                    Some(UnitKeyValue::String((*buyer_id).to_owned())),
                )])),
                contribution_minor_units: *amt,
                source_fanout: SourceFanout::None,
            })
            .collect();
        let req = CellResolutionRequest {
            cell_id: cell_id.to_owned(),
            cut_digest: cut_digest.to_owned(),
            measure_name: measure_name.to_owned(),
            time_basis: time_basis.to_owned(),
            unit_spec: buyer_spec(),
            min_distinct_units,
            bounds,
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            limits: default_limits(),
            records,
        };
        match resolve_cell_contributions(&req).expect("valid resolution request") {
            UnitResolutionOutcome::Checked(checked) => *checked,
            UnitResolutionOutcome::Blocked {
                verdict, reasons, ..
            } => {
                panic!("cell {cell_id} failed U03 resolution ({verdict:?}): {reasons:?}");
            }
        }
    }

    fn ten_unit_cells(
        cut: &str,
        bounds: ExactContributionBounds,
        last_five_val: i128,
    ) -> (CheckedCellContributions, CheckedCellContributions) {
        let all10 = resolve_buyer_cell(
            "cell.all10",
            cut,
            "order_amount_cents",
            "EVENT_TIME",
            5,
            bounds,
            &[
                ("u01", 20),
                ("u02", 20),
                ("u03", 20),
                ("u04", 20),
                ("u05", 20),
                ("u06", last_five_val),
                ("u07", last_five_val),
                ("u08", last_five_val),
                ("u09", last_five_val),
                ("u10", last_five_val),
            ],
        );
        let first5 = resolve_buyer_cell(
            "cell.first5",
            cut,
            "order_amount_cents",
            "EVENT_TIME",
            5,
            bounds,
            &[
                ("u01", 20),
                ("u02", 20),
                ("u03", 20),
                ("u04", 20),
                ("u05", 20),
            ],
        );
        (all10, first5)
    }

    /// Independent small-domain exhaustive enumerator preserving all cell sums.
    ///
    /// Directly enumerates every integer assignment `x in [low, high]^n` matching
    /// every cell's residual sum without sharing membership-vector or partitioning
    /// logic with `ken_bundle::publisher::residual_classes`.
    #[derive(Debug, Clone)]
    struct ExhaustiveSummary {
        feasible_assignments: usize,
        possible_values_per_unit: Vec<BTreeSet<i128>>,
    }

    struct BruteForceEnumerator<'a> {
        num_units: usize,
        low: i128,
        high: i128,
        cell_memberships: &'a [Vec<usize>],
        target_sums: &'a [i128],
        assignment: Vec<i128>,
        possible: Vec<BTreeSet<i128>>,
        feasible_assignments: usize,
    }

    impl BruteForceEnumerator<'_> {
        fn visit(&mut self, idx: usize) {
            if idx == self.num_units {
                let all_match = self
                    .cell_memberships
                    .iter()
                    .zip(self.target_sums.iter())
                    .all(|(members, &target)| {
                        let sum: i128 = members.iter().map(|&u| self.assignment[u]).sum();
                        sum == target
                    });
                if all_match {
                    self.feasible_assignments += 1;
                    for (u, &val) in self.assignment.iter().enumerate() {
                        self.possible[u].insert(val);
                    }
                }
                return;
            }
            for v in self.low..=self.high {
                self.assignment[idx] = v;
                self.visit(idx + 1);
            }
        }
    }

    fn independent_exhaustive_enumerate(
        num_units: usize,
        low: i128,
        high: i128,
        cell_memberships: &[Vec<usize>],
        target_sums: &[i128],
    ) -> ExhaustiveSummary {
        let mut enumerator = BruteForceEnumerator {
            num_units,
            low,
            high,
            cell_memberships,
            target_sums,
            assignment: vec![low; num_units],
            possible: vec![BTreeSet::new(); num_units],
            feasible_assignments: 0,
        };
        enumerator.visit(0);
        ExhaustiveSummary {
            feasible_assignments: enumerator.feasible_assignments,
            possible_values_per_unit: enumerator.possible,
        }
    }

    /// Independent exact bound-propagation check for two nested cells (`all10`, `first5`)
    /// proving whether units `5..10` are forced to a single exact value under `[low, high]`.
    fn independent_two_cell_residual_range(
        all_sum: i128,
        first_sum: i128,
        residual_count: i128,
        low: i128,
        high: i128,
    ) -> (i128, i128) {
        let residual_sum = all_sum - first_sum;
        let min_other_sum = (residual_count - 1) * low;
        let max_other_sum = (residual_count - 1) * high;
        let unit_min = low.max(residual_sum - max_other_sum);
        let unit_max = high.min(residual_sum - min_other_sum);
        (unit_min, unit_max)
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        cases: Vec<FixtureCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureCase {
        id: String,
        cut_digest: String,
        measure_name: String,
        time_basis: String,
        unit_domain: String,
        unit_key_fields: Vec<String>,
        min_distinct_units: u64,
        min_minor_units: String,
        max_minor_units: String,
        known_units: Vec<FixtureUnit>,
        cells: Vec<FixtureCell>,
        expected_outcome: String,
        expected_reason_kind: Option<String>,
        expected_class_count: Option<usize>,
        expected_residual_units: Option<usize>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureCell {
        cell_id: String,
        role: String,
        units: Vec<FixtureUnit>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureUnit {
        unit: String,
        contribution: String,
    }

    fn load_fixture_cases() -> Vec<FixtureCase> {
        let path = repo_root().join("fixtures/publisher/dc04_residual_class_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc04 residual fixture");
        let parsed: FixtureFile = serde_json::from_str(&raw).expect("parse dc04 residual fixture");
        parsed.cases
    }

    fn reason_kind_tag(reason: &ResidualClassReason) -> &'static str {
        match reason {
            ResidualClassReason::UndersizedOutputCell { .. } => "undersized_output_cell",
            ResidualClassReason::ClassBelowMinimumUnits { .. } => "class_below_minimum_units",
            ResidualClassReason::ClassAtLowerBound { .. } => "class_at_lower_bound",
            ResidualClassReason::ClassAtUpperBound { .. } => "class_at_upper_bound",
            ResidualClassReason::ContributionOutOfRange { .. } => "contribution_out_of_range",
            ResidualClassReason::IncompatibleCellBasis { .. } => "incompatible_cell_basis",
            ResidualClassReason::HeterogeneousBounds { .. } => "heterogeneous_bounds",
            ResidualClassReason::InconsistentUnitContribution { .. } => {
                "inconsistent_unit_contribution"
            }
            ResidualClassReason::WorkBudgetExceeded { .. } => "work_budget_exceeded",
            ResidualClassReason::ArithmeticOverflow { .. } => "arithmetic_overflow",
        }
    }

    fn run_fixture_case(case: &FixtureCase) -> ResidualClassOutcome {
        let unit_spec = ProtectionUnitSpec::new(&case.unit_domain, case.unit_key_fields.clone())
            .expect("valid spec");
        let bounds = ExactContributionBounds::new(
            case.min_minor_units.parse::<i128>().expect("min i128"),
            case.max_minor_units.parse::<i128>().expect("max i128"),
        )
        .expect("valid bounds");

        let cells = case
            .cells
            .iter()
            .map(|c| {
                let role = match c.role.as_str() {
                    "prior_release" => ModeledCellRole::PriorRelease,
                    "candidate" => ModeledCellRole::Candidate,
                    "auxiliary_total" => ModeledCellRole::AuxiliaryTotal,
                    other => panic!("unexpected cell role {other:?}"),
                };
                let records = c
                    .units
                    .iter()
                    .enumerate()
                    .map(|(idx, u)| ContributionRecord {
                        grain_id: format!("{}.g.{idx}", c.cell_id),
                        mapping: UnitMapping::Resolved(BTreeMap::from([(
                            case.unit_key_fields[0].clone(),
                            Some(UnitKeyValue::String(u.unit.clone())),
                        )])),
                        contribution_minor_units: u.contribution.parse::<i128>().expect("amount"),
                        source_fanout: SourceFanout::None,
                    })
                    .collect();
                let res_req = CellResolutionRequest {
                    cell_id: c.cell_id.clone(),
                    cut_digest: case.cut_digest.clone(),
                    measure_name: case.measure_name.clone(),
                    time_basis: case.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    min_distinct_units: case.min_distinct_units,
                    bounds,
                    preaggregation: PreaggregationMode::OneRecordPerUnit,
                    limits: default_limits(),
                    records,
                };
                let UnitResolutionOutcome::Checked(checked) =
                    resolve_cell_contributions(&res_req).expect("resolve fixture cell")
                else {
                    panic!("fixture cell {} failed U03", c.cell_id);
                };
                ModeledCell {
                    role,
                    cell: *checked,
                }
            })
            .collect();

        let known_units = case
            .known_units
            .iter()
            .map(|u| {
                let key = ProtectedUnitKey::new(
                    &case.unit_domain,
                    vec![UnitKeyValue::String(u.unit.clone())],
                )
                .expect("known unit key");
                KnownUnitDisclosure::with_value(key, u.contribution.parse::<i128>().expect("known"))
            })
            .collect();

        let req = ResidualClassRequest {
            cut_digest: case.cut_digest.clone(),
            measure_name: case.measure_name.clone(),
            time_basis: case.time_basis.clone(),
            unit_spec,
            min_distinct_units: case.min_distinct_units,
            bounds,
            limits: default_limits(),
            cells,
            known_units,
        };
        evaluate_residual_classes(&req).expect("valid residual request")
    }

    mod golden {
        use super::*;

        #[test]
        fn lower_bound_forced_zeros_fail_even_when_both_displayed_cells_are_interior() {
            // Oracle: Issue #109 acceptance + RFC 12 §4 (DC04) — at k=5, [0, 50],
            // totals of 100 over 10 units and 100 over the first 5 force the remaining 5 to 0.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let (all10, first5) = ten_unit_cells(&cut, bounds, 0);

            assert_eq!(all10.cell_total_minor_units(), 100);
            assert_eq!(first5.cell_total_minor_units(), 100);
            assert!(0 < all10.cell_total_minor_units() && all10.cell_total_minor_units() < 500);
            assert!(0 < first5.cell_total_minor_units() && first5.cell_total_minor_units() < 250);
            assert_eq!(
                independent_two_cell_residual_range(100, 100, 5, 0, 50),
                (0, 0)
            );

            let req = ResidualClassRequest {
                cut_digest: cut,
                measure_name: "order_amount_cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 5,
                bounds,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(all10),
                    ModeledCell::candidate(first5),
                ],
                known_units: vec![],
            };

            match evaluate_residual_classes(&req).expect("valid request") {
                ResidualClassOutcome::Blocked {
                    verdict,
                    reasons,
                    public_status,
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert_eq!(
                        public_status,
                        PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE
                        }
                    );
                    assert!(
                        reasons.contains(&ResidualClassReason::ClassAtLowerBound {
                            cell_ids: vec!["cell.all10".to_owned()],
                            unit_count: 5,
                            class_total_minor_units: 0,
                            lower_bound_minor_units: 0,
                        }),
                        "expected ClassAtLowerBound for residual class of 5 zeros, got {reasons:?}"
                    );
                }
                ResidualClassOutcome::Passed(_) => {
                    panic!("forced zero residual class must be denied");
                }
            }
        }

        #[test]
        fn fixture_cases_match_expected_outcomes_and_partition_counts() {
            // Oracle: fixtures/publisher/dc04_residual_class_cases.json
            let cases = load_fixture_cases();
            assert_eq!(cases.len(), 8);

            for case in &cases {
                let outcome = run_fixture_case(case);
                match case.expected_outcome.as_str() {
                    "passed" => {
                        let ResidualClassOutcome::Passed(report) = outcome else {
                            panic!("case {} expected Passed, got {outcome:?}", case.id);
                        };
                        if let Some(exp_classes) = case.expected_class_count {
                            assert_eq!(report.classes().len(), exp_classes, "{}", case.id);
                        }
                        if let Some(exp_residual) = case.expected_residual_units {
                            assert_eq!(report.residual_unit_count(), exp_residual, "{}", case.id);
                        }
                        for cls in report.classes() {
                            assert!(
                                u64::try_from(cls.member_count()).unwrap()
                                    >= case.min_distinct_units,
                                "class below k in {}",
                                case.id
                            );
                            assert!(
                                cls.lower_bound_minor_units() < cls.class_total_minor_units()
                                    && cls.class_total_minor_units()
                                        < cls.upper_bound_minor_units(),
                                "class not strictly interior in {}",
                                case.id
                            );
                        }
                    }
                    "deny" => {
                        let ResidualClassOutcome::Blocked {
                            verdict,
                            reasons,
                            public_status,
                        } = outcome
                        else {
                            panic!("case {} expected Deny, got {outcome:?}", case.id);
                        };
                        assert_eq!(verdict, ReleaseVerdict::Deny, "{}", case.id);
                        assert_eq!(
                            public_status,
                            PublicReleaseStatus::Blocked {
                                code: RELEASE_BLOCKED_CODE
                            }
                        );
                        if let Some(exp_kind) = &case.expected_reason_kind {
                            assert!(
                                reasons.iter().any(|r| reason_kind_tag(r) == exp_kind),
                                "case {} expected reason {exp_kind}, got {reasons:?}",
                                case.id
                            );
                        }
                    }
                    other => panic!("unexpected expectedOutcome {other:?}"),
                }
            }
        }

        #[test]
        fn small_domain_exhaustive_enumerator_agrees_on_extremal_and_interior_partitions() {
            // Oracle: Independent brute-force enumeration over [0, 3]^4 with k = 2,
            // covering lower extremum (forced 0s), upper extremum (forced 3s), and interior pass.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 3).unwrap();
            let cells_idx = vec![vec![0usize, 1, 2, 3], vec![0usize, 1]];

            let scenarios: &[(&str, [i128; 4], bool, Option<&str>)] = &[
                (
                    "lower_extremum",
                    [1, 1, 0, 0],
                    false,
                    Some("class_at_lower_bound"),
                ),
                (
                    "upper_extremum",
                    [1, 1, 3, 3],
                    false,
                    Some("class_at_upper_bound"),
                ),
                ("interior_pass", [1, 1, 1, 2], true, None),
            ];

            for &(name, vals, expect_pass, expect_reason) in scenarios {
                let all_sum: i128 = vals.iter().sum();
                let first_sum: i128 = vals[0] + vals[1];
                let summary =
                    independent_exhaustive_enumerate(4, 0, 3, &cells_idx, &[all_sum, first_sum]);
                assert!(summary.feasible_assignments >= 1, "{name}");

                let all_cell = resolve_buyer_cell(
                    "cell.all4",
                    &cut,
                    "amt",
                    "EVENT_TIME",
                    2,
                    bounds,
                    &[
                        ("u0", vals[0]),
                        ("u1", vals[1]),
                        ("u2", vals[2]),
                        ("u3", vals[3]),
                    ],
                );
                let first_cell = resolve_buyer_cell(
                    "cell.first2",
                    &cut,
                    "amt",
                    "EVENT_TIME",
                    2,
                    bounds,
                    &[("u0", vals[0]), ("u1", vals[1])],
                );
                let outcome = evaluate_residual_classes(&ResidualClassRequest {
                    cut_digest: cut.clone(),
                    measure_name: "amt".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: buyer_spec(),
                    min_distinct_units: 2,
                    bounds,
                    limits: default_limits(),
                    cells: vec![
                        ModeledCell::prior_release(all_cell),
                        ModeledCell::candidate(first_cell),
                    ],
                    known_units: vec![],
                })
                .unwrap();

                if expect_pass {
                    assert!(
                        matches!(outcome, ResidualClassOutcome::Passed(_)),
                        "{name} expected Passed, got {outcome:?}"
                    );
                    for (u, possible) in summary.possible_values_per_unit.iter().enumerate() {
                        assert!(
                            possible.len() >= 2,
                            "{name}: passing rule must leave unit {u} unforced, got {possible:?}"
                        );
                    }
                } else {
                    let ResidualClassOutcome::Blocked {
                        verdict, reasons, ..
                    } = outcome
                    else {
                        panic!("{name} expected Blocked, got {outcome:?}");
                    };
                    assert_eq!(verdict, ReleaseVerdict::Deny, "{name}");
                    let exp_tag = expect_reason.unwrap();
                    assert!(
                        reasons.iter().any(|r| reason_kind_tag(r) == exp_tag),
                        "{name} expected {exp_tag}, got {reasons:?}"
                    );
                    assert_eq!(summary.possible_values_per_unit[2].len(), 1, "{name}");
                    assert_eq!(summary.possible_values_per_unit[3].len(), 1, "{name}");
                }
            }
        }

        #[test]
        fn partition_digest_and_verdict_are_invariant_to_cell_ordering_and_policy_builder_wires_u01()
         {
            // Oracle: Metamorphic permutation invariance + U01 ReleasePolicy wiring.
            let policy_raw =
                include_str!("../../../fixtures/publisher/dc01_release_policy_v1.json");
            let policy = parse_release_policy_json(policy_raw).expect("parse dc01 policy");
            let spec = ProtectionUnitSpec::new("domain.employee", vec!["employee_id".to_owned()])
                .expect("spec");
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let cut = sample_cut();

            let mk_cell = |cell_id: &str, pairs: &[(&str, i128)]| {
                let records = pairs
                    .iter()
                    .enumerate()
                    .map(|(idx, (emp, amt))| ContributionRecord {
                        grain_id: format!("{cell_id}.r.{idx}"),
                        mapping: UnitMapping::Resolved(BTreeMap::from([(
                            "employee_id".to_owned(),
                            Some(UnitKeyValue::String((*emp).to_owned())),
                        )])),
                        contribution_minor_units: *amt,
                        source_fanout: SourceFanout::None,
                    })
                    .collect();
                let req = CellResolutionRequest::from_policy(
                    &policy,
                    cell_id,
                    &cut,
                    "payroll_total",
                    "EVENT_TIME",
                    spec.clone(),
                    PreaggregationMode::OneRecordPerUnit,
                    records,
                )
                .unwrap();
                let UnitResolutionOutcome::Checked(c) = resolve_cell_contributions(&req).unwrap()
                else {
                    panic!("expected Checked");
                };
                *c
            };

            let cell_a = mk_cell(
                "cell.all10",
                &[
                    ("e1", 20),
                    ("e2", 20),
                    ("e3", 20),
                    ("e4", 20),
                    ("e5", 20),
                    ("e6", 30),
                    ("e7", 30),
                    ("e8", 30),
                    ("e9", 30),
                    ("e10", 30),
                ],
            );
            let cell_b = mk_cell(
                "cell.first5",
                &[("e1", 20), ("e2", 20), ("e3", 20), ("e4", 20), ("e5", 20)],
            );

            let req_ab = ResidualClassRequest::from_policy(
                &policy,
                &cut,
                "payroll_total",
                "EVENT_TIME",
                spec.clone(),
                vec![
                    ModeledCell::prior_release(cell_a.clone()),
                    ModeledCell::candidate(cell_b.clone()),
                ],
                vec![],
            )
            .unwrap();
            let req_ba = ResidualClassRequest::from_policy(
                &policy,
                &cut,
                "payroll_total",
                "EVENT_TIME",
                spec,
                vec![
                    ModeledCell::candidate(cell_b),
                    ModeledCell::prior_release(cell_a),
                ],
                vec![],
            )
            .unwrap();

            let ResidualClassOutcome::Passed(report_ab) =
                evaluate_residual_classes(&req_ab).unwrap()
            else {
                panic!("AB must pass");
            };
            let ResidualClassOutcome::Passed(report_ba) =
                evaluate_residual_classes(&req_ba).unwrap()
            else {
                panic!("BA must pass");
            };
            assert_eq!(report_ab.partition_digest(), report_ba.partition_digest());
            assert_eq!(report_ab.classes(), report_ba.classes());
            assert_eq!(report_ab.bounds(), bounds);
        }
    }

    mod boundary {
        use super::*;

        fn eval_small_domain_trial(
            cut: &str,
            bounds: ExactContributionBounds,
            fam_idx: usize,
            family: &[&[usize]],
            vals: [i128; 5],
        ) -> (bool, ResidualClassOutcome) {
            let unit_names = ["u0", "u1", "u2", "u3", "u4"];
            let cell_memberships: Vec<Vec<usize>> = family.iter().map(|s| s.to_vec()).collect();
            let target_sums: Vec<i128> = cell_memberships
                .iter()
                .map(|m| m.iter().map(|&u| vals[u]).sum())
                .collect();
            let active_units: BTreeSet<usize> = cell_memberships
                .iter()
                .flat_map(|m| m.iter().copied())
                .collect();

            let summary =
                independent_exhaustive_enumerate(5, 0, 2, &cell_memberships, &target_sums);
            assert!(summary.feasible_assignments >= 1);
            let any_active_forced = active_units
                .iter()
                .any(|&u| summary.possible_values_per_unit[u].len() == 1);

            let cells: Vec<ModeledCell> = cell_memberships
                .iter()
                .enumerate()
                .map(|(c_idx, members)| {
                    let pairs: Vec<(&str, i128)> =
                        members.iter().map(|&u| (unit_names[u], vals[u])).collect();
                    let checked = resolve_buyer_cell(
                        &format!("cell.f{fam_idx}.c{c_idx}"),
                        cut,
                        "amt",
                        "EVENT_TIME",
                        2,
                        bounds,
                        &pairs,
                    );
                    if c_idx + 1 == cell_memberships.len() {
                        ModeledCell::candidate(checked)
                    } else {
                        ModeledCell::prior_release(checked)
                    }
                })
                .collect();

            let outcome = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut.to_owned(),
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits: default_limits(),
                cells,
                known_units: vec![],
            })
            .unwrap();
            (any_active_forced, outcome)
        }

        #[test]
        fn upper_bound_mirror_fails_with_class_at_upper_bound() {
            // Oracle: Issue #109 acceptance — upper-bound mirror fails even with interior displayed cells.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let (all10_upper, first5) = ten_unit_cells(&cut, bounds, 50);

            assert_eq!(all10_upper.cell_total_minor_units(), 350);
            assert_eq!(first5.cell_total_minor_units(), 100);
            assert_eq!(
                independent_two_cell_residual_range(350, 100, 5, 0, 50),
                (50, 50)
            );

            let outcome = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut,
                measure_name: "order_amount_cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 5,
                bounds,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(all10_upper),
                    ModeledCell::candidate(first5),
                ],
                known_units: vec![],
            })
            .unwrap();

            match outcome {
                ResidualClassOutcome::Blocked {
                    verdict,
                    reasons,
                    public_status,
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert_eq!(
                        public_status,
                        PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE
                        }
                    );
                    assert!(
                        reasons.contains(&ResidualClassReason::ClassAtUpperBound {
                            cell_ids: vec!["cell.all10".to_owned()],
                            unit_count: 5,
                            class_total_minor_units: 250,
                            upper_bound_minor_units: 250,
                        }),
                        "expected ClassAtUpperBound(250 == 5*50), got {reasons:?}"
                    );
                }
                ResidualClassOutcome::Passed(_) => panic!("upper-bound mirror must be denied"),
            }
        }

        #[test]
        fn replacing_last_five_values_with_30_passes_class_rule() {
            // Oracle: Issue #109 acceptance — replacing the last five values with 30 passes.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let (all10_interior, first5) = ten_unit_cells(&cut, bounds, 30);

            assert_eq!(all10_interior.cell_total_minor_units(), 250);
            assert_eq!(first5.cell_total_minor_units(), 100);
            assert_eq!(
                independent_two_cell_residual_range(250, 100, 5, 0, 50),
                (0, 50)
            );

            let ResidualClassOutcome::Passed(report) =
                evaluate_residual_classes(&ResidualClassRequest {
                    cut_digest: cut,
                    measure_name: "order_amount_cents".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: buyer_spec(),
                    min_distinct_units: 5,
                    bounds,
                    limits: default_limits(),
                    cells: vec![
                        ModeledCell::prior_release(all10_interior),
                        ModeledCell::candidate(first5),
                    ],
                    known_units: vec![],
                })
                .unwrap()
            else {
                panic!("replacing last five values with 30 must pass the class rule");
            };
            assert_eq!(report.residual_unit_count(), 10);
            assert_eq!(report.classes().len(), 2);
            assert_eq!(report.classes()[0].cell_ids(), &["cell.all10".to_owned()]);
            assert_eq!(report.classes()[0].member_count(), 5);
            assert_eq!(report.classes()[0].class_total_minor_units(), 150);
            assert_eq!(
                report.classes()[1].cell_ids(),
                &["cell.all10".to_owned(), "cell.first5".to_owned()]
            );
            assert_eq!(report.classes()[1].member_count(), 5);
            assert_eq!(report.classes()[1].class_total_minor_units(), 100);
        }

        #[test]
        fn work_cell_unit_and_byte_limits_yield_review_without_truncating() {
            // Oracle: Issue #109 acceptance + RFC 12 §4.4 — work/cell/unit/byte limits yield Review.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let (all10, first5) = ten_unit_cells(&cut, bounds, 30);

            let base = ResidualClassRequest {
                cut_digest: cut,
                measure_name: "order_amount_cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 5,
                bounds,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(all10),
                    ModeledCell::candidate(first5),
                ],
                known_units: vec![],
            };

            let cases: &[(&str, AnalysisLimits)] = &[
                (
                    "maxWorkSteps",
                    AnalysisLimits {
                        max_work_steps: 5,
                        ..default_limits()
                    },
                ),
                (
                    "maxWorkSteps",
                    AnalysisLimits {
                        max_work_steps: 20, // hits during partitioning phase
                        ..default_limits()
                    },
                ),
                (
                    "maxCells",
                    AnalysisLimits {
                        max_cells: 1,
                        ..default_limits()
                    },
                ),
                (
                    "maxUnits",
                    AnalysisLimits {
                        max_units: 4,
                        ..default_limits()
                    },
                ),
                (
                    "maxBytes",
                    AnalysisLimits {
                        max_bytes: 16,
                        ..default_limits()
                    },
                ),
            ];

            for &(expected_limit, limits) in cases {
                let outcome = evaluate_residual_classes(&ResidualClassRequest {
                    limits,
                    ..base.clone()
                })
                .unwrap();
                match outcome {
                    ResidualClassOutcome::Blocked {
                        verdict,
                        reasons,
                        public_status,
                    } => {
                        assert_eq!(verdict, ReleaseVerdict::Review, "{expected_limit}");
                        assert_eq!(
                            public_status,
                            PublicReleaseStatus::Blocked {
                                code: RELEASE_BLOCKED_CODE
                            }
                        );
                        assert!(
                            reasons.iter().any(|r| matches!(
                                r,
                                ResidualClassReason::WorkBudgetExceeded { limit, .. }
                                if *limit == expected_limit
                            )),
                            "expected WorkBudgetExceeded({expected_limit}), got {reasons:?}"
                        );
                    }
                    ResidualClassOutcome::Passed(_) => {
                        panic!("exceeding {expected_limit} must yield Review, never truncate");
                    }
                }
            }
        }

        #[test]
        fn basis_mismatch_and_value_conflict_yield_review() {
            // Oracle: RFC 12 §4.1 & §4.5 — cross-cut mismatch and changed per-unit value yield Review.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let cell_a = resolve_buyer_cell(
                "cell.a",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds,
                &[("u1", 10), ("u2", 20)],
            );
            let cell_wrong_cut = resolve_buyer_cell(
                "cell.b",
                &"b".repeat(64),
                "amt",
                "EVENT_TIME",
                2,
                bounds,
                &[("u1", 10), ("u2", 20)],
            );
            let res_cut = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut.clone(),
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(cell_a.clone()),
                    ModeledCell::candidate(cell_wrong_cut),
                ],
                known_units: vec![],
            })
            .unwrap();
            assert!(matches!(
                res_cut,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    ResidualClassReason::IncompatibleCellBasis { field: "cutDigest", .. }
                ))
            ));

            let cell_changed_val = resolve_buyer_cell(
                "cell.changed",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds,
                &[("u1", 15), ("u2", 20)],
            );
            let res_conflict = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut,
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(cell_a),
                    ModeledCell::candidate(cell_changed_val),
                ],
                known_units: vec![],
            })
            .unwrap();
            assert!(matches!(
                res_conflict,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    ResidualClassReason::InconsistentUnitContribution { .. }
                ))
            ));
        }

        #[test]
        fn heterogeneous_bounds_yield_review_while_out_of_range_deny_prevails() {
            // Oracle: RFC 12 §2 & §4.5 — heterogeneous bounds yield Review; out-of-range Deny wins.
            let cut = sample_cut();
            let bounds_50 = ExactContributionBounds::new(0, 50).unwrap();
            let bounds_100 = ExactContributionBounds::new(0, 100).unwrap();

            let cell_a = resolve_buyer_cell(
                "cell.a",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds_50,
                &[("u1", 10), ("u2", 20)],
            );
            let cell_het_ok = resolve_buyer_cell(
                "cell.het.ok",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds_100,
                &[("u1", 10), ("u2", 20)],
            );
            let res_het = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut.clone(),
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds: bounds_50,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(cell_a.clone()),
                    ModeledCell::candidate(cell_het_ok),
                ],
                known_units: vec![],
            })
            .unwrap();
            assert!(matches!(
                res_het,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, ResidualClassReason::HeterogeneousBounds { .. }))
            ));

            let cell_het_oob = resolve_buyer_cell(
                "cell.het.oob",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds_100,
                &[("u3", 75), ("u4", 20)],
            );
            let res_oob = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut,
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds: bounds_50,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(cell_a),
                    ModeledCell::candidate(cell_het_oob),
                ],
                known_units: vec![],
            })
            .unwrap();
            assert!(matches!(
                res_oob,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, ResidualClassReason::HeterogeneousBounds { .. }))
                    && reasons.iter().any(|r| matches!(r, ResidualClassReason::ContributionOutOfRange { .. }))
            ));
        }

        #[test]
        fn invalid_config_and_i128_overflow_fail_closed_without_panicking() {
            // Oracle: RFC 12 §4.1 & §4.5 — k < 2, empty cells, duplicate cell IDs are config errors;
            // exact i128 bound-multiplication overflow yields Review.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let cell_a = resolve_buyer_cell(
                "cell.a",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds,
                &[("u1", 10), ("u2", 20)],
            );

            assert!(matches!(
                evaluate_residual_classes(&ResidualClassRequest {
                    cut_digest: cut.clone(),
                    measure_name: "amt".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: buyer_spec(),
                    min_distinct_units: 1,
                    bounds,
                    limits: default_limits(),
                    cells: vec![ModeledCell::candidate(cell_a.clone())],
                    known_units: vec![],
                }),
                Err(ResidualClassError::InvalidThreshold { found: 1 })
            ));

            assert!(matches!(
                evaluate_residual_classes(&ResidualClassRequest {
                    cut_digest: cut.clone(),
                    measure_name: "amt".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: buyer_spec(),
                    min_distinct_units: 2,
                    bounds,
                    limits: default_limits(),
                    cells: vec![],
                    known_units: vec![],
                }),
                Err(ResidualClassError::EmptyCellSet)
            ));

            assert!(matches!(
                evaluate_residual_classes(&ResidualClassRequest {
                    cut_digest: cut.clone(),
                    measure_name: "amt".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: buyer_spec(),
                    min_distinct_units: 2,
                    bounds,
                    limits: default_limits(),
                    cells: vec![
                        ModeledCell::prior_release(cell_a.clone()),
                        ModeledCell::candidate(cell_a),
                    ],
                    known_units: vec![],
                }),
                Err(ResidualClassError::DuplicateCellId { .. })
            ));

            let huge_bounds = ExactContributionBounds::new(0, i128::MAX).unwrap();
            let huge_cell = resolve_buyer_cell(
                "cell.huge",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                huge_bounds,
                &[("u1", 10), ("u2", 20)],
            );
            let huge_res = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut,
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds: huge_bounds,
                limits: default_limits(),
                cells: vec![ModeledCell::candidate(huge_cell)],
                known_units: vec![],
            })
            .unwrap();
            assert!(matches!(
                huge_res,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    ResidualClassReason::ArithmeticOverflow { context: "class_bounds" }
                ))
            ));
        }

        #[test]
        fn candidate_cell_with_all_units_known_is_denied_while_disjoint_prior_known_cell_does_not_block()
         {
            // Oracle: RFC 12 §4.4 — output cells with fewer than k residual units (including 0) deny;
            // a fully-known disjoint prior cell imposes no constraint on fresh unknown candidate units.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();

            let cell_prior = resolve_buyer_cell(
                "cell.prior",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds,
                &[("u1", 10), ("u2", 20)],
            );
            let cell_fresh = resolve_buyer_cell(
                "cell.fresh",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds,
                &[("u3", 15), ("u4", 25)],
            );

            let all_known_cand = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut.clone(),
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits: default_limits(),
                cells: vec![ModeledCell::candidate(cell_prior.clone())],
                known_units: vec![
                    KnownUnitDisclosure::with_value(buyer_key("u1"), 10),
                    KnownUnitDisclosure::with_value(buyer_key("u2"), 20),
                ],
            })
            .unwrap();
            assert!(matches!(
                all_known_cand,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons.contains(&ResidualClassReason::UndersizedOutputCell {
                    cell_id: "cell.prior".to_owned(),
                    residual_unit_count: 0,
                    min_required_units: 2,
                })
            ));

            let disjoint_ok = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut,
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits: default_limits(),
                cells: vec![
                    ModeledCell::prior_release(cell_prior),
                    ModeledCell::candidate(cell_fresh),
                ],
                known_units: vec![
                    KnownUnitDisclosure::with_value(buyer_key("u1"), 10),
                    KnownUnitDisclosure::with_value(buyer_key("u2"), 20),
                ],
            })
            .unwrap();
            let ResidualClassOutcome::Passed(report) = disjoint_ok else {
                panic!("disjoint fully-known prior cell must not block fresh candidate");
            };
            assert_eq!(report.total_distinct_units(), 4);
            assert_eq!(report.removed_known_units(), 2);
            assert_eq!(report.residual_unit_count(), 2);
            assert_eq!(report.classes().len(), 1);
        }

        #[test]
        fn exhaustive_small_domain_differential_never_passes_any_forced_unit() {
            // Oracle: Issue #109 fuzz & stress — exhaust small integer domains against an
            // independent brute-force enumerator preserving all cell sums.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 2).unwrap();
            let cell_families: &[&[&[usize]]] = &[
                &[&[0, 1, 2, 3, 4], &[0, 1]],
                &[&[0, 1, 2, 3, 4], &[0, 1, 2]],
                &[&[0, 1, 2, 3, 4], &[0, 1], &[2, 3]],
                &[&[0, 1, 2], &[2, 3, 4]],
                &[&[0, 1, 2, 3], &[1, 2, 3, 4]],
            ];

            let mut state: u64 = 0x5EED_0004_DC04_CAFE;
            let mut next_u64 = || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                state
            };

            let mut passed_count = 0usize;
            let mut forced_and_denied_count = 0usize;

            for (fam_idx, family) in cell_families.iter().enumerate() {
                for trial in 0..16 {
                    let vals: [i128; 5] = match trial {
                        0 => [1, 1, 0, 0, 0],
                        1 => [1, 1, 2, 2, 2],
                        2 => [1, 1, 1, 1, 1],
                        _ => std::array::from_fn(|_| i128::from((next_u64() >> 33) % 3)),
                    };
                    let (any_active_forced, outcome) =
                        eval_small_domain_trial(&cut, bounds, fam_idx, family, vals);
                    if any_active_forced {
                        assert!(
                            matches!(
                                outcome,
                                ResidualClassOutcome::Blocked {
                                    verdict: ReleaseVerdict::Deny,
                                    ..
                                }
                            ),
                            "family {fam_idx} trial {trial} vals {vals:?} forced a unit without Deny: {outcome:?}"
                        );
                        forced_and_denied_count += 1;
                    }
                    if matches!(outcome, ResidualClassOutcome::Passed(_)) {
                        assert!(!any_active_forced);
                        passed_count += 1;
                    }
                }
            }

            assert!(
                passed_count >= 5,
                "expected >= 5 passing cases, got {passed_count}"
            );
            assert!(
                forced_and_denied_count >= 10,
                "expected >= 10 forced-and-denied cases, got {forced_and_denied_count}"
            );
        }

        #[test]
        fn multi_word_bitset_over_64_cells_with_auxiliary_total_catches_forced_zeros() {
            // Oracle: RFC 12 §4.3 — bitsets exceeding 64 cells and auxiliary totals participate in partitioning.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let all10_pairs = [
                ("u01", 20),
                ("u02", 20),
                ("u03", 20),
                ("u04", 20),
                ("u05", 20),
                ("u06", 0),
                ("u07", 0),
                ("u08", 0),
                ("u09", 0),
                ("u10", 0),
            ];
            let first5_pairs = [
                ("u01", 20),
                ("u02", 20),
                ("u03", 20),
                ("u04", 20),
                ("u05", 20),
            ];

            let mut many_cells: Vec<ModeledCell> = (0..65)
                .map(|i| {
                    let c = resolve_buyer_cell(
                        &format!("cell.{i:03}"),
                        &cut,
                        "amt",
                        "EVENT_TIME",
                        5,
                        bounds,
                        &all10_pairs,
                    );
                    ModeledCell::prior_release(c)
                })
                .collect();
            let aux_cell = resolve_buyer_cell(
                "cell.065.aux",
                &cut,
                "amt",
                "EVENT_TIME",
                5,
                bounds,
                &first5_pairs,
            );
            many_cells.push(ModeledCell::auxiliary_total(aux_cell));

            let multi_res = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut,
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 5,
                bounds,
                limits: default_limits(),
                cells: many_cells,
                known_units: vec![],
            })
            .unwrap();
            assert!(matches!(
                multi_res,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, ResidualClassReason::ClassAtLowerBound { unit_count: 5, .. }))
            ));
        }

        #[test]
        fn opaque_and_conflicting_known_disclosures_and_class_total_overflow_behave_exact() {
            // Oracle: RFC 12 §4.3 & §4.5 — opaque known removal, conflicting known values, and i128 class_total overflow.
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let c1 = resolve_buyer_cell(
                "cell.known",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                bounds,
                &[("u1", 10), ("u2", 20), ("u3", 30)],
            );

            let opaque_ok = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut.clone(),
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits: default_limits(),
                cells: vec![ModeledCell::candidate(c1.clone())],
                known_units: vec![KnownUnitDisclosure::opaque(buyer_key("u1"))],
            })
            .unwrap();
            assert!(matches!(
                opaque_ok,
                ResidualClassOutcome::Passed(ref rep)
                if rep.removed_known_units() == 1 && rep.residual_unit_count() == 2
            ));

            let conflicting_known = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut.clone(),
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits: default_limits(),
                cells: vec![ModeledCell::candidate(c1)],
                known_units: vec![
                    KnownUnitDisclosure::with_value(buyer_key("u1"), 10),
                    KnownUnitDisclosure::with_value(buyer_key("u1"), 11),
                ],
            })
            .unwrap();
            assert!(matches!(
                conflicting_known,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    ResidualClassReason::InconsistentUnitContribution { cell_id, .. }
                    if cell_id == "<known_disclosures>"
                ))
            ));

            let half = i128::MAX / 2;
            let wide_bounds = ExactContributionBounds::new(-half, half).unwrap();
            let cancel_cell = resolve_buyer_cell(
                "cell.cancel",
                &cut,
                "amt",
                "EVENT_TIME",
                2,
                wide_bounds,
                &[("u0", -half), ("u1", half), ("u2", half), ("u3", half)],
            );
            let overflow_res = evaluate_residual_classes(&ResidualClassRequest {
                cut_digest: cut,
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds: wide_bounds,
                limits: default_limits(),
                cells: vec![ModeledCell::candidate(cancel_cell)],
                known_units: vec![KnownUnitDisclosure::with_value(buyer_key("u0"), -half)],
            })
            .unwrap();
            assert!(matches!(
                overflow_res,
                ResidualClassOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    ResidualClassReason::ArithmeticOverflow { context: "class_total" }
                ))
            ));
        }

        #[test]
        fn c4_from_policy_enforces_identity_domains_and_rejects_composite_key_inflation() {
            // Oracle: Baker Street C-4 (parity with CellResolutionRequest::from_policy, RFC 12 §4).
            let policy_raw =
                include_str!("../../../fixtures/publisher/dc01_release_policy_v1.json");
            let policy = parse_release_policy_json(policy_raw).expect("parse dc01 policy");
            let cut = sample_cut();
            let build = |pol: &ReleasePolicy, domain: &str, keys: &[&str]| {
                let spec =
                    ProtectionUnitSpec::new(domain, keys.iter().map(|k| (*k).to_owned()).collect())
                        .expect("syntactically valid spec");
                ResidualClassRequest::from_policy(
                    pol,
                    &cut,
                    "payroll_total",
                    "EVENT_TIME",
                    spec,
                    Vec::new(),
                    Vec::new(),
                )
            };

            // Positive: exact single-field unit in policy identityDomains succeeds.
            assert!(
                build(&policy, "domain.employee", &["employee_id"]).is_ok(),
                "exact single-field unit in policy identityDomains must be accepted"
            );

            // Negative 1: domain outside non-empty policy identityDomains is rejected.
            let unapproved = build(&policy, "domain.unapproved", &["employee_id"]);
            assert!(
                matches!(
                    unapproved,
                    Err(ResidualClassError::RestrictedAggregateNotConfigured { .. })
                ),
                "from_policy must reject domain outside identityDomains: {unapproved:?}"
            );

            // Negative 2: composite key inflation (`["employee_id", "order_id"]`) is rejected.
            let composite = build(&policy, "domain.employee", &["employee_id", "order_id"]);
            assert!(
                matches!(
                    composite,
                    Err(ResidualClassError::RestrictedAggregateNotConfigured { .. })
                ),
                "from_policy must reject composite key inflation: {composite:?}"
            );

            // Negative 3: domain-named unitOfProtection still rejects composite keys and unverified fields.
            let mut domain_unit_spec = policy.to_spec();
            domain_unit_spec.unit_of_protection = Some("domain.employee".to_owned());
            let domain_unit_policy =
                ReleasePolicy::from_spec(domain_unit_spec).expect("valid policy");
            let domain_composite = build(
                &domain_unit_policy,
                "domain.employee",
                &["employee_id", "order_id"],
            );
            assert!(
                matches!(
                    domain_composite,
                    Err(ResidualClassError::RestrictedAggregateNotConfigured { .. })
                ),
                "from_policy must reject composite key when unitOfProtection names domain: {domain_composite:?}"
            );

            // Positive 2: empty policy identityDomains allows any domain with exact single-field key.
            let mut open_domain_spec = policy.to_spec();
            open_domain_spec.identity_domains.clear();
            let open_domain_policy =
                ReleasePolicy::from_spec(open_domain_spec).expect("valid open-domain policy");
            assert!(
                build(&open_domain_policy, "domain.custom", &["employee_id"]).is_ok(),
                "empty identityDomains must allow any domain with exact single-field key"
            );
        }

        #[test]
        fn c6_single_sided_bound_overflow_still_emits_deny_when_known_bound_is_hit() {
            // Oracle: Baker Street C-6 (RFC 12 §4.4 — Deny must prevail over Review when the
            // non-overflowing bound proves exact extremal disclosure).
            let cut = sample_cut();
            let cases: &[(&str, i128, i128, i128, bool)] = &[
                ("cell.lower_overflow", 0, i128::MAX, 0, true),
                ("cell.upper_overflow", i128::MIN, 0, 0, false),
                ("cell.nonzero_lower", 1, i128::MAX, 1, true),
                ("cell.nonzero_upper", i128::MIN, -1, -1, false),
            ];

            for &(cell_id, min, max, val, expect_lower) in cases {
                let bounds = ExactContributionBounds::new(min, max).unwrap();
                let cell = resolve_buyer_cell(
                    cell_id,
                    &cut,
                    "amt",
                    "EVENT_TIME",
                    2,
                    bounds,
                    &[("u1", val), ("u2", val)],
                );
                let outcome = evaluate_residual_classes(&ResidualClassRequest {
                    cut_digest: cut.clone(),
                    measure_name: "amt".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: buyer_spec(),
                    min_distinct_units: 2,
                    bounds,
                    limits: default_limits(),
                    cells: vec![ModeledCell::candidate(cell)],
                    known_units: vec![],
                })
                .unwrap();

                let expected_reason = if expect_lower {
                    ResidualClassReason::ClassAtLowerBound {
                        cell_ids: vec![cell_id.to_owned()],
                        unit_count: 2,
                        class_total_minor_units: val * 2,
                        lower_bound_minor_units: min * 2,
                    }
                } else {
                    ResidualClassReason::ClassAtUpperBound {
                        cell_ids: vec![cell_id.to_owned()],
                        unit_count: 2,
                        class_total_minor_units: val * 2,
                        upper_bound_minor_units: max * 2,
                    }
                };
                let ResidualClassOutcome::Blocked {
                    verdict,
                    reasons,
                    public_status,
                } = outcome
                else {
                    panic!("{cell_id}: extremal class with single-sided overflow must be denied");
                };
                assert_eq!(verdict, ReleaseVerdict::Deny, "{cell_id}: {reasons:?}");
                assert_eq!(
                    public_status,
                    PublicReleaseStatus::Blocked {
                        code: RELEASE_BLOCKED_CODE
                    }
                );
                assert!(
                    reasons.contains(&expected_reason),
                    "{cell_id}: expected {expected_reason:?}, got {reasons:?}"
                );
                assert!(
                    reasons.contains(&ResidualClassReason::ArithmeticOverflow {
                        context: "class_bounds",
                    }),
                    "{cell_id}: expected ArithmeticOverflow(class_bounds), got {reasons:?}"
                );
            }
        }

        fn resolve_buyer_cell_with_limits(
            cell_id: &str,
            cut_digest: &str,
            bounds: ExactContributionBounds,
            limits: AnalysisLimits,
            units: &[(&str, i128)],
        ) -> CheckedCellContributions {
            let records = units
                .iter()
                .enumerate()
                .map(|(idx, (buyer_id, amt))| ContributionRecord {
                    grain_id: format!("{cell_id}.g.{idx}"),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        "buyer_id".to_owned(),
                        Some(UnitKeyValue::String((*buyer_id).to_owned())),
                    )])),
                    contribution_minor_units: *amt,
                    source_fanout: SourceFanout::None,
                })
                .collect();
            let req = CellResolutionRequest {
                cell_id: cell_id.to_owned(),
                cut_digest: cut_digest.to_owned(),
                measure_name: "amt".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits,
                records,
            };
            match resolve_cell_contributions(&req).expect("valid U03 request") {
                UnitResolutionOutcome::Checked(checked) => *checked,
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => panic!("{cell_id} unexpectedly blocked in U03 ({verdict:?}): {reasons:?}"),
            }
        }

        fn assert_max_bytes_review(outcome: ResidualClassOutcome, max_bytes: u64, label: &str) {
            let ResidualClassOutcome::Blocked {
                verdict,
                reasons,
                public_status,
            } = outcome
            else {
                panic!(
                    "{label}: expected Blocked(Review, WorkBudgetExceeded(maxBytes)), got Passed"
                );
            };
            assert_eq!(verdict, ReleaseVerdict::Review, "{label}: {reasons:?}");
            assert_eq!(
                public_status,
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                },
                "{label}"
            );
            assert!(
                reasons.iter().any(|r| matches!(
                    r,
                    ResidualClassReason::WorkBudgetExceeded {
                        limit: "maxBytes",
                        observed,
                        max,
                    } if *observed > max_bytes && *max == max_bytes
                )),
                "{label}: expected WorkBudgetExceeded(maxBytes, observed > {max_bytes}, max: {max_bytes}), got {reasons:?}"
            );
        }

        fn residual_request_for_cr4(
            cut: &str,
            measure_name: String,
            bounds: ExactContributionBounds,
            limits: AnalysisLimits,
            cells: Vec<ModeledCell>,
            known_units: Vec<KnownUnitDisclosure>,
        ) -> ResidualClassRequest {
            ResidualClassRequest {
                cut_digest: cut.to_owned(),
                measure_name,
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_spec(),
                min_distinct_units: 2,
                bounds,
                limits,
                cells,
                known_units,
            }
        }

        #[test]
        fn cr4_max_bytes_charges_inspected_keys_and_metadata_not_only_membership_words() {
            // Oracle: CodeRabbit CR-4 (`AnalysisLimits::max_bytes` bounds inspected bytes during
            // analysis, including metadata, keys, known disclosures, and analysis allocations).
            let cut = sample_cut();
            let bounds = ExactContributionBounds::new(0, 50).unwrap();
            let tight = AnalysisLimits {
                max_units: 100,
                max_cells: 16,
                max_bytes: 1024,
                max_work_steps: 1_000,
            };
            let (alpha_first, alpha_second) = ("a".repeat(256), "b".repeat(256));
            let (beta_first, beta_second) = ("c".repeat(256), "d".repeat(256));

            // Both disjoint two-unit candidate cells pass U03 individually under max_bytes = 1024.
            let cell_alpha = resolve_buyer_cell_with_limits(
                "cell.alpha",
                &cut,
                bounds,
                tight,
                &[(&alpha_first, 10), (&alpha_second, 20)],
            );
            let cell_beta = resolve_buyer_cell_with_limits(
                "cell.beta",
                &cut,
                bounds,
                tight,
                &[(&beta_first, 10), (&beta_second, 20)],
            );
            let both_cells = vec![
                ModeledCell::candidate(cell_alpha),
                ModeledCell::candidate(cell_beta),
            ];

            // 1. Joint U04 evaluation over both cells exceeds 1024 inspected bytes (4 * 256-byte keys
            //    plus cell/request metadata), even though membership bitsets alone are only 32 bytes.
            let joint_req = residual_request_for_cr4(
                &cut,
                "amt".to_owned(),
                bounds,
                tight,
                both_cells.clone(),
                vec![],
            );
            assert_max_bytes_review(
                evaluate_residual_classes(&joint_req).unwrap(),
                1024,
                "two 256-byte-key cells under max_bytes=1024",
            );

            // 2. Positive control: the same two cells pass when max_bytes accommodates inspected bytes.
            let roomy = AnalysisLimits {
                max_bytes: 4096,
                ..tight
            };
            let roomy_req =
                residual_request_for_cr4(&cut, "amt".to_owned(), bounds, roomy, both_cells, vec![]);
            assert!(
                matches!(
                    evaluate_residual_classes(&roomy_req).unwrap(),
                    ResidualClassOutcome::Passed(_)
                ),
                "same two cells must pass with roomy max_bytes"
            );

            // 3. Large known-unit disclosures charge against max_bytes.
            let small_cell = resolve_buyer_cell_with_limits(
                "cell.small",
                &cut,
                bounds,
                tight,
                &[("u1", 10), ("u2", 20)],
            );
            let known_req = residual_request_for_cr4(
                &cut,
                "amt".to_owned(),
                bounds,
                tight,
                vec![ModeledCell::candidate(small_cell.clone())],
                vec![
                    KnownUnitDisclosure::with_value(buyer_key(&"k".repeat(600)), 10),
                    KnownUnitDisclosure::opaque(buyer_key(&"m".repeat(600))),
                ],
            );
            assert_max_bytes_review(
                evaluate_residual_classes(&known_req).unwrap(),
                1024,
                "large known_units disclosures under max_bytes=1024",
            );

            // 4. Oversized request metadata charges against max_bytes before scanning cells.
            let meta_req = residual_request_for_cr4(
                &cut,
                "m".repeat(1200),
                bounds,
                tight,
                vec![ModeledCell::candidate(small_cell)],
                vec![],
            );
            assert_max_bytes_review(
                evaluate_residual_classes(&meta_req).unwrap(),
                1024,
                "oversized request metadata under max_bytes=1024",
            );
        }
    }
}
