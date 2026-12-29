//! Contract tests for `U03` — publisher protected-unit resolution and checked exact
//! contribution bounds (`RFC 12` §4, `DC04`).
//!
//! Structured into `ken_u03_contract::golden` and `ken_u03_contract::boundary` so
//! `cargo test --test ken_u03_contract`, `cargo test ken_u03_contract::golden`, and
//! `cargo test ken_u03_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_u03_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_bundle::publisher::{
        AnalysisLimits, CatalogPairBinding, CellResolutionRequest, ContributionRecord,
        ExactContributionBounds, PreaggregationCertificate, PreaggregationMode, ProtectedUnitKey,
        ProtectionUnitSpec, PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleasePolicy,
        ReleaseVerdict, SourceFanout, UnitKeyValue, UnitMapping, UnitResolutionError,
        UnitResolutionOutcome, UnitResolutionReason, parse_release_policy_json,
        resolve_cell_contributions,
    };
    use ken_canon::MAX_SAFE_INT;
    use ken_catalog::load_checked_catalog_pair_json;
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

    fn buyer_unit_spec() -> ProtectionUnitSpec {
        ProtectionUnitSpec::new("domain.buyer.synthetic", vec!["buyer_id".to_owned()])
            .expect("valid buyer unit spec")
    }

    fn certified_buyer_preagg(cut_digest: &str, measure_name: &str) -> PreaggregationMode {
        PreaggregationMode::CertifiedPerUnitSum(
            PreaggregationCertificate::new(
                "cert.preagg.synthetic.v1",
                "ken.preagg-verifier.synthetic/v1",
                buyer_unit_spec(),
                measure_name,
                cut_digest,
            )
            .expect("valid certificate"),
        )
    }

    fn buyer_record(grain_id: &str, buyer_id: &str, amount: i128) -> ContributionRecord {
        ContributionRecord {
            grain_id: grain_id.to_owned(),
            mapping: UnitMapping::Resolved(BTreeMap::from([(
                "buyer_id".to_owned(),
                Some(UnitKeyValue::String(buyer_id.to_owned())),
            )])),
            contribution_minor_units: amount,
            source_fanout: SourceFanout::None,
        }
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
        cell_id: String,
        cut_digest: String,
        measure_name: String,
        time_basis: String,
        unit_domain: String,
        unit_key_fields: Vec<String>,
        min_distinct_units: u64,
        min_minor_units: String,
        max_minor_units: String,
        certified_preaggregation: bool,
        records: Vec<FixtureRecord>,
        expected_outcome: String,
        expected_reason_kind: Option<String>,
        expected_distinct_units: Option<usize>,
        expected_cell_total: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureRecord {
        grain_id: String,
        unit_key: BTreeMap<String, Option<String>>,
        contribution: String,
    }

    fn load_fixture_cases() -> Vec<FixtureCase> {
        let path = repo_root().join("fixtures/publisher/dc04_unit_resolution_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc04 fixture");
        let parsed: FixtureFile = serde_json::from_str(&raw).expect("parse dc04 fixture");
        parsed.cases
    }

    fn reason_kind_tag(reason: &UnitResolutionReason) -> &'static str {
        match reason {
            UnitResolutionReason::MissingUnitKey { .. } => "missing_unit_key",
            UnitResolutionReason::UnresolvedUnitMapping { .. } => "unresolved_unit_mapping",
            UnitResolutionReason::KnownFanout { .. } => "known_fanout",
            UnitResolutionReason::DuplicateGrainFanout { .. } => "duplicate_grain_fanout",
            UnitResolutionReason::DuplicateUnitContribution { .. } => "duplicate_unit_contribution",
            UnitResolutionReason::InvalidPreaggregationCertificate { .. } => {
                "invalid_preaggregation_certificate"
            }
            UnitResolutionReason::ContributionOutOfRange { .. } => "contribution_out_of_range",
            UnitResolutionReason::InsufficientDistinctUnits { .. } => "insufficient_distinct_units",
            UnitResolutionReason::WorkBudgetExceeded { .. } => "work_budget_exceeded",
            UnitResolutionReason::ArithmeticOverflow { .. } => "arithmetic_overflow",
        }
    }

    /// Independent reference oracle grouping records by ordered key tuple without
    /// sharing any code with `ken_bundle::publisher::unit_resolution`.
    fn independent_group_oracle(
        records: &[(String, Vec<String>, i128)],
    ) -> BTreeMap<Vec<String>, i128> {
        let mut grouped = BTreeMap::new();
        for (_grain, key_tuple, amount) in records {
            *grouped.entry(key_tuple.clone()).or_insert(0i128) += *amount;
        }
        grouped
    }

    fn run_fixture_case(case: &FixtureCase) -> UnitResolutionOutcome {
        let unit_spec = ProtectionUnitSpec::new(&case.unit_domain, case.unit_key_fields.clone())
            .expect("valid spec");
        let bounds = ExactContributionBounds::new(
            case.min_minor_units.parse::<i128>().expect("min i128"),
            case.max_minor_units.parse::<i128>().expect("max i128"),
        )
        .expect("valid bounds");
        let preaggregation = if case.certified_preaggregation {
            PreaggregationMode::CertifiedPerUnitSum(
                PreaggregationCertificate::new(
                    format!("cert.{}", case.id),
                    "ken.preagg-verifier.synthetic/v1",
                    unit_spec.clone(),
                    &case.measure_name,
                    &case.cut_digest,
                )
                .expect("valid cert"),
            )
        } else {
            PreaggregationMode::OneRecordPerUnit
        };

        let records: Vec<ContributionRecord> = case
            .records
            .iter()
            .map(|r| ContributionRecord {
                grain_id: r.grain_id.clone(),
                mapping: UnitMapping::Resolved(
                    r.unit_key
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone().map(UnitKeyValue::String)))
                        .collect(),
                ),
                contribution_minor_units: r.contribution.parse::<i128>().expect("amount i128"),
                source_fanout: SourceFanout::None,
            })
            .collect();

        let request = CellResolutionRequest {
            cell_id: case.cell_id.clone(),
            cut_digest: case.cut_digest.clone(),
            measure_name: case.measure_name.clone(),
            time_basis: case.time_basis.clone(),
            unit_spec,
            min_distinct_units: case.min_distinct_units,
            bounds,
            preaggregation,
            limits: default_limits(),
            records,
        };
        resolve_cell_contributions(&request).expect("valid resolution request")
    }

    mod golden {
        use super::*;

        #[test]
        fn five_records_certified_as_one_person_count_as_one_unit_and_fail_five_unit_minimum() {
            // Oracle: Issue #108 acceptance (DC04) — 5 orders for 1 person = 1 unit < k=5 -> Deny.
            let cut = sample_cut();
            let records = vec![
                buyer_record("order.syn-01", "person.syn-alice", 10),
                buyer_record("order.syn-02", "person.syn-alice", 8),
                buyer_record("order.syn-03", "person.syn-alice", 7),
                buyer_record("order.syn-04", "person.syn-alice", 5),
                buyer_record("order.syn-05", "person.syn-alice", 4),
            ];
            let req = CellResolutionRequest {
                cell_id: "cell.dc04.one-person".to_owned(),
                cut_digest: cut.clone(),
                measure_name: "order_amount_cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 5,
                bounds: ExactContributionBounds::new(0, 50).expect("bounds"),
                preaggregation: certified_buyer_preagg(&cut, "order_amount_cents"),
                limits: default_limits(),
                records,
            };

            let outcome = resolve_cell_contributions(&req).expect("valid request");
            match outcome {
                UnitResolutionOutcome::Blocked {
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
                        reasons.contains(&UnitResolutionReason::InsufficientDistinctUnits {
                            observed_distinct_units: 1,
                            min_required_units: 5,
                        }),
                        "expected InsufficientDistinctUnits(1 < 5), got {reasons:?}"
                    );
                }
                UnitResolutionOutcome::Checked(_) => {
                    panic!("five orders for one person must NOT pass a five-unit minimum");
                }
            }
        }

        fn assert_checked_fixture(
            case: &FixtureCase,
            checked: &ken_bundle::publisher::CheckedCellContributions,
        ) {
            let raw_tuples: Vec<(String, Vec<String>, i128)> = case
                .records
                .iter()
                .map(|r| {
                    let tuple = case
                        .unit_key_fields
                        .iter()
                        .map(|f| r.unit_key[f].clone().expect("present"))
                        .collect();
                    (
                        r.grain_id.clone(),
                        tuple,
                        r.contribution.parse::<i128>().unwrap(),
                    )
                })
                .collect();
            let oracle = independent_group_oracle(&raw_tuples);
            assert_eq!(
                checked.distinct_unit_count(),
                oracle.len(),
                "distinct unit count mismatch for {}",
                case.id
            );
            if let Some(exp_units) = case.expected_distinct_units {
                assert_eq!(checked.distinct_unit_count(), exp_units, "{}", case.id);
            }
            let oracle_total: i128 = oracle.values().copied().sum();
            assert_eq!(
                checked.cell_total_minor_units(),
                oracle_total,
                "{}",
                case.id
            );
            if let Some(exp_total) = &case.expected_cell_total {
                assert_eq!(
                    checked.cell_total_minor_units(),
                    exp_total.parse::<i128>().unwrap(),
                    "{}",
                    case.id
                );
            }
            for (tuple, exp_sum) in &oracle {
                let key = ProtectedUnitKey::new(
                    &case.unit_domain,
                    tuple.iter().cloned().map(UnitKeyValue::String).collect(),
                )
                .expect("unit key");
                assert_eq!(
                    checked.contribution_of(&key),
                    Some(*exp_sum),
                    "per-unit sum mismatch in {}",
                    case.id
                );
            }
        }

        fn assert_blocked_fixture(
            case: &FixtureCase,
            outcome: UnitResolutionOutcome,
            expected_verdict: ReleaseVerdict,
        ) {
            let UnitResolutionOutcome::Blocked {
                verdict,
                reasons,
                public_status,
            } = outcome
            else {
                panic!(
                    "case {} expected {expected_verdict:?}, got {outcome:?}",
                    case.id
                );
            };
            assert_eq!(verdict, expected_verdict, "{}", case.id);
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

        #[test]
        fn fixture_cases_match_expected_outcomes_and_independent_grouped_oracle() {
            // Oracle: fixtures/publisher/dc04_unit_resolution_cases.json + independent grouping model.
            let cases = load_fixture_cases();
            assert_eq!(cases.len(), 7);

            for case in &cases {
                let outcome = run_fixture_case(case);
                match case.expected_outcome.as_str() {
                    "checked" => {
                        let UnitResolutionOutcome::Checked(checked) = outcome else {
                            panic!("case {} expected Checked, got {outcome:?}", case.id);
                        };
                        assert_checked_fixture(case, &checked);
                    }
                    "deny" => assert_blocked_fixture(case, outcome, ReleaseVerdict::Deny),
                    "review" => assert_blocked_fixture(case, outcome, ReleaseVerdict::Review),
                    other => panic!("unexpected expectedOutcome {other:?}"),
                }
            }
        }

        #[test]
        fn ordered_composite_unit_key_preserves_component_order_and_policy_builder_wires_u01() {
            // Oracle: Issue #81 ordered unit key + #106 ReleasePolicy restrictedAggregate rules.
            let policy_raw =
                include_str!("../../../fixtures/publisher/dc01_release_policy_v1.json");
            let policy = parse_release_policy_json(policy_raw).expect("parse dc01 policy");

            let spec = ProtectionUnitSpec::new(
                "domain.employee",
                vec!["dept_id".to_owned(), "employee_id".to_owned()],
            )
            .expect("composite spec");
            let make_rec = |grain: &str, dept: &str, emp: &str, amt: i128| ContributionRecord {
                grain_id: grain.to_owned(),
                mapping: UnitMapping::Resolved(BTreeMap::from([
                    (
                        "dept_id".to_owned(),
                        Some(UnitKeyValue::String(dept.to_owned())),
                    ),
                    (
                        "employee_id".to_owned(),
                        Some(UnitKeyValue::String(emp.to_owned())),
                    ),
                ])),
                contribution_minor_units: amt,
                source_fanout: SourceFanout::None,
            };

            // Swapped values ("x","y") vs ("y","x") are DISTINCT ordered keys.
            let records = vec![
                make_rec("row-1", "a", "b", 10),
                make_rec("row-2", "b", "a", 20),
                make_rec("row-3", "a", "c", 15),
                make_rec("row-4", "c", "a", 25),
                make_rec("row-5", "b", "c", 30),
            ];
            let req = CellResolutionRequest {
                cell_id: "cell.payroll.2026".to_owned(),
                cut_digest: sample_cut(),
                measure_name: "payroll_total".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: spec,
                min_distinct_units: policy.restricted_aggregate().unwrap().min_distinct_units(),
                bounds: ExactContributionBounds::from(
                    policy.restricted_aggregate().unwrap().contribution_bounds(),
                ),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: policy.analysis_limits(),
                records,
            };

            let UnitResolutionOutcome::Checked(checked) =
                resolve_cell_contributions(&req).expect("resolve")
            else {
                panic!("five distinct composite keys within [0, 50] must pass");
            };
            assert_eq!(checked.distinct_unit_count(), 5);
            assert_eq!(checked.cell_total_minor_units(), 100);
            assert_eq!(checked.min_distinct_units(), 5);

            // Also verify `from_policy` wires U01 cleanly for exact single-field `employee_id`.
            let single_spec =
                ProtectionUnitSpec::new("domain.employee", vec!["employee_id".to_owned()])
                    .expect("single spec");
            let single_records: Vec<ContributionRecord> = (1..=5)
                .map(|i| ContributionRecord {
                    grain_id: format!("emp-row-{i}"),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        "employee_id".to_owned(),
                        Some(UnitKeyValue::String(format!("emp-{i}"))),
                    )])),
                    contribution_minor_units: 10,
                    source_fanout: SourceFanout::None,
                })
                .collect();
            let single_req = CellResolutionRequest::from_policy(
                &policy,
                "cell.payroll.single",
                sample_cut(),
                "payroll_total",
                "EVENT_TIME",
                single_spec,
                PreaggregationMode::OneRecordPerUnit,
                single_records,
            )
            .expect("from_policy accepts exact single-field unitOfProtection");
            assert!(matches!(
                resolve_cell_contributions(&single_req).expect("resolve"),
                UnitResolutionOutcome::Checked(c) if c.distinct_unit_count() == 5
            ));

            let ab = ProtectedUnitKey::new(
                "domain.employee",
                vec![
                    UnitKeyValue::String("a".to_owned()),
                    UnitKeyValue::String("b".to_owned()),
                ],
            )
            .unwrap();
            let ba = ProtectedUnitKey::new(
                "domain.employee",
                vec![
                    UnitKeyValue::String("b".to_owned()),
                    UnitKeyValue::String("a".to_owned()),
                ],
            )
            .unwrap();
            assert_ne!(ab, ba);
            assert_eq!(checked.contribution_of(&ab), Some(10));
            assert_eq!(checked.contribution_of(&ba), Some(20));
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn missing_or_null_key_and_unresolved_mapping_yield_review() {
            // Oracle: Issue #108 acceptance — a missing key yields Review.
            let cut = sample_cut();

            // 1. Missing key field in record map
            let missing_field = CellResolutionRequest {
                cell_id: "cell.missing-field".to_owned(),
                cut_digest: cut.clone(),
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 3,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: default_limits(),
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u2", 20),
                    ContributionRecord {
                        grain_id: "g3".to_owned(),
                        mapping: UnitMapping::Resolved(BTreeMap::new()),
                        contribution_minor_units: 15,
                        source_fanout: SourceFanout::None,
                    },
                ],
            };
            let out1 = resolve_cell_contributions(&missing_field).unwrap();
            assert!(matches!(
                out1,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    public_status: PublicReleaseStatus::Blocked { code: RELEASE_BLOCKED_CODE },
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::MissingUnitKey { .. }))
            ));

            // 2. Explicit NULL key component
            let null_component = CellResolutionRequest {
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u2", 20),
                    ContributionRecord {
                        grain_id: "g3".to_owned(),
                        mapping: UnitMapping::Resolved(BTreeMap::from([(
                            "buyer_id".to_owned(),
                            None,
                        )])),
                        contribution_minor_units: 15,
                        source_fanout: SourceFanout::None,
                    },
                ],
                ..missing_field.clone()
            };
            let out2 = resolve_cell_contributions(&null_component).unwrap();
            assert!(matches!(
                out2,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::MissingUnitKey { .. }))
            ));

            // 3. Explicit Unresolved unit mapping
            let unresolved = CellResolutionRequest {
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u2", 20),
                    ContributionRecord {
                        grain_id: "g3".to_owned(),
                        mapping: UnitMapping::Unresolved {
                            detail: "no privacyUnit declared on source relation".to_owned(),
                        },
                        contribution_minor_units: 15,
                        source_fanout: SourceFanout::None,
                    },
                ],
                ..missing_field
            };
            let out3 = resolve_cell_contributions(&unresolved).unwrap();
            assert!(matches!(
                out3,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::UnresolvedUnitMapping { .. }))
            ));
        }

        #[test]
        fn out_of_range_and_duplicate_contributions_violate_rule_with_deny() {
            // Oracle: Issue #108 acceptance — out-of-range or duplicate contribution yields Deny.
            let cut = sample_cut();
            let base = CellResolutionRequest {
                cell_id: "cell.violations".to_owned(),
                cut_digest: cut,
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 3,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: default_limits(),
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u2", 20),
                    buyer_record("g3", "u3", 51),
                ],
            };
            let over = resolve_cell_contributions(&base).unwrap();
            assert!(matches!(
                over,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::ContributionOutOfRange { .. }))
            ));

            let under = resolve_cell_contributions(&CellResolutionRequest {
                records: vec![
                    buyer_record("g1", "u1", -1),
                    buyer_record("g2", "u2", 20),
                    buyer_record("g3", "u3", 30),
                ],
                ..base.clone()
            })
            .unwrap();
            assert!(matches!(
                under,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ..
                }
            ));

            let dup = resolve_cell_contributions(&CellResolutionRequest {
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u1", 10),
                    buyer_record("g3", "u2", 20),
                    buyer_record("g4", "u3", 30),
                ],
                ..base
            })
            .unwrap();
            assert!(matches!(
                dup,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::DuplicateUnitContribution { .. }))
            ));
        }

        #[test]
        fn known_fanout_and_stale_certificate_deny_and_prevail_over_review() {
            // Oracle: RFC 12 §2 & §4.2 — known prohibition (fan-out / stale cert) wins over Review.
            let cut = sample_cut();
            let base = CellResolutionRequest {
                cell_id: "cell.fanout-and-cert".to_owned(),
                cut_digest: cut,
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 3,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: default_limits(),
                records: vec![
                    ContributionRecord {
                        grain_id: "g1".to_owned(),
                        mapping: UnitMapping::Resolved(BTreeMap::from([(
                            "buyer_id".to_owned(),
                            Some(UnitKeyValue::String("u1".to_owned())),
                        )])),
                        contribution_minor_units: 10,
                        source_fanout: SourceFanout::KnownFanout {
                            detail: "1:N join on line_items inflated buyer rows".to_owned(),
                        },
                    },
                    buyer_record("g2", "u2", 20),
                    ContributionRecord {
                        grain_id: "g3".to_owned(),
                        mapping: UnitMapping::Resolved(BTreeMap::new()),
                        contribution_minor_units: 15,
                        source_fanout: SourceFanout::None,
                    },
                ],
            };
            match resolve_cell_contributions(&base).unwrap() {
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => {
                    assert_eq!(
                        verdict,
                        ReleaseVerdict::Deny,
                        "known prohibition (fan-out) must prevail over uncertainty (missing key)"
                    );
                    assert!(
                        reasons
                            .iter()
                            .any(|r| matches!(r, UnitResolutionReason::KnownFanout { .. }))
                    );
                    assert!(
                        reasons
                            .iter()
                            .any(|r| matches!(r, UnitResolutionReason::MissingUnitKey { .. }))
                    );
                }
                UnitResolutionOutcome::Checked(_) => panic!("must block"),
            }

            let bad_cert_req = CellResolutionRequest {
                preaggregation: PreaggregationMode::CertifiedPerUnitSum(
                    PreaggregationCertificate::new(
                        "cert.stale",
                        "ken.verifier/v1",
                        buyer_unit_spec(),
                        "amount",
                        "f".repeat(64),
                    )
                    .unwrap(),
                ),
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u1", 5),
                    buyer_record("g3", "u2", 20),
                    buyer_record("g4", "u3", 30),
                ],
                ..base
            };
            let bad_cert = resolve_cell_contributions(&bad_cert_req).unwrap();
            assert!(matches!(
                bad_cert,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::InvalidPreaggregationCertificate { .. }))
            ));
        }

        #[test]
        fn invalid_bounds_threshold_and_budget_limits_fail_closed() {
            // Oracle: RFC 12 §4.1 & §4.4 — require l < u, k >= 2, and bounded work/units without truncation.
            assert!(matches!(
                ExactContributionBounds::new(10, 10),
                Err(UnitResolutionError::InvalidBounds { .. })
            ));
            assert!(matches!(
                ExactContributionBounds::new(20, 10),
                Err(UnitResolutionError::InvalidBounds { .. })
            ));
            assert!(matches!(
                ProtectionUnitSpec::new("domain.x", vec![]),
                Err(UnitResolutionError::InvalidUnitSpec { .. })
            ));
            assert!(matches!(
                ProtectionUnitSpec::new("domain.x", vec!["a".to_owned(), "a".to_owned()]),
                Err(UnitResolutionError::InvalidUnitSpec { .. })
            ));

            let cut = sample_cut();
            let low_k = CellResolutionRequest {
                cell_id: "cell.k1".to_owned(),
                cut_digest: cut.clone(),
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 1,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: default_limits(),
                records: vec![buyer_record("g1", "u1", 10), buyer_record("g2", "u2", 20)],
            };
            assert!(matches!(
                resolve_cell_contributions(&low_k),
                Err(UnitResolutionError::InvalidThreshold { .. })
            ));

            // Exceeding max_units yields Review (never truncates!)
            let capped_units = CellResolutionRequest {
                min_distinct_units: 2,
                limits: AnalysisLimits {
                    max_units: 2,
                    ..default_limits()
                },
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u2", 20),
                    buyer_record("g3", "u3", 30),
                ],
                ..low_k.clone()
            };
            assert!(matches!(
                resolve_cell_contributions(&capped_units).unwrap(),
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::WorkBudgetExceeded { .. }))
            ));

            // Exact i128 overflow yields Review (never panics or wraps!) — both per-unit and cell total.
            let overflow_req = CellResolutionRequest {
                min_distinct_units: 2,
                bounds: ExactContributionBounds::new(0, i128::MAX).unwrap(),
                preaggregation: certified_buyer_preagg(&cut, "amount"),
                records: vec![
                    buyer_record("g1", "u1", i128::MAX - 5),
                    buyer_record("g2", "u1", 10),
                    buyer_record("g3", "u2", 10),
                ],
                ..low_k.clone()
            };
            assert!(matches!(
                resolve_cell_contributions(&overflow_req).unwrap(),
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    UnitResolutionReason::ArithmeticOverflow { context: "per_unit_sum" }
                ))
            ));

            let cell_total_overflow = CellResolutionRequest {
                min_distinct_units: 2,
                bounds: ExactContributionBounds::new(0, i128::MAX).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                records: vec![
                    buyer_record("g1", "u1", i128::MAX - 1),
                    buyer_record("g2", "u2", i128::MAX - 1),
                ],
                ..low_k
            };
            assert!(matches!(
                resolve_cell_contributions(&cell_total_overflow).unwrap(),
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    UnitResolutionReason::ArithmeticOverflow { context: "cell_total" }
                ))
            ));
        }

        #[test]
        fn shuffled_repeated_buyers_negative_bounds_and_big_ints_match_independent_oracle() {
            // Oracle: Issue #108 Test plan (Fuzz & stress) — shuffle repeated buyers, test negative bounds
            // and integers above MAX_SAFE_INT (2^53 - 1 = 9_007_199_254_740_991).
            // Replay seed: 0xDC04_0003_2026_1229_u64.
            const SEED: u64 = 0xDC04_0003_2026_1229;
            let mut rng = SEED;
            let next_u64 = |state: &mut u64| -> u64 {
                let mut x = *state;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *state = x;
                x
            };

            let big_base = i128::from(MAX_SAFE_INT) + 10_000;
            let configs: [(i128, i128, i128); 3] = [
                (-100, -10, -20),
                (big_base, big_base + 500, big_base + 10),
                (-(big_base + 500), -big_base, -(big_base + 100)),
            ];

            let cut = sample_cut();
            for (cfg_idx, (lo, hi, base_amt)) in configs.iter().enumerate() {
                let mut base_records = Vec::new();
                let mut oracle_tuples = Vec::new();
                let mut grain_seq = 0usize;

                // 6 distinct synthetic buyers, each with 1..=4 distinct orders summing into [lo, hi]
                for buyer_idx in 0..6u32 {
                    let buyer_id = format!("buyer.syn-{cfg_idx}-{buyer_idx:02}");
                    let parts = usize::try_from((next_u64(&mut rng) % 4) + 1).unwrap();
                    let target_total = *base_amt + i128::from(buyer_idx);
                    assert!(target_total >= *lo && target_total <= *hi);

                    let mut remaining = target_total;
                    for p in 0..parts {
                        grain_seq += 1;
                        let part_val = if p + 1 == parts {
                            remaining
                        } else {
                            let piece = target_total / i128::try_from(parts).unwrap();
                            remaining -= piece;
                            piece
                        };
                        let grain_id = format!("order.syn-{cfg_idx}-{grain_seq:04}");
                        base_records.push(buyer_record(&grain_id, &buyer_id, part_val));
                        oracle_tuples.push((grain_id, vec![buyer_id.clone()], part_val));
                    }
                }

                let oracle = independent_group_oracle(&oracle_tuples);
                let oracle_total: i128 = oracle.values().copied().sum();

                let mut expected_digest: Option<String> = None;
                for shuffle_idx in 0..16u32 {
                    let mut shuffled = base_records.clone();
                    // Fisher-Yates shuffle
                    for i in (1..shuffled.len()).rev() {
                        let bound = u64::try_from(i + 1).unwrap();
                        let j = usize::try_from(next_u64(&mut rng) % bound).unwrap();
                        shuffled.swap(i, j);
                    }

                    let req = CellResolutionRequest {
                        cell_id: format!("cell.stress.{cfg_idx}"),
                        cut_digest: cut.clone(),
                        measure_name: "exact_minor_units".to_owned(),
                        time_basis: "EVENT_TIME".to_owned(),
                        unit_spec: buyer_unit_spec(),
                        min_distinct_units: 5,
                        bounds: ExactContributionBounds::new(*lo, *hi).unwrap(),
                        preaggregation: certified_buyer_preagg(&cut, "exact_minor_units"),
                        limits: default_limits(),
                        records: shuffled,
                    };

                    let UnitResolutionOutcome::Checked(checked) = resolve_cell_contributions(&req)
                        .unwrap_or_else(|err| {
                            panic!("seed={SEED:#x} cfg={cfg_idx} shuffle={shuffle_idx} err: {err}")
                        })
                    else {
                        panic!(
                            "seed={SEED:#x} cfg={cfg_idx} shuffle={shuffle_idx} unexpectedly blocked"
                        );
                    };

                    assert_eq!(checked.distinct_unit_count(), 6);
                    assert_eq!(checked.cell_total_minor_units(), oracle_total);
                    for (tuple, exp_sum) in &oracle {
                        let key = ProtectedUnitKey::new(
                            "domain.buyer.synthetic",
                            vec![UnitKeyValue::String(tuple[0].clone())],
                        )
                        .unwrap();
                        assert_eq!(checked.contribution_of(&key), Some(*exp_sum));
                    }

                    if let Some(prev) = &expected_digest {
                        assert_eq!(
                            checked.map_digest(),
                            prev.as_str(),
                            "shuffle order must not change canonical contribution map digest"
                        );
                    } else {
                        expected_digest = Some(checked.map_digest().to_owned());
                    }
                }
            }
        }

        #[test]
        fn bs5_duplicate_grain_across_different_or_same_units_denies_without_inflating_counts() {
            // Regression (BS-5): Repeated `grain_id` across different units OR same unit must
            // trigger `Deny(DuplicateGrainFanout)` and never inflate distinct unit count or
            // double-count contributions in either `OneRecordPerUnit` or `CertifiedPerUnitSum`.
            let cut = sample_cut();

            // 1. OneRecordPerUnit: repeated grain_id mapped to DIFFERENT units (u1, u2) with k=2.
            let one_rec_cross_unit = CellResolutionRequest {
                cell_id: "cell.bs5.one_rec.cross_unit".to_owned(),
                cut_digest: cut.clone(),
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 2,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: default_limits(),
                records: vec![buyer_record("g1", "u1", 10), buyer_record("g1", "u2", 10)],
            };
            match resolve_cell_contributions(&one_rec_cross_unit).unwrap() {
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            UnitResolutionReason::DuplicateGrainFanout { .. }
                        )),
                        "expected DuplicateGrainFanout, got {reasons:?}"
                    );
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            UnitResolutionReason::InsufficientDistinctUnits {
                                observed_distinct_units: 1,
                                min_required_units: 2,
                            }
                        )),
                        "duplicate grain must not inflate distinct_unit_count: {reasons:?}"
                    );
                }
                UnitResolutionOutcome::Checked(c) => {
                    panic!("duplicate grain across units must never pass OneRecordPerUnit: {c:?}")
                }
            }

            // 2. CertifiedPerUnitSum: repeated grain_id mapped to DIFFERENT units (u1, u2) with k=2.
            let cert_cross_unit = CellResolutionRequest {
                cell_id: "cell.bs5.certified.cross_unit".to_owned(),
                preaggregation: certified_buyer_preagg(&cut, "amount"),
                ..one_rec_cross_unit.clone()
            };
            match resolve_cell_contributions(&cert_cross_unit).unwrap() {
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            UnitResolutionReason::DuplicateGrainFanout { .. }
                        )),
                        "expected DuplicateGrainFanout in CertifiedPerUnitSum, got {reasons:?}"
                    );
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            UnitResolutionReason::InsufficientDistinctUnits {
                                observed_distinct_units: 1,
                                min_required_units: 2,
                            }
                        )),
                        "duplicate grain must not inflate distinct_unit_count in CertifiedPerUnitSum: {reasons:?}"
                    );
                }
                UnitResolutionOutcome::Checked(c) => {
                    panic!(
                        "duplicate grain across units must never pass CertifiedPerUnitSum: {c:?}"
                    )
                }
            }

            // 3. OneRecordPerUnit: repeated grain_id mapped to the SAME unit must emit DuplicateGrainFanout.
            let one_rec_same_unit = CellResolutionRequest {
                cell_id: "cell.bs5.one_rec.same_unit".to_owned(),
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u2", 20),
                ],
                ..one_rec_cross_unit
            };
            assert!(matches!(
                resolve_cell_contributions(&one_rec_same_unit).unwrap(),
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons
                    .iter()
                    .any(|r| matches!(r, UnitResolutionReason::DuplicateGrainFanout { .. }))
            ));
        }

        fn assert_blind4_budget_early_stop(base: &CellResolutionRequest, cut: &str) {
            match resolve_cell_contributions(base).unwrap() {
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(reasons.iter().any(|r| matches!(
                        r,
                        UnitResolutionReason::DuplicateUnitContribution { duplicate_count: 1 }
                    )));
                    assert!(
                        reasons
                            .iter()
                            .any(|r| matches!(r, UnitResolutionReason::WorkBudgetExceeded { .. }))
                    );
                }
                UnitResolutionOutcome::Checked(_) => panic!("must block"),
            }

            let grain_dup_then_budget = CellResolutionRequest {
                cell_id: "cell.blind4.grain_dup_then_max_units".to_owned(),
                preaggregation: certified_buyer_preagg(cut, "amount"),
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g1", "u2", 10),
                    buyer_record("g2", "u2", 20),
                    buyer_record("g3", "u3", 30),
                ],
                ..base.clone()
            };
            match resolve_cell_contributions(&grain_dup_then_budget).unwrap() {
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(reasons.iter().any(|r| matches!(
                        r,
                        UnitResolutionReason::DuplicateGrainFanout { duplicate_count: 1 }
                    )));
                }
                UnitResolutionOutcome::Checked(_) => panic!("must block"),
            }
        }

        #[test]
        fn blind4_budget_early_stop_and_unresolved_duplicate_grains_preserve_deny_precedence() {
            // Regression (BLIND-4):
            // (A) Hitting `max_units` after observing duplicate unit/grain must still flush
            //     `DuplicateUnitContribution` / `DuplicateGrainFanout` and return `Deny`.
            // (B) Duplicate `grain_id` involving `Unresolved` mappings must still trigger
            //     `Deny(DuplicateGrainFanout)` and never inflate `unresolved_count`.
            let cut = sample_cut();
            let dup_then_budget = CellResolutionRequest {
                cell_id: "cell.blind4.dup_then_max_units".to_owned(),
                cut_digest: cut.clone(),
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 2,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: AnalysisLimits {
                    max_units: 2,
                    ..default_limits()
                },
                records: vec![
                    buyer_record("g1", "u1", 10),
                    buyer_record("g2", "u1", 10),
                    buyer_record("g3", "u2", 20),
                    buyer_record("g4", "u3", 30),
                ],
            };
            assert_blind4_budget_early_stop(&dup_then_budget, &cut);

            let unresolved_dup = |grain: &str| ContributionRecord {
                grain_id: grain.to_owned(),
                mapping: UnitMapping::Unresolved {
                    detail: "missing upstream mapping".to_owned(),
                },
                contribution_minor_units: 10,
                source_fanout: SourceFanout::None,
            };
            let resolved_then_unresolved_dup = CellResolutionRequest {
                cell_id: "cell.blind4.resolved_then_unresolved_dup".to_owned(),
                limits: default_limits(),
                records: vec![buyer_record("g1", "u1", 10), unresolved_dup("g1")],
                ..dup_then_budget.clone()
            };
            match resolve_cell_contributions(&resolved_then_unresolved_dup).unwrap() {
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            UnitResolutionReason::DuplicateGrainFanout { .. }
                        ))
                    );
                    assert!(reasons.iter().any(|r| matches!(
                        r,
                        UnitResolutionReason::InsufficientDistinctUnits {
                            observed_distinct_units: 1,
                            min_required_units: 2,
                        }
                    )));
                }
                UnitResolutionOutcome::Checked(_) => panic!("must block"),
            }

            let two_unresolved_same_grain = CellResolutionRequest {
                cell_id: "cell.blind4.two_unresolved_same_grain".to_owned(),
                limits: default_limits(),
                records: vec![unresolved_dup("g1"), unresolved_dup("g1")],
                ..dup_then_budget
            };
            assert!(matches!(
                resolve_cell_contributions(&two_unresolved_same_grain).unwrap(),
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ref reasons,
                    ..
                } if reasons
                    .iter()
                    .any(|r| matches!(r, UnitResolutionReason::DuplicateGrainFanout { .. }))
            ));
        }

        #[test]
        fn cr09_policy_unit_binding_rejects_extra_key_fields_under_single_field_policy() {
            // Regression (CR-09): With policy `unitOfProtection = "employee_id"`,
            // `from_policy` must reject `["employee_id", "order_id"]` which would split
            // one employee's 5 orders into 5 distinct units.
            let policy_raw =
                include_str!("../../../fixtures/publisher/dc01_release_policy_v1.json");
            let policy = parse_release_policy_json(policy_raw).expect("parse dc01 policy");
            let extra_key_spec = ProtectionUnitSpec::new(
                "domain.employee",
                vec!["employee_id".to_owned(), "order_id".to_owned()],
            )
            .expect("syntactically valid spec");
            let res = CellResolutionRequest::from_policy(
                &policy,
                "cell.cr09",
                sample_cut(),
                "payroll_total",
                "EVENT_TIME",
                extra_key_spec,
                PreaggregationMode::OneRecordPerUnit,
                Vec::new(),
            );
            assert!(
                matches!(
                    res,
                    Err(UnitResolutionError::RestrictedAggregateNotConfigured { .. })
                ),
                "from_policy must reject unapproved extra key fields: {res:?}"
            );

            // And verify `from_policy_and_catalog` binds the complete `(domain, ordered key)` tuple
            // to the catalog's `privacyUnit` (accepting exact match, rejecting altered tuple).
            let pair = load_checked_catalog_pair_json(
                include_str!("../../../fixtures/publisher/dc03_catalog_base_v2.json"),
                include_str!("../../../fixtures/publisher/dc03_evidence_companion_v1.json"),
            )
            .expect("valid catalog pair");
            let mut cat_spec = policy.to_spec();
            cat_spec.catalog_pair =
                CatalogPairBinding::new(pair.base_digest(), pair.companion_digest()).unwrap();
            for grant in &mut cat_spec.grants {
                grant.catalog_pair = cat_spec.catalog_pair.clone();
            }
            cat_spec.unit_of_protection = Some("clinic.record/v1".to_owned());
            cat_spec.identity_domains = BTreeSet::from(["clinic.record/v1".to_owned()]);
            let cat_policy = ReleasePolicy::from_spec(cat_spec).expect("valid policy");
            let exact_spec =
                ProtectionUnitSpec::from_catalog_relation(&pair, "ClinicRoster").unwrap();
            assert!(
                CellResolutionRequest::from_policy_and_catalog(
                    &cat_policy,
                    &pair,
                    "ClinicRoster",
                    "cell.cr09.cat.ok",
                    sample_cut(),
                    "visit_count",
                    "EVENT_TIME",
                    exact_spec,
                    PreaggregationMode::OneRecordPerUnit,
                    Vec::new(),
                )
                .is_ok()
            );
            let tampered_spec = ProtectionUnitSpec::new(
                "clinic.record/v1",
                vec!["record_id".to_owned(), "extra_key".to_owned()],
            )
            .unwrap();
            assert!(matches!(
                CellResolutionRequest::from_policy_and_catalog(
                    &cat_policy,
                    &pair,
                    "ClinicRoster",
                    "cell.cr09.cat.bad",
                    sample_cut(),
                    "visit_count",
                    "EVENT_TIME",
                    tampered_spec,
                    PreaggregationMode::OneRecordPerUnit,
                    Vec::new(),
                ),
                Err(UnitResolutionError::RestrictedAggregateNotConfigured { .. })
            ));
        }

        #[test]
        fn cr10_max_bytes_budget_enforced_before_copying_record_data() {
            // Regression (CR-10): Two valid records with 4,096-byte string keys must yield
            // `Blocked { verdict: Review, reasons: [WorkBudgetExceeded { limit: "maxBytes", .. }] }`
            // when `max_bytes = 1024`.
            let req = CellResolutionRequest {
                cell_id: "cell.cr10.bytes".to_owned(),
                cut_digest: sample_cut(),
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 2,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: AnalysisLimits {
                    max_units: 2,
                    max_cells: 8,
                    max_bytes: 1024,
                    max_work_steps: 2,
                },
                records: vec![
                    buyer_record("g1", &"a".repeat(4096), 10),
                    buyer_record("g2", &"b".repeat(4096), 20),
                ],
            };
            assert!(matches!(
                resolve_cell_contributions(&req).unwrap(),
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    UnitResolutionReason::WorkBudgetExceeded { limit: "maxBytes", .. }
                ))
            ));
        }

        #[test]
        fn cr11_incomplete_certified_sum_with_unresolved_record_yields_review_not_deny() {
            // Regression (CR-11): Under CertifiedPerUnitSum with bounds [0, 50], k=2,
            // u1:+60, u2:+10, and an unresolved record contributing -20, u1's sum is incomplete
            // (could become 40), so verdict must be Review (not unsupported Deny(ContributionOutOfRange)).
            let cut = sample_cut();
            let req = CellResolutionRequest {
                cell_id: "cell.cr11.incomplete_sum".to_owned(),
                cut_digest: cut.clone(),
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: buyer_unit_spec(),
                min_distinct_units: 2,
                bounds: ExactContributionBounds::new(0, 50).unwrap(),
                preaggregation: certified_buyer_preagg(&cut, "amount"),
                limits: default_limits(),
                records: vec![
                    buyer_record("g1", "u1", 60),
                    buyer_record("g2", "u2", 10),
                    ContributionRecord {
                        grain_id: "g3".to_owned(),
                        mapping: UnitMapping::Unresolved {
                            detail: "missing unit mapping".to_owned(),
                        },
                        contribution_minor_units: -20,
                        source_fanout: SourceFanout::None,
                    },
                ],
            };
            match resolve_cell_contributions(&req).unwrap() {
                UnitResolutionOutcome::Blocked {
                    verdict, reasons, ..
                } => {
                    assert_eq!(
                        verdict,
                        ReleaseVerdict::Review,
                        "incomplete certified sum must Review, not emit unsupported ContributionOutOfRange: {reasons:?}"
                    );
                    assert!(
                        !reasons.iter().any(|r| matches!(
                            r,
                            UnitResolutionReason::ContributionOutOfRange { .. }
                        ))
                    );
                }
                UnitResolutionOutcome::Checked(_) => panic!("must block"),
            }
        }

        #[test]
        fn f7_deserialized_invalid_protection_unit_spec_rejected_with_duplicate_keys_or_empty_domain()
         {
            // Regression (F-7): Deserializing `ProtectionUnitSpec` must route through
            // `ProtectionUnitSpec::new` validation so invalid specs cannot bypass invariants.
            let invalid_cases = [
                (
                    "duplicate_keys",
                    r#"{"domain":"domain.buyer","keyFields":["buyer_id","buyer_id"]}"#,
                ),
                ("empty_domain", r#"{"domain":"","keyFields":["buyer_id"]}"#),
                (
                    "whitespace_domain",
                    r#"{"domain":"   ","keyFields":["buyer_id"]}"#,
                ),
                (
                    "nul_in_domain",
                    r#"{"domain":"domain\u0000buyer","keyFields":["buyer_id"]}"#,
                ),
                (
                    "empty_key_fields",
                    r#"{"domain":"domain.buyer","keyFields":[]}"#,
                ),
                (
                    "empty_key_component",
                    r#"{"domain":"domain.buyer","keyFields":["buyer_id","  "]}"#,
                ),
                (
                    "nul_in_key_component",
                    r#"{"domain":"domain.buyer","keyFields":["buyer\u0000id"]}"#,
                ),
                (
                    "unknown_field",
                    r#"{"domain":"domain.buyer","keyFields":["buyer_id"],"extra":true}"#,
                ),
            ];
            for (label, raw) in invalid_cases {
                let parsed: Result<ProtectionUnitSpec, _> = serde_json::from_str(raw);
                assert!(
                    parsed.is_err(),
                    "invalid ProtectionUnitSpec ({label}) must fail deserialization: {parsed:?}"
                );
            }

            let valid_raw = r#"{"domain":"domain.buyer","keyFields":["dept_id","buyer_id"]}"#;
            let parsed: ProtectionUnitSpec =
                serde_json::from_str(valid_raw).expect("valid ProtectionUnitSpec deserializes");
            assert_eq!(parsed.domain(), "domain.buyer");
            assert_eq!(parsed.key_fields(), &["dept_id", "buyer_id"]);
            let round_trip = serde_json::to_string(&parsed).expect("serializes cleanly");
            assert_eq!(round_trip, valid_raw);
        }
    }
}
