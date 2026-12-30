//! Contract tests for `U05` — publisher overlap index, prior release history query,
//! and versioned protected snapshot descriptor (`RFC 12` §5, `DC06`).
//!
//! Structured into `ken_u05_contract::golden` and `ken_u05_contract::boundary` so
//! `cargo test --test ken_u05_contract`, `cargo test ken_u05_contract::golden`, and
//! `cargo test ken_u05_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_u05_contract {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::fs;
    use std::path::PathBuf;

    use ken_bundle::publisher::{
        AnalysisLimits, AudienceRecord, DOMAIN_HEAD_DOMAIN, DomainWatermark, ExposureKind,
        ExternalImportApproval, ExternalImportScope, HistoryAvailability, HistoryError,
        HistoryQueryRequest, HistoryResolutionOutcome, HistoryResolutionReason,
        HistoryWatermarkCheck, LedgerPartition, OverlapEdge, OverlapIndex, OverlapIndexSpec,
        OverlapResolution, PartitionRestoreState, PriorExposureRecord, PriorReleaseSummary,
        ProtectedHistoryLedger, PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseMode,
        ReleaseVerdict, SeparationEvidence, SnapshotFreshness, SourceFieldRef, StableReference,
        StableReferenceKind, StalenessReason, WitnessAvailability, parse_release_policy_json,
        resolve_history_snapshot,
    };
    use ken_canon::domain_digest_hex;
    use serde::Deserialize;
    use serde_json::json;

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
            max_cells: 1_024,
            max_bytes: 16_777_216,
            max_work_steps: 100_000,
        }
    }

    fn verified(id: &str) -> SeparationEvidence {
        SeparationEvidence::VerifiedDisjoint {
            attestation_id: format!("att.{id}"),
            attested_by: "ken.policy-owner.synthetic/v1".to_owned(),
        }
    }

    fn make_audience(
        id: &str,
        aliases: &[&str],
        domains: &[&str],
        collusion_groups: &[&str],
        separation: SeparationEvidence,
    ) -> AudienceRecord {
        AudienceRecord {
            audience_id: id.to_owned(),
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
            composition_domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            collusion_groups: collusion_groups.iter().map(|s| (*s).to_owned()).collect(),
            policy_namespaces: BTreeSet::from([format!("ns.{id}")]),
            separation,
        }
    }

    struct ExposureSpec<'a> {
        id: &'a str,
        domain: &'a str,
        sequence: u64,
        audience: &'a str,
        policy_id: &'a str,
        policy_revision: u64,
        mode: ReleaseMode,
        kind: ExposureKind,
    }

    fn build_exposure(spec: ExposureSpec<'_>) -> PriorExposureRecord {
        let witness = match &spec.kind {
            ExposureKind::RestrictedAggregate { .. } => WitnessAvailability::Present {
                witness_digest: format!("{:064x}", spec.sequence),
            },
            _ => WitnessAvailability::NotRequired,
        };
        PriorExposureRecord {
            exposure_id: spec.id.to_owned(),
            domain_id: spec.domain.to_owned(),
            sequence: spec.sequence,
            decision_id: format!("dec.{}", spec.id),
            audience_id: spec.audience.to_owned(),
            policy_id: spec.policy_id.to_owned(),
            policy_revision: spec.policy_revision,
            mode: spec.mode,
            kind: spec.kind,
            artifact_name: format!("{}.html", spec.id),
            byte_digest: format!("{:064x}", spec.sequence + 100),
            witness,
            release_summary: None,
        }
    }

    fn restricted_exposure(
        id: &str,
        domain: &str,
        sequence: u64,
        audience: &str,
    ) -> PriorExposureRecord {
        build_exposure(ExposureSpec {
            id,
            domain,
            sequence,
            audience,
            policy_id: "pol.synthetic",
            policy_revision: 1,
            mode: ReleaseMode::RestrictedAggregate,
            kind: ExposureKind::RestrictedAggregate {
                membership_witness_id: format!("wit.{id}"),
            },
        })
    }

    fn public_exposure(
        id: &str,
        domain: &str,
        sequence: u64,
        audience: &str,
    ) -> PriorExposureRecord {
        build_exposure(ExposureSpec {
            id,
            domain,
            sequence,
            audience,
            policy_id: "pol.synthetic",
            policy_revision: 1,
            mode: ReleaseMode::PublicMaterial,
            kind: ExposureKind::PublicDisclosure,
        })
    }

    fn query_for(target: &str, domain: &str) -> HistoryQueryRequest {
        HistoryQueryRequest {
            target_audience: target.to_owned(),
            policy_id: "pol.synthetic".to_owned(),
            policy_revision: 2,
            candidate_composition_domain: domain.to_owned(),
            candidate_artifact_name: "candidate-new.html".to_owned(),
            limits: default_limits(),
            watermark_check: HistoryWatermarkCheck::LedgerOnly,
        }
    }

    fn reason_kind(reason: &HistoryResolutionReason) -> &'static str {
        match reason {
            HistoryResolutionReason::UnknownAudience { .. } => "unknown_audience",
            HistoryResolutionReason::InsufficientSeparationEvidence { .. } => {
                "insufficient_separation_evidence"
            }
            HistoryResolutionReason::AmbiguousAudienceOverlap { .. } => {
                "ambiguous_audience_overlap"
            }
            HistoryResolutionReason::AmbiguousOverlapEdge { .. } => "ambiguous_overlap_edge",
            HistoryResolutionReason::UnindexedExposureAudience { .. } => {
                "unindexed_exposure_audience"
            }
            HistoryResolutionReason::MissingLedgerPartition { .. } => "missing_ledger_partition",
            HistoryResolutionReason::IncompleteRestore { .. } => "incomplete_restore",
            HistoryResolutionReason::HistoryUnavailable { .. } => "history_unavailable",
            HistoryResolutionReason::UnexplainedHistoryDrop { .. } => "unexplained_history_drop",
            HistoryResolutionReason::WatermarkHistoryDivergence { .. } => {
                "watermark_history_divergence"
            }
            HistoryResolutionReason::ExposureSequenceGap { .. } => "exposure_sequence_gap",
            HistoryResolutionReason::CorruptedDomainHead { .. } => "corrupted_domain_head",
            HistoryResolutionReason::MissingExposureWitness { .. } => "missing_exposure_witness",
            HistoryResolutionReason::UnverifiedExternalImport { .. } => {
                "unverified_external_import"
            }
            HistoryResolutionReason::OverlapGenerationRegression { .. } => {
                "overlap_generation_regression"
            }
            HistoryResolutionReason::AnalysisBudgetExhausted { .. } => "analysis_budget_exhausted",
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
        overlap_generation: u64,
        public_domains: BTreeSet<String>,
        audiences: Vec<AudienceRecord>,
        edges: Vec<OverlapEdge>,
        partitions: Vec<FixturePartition>,
        query: FixtureQuery,
        expected_outcome: String,
        expected_reason_kind: Option<String>,
        expected_resolved_audiences: Option<BTreeSet<String>>,
        expected_exposure_ids: Option<BTreeSet<String>>,
        expected_excluded_exposure_ids: Option<BTreeSet<String>>,
        expected_applicable_domains: Option<BTreeSet<String>>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixturePartition {
        domain_id: String,
        restore_state: PartitionRestoreState,
        exposures: Vec<FixtureExposure>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureExposure {
        exposure_id: String,
        sequence: u64,
        decision_id: String,
        audience_id: String,
        policy_id: String,
        policy_revision: u64,
        mode: ReleaseMode,
        kind: ExposureKind,
        artifact_name: String,
        byte_digest: String,
        witness: WitnessAvailability,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureQuery {
        target_audience: String,
        policy_id: String,
        policy_revision: u64,
        candidate_composition_domain: String,
        candidate_artifact_name: String,
    }

    fn load_fixture_cases() -> Vec<FixtureCase> {
        let path = repo_root().join("fixtures/publisher/dc06_overlap_history_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc06 fixture");
        let parsed: FixtureFile = serde_json::from_str(&raw).expect("parse dc06 fixture");
        parsed.cases
    }

    fn build_from_fixture(
        case: &FixtureCase,
    ) -> (OverlapIndex, ProtectedHistoryLedger, HistoryQueryRequest) {
        let index = OverlapIndex::from_spec(OverlapIndexSpec {
            generation: case.overlap_generation,
            public_domains: case.public_domains.clone(),
            audiences: case.audiences.clone(),
            edges: case.edges.clone(),
        })
        .expect("valid fixture overlap index");

        let mut ledger = ProtectedHistoryLedger::new();
        for fp in &case.partitions {
            let mut partition =
                LedgerPartition::empty(&fp.domain_id).expect("valid empty partition");
            for fe in &fp.exposures {
                let record = PriorExposureRecord {
                    exposure_id: fe.exposure_id.clone(),
                    domain_id: fp.domain_id.clone(),
                    sequence: fe.sequence,
                    decision_id: fe.decision_id.clone(),
                    audience_id: fe.audience_id.clone(),
                    policy_id: fe.policy_id.clone(),
                    policy_revision: fe.policy_revision,
                    mode: fe.mode,
                    kind: fe.kind.clone(),
                    artifact_name: fe.artifact_name.clone(),
                    byte_digest: fe.byte_digest.clone(),
                    witness: fe.witness.clone(),
                    release_summary: None,
                };
                partition.append(record).expect("append fixture exposure");
            }
            if fp.restore_state != PartitionRestoreState::Complete {
                partition.set_restore_state(fp.restore_state.clone());
            }
            ledger
                .insert_partition(partition)
                .expect("insert partition");
        }

        let req = HistoryQueryRequest {
            target_audience: case.query.target_audience.clone(),
            policy_id: case.query.policy_id.clone(),
            policy_revision: case.query.policy_revision,
            candidate_composition_domain: case.query.candidate_composition_domain.clone(),
            candidate_artifact_name: case.query.candidate_artifact_name.clone(),
            limits: default_limits(),
            watermark_check: HistoryWatermarkCheck::LedgerOnly,
        };
        (index, ledger, req)
    }

    fn build_oracle_adjacencies(
        public_domains: &BTreeSet<String>,
        audiences: &[AudienceRecord],
        edges: &[OverlapEdge],
    ) -> (
        BTreeMap<String, BTreeSet<String>>,
        BTreeMap<String, BTreeSet<String>>,
    ) {
        let mut symmetric: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for rec in audiences {
            symmetric.entry(rec.audience_id.clone()).or_default();
            for alias in &rec.aliases {
                symmetric
                    .entry(rec.audience_id.clone())
                    .or_default()
                    .insert(alias.clone());
                symmetric
                    .entry(alias.clone())
                    .or_default()
                    .insert(rec.audience_id.clone());
            }
        }
        for a in audiences {
            let a_priv: BTreeSet<&String> = a
                .composition_domains
                .iter()
                .filter(|d| !public_domains.contains(*d))
                .collect();
            for b in audiences {
                if a.audience_id == b.audience_id {
                    continue;
                }
                let shared_collusion = !a.collusion_groups.is_disjoint(&b.collusion_groups);
                let shared_domain = b
                    .composition_domains
                    .iter()
                    .any(|d| !public_domains.contains(d) && a_priv.contains(d));
                if shared_collusion || shared_domain {
                    symmetric
                        .entry(a.audience_id.clone())
                        .or_default()
                        .insert(b.audience_id.clone());
                    symmetric
                        .entry(b.audience_id.clone())
                        .or_default()
                        .insert(a.audience_id.clone());
                }
            }
        }
        let mut forward_adj = symmetric.clone();
        let mut backward_adj = symmetric;
        for edge in edges {
            match edge {
                OverlapEdge::Alias {
                    from_audience,
                    to_audience,
                } => {
                    for adj in [&mut forward_adj, &mut backward_adj] {
                        adj.entry(from_audience.clone())
                            .or_default()
                            .insert(to_audience.clone());
                        adj.entry(to_audience.clone())
                            .or_default()
                            .insert(from_audience.clone());
                    }
                }
                OverlapEdge::Collusion {
                    audience_a,
                    audience_b,
                    ..
                } => {
                    for adj in [&mut forward_adj, &mut backward_adj] {
                        adj.entry(audience_a.clone())
                            .or_default()
                            .insert(audience_b.clone());
                        adj.entry(audience_b.clone())
                            .or_default()
                            .insert(audience_a.clone());
                    }
                }
                OverlapEdge::Forwarding {
                    from_audience,
                    to_audience,
                } => {
                    forward_adj
                        .entry(from_audience.clone())
                        .or_default()
                        .insert(to_audience.clone());
                    backward_adj
                        .entry(to_audience.clone())
                        .or_default()
                        .insert(from_audience.clone());
                }
                OverlapEdge::Ambiguous { .. } => {}
            }
        }
        (forward_adj, backward_adj)
    }

    /// Independent direct-scan reference oracle for verifying two-phase overlap closure
    /// and exposure inclusion over synthetic histories.
    fn independent_direct_scan(
        public_domains: &BTreeSet<String>,
        audiences: &[AudienceRecord],
        edges: &[OverlapEdge],
        all_exposures: &[PriorExposureRecord],
        target_audience: &str,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let (forward_adj, backward_adj) =
            build_oracle_adjacencies(public_domains, audiences, edges);
        // Phase 1: downstream candidate recipients (symmetric + forward `from -> to`).
        let mut recipients = BTreeSet::from([target_audience.to_owned()]);
        let mut queue = VecDeque::from([target_audience.to_owned()]);
        while let Some(curr) = queue.pop_front() {
            if let Some(neighbors) = forward_adj.get(&curr) {
                for next in neighbors {
                    if recipients.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        // Phase 2: upstream observable audiences (symmetric + backward `to -> from`).
        let mut closure = recipients.clone();
        let mut back_queue: VecDeque<String> = recipients.into_iter().collect();
        while let Some(curr) = back_queue.pop_front() {
            if let Some(neighbors) = backward_adj.get(&curr) {
                for next in neighbors {
                    if closure.insert(next.clone()) {
                        back_queue.push_back(next.clone());
                    }
                }
            }
        }
        let visible_ids = all_exposures
            .iter()
            .filter(|exp| match &exp.kind {
                ExposureKind::PublicDisclosure => true,
                ExposureKind::FullDisclosure | ExposureKind::RestrictedAggregate { .. } => {
                    closure.contains(&exp.audience_id)
                }
                ExposureKind::ExternalImport { scope, .. } => match scope {
                    ExternalImportScope::GlobalPublic => true,
                    ExternalImportScope::Audiences { audiences } => {
                        closure.contains(&exp.audience_id) || !audiences.is_disjoint(&closure)
                    }
                },
            })
            .map(|e| e.exposure_id.clone())
            .collect();
        (closure, visible_ids)
    }

    fn hr_baseline_fixture() -> (OverlapIndex, ProtectedHistoryLedger, HistoryQueryRequest) {
        let index = OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 3,
            public_domains: BTreeSet::from(["domain.public".to_owned()]),
            audiences: vec![make_audience(
                "aud.hr.v2",
                &["aud.hr.v1"],
                &["comp.hr.v1", "comp.hr.v2"],
                &[],
                verified("hr"),
            )],
            edges: vec![],
        })
        .unwrap();

        let mut ledger = ProtectedHistoryLedger::new();
        ledger
            .insert_partition(LedgerPartition::empty("domain.public").unwrap())
            .unwrap();
        let mut p_v1 = LedgerPartition::empty("comp.hr.v1").unwrap();
        p_v1.append(restricted_exposure(
            "exp.hr.1",
            "comp.hr.v1",
            1,
            "aud.hr.v1",
        ))
        .unwrap();
        p_v1.append(restricted_exposure(
            "exp.hr.2",
            "comp.hr.v1",
            2,
            "aud.hr.v1",
        ))
        .unwrap();
        ledger.insert_partition(p_v1).unwrap();
        ledger
            .insert_partition(LedgerPartition::empty("comp.hr.v2").unwrap())
            .unwrap();

        (index, ledger, query_for("aud.hr.v2", "comp.hr.v2"))
    }

    mod golden {
        use super::*;

        /// Acceptance (`ken_u05_contract::golden`): A renamed audience still sees its prior
        /// public and restricted releases in the private analysis set.
        #[test]
        fn renamed_audience_sees_prior_public_and_restricted_releases() {
            let cases = load_fixture_cases();
            let case = cases
                .iter()
                .find(|c| {
                    c.id == "renamed_audience_sees_prior_public_and_restricted_and_new_policy_revision"
                })
                .expect("golden renamed audience fixture");
            let (index, ledger, req) = build_from_fixture(case);

            let outcome =
                resolve_history_snapshot(&index, &ledger, &req).expect("history query succeeds");
            assert_eq!(outcome.overlap_resolution(), OverlapResolution::Resolved);
            assert_eq!(
                outcome.history_availability(),
                HistoryAvailability::Available
            );

            let HistoryResolutionOutcome::Resolved(snapshot) = outcome else {
                panic!("expected resolved snapshot, got {outcome:?}");
            };
            let desc = snapshot.descriptor();
            assert_eq!(desc.overlap_index_generation(), 2);
            assert_eq!(desc.overlap_index_digest(), index.index_digest());
            assert_eq!(
                desc.resolved_audiences(),
                case.expected_resolved_audiences.as_ref().unwrap()
            );
            assert_eq!(
                desc.included_exposure_ids(),
                case.expected_exposure_ids.as_ref().unwrap()
            );
            let actual_domains: BTreeSet<String> =
                desc.applicable_domain_heads().keys().cloned().collect();
            assert_eq!(
                &actual_domains,
                case.expected_applicable_domains.as_ref().unwrap()
            );
            for excluded in case.expected_excluded_exposure_ids.as_ref().unwrap() {
                assert!(!desc.included_exposure_ids().contains(excluded));
            }
            assert_eq!(snapshot.public_exposures().len(), 1);
            assert_eq!(snapshot.restricted_exposures().len(), 1);
            assert_eq!(snapshot.external_import_exposures().len(), 1);

            let matrix = snapshot.redacted_domain_matrix();
            assert_eq!(matrix.snapshot_digest, desc.snapshot_digest());
            assert_eq!(matrix.overlap_index_generation, 2);
            assert_eq!(matrix.resolved_audience_count, 3);
            assert_eq!(matrix.excluded_disjoint_audience_count, 1);
            assert_eq!(matrix.domain_rows.len(), 3);
        }

        /// Test plan Golden: Compare multi-hop alias closure, collusion, and directed
        /// forwarding against an independent direct history scan.
        #[test]
        fn alias_collusion_and_forwarding_closure_matches_direct_history_scan() {
            let public_domains = BTreeSet::from(["domain.public".to_owned()]);
            let audiences = vec![
                make_audience(
                    "aud.a",
                    &["aud.a.old"],
                    &["comp.a"],
                    &["grp.exec"],
                    verified("a"),
                ),
                make_audience(
                    "aud.b",
                    &["aud.b.legacy"],
                    &["comp.b"],
                    &["grp.exec"],
                    verified("b"),
                ),
                make_audience("aud.ops", &[], &["comp.ops"], &["grp.ops"], verified("ops")),
                make_audience(
                    "aud.disjoint",
                    &[],
                    &["comp.disjoint"],
                    &["grp.disjoint"],
                    verified("disjoint"),
                ),
            ];
            let edges = vec![
                OverlapEdge::Alias {
                    from_audience: "aud.a.ancient".to_owned(),
                    to_audience: "aud.a.old".to_owned(),
                },
                OverlapEdge::Forwarding {
                    from_audience: "aud.ops".to_owned(),
                    to_audience: "aud.b.legacy".to_owned(),
                },
            ];
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 4,
                public_domains: public_domains.clone(),
                audiences: audiences.clone(),
                edges: edges.clone(),
            })
            .unwrap();

            let all_exposures = vec![
                public_exposure("exp.pub", "domain.public", 1, "aud.disjoint"),
                restricted_exposure("exp.a.ancient", "comp.a", 1, "aud.a.ancient"),
                build_exposure(ExposureSpec {
                    id: "exp.b.full",
                    domain: "comp.b",
                    sequence: 1,
                    audience: "aud.b",
                    policy_id: "pol.b",
                    policy_revision: 1,
                    mode: ReleaseMode::FullDisclosure,
                    kind: ExposureKind::FullDisclosure,
                }),
                restricted_exposure("exp.ops.forwarded", "comp.ops", 1, "aud.ops"),
                restricted_exposure("exp.disjoint.priv", "comp.disjoint", 1, "aud.disjoint"),
            ];

            let mut ledger = ProtectedHistoryLedger::new();
            for domain in [
                "domain.public",
                "comp.a",
                "comp.b",
                "comp.ops",
                "comp.disjoint",
            ] {
                let mut part = LedgerPartition::empty(domain).unwrap();
                for exp in all_exposures.iter().filter(|e| e.domain_id == domain) {
                    part.append(exp.clone()).unwrap();
                }
                ledger.insert_partition(part).unwrap();
            }

            for (target, dom) in [("aud.a", "comp.a"), ("aud.ops", "comp.ops")] {
                let HistoryResolutionOutcome::Resolved(snap) =
                    resolve_history_snapshot(&index, &ledger, &query_for(target, dom)).unwrap()
                else {
                    panic!("expected resolved snapshot for {target}");
                };
                let (oracle_aud, oracle_exp) = independent_direct_scan(
                    &public_domains,
                    &audiences,
                    &edges,
                    &all_exposures,
                    target,
                );
                assert_eq!(snap.descriptor().resolved_audiences(), &oracle_aud);
                assert_eq!(snap.descriptor().included_exposure_ids(), &oracle_exp);
            }
        }

        /// Known failure mode: A new policy revision preserves prior history and bridges
        /// directly with `U01` `ReleasePolicy` and `U02` `PriorReleaseSummary`.
        #[test]
        fn new_policy_revision_preserves_history_and_bridges_u01_and_u02() {
            let raw = fs::read_to_string(
                repo_root().join("fixtures/publisher/dc01_release_policy_v1.json"),
            )
            .expect("read dc01 policy");
            let policy_v1 = parse_release_policy_json(&raw).expect("parse policy");
            let mut spec_v2 = policy_v1.to_spec();
            spec_v2.revision = policy_v1.revision() + 1;
            spec_v2.composition_domain = "comp.public-web.rev2".to_owned();
            let policy_v2 = ken_bundle::publisher::ReleasePolicy::from_spec(spec_v2).unwrap();

            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public.global".to_owned()]),
                audiences: vec![make_audience(
                    "audience.public-web",
                    &[],
                    &[
                        policy_v1.composition_domain(),
                        policy_v2.composition_domain(),
                    ],
                    &["group.public-web"],
                    verified("public-web"),
                )],
                edges: vec![],
            })
            .unwrap();

            let mut ledger = ProtectedHistoryLedger::new();
            ledger
                .insert_partition(LedgerPartition::empty("domain.public.global").unwrap())
                .unwrap();
            let mut p1 = LedgerPartition::empty(policy_v1.composition_domain()).unwrap();
            let mut exp = restricted_exposure(
                "exp.rev1.001",
                policy_v1.composition_domain(),
                1,
                "audience.public-web",
            );
            exp.release_summary = Some(PriorReleaseSummary {
                release_id: "exp.rev1.001".to_owned(),
                dataset_id: "dataset.rev1".to_owned(),
                exposed_fields: BTreeSet::new(),
                exposed_quasi_fields: BTreeSet::new(),
                exposed_domains: BTreeSet::from(["domain.worker".to_owned()]),
                stable_references: BTreeSet::new(),
            });
            p1.append(exp).unwrap();
            ledger.insert_partition(p1).unwrap();
            ledger
                .insert_partition(LedgerPartition::empty(policy_v2.composition_domain()).unwrap())
                .unwrap();

            let req = HistoryQueryRequest::from_policy(
                &policy_v2,
                "audience.public-web",
                "completely-new-file.html",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let HistoryResolutionOutcome::Resolved(snap) =
                resolve_history_snapshot(&index, &ledger, &req).unwrap()
            else {
                panic!("expected resolved snapshot");
            };
            assert!(
                snap.descriptor()
                    .included_exposure_ids()
                    .contains("exp.rev1.001")
            );
            assert_eq!(snap.prior_release_summaries().len(), 1);
            assert_eq!(snap.prior_release_summaries()[0].release_id, "exp.rev1.001");
            assert_eq!(
                snap.check_freshness(&index, &ledger).unwrap(),
                SnapshotFreshness::Fresh
            );
        }

        /// Permutation of `OverlapIndexSpec` audiences and edges produces identical canonical digests.
        #[test]
        fn overlap_index_digest_is_permutation_invariant() {
            let aud_a = make_audience(
                "aud.a",
                &["aud.a.v1"],
                &["comp.a"],
                &["grp.x"],
                verified("a"),
            );
            let aud_b = make_audience("aud.b", &[], &["comp.b"], &["grp.x"], verified("b"));
            let edge1 = OverlapEdge::Alias {
                from_audience: "aud.a.v0".to_owned(),
                to_audience: "aud.a.v1".to_owned(),
            };
            let edge2 = OverlapEdge::Forwarding {
                from_audience: "aud.b".to_owned(),
                to_audience: "aud.a".to_owned(),
            };
            let idx1 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 2,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![aud_a.clone(), aud_b.clone()],
                edges: vec![edge1.clone(), edge2.clone()],
            })
            .unwrap();
            let idx2 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 2,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![aud_b, aud_a],
                edges: vec![edge2, edge1],
            })
            .unwrap();
            assert_eq!(idx1.index_digest(), idx2.index_digest());
        }

        /// Fixture runner verifying every case in `fixtures/publisher/dc06_overlap_history_cases.json`.
        #[test]
        fn dc06_fixture_suite_matches_expected_outcomes() {
            let cases = load_fixture_cases();
            assert!(cases.len() >= 5);

            for case in &cases {
                let (index, ledger, req) = build_from_fixture(case);
                let outcome = resolve_history_snapshot(&index, &ledger, &req)
                    .unwrap_or_else(|e| panic!("case {} errored: {e}", case.id));
                match case.expected_outcome.as_str() {
                    "resolved" => {
                        let HistoryResolutionOutcome::Resolved(snap) = outcome else {
                            panic!("case {}: expected resolved, got {outcome:?}", case.id);
                        };
                        if let Some(expected_aud) = &case.expected_resolved_audiences {
                            assert_eq!(snap.descriptor().resolved_audiences(), expected_aud);
                        }
                        if let Some(expected_exp) = &case.expected_exposure_ids {
                            assert_eq!(snap.descriptor().included_exposure_ids(), expected_exp);
                        }
                    }
                    "review" => {
                        let HistoryResolutionOutcome::Blocked {
                            verdict,
                            reasons,
                            public_status,
                        } = outcome
                        else {
                            panic!("case {}: expected review, got {outcome:?}", case.id);
                        };
                        assert_eq!(verdict, ReleaseVerdict::Review);
                        assert_eq!(
                            public_status,
                            PublicReleaseStatus::Blocked {
                                code: RELEASE_BLOCKED_CODE
                            }
                        );
                        if let Some(expected_kind) = &case.expected_reason_kind {
                            let kinds: Vec<&str> = reasons.iter().map(reason_kind).collect();
                            assert!(kinds.contains(&expected_kind.as_str()), "case {}", case.id);
                        }
                    }
                    other => panic!("unexpected expectedOutcome {other:?} in case {}", case.id),
                }
            }
        }
    }

    mod boundary {
        use super::*;

        /// Acceptance (`ken_u05_contract::boundary`): A verified disjoint audience excludes
        /// unrelated private facts while still including global public disclosures.
        #[test]
        fn verified_disjoint_audience_excludes_unrelated_private_facts() {
            let cases = load_fixture_cases();
            let case = cases
                .iter()
                .find(|c| {
                    c.id == "verified_disjoint_audience_excludes_unrelated_private_keeps_public"
                })
                .expect("disjoint fixture");
            let (index, ledger, req) = build_from_fixture(case);

            let HistoryResolutionOutcome::Resolved(snap) =
                resolve_history_snapshot(&index, &ledger, &req).unwrap()
            else {
                panic!("expected resolved snapshot");
            };
            assert!(
                snap.descriptor()
                    .included_exposure_ids()
                    .contains("exp.alpha.priv.001")
            );
            assert!(
                snap.descriptor()
                    .included_exposure_ids()
                    .contains("exp.global.pub.001")
            );
            assert!(
                !snap
                    .descriptor()
                    .included_exposure_ids()
                    .contains("exp.beta.priv.001")
            );
            assert!(
                snap.descriptor()
                    .excluded_disjoint_audiences()
                    .contains("audience.beta")
            );
            assert!(
                !snap
                    .descriptor()
                    .applicable_domain_heads()
                    .contains_key("comp.beta")
            );
        }

        /// Policy namespace alone is insufficient evidence of audience separation (`Review`).
        #[test]
        fn policy_namespace_only_separation_yields_review() {
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![
                    make_audience("aud.alpha", &[], &["comp.alpha"], &[], verified("alpha")),
                    make_audience(
                        "aud.other_ns",
                        &[],
                        &["comp.other_ns"],
                        &[],
                        SeparationEvidence::PolicyNamespaceOnly {
                            namespace: "ns.separate".to_owned(),
                        },
                    ),
                ],
                edges: vec![],
            })
            .unwrap();
            let mut ledger = ProtectedHistoryLedger::new();
            for d in ["domain.public", "comp.alpha", "comp.other_ns"] {
                ledger
                    .insert_partition(LedgerPartition::empty(d).unwrap())
                    .unwrap();
            }
            let outcome =
                resolve_history_snapshot(&index, &ledger, &query_for("aud.alpha", "comp.alpha"))
                    .unwrap();
            assert_eq!(outcome.overlap_resolution(), OverlapResolution::Unresolved);
            assert!(matches!(
                outcome,
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    public_status: PublicReleaseStatus::Blocked { code: RELEASE_BLOCKED_CODE },
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::InsufficientSeparationEvidence { audience_id, .. }
                        if audience_id == "aud.other_ns"
                ))
            ));
        }

        /// Explicit ambiguous overlap edge and unknown target audience both yield `Review`.
        #[test]
        fn ambiguous_overlap_edge_and_unknown_audience_yield_review() {
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![
                    make_audience("aud.alpha", &[], &["comp.alpha"], &[], verified("alpha")),
                    make_audience(
                        "aud.partner",
                        &[],
                        &["comp.partner"],
                        &[],
                        verified("partner"),
                    ),
                ],
                edges: vec![OverlapEdge::Ambiguous {
                    audience_a: "aud.alpha".to_owned(),
                    audience_b: "aud.partner".to_owned(),
                    detail: "contractor roster overlap unverified".to_owned(),
                }],
            })
            .unwrap();
            let mut ledger = ProtectedHistoryLedger::new();
            for d in ["domain.public", "comp.alpha", "comp.partner"] {
                ledger
                    .insert_partition(LedgerPartition::empty(d).unwrap())
                    .unwrap();
            }
            let outcome_edge =
                resolve_history_snapshot(&index, &ledger, &query_for("aud.alpha", "comp.alpha"))
                    .unwrap();
            assert!(matches!(
                outcome_edge,
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    public_status: PublicReleaseStatus::Blocked { code: RELEASE_BLOCKED_CODE },
                } if reasons.iter().any(|r| matches!(r, HistoryResolutionReason::AmbiguousOverlapEdge { .. }))
            ));

            let outcome_unknown = resolve_history_snapshot(
                &index,
                &ledger,
                &query_for("aud.unregistered", "comp.alpha"),
            )
            .unwrap();
            assert!(matches!(
                outcome_unknown,
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, HistoryResolutionReason::UnknownAudience { .. }))
            ));
        }

        /// Safe intermediate state: Removing a ledger partition blocks release with `Review`
        /// even for a brand-new file name and new domain.
        #[test]
        fn removed_ledger_partition_blocks_even_for_new_filename() {
            let (index, mut ledger, req) = hr_baseline_fixture();
            ledger.remove_partition("comp.hr.v1");
            let outcome = resolve_history_snapshot(&index, &ledger, &req).unwrap();
            assert_eq!(outcome.history_availability(), HistoryAvailability::Missing);
            assert!(matches!(
                outcome,
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    public_status: PublicReleaseStatus::Blocked { code: RELEASE_BLOCKED_CODE },
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::MissingLedgerPartition { domain_id }
                        if domain_id == "comp.hr.v1"
                ))
            ));
        }

        /// Risks: Unexplained drop in exposure history or rewritten watermark history yields `Review`.
        #[test]
        fn unexplained_history_drop_and_watermark_divergence_yield_review() {
            let (index, ledger, req) = hr_baseline_fixture();
            let HistoryResolutionOutcome::Resolved(baseline) =
                resolve_history_snapshot(&index, &ledger, &req).unwrap()
            else {
                panic!("baseline must resolve");
            };
            let wm_req = HistoryQueryRequest {
                watermark_check: HistoryWatermarkCheck::AtLeastSnapshot(Box::new(
                    baseline.descriptor().clone(),
                )),
                ..req
            };

            // Stale backup truncated back to sequence 1.
            let mut ledger_dropped = ProtectedHistoryLedger::new();
            ledger_dropped
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            let mut p1_stale = LedgerPartition::empty("comp.hr.v1").unwrap();
            p1_stale
                .append(restricted_exposure(
                    "exp.hr.1",
                    "comp.hr.v1",
                    1,
                    "aud.hr.v1",
                ))
                .unwrap();
            ledger_dropped.insert_partition(p1_stale).unwrap();
            ledger_dropped
                .insert_partition(LedgerPartition::empty("comp.hr.v2").unwrap())
                .unwrap();
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger_dropped, &wm_req).unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::UnexplainedHistoryDrop {
                        expected_min_sequence: 2,
                        observed_sequence: 1,
                        ..
                    }
                ))
            ));

            // Rewritten history at sequence 2 diverges from watermark digest.
            let mut ledger_forged = ProtectedHistoryLedger::new();
            ledger_forged
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            let mut p1_forged = LedgerPartition::empty("comp.hr.v1").unwrap();
            p1_forged
                .append(restricted_exposure(
                    "exp.forged.1",
                    "comp.hr.v1",
                    1,
                    "aud.hr.v1",
                ))
                .unwrap();
            p1_forged
                .append(restricted_exposure(
                    "exp.forged.2",
                    "comp.hr.v1",
                    2,
                    "aud.hr.v1",
                ))
                .unwrap();
            ledger_forged.insert_partition(p1_forged).unwrap();
            ledger_forged
                .insert_partition(LedgerPartition::empty("comp.hr.v2").unwrap())
                .unwrap();
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger_forged, &wm_req).unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::WatermarkHistoryDivergence { domain_id, .. }
                        if domain_id == "comp.hr.v1"
                ))
            ));
        }

        /// Deleting a protected membership witness does not erase past disclosure (`Review`).
        #[test]
        fn missing_exposure_witness_yields_review() {
            let (index, _, req) = hr_baseline_fixture();
            let mut ledger = ProtectedHistoryLedger::new();
            ledger
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            let mut p1 = LedgerPartition::empty("comp.hr.v1").unwrap();
            let mut exp = restricted_exposure("exp.hr.1", "comp.hr.v1", 1, "aud.hr.v1");
            exp.witness = WitnessAvailability::Missing {
                detail: "witness file purged".to_owned(),
            };
            p1.append(exp).unwrap();
            ledger.insert_partition(p1).unwrap();
            ledger
                .insert_partition(LedgerPartition::empty("comp.hr.v2").unwrap())
                .unwrap();

            assert!(matches!(
                resolve_history_snapshot(&index, &ledger, &req).unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::MissingExposureWitness { exposure_id, .. }
                        if exposure_id == "exp.hr.1"
                ))
            ));
        }

        /// U05 / U09 handoff invariant: A changed overlap index or mutated domain head
        /// invalidates the snapshot even when old domain heads still match.
        #[test]
        fn changed_overlap_index_and_domain_head_changes_invalidate_snapshot() {
            let index_g1 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![
                    make_audience("aud.a", &[], &["comp.a"], &[], verified("a")),
                    make_audience("aud.b", &[], &["comp.b"], &[], verified("b")),
                ],
                edges: vec![],
            })
            .unwrap();
            let mut ledger = ProtectedHistoryLedger::new();
            for d in ["domain.public", "comp.a", "comp.b"] {
                ledger
                    .insert_partition(LedgerPartition::empty(d).unwrap())
                    .unwrap();
            }
            let HistoryResolutionOutcome::Resolved(snap) =
                resolve_history_snapshot(&index_g1, &ledger, &query_for("aud.a", "comp.a"))
                    .unwrap()
            else {
                panic!("expected resolved snapshot");
            };
            assert_eq!(
                snap.check_freshness(&index_g1, &ledger).unwrap(),
                SnapshotFreshness::Fresh
            );

            let index_g2 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 2,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![
                    make_audience("aud.a", &[], &["comp.a"], &[], verified("a")),
                    make_audience("aud.b", &[], &["comp.b"], &[], verified("b")),
                ],
                edges: vec![OverlapEdge::Collusion {
                    audience_a: "aud.a".to_owned(),
                    audience_b: "aud.b".to_owned(),
                    basis: "newly discovered shared analysts".to_owned(),
                }],
            })
            .unwrap();
            let SnapshotFreshness::Stale { reasons } =
                snap.check_freshness(&index_g2, &ledger).unwrap()
            else {
                panic!("changed overlap index MUST invalidate snapshot");
            };
            assert!(
                reasons.contains(&StalenessReason::OverlapIndexGenerationChanged {
                    snapshot_generation: 1,
                    current_generation: 2,
                })
            );

            let mut ledger_adv = ledger.clone();
            ledger_adv
                .partition_mut("comp.a")
                .unwrap()
                .append(public_exposure("exp.a.1", "comp.a", 1, "aud.a"))
                .unwrap();
            assert!(matches!(
                snap.check_freshness(&index_g1, &ledger_adv).unwrap(),
                SnapshotFreshness::Stale { ref reasons }
                    if reasons.iter().any(|r| matches!(r, StalenessReason::DomainHeadChanged { .. }))
            ));

            let mut ledger_missing = ledger.clone();
            ledger_missing.remove_partition("comp.a");
            assert!(matches!(
                snap.check_freshness(&index_g1, &ledger_missing).unwrap(),
                SnapshotFreshness::Stale { ref reasons }
                    if reasons.iter().any(|r| matches!(r, StalenessReason::DomainPartitionMissing { .. }))
            ));

            let mut ledger_unhealthy = ledger;
            ledger_unhealthy
                .partition_mut("comp.a")
                .unwrap()
                .set_restore_state(PartitionRestoreState::Unavailable {
                    detail: "offline".to_owned(),
                });
            assert!(matches!(
                snap.check_freshness(&index_g1, &ledger_unhealthy).unwrap(),
                SnapshotFreshness::Stale { ref reasons }
                    if reasons.iter().any(|r| matches!(r, StalenessReason::DomainPartitionUnhealthy { .. }))
            ));
        }

        /// Unverified external imports, sequence gaps, and corrupted domain heads yield `Review`.
        #[test]
        fn unverified_import_sequence_gap_and_corrupted_head_yield_review() {
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![make_audience("aud.a", &[], &["comp.a"], &[], verified("a"))],
                edges: vec![],
            })
            .unwrap();
            let req = query_for("aud.a", "comp.a");

            let mut ledger_imp = ProtectedHistoryLedger::new();
            ledger_imp
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            let mut p_imp = LedgerPartition::empty("comp.a").unwrap();
            p_imp
                .append(build_exposure(ExposureSpec {
                    id: "exp.imp.unverified",
                    domain: "comp.a",
                    sequence: 1,
                    audience: "aud.a",
                    policy_id: "pol.a",
                    policy_revision: 1,
                    mode: ReleaseMode::RestrictedAggregate,
                    kind: ExposureKind::ExternalImport {
                        source_publisher: "ext.unknown/v1".to_owned(),
                        approval: ExternalImportApproval::Unverified {
                            detail: "awaiting approval".to_owned(),
                        },
                        scope: ExternalImportScope::Audiences {
                            audiences: BTreeSet::from(["aud.a".to_owned()]),
                        },
                    },
                }))
                .unwrap();
            ledger_imp.insert_partition(p_imp).unwrap();
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger_imp, &req).unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, HistoryResolutionReason::UnverifiedExternalImport { .. }))
            ));

            let mut ledger_gap = ProtectedHistoryLedger::new();
            ledger_gap
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            let p_gap = LedgerPartition::from_restored_state(
                "comp.a",
                vec![
                    public_exposure("exp.1", "comp.a", 1, "aud.a"),
                    public_exposure("exp.3", "comp.a", 3, "aud.a"),
                ],
                3,
                "0".repeat(64),
                PartitionRestoreState::Complete,
            )
            .unwrap();
            ledger_gap.insert_partition(p_gap).unwrap();
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger_gap, &req).unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::ExposureSequenceGap {
                        expected_sequence: 2,
                        observed_sequence: 3,
                        ..
                    }
                ))
            ));

            let mut ledger_corrupt = ProtectedHistoryLedger::new();
            ledger_corrupt
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            let p_corrupt = LedgerPartition::from_restored_state(
                "comp.a",
                vec![public_exposure("exp.ok.1", "comp.a", 1, "aud.a")],
                1,
                "f".repeat(64),
                PartitionRestoreState::Complete,
            )
            .unwrap();
            ledger_corrupt.insert_partition(p_corrupt).unwrap();
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger_corrupt, &req).unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, HistoryResolutionReason::CorruptedDomainHead { .. }))
            ));
        }

        /// Budget exhaustion (`maxCells`, `maxWorkSteps`, `maxBytes`) and ledger watermark
        /// regressions yield `Review` without truncating history.
        #[test]
        fn budget_exhaustion_and_ledger_watermark_regression_yield_review() {
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 2,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![make_audience("aud.a", &[], &["comp.a"], &[], verified("a"))],
                edges: vec![],
            })
            .unwrap();
            let mut ledger = ProtectedHistoryLedger::new();
            ledger
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            let mut part = LedgerPartition::empty("comp.a").unwrap();
            for seq in 1..=5 {
                part.append(public_exposure(
                    &format!("exp.{seq}"),
                    "comp.a",
                    seq,
                    "aud.a",
                ))
                .unwrap();
            }
            ledger.insert_partition(part).unwrap();

            for (limit_name, limits) in [
                (
                    "maxCells",
                    AnalysisLimits {
                        max_units: 100,
                        max_cells: 2,
                        max_bytes: 1_048_576,
                        max_work_steps: 100_000,
                    },
                ),
                (
                    "maxWorkSteps",
                    AnalysisLimits {
                        max_units: 100,
                        max_cells: 100,
                        max_bytes: 1_048_576,
                        max_work_steps: 2,
                    },
                ),
                (
                    "maxBytes",
                    AnalysisLimits {
                        max_units: 100,
                        max_cells: 100,
                        max_bytes: 16,
                        max_work_steps: 100_000,
                    },
                ),
            ] {
                let mut req = query_for("aud.a", "comp.a");
                req.limits = limits;
                assert!(matches!(
                    resolve_history_snapshot(&index, &ledger, &req).unwrap(),
                    HistoryResolutionOutcome::Blocked {
                        verdict: ReleaseVerdict::Review,
                        ref reasons,
                        ..
                    } if reasons.iter().any(|r| matches!(
                        r,
                        HistoryResolutionReason::AnalysisBudgetExhausted { limit, .. }
                            if *limit == limit_name
                    ))
                ));
            }

            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.a".to_owned(),
                    min_expected_sequence: 10,
                    expected_head_digest: None,
                })
                .unwrap();
            ledger.set_min_expected_overlap_generation(5).unwrap();
            let outcome =
                resolve_history_snapshot(&index, &ledger, &query_for("aud.a", "comp.a")).unwrap();
            assert!(matches!(
                outcome,
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, HistoryResolutionReason::UnexplainedHistoryDrop { .. }))
                    && reasons.iter().any(|r| matches!(r, HistoryResolutionReason::OverlapGenerationRegression { .. }))
            ));
        }

        /// Public disclosure inside a disjoint domain is visible while private records stay
        /// excluded, and any unindexed audience in the ledger blocks with `Review`.
        #[test]
        fn mixed_disjoint_domain_and_unindexed_ledger_audience() {
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 2,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![
                    make_audience("aud.alpha", &[], &["comp.alpha"], &[], verified("alpha")),
                    make_audience("aud.beta", &[], &["comp.beta"], &[], verified("beta")),
                ],
                edges: vec![],
            })
            .unwrap();
            let mut ledger = ProtectedHistoryLedger::new();
            ledger
                .insert_partition(LedgerPartition::empty("domain.public").unwrap())
                .unwrap();
            ledger
                .insert_partition(LedgerPartition::empty("comp.alpha").unwrap())
                .unwrap();
            let mut p_beta = LedgerPartition::empty("comp.beta").unwrap();
            p_beta
                .append(public_exposure("exp.beta.pub", "comp.beta", 1, "aud.beta"))
                .unwrap();
            p_beta
                .append(restricted_exposure(
                    "exp.beta.priv",
                    "comp.beta",
                    2,
                    "aud.beta",
                ))
                .unwrap();
            ledger.insert_partition(p_beta).unwrap();

            let req = query_for("aud.alpha", "comp.alpha");
            let HistoryResolutionOutcome::Resolved(snap) =
                resolve_history_snapshot(&index, &ledger, &req).unwrap()
            else {
                panic!("expected resolved snapshot");
            };
            assert!(
                snap.descriptor()
                    .included_exposure_ids()
                    .contains("exp.beta.pub")
            );
            assert!(
                !snap
                    .descriptor()
                    .included_exposure_ids()
                    .contains("exp.beta.priv")
            );
            assert!(
                snap.descriptor()
                    .applicable_domain_heads()
                    .contains_key("comp.beta")
            );

            ledger
                .partition_mut("comp.alpha")
                .unwrap()
                .append(restricted_exposure(
                    "exp.mystery",
                    "comp.alpha",
                    1,
                    "aud.forgotten_legacy",
                ))
                .unwrap();
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger, &req).unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::UnindexedExposureAudience { audience_id, .. }
                        if audience_id == "aud.forgotten_legacy"
                ))
            ));
        }

        fn run_seeded_trial(
            trial: usize,
            next_u64: &mut impl FnMut() -> u64,
        ) -> (usize, usize, usize) {
            let public_domains = BTreeSet::from(["domain.public".to_owned()]);
            let audience_count = 6usize;
            let audiences: Vec<AudienceRecord> = (0..audience_count)
                .map(|i| {
                    let mut aliases = BTreeSet::new();
                    if next_u64().is_multiple_of(2) {
                        aliases.insert(format!("aud.t{trial}.n{i}.alias"));
                    }
                    let mut collusion = BTreeSet::new();
                    if next_u64().is_multiple_of(3) {
                        collusion.insert(format!("grp.t{trial}.{}", next_u64() % 3));
                    }
                    AudienceRecord {
                        audience_id: format!("aud.t{trial}.n{i}"),
                        aliases,
                        composition_domains: BTreeSet::from([format!("comp.t{trial}.n{i}")]),
                        collusion_groups: collusion,
                        policy_namespaces: BTreeSet::from([format!("ns.t{trial}.{i}")]),
                        separation: verified(&format!("t{trial}.n{i}")),
                    }
                })
                .collect();

            let mut edges = Vec::new();
            for _ in 0..4 {
                let a = usize::try_from(next_u64() % 6).unwrap();
                let b = usize::try_from(next_u64() % 6).unwrap();
                if a == b {
                    continue;
                }
                match next_u64() % 3 {
                    0 => edges.push(OverlapEdge::Alias {
                        from_audience: format!("aud.t{trial}.n{a}"),
                        to_audience: format!("aud.t{trial}.n{b}"),
                    }),
                    1 => edges.push(OverlapEdge::Collusion {
                        audience_a: format!("aud.t{trial}.n{a}"),
                        audience_b: format!("aud.t{trial}.n{b}"),
                        basis: format!("synthetic.collusion.{trial}"),
                    }),
                    _ => edges.push(OverlapEdge::Forwarding {
                        from_audience: format!("aud.t{trial}.n{a}"),
                        to_audience: format!("aud.t{trial}.n{b}"),
                    }),
                }
            }

            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: u64::try_from(trial + 1).unwrap(),
                public_domains: public_domains.clone(),
                audiences: audiences.clone(),
                edges: edges.clone(),
            })
            .unwrap();

            let (ledger, all_exposures) = build_seeded_ledger(trial, &audiences, next_u64);

            let mut checked = 0usize;
            let mut disjoint_hits = 0usize;
            let mut overlap_hits = 0usize;
            for (i, aud) in audiences.iter().enumerate() {
                let target = if !aud.aliases.is_empty() && next_u64().is_multiple_of(2) {
                    aud.aliases.iter().next().unwrap().clone()
                } else {
                    aud.audience_id.clone()
                };
                let req = query_for(&target, &format!("comp.t{trial}.n{i}"));
                let HistoryResolutionOutcome::Resolved(snap) =
                    resolve_history_snapshot(&index, &ledger, &req).unwrap()
                else {
                    panic!("trial {trial} aud {i}: expected resolved snapshot");
                };
                let (exp_closure, exp_ids) = independent_direct_scan(
                    &public_domains,
                    &audiences,
                    &edges,
                    &all_exposures,
                    &target,
                );
                assert_eq!(snap.descriptor().resolved_audiences(), &exp_closure);
                assert_eq!(snap.descriptor().included_exposure_ids(), &exp_ids);
                checked += 1;
                if !snap.descriptor().excluded_disjoint_audiences().is_empty() {
                    disjoint_hits += 1;
                }
                if exp_closure.len() > 1 {
                    overlap_hits += 1;
                }
            }
            (checked, disjoint_hits, overlap_hits)
        }

        fn build_seeded_ledger(
            trial: usize,
            audiences: &[AudienceRecord],
            next_u64: &mut impl FnMut() -> u64,
        ) -> (ProtectedHistoryLedger, Vec<PriorExposureRecord>) {
            let mut ledger = ProtectedHistoryLedger::new();
            let mut pub_part = LedgerPartition::empty("domain.public").unwrap();
            let pub_exp = public_exposure(
                &format!("exp.t{trial}.pub"),
                "domain.public",
                1,
                &audiences[0].audience_id,
            );
            pub_part.append(pub_exp.clone()).unwrap();
            ledger.insert_partition(pub_part).unwrap();
            let mut all_exposures = vec![pub_exp];

            for (i, aud) in audiences.iter().enumerate() {
                let dom = format!("comp.t{trial}.n{i}");
                let mut part = LedgerPartition::empty(&dom).unwrap();
                let count = 1 + (next_u64() % 3);
                for seq in 1..=count {
                    let speaker = if !aud.aliases.is_empty() && seq == 1 {
                        aud.aliases.iter().next().unwrap().clone()
                    } else {
                        aud.audience_id.clone()
                    };
                    let (mode, kind) = match next_u64() % 3 {
                        0 => (
                            ReleaseMode::RestrictedAggregate,
                            ExposureKind::RestrictedAggregate {
                                membership_witness_id: format!("wit.t{trial}.n{i}.s{seq}"),
                            },
                        ),
                        1 => (ReleaseMode::FullDisclosure, ExposureKind::FullDisclosure),
                        _ => (
                            ReleaseMode::RestrictedAggregate,
                            ExposureKind::ExternalImport {
                                source_publisher: "ext.partner/v1".to_owned(),
                                approval: ExternalImportApproval::Approved {
                                    approval_id: format!("appr.t{trial}.{i}.{seq}"),
                                    approved_by: "ken.policy-owner.synthetic/v1".to_owned(),
                                },
                                scope: ExternalImportScope::Audiences {
                                    audiences: BTreeSet::from([speaker.clone()]),
                                },
                            },
                        ),
                    };
                    let exp = build_exposure(ExposureSpec {
                        id: &format!("exp.t{trial}.n{i}.s{seq}"),
                        domain: &dom,
                        sequence: seq,
                        audience: &speaker,
                        policy_id: &format!("pol.t{trial}"),
                        policy_revision: seq,
                        mode,
                        kind,
                    });
                    part.append(exp.clone()).unwrap();
                    all_exposures.push(exp);
                }
                ledger.insert_partition(part).unwrap();
            }
            (ledger, all_exposures)
        }

        /// Test plan Fuzz and stress: Generate intersecting audience sets across 40 deterministic
        /// seeds and compare `resolve_history_snapshot` with an independent direct scan.
        #[test]
        fn seeded_intersecting_audience_sets_match_independent_direct_scan() {
            let mut rng: u64 = 0x5EED_0005_DC06_1100;
            let mut next_u64 = || -> u64 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };

            let mut total_checked = 0usize;
            let mut total_disjoint = 0usize;
            let mut total_overlap = 0usize;
            for trial in 0..40usize {
                let (c, d, o) = run_seeded_trial(trial, &mut next_u64);
                total_checked += c;
                total_disjoint += d;
                total_overlap += o;
            }
            assert_eq!(total_checked, 240);
            assert!(total_disjoint > 0);
            assert!(total_overlap > 0);
        }

        struct ExpectedResolution<'a> {
            included_audiences: &'a [&'a str],
            excluded_audiences: &'a [&'a str],
            included_exposures: &'a [&'a str],
            excluded_exposures: &'a [&'a str],
        }

        fn build_partitioned_ledger(
            domains: &[&str],
            exposures: &[PriorExposureRecord],
        ) -> ProtectedHistoryLedger {
            let mut ledger = ProtectedHistoryLedger::new();
            for &domain in domains {
                let mut part = LedgerPartition::empty(domain).unwrap();
                for exp in exposures.iter().filter(|e| e.domain_id == domain) {
                    part.append(exp.clone()).unwrap();
                }
                ledger.insert_partition(part).unwrap();
            }
            ledger
        }

        fn assert_resolved_matches(
            index: &OverlapIndex,
            ledger: &ProtectedHistoryLedger,
            req: &HistoryQueryRequest,
            expected: &ExpectedResolution<'_>,
        ) {
            let HistoryResolutionOutcome::Resolved(snap) =
                resolve_history_snapshot(index, ledger, req).unwrap()
            else {
                panic!("expected resolved snapshot for {}", req.target_audience);
            };
            let desc = snap.descriptor();
            for &aud in expected.included_audiences {
                assert!(desc.resolved_audiences().contains(aud), "missing {aud}");
            }
            for &aud in expected.excluded_audiences {
                assert!(!desc.resolved_audiences().contains(aud), "unexpected {aud}");
            }
            for &exp in expected.included_exposures {
                assert!(desc.included_exposure_ids().contains(exp), "missing {exp}");
            }
            for &exp in expected.excluded_exposures {
                assert!(
                    !desc.included_exposure_ids().contains(exp),
                    "unexpected {exp}"
                );
            }
        }

        fn forwarding_index(
            generation: u64,
            audience_names: &[&str],
            forwarding_pairs: &[(&str, &str)],
        ) -> OverlapIndex {
            let audiences = audience_names
                .iter()
                .map(|&name| {
                    make_audience(
                        &format!("aud.{name}"),
                        &[],
                        &[&format!("comp.{name}")],
                        &[],
                        verified(name),
                    )
                })
                .collect();
            let edges = forwarding_pairs
                .iter()
                .map(|&(from, to)| OverlapEdge::Forwarding {
                    from_audience: from.to_owned(),
                    to_audience: to.to_owned(),
                })
                .collect();
            OverlapIndex::from_spec(OverlapIndexSpec {
                generation,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences,
                edges,
            })
            .unwrap()
        }

        /// Regression (`C-1`): Directed `OverlapEdge::Forwarding` must detect downstream
        /// and V-topology cross-audience composition leakage in both release orders without
        /// conflating inverted-V topologies into undirected equivalence.
        #[test]
        fn c1_forwarding_downstream_and_v_topology_detect_composition_in_both_orders() {
            // Part A: Downstream forwarding A -> B (both orders).
            let index_ab = forwarding_index(1, &["a", "b", "disjoint"], &[("aud.a", "aud.b")]);
            let ledger_ab = build_partitioned_ledger(
                &["domain.public", "comp.a", "comp.b", "comp.disjoint"],
                &[
                    restricted_exposure("exp.a.1", "comp.a", 1, "aud.a"),
                    restricted_exposure("exp.b.1", "comp.b", 1, "aud.b"),
                    restricted_exposure("exp.disjoint.1", "comp.disjoint", 1, "aud.disjoint"),
                ],
            );
            let ab_expected = ExpectedResolution {
                included_audiences: &["aud.a", "aud.b"],
                excluded_audiences: &["aud.disjoint"],
                included_exposures: &["exp.a.1", "exp.b.1"],
                excluded_exposures: &["exp.disjoint.1"],
            };
            assert_resolved_matches(
                &index_ab,
                &ledger_ab,
                &query_for("aud.a", "comp.a"),
                &ab_expected,
            );
            assert_resolved_matches(
                &index_ab,
                &ledger_ab,
                &query_for("aud.b", "comp.b"),
                &ab_expected,
            );

            // Part B: V-topology A -> B <- C (both orders: C then A, and A then C).
            let index_v = forwarding_index(
                2,
                &["a", "b", "c", "disjoint"],
                &[("aud.a", "aud.b"), ("aud.c", "aud.b")],
            );
            let ledger_v = build_partitioned_ledger(
                &[
                    "domain.public",
                    "comp.a",
                    "comp.b",
                    "comp.c",
                    "comp.disjoint",
                ],
                &[
                    restricted_exposure("exp.va.1", "comp.a", 1, "aud.a"),
                    restricted_exposure("exp.vc.1", "comp.c", 1, "aud.c"),
                    restricted_exposure("exp.vd.1", "comp.disjoint", 1, "aud.disjoint"),
                ],
            );
            let v_expected = ExpectedResolution {
                included_audiences: &["aud.a", "aud.b", "aud.c"],
                excluded_audiences: &["aud.disjoint"],
                included_exposures: &["exp.va.1", "exp.vc.1"],
                excluded_exposures: &["exp.vd.1"],
            };
            assert_resolved_matches(
                &index_v,
                &ledger_v,
                &query_for("aud.a", "comp.a"),
                &v_expected,
            );
            assert_resolved_matches(
                &index_v,
                &ledger_v,
                &query_for("aud.c", "comp.c"),
                &v_expected,
            );

            // Part C: Inverted-V (B -> A and B -> C) must NOT conflate A and C.
            let index_inv = forwarding_index(
                3,
                &["a", "b", "c", "disjoint"],
                &[("aud.b", "aud.a"), ("aud.b", "aud.c")],
            );
            let ledger_inv = build_partitioned_ledger(
                &[
                    "domain.public",
                    "comp.a",
                    "comp.b",
                    "comp.c",
                    "comp.disjoint",
                ],
                &[
                    restricted_exposure("exp.ib.1", "comp.b", 1, "aud.b"),
                    restricted_exposure("exp.ic.1", "comp.c", 1, "aud.c"),
                ],
            );
            assert_resolved_matches(
                &index_inv,
                &ledger_inv,
                &query_for("aud.a", "comp.a"),
                &ExpectedResolution {
                    included_audiences: &["aud.a", "aud.b"],
                    excluded_audiences: &["aud.c"],
                    included_exposures: &["exp.ib.1"],
                    excluded_exposures: &["exp.ic.1"],
                },
            );
        }

        fn external_import_exposure(
            id: &str,
            domain: &str,
            sequence: u64,
            audience: &str,
            scope: ExternalImportScope,
        ) -> PriorExposureRecord {
            build_exposure(ExposureSpec {
                id,
                domain,
                sequence,
                audience,
                policy_id: "pol.b",
                policy_revision: 1,
                mode: ReleaseMode::RestrictedAggregate,
                kind: ExposureKind::ExternalImport {
                    source_publisher: "ext.partner/v1".to_owned(),
                    approval: ExternalImportApproval::Approved {
                        approval_id: format!("appr.{id}"),
                        approved_by: "ken.policy-owner.synthetic/v1".to_owned(),
                    },
                    scope,
                },
            })
        }

        fn assert_stale_with(
            snap: &ken_bundle::publisher::ProtectedHistorySnapshot,
            index: &OverlapIndex,
            ledger: &ProtectedHistoryLedger,
            expected: &StalenessReason,
        ) {
            let SnapshotFreshness::Stale { reasons } = snap.check_freshness(index, ledger).unwrap()
            else {
                panic!("expected Stale({expected:?}), got Fresh");
            };
            assert!(reasons.contains(expected), "reasons={reasons:?}");
        }

        /// Regression (`C-2`): `ProtectedHistorySnapshot::check_freshness` must detect
        /// concurrent ledger mutations outside previously bound domain heads.
        #[test]
        fn c2_check_freshness_detects_concurrent_mutations_outside_bound_domain_heads() {
            let index = forwarding_index(1, &["a", "b"], &[]);
            let ledger = build_partitioned_ledger(
                &["domain.public", "comp.a", "comp.b"],
                &[restricted_exposure("exp.b.priv.1", "comp.b", 1, "aud.b")],
            );

            let HistoryResolutionOutcome::Resolved(snap) =
                resolve_history_snapshot(&index, &ledger, &query_for("aud.a", "comp.a")).unwrap()
            else {
                panic!("expected resolved baseline snapshot");
            };
            assert!(
                !snap
                    .descriptor()
                    .applicable_domain_heads()
                    .contains_key("comp.b")
            );
            assert_eq!(
                snap.check_freshness(&index, &ledger).unwrap(),
                SnapshotFreshness::Fresh
            );

            // Disjoint private write in excluded partition comp.b stays Fresh.
            let mut ledger_disjoint_priv = ledger.clone();
            ledger_disjoint_priv
                .partition_mut("comp.b")
                .unwrap()
                .append(restricted_exposure("exp.b.priv.2", "comp.b", 2, "aud.b"))
                .unwrap();
            assert_eq!(
                snap.check_freshness(&index, &ledger_disjoint_priv).unwrap(),
                SnapshotFreshness::Fresh
            );

            let comp_b_added = StalenessReason::ApplicableDomainSetChanged {
                added_domain_id: "comp.b".to_owned(),
            };
            for concurrent_exp in [
                public_exposure("exp.b.pub.2", "comp.b", 2, "aud.b"),
                external_import_exposure(
                    "exp.b.imp.a",
                    "comp.b",
                    2,
                    "aud.b",
                    ExternalImportScope::Audiences {
                        audiences: BTreeSet::from(["aud.a".to_owned()]),
                    },
                ),
                external_import_exposure(
                    "exp.b.imp.global",
                    "comp.b",
                    2,
                    "aud.b",
                    ExternalImportScope::GlobalPublic,
                ),
                restricted_exposure("exp.b.unknown", "comp.b", 2, "aud.mystery"),
            ] {
                let mut mutated = ledger.clone();
                mutated
                    .partition_mut("comp.b")
                    .unwrap()
                    .append(concurrent_exp)
                    .unwrap();
                assert_stale_with(&snap, &index, &mutated, &comp_b_added);
            }

            let mut ledger_expected = ledger.clone();
            ledger_expected
                .register_expected_domain("comp.new_shared")
                .unwrap();
            assert_stale_with(
                &snap,
                &index,
                &ledger_expected,
                &StalenessReason::ApplicableDomainSetChanged {
                    added_domain_id: "comp.new_shared".to_owned(),
                },
            );

            let mut ledger_wm = ledger.clone();
            ledger_wm
                .set_watermark(DomainWatermark {
                    domain_id: "comp.new_wm".to_owned(),
                    min_expected_sequence: 1,
                    expected_head_digest: None,
                })
                .unwrap();
            assert_stale_with(
                &snap,
                &index,
                &ledger_wm,
                &StalenessReason::ApplicableDomainSetChanged {
                    added_domain_id: "comp.new_wm".to_owned(),
                },
            );

            let mut ledger_gen = ledger;
            ledger_gen.set_min_expected_overlap_generation(2).unwrap();
            assert_stale_with(
                &snap,
                &index,
                &ledger_gen,
                &StalenessReason::OverlapIndexGenerationChanged {
                    snapshot_generation: 1,
                    current_generation: 2,
                },
            );
        }

        /// Regression (`C-3`): Unprofiled edge-only audiences without alias-backed verified
        /// separation and unindexed `ExternalImportScope::Audiences` members must fail closed.
        #[test]
        fn c3_edge_only_audiences_and_unindexed_external_import_members_fail_closed() {
            let ledger_a = build_partitioned_ledger(&["domain.public", "comp.a"], &[]);

            // Part A1: Unprofiled edge-only endpoint in Forwarding edge blocks both target queries.
            let index_fwd_ghost = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![make_audience("aud.a", &[], &["comp.a"], &[], verified("a"))],
                edges: vec![OverlapEdge::Forwarding {
                    from_audience: "aud.edge_only".to_owned(),
                    to_audience: "aud.a".to_owned(),
                }],
            })
            .unwrap();
            for target in ["aud.a", "aud.edge_only"] {
                let outcome = resolve_history_snapshot(
                    &index_fwd_ghost,
                    &ledger_a,
                    &query_for(target, "comp.a"),
                )
                .unwrap();
                assert!(matches!(
                    outcome,
                    HistoryResolutionOutcome::Blocked {
                        verdict: ReleaseVerdict::Review,
                        ref reasons,
                        public_status: PublicReleaseStatus::Blocked { code: RELEASE_BLOCKED_CODE },
                    } if reasons.iter().any(|r| matches!(
                        r,
                        HistoryResolutionReason::AmbiguousAudienceOverlap { audience_id, .. }
                            if audience_id == "aud.edge_only"
                    ))
                ));
            }

            // Part A2: Unprofiled orphan Alias edge also fails closed with AmbiguousAudienceOverlap.
            let index_orphan_alias = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![make_audience("aud.a", &[], &["comp.a"], &[], verified("a"))],
                edges: vec![OverlapEdge::Alias {
                    from_audience: "aud.orphan_1".to_owned(),
                    to_audience: "aud.orphan_2".to_owned(),
                }],
            })
            .unwrap();
            assert!(matches!(
                resolve_history_snapshot(
                    &index_orphan_alias,
                    &ledger_a,
                    &query_for("aud.a", "comp.a")
                )
                .unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::AmbiguousAudienceOverlap { audience_id, .. }
                        if audience_id == "aud.orphan_1" || audience_id == "aud.orphan_2"
                ))
            ));

            // Part B: Unindexed member in ExternalImportScope::Audiences fails closed.
            let index_clean = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![
                    make_audience("aud.a", &[], &["comp.a"], &[], verified("a")),
                    make_audience("aud.b", &[], &["comp.b"], &[], verified("b")),
                ],
                edges: vec![],
            })
            .unwrap();
            let ledger_imp = build_partitioned_ledger(
                &["domain.public", "comp.a", "comp.b"],
                &[external_import_exposure(
                    "exp.b.imp.unknown_member",
                    "comp.b",
                    1,
                    "aud.b",
                    ExternalImportScope::Audiences {
                        audiences: BTreeSet::from([
                            "aud.b".to_owned(),
                            "aud.unindexed_member".to_owned(),
                        ]),
                    },
                )],
            );
            assert!(matches!(
                resolve_history_snapshot(&index_clean, &ledger_imp, &query_for("aud.a", "comp.a"))
                    .unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::UnindexedExposureAudience {
                        domain_id,
                        audience_id,
                    } if domain_id == "comp.b" && audience_id == "aud.unindexed_member"
                ))
            ));
        }

        fn compute_single_exposure_head(domain_id: &str, exp: &PriorExposureRecord) -> String {
            let genesis = domain_digest_hex(
                DOMAIN_HEAD_DOMAIN,
                &json!({ "domainId": domain_id, "sequence": 0, "kind": "genesis" }),
            )
            .unwrap();
            let exp_digest = exp.canonical_digest().unwrap();
            domain_digest_hex(
                DOMAIN_HEAD_DOMAIN,
                &json!({
                    "domainId": domain_id,
                    "prevHeadDigest": genesis,
                    "sequence": exp.sequence,
                    "exposureDigest": exp_digest,
                }),
            )
            .unwrap()
        }

        /// Regression (`C-7`): Work budget must be charged before SHA-256 partition chain
        /// verification, `RestrictedAggregate` must reject `WitnessAvailability::NotRequired`,
        /// and restored partitions must reject exposures whose `domain_id` disagrees with the
        /// owning partition even when the claimed head digest matches.
        #[test]
        fn c7_budget_charged_before_chain_hash_restricted_aggregate_requires_witness_and_domain_id_checked()
         {
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from(["domain.public".to_owned()]),
                audiences: vec![make_audience("aud.a", &[], &["comp.a"], &[], verified("a"))],
                edges: vec![],
            })
            .unwrap();

            // Part 1: Budget must be charged BEFORE verify_partition_chain hashes exposures.
            let restored_exposures: Vec<PriorExposureRecord> = (1..=20u64)
                .map(|seq| {
                    let mut exp = public_exposure(&format!("exp.b.{seq}"), "comp.a", seq, "aud.a");
                    if seq == 1 {
                        exp.policy_revision = 0;
                    }
                    exp
                })
                .collect();
            let mut ledger_budget = build_partitioned_ledger(&["domain.public"], &[]);
            ledger_budget
                .insert_partition(
                    LedgerPartition::from_restored_state(
                        "comp.a",
                        restored_exposures,
                        20,
                        "0".repeat(64),
                        PartitionRestoreState::Complete,
                    )
                    .unwrap(),
                )
                .unwrap();
            let mut req_budget = query_for("aud.a", "comp.a");
            req_budget.limits.max_work_steps = 30;
            let outcome_budget = resolve_history_snapshot(&index, &ledger_budget, &req_budget)
                .expect("budget check must trigger before verify_partition_chain");
            assert!(matches!(
                outcome_budget,
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::AnalysisBudgetExhausted { limit: "maxWorkSteps", .. }
                ))
            ));

            // Part 2: RestrictedAggregate with WitnessAvailability::NotRequired yields Review.
            let mut exp_no_wit = restricted_exposure("exp.no_wit", "comp.a", 1, "aud.a");
            exp_no_wit.witness = WitnessAvailability::NotRequired;
            let ledger_wit = build_partitioned_ledger(&["domain.public", "comp.a"], &[exp_no_wit]);
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger_wit, &query_for("aud.a", "comp.a"))
                    .unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::MissingExposureWitness { domain_id, exposure_id }
                        if domain_id == "comp.a" && exposure_id == "exp.no_wit"
                ))
            ));

            // Part 3: Restored partition with mismatched exp.domain_id fails even with valid head.
            let exp_wrong_dom = public_exposure("exp.wrong_dom", "comp.other", 1, "aud.a");
            let matching_head = compute_single_exposure_head("comp.a", &exp_wrong_dom);
            let mut ledger_dom = build_partitioned_ledger(&["domain.public"], &[]);
            ledger_dom
                .insert_partition(
                    LedgerPartition::from_restored_state(
                        "comp.a",
                        vec![exp_wrong_dom],
                        1,
                        matching_head,
                        PartitionRestoreState::Complete,
                    )
                    .unwrap(),
                )
                .unwrap();
            assert!(matches!(
                resolve_history_snapshot(&index, &ledger_dom, &query_for("aud.a", "comp.a"))
                    .unwrap(),
                HistoryResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(
                    r,
                    HistoryResolutionReason::CorruptedDomainHead { domain_id }
                        if domain_id == "comp.a"
                ))
            ));
        }

        fn assert_blocked_review_with(
            outcome: &HistoryResolutionOutcome,
            pred: impl Fn(&HistoryResolutionReason) -> bool,
            context: &str,
        ) {
            let HistoryResolutionOutcome::Blocked {
                verdict,
                reasons,
                public_status,
            } = outcome
            else {
                panic!("{context}: expected Blocked(Review), got {outcome:?}");
            };
            assert_eq!(*verdict, ReleaseVerdict::Review, "{context}");
            assert_eq!(
                *public_status,
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE,
                },
                "{context}"
            );
            assert!(
                reasons.iter().any(pred),
                "{context}: expected matching reason, got {reasons:?}"
            );
        }

        /// Regression (`CB-1` Part A): Sharing a non-public `candidate_composition_domain`
        /// connects audiences symmetrically into `resolved_audiences` without breaking normal
        /// exclusion on `excluded_only` partitions made applicable by targeted `ExternalImport`.
        #[test]
        fn cb1_shared_private_candidate_domain_connects_closure_and_preserves_excluded_imports() {
            let index = forwarding_index(1, &["alpha", "beta"], &[]);

            let ledger_shared_candidate = build_partitioned_ledger(
                &["domain.public", "comp.alpha", "comp.beta"],
                &[restricted_exposure(
                    "exp.beta.priv.1",
                    "comp.beta",
                    1,
                    "aud.beta",
                )],
            );
            let HistoryResolutionOutcome::Resolved(snap) = resolve_history_snapshot(
                &index,
                &ledger_shared_candidate,
                &query_for("aud.alpha", "comp.beta"),
            )
            .unwrap() else {
                panic!("expected resolved snapshot when candidate shares private domain comp.beta");
            };
            assert!(snap.descriptor().resolved_audiences().contains("aud.alpha"));
            assert!(snap.descriptor().resolved_audiences().contains("aud.beta"));
            assert!(
                !snap
                    .descriptor()
                    .excluded_disjoint_audiences()
                    .contains("aud.beta")
            );
            assert!(
                snap.descriptor()
                    .included_exposure_ids()
                    .contains("exp.beta.priv.1")
            );

            // Excluded-only partition becoming applicable via targeted ExternalImport
            // still excludes aud.beta's private exposures without false AmbiguousAudienceOverlap.
            let ledger_excluded_import = build_partitioned_ledger(
                &["domain.public", "comp.alpha", "comp.beta"],
                &[
                    external_import_exposure(
                        "exp.beta.imp.alpha",
                        "comp.beta",
                        1,
                        "aud.beta",
                        ExternalImportScope::Audiences {
                            audiences: BTreeSet::from(["aud.alpha".to_owned()]),
                        },
                    ),
                    restricted_exposure("exp.beta.priv.2", "comp.beta", 2, "aud.beta"),
                ],
            );
            assert_resolved_matches(
                &index,
                &ledger_excluded_import,
                &query_for("aud.alpha", "comp.alpha"),
                &ExpectedResolution {
                    included_audiences: &["aud.alpha"],
                    excluded_audiences: &["aud.beta"],
                    included_exposures: &["exp.beta.imp.alpha"],
                    excluded_exposures: &["exp.beta.priv.2"],
                },
            );
        }

        /// Regression (`CB-1` Part B): Any non-public exposure (`FullDisclosure` /
        /// `RestrictedAggregate`) in a non-public domain owned by `resolved_audiences` for an
        /// audience outside `resolved_audiences` fails closed with `AmbiguousAudienceOverlap`.
        #[test]
        fn cb1_non_public_exposure_for_outside_audience_in_resolved_private_domain_yields_review() {
            let index = forwarding_index(1, &["alpha", "beta"], &[]);

            let ledger_cross_priv = build_partitioned_ledger(
                &["domain.public", "comp.alpha", "comp.beta"],
                &[restricted_exposure(
                    "exp.alpha.leaked_beta",
                    "comp.alpha",
                    1,
                    "aud.beta",
                )],
            );
            let cross_outcome = resolve_history_snapshot(
                &index,
                &ledger_cross_priv,
                &query_for("aud.alpha", "comp.alpha"),
            )
            .unwrap();
            assert_blocked_review_with(
                &cross_outcome,
                |r| {
                    matches!(
                        r,
                        HistoryResolutionReason::AmbiguousAudienceOverlap { audience_id, .. }
                            if audience_id == "aud.beta"
                    )
                },
                "CB-1 owned private domain",
            );

            let ledger_unlisted = build_partitioned_ledger(
                &[
                    "domain.public",
                    "comp.alpha",
                    "comp.beta",
                    "comp.unlisted_priv",
                ],
                &[build_exposure(ExposureSpec {
                    id: "exp.unlisted.full",
                    domain: "comp.unlisted_priv",
                    sequence: 1,
                    audience: "aud.beta",
                    policy_id: "pol.beta",
                    policy_revision: 1,
                    mode: ReleaseMode::FullDisclosure,
                    kind: ExposureKind::FullDisclosure,
                })],
            );
            let unlisted_outcome = resolve_history_snapshot(
                &index,
                &ledger_unlisted,
                &query_for("aud.alpha", "comp.unlisted_priv"),
            )
            .unwrap();
            assert_blocked_review_with(
                &unlisted_outcome,
                |r| {
                    matches!(
                        r,
                        HistoryResolutionReason::AmbiguousAudienceOverlap { audience_id, .. }
                            if audience_id == "aud.beta"
                    )
                },
                "CB-1 unlisted candidate private domain",
            );
        }

        fn import_record_with(
            source_publisher: &str,
            approval: ExternalImportApproval,
            scope: ExternalImportScope,
        ) -> PriorExposureRecord {
            build_exposure(ExposureSpec {
                id: "exp.imp",
                domain: "comp.a",
                sequence: 1,
                audience: "aud.a",
                policy_id: "pol.a",
                policy_revision: 1,
                mode: ReleaseMode::RestrictedAggregate,
                kind: ExposureKind::ExternalImport {
                    source_publisher: source_publisher.to_owned(),
                    approval,
                    scope,
                },
            })
        }

        /// Regression (`CB-3`): `validate_exposure_record` must reject empty, whitespace-only,
        /// or NUL-containing nested witness and external-import identifiers.
        #[test]
        fn cb3_validate_exposure_record_rejects_invalid_nested_witness_and_import_identifiers() {
            let mut bad_wit_id = restricted_exposure("exp.1", "comp.a", 1, "aud.a");
            bad_wit_id.kind = ExposureKind::RestrictedAggregate {
                membership_witness_id: "   ".to_owned(),
            };
            let mut bad_wit_digest = restricted_exposure("exp.2", "comp.a", 1, "aud.a");
            bad_wit_digest.witness = WitnessAvailability::Present {
                witness_digest: "abc\0def".to_owned(),
            };
            let mut bad_missing_detail = restricted_exposure("exp.3", "comp.a", 1, "aud.a");
            bad_missing_detail.witness = WitnessAvailability::Missing {
                detail: String::new(),
            };

            let valid_approved = || ExternalImportApproval::Approved {
                approval_id: "appr.1".to_owned(),
                approved_by: "ken.policy-owner.synthetic/v1".to_owned(),
            };
            let valid_scope = || ExternalImportScope::Audiences {
                audiences: BTreeSet::from(["aud.a".to_owned()]),
            };

            let bad_cases = [
                ("membership_witness_id", bad_wit_id),
                ("witness_digest", bad_wit_digest),
                ("witness.missing.detail", bad_missing_detail),
                (
                    "source_publisher",
                    import_record_with(" ", valid_approved(), valid_scope()),
                ),
                (
                    "approval_id",
                    import_record_with(
                        "ext.pub/v1",
                        ExternalImportApproval::Approved {
                            approval_id: String::new(),
                            approved_by: "ken.policy-owner.synthetic/v1".to_owned(),
                        },
                        valid_scope(),
                    ),
                ),
                (
                    "approved_by",
                    import_record_with(
                        "ext.pub/v1",
                        ExternalImportApproval::Approved {
                            approval_id: "appr.1".to_owned(),
                            approved_by: "owner\0bad".to_owned(),
                        },
                        valid_scope(),
                    ),
                ),
                (
                    "unverified_detail",
                    import_record_with(
                        "ext.pub/v1",
                        ExternalImportApproval::Unverified {
                            detail: " \t ".to_owned(),
                        },
                        valid_scope(),
                    ),
                ),
                (
                    "scope_audiences",
                    import_record_with(
                        "ext.pub/v1",
                        valid_approved(),
                        ExternalImportScope::Audiences {
                            audiences: BTreeSet::from(["aud.a".to_owned(), String::new()]),
                        },
                    ),
                ),
            ];

            for (label, record) in bad_cases {
                assert!(
                    matches!(
                        record.canonical_digest(),
                        Err(HistoryError::InvalidIdentifier { .. })
                    ),
                    "expected InvalidIdentifier from canonical_digest for {label}"
                );
                let mut part = LedgerPartition::empty("comp.a").unwrap();
                assert!(
                    matches!(
                        part.append(record),
                        Err(HistoryError::InvalidIdentifier { .. })
                    ),
                    "expected InvalidIdentifier from append for {label}"
                );
            }
        }

        /// Regression (`CR-1`): `ProtectedHistoryLedger::set_watermark` must preserve the
        /// existing high-water sequence and pinned digest rather than allowing regression.
        #[test]
        fn cr1_set_watermark_preserves_monotonic_high_water_sequence_and_pinned_digest() {
            let index = forwarding_index(1, &["a"], &[]);
            let mut ledger = build_partitioned_ledger(
                &["domain.public", "comp.a"],
                &[restricted_exposure("exp.a.1", "comp.a", 1, "aud.a")],
            );
            let digest_seq_2 = "2".repeat(64);
            let digest_seq_1 = "1".repeat(64);

            // Equal-sequence upgrade fills in expected_head_digest when previously None.
            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.a".to_owned(),
                    min_expected_sequence: 2,
                    expected_head_digest: None,
                })
                .unwrap();
            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.a".to_owned(),
                    min_expected_sequence: 2,
                    expected_head_digest: Some(digest_seq_2.clone()),
                })
                .unwrap();

            // Regressing update to sequence 1 must not downgrade the high-water mark.
            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.a".to_owned(),
                    min_expected_sequence: 1,
                    expected_head_digest: Some(digest_seq_1),
                })
                .unwrap();
            let wm = ledger.watermarks().get("comp.a").unwrap();
            assert_eq!(wm.min_expected_sequence, 2);
            assert_eq!(
                wm.expected_head_digest.as_deref(),
                Some(digest_seq_2.as_str())
            );

            // Equal-sequence update without digest or with conflicting digest keeps pinned digest.
            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.a".to_owned(),
                    min_expected_sequence: 2,
                    expected_head_digest: None,
                })
                .unwrap();
            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.a".to_owned(),
                    min_expected_sequence: 2,
                    expected_head_digest: Some("f".repeat(64)),
                })
                .unwrap();
            let wm_after_eq = ledger.watermarks().get("comp.a").unwrap();
            assert_eq!(wm_after_eq.min_expected_sequence, 2);
            assert_eq!(
                wm_after_eq.expected_head_digest.as_deref(),
                Some(digest_seq_2.as_str())
            );

            // LedgerOnly query against sequence 1 must still detect UnexplainedHistoryDrop.
            let drop_outcome =
                resolve_history_snapshot(&index, &ledger, &query_for("aud.a", "comp.a")).unwrap();
            assert_blocked_review_with(
                &drop_outcome,
                |r| {
                    matches!(
                        r,
                        HistoryResolutionReason::UnexplainedHistoryDrop {
                            domain_id,
                            expected_min_sequence: 2,
                            observed_sequence: 1,
                        } if domain_id == "comp.a"
                    )
                },
                "CR-1 drop check",
            );

            // Advancing watermark monotonically to sequence 3 replaces the checkpoint.
            let digest_seq_3 = "3".repeat(64);
            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.a".to_owned(),
                    min_expected_sequence: 3,
                    expected_head_digest: Some(digest_seq_3.clone()),
                })
                .unwrap();
            let wm_adv = ledger.watermarks().get("comp.a").unwrap();
            assert_eq!(wm_adv.min_expected_sequence, 3);
            assert_eq!(
                wm_adv.expected_head_digest.as_deref(),
                Some(digest_seq_3.as_str())
            );
        }

        /// Regression (`CR-2` Part A): Missing or unhealthy partitions owned by verified-disjoint
        /// audiences must NOT be silently excluded in `resolve_history_snapshot` or
        /// `check_freshness`.
        #[test]
        fn cr2_missing_or_unhealthy_excluded_partition_fails_closed_in_resolve_and_freshness() {
            let index = forwarding_index(1, &["alpha", "beta"], &[]);
            let ledger = build_partitioned_ledger(
                &["domain.public", "comp.alpha", "comp.beta"],
                &[restricted_exposure(
                    "exp.beta.priv.1",
                    "comp.beta",
                    1,
                    "aud.beta",
                )],
            );

            let req = query_for("aud.alpha", "comp.alpha");
            let HistoryResolutionOutcome::Resolved(baseline) =
                resolve_history_snapshot(&index, &ledger, &req).unwrap()
            else {
                panic!("healthy disjoint baseline must resolve");
            };
            assert!(
                !baseline
                    .descriptor()
                    .applicable_domain_heads()
                    .contains_key("comp.beta")
            );
            assert_eq!(
                baseline.check_freshness(&index, &ledger).unwrap(),
                SnapshotFreshness::Fresh
            );

            let mut ledger_missing = ledger.clone();
            ledger_missing.remove_partition("comp.beta");
            let missing_outcome = resolve_history_snapshot(&index, &ledger_missing, &req).unwrap();
            assert_blocked_review_with(
                &missing_outcome,
                |r| {
                    matches!(
                        r,
                        HistoryResolutionReason::MissingLedgerPartition { domain_id }
                            if domain_id == "comp.beta"
                    )
                },
                "CR-2 missing excluded partition",
            );
            assert_stale_with(
                &baseline,
                &index,
                &ledger_missing,
                &StalenessReason::DomainPartitionMissing {
                    domain_id: "comp.beta".to_owned(),
                },
            );

            let mut ledger_incomplete = ledger;
            ledger_incomplete
                .partition_mut("comp.beta")
                .unwrap()
                .set_restore_state(PartitionRestoreState::IncompleteRestore {
                    expected_sequence: 2,
                    restored_sequence: 1,
                });
            let incomplete_outcome =
                resolve_history_snapshot(&index, &ledger_incomplete, &req).unwrap();
            assert_blocked_review_with(
                &incomplete_outcome,
                |r| {
                    matches!(
                        r,
                        HistoryResolutionReason::IncompleteRestore {
                            domain_id,
                            expected_sequence: 2,
                            restored_sequence: 1,
                        } if domain_id == "comp.beta"
                    )
                },
                "CR-2 incomplete excluded partition",
            );
            assert_stale_with(
                &baseline,
                &index,
                &ledger_incomplete,
                &StalenessReason::DomainPartitionUnhealthy {
                    domain_id: "comp.beta".to_owned(),
                },
            );
        }

        /// Regression (`CR-2` Part B): Watermark history drops on `Complete` partitions owned by
        /// verified-disjoint audiences must fail closed under `LedgerOnly` and `check_freshness`.
        #[test]
        fn cr2_watermarked_drop_on_excluded_partition_fails_closed_in_resolve_and_freshness() {
            let index = forwarding_index(1, &["alpha", "beta"], &[]);
            let mut ledger = build_partitioned_ledger(
                &["domain.public", "comp.alpha", "comp.beta"],
                &[restricted_exposure(
                    "exp.beta.priv.1",
                    "comp.beta",
                    1,
                    "aud.beta",
                )],
            );
            let req = query_for("aud.alpha", "comp.alpha");
            let HistoryResolutionOutcome::Resolved(baseline) =
                resolve_history_snapshot(&index, &ledger, &req).unwrap()
            else {
                panic!("healthy disjoint baseline must resolve");
            };

            ledger
                .set_watermark(DomainWatermark {
                    domain_id: "comp.beta".to_owned(),
                    min_expected_sequence: 2,
                    expected_head_digest: None,
                })
                .unwrap();
            let dropped_outcome = resolve_history_snapshot(&index, &ledger, &req).unwrap();
            assert_blocked_review_with(
                &dropped_outcome,
                |r| {
                    matches!(
                        r,
                        HistoryResolutionReason::UnexplainedHistoryDrop {
                            domain_id,
                            expected_min_sequence: 2,
                            observed_sequence: 1,
                        } if domain_id == "comp.beta"
                    )
                },
                "CR-2 watermark drop on excluded partition",
            );
            assert_stale_with(
                &baseline,
                &index,
                &ledger,
                &StalenessReason::DomainPartitionUnhealthy {
                    domain_id: "comp.beta".to_owned(),
                },
            );
        }

        fn oversized_nested_exposure_cases(big: &str) -> Vec<(&'static str, PriorExposureRecord)> {
            let mut big_wit_id = restricted_exposure("e1", "comp.a", 1, "aud.a");
            big_wit_id.kind = ExposureKind::RestrictedAggregate {
                membership_witness_id: big.to_owned(),
            };
            let mut big_wit_digest = restricted_exposure("e2", "comp.a", 1, "aud.a");
            big_wit_digest.witness = WitnessAvailability::Present {
                witness_digest: big.to_owned(),
            };
            let big_import = import_record_with(
                big,
                ExternalImportApproval::Approved {
                    approval_id: "a1".to_owned(),
                    approved_by: "owner".to_owned(),
                },
                ExternalImportScope::GlobalPublic,
            );
            let mut big_summary = public_exposure("e4", "comp.a", 1, "aud.a");
            big_summary.release_summary = Some(PriorReleaseSummary {
                release_id: "r1".to_owned(),
                dataset_id: "d1".to_owned(),
                exposed_fields: BTreeSet::from([SourceFieldRef::new("Rel", "f")]),
                exposed_quasi_fields: BTreeSet::new(),
                exposed_domains: BTreeSet::from(["dom".to_owned()]),
                stable_references: BTreeSet::from([StableReference {
                    kind: StableReferenceKind::Pseudonym,
                    domain: big.to_owned(),
                    label: "lbl".to_owned(),
                    value_fingerprint: None,
                    source_fields: BTreeSet::new(),
                }]),
            });
            vec![
                ("membership_witness_id", big_wit_id),
                ("witness_digest", big_wit_digest),
                ("external_import.source_publisher", big_import),
                ("release_summary.stable_references", big_summary),
            ]
        }

        /// Regression (`CR-3`): Byte-budget accounting must include variable-size nested fields
        /// (`kind`, `witness`, `release_summary`) and enforce `max_bytes` before hashing/cloning.
        #[test]
        fn cr3_byte_budget_accounts_for_nested_kind_witness_and_release_summary_before_clone() {
            let index = forwarding_index(1, &["a"], &[]);
            let big = "x".repeat(4_096);

            for (label, exp) in oversized_nested_exposure_cases(&big) {
                let ledger = build_partitioned_ledger(&["domain.public", "comp.a"], &[exp]);
                let mut req = query_for("aud.a", "comp.a");
                req.limits.max_bytes = 1_024;
                let outcome = resolve_history_snapshot(&index, &ledger, &req).unwrap();
                assert_blocked_review_with(
                    &outcome,
                    |r| {
                        matches!(
                            r,
                            HistoryResolutionReason::AnalysisBudgetExhausted {
                                limit: "maxBytes",
                                ..
                            }
                        )
                    },
                    label,
                );
            }

            // Prove max_bytes is enforced BEFORE verify_partition_chain inspects/hashes records.
            let mut bad_rev_big = restricted_exposure("e5", "comp.a", 1, "aud.a");
            bad_rev_big.kind = ExposureKind::RestrictedAggregate {
                membership_witness_id: big,
            };
            bad_rev_big.policy_revision = 0;
            let mut ledger_precheck = build_partitioned_ledger(&["domain.public"], &[]);
            ledger_precheck
                .insert_partition(
                    LedgerPartition::from_restored_state(
                        "comp.a",
                        vec![bad_rev_big],
                        1,
                        "0".repeat(64),
                        PartitionRestoreState::Complete,
                    )
                    .unwrap(),
                )
                .unwrap();
            let mut req = query_for("aud.a", "comp.a");
            req.limits.max_bytes = 1_024;
            let outcome = resolve_history_snapshot(&index, &ledger_precheck, &req)
                .expect("max_bytes check must run before verify_partition_chain");
            assert_blocked_review_with(
                &outcome,
                |r| {
                    matches!(
                        r,
                        HistoryResolutionReason::AnalysisBudgetExhausted {
                            limit: "maxBytes",
                            ..
                        }
                    )
                },
                "CR-3 precheck",
            );
        }
    }
}
