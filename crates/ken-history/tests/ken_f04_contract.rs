//! Contract tests for `F04` — Reconstruct coverage from an authorized source inventory
//! (`RFC 10`: `EF02`, `EF04`).
//!
//! Structured into `ken_f04_contract::golden` and `ken_f04_contract::boundary` so
//! `cargo test --test ken_f04_contract`, `cargo test ken_f04_contract::golden`, and
//! `cargo test ken_f04_contract::boundary` run the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f04_contract {
    use std::collections::BTreeMap;

    use ken_canon::ExactInt;
    use ken_compiler::evidence::{
        AuthorityKind, CanonicalValue, CompletenessKind, ContentRef, CoverageWitness,
        DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits, FieldEquality,
        FieldInterval, FieldNullConstraint, NullConstraintKind, PopulationDomain, TemporalAxis,
        TypedFieldRef, WitnessCheckResult, canonical_witness_json, decode_coverage_manifest_json,
        decode_coverage_witness_json, validate_coverage_manifest, validate_coverage_witness,
        witness_digest_hex,
    };
    use ken_compiler::{Layer, SemanticType, TemporalRole};
    use ken_history::coverage::{
        AuthoritativeInventory, CoverageError, DEFAULT_VERIFIER_PROFILE_ID,
        PARLEY_ADAPTER_ISSUER_ID, PARLEY_RESOLVER_VERSION, ReconstructionAuthority,
        ReconstructionRequest, SegmentSpec, SubjectBinding, build_reconstructed_coverage_manifest,
        parse_authoritative_inventory_json, pin_authoritative_inventory,
        pin_authoritative_inventory_from_manifest, reconstruct_segment_coverage,
        serialize_authoritative_inventory_jcs, verify_reconstructed_witness,
    };
    use ken_history::{
        CaptureInput, CutFileSource, CutManifestError, ResolutionDisposition, capture_manifest,
        scan_verified_cut, verify_manifest,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, IfAbsent, UnixNanos};
    use serde::Deserialize;

    const FIXTURE_JSON: &str =
        include_str!("../../../fixtures/gh-profile/f04_authoritative_inventory.json");

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        logical_name: String,
        source: CutFileSource,
        lines: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureAppend {
        logical_name: String,
        line: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct F04Fixture {
        namespace: String,
        authority_id: String,
        relation: String,
        grain: Vec<String>,
        cut1_files: Vec<FixtureFile>,
        cut2_correction_append: FixtureAppend,
    }

    fn load_fixture() -> F04Fixture {
        serde_json::from_str(FIXTURE_JSON).expect("parse F04 fixture JSON")
    }

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn fs_with_files(files: &[(&str, &[u8])]) -> MemoryFilesystem {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        for (path, bytes) in files {
            if let Some((parent, _)) = path.rsplit_once('/')
                && !parent.is_empty()
            {
                fs.create_dir_all(parent, Access::Default)
                    .expect("create parent dir");
            }
            fs.create_new(path, bytes, Access::Default)
                .expect("create file");
        }
        fs
    }

    fn mount_cut1(fixture: &F04Fixture, root: &str) -> (MemoryFilesystem, Vec<CaptureInput>) {
        let mut owned_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut inputs = Vec::new();
        for f in &fixture.cut1_files {
            let mut bytes = Vec::new();
            for line in &f.lines {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
            }
            let path = format!("{root}/{}", f.logical_name);
            owned_files.push((path.clone(), bytes));
            inputs.push(CaptureInput {
                logical_name: f.logical_name.clone(),
                path,
                source: f.source,
            });
        }
        let borrowed: Vec<(&str, &[u8])> = owned_files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        (fs_with_files(&borrowed), inputs)
    }

    fn gh_profile_fields() -> Vec<TypedFieldRef> {
        vec![
            TypedFieldRef {
                field_id: "day".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("day".to_owned()),
                currency: None,
                temporal_role: Some(TemporalRole::EventTime),
            },
            TypedFieldRef {
                field_id: "repo".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("id".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "observed_at".to_owned(),
                semantic_type: SemanticType::Timestamp,
                unit: None,
                currency: None,
                temporal_role: Some(TemporalRole::ObservationTime),
            },
            TypedFieldRef {
                field_id: "commits".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "views".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "clones".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "unique_visitors".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "unique_cloners".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
        ]
    }

    fn default_subject_binding() -> SubjectBinding {
        SubjectBinding {
            resolver_version: PARLEY_RESOLVER_VERSION.to_owned(),
            catalog_digest: hex64('2'),
            evidence_catalog_digest: Some(hex64('3')),
            numeric_profile_id: "bunny.exact/v1".to_owned(),
            numeric_profile_digest: hex64('4'),
            execution_profile: "ken.exec/v1".to_owned(),
            authorization_scope: "scope:gh-profile:public".to_owned(),
        }
    }

    fn default_authority() -> ReconstructionAuthority {
        ReconstructionAuthority {
            issuer_id: PARLEY_ADAPTER_ISSUER_ID.to_owned(),
            verifier_profile_id: DEFAULT_VERIFIER_PROFILE_ID.to_owned(),
            trust_snapshot_digest: Some(hex64('f')),
            valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
            valid_until: Some("2026-12-31T23:59:59Z".to_owned()),
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
        }
    }

    fn ken_day_slice_request(
        segment_id: &str,
        witness_id: &str,
        lower_day: &str,
        upper_day: &str,
    ) -> ReconstructionRequest {
        let fixture = load_fixture();
        ReconstructionRequest {
            segment_spec: SegmentSpec {
                segment_id: segment_id.to_owned(),
                witness_id: witness_id.to_owned(),
                layer: Layer::Silver,
                relation: fixture.relation,
                grain: fixture.grain,
                fields: gh_profile_fields(),
                domain: PopulationDomain {
                    equalities: vec![FieldEquality {
                        field_id: "repo".to_owned(),
                        value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                    }],
                    key_sets: vec![],
                    intervals: vec![FieldInterval {
                        field_id: "day".to_owned(),
                        lower_inclusive: Some(CanonicalValue::String(lower_day.to_owned())),
                        upper_exclusive: Some(CanonicalValue::String(upper_day.to_owned())),
                    }],
                    null_constraints: vec![],
                    temporal_role: Some(TemporalRole::EventTime),
                    unrestricted: false,
                },
                temporal_axis: Some(TemporalAxis {
                    field_id: "day".to_owned(),
                    temporal_role: TemporalRole::EventTime,
                }),
            },
            subject_binding: default_subject_binding(),
            authority: default_authority(),
        }
    }

    fn sum_exact_views(rows: &[ken_history::coverage::ReconstructedSilverRow]) -> i128 {
        rows.iter()
            .map(|r| match r.values.get("views") {
                Some(CanonicalValue::ExactInt(v)) => v
                    .as_str()
                    .parse::<i128>()
                    .expect("views exact int parses as i128"),
                other => panic!("expected ExactInt views, got {other:?}"),
            })
            .sum()
    }

    fn permute_indices(n: usize) -> Vec<Vec<usize>> {
        fn heap(k: usize, arr: &mut [usize], out: &mut Vec<Vec<usize>>) {
            if k == 1 {
                out.push(arr.to_vec());
                return;
            }
            heap(k - 1, arr, out);
            for i in 0..(k - 1) {
                if k.is_multiple_of(2) {
                    arr.swap(i, k - 1);
                } else {
                    arr.swap(0, k - 1);
                }
                heap(k - 1, arr, out);
            }
        }
        let mut results = Vec::new();
        let mut current: Vec<usize> = (0..n).collect();
        heap(n, &mut current, &mut results);
        results
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn shuffle<T>(&mut self, slice: &mut [T]) {
            for i in (1..slice.len()).rev() {
                let bound = u64::try_from(i + 1).expect("len fits u64");
                let j = usize::try_from(self.next_u64() % bound).expect("idx fits usize");
                slice.swap(i, j);
            }
        }
    }

    mod golden {
        use super::*;

        #[test]
        fn empty_complete_day_has_verified_reconstructed_witness_with_zero_ken_rows() {
            // Oracle: RFC 10 §2 + EF02 + F04 golden acceptance ("An empty complete day has a
            // witness even with no KEN rows").
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);

            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin Cut 1 authoritative inventory");
            let inv_jcs =
                serialize_authoritative_inventory_jcs(&inventory).expect("serialize inventory");
            let inv_roundtrip =
                parse_authoritative_inventory_json(&inv_jcs).expect("parse inventory");
            assert_eq!(inv_roundtrip, inventory);

            let manifest =
                capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture Cut 1 manifest");
            let native_scanned =
                scan_verified_cut(&fs, root, &manifest).expect("native scan cut identity");

            let req = ken_day_slice_request(
                "seg-ken-2026-01-03",
                "wit-ken-2026-01-03",
                "2026-01-03",
                "2026-01-04",
            );
            let reconstructed =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &req)
                    .expect("reconstruct empty day 2026-01-03");

            assert!(
                reconstructed.rows.is_empty(),
                "expected 0 KEN rows on 2026-01-03, got {:?}",
                reconstructed.rows
            );
            // Native cut identity must remain unchanged (F04 Contracts touched).
            assert_eq!(reconstructed.cut_id, native_scanned.cut_id);
            assert_eq!(
                reconstructed.witness.subject.native_cut_digest,
                native_scanned.cut_id
            );
            assert_eq!(reconstructed.witness.subject.namespace, fixture.namespace);
            assert_eq!(reconstructed.witness.subject.provider_kind, "parley-vous");
            assert_eq!(
                reconstructed.segment.completeness_kind,
                CompletenessKind::EmptyCompleteRange
            );
            assert_eq!(
                reconstructed.witness.claim_kind,
                CompletenessKind::EmptyCompleteRange
            );
            assert_eq!(
                reconstructed.witness.check_result,
                WitnessCheckResult::Verified
            );
            assert_eq!(
                reconstructed.witness.authority_ref.authority_kind,
                AuthorityKind::Reconstructed
            );
            assert_eq!(
                reconstructed.witness.covered_content_digests,
                vec![reconstructed.segment_content_digest.clone()]
            );
            assert_eq!(
                reconstructed.segment.content_ref,
                ContentRef::Local {
                    content_digest: reconstructed.segment_content_digest.clone(),
                    byte_length: u64::try_from(reconstructed.segment_payload_jcs.len())
                        .expect("payload fits u64"),
                }
            );
            assert_eq!(
                reconstructed.witness.witness_digest.as_deref(),
                Some(reconstructed.witness_digest.as_str())
            );

            // Validate and round-trip through F01 canonical witness codec.
            validate_coverage_witness(&reconstructed.witness, &EvidenceLimits::DEFAULT)
                .expect("witness satisfies F01 schema");
            let canonical_json =
                canonical_witness_json(&reconstructed.witness).expect("canonical witness JSON");
            let decoded =
                decode_coverage_witness_json(&canonical_json).expect("decode canonical witness");
            assert_eq!(
                witness_digest_hex(&decoded).expect("recompute digest"),
                reconstructed.witness_digest
            );

            // Re-verification against authoritative inventory succeeds.
            let verified = verify_reconstructed_witness(
                &fs,
                root,
                &inventory,
                &manifest,
                &req,
                &reconstructed.witness,
            )
            .expect("verify freshly reconstructed empty-day witness");
            assert_eq!(verified.witness_digest, reconstructed.witness_digest);
        }

        #[test]
        fn two_day_and_three_day_ken_slices_resolve_330_views_and_manifest_binds_segments() {
            // Oracle: RFC 10 worked example (240 + 90 = 330 across Jan 1–2 and Jan 1–3 when Jan 3 is empty).
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);
            let manifest = capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture");
            let inventory =
                pin_authoritative_inventory_from_manifest(&fixture.authority_id, &manifest)
                    .expect("pin from manifest");

            let req_two_day = ken_day_slice_request(
                "seg-ken-2026-01-01..03",
                "wit-ken-2026-01-01..03",
                "2026-01-01",
                "2026-01-03",
            );
            let req_day3 = ken_day_slice_request(
                "seg-ken-2026-01-03..04",
                "wit-ken-2026-01-03..04",
                "2026-01-03",
                "2026-01-04",
            );
            let req_three_day = ken_day_slice_request(
                "seg-ken-2026-01-01..04",
                "wit-ken-2026-01-01..04",
                "2026-01-01",
                "2026-01-04",
            );

            let cov_two =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &req_two_day)
                    .expect("two-day coverage");
            let cov_day3 =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &req_day3)
                    .expect("day3 empty coverage");
            let cov_three =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &req_three_day)
                    .expect("three-day coverage");

            assert_eq!(cov_two.rows.len(), 2);
            assert_eq!(sum_exact_views(&cov_two.rows), 330);
            assert_eq!(cov_two.witness.claim_kind, CompletenessKind::CompleteRange);

            assert_eq!(cov_day3.rows.len(), 0);
            assert_eq!(
                cov_day3.witness.claim_kind,
                CompletenessKind::EmptyCompleteRange
            );

            assert_eq!(cov_three.rows.len(), 2);
            assert_eq!(sum_exact_views(&cov_three.rows), 330);
            assert_eq!(
                cov_three.witness.claim_kind,
                CompletenessKind::CompleteRange
            );

            // Both slices from the same cut & inventory share the exact same EvidenceSubject.
            assert_eq!(cov_two.witness.subject, cov_day3.witness.subject);
            assert_eq!(cov_two.witness.subject, cov_three.witness.subject);

            // Build a canonical RFC 10 CoverageManifest covering both day1–2 and empty day3.
            let cov_manifest = build_reconstructed_coverage_manifest(
                PARLEY_ADAPTER_ISSUER_ID,
                DEFAULT_VERIFIER_PROFILE_ID,
                &[cov_two.clone(), cov_day3.clone()],
            )
            .expect("build coverage manifest");
            validate_coverage_manifest(&cov_manifest, &EvidenceLimits::DEFAULT)
                .expect("coverage manifest validates");
            assert_eq!(cov_manifest.segments.len(), 2);
            assert_eq!(cov_manifest.coverage_claims.len(), 2);
            assert!(
                cov_manifest
                    .coverage_claims
                    .iter()
                    .all(|c| c.establishment_kind == EstablishmentKind::Reconstructed)
            );
            let manifest_json =
                serde_json::to_string(&cov_manifest).expect("serialize coverage manifest");
            let decoded =
                decode_coverage_manifest_json(&manifest_json).expect("decode coverage manifest");
            assert_eq!(decoded.manifest_digest, cov_manifest.manifest_digest);
        }

        #[test]
        fn relocation_and_input_order_permutations_produce_zero_segment_or_witness_drift() {
            // Oracle: F04 Risk ("Monitor reconstructed segment drift after relocation under the
            // same cut") + Fuzz/stress ("Vary input ordering, move paths").
            let fixture = load_fixture();
            let roots = ["/mount-a", "/relocated/deep/mount-b", "/sandbox/c"];
            let req = ken_day_slice_request(
                "seg-ken-three-day",
                "wit-ken-three-day",
                "2026-01-01",
                "2026-01-04",
            );

            let (fs0, inputs0) = mount_cut1(&fixture, roots[0]);
            let base_inv = pin_authoritative_inventory(
                &fs0,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs0,
            )
            .expect("pin baseline inventory");
            let base_manifest =
                capture_manifest(&fs0, &fixture.namespace, &inputs0).expect("capture baseline");
            let baseline =
                reconstruct_segment_coverage(&fs0, roots[0], &base_inv, &base_manifest, &req)
                    .expect("reconstruct baseline");

            // Exhaustively test all 4! = 24 permutations across every relocated mount root.
            for root in roots {
                let (fs, inputs) = mount_cut1(&fixture, root);
                for perm in permute_indices(inputs.len()) {
                    let ordered: Vec<CaptureInput> =
                        perm.into_iter().map(|i| inputs[i].clone()).collect();
                    let inv = pin_authoritative_inventory(
                        &fs,
                        &fixture.namespace,
                        &fixture.authority_id,
                        &ordered,
                    )
                    .expect("pin permuted inventory");
                    let manifest =
                        capture_manifest(&fs, &fixture.namespace, &ordered).expect("capture perm");
                    let cov = reconstruct_segment_coverage(&fs, root, &inv, &manifest, &req)
                        .expect("reconstruct permuted relocated cut");

                    assert_eq!(inv, base_inv, "inventory drifted at root {root}");
                    assert_eq!(manifest, base_manifest, "manifest drifted at root {root}");
                    assert_eq!(cov.cut_id, baseline.cut_id, "cut_id drifted at root {root}");
                    assert_eq!(cov.rows, baseline.rows, "rows drifted at root {root}");
                    assert_eq!(
                        cov.segment_payload_jcs, baseline.segment_payload_jcs,
                        "segment payload drifted at root {root}"
                    );
                    assert_eq!(
                        cov.segment_content_digest, baseline.segment_content_digest,
                        "segment digest drifted at root {root}"
                    );
                    assert_eq!(
                        cov.segment, baseline.segment,
                        "segment drifted at root {root}"
                    );
                    assert_eq!(
                        cov.witness, baseline.witness,
                        "witness drifted at root {root}"
                    );
                    assert_eq!(
                        cov.witness_digest, baseline.witness_digest,
                        "witness_digest drifted at root {root}"
                    );
                }
            }
        }

        #[test]
        fn appending_outside_cut_preserves_reconstructed_segment_and_witness() {
            // Oracle: F04 Fuzz/stress ("append outside the cut") + E06 backdated append invariance.
            let fixture = load_fixture();
            let root = "/cut1";
            let (mut fs, inputs) = mount_cut1(&fixture, root);
            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin Cut 1");
            let manifest =
                capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture Cut 1");

            let req_empty_day =
                ken_day_slice_request("seg-ken-day3", "wit-ken-day3", "2026-01-03", "2026-01-04");
            let before =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &req_empty_day)
                    .expect("before append");
            assert_eq!(before.rows.len(), 0);
            assert_eq!(
                before.witness.claim_kind,
                CompletenessKind::EmptyCompleteRange
            );

            // Append the Cut 2 correction line AND an extra partial tail outside the committed Cut 1 prefix.
            let append_path = format!("{root}/{}", fixture.cut2_correction_append.logical_name);
            let extra = format!(
                "{}\n{{\"partial_unterminated\":true",
                fixture.cut2_correction_append.line
            );
            fs.append(&append_path, extra.as_bytes(), IfAbsent::Fail)
                .expect("append outside cut");

            let after =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &req_empty_day)
                    .expect("after append outside cut");

            let corr_entry = after
                .verified_cut
                .entries
                .iter()
                .find(|e| e.logical_name == fixture.cut2_correction_append.logical_name)
                .expect("corrections entry present");
            assert_eq!(
                corr_entry.appended_bytes,
                u64::try_from(extra.len()).expect("len fits u64")
            );
            assert_eq!(after.cut_id, before.cut_id);
            assert_eq!(after.rows, before.rows);
            assert_eq!(after.segment_content_digest, before.segment_content_digest);
            assert_eq!(after.witness, before.witness);
            assert_eq!(after.witness_digest, before.witness_digest);
        }

        #[test]
        fn tombstone_and_outward_correction_resolved_before_time_filtering_yield_empty_day() {
            // Oracle: RFC 10 §3 ("Resolution comes before filtering") + E03/E04.
            let lines = concat!(
                "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f-moved-out\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"day\":\"2026-01-03\",\"repo\":\"flyingrobots/ken\",\"observed_at\":\"2026-01-03T01:00:00Z\",\"commits\":1,\"views\":50,\"clones\":0,\"unique_visitors\":10,\"unique_cloners\":0}}\n",
                "{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f-moved-out\",\"kind\":\"assert\",\"effective_at\":2,\"observed_at\":20,\"payload\":{\"day\":\"2026-01-05\",\"repo\":\"flyingrobots/ken\",\"observed_at\":\"2026-01-05T01:00:00Z\",\"commits\":1,\"views\":50,\"clones\":0,\"unique_visitors\":10,\"unique_cloners\":0}}\n",
                "{\"run\":\"r1\",\"seq\":3,\"fact_id\":\"f-tombstoned\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"day\":\"2026-01-03\",\"repo\":\"flyingrobots/ken\",\"observed_at\":\"2026-01-03T02:00:00Z\",\"commits\":2,\"views\":80,\"clones\":5,\"unique_visitors\":20,\"unique_cloners\":2}}\n",
                "{\"run\":\"r1\",\"seq\":4,\"fact_id\":\"f-tombstoned\",\"kind\":\"tombstone\",\"effective_at\":1,\"observed_at\":30}\n",
            );
            let fs = fs_with_files(&[("/cut/history/all.jsonl", lines.as_bytes())]);
            let inputs = vec![CaptureInput {
                logical_name: "history/all.jsonl".to_owned(),
                path: "/cut/history/all.jsonl".to_owned(),
                source: CutFileSource::History,
            }];
            let inv = pin_authoritative_inventory(&fs, "gh-profile", "auth/v1", &inputs)
                .expect("pin inv");
            let manifest = capture_manifest(&fs, "gh-profile", &inputs).expect("capture");
            let req = ken_day_slice_request(
                "seg-day3-cleared",
                "wit-day3-cleared",
                "2026-01-03",
                "2026-01-04",
            );

            let cov = reconstruct_segment_coverage(&fs, "/cut", &inv, &manifest, &req)
                .expect("reconstruct cleared day 3");
            assert_eq!(cov.rows.len(), 0);
            assert_eq!(cov.witness.claim_kind, CompletenessKind::EmptyCompleteRange);
            assert!(cov.resolution_evidence.iter().any(|e| {
                e.fact_id == "f-tombstoned" && e.disposition == ResolutionDisposition::Tombstoned
            }));

            // Retracting the tombstone restores f-tombstoned into 2026-01-03 before filtering.
            let lines_retracted = format!(
                "{lines}{{\"run\":\"r1\",\"seq\":5,\"fact_id\":\"f-tombstoned\",\"kind\":\"retract\",\"effective_at\":1,\"observed_at\":40,\"target\":{{\"run\":\"r1\",\"seq\":4}}}}\n"
            );
            let fs2 = fs_with_files(&[("/cut/history/all.jsonl", lines_retracted.as_bytes())]);
            let inv2 = pin_authoritative_inventory(&fs2, "gh-profile", "auth/v1", &inputs)
                .expect("pin inv2");
            let manifest2 = capture_manifest(&fs2, "gh-profile", &inputs).expect("capture2");
            let cov2 = reconstruct_segment_coverage(&fs2, "/cut", &inv2, &manifest2, &req)
                .expect("reconstruct restored day 3");
            assert_eq!(cov2.rows.len(), 1);
            assert_eq!(cov2.rows[0].fact_id, "f-tombstoned");
            assert_eq!(sum_exact_views(&cov2.rows), 80);
            assert_eq!(cov2.witness.claim_kind, CompletenessKind::CompleteRange);
        }

        #[test]
        fn multi_relation_namespace_null_constraints_and_large_exact_int_fields() {
            // Oracle: RFC 10 §2–§3 — tagged ExactInt beyond 2^53-1, 3VL nullConstraints, relation isolation.
            let big = "9007199254740995";
            let lines = format!(
                concat!(
                    "{{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f-other\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{{\"relation\":\"other_rel\",\"day\":\"2026-01-01\",\"repo\":\"flyingrobots/ken\",\"views\":1}}}}\n",
                    "{{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f-moved-rel\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{{\"relation\":\"other_rel\",\"day\":\"2026-01-01\",\"repo\":\"flyingrobots/ken\",\"views\":1}}}}\n",
                    "{{\"run\":\"r1\",\"seq\":3,\"fact_id\":\"f-moved-rel\",\"kind\":\"assert\",\"observed_at\":20,\"payload\":{{\"relation\":\"gh_profile_repo_daily\",\"day\":\"2026-01-01\",\"repo\":\"flyingrobots/ken\",\"views\":{{\"$type\":\"ken.int/v1\",\"value\":\"{big}\"}},\"clones\":null}}}}\n",
                    "{{\"run\":\"r1\",\"seq\":4,\"fact_id\":\"f-nonnull\",\"kind\":\"assert\",\"observed_at\":20,\"payload\":{{\"relation\":\"gh_profile_repo_daily\",\"day\":\"2026-01-02\",\"repo\":\"flyingrobots/ken\",\"views\":10,\"clones\":5}}}}\n"
                ),
                big = big
            );
            let fs = fs_with_files(&[("/cut/history/multi.jsonl", lines.as_bytes())]);
            let inputs = vec![CaptureInput {
                logical_name: "history/multi.jsonl".to_owned(),
                path: "/cut/history/multi.jsonl".to_owned(),
                source: CutFileSource::History,
            }];
            let inv = pin_authoritative_inventory(&fs, "gh-profile", "auth/v1", &inputs)
                .expect("pin inv");
            let manifest = capture_manifest(&fs, "gh-profile", &inputs).expect("capture");

            let req = ReconstructionRequest {
                segment_spec: SegmentSpec {
                    segment_id: "seg-null-clones".to_owned(),
                    witness_id: "wit-null-clones".to_owned(),
                    layer: Layer::Silver,
                    relation: "gh_profile_repo_daily".to_owned(),
                    grain: vec!["day".to_owned(), "repo".to_owned()],
                    fields: vec![
                        TypedFieldRef {
                            field_id: "day".to_owned(),
                            semantic_type: SemanticType::String,
                            unit: Some("day".to_owned()),
                            currency: None,
                            temporal_role: Some(TemporalRole::EventTime),
                        },
                        TypedFieldRef {
                            field_id: "repo".to_owned(),
                            semantic_type: SemanticType::String,
                            unit: Some("id".to_owned()),
                            currency: None,
                            temporal_role: None,
                        },
                        TypedFieldRef {
                            field_id: "views".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                            unit: Some("count".to_owned()),
                            currency: None,
                            temporal_role: None,
                        },
                        TypedFieldRef {
                            field_id: "clones".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                            unit: Some("count".to_owned()),
                            currency: None,
                            temporal_role: None,
                        },
                    ],
                    domain: PopulationDomain {
                        equalities: vec![],
                        key_sets: vec![],
                        intervals: vec![],
                        null_constraints: vec![FieldNullConstraint {
                            field_id: "clones".to_owned(),
                            constraint: NullConstraintKind::IsNull,
                        }],
                        temporal_role: None,
                        unrestricted: false,
                    },
                    temporal_axis: None,
                },
                subject_binding: default_subject_binding(),
                authority: default_authority(),
            };

            let cov = reconstruct_segment_coverage(&fs, "/cut", &inv, &manifest, &req)
                .expect("reconstruct multi-relation");
            assert_eq!(cov.rows.len(), 1);
            assert_eq!(cov.rows[0].fact_id, "f-moved-rel");
            assert_eq!(
                cov.rows[0].values.get("views"),
                Some(&CanonicalValue::ExactInt(
                    ExactInt::parse(big).expect("parse big")
                ))
            );
            assert_eq!(
                cov.rows[0].values.get("clones"),
                Some(&CanonicalValue::Null)
            );
        }

        fn rate_segment_request(id: &str, domain: PopulationDomain) -> ReconstructionRequest {
            ReconstructionRequest {
                segment_spec: SegmentSpec {
                    segment_id: format!("seg-{id}"),
                    witness_id: format!("wit-{id}"),
                    layer: Layer::Silver,
                    relation: "rates".to_owned(),
                    grain: vec!["id".to_owned()],
                    fields: vec![
                        TypedFieldRef {
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                            unit: Some("id".to_owned()),
                            currency: None,
                            temporal_role: None,
                        },
                        TypedFieldRef {
                            field_id: "rate".to_owned(),
                            semantic_type: SemanticType::ExactRational,
                            unit: Some("ratio".to_owned()),
                            currency: None,
                            temporal_role: None,
                        },
                    ],
                    domain,
                    temporal_axis: None,
                },
                subject_binding: default_subject_binding(),
                authority: default_authority(),
            }
        }

        #[test]
        fn exact_rational_interval_complete_key_set_and_unrestricted_relation_claims() {
            // Oracle: RFC 10 §2 — CompleteKeySet, CompleteRelation, and exact rational interval bounds.
            let lines = concat!(
                "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f-low\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{\"id\":\"k1\",\"rate\":{\"$type\":\"ken.rational/v1\",\"num\":\"-7\",\"den\":\"8\"}}}\n",
                "{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f-mid\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{\"id\":\"k2\",\"rate\":{\"$type\":\"ken.rational/v1\",\"num\":\"5\",\"den\":\"6\"}}}\n",
                "{\"run\":\"r1\",\"seq\":3,\"fact_id\":\"f-hi\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{\"id\":\"k3\",\"rate\":{\"$type\":\"ken.rational/v1\",\"num\":\"7\",\"den\":\"8\"}}}\n",
            );
            let fs = fs_with_files(&[("/cut/repo/rates.jsonl", lines.as_bytes())]);
            let inputs = vec![CaptureInput {
                logical_name: "repo/rates.jsonl".to_owned(),
                path: "/cut/repo/rates.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            }];
            let inv =
                pin_authoritative_inventory(&fs, "rates-ns", "auth/v1", &inputs).expect("pin inv");
            let manifest = capture_manifest(&fs, "rates-ns", &inputs).expect("capture");

            // Half-open exact rational interval [-5/6, 7/8) selects only 5/6 (excludes -7/8 and 7/8).
            let req_interval = rate_segment_request(
                "rat",
                PopulationDomain {
                    equalities: vec![],
                    key_sets: vec![],
                    intervals: vec![FieldInterval {
                        field_id: "rate".to_owned(),
                        lower_inclusive: Some(CanonicalValue::ExactRational(
                            ken_canon::ExactRational::from_i128(-5, 6).expect("lower"),
                        )),
                        upper_exclusive: Some(CanonicalValue::ExactRational(
                            ken_canon::ExactRational::from_i128(7, 8).expect("upper"),
                        )),
                    }],
                    null_constraints: vec![],
                    temporal_role: None,
                    unrestricted: false,
                },
            );
            let cov_rat = reconstruct_segment_coverage(&fs, "/cut", &inv, &manifest, &req_interval)
                .expect("reconstruct rational interval");
            assert_eq!(cov_rat.rows.len(), 1);
            assert_eq!(cov_rat.rows[0].fact_id, "f-mid");
            assert_eq!(cov_rat.witness.claim_kind, CompletenessKind::CompleteRange);

            let req_ks = rate_segment_request(
                "ks",
                PopulationDomain {
                    equalities: vec![],
                    key_sets: vec![ken_compiler::evidence::FieldKeySet {
                        field_id: "id".to_owned(),
                        values: vec![
                            CanonicalValue::String("k3".to_owned()),
                            CanonicalValue::String("k1".to_owned()),
                        ],
                    }],
                    intervals: vec![],
                    null_constraints: vec![],
                    temporal_role: None,
                    unrestricted: false,
                },
            );
            let cov_ks = reconstruct_segment_coverage(&fs, "/cut", &inv, &manifest, &req_ks)
                .expect("reconstruct key set");
            assert_eq!(cov_ks.rows.len(), 2);
            assert_eq!(cov_ks.witness.claim_kind, CompletenessKind::CompleteKeySet);

            let req_all = rate_segment_request(
                "all",
                PopulationDomain {
                    equalities: vec![],
                    key_sets: vec![],
                    intervals: vec![],
                    null_constraints: vec![],
                    temporal_role: None,
                    unrestricted: true,
                },
            );
            let cov_all = reconstruct_segment_coverage(&fs, "/cut", &inv, &manifest, &req_all)
                .expect("reconstruct full relation");
            assert_eq!(cov_all.rows.len(), 3);
            assert_eq!(
                cov_all.witness.claim_kind,
                CompletenessKind::CompleteRelation
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn omitted_input_file_from_manifest_rejects_even_though_manifest_verifies() {
            // Oracle: F04 Known failure mode ("Checking only the files an artifact happens to list
            // could conceal a gap") + F04 boundary acceptance.
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);
            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin full inventory");
            let req =
                ken_day_slice_request("seg-ken-day3", "wit-ken-day3", "2026-01-03", "2026-01-04");

            for omit_idx in 0..inputs.len() {
                let omitted_name = inputs[omit_idx].logical_name.clone();
                let partial_inputs: Vec<CaptureInput> = inputs
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| *idx != omit_idx)
                    .map(|(_, inp)| inp.clone())
                    .collect();
                let partial_manifest = capture_manifest(&fs, &fixture.namespace, &partial_inputs)
                    .expect("capture partial manifest");

                // Verifying ONLY the listed files succeeds — demonstrating why authoritative inventory binding is required!
                verify_manifest(&fs, root, &partial_manifest)
                    .expect("manifest-only verify succeeds on listed subset");

                let err =
                    reconstruct_segment_coverage(&fs, root, &inventory, &partial_manifest, &req)
                        .expect_err("omitted inventory file must fail closed");
                assert_eq!(
                    err,
                    CoverageError::OmittedInventoryEntry {
                        logical_name: omitted_name
                    }
                );
            }
        }

        #[test]
        fn unexpected_unscoped_file_in_manifest_rejects() {
            // Oracle: RFC 10 §2 — authoritative inventory defines exact finite namespace population.
            let fixture = load_fixture();
            let root = "/cut1";
            let (mut fs, inputs) = mount_cut1(&fixture, root);
            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin authoritative inventory");

            fs.create_new(
                "/cut1/repo/unscoped.jsonl",
                b"{\"run\":\"r-extra\",\"seq\":1,\"fact_id\":\"f-x\",\"kind\":\"assert\",\"observed_at\":1,\"payload\":{}}\n",
                Access::Default,
            )
            .expect("create extra file");
            let mut extended_inputs = inputs;
            extended_inputs.push(CaptureInput {
                logical_name: "repo/unscoped.jsonl".to_owned(),
                path: "/cut1/repo/unscoped.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            });
            let extended_manifest =
                capture_manifest(&fs, &fixture.namespace, &extended_inputs).expect("capture");
            let req =
                ken_day_slice_request("seg-ken-day3", "wit-ken-day3", "2026-01-03", "2026-01-04");

            let err = reconstruct_segment_coverage(&fs, root, &inventory, &extended_manifest, &req)
                .expect_err("unscoped file must be rejected");
            assert_eq!(
                err,
                CoverageError::UnexpectedCutEntry {
                    logical_name: "repo/unscoped.jsonl".to_owned()
                }
            );
        }

        #[test]
        fn partial_prefix_in_manifest_or_truncated_disk_file_rejects() {
            // Oracle: F04 boundary acceptance ("partial prefix ... prevents a stale witness").
            let fixture = load_fixture();
            let root = "/cut2";
            let (mut fs, inputs) = mount_cut1(&fixture, root);

            // Capture Cut 1 manifest BEFORE appending Cut 2 correction line.
            let partial_manifest =
                capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture Cut 1 manifest");

            // Append Cut 2 correction line so disk now holds Cut 2 full prefix.
            let corr_path = format!("{root}/{}", fixture.cut2_correction_append.logical_name);
            let append_bytes = format!("{}\n", fixture.cut2_correction_append.line);
            fs.append(&corr_path, append_bytes.as_bytes(), IfAbsent::Fail)
                .expect("append Cut 2 correction");

            // Pin Cut 2 authoritative inventory (includes both lines of history/corrections.jsonl).
            let cut2_inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin Cut 2 inventory");
            let cut2_manifest =
                capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture Cut 2 manifest");

            // Note: partial_manifest STILL passes standalone verify_manifest on Cut 2 disk!
            verify_manifest(&fs, root, &partial_manifest)
                .expect("standalone verify_manifest sees valid shorter prefix");

            let req =
                ken_day_slice_request("seg-ken-day3", "wit-ken-day3", "2026-01-03", "2026-01-04");

            // Partial prefix manifest against Cut 2 inventory MUST fail closed!
            let err =
                reconstruct_segment_coverage(&fs, root, &cut2_inventory, &partial_manifest, &req)
                    .expect_err("partial prefix manifest must fail closed");
            assert!(
                matches!(
                    err,
                    CoverageError::PartialPrefix { ref logical_name, expected_bytes, actual_bytes }
                        if logical_name == &fixture.cut2_correction_append.logical_name
                            && actual_bytes < expected_bytes
                ),
                "expected PartialPrefix, got {err:?}"
            );

            // Expanded manifest (Cut 2) against older Cut 1 inventory MUST fail closed!
            let cut1_inventory =
                pin_authoritative_inventory_from_manifest(&fixture.authority_id, &partial_manifest)
                    .expect("pin Cut 1 inventory");
            let err_expanded =
                reconstruct_segment_coverage(&fs, root, &cut1_inventory, &cut2_manifest, &req)
                    .expect_err("expanded manifest must fail closed against Cut 1 inventory");
            assert!(matches!(
                err_expanded,
                CoverageError::PrefixBoundaryMismatch { .. }
            ));

            // Truncated file on disk against Cut 2 inventory & manifest fails with TruncatedPrefix.
            let mut trunc_files: Vec<(String, Vec<u8>)> = Vec::new();
            for f in &fixture.cut1_files {
                let mut bytes = Vec::new();
                for line in &f.lines {
                    bytes.extend_from_slice(line.as_bytes());
                    bytes.push(b'\n');
                }
                if f.logical_name == fixture.cut2_correction_append.logical_name {
                    // Only half of the appended line (truncated mid-line).
                    bytes.extend_from_slice(&append_bytes.as_bytes()[..12]);
                }
                trunc_files.push((format!("{root}/{}", f.logical_name), bytes));
            }
            let borrowed: Vec<(&str, &[u8])> = trunc_files
                .iter()
                .map(|(p, b)| (p.as_str(), b.as_slice()))
                .collect();
            let trunc_fs = fs_with_files(&borrowed);
            let err_trunc = reconstruct_segment_coverage(
                &trunc_fs,
                root,
                &cut2_inventory,
                &cut2_manifest,
                &req,
            )
            .expect_err("truncated disk file must fail closed");
            assert!(matches!(
                err_trunc,
                CoverageError::Manifest(CutManifestError::TruncatedPrefix { .. })
            ));
        }

        #[test]
        fn later_correction_moving_fact_into_empty_day_prevents_stale_witness() {
            // Oracle: RFC 10 §3 + EF02 (330 vs 400) + F04 boundary acceptance ("later correction
            // moving a fact into the interval prevents a stale witness").
            let fixture = load_fixture();
            let root = "/ns";
            let (mut fs, inputs) = mount_cut1(&fixture, root);

            let inv1 = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin Cut 1");
            let manifest1 =
                capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture Cut 1");

            let req_day3 =
                ken_day_slice_request("seg-ken-day3", "wit-ken-day3", "2026-01-03", "2026-01-04");
            let req_three_day =
                ken_day_slice_request("seg-ken-3d", "wit-ken-3d", "2026-01-01", "2026-01-04");

            let cov1_day3 = reconstruct_segment_coverage(&fs, root, &inv1, &manifest1, &req_day3)
                .expect("Cut 1 empty day3");
            let cov1_3d =
                reconstruct_segment_coverage(&fs, root, &inv1, &manifest1, &req_three_day)
                    .expect("Cut 1 3-day slice");
            assert_eq!(cov1_day3.rows.len(), 0);
            assert_eq!(
                cov1_day3.witness.claim_kind,
                CompletenessKind::EmptyCompleteRange
            );
            assert_eq!(sum_exact_views(&cov1_3d.rows), 330);

            // Apply Cut 2 correction moving f-ken-shifted (70 views) from 2026-01-04 -> 2026-01-03.
            let corr_path = format!("{root}/{}", fixture.cut2_correction_append.logical_name);
            let append_bytes = format!("{}\n", fixture.cut2_correction_append.line);
            fs.append(&corr_path, append_bytes.as_bytes(), IfAbsent::Fail)
                .expect("append Cut 2 correction");

            let inv2 = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin Cut 2");
            let manifest2 =
                capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture Cut 2");

            let cov2_day3 = reconstruct_segment_coverage(&fs, root, &inv2, &manifest2, &req_day3)
                .expect("Cut 2 day3 with moved fact");
            let cov2_3d =
                reconstruct_segment_coverage(&fs, root, &inv2, &manifest2, &req_three_day)
                    .expect("Cut 2 3-day slice");

            assert_eq!(cov2_day3.rows.len(), 1);
            assert_eq!(cov2_day3.rows[0].fact_id, "f-ken-shifted");
            assert_eq!(sum_exact_views(&cov2_day3.rows), 70);
            assert_eq!(
                cov2_day3.witness.claim_kind,
                CompletenessKind::CompleteRange
            );
            assert_eq!(cov2_3d.rows.len(), 3);
            assert_eq!(sum_exact_views(&cov2_3d.rows), 400);

            assert_ne!(cov1_day3.cut_id, cov2_day3.cut_id);
            assert_ne!(cov1_day3.inventory_digest, cov2_day3.inventory_digest);
            assert_ne!(
                cov1_day3.segment_content_digest,
                cov2_day3.segment_content_digest
            );
            assert_ne!(cov1_day3.witness_digest, cov2_day3.witness_digest);

            // Stale Cut 1 witnesses MUST be rejected when verified against Cut 2!
            let stale_day3 = verify_reconstructed_witness(
                &fs,
                root,
                &inv2,
                &manifest2,
                &req_day3,
                &cov1_day3.witness,
            )
            .expect_err("Cut 1 empty-day witness must be rejected as stale under Cut 2");
            assert!(matches!(stale_day3, CoverageError::StaleWitness { .. }));

            let stale_3d = verify_reconstructed_witness(
                &fs,
                root,
                &inv2,
                &manifest2,
                &req_three_day,
                &cov1_3d.witness,
            )
            .expect_err("Cut 1 330-view witness must be rejected as stale under Cut 2");
            assert!(matches!(stale_3d, CoverageError::StaleWitness { .. }));

            // Even a forged witness updated with Cut 2's subject but keeping Cut 1's empty content
            // digest and EmptyCompleteRange claim MUST be rejected!
            let mut forged = cov1_day3.witness.clone();
            forged.subject = cov2_day3.witness.subject.clone();
            forged.witness_digest = None;
            forged.witness_digest = Some(witness_digest_hex(&forged).expect("digest forged"));
            let forged_err =
                verify_reconstructed_witness(&fs, root, &inv2, &manifest2, &req_day3, &forged)
                    .expect_err("forged witness with stale empty content digest must fail");
            assert!(matches!(forged_err, CoverageError::StaleWitness { .. }));
        }

        fn build_six_file_stress_specs(seed: u64) -> Vec<(String, CutFileSource, Vec<String>)> {
            let mut rng = SplitMix64::new(seed);
            let mut file_specs: Vec<(String, CutFileSource, Vec<String>)> = (0..6usize)
                .map(|idx| {
                    let day = format!("2026-01-{:02}", idx + 1);
                    let line1 = format!(
                        "{{\"run\":\"r{idx}\",\"seq\":1,\"fact_id\":\"f-{idx}-a\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{{\"day\":\"{day}\",\"repo\":\"flyingrobots/ken\",\"observed_at\":\"{day}T01:00:00Z\",\"commits\":1,\"views\":10,\"clones\":1,\"unique_visitors\":5,\"unique_cloners\":1}}}}"
                    );
                    let line2 = format!(
                        "{{\"run\":\"r{idx}\",\"seq\":2,\"fact_id\":\"f-{idx}-b\",\"kind\":\"assert\",\"observed_at\":20,\"payload\":{{\"day\":\"{day}\",\"repo\":\"flyingrobots/bunny\",\"observed_at\":\"{day}T02:00:00Z\",\"commits\":2,\"views\":20,\"clones\":2,\"unique_visitors\":6,\"unique_cloners\":2}}}}"
                    );
                    let src = if idx.is_multiple_of(2) {
                        CutFileSource::Receipt
                    } else {
                        CutFileSource::History
                    };
                    let dir = if idx.is_multiple_of(2) {
                        "repo"
                    } else {
                        "history"
                    };
                    (format!("{dir}/part-{idx}.jsonl"), src, vec![line1, line2])
                })
                .collect();
            rng.shuffle(&mut file_specs);
            file_specs
        }

        struct StressBoundaryFixture {
            seed: u64,
            root: &'static str,
            file_specs: Vec<(String, CutFileSource, Vec<String>)>,
            full_files: Vec<(String, Vec<u8>)>,
            full_fs: MemoryFilesystem,
            full_inputs: Vec<CaptureInput>,
            inventory: AuthoritativeInventory,
            full_manifest: ken_history::CutManifest,
            req: ReconstructionRequest,
        }

        impl StressBoundaryFixture {
            fn assert_interrupted_at(&self, k: usize) {
                let borrowed_full: Vec<(&str, &[u8])> = self
                    .full_files
                    .iter()
                    .map(|(p, b)| (p.as_str(), b.as_slice()))
                    .collect();

                let partial_manifest =
                    capture_manifest(&self.full_fs, "gh-profile", &self.full_inputs[..k])
                        .expect("capture interrupted manifest");
                let err_omit = reconstruct_segment_coverage(
                    &self.full_fs,
                    self.root,
                    &self.inventory,
                    &partial_manifest,
                    &self.req,
                )
                .expect_err("interrupted manifest must fail");
                assert!(
                    matches!(err_omit, CoverageError::OmittedInventoryEntry { .. }),
                    "seed={} k={k}: expected OmittedInventoryEntry, got {err_omit:?}",
                    self.seed
                );

                let missing_fs = fs_with_files(&borrowed_full[..k]);
                let err_missing = reconstruct_segment_coverage(
                    &missing_fs,
                    self.root,
                    &self.inventory,
                    &self.full_manifest,
                    &self.req,
                )
                .expect_err("missing tail files on disk must fail");
                assert!(
                    matches!(
                        err_missing,
                        CoverageError::Manifest(CutManifestError::MissingPrefix { .. })
                    ),
                    "seed={} k={k}: expected MissingPrefix, got {err_missing:?}",
                    self.seed
                );

                let mut line_trunc_owned = self.full_files.clone();
                line_trunc_owned[k].1 = format!("{}\n", self.file_specs[k].2[0]).into_bytes();
                let borrowed_trunc: Vec<(&str, &[u8])> = line_trunc_owned
                    .iter()
                    .map(|(p, b)| (p.as_str(), b.as_slice()))
                    .collect();
                let line_trunc_fs = fs_with_files(&borrowed_trunc);
                let err_trunc = reconstruct_segment_coverage(
                    &line_trunc_fs,
                    self.root,
                    &self.inventory,
                    &self.full_manifest,
                    &self.req,
                )
                .expect_err("truncated file k must fail");
                assert!(
                    matches!(
                        err_trunc,
                        CoverageError::Manifest(CutManifestError::TruncatedPrefix { .. })
                    ),
                    "seed={} k={k}: expected TruncatedPrefix, got {err_trunc:?}",
                    self.seed
                );

                let partial_line_manifest =
                    capture_manifest(&line_trunc_fs, "gh-profile", &self.full_inputs)
                        .expect("capture 1-line partial prefix manifest");
                let err_partial = reconstruct_segment_coverage(
                    &self.full_fs,
                    self.root,
                    &self.inventory,
                    &partial_line_manifest,
                    &self.req,
                )
                .expect_err("partial-prefix manifest must fail");
                assert!(
                    matches!(err_partial, CoverageError::PartialPrefix { .. }),
                    "seed={} k={k}: expected PartialPrefix, got {err_partial:?}",
                    self.seed
                );
            }
        }

        #[test]
        fn interrupt_at_every_file_boundary_emits_zero_witnesses() {
            // Oracle: F04 Fuzz and stress ("interrupt at each file boundary").
            const SEED: u64 = 0xF04_2026_0103;
            let file_specs = build_six_file_stress_specs(SEED);
            let root = "/stress";
            let full_files: Vec<(String, Vec<u8>)> = file_specs
                .iter()
                .map(|(name, _, lines)| {
                    let mut b = Vec::new();
                    for l in lines {
                        b.extend_from_slice(l.as_bytes());
                        b.push(b'\n');
                    }
                    (format!("{root}/{name}"), b)
                })
                .collect();
            let borrowed_full: Vec<(&str, &[u8])> = full_files
                .iter()
                .map(|(p, b)| (p.as_str(), b.as_slice()))
                .collect();
            let full_fs = fs_with_files(&borrowed_full);
            let full_inputs: Vec<CaptureInput> = file_specs
                .iter()
                .map(|(name, src, _)| CaptureInput {
                    logical_name: name.clone(),
                    path: format!("{root}/{name}"),
                    source: *src,
                })
                .collect();

            let inventory =
                pin_authoritative_inventory(&full_fs, "gh-profile", "auth/v1", &full_inputs)
                    .expect("pin 6-file inventory");
            let full_manifest =
                capture_manifest(&full_fs, "gh-profile", &full_inputs).expect("capture full");
            let req = ken_day_slice_request("seg-stress", "wit-stress", "2026-01-01", "2026-01-07");

            let ok = reconstruct_segment_coverage(&full_fs, root, &inventory, &full_manifest, &req)
                .expect("full 6-file cut succeeds");
            assert_eq!(ok.rows.len(), 6);
            assert_eq!(sum_exact_views(&ok.rows), 60);

            let fx = StressBoundaryFixture {
                seed: SEED,
                root,
                file_specs,
                full_files,
                full_fs,
                full_inputs,
                inventory,
                full_manifest,
                req,
            };
            for k in 0..fx.file_specs.len() {
                fx.assert_interrupted_at(k);
            }
        }

        type WitnessMutator = (&'static str, Box<dyn FnOnce(&mut CoverageWitness)>);

        fn build_witness_binding_mutations(
            base: &CoverageWitness,
        ) -> Vec<(&'static str, CoverageWitness)> {
            let mut cases: Vec<WitnessMutator> = vec![
                (
                    "namespace",
                    Box::new(|w| "other-ns".clone_into(&mut w.subject.namespace)),
                ),
                (
                    "native_cut_digest",
                    Box::new(|w| w.subject.native_cut_digest = hex64('9')),
                ),
                (
                    "resolver_version",
                    Box::new(|w| "ken.resolver/v2".clone_into(&mut w.subject.resolver_version)),
                ),
                (
                    "catalog_digest",
                    Box::new(|w| w.subject.catalog_digest = hex64('a')),
                ),
                (
                    "evidence_catalog_digest",
                    Box::new(|w| w.subject.evidence_catalog_digest = None),
                ),
                (
                    "numeric_profile",
                    Box::new(|w| {
                        "ken.binary64.finite/v1".clone_into(&mut w.subject.numeric_profile_id);
                    }),
                ),
                (
                    "numeric_profile_digest",
                    Box::new(|w| w.subject.numeric_profile_digest = hex64('b')),
                ),
                (
                    "execution_profile",
                    Box::new(|w| "ken.exec/v2".clone_into(&mut w.subject.execution_profile)),
                ),
                (
                    "scope_digest",
                    Box::new(|w| w.subject.scope_digest = hex64('c')),
                ),
                (
                    "issuer_id",
                    Box::new(|w| "untrusted.issuer/v1".clone_into(&mut w.authority_ref.issuer_id)),
                ),
                (
                    "verifier_profile_id",
                    Box::new(|w| {
                        "other.verifier/v1".clone_into(&mut w.authority_ref.verifier_profile_id);
                    }),
                ),
                (
                    "trust_snapshot_digest",
                    Box::new(|w| w.authority_ref.trust_snapshot_digest = Some(hex64('e'))),
                ),
                (
                    "valid_from",
                    Box::new(|w| {
                        w.authority_ref.valid_from = Some("2026-02-01T00:00:00Z".to_owned());
                    }),
                ),
                (
                    "valid_until",
                    Box::new(|w| {
                        w.authority_ref.valid_until = Some("2026-06-30T23:59:59Z".to_owned());
                    }),
                ),
                (
                    "authority_kind_attested",
                    Box::new(|w| w.authority_ref.authority_kind = AuthorityKind::Attested),
                ),
                (
                    "check_result_indeterminate",
                    Box::new(|w| w.check_result = WitnessCheckResult::Indeterminate),
                ),
                (
                    "covered_content_digests_nonempty_bogus",
                    Box::new(|w| w.covered_content_digests = vec![hex64('d')]),
                ),
                (
                    "domain_upper_bound",
                    Box::new(|w| {
                        w.domain.intervals[0].upper_exclusive =
                            Some(CanonicalValue::String("2026-01-05".to_owned()));
                    }),
                ),
            ];
            cases
                .drain(..)
                .map(|(label, mutate)| {
                    let mut w = base.clone();
                    mutate(&mut w);
                    w.witness_digest = None;
                    w.witness_digest = Some(witness_digest_hex(&w).expect("recompute digest"));
                    (label, w)
                })
                .collect()
        }

        #[test]
        fn every_witness_binding_mutation_is_rejected_by_verify_reconstructed_witness() {
            // Oracle: EF04 ("Change each witness binding independently, including namespace,
            // issuer scope and validity horizon. A nonempty digest never fills a missing proof.")
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);
            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin inventory");
            let manifest = capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture");
            let req =
                ken_day_slice_request("seg-ken-day3", "wit-ken-day3", "2026-01-03", "2026-01-04");
            let base = reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &req)
                .expect("reconstruct baseline witness");

            for (label, mutated) in build_witness_binding_mutations(&base.witness) {
                let err =
                    verify_reconstructed_witness(&fs, root, &inventory, &manifest, &req, &mutated)
                        .expect_err(&format!("mutation `{label}` must be rejected"));
                assert!(
                    matches!(
                        err,
                        CoverageError::StaleWitness { .. }
                            | CoverageError::UnsupportedAuthorityKind
                            | CoverageError::UnverifiedWitness { .. }
                    ),
                    "unexpected error for mutation `{label}`: {err:?}"
                );
            }
        }

        #[test]
        fn invalid_inventory_specs_and_row_defects_fail_closed() {
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);
            let mut inv = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin inventory");
            let manifest = capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture");
            let req =
                ken_day_slice_request("seg-ken-day3", "wit-ken-day3", "2026-01-03", "2026-01-04");

            // Tampered inventory digest.
            let orig_digest = inv.digest.clone();
            inv.digest = hex64('0');
            assert!(matches!(
                reconstruct_segment_coverage(&fs, root, &inv, &manifest, &req),
                Err(CoverageError::InventoryDigestMismatch { .. })
            ));
            inv.digest = orig_digest;

            // Wrong namespace between inventory and manifest.
            let other_manifest = capture_manifest(&fs, "different-ns", &inputs).expect("capture");
            assert!(matches!(
                reconstruct_segment_coverage(&fs, root, &inv, &other_manifest, &req),
                Err(CoverageError::NamespaceMismatch { .. })
            ));

            // Unsupported layer (Bronze / Gold).
            let mut bronze_req = req.clone();
            bronze_req.segment_spec.layer = Layer::Bronze;
            assert!(matches!(
                reconstruct_segment_coverage(&fs, root, &inv, &manifest, &bronze_req),
                Err(CoverageError::UnsupportedLayer {
                    layer: Layer::Bronze
                })
            ));

            // Inverted half-open interval [2026-01-04, 2026-01-03).
            let mut inverted_req = req.clone();
            inverted_req.segment_spec.domain.intervals[0].lower_inclusive =
                Some(CanonicalValue::String("2026-01-04".to_owned()));
            inverted_req.segment_spec.domain.intervals[0].upper_exclusive =
                Some(CanonicalValue::String("2026-01-03".to_owned()));
            assert!(matches!(
                reconstruct_segment_coverage(&fs, root, &inv, &manifest, &inverted_req),
                Err(CoverageError::InvalidSegmentSpec { .. })
            ));

            // Mixed temporal role between domain and temporal_axis.
            let mut mixed_role = req.clone();
            mixed_role.segment_spec.domain.temporal_role = Some(TemporalRole::ObservationTime);
            assert!(matches!(
                reconstruct_segment_coverage(&fs, root, &inv, &manifest, &mixed_role),
                Err(CoverageError::InvalidSegmentSpec { .. })
            ));

            // Null grain component in resolved row fails closed.
            let null_grain = b"{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f-null\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{\"day\":null,\"repo\":\"flyingrobots/ken\",\"observed_at\":\"2026-01-03T00:00:00Z\",\"commits\":1,\"views\":10,\"clones\":0,\"unique_visitors\":1,\"unique_cloners\":0}}\n";
            let bad_fs = fs_with_files(&[("/bad/repo/r1.jsonl", null_grain)]);
            let bad_inputs = vec![CaptureInput {
                logical_name: "repo/r1.jsonl".to_owned(),
                path: "/bad/repo/r1.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            }];
            let bad_inv =
                pin_authoritative_inventory(&bad_fs, "gh-profile", "auth/v1", &bad_inputs)
                    .expect("pin bad");
            let bad_manifest = capture_manifest(&bad_fs, "gh-profile", &bad_inputs).expect("cap");
            assert!(matches!(
                reconstruct_segment_coverage(&bad_fs, "/bad", &bad_inv, &bad_manifest, &req),
                Err(CoverageError::NullGrainField { .. })
            ));

            // Type mismatch on views (string instead of ExactInt) fails closed.
            let bad_type = b"{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f-bad-type\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{\"day\":\"2026-01-03\",\"repo\":\"flyingrobots/ken\",\"observed_at\":\"2026-01-03T00:00:00Z\",\"commits\":1,\"views\":\"not-an-int\",\"clones\":0,\"unique_visitors\":1,\"unique_cloners\":0}}\n";
            let bad_fs2 = fs_with_files(&[("/bad/repo/r1.jsonl", bad_type)]);
            let bad_inv2 =
                pin_authoritative_inventory(&bad_fs2, "gh-profile", "auth/v1", &bad_inputs)
                    .expect("pin bad2");
            let bad_manifest2 =
                capture_manifest(&bad_fs2, "gh-profile", &bad_inputs).expect("cap2");
            assert!(matches!(
                reconstruct_segment_coverage(&bad_fs2, "/bad", &bad_inv2, &bad_manifest2, &req),
                Err(CoverageError::FieldTypeMismatch { .. })
            ));

            // Parse authoritative inventory rejects duplicate JSON keys and extra fields.
            let dup_json = format!(
                "{{\"format\":\"ken.source-inventory/v1\",\"format\":\"ken.source-inventory/v1\",\"provider_kind\":\"parley-vous\",\"namespace\":\"gh-profile\",\"authority_id\":\"a\",\"entries\":[],\"digest\":\"{}\"}}",
                hex64('1')
            );
            assert!(matches!(
                parse_authoritative_inventory_json(&dup_json),
                Err(CoverageError::Canonical(_))
            ));
            let _: BTreeMap<String, AuthoritativeInventory> = BTreeMap::new();
        }

        #[test]
        fn bs9_build_reconstructed_coverage_manifest_sorts_segments_and_claims_canonically() {
            // Regression (BS-9): `build_reconstructed_coverage_manifest` must sort `segments` by
            // `segment_id` and `coverage_claims` by `claim_id` so input order cannot break
            // validation or produce divergent manifest digests.
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);
            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin inventory");
            let manifest = capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture");

            let slice_req_a =
                ken_day_slice_request("seg-a-day1", "wit-a-day1", "2026-01-01", "2026-01-02");
            let slice_req_b =
                ken_day_slice_request("seg-b-day2", "wit-b-day2", "2026-01-02", "2026-01-03");
            let reconstructed_a =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &slice_req_a)
                    .expect("reconstruct seg-a");
            let reconstructed_b =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &slice_req_b)
                    .expect("reconstruct seg-b");

            let unsorted = build_reconstructed_coverage_manifest(
                PARLEY_ADAPTER_ISSUER_ID,
                DEFAULT_VERIFIER_PROFILE_ID,
                &[reconstructed_b.clone(), reconstructed_a.clone()],
            )
            .expect("unsorted reconstructed slice must assemble canonically");
            let sorted = build_reconstructed_coverage_manifest(
                PARLEY_ADAPTER_ISSUER_ID,
                DEFAULT_VERIFIER_PROFILE_ID,
                &[reconstructed_a, reconstructed_b],
            )
            .expect("sorted reconstructed slice must assemble canonically");

            assert_eq!(
                unsorted
                    .segments
                    .iter()
                    .map(|s| s.segment_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["seg-a-day1", "seg-b-day2"]
            );
            assert_eq!(
                unsorted
                    .coverage_claims
                    .iter()
                    .map(|c| c.claim_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["claim:seg-a-day1", "claim:seg-b-day2"]
            );
            assert_eq!(unsorted.manifest_digest, sorted.manifest_digest);
        }

        #[test]
        fn cr17_cr18_cr20_field_currency_temporal_axis_and_resolver_version() {
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);
            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin inventory");
            let manifest = capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture");

            // CR-17: Invalid lowercase currency `"usd"` in TypedFieldRef must fail reconstruction.
            let mut bad_currency_req =
                ken_day_slice_request("seg-cr17", "wit-cr17", "2026-01-01", "2026-01-02");
            bad_currency_req.segment_spec.fields[0].currency = Some("usd".to_owned());
            assert!(
                matches!(
                    reconstruct_segment_coverage(
                        &fs,
                        root,
                        &inventory,
                        &manifest,
                        &bad_currency_req
                    ),
                    Err(CoverageError::InvalidSegmentSpec { .. })
                ),
                "lowercase currency must be rejected before returning Verified witness"
            );

            // CR-18: Changing temporal_axis on an identical equality-only domain must change content/witness digest.
            let mut axis_req_a =
                ken_day_slice_request("seg-cr18", "wit-cr18", "2026-01-01", "2026-01-02");
            axis_req_a.segment_spec.temporal_axis = None;
            axis_req_a.segment_spec.domain = PopulationDomain {
                unrestricted: false,
                equalities: vec![FieldEquality {
                    field_id: "repo".to_owned(),
                    value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                }],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role: None,
            };
            let rec_axis_a =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &axis_req_a)
                    .expect("axis a reconstructs");
            let mut axis_req_b = axis_req_a;
            axis_req_b.segment_spec.temporal_axis = Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            });
            assert!(
                matches!(
                    verify_reconstructed_witness(
                        &fs,
                        root,
                        &inventory,
                        &manifest,
                        &axis_req_b,
                        &rec_axis_a.witness,
                    ),
                    Err(CoverageError::StaleWitness { .. })
                ),
                "changing temporal_axis must invalidate prior witness digest"
            );

            // CR-20: Unsupported resolver_version `"ken.resolver/v2"` must be rejected.
            let mut bad_resolver_req =
                ken_day_slice_request("seg-cr20", "wit-cr20", "2026-01-01", "2026-01-02");
            bad_resolver_req.subject_binding.resolver_version = "ken.resolver/v2".to_owned();
            assert!(
                matches!(
                    reconstruct_segment_coverage(
                        &fs,
                        root,
                        &inventory,
                        &manifest,
                        &bad_resolver_req
                    ),
                    Err(CoverageError::InvalidSegmentSpec { .. })
                ),
                "unsupported resolver_version must be rejected"
            );
        }

        #[test]
        fn cr19_relation_discriminator_not_bypassed_by_declared_relation_field() {
            // CR-19: Adding a `relation` field to `spec.fields` must NOT disable relation isolation.
            let other_rel_row = b"{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f-other\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{\"relation\":\"other_rel\",\"id\":\"x\"}}\n";
            let rel_fs = fs_with_files(&[("/rel/a.jsonl", other_rel_row)]);
            let rel_inputs = vec![CaptureInput {
                logical_name: "a.jsonl".to_owned(),
                path: "/rel/a.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            }];
            let rel_inv =
                pin_authoritative_inventory(&rel_fs, "ns-rel", "auth/v1", &rel_inputs).unwrap();
            let rel_manifest = capture_manifest(&rel_fs, "ns-rel", &rel_inputs).unwrap();
            let mut rel_req =
                ken_day_slice_request("seg-cr19", "wit-cr19", "2026-01-01", "2026-01-02");
            rel_req.segment_spec.relation = "target_rel".to_owned();
            rel_req.segment_spec.grain = vec!["id".to_owned()];
            rel_req.segment_spec.temporal_axis = None;
            rel_req.segment_spec.domain = PopulationDomain {
                unrestricted: true,
                equalities: vec![],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role: None,
            };
            rel_req.segment_spec.fields = vec![
                TypedFieldRef {
                    field_id: "id".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "relation".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
            ];
            let reconstructed =
                reconstruct_segment_coverage(&rel_fs, "/rel", &rel_inv, &rel_manifest, &rel_req)
                    .expect("reconstructs cleanly");
            assert!(
                reconstructed.rows.is_empty(),
                "row with relation=other_rel must never leak into target_rel: {:?}",
                reconstructed.rows
            );
        }

        #[test]
        fn f9_rejects_invalid_segment_id_and_empty_non_unrestricted_domain() {
            // Regression (Blind Baker Street F-9): `reconstruct_segment_coverage` must validate
            // `segment_id` (non-empty, NUL-free, within `max_identifier_bytes`) and reject a
            // non-unrestricted `PopulationDomain` with zero predicates instead of silently
            // matching all rows.
            let fixture = load_fixture();
            let root = "/cut1";
            let (fs, inputs) = mount_cut1(&fixture, root);
            let inventory = pin_authoritative_inventory(
                &fs,
                &fixture.namespace,
                &fixture.authority_id,
                &inputs,
            )
            .expect("pin inventory");
            let manifest = capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture");

            let max_len = EvidenceLimits::DEFAULT.max_identifier_bytes;
            let oversized_id = "s".repeat(max_len + 1);
            for (label, bad_segment_id) in [
                ("empty", String::new()),
                ("whitespace_only", "   ".to_owned()),
                ("nul_byte", "seg\0f9".to_owned()),
                ("oversized", oversized_id),
            ] {
                let mut bad_seg_req = ken_day_slice_request(
                    &bad_segment_id,
                    "wit-f9-seg",
                    "2026-01-01",
                    "2026-01-02",
                );
                bad_seg_req.segment_spec.segment_id = bad_segment_id;
                assert!(
                    matches!(
                        reconstruct_segment_coverage(
                            &fs,
                            root,
                            &inventory,
                            &manifest,
                            &bad_seg_req,
                        ),
                        Err(CoverageError::InvalidSegmentSpec { .. })
                    ),
                    "invalid segment_id ({label}) must be rejected with InvalidSegmentSpec"
                );
            }

            // Exact max_identifier_bytes length remains valid.
            let max_valid_id = "s".repeat(max_len);
            let max_valid_req =
                ken_day_slice_request(&max_valid_id, "wit-f9-max", "2026-01-01", "2026-01-02");
            let reconstructed_max =
                reconstruct_segment_coverage(&fs, root, &inventory, &manifest, &max_valid_req)
                    .expect("segment_id at exact max_identifier_bytes must be accepted");
            assert_eq!(reconstructed_max.segment.segment_id, max_valid_id);

            // Non-unrestricted domain with zero predicates must be rejected.
            let mut empty_domain_req =
                ken_day_slice_request("seg-f9-empty", "wit-f9-empty", "2026-01-01", "2026-01-02");
            empty_domain_req.segment_spec.temporal_axis = None;
            empty_domain_req.segment_spec.domain = PopulationDomain {
                equalities: vec![],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role: None,
                unrestricted: false,
            };
            assert!(
                matches!(
                    reconstruct_segment_coverage(
                        &fs,
                        root,
                        &inventory,
                        &manifest,
                        &empty_domain_req,
                    ),
                    Err(CoverageError::InvalidSegmentSpec { .. })
                ),
                "unrestricted: false with empty predicate lists must be rejected"
            );
        }
    }
}
