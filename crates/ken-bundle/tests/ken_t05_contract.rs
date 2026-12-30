//! Contract tests for `T05` — bounded v2 investigation carrier
//! (`ken.investigation-bundle/v2`, `.ken` binary framing, version dispatch, `RFC 13` §4, `PR04`).
//!
//! Structured into `ken_t05_contract::golden` and `ken_t05_contract::boundary` so
//! `cargo test --test ken_t05_contract`, `cargo test ken_t05_contract::golden`, and
//! `cargo test ken_t05_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t05_contract {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_bundle::{
        BUNDLE_FORMAT_VERSION, BUNDLE_V2_FORMAT_VERSION, BUNDLE_V2_MANIFEST_DOMAIN,
        BundleEntryInputV2, BundleEntryV2, BundleKindV2, BundleLimits, BundleLimitsV2,
        BundleManifest, BundleManifestV2, BundleRoleV2, BundleV2Error, BundleVersion,
        CARRIER_HEADER_LEN, CARRIER_MAGIC, CARRIER_WIRE_VERSION_V2, EntryAvailabilityV2,
        EntryResolutionV2, ParentRefV2, PortableBundleV2, VersionedBundle, VersionedManifest,
        decode_carrier_v2, decode_carrier_v2_reader, encode_carrier_v2, encode_manifest_v2_jcs,
        export_bundle, export_bundle_v2, import_bundle_to_dir, import_bundle_v2_to_dir,
        inspect_carrier_version, inspect_manifest_version, load_and_verify_from_dir,
        load_and_verify_v2_from_dir, load_and_verify_versioned_from_dir, parse_manifest_v2_bytes,
        parse_versioned_manifest, read_carrier_v2_from_path, verify_bundle, verify_bundle_v2,
        verify_versioned_bundle, write_carrier_v2_to_path,
    };
    use ken_canon::domain_digest_hex;
    use serde::Deserialize;
    use serde_json::{Map, Value, json};
    use sha2::{Digest, Sha256};

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn scratch_dir(label: &str) -> PathBuf {
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-t05-contract-{}-{label}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).expect("create dst dir");
        for entry in fs::read_dir(src).expect("read src dir") {
            let entry = entry.expect("dir entry");
            let file_type = entry.file_type().expect("file type");
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if file_type.is_dir() {
                copy_dir_recursive(&from, &to);
            } else {
                fs::copy(&from, &to).expect("copy file");
            }
        }
    }

    fn baseline_entry_inputs() -> Vec<BundleEntryInputV2> {
        vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: br#"{"version":"data-query-ir/v1","relation":"items"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.catalog.json".to_owned(),
                bytes: br#"{"format":"wesley-data-catalog/v2","relations":["items"]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.catalog.json".to_owned(),
                bytes: br#"{"version":"ken.evidence-catalog/v1","relations":["items"]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: br#"{"profile":"bunny.exact/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: br#"{"profile":"ken.exec/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage.manifest.json".to_owned(),
                bytes: br#"{"version":"ken.coverage-manifest/v1","segments":[]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/cut-items.jsonl".to_owned(),
                bytes: b"{\"factId\":\"r1\",\"run\":\"run-a\",\"seq\":1,\"val\":10}\n{\"factId\":\"r1\",\"run\":\"run-a\",\"seq\":2,\"val\":15}\n".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: br#"{"rows":[{"group":"g1","sum":15}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: br#"{"rows":[{"ordinal":0,"refs":["run-a:2"]}]}"#.to_vec(),
            },
        ]
    }

    fn export_sample_baseline(limits: BundleLimitsV2) -> PortableBundleV2 {
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            baseline_entry_inputs(),
            limits,
        )
        .expect("baseline export succeeds")
    }

    fn export_sample_branch(
        parent: &PortableBundleV2,
        include_parent_manifest: bool,
        limits: BundleLimitsV2,
    ) -> PortableBundleV2 {
        let mut entries = baseline_entry_inputs();
        // Replace expected outputs with counterfactual branch expectations;
        // shared inputs/catalogs/query/profiles remain identical (deduplicated once).
        entries.retain(|e| {
            !matches!(
                e,
                BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::ExpectedResult | BundleRoleV2::ExpectedLineage,
                    ..
                }
            )
        });
        entries.extend([
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/branch-result.json".to_owned(),
                bytes: br#"{"rows":[{"group":"g1","sum":10}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/branch-lineage.json".to_owned(),
                bytes: br#"{"rows":[{"ordinal":0,"refs":["run-a:1"]}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: br#"{"profile":"parley-vous.resolve/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::AssertionOverlay,
                path: "branch/overlay.json".to_owned(),
                bytes: br#"{"version":"ken.assertion-overlay/v1","scenarioId":"retract-r1-2"}"#
                    .to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaselineReceipt,
                path: "branch/baseline-receipt.json".to_owned(),
                bytes: br#"{"rows":[{"group":"g1","sum":15}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BranchReceipt,
                path: "branch/branch-receipt.json".to_owned(),
                bytes: br#"{"version":"ken.branch-receipt/v1","isCounterfactual":true}"#.to_vec(),
            },
        ]);
        if include_parent_manifest {
            let parent_manifest_bytes =
                encode_manifest_v2_jcs(&parent.manifest).expect("encode parent manifest");
            // Also include parent's expected lineage bytes if needed for full parent replay.
            entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ParentManifest,
                path: "parent/manifest.v2.json".to_owned(),
                bytes: parent_manifest_bytes,
            });
            entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaselineInput,
                path: "parent/expected-lineage.json".to_owned(),
                bytes: br#"{"rows":[{"ordinal":0,"refs":["run-a:2"]}]}"#.to_vec(),
            });
        }
        export_bundle_v2(
            BundleKindV2::Branch,
            Some(ParentRefV2 {
                parent_artifact_digest: parent.artifact_digest().to_owned(),
            }),
            entries,
            limits,
        )
        .expect("branch export succeeds")
    }

    fn recompute_manifest_artifact_digest(manifest: &mut BundleManifestV2) {
        let mut obj = Map::new();
        obj.insert("version".to_owned(), json!(BUNDLE_V2_FORMAT_VERSION));
        obj.insert(
            "kind".to_owned(),
            serde_json::to_value(manifest.kind).expect("serialize kind"),
        );
        if let Some(p) = &manifest.parent {
            obj.insert(
                "parent".to_owned(),
                serde_json::to_value(p).expect("serialize parent"),
            );
        }
        obj.insert(
            "offlineComplete".to_owned(),
            Value::Bool(manifest.offline_complete),
        );
        obj.insert(
            "roleMap".to_owned(),
            serde_json::to_value(&manifest.role_map).expect("serialize roleMap"),
        );
        obj.insert(
            "entries".to_owned(),
            serde_json::to_value(&manifest.entries).expect("serialize entries"),
        );
        manifest.artifact_digest =
            domain_digest_hex(BUNDLE_V2_MANIFEST_DOMAIN, &Value::Object(obj))
                .expect("compute artifact digest");
    }

    fn grandchild_base_entries(parent_b_manifest_bytes: Vec<u8>) -> Vec<BundleEntryInputV2> {
        let mut entries = baseline_entry_inputs();
        entries.retain(|e| {
            !matches!(
                e,
                BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::ExpectedResult | BundleRoleV2::ExpectedLineage,
                    ..
                }
            )
        });
        entries.extend([
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/grandchild-result.json".to_owned(),
                bytes: br#"{"rows":[{"group":"g1","sum":5}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/grandchild-lineage.json".to_owned(),
                bytes: br#"{"rows":[{"ordinal":0,"refs":["run-a:0"]}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: br#"{"profile":"parley-vous.resolve/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::AssertionOverlay,
                path: "branch/grandchild-overlay.json".to_owned(),
                bytes: br#"{"version":"ken.assertion-overlay/v1","scenarioId":"retract-r1-1"}"#
                    .to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaselineReceipt,
                path: "branch/grandchild-baseline-receipt.json".to_owned(),
                bytes: br#"{"rows":[{"group":"g1","sum":10}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BranchReceipt,
                path: "branch/grandchild-receipt.json".to_owned(),
                bytes: br#"{"version":"ken.branch-receipt/v1","isCounterfactual":true,"depth":2}"#
                    .to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ParentManifest,
                path: "parent/branch-b.manifest.v2.json".to_owned(),
                bytes: parent_b_manifest_bytes,
            },
        ]);
        entries
    }

    fn append_missing_parent_blobs(
        entries: &mut Vec<BundleEntryInputV2>,
        parent: &PortableBundleV2,
        include_path: impl Fn(&str) -> bool,
        remap_path: impl Fn(&str) -> Option<String>,
    ) {
        let mut present_blobs: std::collections::BTreeSet<(String, u64)> = entries
            .iter()
            .filter_map(|e| match e {
                BundleEntryInputV2::Embedded { bytes, .. } => Some((
                    sha256_hex(bytes),
                    u64::try_from(bytes.len()).expect("len fits u64"),
                )),
                BundleEntryInputV2::External { .. } => None,
            })
            .collect();
        let mut used_paths: std::collections::BTreeSet<String> = entries
            .iter()
            .map(|e| match e {
                BundleEntryInputV2::Embedded { path, .. }
                | BundleEntryInputV2::External { path, .. } => path.clone(),
            })
            .collect();

        for (idx, (path, bytes)) in parent.files.iter().enumerate() {
            if !include_path(path) {
                continue;
            }
            let blob_key = (
                sha256_hex(bytes),
                u64::try_from(bytes.len()).expect("len fits u64"),
            );
            if present_blobs.contains(&blob_key) {
                continue;
            }
            let dest_path = if let Some(custom) = remap_path(path) {
                custom
            } else if !used_paths.contains(path) {
                path.clone()
            } else {
                format!("parent-blobs/{idx}-{path}")
            };
            present_blobs.insert(blob_key);
            used_paths.insert(dest_path.clone());
            entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaselineInput,
                path: dest_path,
                bytes: bytes.clone(),
            });
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V1CompatFixture {
        cut_digest: String,
        catalog_digest: String,
        query_ir_digest: String,
        numeric_profile: String,
        execution_profile: String,
        expected_result_digest: String,
        lineage_digest: String,
        files: BTreeMap<String, String>,
        external_refs: Vec<String>,
        expected_manifest_digest: String,
        expected_manifest: BundleManifest,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V2BundleFixture {
        kind: BundleKindV2,
        parent_artifact_digest: Option<String>,
        entries: Vec<V2FixtureEntry>,
        expected_artifact_digest: String,
        expected_carrier_sha256: String,
        expected_offline_complete: bool,
        expected_parent_replay_available: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V2FixtureEntry {
        role: BundleRoleV2,
        path: String,
        availability: String,
        content_utf8: Option<String>,
        locator: Option<String>,
        size_bytes: Option<u64>,
        sha256: Option<String>,
    }

    fn fixture_to_inputs(entries: &[V2FixtureEntry]) -> Vec<BundleEntryInputV2> {
        entries
            .iter()
            .map(|e| match e.availability.as_str() {
                "embedded" => BundleEntryInputV2::Embedded {
                    role: e.role,
                    path: e.path.clone(),
                    bytes: e
                        .content_utf8
                        .as_ref()
                        .expect("embedded fixture entry has contentUtf8")
                        .as_bytes()
                        .to_vec(),
                },
                "external" => BundleEntryInputV2::External {
                    role: e.role,
                    path: e.path.clone(),
                    locator: e
                        .locator
                        .clone()
                        .expect("external fixture entry has locator"),
                    size_bytes: e.size_bytes.expect("external entry has sizeBytes"),
                    sha256: e.sha256.clone().expect("external entry has sha256"),
                },
                other => panic!("unexpected fixture availability {other:?}"),
            })
            .collect()
    }

    mod golden {
        use super::*;

        /// Acceptance (`ken_t05_contract::golden`): Relocating the v2 sample to a
        /// second directory (and deleting the original) preserves artifact identity
        /// and exact entry bytes across both `.ken` carrier and extracted directory forms.
        #[test]
        fn relocating_v2_sample_preserves_artifact_identity_and_exact_entry_bytes() {
            let limits = BundleLimitsV2::default();
            let bundle = export_sample_baseline(limits);
            assert_eq!(bundle.manifest.version, BUNDLE_V2_FORMAT_VERSION);
            assert_eq!(BUNDLE_V2_FORMAT_VERSION, BUNDLE_V2_MANIFEST_DOMAIN);
            assert!(bundle.manifest.offline_complete);

            let caps = verify_bundle_v2(&bundle, limits).expect("verify v2 baseline");
            assert!(caps.offline_complete);
            assert!(caps.all_declared_entries_embedded);
            assert_eq!(caps.external_dependencies.len(), 0);

            // Round-trip `.ken` binary carrier through relocation + original deletion.
            let dir_a = scratch_dir("v2-reloc-a");
            let dir_b = scratch_dir("v2-reloc-b");
            let carrier_a = dir_a.join("investigation.ken");
            let carrier_b = dir_b.join("investigation.ken");
            write_carrier_v2_to_path(&bundle, &carrier_a, limits).expect("write .ken");
            let raw_carrier = fs::read(&carrier_a).expect("read .ken");
            assert_eq!(
                inspect_carrier_version(&raw_carrier).expect("inspect version"),
                CARRIER_WIRE_VERSION_V2
            );
            fs::copy(&carrier_a, &carrier_b).expect("copy .ken to dir B");

            // Also extract directory tree into dir A, copy to dir B, then remove dir A.
            let tree_a = dir_a.join("extracted");
            let tree_b = dir_b.join("extracted");
            let extracted_manifest =
                import_bundle_v2_to_dir(&bundle, &tree_a, limits).expect("import v2 to dir A");
            copy_dir_recursive(&tree_a, &tree_b);
            fs::remove_dir_all(&dir_a).expect("delete original dir A");

            let reloaded_carrier =
                read_carrier_v2_from_path(&carrier_b, limits).expect("reload .ken from dir B");
            assert_eq!(reloaded_carrier, bundle);
            assert_eq!(reloaded_carrier.artifact_digest(), bundle.artifact_digest());

            let reloaded_dir = load_and_verify_v2_from_dir(&tree_b, &extracted_manifest, limits)
                .expect("reload dir B");
            assert_eq!(reloaded_dir, bundle);

            let reencoded = encode_carrier_v2(&reloaded_dir, limits).expect("re-encode .ken");
            assert_eq!(reencoded, raw_carrier);

            // Reader stream decoder agrees byte-for-byte with slice decoder.
            let from_reader =
                decode_carrier_v2_reader(Cursor::new(&raw_carrier), limits).expect("reader decode");
            assert_eq!(from_reader, bundle);

            fs::remove_dir_all(&dir_b).expect("cleanup dir B");
        }

        /// Acceptance (`ken_t05_contract::golden`): Reordering input entries yields the
        /// exact same canonical manifest, `artifactDigest`, and `.ken` carrier bytes.
        #[test]
        fn entry_permutation_yields_identical_artifact_digest_and_carrier_bytes() {
            let limits = BundleLimitsV2::default();
            let forward = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                baseline_entry_inputs(),
                limits,
            )
            .expect("forward export");

            let mut reversed_inputs = baseline_entry_inputs();
            reversed_inputs.reverse();
            let reversed = export_bundle_v2(BundleKindV2::Baseline, None, reversed_inputs, limits)
                .expect("reversed export");

            assert_eq!(forward.artifact_digest(), reversed.artifact_digest());
            assert_eq!(forward, reversed);
            assert_eq!(
                encode_carrier_v2(&forward, limits).unwrap(),
                encode_carrier_v2(&reversed, limits).unwrap()
            );
        }

        /// Acceptance (`ken_t05_contract::golden`): Branch carrier with embedded parent
        /// manifest and deduplicated shared entries supports offline parent replay, while
        /// parent-digest-only remains a valid reference without an offline replay claim.
        #[test]
        fn branch_carrier_deduplicates_shared_entries_and_distinguishes_parent_replay_readiness() {
            let limits = BundleLimitsV2::default();
            let parent = export_sample_baseline(limits);

            let self_contained = export_sample_branch(&parent, true, limits);
            let caps_full =
                verify_bundle_v2(&self_contained, limits).expect("verify self-contained branch");
            assert!(caps_full.offline_complete);
            assert!(caps_full.parent_replay_available);
            assert!(caps_full.all_declared_entries_embedded);

            // Round-trip through `.ken` carrier bytes.
            let bytes = encode_carrier_v2(&self_contained, limits).expect("encode branch");
            let decoded = decode_carrier_v2(&bytes, limits).expect("decode branch");
            assert_eq!(decoded, self_contained);

            // Parent-digest-only branch is valid as a reference, never claims offline parent replay.
            let ref_only = export_sample_branch(&parent, false, limits);
            let caps_ref =
                verify_bundle_v2(&ref_only, limits).expect("verify reference-only branch");
            assert!(caps_ref.all_declared_entries_embedded);
            assert!(!caps_ref.parent_replay_available);
            assert!(!caps_ref.offline_complete);
            assert!(!ref_only.manifest.offline_complete);
        }

        /// Acceptance (`ken_t05_contract::golden`, F-15): A complete multi-level branch
        /// chain `Baseline A -> Branch B (complete) -> Grandchild C (complete with A + B
        /// embedded)` reports `parent_replay_available == true` and `offline_complete == true`
        /// across export, verification, and `.ken` carrier round-trip.
        #[test]
        fn multi_level_complete_branch_chain_reports_parent_replay_and_offline_complete() {
            let limits = BundleLimitsV2::default();
            let baseline_a = export_sample_baseline(limits);
            let branch_b = export_sample_branch(&baseline_a, true, limits);
            assert!(branch_b.manifest.offline_complete);

            // Case 1a: Grandchild C embeds B's manifest and A's manifest at B's declared path.
            let b_manifest_bytes = encode_manifest_v2_jcs(&branch_b.manifest).unwrap();
            let mut entries_same_path = grandchild_base_entries(b_manifest_bytes.clone());
            append_missing_parent_blobs(&mut entries_same_path, &branch_b, |_| true, |_| None);
            let grandchild_c = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: branch_b.artifact_digest().to_owned(),
                }),
                entries_same_path,
                limits,
            )
            .expect("grandchild C export succeeds");
            let caps_c = verify_bundle_v2(&grandchild_c, limits).expect("verify grandchild C");
            assert!(caps_c.all_declared_entries_embedded);
            assert!(caps_c.parent_replay_available);
            assert!(caps_c.offline_complete);
            assert!(grandchild_c.manifest.offline_complete);

            let carrier = encode_carrier_v2(&grandchild_c, limits).expect("encode grandchild C");
            let decoded = decode_carrier_v2(&carrier, limits).expect("decode grandchild C");
            assert_eq!(decoded, grandchild_c);

            // Case 1b: Grandchild C embeds A's manifest at an alternate BaselineInput path
            // matched by (sha256, size_bytes) while still supplying all of A's and B's blobs.
            let mut entries_alt_path = grandchild_base_entries(b_manifest_bytes);
            append_missing_parent_blobs(
                &mut entries_alt_path,
                &branch_b,
                |_| true,
                |p| {
                    (p == "parent/manifest.v2.json")
                        .then(|| "ancestors/baseline-a.manifest.v2.json".to_owned())
                },
            );
            let grandchild_alt = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: branch_b.artifact_digest().to_owned(),
                }),
                entries_alt_path,
                limits,
            )
            .expect("grandchild C (alternate ancestor path) export succeeds");
            let caps_alt =
                verify_bundle_v2(&grandchild_alt, limits).expect("verify grandchild C alt");
            assert!(caps_alt.all_declared_entries_embedded);
            assert!(caps_alt.parent_replay_available);
            assert!(caps_alt.offline_complete);
            assert!(grandchild_alt.manifest.offline_complete);
        }

        /// Regression (`ken_t05_contract::golden`, FB-6): Acyclic multi-generation
        /// chain `Baseline B0 -> Branch B1 (parentManifest = "parent/manifest.json")
        /// -> Branch B2 (parentManifest = "parent/manifest.json", B0 embedded at
        /// "baseline/b0_manifest.json")` exports, verifies, and round-trips through
        /// `.ken` with `parent_replay_available == true` and `offline_complete == true`.
        #[test]
        fn reused_parent_manifest_path_across_generations_verifies_and_round_trips() {
            let limits = BundleLimitsV2::default();
            let baseline_b0 = export_sample_baseline(limits);
            let sample_b1 = export_sample_branch(&baseline_b0, true, limits);

            // Re-export B1 using standard path "parent/manifest.json".
            let b1_entries: Vec<BundleEntryInputV2> = sample_b1
                .manifest
                .entries
                .iter()
                .map(|e| {
                    let bytes = sample_b1
                        .files
                        .iter()
                        .find(|(p, _)| p == &e.path)
                        .expect("embedded bytes")
                        .1
                        .clone();
                    let path = if e.role == BundleRoleV2::ParentManifest {
                        "parent/manifest.json".to_owned()
                    } else {
                        e.path.clone()
                    };
                    BundleEntryInputV2::Embedded {
                        role: e.role,
                        path,
                        bytes,
                    }
                })
                .collect();
            let branch_b1 = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: baseline_b0.artifact_digest().to_owned(),
                }),
                b1_entries,
                limits,
            )
            .expect("B1 export succeeds");
            assert!(branch_b1.manifest.offline_complete);

            let b1_manifest_bytes = encode_manifest_v2_jcs(&branch_b1.manifest).unwrap();
            let make_b2_base = || {
                let mut entries = grandchild_base_entries(b1_manifest_bytes.clone());
                for entry in &mut entries {
                    if let BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::ParentManifest,
                        path,
                        ..
                    } = entry
                    {
                        *path = "parent/manifest.json".to_owned();
                    }
                }
                entries
            };

            // B2 reuses "parent/manifest.json" for B1 and embeds B0 at "baseline/b0_manifest.json".
            let mut b2_entries = make_b2_base();
            append_missing_parent_blobs(
                &mut b2_entries,
                &branch_b1,
                |_| true,
                |p| (p == "parent/manifest.json").then(|| "baseline/b0_manifest.json".to_owned()),
            );
            let branch_b2 = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: branch_b1.artifact_digest().to_owned(),
                }),
                b2_entries,
                limits,
            )
            .expect("B2 export with reused parent/manifest.json path succeeds");
            assert!(branch_b2.manifest.offline_complete);

            let caps_b2 = verify_bundle_v2(&branch_b2, limits).expect("verify B2");
            assert!(caps_b2.all_declared_entries_embedded);
            assert!(caps_b2.parent_replay_available);
            assert!(caps_b2.offline_complete);
            let carrier = encode_carrier_v2(&branch_b2, limits).expect("encode B2");
            assert_eq!(decode_carrier_v2(&carrier, limits).unwrap(), branch_b2);

            // When B2 reuses "parent/manifest.json" for B1 but omits B0's manifest,
            // B1's manifest at "parent/manifest.json" must NOT be mistaken for B0 nor
            // falsely rejected as a cycle; it cleanly reports incomplete parent replay.
            let mut b2_missing_b0 = make_b2_base();
            append_missing_parent_blobs(
                &mut b2_missing_b0,
                &branch_b1,
                |p| p != "parent/manifest.json",
                |_| None,
            );
            let b2_incomplete = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: branch_b1.artifact_digest().to_owned(),
                }),
                b2_missing_b0,
                limits,
            )
            .expect("B2 missing B0 manifest exports cleanly with offline_complete = false");
            let caps_incomplete =
                verify_bundle_v2(&b2_incomplete, limits).expect("verify incomplete B2");
            assert!(!caps_incomplete.parent_replay_available);
            assert!(!caps_incomplete.offline_complete);
            assert!(!b2_incomplete.manifest.offline_complete);
        }

        /// Acceptance (`ken_t05_contract::golden`): Existing v1 fixture hashes remain
        /// bit-for-bit stable and version dispatch routes v1 vs v2 cleanly without
        /// altering v1 transport semantics.
        #[test]
        fn existing_v1_fixture_hashes_stay_stable_under_version_dispatch() {
            let raw = fs::read_to_string(
                repo_root().join("fixtures/replay/pr04_v1_compat_manifest.json"),
            )
            .expect("read v1 compat fixture");
            let fixture: V1CompatFixture =
                serde_json::from_str(&raw).expect("parse v1 compat fixture");

            let files: BTreeMap<String, Vec<u8>> = fixture
                .files
                .iter()
                .map(|(k, v)| (k.clone(), v.as_bytes().to_vec()))
                .collect();
            let v1_limits = BundleLimits::default();
            let v2_limits = BundleLimitsV2::default();
            let v1_bundle = export_bundle(
                &fixture.cut_digest,
                &fixture.catalog_digest,
                &fixture.query_ir_digest,
                &fixture.numeric_profile,
                &fixture.execution_profile,
                &fixture.expected_result_digest,
                &fixture.lineage_digest,
                files,
                &fixture.external_refs,
                v1_limits,
            )
            .expect("export v1 bundle");

            assert_eq!(v1_bundle.manifest.version, BUNDLE_FORMAT_VERSION);
            assert_eq!(
                v1_bundle.manifest.manifest_digest,
                fixture.expected_manifest_digest
            );
            assert_eq!(v1_bundle.manifest, fixture.expected_manifest);
            verify_bundle(&v1_bundle, v1_limits).expect("v1 verify passes");

            // Version dispatch recognizes v1 and v2 distinctly.
            let v1_manifest_json =
                serde_json::to_vec(&v1_bundle.manifest).expect("serialize v1 manifest");
            assert_eq!(
                inspect_manifest_version(&v1_manifest_json, v2_limits.max_manifest_bytes).unwrap(),
                BundleVersion::V1
            );
            assert!(matches!(
                parse_versioned_manifest(&v1_manifest_json, v2_limits).unwrap(),
                VersionedManifest::V1(m) if *m == v1_bundle.manifest
            ));

            let dir_v1 = scratch_dir("v1-dispatch");
            import_bundle_to_dir(&v1_bundle, &dir_v1, v1_limits).expect("import v1");
            let loaded_v1 = load_and_verify_versioned_from_dir(
                &dir_v1,
                &v1_manifest_json,
                v1_limits,
                v2_limits,
            )
            .expect("dispatch load v1");
            assert_eq!(loaded_v1, VersionedBundle::V1(Box::new(v1_bundle.clone())));
            verify_versioned_bundle(&loaded_v1, v1_limits, v2_limits).expect("verify v1 dispatch");
            let direct_v1 =
                load_and_verify_from_dir(&dir_v1, &v1_bundle.manifest, v1_limits).unwrap();
            assert_eq!(direct_v1, v1_bundle);
            fs::remove_dir_all(&dir_v1).expect("cleanup v1 dir");

            // Dispatch also loads v2 cleanly.
            let v2_bundle = export_sample_baseline(v2_limits);
            let v2_manifest_json = encode_manifest_v2_jcs(&v2_bundle.manifest).unwrap();
            assert_eq!(
                inspect_manifest_version(&v2_manifest_json, v2_limits.max_manifest_bytes).unwrap(),
                BundleVersion::V2
            );
            assert!(matches!(
                parse_versioned_manifest(&v2_manifest_json, v2_limits).unwrap(),
                VersionedManifest::V2(m) if *m == v2_bundle.manifest
            ));
            let dir_v2 = scratch_dir("v2-dispatch");
            import_bundle_v2_to_dir(&v2_bundle, &dir_v2, v2_limits).expect("import v2");
            let loaded_v2 = load_and_verify_versioned_from_dir(
                &dir_v2,
                &v2_manifest_json,
                v1_limits,
                v2_limits,
            )
            .expect("dispatch load v2");
            assert_eq!(loaded_v2, VersionedBundle::V2(Box::new(v2_bundle)));
            verify_versioned_bundle(&loaded_v2, v1_limits, v2_limits).expect("verify v2 dispatch");
            fs::remove_dir_all(&dir_v2).expect("cleanup v2 dir");
        }

        /// Acceptance (`ken_t05_contract::golden`): Committed versioned v2 baseline and
        /// branch fixtures reproduce their exact pinned `artifactDigest` and `.ken` hash.
        #[test]
        fn committed_v2_fixtures_reproduce_pinned_digests_and_carrier_hashes() {
            let limits = BundleLimitsV2::default();
            for rel in [
                "fixtures/replay/pr04_v2_baseline_bundle.json",
                "fixtures/replay/pr04_v2_branch_bundle.json",
            ] {
                let raw = fs::read_to_string(repo_root().join(rel)).expect("read v2 fixture");
                let fixture: V2BundleFixture =
                    serde_json::from_str(&raw).expect("parse v2 fixture");
                let parent = fixture.parent_artifact_digest.map(|d| ParentRefV2 {
                    parent_artifact_digest: d,
                });
                let bundle = export_bundle_v2(
                    fixture.kind,
                    parent,
                    fixture_to_inputs(&fixture.entries),
                    limits,
                )
                .expect("export v2 fixture");
                let caps = verify_bundle_v2(&bundle, limits).expect("verify v2 fixture");
                let carrier = encode_carrier_v2(&bundle, limits).expect("encode v2 fixture");
                let carrier_sha = sha256_hex(&carrier);

                assert_eq!(
                    bundle.artifact_digest(),
                    fixture.expected_artifact_digest,
                    "artifactDigest mismatch for {rel}"
                );
                assert_eq!(
                    carrier_sha, fixture.expected_carrier_sha256,
                    "carrier SHA-256 mismatch for {rel}"
                );
                assert_eq!(caps.offline_complete, fixture.expected_offline_complete);
                assert_eq!(
                    caps.parent_replay_available,
                    fixture.expected_parent_replay_available
                );
            }
        }

        /// Acceptance (`ken_t05_contract::golden`): Evaluator input roles and expected
        /// commitment roles are strictly disjoint across all v2 roles.
        #[test]
        fn evaluator_input_and_expected_commitment_roles_are_disjoint() {
            let all_roles = [
                BundleRoleV2::Query,
                BundleRoleV2::BaseCatalog,
                BundleRoleV2::EvidenceCatalog,
                BundleRoleV2::NumericProfile,
                BundleRoleV2::ExecutionProfile,
                BundleRoleV2::ResolutionProfile,
                BundleRoleV2::CoverageManifest,
                BundleRoleV2::CoverageDecision,
                BundleRoleV2::TrustSnapshot,
                BundleRoleV2::PinnedInput,
                BundleRoleV2::ExpectedResult,
                BundleRoleV2::ExpectedLineage,
                BundleRoleV2::ExpectedExplanation,
                BundleRoleV2::AssertionOverlay,
                BundleRoleV2::BaselineReceipt,
                BundleRoleV2::BranchReceipt,
                BundleRoleV2::ParentManifest,
                BundleRoleV2::BaselineInput,
                BundleRoleV2::Auxiliary,
            ];
            let mut input_count = 0usize;
            let mut expected_count = 0usize;
            for role in all_roles {
                assert!(
                    !(role.is_evaluator_input() && role.is_expected_commitment()),
                    "role {role:?} must not be both evaluator input and expected commitment"
                );
                if role.is_evaluator_input() {
                    input_count += 1;
                }
                if role.is_expected_commitment() {
                    expected_count += 1;
                }
            }
            assert!(input_count > 0 && expected_count > 0);
        }
    }

    mod boundary {
        use super::*;

        /// Acceptance (`ken_t05_contract::boundary`): Removing ANY mandatory semantic
        /// role fails even when every remaining file in the inventory is hash-complete.
        #[test]
        fn removing_any_mandatory_role_fails_despite_complete_file_inventory() {
            let limits = BundleLimitsV2::default();
            let mandatory_baseline = [
                BundleRoleV2::Query,
                BundleRoleV2::BaseCatalog,
                BundleRoleV2::EvidenceCatalog,
                BundleRoleV2::NumericProfile,
                BundleRoleV2::ExecutionProfile,
                BundleRoleV2::CoverageManifest,
                BundleRoleV2::PinnedInput,
                BundleRoleV2::ExpectedResult,
                BundleRoleV2::ExpectedLineage,
            ];
            for omitted in mandatory_baseline {
                let filtered: Vec<_> = baseline_entry_inputs()
                    .into_iter()
                    .filter(|e| match e {
                        BundleEntryInputV2::Embedded { role, .. }
                        | BundleEntryInputV2::External { role, .. } => *role != omitted,
                    })
                    .collect();
                let err = export_bundle_v2(BundleKindV2::Baseline, None, filtered, limits)
                    .expect_err("omitting mandatory role must fail");
                assert_eq!(err, BundleV2Error::MissingRequiredRole { role: omitted });
            }

            // Branch mandatory roles must also fail when omitted.
            let parent = export_sample_baseline(limits);
            let branch_mandatory = [
                BundleRoleV2::ResolutionProfile,
                BundleRoleV2::AssertionOverlay,
                BundleRoleV2::BaselineReceipt,
                BundleRoleV2::BranchReceipt,
            ];
            for omitted in branch_mandatory {
                let full_branch = export_sample_branch(&parent, false, limits);
                let mut inputs: Vec<BundleEntryInputV2> = full_branch
                    .manifest
                    .entries
                    .iter()
                    .filter(|e| e.role != omitted)
                    .map(|e| {
                        let bytes = full_branch
                            .files
                            .iter()
                            .find(|(p, _)| p == &e.path)
                            .expect("embedded bytes")
                            .1
                            .clone();
                        BundleEntryInputV2::Embedded {
                            role: e.role,
                            path: e.path.clone(),
                            bytes,
                        }
                    })
                    .collect();
                let err = export_bundle_v2(
                    BundleKindV2::Branch,
                    full_branch.manifest.parent.clone(),
                    std::mem::take(&mut inputs),
                    limits,
                )
                .expect_err("omitting mandatory branch role must fail");
                assert_eq!(err, BundleV2Error::MissingRequiredRole { role: omitted });
            }
        }

        /// Acceptance (`ken_t05_contract::boundary`): Duplicate singleton roles and
        /// duplicate paths fail across export, verification, and carrier decode.
        #[test]
        fn duplicate_singleton_roles_and_duplicate_paths_fail() {
            let limits = BundleLimitsV2::default();
            for singleton in [
                BundleRoleV2::Query,
                BundleRoleV2::BaseCatalog,
                BundleRoleV2::EvidenceCatalog,
                BundleRoleV2::NumericProfile,
                BundleRoleV2::ExecutionProfile,
                BundleRoleV2::CoverageManifest,
                BundleRoleV2::ExpectedResult,
                BundleRoleV2::ExpectedLineage,
            ] {
                let mut inputs = baseline_entry_inputs();
                inputs.push(BundleEntryInputV2::Embedded {
                    role: singleton,
                    path: format!("conflict/{}.json", singleton.as_str()),
                    bytes: b"{}".to_vec(),
                });
                let err = export_bundle_v2(BundleKindV2::Baseline, None, inputs, limits)
                    .expect_err("duplicate singleton role must fail");
                assert_eq!(
                    err,
                    BundleV2Error::DuplicateSingletonRole { role: singleton }
                );
            }

            // Duplicate path across two multi-entry PinnedInput entries fails.
            let mut dup_path_inputs = baseline_entry_inputs();
            dup_path_inputs.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/cut-items.jsonl".to_owned(),
                bytes: b"{\"duplicate\":true}\n".to_vec(),
            });
            let err = export_bundle_v2(BundleKindV2::Baseline, None, dup_path_inputs, limits)
                .expect_err("duplicate path must fail");
            assert_eq!(
                err,
                BundleV2Error::DuplicatePath {
                    path: "inputs/cut-items.jsonl".to_owned()
                }
            );

            // Baseline cannot carry branch-only roles or parent ref; branch requires parent ref.
            let mut bad_baseline = baseline_entry_inputs();
            bad_baseline.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::AssertionOverlay,
                path: "branch/overlay.json".to_owned(),
                bytes: b"{}".to_vec(),
            });
            assert!(matches!(
                export_bundle_v2(BundleKindV2::Baseline, None, bad_baseline, limits),
                Err(BundleV2Error::ForbiddenRoleForKind {
                    kind: BundleKindV2::Baseline,
                    role: BundleRoleV2::AssertionOverlay
                })
            ));
            assert!(matches!(
                export_bundle_v2(
                    BundleKindV2::Baseline,
                    Some(ParentRefV2 {
                        parent_artifact_digest: "aa".repeat(32)
                    }),
                    baseline_entry_inputs(),
                    limits
                ),
                Err(BundleV2Error::UnexpectedParentRef)
            ));
            assert!(matches!(
                export_bundle_v2(BundleKindV2::Branch, None, baseline_entry_inputs(), limits),
                Err(BundleV2Error::MissingParentRef)
            ));
        }

        /// Builds a baseline `PortableBundleV2` directly (bypassing `export_bundle_v2`)
        /// with extra embedded entries in valid canonical order, roleMap, and artifactDigest
        /// so `verify_bundle_v2` and `parse_manifest_v2_bytes` can be tested independently.
        fn craft_baseline_with_extra_embedded(
            extra: &[(BundleRoleV2, &str, &[u8])],
            limits: BundleLimitsV2,
        ) -> PortableBundleV2 {
            let mut bundle = export_sample_baseline(limits);
            let mut bytes_by_path: BTreeMap<String, Vec<u8>> = bundle.files.into_iter().collect();
            for &(role, path, bytes) in extra {
                bundle.manifest.entries.push(BundleEntryV2 {
                    role,
                    path: path.to_owned(),
                    size_bytes: u64::try_from(bytes.len()).expect("len fits u64"),
                    sha256: sha256_hex(bytes),
                    availability: EntryAvailabilityV2::Embedded,
                });
                bytes_by_path.insert(path.to_owned(), bytes.to_vec());
            }
            bundle.manifest.entries.sort_by(|a, b| {
                (a.role.as_str(), a.path.as_str()).cmp(&(b.role.as_str(), b.path.as_str()))
            });
            bundle.manifest.role_map.pinned_inputs = bundle
                .manifest
                .entries
                .iter()
                .filter(|e| e.role == BundleRoleV2::PinnedInput)
                .map(|e| e.path.clone())
                .collect();
            recompute_manifest_artifact_digest(&mut bundle.manifest);
            bundle.files = bundle
                .manifest
                .entries
                .iter()
                .map(|e| {
                    let bytes = bytes_by_path
                        .remove(&e.path)
                        .expect("embedded bytes present");
                    (e.path.clone(), bytes)
                })
                .collect();
            bundle
        }

        fn assert_prefix_conflict_rejected(
            expected_prefix: &str,
            expected_descendant: &str,
            extras: &[(BundleRoleV2, &str, &[u8])],
            limits: BundleLimitsV2,
        ) {
            let expected_err = BundleV2Error::PathPrefixConflict {
                path: expected_prefix.to_owned(),
                descendant: expected_descendant.to_owned(),
            };

            let mut inputs = baseline_entry_inputs();
            for &(role, path, bytes) in extras {
                inputs.push(BundleEntryInputV2::Embedded {
                    role,
                    path: path.to_owned(),
                    bytes: bytes.to_vec(),
                });
            }
            assert_eq!(
                export_bundle_v2(BundleKindV2::Baseline, None, inputs, limits),
                Err(expected_err.clone()),
                "export must reject path prefix conflict ({expected_prefix:?} vs {expected_descendant:?})"
            );

            let crafted = craft_baseline_with_extra_embedded(extras, limits);
            assert_eq!(
                verify_bundle_v2(&crafted, limits),
                Err(expected_err.clone()),
                "verify must reject path prefix conflict ({expected_prefix:?} vs {expected_descendant:?})"
            );

            let manifest_bytes =
                encode_manifest_v2_jcs(&crafted.manifest).expect("encode crafted manifest");
            assert_eq!(
                parse_manifest_v2_bytes(&manifest_bytes, limits),
                Err(expected_err.clone()),
                "parse_manifest_v2_bytes must reject path prefix conflict ({expected_prefix:?} vs {expected_descendant:?})"
            );

            let dir = scratch_dir("cr4-prefix-conflict");
            assert_eq!(
                import_bundle_v2_to_dir(&crafted, &dir, limits),
                Err(expected_err),
                "import_bundle_v2_to_dir must reject path prefix conflict ({expected_prefix:?} vs {expected_descendant:?})"
            );
            assert!(
                fs::read_dir(&dir)
                    .expect("read scratch dir")
                    .next()
                    .is_none(),
                "rejected bundle must not write partial files into extraction dir"
            );
            fs::remove_dir_all(&dir).expect("cleanup scratch dir");
        }

        /// Regression (`ken_t05_contract::boundary`, CR-4): File/directory path prefix
        /// conflicts (such as `"node"` + `"node/child"`, including with intervening
        /// ASCII entries like `"node.json"` or nested paths like `"dir/node"` +
        /// `"dir/node/deep/child"`) fail both export and verification, while non-prefix
        /// sibling controls (`"node"` + `"node_other/child"` and `"node"` + `"other/child"`)
        /// succeed across export, verification, and directory round-trip.
        #[test]
        fn file_directory_path_prefix_conflicts_fail_export_and_verification() {
            let limits = BundleLimitsV2::default();

            assert_prefix_conflict_rejected(
                "node",
                "node/child",
                &[
                    (BundleRoleV2::Auxiliary, "node", b"file-at-node"),
                    (
                        BundleRoleV2::PinnedInput,
                        "node/child",
                        b"{\"factId\":\"c1\"}\n",
                    ),
                ],
                limits,
            );
            assert_prefix_conflict_rejected(
                "node",
                "node/child",
                &[
                    (BundleRoleV2::Auxiliary, "node", b"file-at-node"),
                    (BundleRoleV2::Auxiliary, "node.json", b"{}"),
                    (BundleRoleV2::Auxiliary, "node-alt", b"alt"),
                    (
                        BundleRoleV2::PinnedInput,
                        "node/child",
                        b"{\"factId\":\"c2\"}\n",
                    ),
                ],
                limits,
            );
            assert_prefix_conflict_rejected(
                "dir/node",
                "dir/node/deep/child",
                &[
                    (BundleRoleV2::Auxiliary, "dir/node", b"file-at-dir-node"),
                    (
                        BundleRoleV2::PinnedInput,
                        "dir/node/deep/child",
                        b"{\"factId\":\"c3\"}\n",
                    ),
                ],
                limits,
            );

            // External vs embedded prefix conflict is also rejected.
            let mut ext_conflict_inputs = baseline_entry_inputs();
            ext_conflict_inputs.push(BundleEntryInputV2::External {
                role: BundleRoleV2::Auxiliary,
                path: "node".to_owned(),
                locator: "https://archive.example/node".to_owned(),
                size_bytes: 4,
                sha256: sha256_hex(b"node"),
            });
            ext_conflict_inputs.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "node/child".to_owned(),
                bytes: b"{\"factId\":\"ext-conflict\"}\n".to_vec(),
            });
            assert_eq!(
                export_bundle_v2(BundleKindV2::Baseline, None, ext_conflict_inputs, limits),
                Err(BundleV2Error::PathPrefixConflict {
                    path: "node".to_owned(),
                    descendant: "node/child".to_owned(),
                })
            );

            // Controls: non-prefix sibling paths succeed across export, verify, and dir round-trip.
            for (file_path, other_path) in [("node", "node_other/child"), ("node", "other/child")] {
                let mut inputs = baseline_entry_inputs();
                inputs.push(BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::Auxiliary,
                    path: file_path.to_owned(),
                    bytes: b"file-at-node".to_vec(),
                });
                inputs.push(BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::PinnedInput,
                    path: other_path.to_owned(),
                    bytes: b"{\"factId\":\"ok\"}\n".to_vec(),
                });
                let bundle = export_bundle_v2(BundleKindV2::Baseline, None, inputs, limits)
                    .expect("control non-prefix paths must export");
                let caps = verify_bundle_v2(&bundle, limits)
                    .expect("control non-prefix paths must verify");
                assert!(caps.offline_complete);

                let dir = scratch_dir("cr4-prefix-control");
                let manifest = import_bundle_v2_to_dir(&bundle, &dir, limits)
                    .expect("control non-prefix paths must extract cleanly");
                let reloaded = load_and_verify_v2_from_dir(&dir, &manifest, limits)
                    .expect("control non-prefix paths must reload cleanly");
                assert_eq!(reloaded, bundle);
                fs::remove_dir_all(&dir).expect("cleanup control dir");
            }
        }

        /// Acceptance (`ken_t05_contract::boundary`): Undeclared embedded bytes,
        /// extra files in relocated directories, and trailing `.ken` carrier bytes fail.
        #[test]
        fn undeclared_bytes_and_trailing_carrier_bytes_fail() {
            let limits = BundleLimitsV2::default();
            let bundle = export_sample_baseline(limits);

            // 1. Extra undeclared file in PortableBundleV2.files.
            let mut extra_file = bundle.clone();
            extra_file
                .files
                .push(("smuggled/extra.bin".to_owned(), b"smuggled".to_vec()));
            assert!(matches!(
                verify_bundle_v2(&extra_file, limits),
                Err(BundleV2Error::UnexpectedEntry { ref path }) if path == "smuggled/extra.bin"
            ));

            // 2. Extra undeclared file dropped into relocated directory.
            let dir = scratch_dir("undeclared-dir");
            let manifest = import_bundle_v2_to_dir(&bundle, &dir, limits).unwrap();
            fs::write(dir.join("undeclared.txt"), b"sneaky").unwrap();
            assert!(matches!(
                load_and_verify_v2_from_dir(&dir, &manifest, limits),
                Err(BundleV2Error::UnexpectedEntry { ref path }) if path == "undeclared.txt"
            ));
            fs::remove_dir_all(&dir).unwrap();

            // 3. Trailing byte appended to an otherwise valid `.ken` carrier.
            let mut carrier = encode_carrier_v2(&bundle, limits).unwrap();
            carrier.push(0x00);
            assert!(matches!(
                decode_carrier_v2(&carrier, limits),
                Err(BundleV2Error::TrailingCarrierBytes { extra_bytes: 1 })
            ));

            // 4a. Extra payload appended with incremented `.ken` header payload_count fails
            // pre-allocation because payload_count disagrees with manifest embedded count.
            let mut extra_payload = encode_carrier_v2(&bundle, limits).unwrap();
            let new_count = u32::try_from(bundle.files.len() + 1).unwrap();
            extra_payload[16..20].copy_from_slice(&new_count.to_be_bytes());
            let extra_path = b"smuggled/extra.bin";
            extra_payload
                .extend_from_slice(&u16::try_from(extra_path.len()).unwrap().to_be_bytes());
            extra_payload.extend_from_slice(extra_path);
            extra_payload.extend_from_slice(&4u64.to_be_bytes());
            extra_payload.extend_from_slice(b"evil");
            assert!(matches!(
                decode_carrier_v2(&extra_payload, limits),
                Err(BundleV2Error::MalformedCarrier { .. })
            ));

            // 4b. Matching payload_count with an undeclared entry path fails with UnexpectedEntry.
            let manifest_bytes = encode_manifest_v2_jcs(&bundle.manifest).unwrap();
            let mut smuggled_payload = Vec::new();
            smuggled_payload.extend_from_slice(CARRIER_MAGIC);
            smuggled_payload.extend_from_slice(&CARRIER_WIRE_VERSION_V2.to_be_bytes());
            smuggled_payload.extend_from_slice(&0u16.to_be_bytes());
            smuggled_payload
                .extend_from_slice(&u32::try_from(manifest_bytes.len()).unwrap().to_be_bytes());
            smuggled_payload
                .extend_from_slice(&u32::try_from(bundle.files.len()).unwrap().to_be_bytes());
            smuggled_payload.extend_from_slice(&manifest_bytes);
            for (path, data) in &bundle.files[..bundle.files.len() - 1] {
                smuggled_payload
                    .extend_from_slice(&u16::try_from(path.len()).unwrap().to_be_bytes());
                smuggled_payload.extend_from_slice(path.as_bytes());
                smuggled_payload
                    .extend_from_slice(&u64::try_from(data.len()).unwrap().to_be_bytes());
                smuggled_payload.extend_from_slice(data);
            }
            smuggled_payload
                .extend_from_slice(&u16::try_from(extra_path.len()).unwrap().to_be_bytes());
            smuggled_payload.extend_from_slice(extra_path);
            smuggled_payload.extend_from_slice(&4u64.to_be_bytes());
            smuggled_payload.extend_from_slice(b"evil");
            assert!(matches!(
                decode_carrier_v2(&smuggled_payload, limits),
                Err(BundleV2Error::UnexpectedEntry { ref path }) if path == "smuggled/extra.bin"
            ));
        }

        /// Acceptance (`ken_t05_contract::boundary`): Unsafe paths (traversal, absolute,
        /// backslash, NUL, double-slash, dot segments, trailing slash, control chars,
        /// Windows drive prefixes, overlong paths) all fail.
        #[test]
        fn unsafe_paths_fail_everywhere() {
            let limits = BundleLimitsV2::default();
            let overlong = format!("a/{}.json", "x".repeat(limits.max_path_bytes));
            let bad_paths = [
                "",
                "../escape.json",
                "inputs/../escape.json",
                "inputs/..",
                "/etc/passwd",
                "inputs\\win.jsonl",
                "inputs/nul\0byte.jsonl",
                "inputs//double.jsonl",
                "inputs/./dot.jsonl",
                "./leading-dot.jsonl",
                "inputs/trailing-slash/",
                "C:drive-prefix.jsonl",
                "inputs/ctrl\x07bell.jsonl",
                overlong.as_str(),
            ];
            for bad in bad_paths {
                let mut inputs = baseline_entry_inputs();
                inputs.push(BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::Auxiliary,
                    path: bad.to_owned(),
                    bytes: b"x".to_vec(),
                });
                let res = export_bundle_v2(BundleKindV2::Baseline, None, inputs, limits);
                assert!(
                    matches!(
                        res,
                        Err(BundleV2Error::UnsafePath { .. }
                            | BundleV2Error::LimitExceeded {
                                kind: "path_bytes",
                                ..
                            })
                    ),
                    "expected UnsafePath or path_bytes LimitExceeded for {bad:?}, got {res:?}"
                );
            }
        }

        /// Acceptance (`ken_t05_contract::boundary`): Self-cycles, embedded parent-manifest
        /// cycles, depth overruns, and parent-digest mismatches fail.
        #[test]
        fn parent_digest_and_manifest_cycles_fail() {
            let limits = BundleLimitsV2::default();
            let parent = export_sample_baseline(limits);
            let valid_branch = export_sample_branch(&parent, true, limits);

            // 1. Direct self-cycle: parent_artifact_digest == manifest.artifact_digest.
            let mut self_cycle = valid_branch.clone();
            self_cycle.manifest.parent = Some(ParentRefV2 {
                parent_artifact_digest: self_cycle.manifest.artifact_digest.clone(),
            });
            assert!(matches!(
                verify_bundle_v2(&self_cycle, limits),
                Err(BundleV2Error::CycleDetected { .. })
            ));

            // 2. Embedded parent_manifest references its own artifact digest (manifest digest cycle).
            let mut cyclic_parent_manifest = valid_branch.manifest.clone();
            cyclic_parent_manifest.parent = Some(ParentRefV2 {
                parent_artifact_digest: cyclic_parent_manifest.artifact_digest.clone(),
            });
            let cyclic_parent_bytes = encode_manifest_v2_jcs(&cyclic_parent_manifest).unwrap();
            let inputs_with_cyclic_parent: Vec<BundleEntryInputV2> = valid_branch
                .manifest
                .entries
                .iter()
                .map(|e| {
                    let bytes = if e.role == BundleRoleV2::ParentManifest {
                        cyclic_parent_bytes.clone()
                    } else {
                        valid_branch
                            .files
                            .iter()
                            .find(|(p, _)| p == &e.path)
                            .unwrap()
                            .1
                            .clone()
                    };
                    BundleEntryInputV2::Embedded {
                        role: e.role,
                        path: e.path.clone(),
                        bytes,
                    }
                })
                .collect();
            let res = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: cyclic_parent_manifest.artifact_digest.clone(),
                }),
                inputs_with_cyclic_parent,
                limits,
            );
            assert!(
                matches!(res, Err(BundleV2Error::CycleDetected { .. })),
                "expected CycleDetected on embedded parent digest cycle, got {res:?}"
            );

            // 3. Embedded parent_manifest digest mismatch with parent.parent_artifact_digest.
            let wrong_parent = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: "11".repeat(32),
                }),
                valid_branch
                    .manifest
                    .entries
                    .iter()
                    .map(|e| BundleEntryInputV2::Embedded {
                        role: e.role,
                        path: e.path.clone(),
                        bytes: valid_branch
                            .files
                            .iter()
                            .find(|(p, _)| p == &e.path)
                            .unwrap()
                            .1
                            .clone(),
                    })
                    .collect(),
                limits,
            );
            assert!(matches!(
                wrong_parent,
                Err(BundleV2Error::ParentDigestMismatch { .. })
            ));

            // 4. Parent depth limit = 0 rejects embedded parent manifest recursion.
            let zero_depth = BundleLimitsV2 {
                max_parent_depth: 0,
                ..limits
            };
            assert!(matches!(
                verify_bundle_v2(&valid_branch, zero_depth),
                Err(BundleV2Error::LimitExceeded {
                    kind: "parent_depth",
                    ..
                })
            ));
        }

        /// Acceptance (`ken_t05_contract::boundary`, F-15 Case 2): When Branch B omits
        /// Baseline A's manifest (`B.offline_complete == false`), Grandchild C embedding
        /// B's manifest and all of B's direct entries MUST report `parent_replay_available == false`
        /// and `offline_complete == false`, and forging `offline_complete = true` MUST fail.
        #[test]
        fn grandchild_branch_with_incomplete_parent_branch_cannot_claim_offline_replay() {
            let limits = BundleLimitsV2::default();
            let baseline_a = export_sample_baseline(limits);
            let incomplete_branch_b = export_sample_branch(&baseline_a, false, limits);
            assert!(!incomplete_branch_b.manifest.offline_complete);

            let b_manifest_bytes = encode_manifest_v2_jcs(&incomplete_branch_b.manifest).unwrap();
            let mut entries = grandchild_base_entries(b_manifest_bytes);
            append_missing_parent_blobs(&mut entries, &incomplete_branch_b, |_| true, |_| None);

            let grandchild_c = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: incomplete_branch_b.artifact_digest().to_owned(),
                }),
                entries,
                limits,
            )
            .expect("grandchild C export succeeds with offline_complete = false");
            assert!(
                !grandchild_c.manifest.offline_complete,
                "grandchild of incomplete branch B must not claim offline_complete"
            );

            let caps = verify_bundle_v2(&grandchild_c, limits).expect("verify grandchild C");
            assert!(caps.all_declared_entries_embedded);
            assert!(
                !caps.parent_replay_available,
                "grandchild of incomplete branch B must report parent_replay_available == false"
            );
            assert!(!caps.offline_complete);

            // Forging offline_complete = true (even with a recomputed valid artifactDigest) fails.
            let mut forged = grandchild_c;
            forged.manifest.offline_complete = true;
            recompute_manifest_artifact_digest(&mut forged.manifest);
            assert!(matches!(
                verify_bundle_v2(&forged, limits),
                Err(BundleV2Error::OfflineCompletenessMismatch {
                    expected: false,
                    declared: true
                })
            ));
        }

        /// Acceptance (`ken_t05_contract::boundary`, F-15 Case 3a): When crafted Branch B
        /// claims `offline_complete == true` and embeds Baseline A's manifest while omitting
        /// one of A's pinned inputs, Grandchild C embedding B's manifest, A's manifest, and
        /// all of B's direct entries (still missing A's pinned input) MUST report
        /// `parent_replay_available == false` and `offline_complete == false` regardless of
        /// whether A's manifest is stored at B's path or an alternate path.
        #[test]
        fn grandchild_branch_missing_grandparent_blobs_under_forged_parent_cannot_claim_offline() {
            let limits = BundleLimitsV2::default();
            let mut baseline_inputs = baseline_entry_inputs();
            baseline_inputs.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/baseline-only-cut.jsonl".to_owned(),
                bytes: b"{\"factId\":\"a-only\",\"val\":999}\n".to_vec(),
            });
            let baseline_a =
                export_bundle_v2(BundleKindV2::Baseline, None, baseline_inputs, limits)
                    .expect("export baseline A with unique pinned input");
            assert!(baseline_a.manifest.offline_complete);

            // Build branch B embedding A's manifest, omitting A's unique pinned input.
            // Legitimate export sets B.offline_complete = false; then forge B.offline_complete = true
            // with a valid standalone artifactDigest to test recursive ancestor satisfaction in C.
            let legitimate_incomplete_b = export_sample_branch(&baseline_a, true, limits);
            assert!(!legitimate_incomplete_b.manifest.offline_complete);

            let mut forged_b = legitimate_incomplete_b;
            forged_b.manifest.offline_complete = true;
            recompute_manifest_artifact_digest(&mut forged_b.manifest);
            let forged_b_manifest_bytes = encode_manifest_v2_jcs(&forged_b.manifest).unwrap();

            for alt_grandparent_path in [false, true] {
                let mut entries = grandchild_base_entries(forged_b_manifest_bytes.clone());
                append_missing_parent_blobs(
                    &mut entries,
                    &forged_b,
                    |_| true,
                    |p| {
                        (alt_grandparent_path && p == "parent/manifest.v2.json")
                            .then(|| "ancestors/baseline-a.manifest.v2.json".to_owned())
                    },
                );

                let grandchild_c = export_bundle_v2(
                    BundleKindV2::Branch,
                    Some(ParentRefV2 {
                        parent_artifact_digest: forged_b.artifact_digest().to_owned(),
                    }),
                    entries,
                    limits,
                )
                .expect("grandchild C export succeeds with offline_complete = false");
                assert!(
                    !grandchild_c.manifest.offline_complete,
                    "alt_grandparent_path={alt_grandparent_path}: grandchild missing A's pinned input must not claim offline_complete"
                );

                let caps = verify_bundle_v2(&grandchild_c, limits).expect("verify grandchild C");
                assert!(
                    !caps.parent_replay_available,
                    "alt_grandparent_path={alt_grandparent_path}: parent_replay_available must be false"
                );
                assert!(!caps.offline_complete);

                let mut forged_c = grandchild_c;
                forged_c.manifest.offline_complete = true;
                recompute_manifest_artifact_digest(&mut forged_c.manifest);
                assert!(matches!(
                    verify_bundle_v2(&forged_c, limits),
                    Err(BundleV2Error::OfflineCompletenessMismatch {
                        expected: false,
                        declared: true
                    })
                ));
            }
        }

        /// Acceptance (`ken_t05_contract::boundary`, F-15 Case 3b): When Branch B is
        /// complete (`B.offline_complete == true`, embeds Baseline A), Grandchild C omitting
        /// either Baseline A's manifest OR one of Baseline A's blobs MUST report
        /// `parent_replay_available == false` and `offline_complete == false`.
        #[test]
        fn grandchild_branch_omitting_grandparent_manifest_or_blob_reports_not_offline_complete() {
            let limits = BundleLimitsV2::default();
            let baseline_a = export_sample_baseline(limits);
            let complete_b = export_sample_branch(&baseline_a, true, limits);
            assert!(complete_b.manifest.offline_complete);
            let b_manifest_bytes = encode_manifest_v2_jcs(&complete_b.manifest).unwrap();

            // Subcase 1: Omit A's manifest ("parent/manifest.v2.json") from C.
            let mut entries_no_gp_manifest = grandchild_base_entries(b_manifest_bytes.clone());
            append_missing_parent_blobs(
                &mut entries_no_gp_manifest,
                &complete_b,
                |p| p != "parent/manifest.v2.json",
                |_| None,
            );
            let c_no_gp_manifest = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: complete_b.artifact_digest().to_owned(),
                }),
                entries_no_gp_manifest,
                limits,
            )
            .expect("export C without A's manifest succeeds");
            let caps_no_gp = verify_bundle_v2(&c_no_gp_manifest, limits).expect("verify C");
            assert!(!caps_no_gp.parent_replay_available);
            assert!(!caps_no_gp.offline_complete);
            assert!(!c_no_gp_manifest.manifest.offline_complete);

            // Subcase 2: Keep A's manifest, omit A's expected lineage blob ("parent/expected-lineage.json").
            let mut entries_no_gp_blob = grandchild_base_entries(b_manifest_bytes);
            append_missing_parent_blobs(
                &mut entries_no_gp_blob,
                &complete_b,
                |p| p != "parent/expected-lineage.json",
                |_| None,
            );
            let c_no_gp_blob = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: complete_b.artifact_digest().to_owned(),
                }),
                entries_no_gp_blob,
                limits,
            )
            .expect("export C without A's lineage blob succeeds");
            let caps_no_blob = verify_bundle_v2(&c_no_gp_blob, limits).expect("verify C");
            assert!(!caps_no_blob.parent_replay_available);
            assert!(!caps_no_blob.offline_complete);
            assert!(!c_no_gp_blob.manifest.offline_complete);
        }

        /// Acceptance (`ken_t05_contract::boundary`): Filesystem symlink cycle inside a
        /// relocated directory fails fail-closed without looping.
        #[cfg(unix)]
        #[test]
        fn directory_symlink_cycle_fails() {
            use std::os::unix::fs::symlink;
            let limits = BundleLimitsV2::default();
            let parent = export_sample_baseline(limits);
            let dir = scratch_dir("symlink-cycle");
            let manifest = import_bundle_v2_to_dir(&parent, &dir, limits).unwrap();
            symlink(&dir, dir.join("loop")).expect("create directory symlink cycle");
            let res = load_and_verify_v2_from_dir(&dir, &manifest, limits);
            assert!(
                matches!(
                    res,
                    Err(BundleV2Error::CycleDetected { .. } | BundleV2Error::UnsafePath { .. })
                ),
                "expected symlink cycle rejection, got {res:?}"
            );
            fs::remove_dir_all(&dir).unwrap();
        }

        /// Regression (`ken_t05_contract::boundary`, FB-10): Passing a symlink as
        /// `src_dir` itself to `load_and_verify_v2_from_dir` fails closed with
        /// `CycleDetected`.
        #[cfg(unix)]
        #[test]
        fn symlink_src_dir_is_rejected_by_load_and_verify_v2_from_dir() {
            use std::os::unix::fs::symlink;
            let limits = BundleLimitsV2::default();
            let bundle = export_sample_baseline(limits);
            let real_dir = scratch_dir("src-dir-symlink-target");
            let holder_dir = scratch_dir("src-dir-symlink-holder");
            let manifest = import_bundle_v2_to_dir(&bundle, &real_dir, limits).unwrap();
            let symlink_dir = holder_dir.join("bundle-link");
            symlink(&real_dir, &symlink_dir).expect("create symlink to bundle directory");

            let res = load_and_verify_v2_from_dir(&symlink_dir, &manifest, limits);
            assert!(
                matches!(res, Err(BundleV2Error::CycleDetected { .. })),
                "expected CycleDetected when src_dir itself is a symlink, got {res:?}"
            );

            fs::remove_dir_all(&holder_dir).unwrap();
            fs::remove_dir_all(&real_dir).unwrap();
        }

        /// Acceptance (`ken_t05_contract::boundary`): Exact limits succeed and off-by-one
        /// oversize manifests, entries, totals, counts, and carriers fail.
        #[test]
        fn exact_and_off_by_one_limits_fail_on_each_dimension() {
            let default_limits = BundleLimitsV2::default();
            let bundle = export_sample_baseline(default_limits);
            let carrier = encode_carrier_v2(&bundle, default_limits).unwrap();
            let manifest_bytes = encode_manifest_v2_jcs(&bundle.manifest).unwrap();
            let max_entry = bundle.files.iter().map(|(_, b)| b.len()).max().unwrap();
            let total_bytes: usize = bundle.files.iter().map(|(_, b)| b.len()).sum();

            let exact = BundleLimitsV2 {
                max_carrier_bytes: carrier.len(),
                max_manifest_bytes: manifest_bytes.len(),
                max_entries: bundle.manifest.entries.len(),
                max_entry_bytes: max_entry,
                max_total_bytes: total_bytes,
                ..default_limits
            };
            assert_eq!(decode_carrier_v2(&carrier, exact).unwrap(), bundle);

            let cases = [
                (
                    BundleLimitsV2 {
                        max_carrier_bytes: carrier.len() - 1,
                        ..exact
                    },
                    "carrier_bytes",
                ),
                (
                    BundleLimitsV2 {
                        max_manifest_bytes: manifest_bytes.len() - 1,
                        ..exact
                    },
                    "manifest_bytes",
                ),
                (
                    BundleLimitsV2 {
                        max_entries: bundle.manifest.entries.len() - 1,
                        ..exact
                    },
                    "entries",
                ),
                (
                    BundleLimitsV2 {
                        max_entry_bytes: max_entry - 1,
                        ..exact
                    },
                    "entry_bytes",
                ),
                (
                    BundleLimitsV2 {
                        max_total_bytes: total_bytes - 1,
                        ..exact
                    },
                    "total_bytes",
                ),
            ];
            for (tight, expected_kind) in cases {
                assert!(
                    matches!(
                        decode_carrier_v2(&carrier, tight),
                        Err(BundleV2Error::LimitExceeded { kind, .. }) if kind == expected_kind
                    ),
                    "expected LimitExceeded({expected_kind})"
                );
            }
        }

        /// Acceptance (`ken_t05_contract::boundary`): Forged tiny headers claiming
        /// huge manifest lengths, entry counts, or payload lengths fail before allocation.
        #[test]
        fn forged_header_lengths_fail_before_allocation() {
            let default_limits = BundleLimitsV2::default();
            let bundle = export_sample_baseline(default_limits);
            let manifest_bytes = encode_manifest_v2_jcs(&bundle.manifest).unwrap();

            let mut huge_manifest_hdr = Vec::with_capacity(CARRIER_HEADER_LEN);
            huge_manifest_hdr.extend_from_slice(CARRIER_MAGIC);
            huge_manifest_hdr.extend_from_slice(&CARRIER_WIRE_VERSION_V2.to_be_bytes());
            huge_manifest_hdr.extend_from_slice(&0u16.to_be_bytes());
            huge_manifest_hdr.extend_from_slice(&u32::MAX.to_be_bytes());
            huge_manifest_hdr.extend_from_slice(&1u32.to_be_bytes());
            assert!(matches!(
                decode_carrier_v2(&huge_manifest_hdr, default_limits),
                Err(BundleV2Error::LimitExceeded {
                    kind: "manifest_bytes",
                    ..
                })
            ));

            let mut huge_count_hdr = Vec::with_capacity(CARRIER_HEADER_LEN);
            huge_count_hdr.extend_from_slice(CARRIER_MAGIC);
            huge_count_hdr.extend_from_slice(&CARRIER_WIRE_VERSION_V2.to_be_bytes());
            huge_count_hdr.extend_from_slice(&0u16.to_be_bytes());
            huge_count_hdr.extend_from_slice(&100u32.to_be_bytes());
            huge_count_hdr.extend_from_slice(&u32::MAX.to_be_bytes());
            assert!(matches!(
                decode_carrier_v2(&huge_count_hdr, default_limits),
                Err(BundleV2Error::LimitExceeded {
                    kind: "entries",
                    ..
                })
            ));

            let mut forged_data_len = encode_carrier_v2(&bundle, default_limits).unwrap();
            let first_data_len_offset =
                CARRIER_HEADER_LEN + manifest_bytes.len() + 2 + bundle.files[0].0.len();
            forged_data_len[first_data_len_offset..first_data_len_offset + 8]
                .copy_from_slice(&u64::MAX.to_be_bytes());
            assert!(matches!(
                decode_carrier_v2(&forged_data_len, default_limits),
                Err(BundleV2Error::LimitExceeded {
                    kind: "entry_bytes",
                    ..
                })
            ));
        }

        /// Regression (`ken_t05_contract::boundary`, FB-8): Under a large
        /// `limits.max_entries`, a crafted header claiming `payload_count = 1_000_000`
        /// with 0 trailing payload bytes fails closed before allocating payload
        /// storage, and a matching `payload_count` with fewer than `payload_count * 11`
        /// remaining bytes fails closed before allocation with `TruncatedCarrier`.
        #[test]
        fn crafted_payload_count_fails_before_allocation_under_large_max_entries() {
            let default_limits = BundleLimitsV2::default();
            let bundle = export_sample_baseline(default_limits);
            let manifest_bytes = encode_manifest_v2_jcs(&bundle.manifest).unwrap();
            let large_limits = BundleLimitsV2 {
                max_entries: 1_000_000,
                ..default_limits
            };

            // 1. Header claims 1_000_000 payloads while manifest declares 9 embedded entries.
            let mut huge_payload_count =
                Vec::with_capacity(CARRIER_HEADER_LEN + manifest_bytes.len());
            huge_payload_count.extend_from_slice(CARRIER_MAGIC);
            huge_payload_count.extend_from_slice(&CARRIER_WIRE_VERSION_V2.to_be_bytes());
            huge_payload_count.extend_from_slice(&0u16.to_be_bytes());
            huge_payload_count
                .extend_from_slice(&u32::try_from(manifest_bytes.len()).unwrap().to_be_bytes());
            huge_payload_count.extend_from_slice(&1_000_000u32.to_be_bytes());
            huge_payload_count.extend_from_slice(&manifest_bytes);

            let res_mismatch = decode_carrier_v2(&huge_payload_count, large_limits);
            assert!(
                matches!(res_mismatch, Err(BundleV2Error::MalformedCarrier { .. })),
                "expected MalformedCarrier on payload_count vs manifest embedded count mismatch, got {res_mismatch:?}"
            );

            // 2. Header matches manifest embedded count, but 0 payload bytes remain
            // (fewer than `payload_count * 11` minimum framing bytes).
            let mut truncated_payloads =
                Vec::with_capacity(CARRIER_HEADER_LEN + manifest_bytes.len());
            truncated_payloads.extend_from_slice(CARRIER_MAGIC);
            truncated_payloads.extend_from_slice(&CARRIER_WIRE_VERSION_V2.to_be_bytes());
            truncated_payloads.extend_from_slice(&0u16.to_be_bytes());
            truncated_payloads
                .extend_from_slice(&u32::try_from(manifest_bytes.len()).unwrap().to_be_bytes());
            truncated_payloads
                .extend_from_slice(&u32::try_from(bundle.files.len()).unwrap().to_be_bytes());
            truncated_payloads.extend_from_slice(&manifest_bytes);

            let expected_min_bytes = bundle.files.len() * 11;
            let res_truncated = decode_carrier_v2(&truncated_payloads, large_limits);
            assert!(
                matches!(
                    res_truncated,
                    Err(BundleV2Error::TruncatedCarrier {
                        context: "carrier payloads",
                        expected,
                        available: 0,
                    }) if expected == expected_min_bytes
                ),
                "expected pre-allocation TruncatedCarrier(expected={expected_min_bytes}, available=0), got {res_truncated:?}"
            );
        }

        /// Acceptance (`ken_t05_contract::boundary`): Declared external references are
        /// cleanly distinguished from missing local entries, trigger zero network or
        /// filesystem fetches, reject smuggled local bytes, and never claim `offline_complete`.
        #[test]
        fn declared_external_references_trigger_no_fetch_and_stay_distinct_from_missing_local() {
            let limits = BundleLimitsV2::default();
            // Bind a local non-blocking TCP listener; if any code attempted an HTTP fetch,
            // accept() would see an incoming connection.
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
            listener
                .set_nonblocking(true)
                .expect("set nonblocking listener");
            let addr = listener.local_addr().expect("local addr");
            let external_locator = format!("http://{addr}/archive/historical-cut.jsonl");

            let mut inputs = baseline_entry_inputs();
            let external_bytes = b"{\"external\":true}\n";
            inputs.push(BundleEntryInputV2::External {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/external-history.jsonl".to_owned(),
                locator: external_locator.clone(),
                size_bytes: u64::try_from(external_bytes.len()).unwrap(),
                sha256: sha256_hex(external_bytes),
            });

            let bundle = export_bundle_v2(BundleKindV2::Baseline, None, inputs, limits)
                .expect("export with external ref succeeds");
            assert!(!bundle.manifest.offline_complete);

            let caps = verify_bundle_v2(&bundle, limits).expect("verify with external ref");
            assert!(!caps.offline_complete);
            assert!(!caps.all_declared_entries_embedded);
            assert_eq!(caps.external_dependencies.len(), 1);
            assert_eq!(caps.external_dependencies[0].locator, external_locator);

            // Reader API distinguishes External from Embedded without returning MissingDependency.
            assert!(matches!(
                bundle.resolve_path("inputs/external-history.jsonl"),
                Some(EntryResolutionV2::External { locator, .. }) if locator == external_locator
            ));
            assert!(matches!(
                bundle.resolve_singleton_role(BundleRoleV2::Query),
                Some(EntryResolutionV2::Embedded { .. })
            ));

            // Round-trip via `.ken` carrier and directory relocation triggers zero fetch.
            let carrier = encode_carrier_v2(&bundle, limits).expect("encode with external");
            let decoded = decode_carrier_v2(&carrier, limits).expect("decode with external");
            assert_eq!(decoded, bundle);

            let dir = scratch_dir("external-reloc");
            let manifest = import_bundle_v2_to_dir(&bundle, &dir, limits).unwrap();
            assert!(!dir.join("inputs/external-history.jsonl").exists());
            let reloaded = load_and_verify_v2_from_dir(&dir, &manifest, limits).unwrap();
            assert_eq!(reloaded, bundle);
            fs::remove_dir_all(&dir).unwrap();

            // Prove zero TCP connections arrived at the listener.
            assert!(
                matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "external reference must never trigger a network fetch"
            );

            // Smuggling local bytes for an External entry fails explicitly.
            let mut smuggled = bundle.clone();
            smuggled.files.push((
                "inputs/external-history.jsonl".to_owned(),
                external_bytes.to_vec(),
            ));
            assert!(matches!(
                verify_bundle_v2(&smuggled, limits),
                Err(BundleV2Error::ExternalEntryHasPayload { ref path })
                    if path == "inputs/external-history.jsonl"
            ));

            // Removing bytes for an Embedded entry fails with MissingDependency (never External).
            let mut missing_local = bundle.clone();
            let removed_path = missing_local.files.pop().unwrap().0;
            assert!(matches!(
                verify_bundle_v2(&missing_local, limits),
                Err(BundleV2Error::MissingDependency { ref path, .. }) if path == &removed_path
            ));

            // Claiming offline_complete = true when an External entry exists fails.
            let mut forged_offline = bundle.clone();
            forged_offline.manifest.offline_complete = true;
            assert!(matches!(
                verify_bundle_v2(&forged_offline, limits),
                Err(BundleV2Error::OfflineCompletenessMismatch {
                    expected: false,
                    declared: true
                })
            ));

            // Tampering embedded entry bytes fails with TamperedContent.
            let mut tampered = bundle;
            tampered.files[0].1[0] ^= 0x01;
            assert!(matches!(
                verify_bundle_v2(&tampered, limits),
                Err(BundleV2Error::TamperedContent { .. })
            ));

            // Empty external locator fails.
            let mut bad_loc = baseline_entry_inputs();
            bad_loc.push(BundleEntryInputV2::External {
                role: BundleRoleV2::Auxiliary,
                path: "aux/ext.bin".to_owned(),
                locator: String::new(),
                size_bytes: 1,
                sha256: sha256_hex(b"a"),
            });
            assert!(matches!(
                export_bundle_v2(BundleKindV2::Baseline, None, bad_loc, limits),
                Err(BundleV2Error::InvalidExternalLocator { .. })
            ));
        }

        /// Acceptance (`ken_t05_contract::boundary`): Manifest tampering (roleMap mismatch,
        /// non-canonical order, non-canonical JSON whitespace, duplicate JSON keys) fails.
        #[test]
        fn manifest_tampering_and_non_canonical_encodings_fail() {
            let limits = BundleLimitsV2::default();
            let bundle = export_sample_baseline(limits);

            // Non-canonical JSON whitespace inside `.ken` carrier is rejected.
            let pretty_manifest = serde_json::to_vec_pretty(&bundle.manifest).unwrap();
            let mut pretty_carrier = Vec::new();
            pretty_carrier.extend_from_slice(CARRIER_MAGIC);
            pretty_carrier.extend_from_slice(&CARRIER_WIRE_VERSION_V2.to_be_bytes());
            pretty_carrier.extend_from_slice(&0u16.to_be_bytes());
            pretty_carrier
                .extend_from_slice(&u32::try_from(pretty_manifest.len()).unwrap().to_be_bytes());
            pretty_carrier
                .extend_from_slice(&u32::try_from(bundle.files.len()).unwrap().to_be_bytes());
            pretty_carrier.extend_from_slice(&pretty_manifest);
            for (path, bytes) in &bundle.files {
                pretty_carrier.extend_from_slice(&u16::try_from(path.len()).unwrap().to_be_bytes());
                pretty_carrier.extend_from_slice(path.as_bytes());
                pretty_carrier
                    .extend_from_slice(&u64::try_from(bytes.len()).unwrap().to_be_bytes());
                pretty_carrier.extend_from_slice(bytes);
            }
            assert!(matches!(
                decode_carrier_v2(&pretty_carrier, limits),
                Err(BundleV2Error::NonCanonicalManifestBytes)
            ));

            // Tampering `roleMap` pointing query to baseCatalog's path fails.
            let mut bad_role_map = bundle.clone();
            bad_role_map.manifest.role_map.query =
                bad_role_map.manifest.role_map.base_catalog.clone();
            assert!(matches!(
                verify_bundle_v2(&bad_role_map, limits),
                Err(BundleV2Error::RoleMapMismatch { .. })
            ));

            // Reversing manifest entries breaks canonical ordering.
            let mut unsorted = bundle.clone();
            unsorted.manifest.entries.reverse();
            assert!(matches!(
                verify_bundle_v2(&unsorted, limits),
                Err(BundleV2Error::NonCanonicalOrder { .. })
            ));

            // Duplicate JSON key in raw manifest bytes fails strict decode.
            let dup_json = br#"{"version":"ken.investigation-bundle/v2","version":"ken.investigation-bundle/v2"}"#;
            assert!(matches!(
                parse_manifest_v2_bytes(dup_json, limits),
                Err(BundleV2Error::Canon(_))
            ));

            // Unsupported manifest version fails version dispatch.
            let v99 = br#"{"version":"ken.investigation-bundle/v99"}"#;
            assert!(matches!(
                inspect_manifest_version(v99, limits.max_manifest_bytes),
                Err(BundleV2Error::UnsupportedVersion { ref found })
                    if found == "ken.investigation-bundle/v99"
            ));

            // Unknown fields in manifest JSON fail deny_unknown_fields.
            let mut val: Value = serde_json::to_value(&bundle.manifest).expect("manifest to value");
            val.as_object_mut()
                .unwrap()
                .insert("extraUnapprovedField".to_owned(), Value::Bool(true));
            let extra_bytes = serde_json::to_vec(&val).unwrap();
            assert!(matches!(
                parse_manifest_v2_bytes(&extra_bytes, limits),
                Err(BundleV2Error::ManifestParse(_))
            ));
        }

        fn mutate_fuzz_carrier(
            valid: &[u8],
            manifest_len_expected: usize,
            limits: BundleLimitsV2,
            case: usize,
            next_u64: &mut impl FnMut() -> u64,
        ) -> Vec<u8> {
            let mut buf = valid.to_vec();
            let manifest_len =
                usize::try_from(u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]])).unwrap();
            let first_offset = CARRIER_HEADER_LEN + manifest_len;
            let p1_len = usize::from(u16::from_be_bytes([
                buf[first_offset],
                buf[first_offset + 1],
            ]));
            let d1_off = first_offset + 2 + p1_len;

            match case % 5 {
                0 => {
                    let b = next_u64().to_le_bytes();
                    match b[0] % 4 {
                        0 => {
                            let v = u16::from_le_bytes([b[1], b[2]]).max(3);
                            buf[8..10].copy_from_slice(&v.to_be_bytes());
                        }
                        1 => {
                            let f = u16::from_le_bytes([b[1], b[2]]) | 1;
                            buf[10..12].copy_from_slice(&f.to_be_bytes());
                        }
                        2 => {
                            let m = u32::from_le_bytes([b[1], b[2], b[3], b[4]]).saturating_add(1);
                            if usize::try_from(m).ok() == Some(manifest_len_expected) {
                                buf[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
                            } else {
                                buf[12..16].copy_from_slice(&m.to_be_bytes());
                            }
                        }
                        _ => {
                            let c =
                                u32::from_le_bytes([b[1], b[2], b[3], b[4]]).saturating_add(100);
                            buf[16..20].copy_from_slice(&c.to_be_bytes());
                        }
                    }
                }
                1 => {
                    let p1 = buf[first_offset + 2..first_offset + 2 + p1_len].to_vec();
                    let d1_len = usize::try_from(u64::from_be_bytes(
                        buf[d1_off..d1_off + 8].try_into().unwrap(),
                    ))
                    .unwrap();
                    let mut dup_buf = buf[..d1_off + 8 + d1_len].to_vec();
                    dup_buf.extend_from_slice(&u16::try_from(p1.len()).unwrap().to_be_bytes());
                    dup_buf.extend_from_slice(&p1);
                    dup_buf.extend_from_slice(&1u64.to_be_bytes());
                    dup_buf.push(b'x');
                    dup_buf[16..20].copy_from_slice(&2u32.to_be_bytes());
                    buf = dup_buf;
                }
                2 => {
                    let len = usize::from(next_u64().to_le_bytes()[0]);
                    buf = (0..len).map(|_| next_u64().to_le_bytes()[0]).collect();
                }
                3 => {
                    let evil_lens = [
                        u64::MAX,
                        u64::MAX - 1,
                        1u64 << 53,
                        u64::try_from(limits.max_entry_bytes).unwrap() + 1,
                        0,
                    ];
                    let idx = usize::from(next_u64().to_le_bytes()[0]) % evil_lens.len();
                    buf[d1_off..d1_off + 8].copy_from_slice(&evil_lens[idx].to_be_bytes());
                }
                _ => {
                    let extra = 1 + usize::from(next_u64().to_le_bytes()[0] % 32);
                    for _ in 0..extra {
                        buf.push(next_u64().to_le_bytes()[0]);
                    }
                }
            }
            buf
        }

        /// Acceptance (`ken_t05_contract::boundary`): Seeded fuzz/stress over malformed
        /// lengths, duplicate paths, truncations, bit-flips, and boundary sizes under a
        /// bounded decoder never panics and rejects every malformed carrier.
        #[test]
        fn fuzz_malformed_lengths_duplicate_paths_and_boundary_sizes_under_bounded_decoder() {
            let seed: u64 = 0x5EED_7050_2026_1230;
            let mut state = seed;
            let mut next_u64 = || -> u64 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };

            let limits = BundleLimitsV2 {
                max_carrier_bytes: 16 * 1024,
                max_manifest_bytes: 8 * 1024,
                max_entries: 16,
                max_path_bytes: 128,
                max_entry_bytes: 4 * 1024,
                max_total_bytes: 8 * 1024,
                max_parent_depth: 2,
            };
            let bundle = export_sample_baseline(limits);
            let manifest_len_expected = encode_manifest_v2_jcs(&bundle.manifest).unwrap().len();
            let valid = encode_carrier_v2(&bundle, limits).unwrap();
            assert_eq!(decode_carrier_v2(&valid, limits).unwrap(), bundle);

            for cut in 0..valid.len() {
                assert!(
                    decode_carrier_v2(&valid[..cut], limits).is_err(),
                    "seed={seed:#x} truncated prefix len={cut} unexpectedly succeeded"
                );
            }

            for idx in 0..valid.len() {
                let mut mutated = valid.clone();
                mutated[idx] ^= 0xFF;
                assert!(
                    decode_carrier_v2(&mutated, limits).is_err(),
                    "seed={seed:#x} byte flip at offset {idx} unexpectedly succeeded"
                );
            }

            let mut rejected = 0usize;
            for case in 0..250 {
                let buf =
                    mutate_fuzz_carrier(&valid, manifest_len_expected, limits, case, &mut next_u64);
                assert!(
                    decode_carrier_v2(&buf, limits).is_err(),
                    "seed={seed:#x} case={case} unexpectedly accepted malformed carrier"
                );
                rejected += 1;
            }
            assert_eq!(rejected, 250);
        }
    }
}
