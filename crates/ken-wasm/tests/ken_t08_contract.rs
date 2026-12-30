//! Acceptance contract tests for `T08` — Open an executable HTML investigation with
//! the network disabled (`RFC 13 §4–§5`, `PR06`, `ADR 0004`, `flyingrobots/ken#100`).
//!
//! Structured into `ken_t08_contract::golden` and `ken_t08_contract::boundary` so:
//! - `cargo test -p ken-wasm --test ken_t08_contract`
//! - `cargo test -p ken-wasm --test ken_t08_contract ken_t08_contract::golden`
//! - `cargo test -p ken-wasm --test ken_t08_contract ken_t08_contract::boundary`
//!
//! When the optional `wasm32-unknown-unknown` target, `node`, and a local Chrome/Chromium
//! binary are available (or strictly required when `KEN_REQUIRE_BROWSER_RUNTIME=1` or
//! `KEN_REQUIRE_WASM_RUNTIME=1`), every browser probe compiles `ken-wasm` to
//! `wasm32-unknown-unknown`, renders a real self-contained offline HTML investigation,
//! opens it in cold clean browser profiles with network access disabled, and verifies:
//! - Zero external network requests (page + worker) and zero CSP violations.
//! - Exact recomputation of both group totals (`g1 = 15`, `g2 = 20`) inside the bounded
//!   WASM worker matching native Rust execution byte-for-byte.
//! - Blocked WASM at startup, CSP-blocked WASM, scripting-disabled, terminated worker,
//!   and cancelled replay all leave replay unavailable/cancelled with zero stale green
//!   badge while preserving the legible unverified static summary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t08_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2,
        HTML_OFFLINE_READER_SHELL_VERSION, HTML_PAYLOAD_ELEMENT_ID, HTML_WASM_ELEMENT_ID,
        HTML_WORKER_SOURCE_ELEMENT_ID, HtmlCarrierError, HtmlCarrierLimits, HtmlCarrierProfile,
        OfflineReaderDocument, OfflineReaderLimits, OfflineReaderShellSpec, ParentRefV2,
        decode_carrier_v2, decode_html_carrier_v2, encode_carrier_v2, encode_manifest_v2_jcs,
        export_bundle_v2, extract_carrier_bytes_from_html, render_offline_html_reader_v2,
        verify_bundle_v2, write_offline_html_reader_v2_to_path,
    };
    use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
    use ken_compiler::evidence::TypedFieldRef;
    use ken_compiler::{
        AdmittedPlan, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
        DiagnosticDisclosurePolicy, Expr, GroupKey, Layer, Measure, NullsOrder, ProjectedField,
        QueryIr, QueryNode, RelationRef, SemanticType, SortDirection, SortKey, query_ir_digest_hex,
    };
    use ken_delta::{BranchLineageRecord, BranchLineageRowRecord};
    use ken_exec::{
        BranchCutProvider, BranchRelationSchema, DerivationReceipt, ExecContext, ExecutionMetadata,
        Row, canonical_result_digest_hex, decode_silver_rows, emit_derivation_receipt,
        execute_with_budget,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, CaptureInput, CutFileSource, OverlayBinding,
        PARLEY_PROVIDER_KIND, ScenarioResolutionBudget, ScenarioResolutionOutcome,
        ScenarioResolutionRequest, capture_manifest, compute_inventory_scope_digest,
        pin_authoritative_inventory_from_manifest, resolve_parley_scenario, resolve_verified_cut,
        serialize_assertion_overlay_jcs, serialize_manifest_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile,
        profile_digest_hex,
    };
    use ken_wasm::{
        BaselineCarrierInputs, CARRIER_CUT_FILES_PREFIX, CARRIER_CUT_MANIFEST_PATH,
        CarrierExecutionProfileDoc, CarrierNumericProfileDoc, CarrierResolutionProfileDoc,
        ReplayInvestigationRequest, ReplayInvestigationResult, ReplayMatchStatus,
        WASM_REQUEST_VERSION, WASM_RESPONSE_VERSION, WasmErrorCode, WasmLimits, WasmOperation,
        WasmRequest, WasmRequestBudgetOverrides, WasmResponse,
        build_baseline_investigation_carrier_v2_base64, decode_base64_bounded, encode_base64,
        encode_rows_to_wire, execute_request_bytes, replay_investigation_from_carrier,
        replay_investigation_from_carrier_with_cancel_arc, verify_zero_host_imports,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};
    use sha2::{Digest, Sha256};

    const PR08_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr06_offline_html_cases.json");

    const RESOLVER_VERSION: &str = "ken.resolver/v1";

    /// Minimal syntactically valid zero-import WebAssembly binary (header only) for
    /// fast native-only renderer contract tests that do not execute WASM.
    const MINIMAL_VALID_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);
    static COMPILED_WASM: OnceLock<Option<PathBuf>> = OnceLock::new();
    static CHROME_BIN: OnceLock<Option<PathBuf>> = OnceLock::new();

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        logical_name: String,
        source: CutFileSource,
        lines: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BaselineTotalsFixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        files: Vec<FixtureFile>,
        expected_group_totals: BTreeMap<String, String>,
        expected_lineage_refs: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BigIntFixture {
        namespace: String,
        relation: String,
        files: Vec<FixtureFile>,
        expected_total: String,
        js_narrowed_wrong_total: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Binary64Fixture {
        namespace: String,
        relation: String,
        files: Vec<FixtureFile>,
        expected_totals: BTreeMap<String, f64>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SortCancelStressFixture {
        namespace: String,
        relation: String,
        fact_count: usize,
        revisions_per_fact: usize,
        group_count: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct OfflineHtmlCasesFixture {
        baseline_grouped_totals: BaselineTotalsFixture,
        exact_big_int_boundary: BigIntFixture,
        binary64_negative_zero_case: Binary64Fixture,
        sort_cancel_stress: SortCancelStressFixture,
        cold_profile_stress_iterations: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserSmokeResult {
        mode: String,
        status: String,
        badge_text: String,
        badge_is_green: bool,
        static_summary_visible: bool,
        static_summary_text: String,
        table_cells: Vec<String>,
        rows: Vec<JsonValue>,
        result_digest: Option<String>,
        lineage_refs: Vec<String>,
        numeric_profile_id: Option<String>,
        numeric_profile_digest: Option<String>,
        replay_match: Option<String>,
        source_authentication: Option<String>,
        scenario_status: Option<String>,
        artifact_digest: Option<String>,
        shell_digest_meta: Option<String>,
        wasm_build_sha256: Option<String>,
        external_network_requests: Vec<JsonValue>,
        network_requests: Vec<JsonValue>,
        csp_violations: Vec<JsonValue>,
        console_errors: Vec<String>,
        state_history: Vec<String>,
        worker_telemetry: Option<JsonValue>,
        before_cancel_status: Option<String>,
        after_cancel_status: Option<String>,
        noscript_visible: Option<bool>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ColdStressReport {
        iterations: usize,
        all_verified: bool,
        all_zero_external_requests: bool,
        all_zero_csp_violations: bool,
        distinct_result_digests: Vec<String>,
        runs: Vec<BrowserSmokeResult>,
    }

    fn load_fixture() -> OfflineHtmlCasesFixture {
        serde_json::from_str(PR08_FIXTURE_JSON).expect("parse pr06_offline_html_cases.json")
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn scratch_dir(label: &str) -> PathBuf {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-t08-contract-{}-{label}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn require_browser_runtime() -> bool {
        matches!(
            std::env::var("KEN_REQUIRE_BROWSER_RUNTIME").as_deref(),
            Ok("1" | "true" | "TRUE")
        ) || matches!(
            std::env::var("KEN_REQUIRE_WASM_RUNTIME").as_deref(),
            Ok("1" | "true" | "TRUE")
        )
    }

    fn node_available() -> bool {
        Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn find_chrome_binary() -> Option<&'static PathBuf> {
        CHROME_BIN
            .get_or_init(|| {
                if let Ok(explicit) = std::env::var("KEN_CHROME_BIN") {
                    let p = PathBuf::from(explicit);
                    if p.is_file() {
                        return Some(p);
                    }
                }
                let candidates = [
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Chromium.app/Contents/MacOS/Chromium",
                    "/usr/bin/google-chrome",
                    "/usr/bin/chromium",
                    "/usr/bin/chromium-browser",
                ];
                for c in candidates {
                    let p = PathBuf::from(c);
                    if p.is_file() {
                        return Some(p);
                    }
                }
                for name in ["google-chrome", "chromium", "chromium-browser"] {
                    if let Ok(out) = Command::new("which").arg(name).output()
                        && out.status.success()
                    {
                        let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                        if !s.is_empty() {
                            return Some(PathBuf::from(s));
                        }
                    }
                }
                None
            })
            .as_ref()
    }

    fn find_wasm_toolchain_bin() -> Option<PathBuf> {
        let has_wasm_std = |rustc_bin: &Path| -> bool {
            let Ok(out) = Command::new(rustc_bin)
                .args(["--print", "sysroot"])
                .output()
            else {
                return false;
            };
            if !out.status.success() {
                return false;
            }
            let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            Path::new(&sysroot)
                .join("lib/rustlib/wasm32-unknown-unknown/lib")
                .is_dir()
        };

        if let Ok(out) = Command::new("rustup").args(["which", "rustc"]).output()
            && out.status.success()
        {
            let rustc_path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            if has_wasm_std(&rustc_path) {
                return rustc_path.parent().map(Path::to_path_buf);
            }
        }
        None
    }

    fn ensure_compiled_wasm() -> Option<&'static PathBuf> {
        COMPILED_WASM
            .get_or_init(|| {
                let root = repo_root();
                let prebuilt = root.join("target/wasm32-unknown-unknown/release/ken_wasm.wasm");

                if !node_available() {
                    assert!(
                        !require_browser_runtime(),
                        "KEN_REQUIRE_BROWSER_RUNTIME=1 set but `node` is not available"
                    );
                    return None;
                }

                let toolchain_bin = find_wasm_toolchain_bin();
                let current_has_wasm = Command::new("rustc")
                    .args(["--print", "sysroot"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .is_some_and(|o| {
                        let sysroot = String::from_utf8_lossy(&o.stdout).trim().to_owned();
                        Path::new(&sysroot)
                            .join("lib/rustlib/wasm32-unknown-unknown/lib")
                            .is_dir()
                    });

                if toolchain_bin.is_none() && !current_has_wasm {
                    if prebuilt.is_file() {
                        return Some(prebuilt);
                    }
                    assert!(
                        !require_browser_runtime(),
                        "KEN_REQUIRE_BROWSER_RUNTIME=1 set but wasm32-unknown-unknown target is not installed"
                    );
                    return None;
                }

                // Dedicated target dir prevents contention with parallel workspace cargo tests.
                let wasm_target_dir = root.join("target/t08-wasm-contract");
                let mut cmd = Command::new(
                    toolchain_bin
                        .as_ref()
                        .map_or_else(|| PathBuf::from("cargo"), |b| b.join("cargo")),
                );
                if let Some(bin_dir) = &toolchain_bin {
                    let old_path = std::env::var_os("PATH").unwrap_or_default();
                    let mut paths = vec![bin_dir.clone()];
                    paths.extend(std::env::split_paths(&old_path));
                    if let Ok(joined) = std::env::join_paths(paths) {
                        cmd.env("PATH", joined);
                    }
                }
                let status = cmd
                    .current_dir(&root)
                    .env("CARGO_TARGET_DIR", &wasm_target_dir)
                    .args([
                        "build",
                        "-p",
                        "ken-wasm",
                        "--target",
                        "wasm32-unknown-unknown",
                        "--release",
                        "--locked",
                    ])
                    .status()
                    .expect("spawn cargo build wasm32-unknown-unknown");
                assert!(
                    status.success(),
                    "failed to compile ken-wasm for wasm32-unknown-unknown"
                );
                let out = wasm_target_dir.join("wasm32-unknown-unknown/release/ken_wasm.wasm");
                assert!(out.is_file(), "expected compiled wasm at {}", out.display());
                Some(out)
            })
            .as_ref()
    }

    fn require_browser_harness() -> Option<(PathBuf, PathBuf)> {
        let wasm = ensure_compiled_wasm()?;
        let chrome = find_chrome_binary();
        if chrome.is_none() {
            assert!(
                !require_browser_runtime(),
                "KEN_REQUIRE_BROWSER_RUNTIME=1 set but no local Chrome/Chromium binary was found"
            );
            return None;
        }
        Some((wasm.clone(), chrome.expect("checked").clone()))
    }

    fn run_browser_smoke(mode: &str, html_path: &Path, chrome_bin: &Path) -> BrowserSmokeResult {
        let script = repo_root().join("tools/wasm/offline-browser-smoke.mjs");
        let output = Command::new("node")
            .arg(&script)
            .arg(mode)
            .arg(html_path)
            .env("KEN_CHROME_BIN", chrome_bin)
            .output()
            .expect("spawn offline-browser-smoke.mjs");
        assert!(
            output.status.success(),
            "offline-browser-smoke.mjs {mode} failed (exit {:?}):\nstdout: {}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "failed to decode BrowserSmokeResult for {mode}: {e}\nstdout: {}",
                String::from_utf8_lossy(&output.stdout)
            )
        })
    }

    fn run_browser_cold_stress(
        html_path: &Path,
        iterations: usize,
        chrome_bin: &Path,
    ) -> ColdStressReport {
        let script = repo_root().join("tools/wasm/offline-browser-smoke.mjs");
        let output = Command::new("node")
            .arg(&script)
            .arg("cold-stress")
            .arg(html_path)
            .arg(iterations.to_string())
            .env("KEN_CHROME_BIN", chrome_bin)
            .output()
            .expect("spawn offline-browser-smoke.mjs cold-stress");
        assert!(
            output.status.success(),
            "offline-browser-smoke.mjs cold-stress failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("decode ColdStressReport")
    }

    fn run_headless_node_wasm(wasm_path: &Path, req_bytes: &[u8], cancelled: bool) -> Vec<u8> {
        let script = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut cmd = Command::new("node");
        cmd.arg(&script)
            .arg(wasm_path)
            .arg("exec")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if cancelled {
            cmd.arg("--cancelled");
        }
        let mut child = cmd.spawn().expect("spawn headless-runner.mjs");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(req_bytes)
            .expect("write request bytes");
        let out = child.wait_with_output().expect("wait headless-runner.mjs");
        assert!(
            out.status.success(),
            "headless-runner.mjs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn build_grouped_sum_ir(
        relation: &str,
        numeric_profile: &str,
        value_type: SemanticType,
    ) -> QueryIr {
        let grouped = QueryNode::Group {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: relation.to_owned(),
                    schema_digest: None,
                },
            }),
            keys: vec![GroupKey {
                alias: "group".to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: value_type,
                }),
                semantic_type: value_type,
            }],
        };
        let projected = QueryNode::Project {
            input: Box::new(grouped),
            fields: vec![
                ProjectedField {
                    alias: "group".to_owned(),
                    expr: Expr::Field {
                        field_id: "group".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedField {
                    alias: "total".to_owned(),
                    expr: Expr::AggregateRef {
                        alias: "total".to_owned(),
                        agg: AggregateOp::Sum,
                        semantic_type: value_type,
                    },
                    semantic_type: value_type,
                },
            ],
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            numeric_profile: numeric_profile.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Sort {
                input: Box::new(projected),
                keys: vec![SortKey {
                    expr: Expr::Field {
                        field_id: "group".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    direction: SortDirection::Asc,
                    nulls: NullsOrder::Last,
                }],
            },
        }
    }

    struct CanonicalCatalogPair {
        base_json: Vec<u8>,
        evidence_json: Vec<u8>,
        base_digest: String,
        branch_schema: BranchRelationSchema,
    }

    fn build_canonical_catalog_pair(
        relation: &str,
        value_type: SemanticType,
    ) -> CanonicalCatalogPair {
        let value_physical_type = match value_type {
            SemanticType::Binary64Finite => "Float64",
            _ => "Int64",
        };
        let base_catalog_val = json!({
            "format": "wesley-data-catalog/v2",
            "semanticProfile": "ken.semantic/v1",
            "numericProfiles": [EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID],
            "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
            "relations": [
                {
                    "name": relation,
                    "layer": "silver",
                    "grain": ["group"],
                    "fields": [
                        {
                            "id": "group",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "GroupId",
                                "unit": "dimension",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "value",
                            "physicalType": value_physical_type,
                            "semanticType": {
                                "quantityKind": "MetricValue",
                                "unit": "count",
                                "currency": null,
                                "temporalRole": null,
                                "law": "SUM",
                                "additiveAcross": ["group"],
                                "zeroDenominator": null
                            }
                        }
                    ]
                }
            ]
        });
        let base_digest = domain_digest_hex("wesley-data-catalog/v2", &base_catalog_val)
            .expect("base catalog digest");
        let evidence_catalog_val = json!({
            "format": "ken.evidence-catalog/v1",
            "baseCatalogDigest": base_digest,
            "relations": {
                relation: {
                    "privacyUnit": null,
                    "fields": {
                        "group": { "nullable": false, "domain": null, "roles": ["public"] },
                        "value": { "nullable": false, "domain": null, "roles": ["public"] }
                    }
                }
            },
            "relationships": {}
        });
        let branch_schema = BranchRelationSchema {
            relation: relation.to_owned(),
            fact_id_field: None,
            fields: vec![
                TypedFieldRef {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: Some("dimension".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "value".to_owned(),
                    semantic_type: value_type,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ],
        };
        CanonicalCatalogPair {
            base_json: serde_json::to_vec(&base_catalog_val).expect("base catalog json"),
            evidence_json: serde_json::to_vec(&evidence_catalog_val)
                .expect("evidence catalog json"),
            base_digest,
            branch_schema,
        }
    }

    struct BuiltSyntheticCarrier {
        artifact_digest: String,
        carrier_bytes: Vec<u8>,
        carrier_b64: String,
        bundle: ken_bundle::PortableBundleV2,
        expected_result_digest: String,
        expected_lineage_refs: Vec<String>,
    }

    fn mount_synthetic_cut_files(
        files: &[FixtureFile],
    ) -> (
        MemoryFilesystem,
        Vec<CaptureInput>,
        BTreeMap<String, Vec<u8>>,
    ) {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        let mut capture_inputs = Vec::new();
        let mut cut_files = BTreeMap::new();
        for file in files {
            let content = format!("{}\n", file.lines.join("\n"));
            let full_path = format!("/cut/{}", file.logical_name);
            if let Some((parent, _)) = full_path.rsplit_once('/') {
                fs.create_dir_all(parent, Access::Default)
                    .expect("mkdir in memory");
            }
            fs.create_new(&full_path, content.as_bytes(), Access::Default)
                .expect("write cut file in memory");
            capture_inputs.push(CaptureInput {
                logical_name: file.logical_name.clone(),
                path: full_path,
                source: file.source,
            });
            cut_files.insert(file.logical_name.clone(), content.into_bytes());
        }
        (fs, capture_inputs, cut_files)
    }

    fn build_synthetic_baseline_carrier(
        namespace: &str,
        relation: &str,
        files: &[FixtureFile],
        numeric_profile: NumericProfile,
        value_type: SemanticType,
        tamper_expected_result_digest: Option<&str>,
    ) -> BuiltSyntheticCarrier {
        let (fs, capture_inputs, cut_files) = mount_synthetic_cut_files(files);
        let cut_manifest = capture_manifest(&fs, namespace, &capture_inputs).expect("capture");
        let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve baseline");
        let ir = build_grouped_sum_ir(relation, numeric_profile.id(), value_type);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let catalog_pair = build_canonical_catalog_pair(relation, value_type);
        let ctx = ExecContext::with_scopes([relation.to_owned()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows = decode_silver_rows(
            &resolved.rows,
            &catalog_pair.branch_schema,
            &mut tracker,
            &ctx,
        )
        .expect("decode silver rows");

        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: resolved.cut_id.clone(),
            catalog_digest: catalog_pair.base_digest,
            obligations: Vec::new(),
        };
        let provider = BranchCutProvider::for_baseline(&resolved.cut_id, relation, silver_rows);
        let output_rows = execute_with_budget(&plan, &ir, &provider, &ctx, ExactBudget::default())
            .expect("execute baseline");
        let expected_result_digest =
            canonical_result_digest_hex(&output_rows).expect("result digest");
        let expected_lineage_refs: Vec<String> = output_rows
            .iter()
            .flat_map(|r| r.evidence_refs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &ctx,
            &output_rows,
            ExecutionMetadata {
                invocation_id: "ken-wasm-deterministic".to_owned(),
                physical_plan_id: "ken-wasm-in-memory".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("emit baseline receipt");
        if let Some(fake_digest) = tamper_expected_result_digest {
            fake_digest.clone_into(&mut baseline_receipt.result_digest);
        }

        let profile_digest = profile_digest_hex(numeric_profile).expect("profile digest");
        let inputs = BaselineCarrierInputs {
            query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
            base_catalog_json: catalog_pair.base_json,
            evidence_catalog_json: catalog_pair.evidence_json,
            numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                profile: numeric_profile.id().to_owned(),
                digest: Some(profile_digest),
            })
            .expect("numeric profile json"),
            execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("exec profile json"),
            resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                resolver_version: RESOLVER_VERSION.to_owned(),
            })
            .expect("res profile json"),
            coverage_manifest_json: serde_json::to_vec(&json!({
                "format": "ken.coverage-manifest/v1",
                "namespace": namespace,
                "cutDigest": resolved.cut_id,
                "segments": [],
            }))
            .expect("coverage manifest json"),
            cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                .expect("cut manifest jcs")
                .into_bytes(),
            cut_files,
            expected_result_json: serde_json::to_vec(&json!({
                "resultDigest": tamper_expected_result_digest.unwrap_or(&expected_result_digest),
                "derivationDigest": baseline_receipt.derivation_digest,
            }))
            .expect("expected result json"),
            expected_lineage_json: serde_json::to_vec(&json!({
                "lineageRefs": expected_lineage_refs,
            }))
            .expect("expected lineage json"),
        };

        let (artifact_digest, carrier_bytes, carrier_b64) =
            build_baseline_investigation_carrier_v2_base64(inputs, &WasmLimits::default())
                .expect("build baseline carrier");
        let bundle = decode_carrier_v2(&carrier_bytes, BundleLimitsV2::default())
            .expect("decode baseline carrier");

        BuiltSyntheticCarrier {
            artifact_digest,
            carrier_bytes,
            carrier_b64,
            bundle,
            expected_result_digest,
            expected_lineage_refs,
        }
    }

    struct ComputedBaselineArtifacts {
        inputs_base: BaselineCarrierInputs,
        output_rows: Vec<Row>,
        baseline_receipt: DerivationReceipt,
        expected_result_digest: String,
        cut_manifest: ken_history::CutManifest,
        fs: MemoryFilesystem,
        ir: QueryIr,
        plan: AdmittedPlan,
        branch_schema: BranchRelationSchema,
    }

    fn compute_baseline_artifacts(fx: &BaselineTotalsFixture) -> ComputedBaselineArtifacts {
        let (fs, capture_inputs, cut_files) = mount_synthetic_cut_files(&fx.files);
        let cut_manifest = capture_manifest(&fs, &fx.namespace, &capture_inputs).expect("capture");
        let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve baseline");
        let ir = build_grouped_sum_ir(
            &fx.relation,
            NumericProfile::ExactV1.id(),
            SemanticType::ExactInt,
        );
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let catalog_pair = build_canonical_catalog_pair(&fx.relation, SemanticType::ExactInt);
        let ctx = ExecContext::with_scopes([fx.relation.clone()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows = decode_silver_rows(
            &resolved.rows,
            &catalog_pair.branch_schema,
            &mut tracker,
            &ctx,
        )
        .expect("decode silver rows");
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: resolved.cut_id.clone(),
            catalog_digest: catalog_pair.base_digest,
            obligations: Vec::new(),
        };
        let provider = BranchCutProvider::for_baseline(&resolved.cut_id, &fx.relation, silver_rows);
        let output_rows = execute_with_budget(&plan, &ir, &provider, &ctx, ExactBudget::default())
            .expect("execute baseline");
        let expected_result_digest =
            canonical_result_digest_hex(&output_rows).expect("result digest");
        let expected_lineage_refs: Vec<String> = output_rows
            .iter()
            .flat_map(|r| r.evidence_refs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &ctx,
            &output_rows,
            ExecutionMetadata {
                invocation_id: "ken-wasm-deterministic".to_owned(),
                physical_plan_id: "ken-wasm-in-memory".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("emit baseline receipt");
        let profile_digest = profile_digest_hex(NumericProfile::ExactV1).expect("profile digest");
        let inputs_base = BaselineCarrierInputs {
            query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
            base_catalog_json: catalog_pair.base_json,
            evidence_catalog_json: catalog_pair.evidence_json,
            numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                profile: NumericProfile::ExactV1.id().to_owned(),
                digest: Some(profile_digest),
            })
            .expect("numeric profile json"),
            execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("exec profile json"),
            resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                resolver_version: RESOLVER_VERSION.to_owned(),
            })
            .expect("res profile json"),
            coverage_manifest_json: serde_json::to_vec(&json!({
                "format": "ken.coverage-manifest/v1",
                "namespace": fx.namespace,
                "cutDigest": resolved.cut_id,
                "segments": [],
            }))
            .expect("coverage manifest json"),
            cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                .expect("cut manifest jcs")
                .into_bytes(),
            cut_files,
            expected_result_json: serde_json::to_vec(&json!({
                "resultDigest": expected_result_digest,
                "derivationDigest": baseline_receipt.derivation_digest,
            }))
            .expect("expected result json"),
            expected_lineage_json: serde_json::to_vec(&json!({
                "lineageRefs": expected_lineage_refs,
            }))
            .expect("expected lineage json"),
        };
        ComputedBaselineArtifacts {
            inputs_base,
            output_rows,
            baseline_receipt,
            expected_result_digest,
            cut_manifest,
            fs,
            ir,
            plan,
            branch_schema: catalog_pair.branch_schema,
        }
    }

    fn build_canonical_expected_result_json(rows: &[Row]) -> Vec<u8> {
        let digest = canonical_result_digest_hex(rows).expect("canonical result digest");
        let wire_rows = encode_rows_to_wire(rows).expect("encode wire rows");
        serde_json::to_vec(&json!({
            "version": "ken.expected-result/v1",
            "resultDigest": digest,
            "rowCount": wire_rows.len(),
            "rows": wire_rows,
        }))
        .expect("serialize canonical expected result")
    }

    fn execute_counterfactual_branch_rows(
        fx: &BaselineTotalsFixture,
        computed: &ComputedBaselineArtifacts,
    ) -> (AssertionOverlay, Vec<Row>) {
        let inventory = pin_authoritative_inventory_from_manifest(
            "ken.test-authority/v1",
            &computed.cut_manifest,
        )
        .expect("pin inventory");
        let scope_digest = compute_inventory_scope_digest(&inventory.digest, "public")
            .expect("compute scope digest");
        let overlay = AssertionOverlay::new(
            "scn-t08-retract-r1-seq2",
            OverlayBinding {
                base_cut_digest: computed.plan.cut_digest.clone(),
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: fx.namespace.clone(),
                relation: fx.relation.clone(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("valid target")],
        )
        .expect("build assertion overlay");

        let scenario_outcome = resolve_parley_scenario(
            &computed.fs,
            "/cut",
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &computed.cut_manifest,
                overlay: &overlay,
                relation: &fx.relation,
                authorization_scope: "public",
                source_history: None,
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        let ScenarioResolutionOutcome::Resolved(resolved_scenario) = scenario_outcome else {
            panic!("expected genuine counterfactual resolution, got {scenario_outcome:?}");
        };
        let ctx = ExecContext::with_scopes([fx.relation.clone()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let branch_silver = decode_silver_rows(
            &resolved_scenario.branch_rows,
            &computed.branch_schema,
            &mut tracker,
            &ctx,
        )
        .expect("decode branch silver rows");
        let branch_provider =
            BranchCutProvider::for_baseline(&computed.plan.cut_digest, &fx.relation, branch_silver);
        let branch_rows = execute_with_budget(
            &computed.plan,
            &computed.ir,
            &branch_provider,
            &ctx,
            ExactBudget::default(),
        )
        .expect("execute branch");
        let branch_result_digest =
            canonical_result_digest_hex(&branch_rows).expect("branch result digest");
        assert_ne!(
            branch_result_digest, computed.expected_result_digest,
            "counterfactual retraction of r1 (15 -> 10) must differ from observed baseline"
        );
        (overlay, branch_rows)
    }

    fn collect_shared_branch_entries(
        shared_inputs: &BaselineCarrierInputs,
    ) -> Vec<BundleEntryInputV2> {
        let mut entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: shared_inputs.query_ir_json.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.catalog.json".to_owned(),
                bytes: shared_inputs.base_catalog_json.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.catalog.json".to_owned(),
                bytes: shared_inputs.evidence_catalog_json.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: shared_inputs.numeric_profile_json.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: shared_inputs.execution_profile_json.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: shared_inputs.resolution_profile_json.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage.manifest.json".to_owned(),
                bytes: shared_inputs.coverage_manifest_json.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: CARRIER_CUT_MANIFEST_PATH.to_owned(),
                bytes: shared_inputs.cut_manifest_json.clone(),
            },
        ];
        for (logical_name, bytes) in &shared_inputs.cut_files {
            entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: format!("{CARRIER_CUT_FILES_PREFIX}{logical_name}"),
                bytes: bytes.clone(),
            });
        }
        entries
    }

    fn embedded_v2(role: BundleRoleV2, path: &str, bytes: Vec<u8>) -> BundleEntryInputV2 {
        BundleEntryInputV2::Embedded {
            role,
            path: path.to_owned(),
            bytes,
        }
    }

    fn export_parent_baseline_manifest(
        shared_entries: &[BundleEntryInputV2],
        shared_inputs: &BaselineCarrierInputs,
    ) -> (String, Vec<u8>) {
        let mut baseline_parent_entries = shared_entries.to_vec();
        baseline_parent_entries.push(embedded_v2(
            BundleRoleV2::ExpectedResult,
            "expected/result.json",
            shared_inputs.expected_result_json.clone(),
        ));
        baseline_parent_entries.push(embedded_v2(
            BundleRoleV2::ExpectedLineage,
            "expected/lineage.json",
            shared_inputs.expected_lineage_json.clone(),
        ));
        let parent_bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            baseline_parent_entries,
            BundleLimitsV2::default(),
        )
        .expect("export parent baseline bundle");
        let parent_manifest_bytes =
            encode_manifest_v2_jcs(&parent_bundle.manifest).expect("encode parent manifest");
        (
            parent_bundle.manifest.artifact_digest,
            parent_manifest_bytes,
        )
    }

    fn build_genuine_branch_carrier_b64(
        fx: &BaselineTotalsFixture,
        baseline_receipt_override: Option<Vec<u8>>,
        branch_expected_override: Option<(Vec<u8>, Vec<u8>)>,
    ) -> (String, String) {
        let computed = compute_baseline_artifacts(fx);
        let (overlay, branch_rows) = execute_counterfactual_branch_rows(fx, &computed);
        let (branch_expected_result_json, branch_expected_lineage_json) = branch_expected_override
            .unwrap_or_else(|| {
                let res = build_canonical_expected_result_json(&branch_rows);
                let lin_rec =
                    BranchLineageRecord::from_rows(&branch_rows).expect("build branch lineage");
                let lin = serde_json::to_vec(&lin_rec).expect("serialize branch lineage");
                (res, lin)
            });

        let shared_inputs = computed.inputs_base;
        let parent_entries = collect_shared_branch_entries(&shared_inputs);
        let (parent_artifact_digest, parent_manifest_bytes) =
            export_parent_baseline_manifest(&parent_entries, &shared_inputs);

        let baseline_receipt_bytes = baseline_receipt_override.unwrap_or_else(|| {
            serde_json::to_vec(&computed.baseline_receipt).expect("serialize baseline receipt")
        });
        let mut branch_entries = parent_entries;
        branch_entries.extend([
            embedded_v2(
                BundleRoleV2::BaselineInput,
                "parent/expected-result.json",
                shared_inputs.expected_result_json,
            ),
            embedded_v2(
                BundleRoleV2::BaselineInput,
                "parent/expected-lineage.json",
                shared_inputs.expected_lineage_json,
            ),
            embedded_v2(
                BundleRoleV2::ExpectedResult,
                "expected/result.json",
                branch_expected_result_json,
            ),
            embedded_v2(
                BundleRoleV2::ExpectedLineage,
                "expected/lineage.json",
                branch_expected_lineage_json,
            ),
            embedded_v2(
                BundleRoleV2::AssertionOverlay,
                "branch/overlay.json",
                serialize_assertion_overlay_jcs(&overlay)
                    .expect("overlay jcs")
                    .into_bytes(),
            ),
            embedded_v2(
                BundleRoleV2::BaselineReceipt,
                "branch/baseline.receipt.json",
                baseline_receipt_bytes,
            ),
            embedded_v2(
                BundleRoleV2::BranchReceipt,
                "branch/branch.receipt.json",
                br#"{"placeholder":"withheld"}"#.to_vec(),
            ),
            embedded_v2(
                BundleRoleV2::ParentManifest,
                "parent/manifest.json",
                parent_manifest_bytes,
            ),
        ]);
        let branch_bundle = export_bundle_v2(
            BundleKindV2::Branch,
            Some(ParentRefV2 {
                parent_artifact_digest,
            }),
            branch_entries,
            BundleLimitsV2::default(),
        )
        .expect("export branch bundle");
        assert!(
            branch_bundle.manifest.offline_complete,
            "genuine branch carrier must be offline-complete"
        );
        let _ = verify_bundle_v2(&branch_bundle, BundleLimitsV2::default())
            .expect("verify branch bundle");
        let carrier_bytes =
            encode_carrier_v2(&branch_bundle, BundleLimitsV2::default()).expect("encode carrier");
        (
            encode_base64(&carrier_bytes),
            computed.expected_result_digest,
        )
    }

    fn build_sort_stress_files(cfg: &SortCancelStressFixture) -> Vec<FixtureFile> {
        let mut lines = Vec::with_capacity(cfg.fact_count * cfg.revisions_per_fact);
        let mut seq: u64 = 1;
        for f in 0..cfg.fact_count {
            let group = format!("g{:02}", f % cfg.group_count);
            for rev in 0..cfg.revisions_per_fact {
                let ts = (rev + 1) * 1000;
                let val = (f + 1) * (rev + 1);
                lines.push(format!(
                    "{{\"fact_id\":\"f-{f:04}\",\"run\":\"run-stress\",\"seq\":{seq},\"kind\":\"assert\",\"observed_at\":{ts},\"effective_at\":{ts},\"payload\":{{\"group\":\"{group}\",\"value\":{val}}}}}"
                ));
                seq += 1;
            }
        }
        vec![FixtureFile {
            logical_name: "history/stress.jsonl".to_owned(),
            source: CutFileSource::History,
            lines,
        }]
    }

    fn invoke_native_replay_investigation(
        carrier_b64: &str,
        limits: Option<WasmRequestBudgetOverrides>,
        cancelled: bool,
    ) -> (Vec<u8>, WasmResponse) {
        let req = WasmRequest {
            version: WASM_REQUEST_VERSION.to_owned(),
            limits,
            operation: WasmOperation::ReplayInvestigation(Box::new(ReplayInvestigationRequest {
                carrier_base64: carrier_b64.to_owned(),
            })),
        };
        let req_bytes = serde_json::to_vec(&req).expect("encode request");
        let flag = AtomicBool::new(cancelled);
        let resp_bytes = execute_request_bytes(&req_bytes, &flag);
        let parsed: WasmResponse = serde_json::from_slice(&resp_bytes).expect("parse WasmResponse");
        (resp_bytes, parsed)
    }

    fn render_sample_reader(
        built: &BuiltSyntheticCarrier,
        title: &str,
        static_summary: &str,
        wasm_bytes: &[u8],
    ) -> OfflineReaderDocument {
        let shell = OfflineReaderShellSpec {
            title: title.to_owned(),
            shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
            static_summary: static_summary.to_owned(),
            auto_replay: true,
        };
        render_offline_html_reader_v2(
            &built.bundle,
            HtmlCarrierProfile::V1,
            &shell,
            wasm_bytes,
            OfflineReaderLimits::default(),
        )
        .expect("render offline HTML reader")
    }

    fn assert_no_external_urls_or_credentials(html: &str) {
        let lower = html.to_ascii_lowercase();
        for forbidden in [
            "http://",
            "https://",
            "ws://",
            "wss://",
            "ftp://",
            "verifierkeys",
            "secrethex",
            "authorization:",
            "bearer ",
            "api_key",
            "fetch(",
            "xmlhttprequest",
            "sendbeacon",
            "eventsource",
            "eval(",
            "new function",
        ] {
            assert!(
                !lower.contains(forbidden),
                "offline HTML reader must not contain forbidden external/credential/dynamic token {forbidden:?}"
            );
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    mod golden {
        use super::*;

        #[test]
        fn offline_html_renderer_embeds_carrier_and_viewer_separately_with_strict_csp_and_t06_roundtrip()
         {
            let fx = load_fixture();
            let built = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );

            let doc_a = render_sample_reader(
                &built,
                &fx.baseline_grouped_totals.title,
                &fx.baseline_grouped_totals.static_summary,
                MINIMAL_VALID_WASM,
            );

            // Oracle: ADR 0004 & T06 — data-only extractor recovers byte-for-byte identical carrier
            // without running any viewer script or WASM.
            let extracted = extract_carrier_bytes_from_html(
                &doc_a.html_bytes,
                HtmlCarrierProfile::V1,
                HtmlCarrierLimits::default(),
            )
            .expect("T06 data-only extraction must succeed on T08 executable HTML");
            assert_eq!(extracted.carrier_bytes, built.carrier_bytes);
            assert_eq!(extracted.carrier_sha256, doc_a.carrier_sha256);
            assert_eq!(extracted.shell_digest, doc_a.shell_digest);
            assert_eq!(extracted.distribution_digest, doc_a.distribution_digest);

            let decoded = decode_html_carrier_v2(
                &doc_a.html_bytes,
                HtmlCarrierProfile::V1,
                HtmlCarrierLimits::default(),
            )
            .expect("T06 full bundle decode must succeed");
            assert_eq!(decoded.bundle.artifact_digest(), built.artifact_digest);
            assert_eq!(doc_a.artifact_digest, built.artifact_digest);
            assert_eq!(doc_a.wasm_build_sha256, sha256_hex(MINIMAL_VALID_WASM));

            let html_str = std::str::from_utf8(&doc_a.html_bytes).expect("valid UTF-8 HTML");
            assert_no_external_urls_or_credentials(html_str);

            // Fixed offline CSP policy checks.
            assert!(doc_a.csp_policy.contains("default-src 'none'"));
            assert!(doc_a.csp_policy.contains("connect-src 'none'"));
            assert!(doc_a.csp_policy.contains("worker-src blob:"));
            assert!(doc_a.csp_policy.contains("'wasm-unsafe-eval'"));
            assert!(doc_a.csp_policy.contains(&doc_a.script_sha256_integrity));
            assert!(doc_a.csp_policy.contains(&doc_a.style_sha256_integrity));
            assert!(html_str.contains(HTML_PAYLOAD_ELEMENT_ID));
            assert!(html_str.contains(HTML_WASM_ELEMENT_ID));
            assert!(html_str.contains(HTML_WORKER_SOURCE_ELEMENT_ID));
            assert!(html_str.contains(&fx.baseline_grouped_totals.static_summary));

            // Oracle: ADR 0004 — changing shell text or WASM build updates shell_digest and
            // distribution_digest while keeping artifact_digest and carrier_sha256 identical.
            let mut alt_wasm = MINIMAL_VALID_WASM.to_vec();
            alt_wasm.extend_from_slice(&[0x00, 0x04, 0x01, 0x78, 0x00, 0x00]); // custom section
            let doc_b = render_sample_reader(
                &built,
                "Alternate Shell Title",
                &fx.baseline_grouped_totals.static_summary,
                &alt_wasm,
            );
            assert_eq!(doc_a.artifact_digest, doc_b.artifact_digest);
            assert_eq!(doc_a.carrier_sha256, doc_b.carrier_sha256);
            assert_ne!(doc_a.shell_digest, doc_b.shell_digest);
            assert_ne!(doc_a.distribution_digest, doc_b.distribution_digest);
            assert_ne!(doc_a.wasm_build_sha256, doc_b.wasm_build_sha256);
        }

        #[test]
        fn native_and_wasm_replay_investigation_recomputes_both_group_totals() {
            let fx = load_fixture();
            let built_exact = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );
            let (native_bytes, native_resp) =
                invoke_native_replay_investigation(&built_exact.carrier_b64, None, false);
            let WasmResponse::Ok { version, result } = native_resp else {
                panic!("expected Ok response, got {native_resp:?}");
            };
            assert_eq!(version, WASM_RESPONSE_VERSION);
            let parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode ReplayInvestigationResult");
            assert_eq!(parsed.carrier_artifact_digest, built_exact.artifact_digest);
            assert_eq!(parsed.bundle_kind, BundleKindV2::Baseline);
            assert!(parsed.offline_complete);
            assert_eq!(parsed.numeric_profile_id, EXACT_PROFILE_ID);
            assert_eq!(
                parsed.numeric_profile_digest,
                profile_digest_hex(NumericProfile::ExactV1).expect("digest")
            );
            assert_eq!(parsed.result_digest, built_exact.expected_result_digest);
            assert_eq!(parsed.lineage_refs, built_exact.expected_lineage_refs);
            assert_eq!(
                parsed.lineage_refs,
                fx.baseline_grouped_totals.expected_lineage_refs
            );
            assert_eq!(parsed.replay_match, ReplayMatchStatus::Matched);
            assert_eq!(parsed.source_authentication, "offline-local-only");
            assert_eq!(parsed.rows.len(), 2);

            let mut observed_totals = BTreeMap::new();
            for row in &parsed.rows {
                let g = row.fields["group"].as_str().expect("group text");
                assert_eq!(row.fields["total"]["$type"].as_str(), Some("ken.int/v1"));
                let total = row.fields["total"]["value"]
                    .as_str()
                    .expect("exact tagged ken.int/v1");
                observed_totals.insert(g.to_owned(), total.to_owned());
            }
            assert_eq!(
                observed_totals,
                fx.baseline_grouped_totals.expected_group_totals
            );

            if let Some(wasm_path) = ensure_compiled_wasm() {
                let wasm_bytes = fs::read(wasm_path).expect("read compiled wasm");
                verify_zero_host_imports(&wasm_bytes).expect("zero host imports");

                let req = WasmRequest {
                    version: WASM_REQUEST_VERSION.to_owned(),
                    limits: None,
                    operation: WasmOperation::ReplayInvestigation(Box::new(
                        ReplayInvestigationRequest {
                            carrier_base64: built_exact.carrier_b64,
                        },
                    )),
                };
                let req_bytes = serde_json::to_vec(&req).expect("encode req");
                let wasm_out = run_headless_node_wasm(wasm_path, &req_bytes, false);
                assert_eq!(
                    wasm_out, native_bytes,
                    "WASM ReplayInvestigation canonical bytes must match native Rust byte-for-byte"
                );
            }
        }

        #[test]
        fn replay_investigation_preserves_exact_bigint_and_binary64_negative_zero() {
            let fx = load_fixture();
            let built_big = build_synthetic_baseline_carrier(
                &fx.exact_big_int_boundary.namespace,
                &fx.exact_big_int_boundary.relation,
                &fx.exact_big_int_boundary.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );
            let (_, big_resp) =
                invoke_native_replay_investigation(&built_big.carrier_b64, None, false);
            let WasmResponse::Ok { result, .. } = big_resp else {
                panic!("expected Ok for bigint case");
            };
            let big_parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode bigint result");
            assert_eq!(
                big_parsed.rows[0].fields["total"]["$type"].as_str(),
                Some("ken.int/v1")
            );
            let big_total = big_parsed.rows[0].fields["total"]["value"]
                .as_str()
                .expect("tagged bigint");
            assert_eq!(big_total, fx.exact_big_int_boundary.expected_total);
            assert_ne!(big_total, fx.exact_big_int_boundary.js_narrowed_wrong_total);

            let built_b64 = build_synthetic_baseline_carrier(
                &fx.binary64_negative_zero_case.namespace,
                &fx.binary64_negative_zero_case.relation,
                &fx.binary64_negative_zero_case.files,
                NumericProfile::Binary64FiniteV1,
                SemanticType::Binary64Finite,
                None,
            );
            let (_, b64_resp) =
                invoke_native_replay_investigation(&built_b64.carrier_b64, None, false);
            let WasmResponse::Ok { result, .. } = b64_resp else {
                panic!("expected Ok for binary64 case, got {b64_resp:?}");
            };
            let b64_parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode binary64 result");
            assert_eq!(b64_parsed.numeric_profile_id, KEN_BINARY64_PROFILE_ID);
            assert_eq!(b64_parsed.replay_match, ReplayMatchStatus::Matched);
            assert_eq!(
                b64_parsed.rows.len(),
                fx.binary64_negative_zero_case.expected_totals.len(),
                "expected exact binary64 group row count"
            );
            let mut observed_totals: BTreeMap<String, f64> = BTreeMap::new();
            for row in &b64_parsed.rows {
                let g = row.fields["group"].as_str().expect("group");
                let observed = row.fields["total"].as_f64().expect("finite f64 total");
                assert!(
                    observed_totals.insert(g.to_owned(), observed).is_none(),
                    "duplicate binary64 group key {g:?}"
                );
            }
            let observed_keys: Vec<&String> = observed_totals.keys().collect();
            let expected_keys: Vec<&String> = fx
                .binary64_negative_zero_case
                .expected_totals
                .keys()
                .collect();
            assert_eq!(
                observed_keys, expected_keys,
                "observed binary64 groups must match expected keys (`p` and `z`)"
            );
            for (g, expected) in &fx.binary64_negative_zero_case.expected_totals {
                let observed = observed_totals[g];
                assert_eq!(
                    observed.to_bits(),
                    expected.to_bits(),
                    "binary64 total bits mismatch for group {g:?}"
                );
            }
        }

        fn assert_verified_golden_browser_report(
            report: &BrowserSmokeResult,
            built: &BuiltSyntheticCarrier,
            doc: &OfflineReaderDocument,
            fx: &OfflineHtmlCasesFixture,
        ) {
            assert_eq!(report.mode, "golden");
            assert_eq!(report.status, "verified");
            assert!(report.badge_text.contains("Verified"));
            assert!(report.badge_is_green, "verified badge must be green");
            assert!(report.static_summary_visible);
            assert_eq!(
                report.result_digest.as_deref(),
                Some(built.expected_result_digest.as_str())
            );
            assert_eq!(
                report.lineage_refs,
                fx.baseline_grouped_totals.expected_lineage_refs
            );
            assert_eq!(report.numeric_profile_id.as_deref(), Some(EXACT_PROFILE_ID));
            assert_eq!(
                report.numeric_profile_digest.as_deref(),
                Some(
                    profile_digest_hex(NumericProfile::ExactV1)
                        .expect("digest")
                        .as_str()
                )
            );
            assert_eq!(report.replay_match.as_deref(), Some("matched"));
            assert_eq!(
                report.source_authentication.as_deref(),
                Some("offline-local-only")
            );
            assert_eq!(report.scenario_status.as_deref(), Some("observed-baseline"));
            assert_eq!(
                report.artifact_digest.as_deref(),
                Some(doc.artifact_digest.as_str())
            );
            assert_eq!(
                report.shell_digest_meta.as_deref(),
                Some(HTML_OFFLINE_READER_SHELL_VERSION)
            );
            assert_eq!(
                report.wasm_build_sha256.as_deref(),
                Some(doc.wasm_build_sha256.as_str())
            );
            assert_ne!(report.network_requests, Vec::<JsonValue>::new());
            assert!(
                report.state_history.contains(&"running".to_owned())
                    && report.state_history.last().map(String::as_str) == Some("verified")
            );
            assert_eq!(report.external_network_requests, Vec::<JsonValue>::new());
            assert_eq!(report.csp_violations, Vec::<JsonValue>::new());
            assert_eq!(report.console_errors, Vec::<String>::new());

            let mut browser_totals = BTreeMap::new();
            for row in &report.rows {
                let g = row["fields"]["group"].as_str().expect("group");
                assert_eq!(row["fields"]["total"]["$type"].as_str(), Some("ken.int/v1"));
                let total = row["fields"]["total"]["value"]
                    .as_str()
                    .expect("exact tagged total");
                browser_totals.insert(g.to_owned(), total.to_owned());
            }
            assert_eq!(
                browser_totals,
                fx.baseline_grouped_totals.expected_group_totals
            );
            assert!(
                report.table_cells.contains(&"15".to_owned())
                    && report.table_cells.contains(&"20".to_owned())
            );
            let telemetry = report.worker_telemetry.as_ref().expect("worker telemetry");
            assert_eq!(telemetry["liveAllocationsAfter"].as_u64(), Some(0));
            assert_eq!(telemetry["liveBytesAfter"].as_u64(), Some(0));
        }

        #[test]
        fn clean_offline_browser_opens_local_file_recomputes_both_group_totals_with_zero_network() {
            let Some((wasm_path, chrome_bin)) = require_browser_harness() else {
                return;
            };
            let fx = load_fixture();
            let wasm_bytes = fs::read(&wasm_path).expect("read compiled wasm");
            verify_zero_host_imports(&wasm_bytes).expect("compiled wasm must have zero imports");

            let built = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );
            let dir_a = scratch_dir("golden-a");
            let html_a = dir_a.join("investigation.html");
            let doc = write_offline_html_reader_v2_to_path(
                &built.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: fx.baseline_grouped_totals.title.clone(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: fx.baseline_grouped_totals.static_summary.clone(),
                    auto_replay: true,
                },
                &wasm_bytes,
                &html_a,
                OfflineReaderLimits::default(),
            )
            .expect("write executable offline HTML");

            let dir_b = scratch_dir("golden-relocated");
            let html_b = dir_b.join("relocated-investigation.html");
            fs::copy(&html_a, &html_b).expect("copy html to relocated dir");
            fs::remove_dir_all(&dir_a).expect("remove original dir");

            let report = run_browser_smoke("golden", &html_b, &chrome_bin);
            assert_verified_golden_browser_report(&report, &built, &doc, &fx);

            let stress =
                run_browser_cold_stress(&html_b, fx.cold_profile_stress_iterations, &chrome_bin);
            assert_eq!(stress.iterations, fx.cold_profile_stress_iterations);
            assert_eq!(stress.runs.len(), fx.cold_profile_stress_iterations);
            assert!(stress.all_verified);
            assert!(stress.all_zero_external_requests);
            assert!(stress.all_zero_csp_violations);
            assert_eq!(
                stress.distinct_result_digests,
                vec![built.expected_result_digest]
            );

            let _ = fs::remove_dir_all(&dir_b);
        }

        #[test]
        fn clean_offline_browser_renders_exact_bigint_above_js_safe_integer_without_narrowing() {
            let Some((wasm_path, chrome_bin)) = require_browser_harness() else {
                return;
            };
            let fx = load_fixture();
            let wasm_bytes = fs::read(&wasm_path).expect("read compiled wasm");
            let built_big = build_synthetic_baseline_carrier(
                &fx.exact_big_int_boundary.namespace,
                &fx.exact_big_int_boundary.relation,
                &fx.exact_big_int_boundary.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );
            let dir = scratch_dir("golden-bigint");
            let html_big = dir.join("bigint-investigation.html");
            let _ = write_offline_html_reader_v2_to_path(
                &built_big.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: "KEN Exact BigInt Offline Browser Probe".to_owned(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: "Unverified bigint summary.".to_owned(),
                    auto_replay: true,
                },
                &wasm_bytes,
                &html_big,
                OfflineReaderLimits::default(),
            )
            .expect("write bigint HTML");

            let big_report = run_browser_smoke("golden", &html_big, &chrome_bin);
            assert_eq!(big_report.status, "verified");
            assert_eq!(
                big_report.external_network_requests,
                Vec::<JsonValue>::new()
            );
            assert!(
                big_report
                    .table_cells
                    .contains(&fx.exact_big_int_boundary.expected_total),
                "browser DOM must render exact 9007199254740995, got {:?}",
                big_report.table_cells
            );
            assert!(
                !big_report
                    .table_cells
                    .contains(&fx.exact_big_int_boundary.js_narrowed_wrong_total)
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn renderer_rejects_invalid_empty_oversized_wasm_and_control_bytes() {
            let fx = load_fixture();
            let built = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );
            let shell = OfflineReaderShellSpec::default();

            // Empty WASM fails closed.
            let err_empty = render_offline_html_reader_v2(
                &built.bundle,
                HtmlCarrierProfile::V1,
                &shell,
                &[],
                OfflineReaderLimits::default(),
            );
            assert!(
                matches!(err_empty, Err(HtmlCarrierError::MalformedHtml { .. })),
                "empty wasm bytes must fail closed, got {err_empty:?}"
            );

            // Non-WASM magic fails closed.
            let err_magic = render_offline_html_reader_v2(
                &built.bundle,
                HtmlCarrierProfile::V1,
                &shell,
                b"not-a-wasm-binary",
                OfflineReaderLimits::default(),
            );
            assert!(
                matches!(err_magic, Err(HtmlCarrierError::MalformedHtml { .. })),
                "invalid wasm magic must fail closed, got {err_magic:?}"
            );

            // Oversized WASM fails closed before encoding.
            let tight = OfflineReaderLimits {
                max_wasm_bytes: 4,
                ..OfflineReaderLimits::default()
            };
            let err_size = render_offline_html_reader_v2(
                &built.bundle,
                HtmlCarrierProfile::V1,
                &shell,
                MINIMAL_VALID_WASM,
                tight,
            );
            assert!(
                matches!(
                    err_size,
                    Err(HtmlCarrierError::LimitExceeded {
                        kind: "wasm_bytes",
                        ..
                    })
                ),
                "oversized wasm must fail with LimitExceeded, got {err_size:?}"
            );

            // NUL / ESC in shell fields rejected.
            let bad_shell = OfflineReaderShellSpec {
                static_summary: "bad\x1b[31m".to_owned(),
                ..OfflineReaderShellSpec::default()
            };
            let err_esc = render_offline_html_reader_v2(
                &built.bundle,
                HtmlCarrierProfile::V1,
                &bad_shell,
                MINIMAL_VALID_WASM,
                OfflineReaderLimits::default(),
            );
            assert!(
                matches!(err_esc, Err(HtmlCarrierError::AmbiguousHtml { .. })),
                "ESC byte in shell must fail closed, got {err_esc:?}"
            );
        }

        #[test]
        fn replay_investigation_detects_tampered_expected_commitment_and_non_offline_carrier() {
            let fx = load_fixture();

            // 1. Tampered expected result digest in embedded BaselineReceipt: evaluator withholds
            // expected outputs so recomputed totals stay exact (g1=15, g2=20), while independent
            // post-comparison detects the mismatch!
            let tampered = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                Some(&"f".repeat(64)),
            );
            let (_, resp) = invoke_native_replay_investigation(&tampered.carrier_b64, None, false);
            let WasmResponse::Ok { result, .. } = resp else {
                panic!("expected Ok with Mismatch status, got {resp:?}");
            };
            let parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode result");
            assert_eq!(parsed.replay_match, ReplayMatchStatus::Mismatch);
            assert_eq!(parsed.result_digest, tampered.expected_result_digest);

            // 2. Non-offline carrier declaring external input fails closed.
            let ext_bundle = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                vec![
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::Query,
                        path: "query/query.ir.json".to_owned(),
                        bytes: b"{}".to_vec(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::BaseCatalog,
                        path: "catalog/base.catalog.json".to_owned(),
                        bytes: b"{}".to_vec(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::EvidenceCatalog,
                        path: "catalog/evidence.catalog.json".to_owned(),
                        bytes: b"{}".to_vec(),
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
                        bytes: b"{}".to_vec(),
                    },
                    BundleEntryInputV2::External {
                        role: BundleRoleV2::PinnedInput,
                        path: "inputs/cut/files/history/items.jsonl".to_owned(),
                        size_bytes: 128,
                        sha256: "a".repeat(64),
                        locator: "s3://forbidden-remote/items.jsonl".to_owned(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::ExpectedResult,
                        path: "expected/result.json".to_owned(),
                        bytes: b"{}".to_vec(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::ExpectedLineage,
                        path: "expected/lineage.json".to_owned(),
                        bytes: b"{}".to_vec(),
                    },
                ],
                BundleLimitsV2::default(),
            )
            .expect("export non-offline bundle");
            let ext_bytes =
                ken_bundle::encode_carrier_v2(&ext_bundle, BundleLimitsV2::default()).expect("enc");
            let ext_b64 = ken_wasm::encode_base64(&ext_bytes);
            let (_, ext_resp) = invoke_native_replay_investigation(&ext_b64, None, false);
            assert!(
                matches!(
                    ext_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::CarrierNotOfflineComplete
                ),
                "non-offline carrier must fail closed with CarrierNotOfflineComplete, got {ext_resp:?}"
            );
        }

        #[test]
        fn cooperative_cancellation_during_history_resolution_and_sorting_returns_no_output() {
            let fx = load_fixture();
            let stress_files = build_sort_stress_files(&fx.sort_cancel_stress);
            let built = build_synthetic_baseline_carrier(
                &fx.sort_cancel_stress.namespace,
                &fx.sort_cancel_stress.relation,
                &stress_files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );

            // 1. Cooperative cancellation via AtomicBool yields deterministic CANCELLED.
            let (_, cancelled_resp) =
                invoke_native_replay_investigation(&built.carrier_b64, None, true);
            assert!(
                matches!(
                    cancelled_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::Cancelled
                ),
                "cancelled replay must fail with Cancelled, got {cancelled_resp:?}"
            );

            // 2. Cooperative cancellation via shared Arc<AtomicBool> (J-3 live signal path).
            let arc_err = replay_investigation_from_carrier_with_cancel_arc(
                &ReplayInvestigationRequest {
                    carrier_base64: built.carrier_b64.clone(),
                },
                &WasmLimits::default(),
                Arc::new(AtomicBool::new(true)),
            )
            .expect_err("Arc cancellation must fail with Cancelled");
            assert_eq!(arc_err.code, WasmErrorCode::Cancelled);

            // 3. Cooperative cancellation via request override yields deterministic CANCELLED.
            let (_, req_cancelled) = invoke_native_replay_investigation(
                &built.carrier_b64,
                Some(WasmRequestBudgetOverrides {
                    cancelled: Some(true),
                    ..WasmRequestBudgetOverrides::default()
                }),
                false,
            );
            assert!(
                matches!(
                    req_cancelled,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::Cancelled
                ),
                "request-level cancel must fail with Cancelled, got {req_cancelled:?}"
            );

            // 3. Budget exhaustion during exact grouped summation yields BudgetExhausted.
            let (_, budget_resp) = invoke_native_replay_investigation(
                &built.carrier_b64,
                Some(WasmRequestBudgetOverrides {
                    max_exact_ops: Some(2),
                    ..WasmRequestBudgetOverrides::default()
                }),
                false,
            );
            assert!(
                matches!(
                    budget_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::BudgetExhausted
                ),
                "exhausted exact budget must fail with BudgetExhausted, got {budget_resp:?}"
            );

            // 4. Uncancelled stress dataset succeeds and matches native & WASM byte-for-byte.
            let (native_ok_bytes, native_ok) =
                invoke_native_replay_investigation(&built.carrier_b64, None, false);
            assert!(matches!(native_ok, WasmResponse::Ok { .. }));

            if let Some(wasm_path) = ensure_compiled_wasm() {
                let req = WasmRequest {
                    version: WASM_REQUEST_VERSION.to_owned(),
                    limits: None,
                    operation: WasmOperation::ReplayInvestigation(Box::new(
                        ReplayInvestigationRequest {
                            carrier_base64: built.carrier_b64.clone(),
                        },
                    )),
                };
                let req_bytes = serde_json::to_vec(&req).expect("encode req");
                let wasm_ok = run_headless_node_wasm(wasm_path, &req_bytes, false);
                assert_eq!(wasm_ok, native_ok_bytes);

                let wasm_cancel = run_headless_node_wasm(wasm_path, &req_bytes, true);
                let parsed_cancel: WasmResponse =
                    serde_json::from_slice(&wasm_cancel).expect("decode cancel");
                assert!(matches!(
                    parsed_cancel,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::Cancelled
                ));
            }
        }

        fn render_boundary_baseline_html(
            dir: &Path,
            filename: &str,
            wasm_bytes: &[u8],
            fx: &OfflineHtmlCasesFixture,
        ) -> (PathBuf, OfflineReaderDocument, BuiltSyntheticCarrier) {
            let built = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );
            let html_path = dir.join(filename);
            let doc = write_offline_html_reader_v2_to_path(
                &built.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: fx.baseline_grouped_totals.title.clone(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: fx.baseline_grouped_totals.static_summary.clone(),
                    auto_replay: true,
                },
                wasm_bytes,
                &html_path,
                OfflineReaderLimits::default(),
            )
            .expect("write boundary HTML");
            (html_path, doc, built)
        }

        #[test]
        fn blocked_wasm_and_csp_violation_leave_replay_unavailable_with_legible_static_summary() {
            let Some((wasm_path, chrome_bin)) = require_browser_harness() else {
                return;
            };
            let fx = load_fixture();
            let wasm_bytes = fs::read(&wasm_path).expect("read compiled wasm");
            let dir = scratch_dir("boundary-blocked-wasm");
            let (html_path, doc, built) = render_boundary_baseline_html(
                &dir,
                "boundary-investigation.html",
                &wasm_bytes,
                &fx,
            );

            // 1. Block WASM at browser startup: replay unavailable, static summary legible.
            let blocked = run_browser_smoke("blocked-wasm", &html_path, &chrome_bin);
            assert_eq!(blocked.status, "unavailable");
            assert!(!blocked.badge_is_green);
            assert_eq!(blocked.rows, Vec::<JsonValue>::new());
            assert!(blocked.static_summary_visible);
            assert!(
                blocked
                    .static_summary_text
                    .contains(&fx.baseline_grouped_totals.static_summary)
            );
            assert_eq!(blocked.external_network_requests, Vec::<JsonValue>::new());

            // 2. Block WASM via CSP (strip 'wasm-unsafe-eval'): CSP violation emitted,
            // replay unavailable, static summary stays legible.
            let stripped_csp_html = String::from_utf8(doc.html_bytes)
                .expect("utf8")
                .replace(" 'wasm-unsafe-eval'", "");
            let csp_blocked_path = dir.join("csp-blocked-wasm.html");
            fs::write(&csp_blocked_path, stripped_csp_html.as_bytes())
                .expect("write csp-blocked html");
            let csp_blocked = run_browser_smoke("blocked-csp-wasm", &csp_blocked_path, &chrome_bin);
            assert_eq!(csp_blocked.status, "unavailable");
            assert!(!csp_blocked.badge_is_green);
            assert_eq!(csp_blocked.rows, Vec::<JsonValue>::new());
            assert!(csp_blocked.static_summary_visible);
            assert_eq!(
                csp_blocked.external_network_requests,
                Vec::<JsonValue>::new()
            );
            assert!(
                !csp_blocked.csp_violations.is_empty(),
                "removing 'wasm-unsafe-eval' must trigger an observable browser CSP violation report"
            );

            let _ = decode_base64_bounded(&built.carrier_b64, 16 * 1024 * 1024)
                .expect("carrier base64 valid");
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn disabled_scripting_and_terminated_worker_preserve_legible_summary() {
            let Some((wasm_path, chrome_bin)) = require_browser_harness() else {
                return;
            };
            let fx = load_fixture();
            let wasm_bytes = fs::read(&wasm_path).expect("read compiled wasm");
            let dir = scratch_dir("boundary-noscript-term");
            let (html_path, _doc, _built) = render_boundary_baseline_html(
                &dir,
                "boundary-investigation.html",
                &wasm_bytes,
                &fx,
            );

            // Scripting disabled: static summary legible, <noscript> visible, replay not run.
            let no_js = run_browser_smoke("script-disabled", &html_path, &chrome_bin);
            assert_eq!(no_js.status, "unverified");
            assert!(!no_js.badge_is_green);
            assert!(no_js.static_summary_visible);
            assert_eq!(no_js.noscript_visible, Some(true));
            assert_eq!(no_js.external_network_requests, Vec::<JsonValue>::new());

            // Terminated worker: replay unavailable, verified badge cleared, summary legible.
            let terminated = run_browser_smoke("worker-terminated", &html_path, &chrome_bin);
            assert_eq!(terminated.status, "unavailable");
            assert!(!terminated.badge_is_green);
            assert_eq!(terminated.rows, Vec::<JsonValue>::new());
            assert!(terminated.static_summary_visible);
            assert_eq!(
                terminated.external_network_requests,
                Vec::<JsonValue>::new()
            );

            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn cancel_replay_clears_green_badge_and_tampered_commitment_reports_mismatch() {
            let Some((wasm_path, chrome_bin)) = require_browser_harness() else {
                return;
            };
            let fx = load_fixture();
            let wasm_bytes = fs::read(&wasm_path).expect("read compiled wasm");
            let dir = scratch_dir("boundary-cancel-mismatch");

            // 1. Rapid cancel stress on history+sort dataset detects any stale green status.
            let stress_files = build_sort_stress_files(&fx.sort_cancel_stress);
            let stress_built = build_synthetic_baseline_carrier(
                &fx.sort_cancel_stress.namespace,
                &fx.sort_cancel_stress.relation,
                &stress_files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );
            let stress_html_path = dir.join("stress-cancel.html");
            let _ = write_offline_html_reader_v2_to_path(
                &stress_built.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: "KEN Sort & History Stress Cancel".to_owned(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: "Unverified stress summary remains legible after cancel."
                        .to_owned(),
                    auto_replay: true,
                },
                &wasm_bytes,
                &stress_html_path,
                OfflineReaderLimits::default(),
            )
            .expect("write stress html");
            let cancelled = run_browser_smoke("cancel-replay", &stress_html_path, &chrome_bin);
            assert_eq!(cancelled.before_cancel_status.as_deref(), Some("verified"));
            assert_eq!(cancelled.after_cancel_status.as_deref(), Some("cancelled"));
            assert_eq!(cancelled.status, "cancelled");
            assert!(!cancelled.badge_is_green);
            assert_eq!(cancelled.rows, Vec::<JsonValue>::new());
            assert!(cancelled.static_summary_visible);
            assert_eq!(cancelled.external_network_requests, Vec::<JsonValue>::new());

            // 2. Tampered expected commitment reports red `mismatch` (never green `verified`).
            let tampered = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                Some(&"f".repeat(64)),
            );
            let tampered_html = dir.join("tampered-expected.html");
            let _ = write_offline_html_reader_v2_to_path(
                &tampered.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: "KEN Tampered Expected Commitment Probe".to_owned(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: "Unverified summary on tampered expected commitment."
                        .to_owned(),
                    auto_replay: true,
                },
                &wasm_bytes,
                &tampered_html,
                OfflineReaderLimits::default(),
            )
            .expect("write tampered html");
            let mismatch = run_browser_smoke("golden", &tampered_html, &chrome_bin);
            assert_eq!(mismatch.status, "mismatch");
            assert!(!mismatch.badge_is_green);
            assert_eq!(mismatch.rows, Vec::<JsonValue>::new());
            assert!(mismatch.static_summary_visible);
            assert_eq!(mismatch.external_network_requests, Vec::<JsonValue>::new());

            let _ = fs::remove_dir_all(&dir);
        }

        fn assert_baseline_commitment_match(
            fx: &BaselineTotalsFixture,
            expected_result_json: Vec<u8>,
            expected_lineage_json: Vec<u8>,
            expected_status: ReplayMatchStatus,
            label: &str,
        ) {
            let mut inputs = compute_baseline_artifacts(fx).inputs_base;
            inputs.expected_result_json = expected_result_json;
            inputs.expected_lineage_json = expected_lineage_json;
            let (_, _, b64) =
                build_baseline_investigation_carrier_v2_base64(inputs, &WasmLimits::default())
                    .expect("build baseline carrier");
            let (_, resp) = invoke_native_replay_investigation(&b64, None, false);
            let WasmResponse::Ok { result, .. } = resp else {
                panic!("expected Ok response for {label}, got {resp:?}");
            };
            let parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode result");
            assert_eq!(parsed.replay_match, expected_status, "{label}");
        }

        /// Oracle: `WASM-F1` — canonical `ken.branch-lineage/v1` (`BranchLineageRecord`) and
        /// `ken.expected-result/v1` commitments must be strictly verified; forged or per-row
        /// swapped lineage records alongside a matching `ExpectedResult` must report `Mismatch`.
        #[test]
        fn replay_investigation_verifies_canonical_branch_lineage_and_rejects_forged_lineage() {
            let fx = load_fixture();
            let base = compute_baseline_artifacts(&fx.baseline_grouped_totals);
            let valid_canonical_result = build_canonical_expected_result_json(&base.output_rows);
            let valid_lineage =
                BranchLineageRecord::from_rows(&base.output_rows).expect("valid branch lineage");
            let valid_lineage_json = serde_json::to_vec(&valid_lineage).expect("serialize lineage");

            // 1. Valid canonical `ken.expected-result/v1` + valid `ken.branch-lineage/v1` -> Matched.
            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                valid_canonical_result.clone(),
                valid_lineage_json.clone(),
                ReplayMatchStatus::Matched,
                "valid canonical ken.expected-result/v1 + ken.branch-lineage/v1 must match",
            );

            // 2. Forged `ken.branch-lineage/v1` alongside matching `ExpectedResult` -> Mismatch.
            let forged_lineage = BranchLineageRecord {
                version: valid_lineage.version.clone(),
                row_count: valid_lineage.row_count,
                rows: vec![
                    BranchLineageRowRecord {
                        ordinal: 0,
                        evidence_refs: vec![
                            "parley:forged:run-x:99@0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
                        ],
                    },
                    valid_lineage.rows[1].clone(),
                ],
            };
            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                valid_canonical_result.clone(),
                serde_json::to_vec(&forged_lineage).expect("serialize forged lineage"),
                ReplayMatchStatus::Mismatch,
                "forged canonical ken.branch-lineage/v1 alongside matching ExpectedResult must report Mismatch",
            );

            // 3. Per-row swapped `ken.branch-lineage/v1` (same flat set, wrong row attribution) -> Mismatch.
            let swapped_lineage = BranchLineageRecord {
                version: valid_lineage.version.clone(),
                row_count: valid_lineage.row_count,
                rows: vec![
                    BranchLineageRowRecord {
                        ordinal: 0,
                        evidence_refs: valid_lineage.rows[1].evidence_refs.clone(),
                    },
                    BranchLineageRowRecord {
                        ordinal: 1,
                        evidence_refs: valid_lineage.rows[0].evidence_refs.clone(),
                    },
                ],
            };
            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                valid_canonical_result.clone(),
                serde_json::to_vec(&swapped_lineage).expect("serialize swapped lineage"),
                ReplayMatchStatus::Mismatch,
                "swapped per-row ken.branch-lineage/v1 must report Mismatch",
            );

            // 4. Forged row inside `ken.expected-result/v1` keeping matching `resultDigest` -> Mismatch.
            let mut forged_result_val: JsonValue =
                serde_json::from_slice(&valid_canonical_result).expect("parse canonical result");
            forged_result_val["rows"][0]["fields"]["total"]["value"] =
                JsonValue::String("999".to_owned());
            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                serde_json::to_vec(&forged_result_val).expect("serialize forged expected result"),
                valid_lineage_json,
                ReplayMatchStatus::Mismatch,
                "forged rows in ken.expected-result/v1 with unchanged resultDigest must report Mismatch",
            );
        }

        /// Oracle: `WASM-F1` — corrupt JSON or unrecognized non-empty schemas in `ExpectedLineage`,
        /// `ExpectedResult`, or `BaselineReceipt` must fail closed with `MalformedCarrier`.
        #[test]
        fn replay_investigation_fails_closed_on_corrupt_or_unrecognized_expected_commitments() {
            let fx = load_fixture();

            // 1. Corrupt JSON in ExpectedLineage alongside valid ExpectedResult -> MalformedCarrier.
            let mut corrupt_lin_inputs =
                compute_baseline_artifacts(&fx.baseline_grouped_totals).inputs_base;
            corrupt_lin_inputs.expected_lineage_json = b"{not-valid-json".to_vec();
            let (_, _, corrupt_lin_b64) = build_baseline_investigation_carrier_v2_base64(
                corrupt_lin_inputs,
                &WasmLimits::default(),
            )
            .expect("build corrupt lineage carrier");
            let (_, corrupt_lin_resp) =
                invoke_native_replay_investigation(&corrupt_lin_b64, None, false);
            assert!(
                matches!(
                    corrupt_lin_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "corrupt ExpectedLineage JSON must fail closed with MalformedCarrier, got {corrupt_lin_resp:?}"
            );

            // 2. Corrupt JSON in ExpectedResult alongside valid ExpectedLineage -> MalformedCarrier.
            let mut corrupt_res_inputs =
                compute_baseline_artifacts(&fx.baseline_grouped_totals).inputs_base;
            corrupt_res_inputs.expected_result_json = b"{not-valid-json".to_vec();
            let (_, _, corrupt_res_b64) = build_baseline_investigation_carrier_v2_base64(
                corrupt_res_inputs,
                &WasmLimits::default(),
            )
            .expect("build corrupt result carrier");
            let (_, corrupt_res_resp) =
                invoke_native_replay_investigation(&corrupt_res_b64, None, false);
            assert!(
                matches!(
                    corrupt_res_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "corrupt ExpectedResult JSON must fail closed with MalformedCarrier, got {corrupt_res_resp:?}"
            );

            // 3. Unrecognized non-empty schema in ExpectedLineage -> MalformedCarrier.
            let mut unknown_lin_inputs =
                compute_baseline_artifacts(&fx.baseline_grouped_totals).inputs_base;
            unknown_lin_inputs.expected_lineage_json = br#"{"unexpectedField":["x"]}"#.to_vec();
            let (_, _, unknown_lin_b64) = build_baseline_investigation_carrier_v2_base64(
                unknown_lin_inputs,
                &WasmLimits::default(),
            )
            .expect("build unrecognized lineage carrier");
            let (_, unknown_lin_resp) =
                invoke_native_replay_investigation(&unknown_lin_b64, None, false);
            assert!(
                matches!(
                    unknown_lin_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "unrecognized ExpectedLineage schema must fail closed with MalformedCarrier, got {unknown_lin_resp:?}"
            );

            // 4. Unrecognized non-empty schema in ExpectedResult -> MalformedCarrier.
            let mut unknown_res_inputs =
                compute_baseline_artifacts(&fx.baseline_grouped_totals).inputs_base;
            unknown_res_inputs.expected_result_json = br#"{"unexpectedField":"abc"}"#.to_vec();
            let (_, _, unknown_res_b64) = build_baseline_investigation_carrier_v2_base64(
                unknown_res_inputs,
                &WasmLimits::default(),
            )
            .expect("build unrecognized result carrier");
            let (_, unknown_res_resp) =
                invoke_native_replay_investigation(&unknown_res_b64, None, false);
            assert!(
                matches!(
                    unknown_res_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "unrecognized ExpectedResult schema must fail closed with MalformedCarrier, got {unknown_res_resp:?}"
            );

            // 5. Corrupt JSON in BaselineReceipt on a Branch carrier -> MalformedCarrier.
            let (corrupt_br_b64, _) = build_genuine_branch_carrier_b64(
                &fx.baseline_grouped_totals,
                Some(b"{corrupt-receipt".to_vec()),
                None,
            );
            let (_, corrupt_br_resp) =
                invoke_native_replay_investigation(&corrupt_br_b64, None, false);
            assert!(
                matches!(
                    corrupt_br_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "corrupt BaselineReceipt JSON must fail closed with MalformedCarrier, got {corrupt_br_resp:?}"
            );
        }

        /// Oracle: `WASM-F1` — tampering any of `DerivationReceipt`'s semantic fields
        /// (`lineage_refs`, `catalog_digest`, `row_count`, `authorized_scope`) while keeping
        /// the `derivation_digest` string unchanged must be detected as `Mismatch`.
        #[test]
        fn replay_investigation_detects_tampered_baseline_receipt_semantic_fields() {
            let fx = load_fixture();
            let base = compute_baseline_artifacts(&fx.baseline_grouped_totals);

            let tampered_cases: Vec<(&str, DerivationReceipt)> = vec![
                ("lineage_refs", {
                    let mut r = base.baseline_receipt.clone();
                    r.lineage_refs = vec!["parley:forged:run-a:99@deadbeef".to_owned()];
                    r
                }),
                ("catalog_digest", {
                    let mut r = base.baseline_receipt.clone();
                    r.catalog_digest = "0".repeat(64);
                    r
                }),
                ("row_count", {
                    let mut r = base.baseline_receipt.clone();
                    r.row_count = 999;
                    r
                }),
                ("authorized_scope", {
                    let mut r = base.baseline_receipt.clone();
                    r.authorized_scope = vec!["other_relation".to_owned()];
                    r
                }),
                ("numeric_profile_digest", {
                    let mut r = base.baseline_receipt.clone();
                    r.numeric_profile_digest = "1".repeat(64);
                    r
                }),
                ("version", {
                    let mut r = base.baseline_receipt.clone();
                    r.version = "ken.derivation-receipt/v99".to_owned();
                    r
                }),
            ];

            for (label, tampered_receipt) in tampered_cases {
                let bytes =
                    serde_json::to_vec(&tampered_receipt).expect("serialize tampered receipt");
                // Use withheld placeholder branch commitments so the assertion specifically
                // exercises BaselineReceipt semantic-field verification (unmasked by WASM-F2).
                let (branch_b64, _) = build_genuine_branch_carrier_b64(
                    &fx.baseline_grouped_totals,
                    Some(bytes),
                    Some((
                        br#"{"placeholder":"withheld"}"#.to_vec(),
                        br#"{"placeholder":"withheld"}"#.to_vec(),
                    )),
                );
                let (_, resp) = invoke_native_replay_investigation(&branch_b64, None, false);
                let WasmResponse::Ok { result, .. } = resp else {
                    panic!("expected Ok with Mismatch for tampered {label}, got {resp:?}");
                };
                let parsed: ReplayInvestigationResult =
                    serde_json::from_value(result).expect("decode result");
                assert_eq!(
                    parsed.replay_match,
                    ReplayMatchStatus::Mismatch,
                    "tampered BaselineReceipt field {label} with unchanged derivation_digest must return Mismatch"
                );
            }
        }

        /// Oracle: `WASM-F2` — `ReplayInvestigation` on a genuine `BundleKindV2::Branch` carrier
        /// (retracting `r1` 15 -> 10) evaluates ONLY observed baseline (`g1 = 15, g2 = 20`) and
        /// compares ONLY `BaselineReceipt` (never branch-scoped `ExpectedResult`/`ExpectedLineage`),
        /// returning `ReplayMatchStatus::Matched` when `BaselineReceipt` matches and `Mismatch`
        /// when `BaselineReceipt` is tampered.
        #[test]
        fn replay_investigation_on_branch_carrier_matches_observed_baseline_not_counterfactual_expected()
         {
            let fx = load_fixture();
            let (branch_b64, expected_baseline_digest) =
                build_genuine_branch_carrier_b64(&fx.baseline_grouped_totals, None, None);

            let (_, resp) = invoke_native_replay_investigation(&branch_b64, None, false);
            let WasmResponse::Ok { result, .. } = resp else {
                panic!("expected Ok response for genuine Branch carrier, got {resp:?}");
            };
            let parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode result");
            assert_eq!(parsed.bundle_kind, BundleKindV2::Branch);
            assert_eq!(parsed.scenario_status, "observed-baseline-from-branch");
            assert_eq!(parsed.result_digest, expected_baseline_digest);
            assert_eq!(
                parsed.replay_match,
                ReplayMatchStatus::Matched,
                "ReplayInvestigation on genuine Branch carrier must match BaselineReceipt and not compare branch-scoped ExpectedResult/ExpectedLineage against observed baseline"
            );

            let mut observed_totals = BTreeMap::new();
            for row in &parsed.rows {
                let g = row.fields["group"].as_str().expect("group text");
                let total = row.fields["total"]["value"].as_str().expect("exact int");
                observed_totals.insert(g.to_owned(), total.to_owned());
            }
            assert_eq!(
                observed_totals,
                fx.baseline_grouped_totals.expected_group_totals
            );

            // Tampered BaselineReceipt on the genuine counterfactual Branch carrier -> Mismatch.
            let mut tampered =
                compute_baseline_artifacts(&fx.baseline_grouped_totals).baseline_receipt;
            tampered.catalog_digest = "0".repeat(64);
            let (tampered_b64, _) = build_genuine_branch_carrier_b64(
                &fx.baseline_grouped_totals,
                Some(serde_json::to_vec(&tampered).expect("serialize tampered")),
                None,
            );
            let (_, tampered_resp) = invoke_native_replay_investigation(&tampered_b64, None, false);
            let WasmResponse::Ok { result, .. } = tampered_resp else {
                panic!(
                    "expected Ok with Mismatch for tampered branch BaselineReceipt, got {tampered_resp:?}"
                );
            };
            let tampered_parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode result");
            assert_eq!(tampered_parsed.replay_match, ReplayMatchStatus::Mismatch);
        }

        /// Oracle: `WASM-F3` — `resolve_investigation_cut_cancellable` must enforce
        /// `limits.scenario_budget.max_facts` during assertion parsing and `limits.max_rows`
        /// on resolved rows, failing immediately with `BudgetExhausted`.
        #[test]
        fn replay_investigation_enforces_max_scenario_facts_and_max_rows_budget() {
            let fx = load_fixture();
            let built = build_synthetic_baseline_carrier(
                &fx.baseline_grouped_totals.namespace,
                &fx.baseline_grouped_totals.relation,
                &fx.baseline_grouped_totals.files,
                NumericProfile::ExactV1,
                SemanticType::ExactInt,
                None,
            );

            // 1. maxScenarioFacts = 1 over the 2-fact fixture (r1, r2) -> BudgetExhausted.
            let (_, over_facts_resp) = invoke_native_replay_investigation(
                &built.carrier_b64,
                Some(WasmRequestBudgetOverrides {
                    max_scenario_facts: Some(1),
                    ..WasmRequestBudgetOverrides::default()
                }),
                false,
            );
            assert!(
                matches!(
                    over_facts_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::BudgetExhausted
                ),
                "maxScenarioFacts: 1 over 2-fact fixture must fail with BudgetExhausted, got {over_facts_resp:?}"
            );

            // 2. maxScenarioFacts = 2 over the 2-fact fixture (r1, r2) -> Ok + Matched.
            let (_, at_limit_resp) = invoke_native_replay_investigation(
                &built.carrier_b64,
                Some(WasmRequestBudgetOverrides {
                    max_scenario_facts: Some(2),
                    ..WasmRequestBudgetOverrides::default()
                }),
                false,
            );
            let WasmResponse::Ok { result, .. } = at_limit_resp else {
                panic!(
                    "maxScenarioFacts: 2 over 2-fact fixture must succeed, got {at_limit_resp:?}"
                );
            };
            let parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode result");
            assert_eq!(parsed.replay_match, ReplayMatchStatus::Matched);

            // 3. max_rows = 1 over 2 resolved rows -> BudgetExhausted.
            let tight_rows_limits = WasmLimits {
                max_rows: 1,
                ..WasmLimits::default()
            };
            let row_err = replay_investigation_from_carrier(
                &ReplayInvestigationRequest {
                    carrier_base64: built.carrier_b64,
                },
                &tight_rows_limits,
                &AtomicBool::new(false),
            )
            .expect_err("max_rows: 1 over 2 resolved rows must fail with BudgetExhausted");
            assert_eq!(row_err.code, WasmErrorCode::BudgetExhausted);
        }

        /// Oracle: `JB-1` parity — `ReplayInvestigation` must validate
        /// `BundleRoleV2::ResolutionProfile` against `PARLEY_RESOLVER_VERSION`
        /// and fail closed with `MalformedCarrier` on an unsupported resolver version.
        #[test]
        fn replay_investigation_rejects_unsupported_resolver_version() {
            let fx = load_fixture();
            let mut computed = compute_baseline_artifacts(&fx.baseline_grouped_totals);
            computed.inputs_base.resolution_profile_json =
                serde_json::to_vec(&CarrierResolutionProfileDoc {
                    resolver_version: "ken.resolver/v999".to_owned(),
                })
                .expect("serialize unsupported resolver profile");
            let (_, _, bad_b64) = build_baseline_investigation_carrier_v2_base64(
                computed.inputs_base,
                &WasmLimits::default(),
            )
            .expect("build carrier with unsupported resolverVersion");

            let (_, resp) = invoke_native_replay_investigation(&bad_b64, None, false);
            assert!(
                matches!(
                    resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                            && error.message.contains("unsupported resolver version")
                ),
                "unsupported resolverVersion in ResolutionProfile must fail with MalformedCarrier, got {resp:?}"
            );
        }

        /// Oracle: `F-1` — a baseline carrier with empty `ExpectedResult` (`{}`) and matching
        /// `ExpectedLineage` (either canonical `ken.branch-lineage/v1` or lightweight
        /// `lineageRefs`) compares zero result values/digests and must report
        /// `ReplayMatchStatus::NotProvided`, never `Matched`.
        #[test]
        fn replay_investigation_returns_not_provided_for_lineage_only_baseline_carrier() {
            let fx = load_fixture();
            let base = compute_baseline_artifacts(&fx.baseline_grouped_totals);
            let valid_lineage =
                BranchLineageRecord::from_rows(&base.output_rows).expect("valid branch lineage");
            let valid_lineage_json = serde_json::to_vec(&valid_lineage).expect("serialize lineage");

            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                b"{}".to_vec(),
                valid_lineage_json,
                ReplayMatchStatus::NotProvided,
                "ExpectedResult={} + matching ken.branch-lineage/v1 must return NotProvided",
            );

            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                b"{}".to_vec(),
                serde_json::to_vec(&json!({
                    "lineageRefs": fx.baseline_grouped_totals.expected_lineage_refs,
                }))
                .expect("serialize lineageRefs"),
                ReplayMatchStatus::NotProvided,
                "ExpectedResult={} + matching lineageRefs must return NotProvided",
            );
        }

        /// Oracle: `F-1` — a baseline carrier with empty `ExpectedResult` (`{}`) and forged
        /// `ExpectedLineage` must still detect the lineage forgery and report
        /// `ReplayMatchStatus::Mismatch`.
        #[test]
        fn replay_investigation_returns_mismatch_for_forged_lineage_when_expected_result_empty() {
            let fx = load_fixture();
            let base = compute_baseline_artifacts(&fx.baseline_grouped_totals);
            let valid_lineage =
                BranchLineageRecord::from_rows(&base.output_rows).expect("valid branch lineage");
            let forged_lineage = BranchLineageRecord {
                version: valid_lineage.version.clone(),
                row_count: valid_lineage.row_count,
                rows: vec![
                    BranchLineageRowRecord {
                        ordinal: 0,
                        evidence_refs: vec![
                            "parley:forged:run-x:99@0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
                        ],
                    },
                    valid_lineage.rows[1].clone(),
                ],
            };

            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                b"{}".to_vec(),
                serde_json::to_vec(&forged_lineage).expect("serialize forged lineage"),
                ReplayMatchStatus::Mismatch,
                "ExpectedResult={} + forged ken.branch-lineage/v1 must return Mismatch",
            );

            assert_baseline_commitment_match(
                &fx.baseline_grouped_totals,
                b"{}".to_vec(),
                serde_json::to_vec(&json!({
                    "lineageRefs": [
                        "parley:forged:run-x:99@0000000000000000000000000000000000000000000000000000000000000000"
                    ],
                }))
                .expect("serialize forged lineageRefs"),
                ReplayMatchStatus::Mismatch,
                "ExpectedResult={} + forged lineageRefs must return Mismatch",
            );
        }

        fn build_binary64_1e16_inputs() -> (BaselineCarrierInputs, Vec<u8>) {
            let namespace = "pr147-f2-binary64-1e16";
            let relation = "items";
            let files = vec![FixtureFile {
                logical_name: "history/b64_1e16.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"fact_id":"f1","run":"run-1e16","seq":1,"kind":"assert","observed_at":1000,"effective_at":1000,"payload":{"group":"g1","value":5000000000000000}}"#.to_owned(),
                    r#"{"fact_id":"f2","run":"run-1e16","seq":2,"kind":"assert","observed_at":2000,"effective_at":2000,"payload":{"group":"g1","value":5000000000000000}}"#.to_owned(),
                ],
            }];
            let (fs, capture_inputs, cut_files) = mount_synthetic_cut_files(&files);
            let cut_manifest =
                capture_manifest(&fs, namespace, &capture_inputs).expect("capture manifest");
            let resolved =
                resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve 1e16 cut");
            let ir = build_grouped_sum_ir(
                relation,
                NumericProfile::Binary64FiniteV1.id(),
                SemanticType::Binary64Finite,
            );
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
            let catalog_pair = build_canonical_catalog_pair(relation, SemanticType::Binary64Finite);
            let ctx = ExecContext::with_scopes([relation.to_owned()]);
            let mut tracker = ExactTracker::new(ExactBudget::default());
            let silver_rows = decode_silver_rows(
                &resolved.rows,
                &catalog_pair.branch_schema,
                &mut tracker,
                &ctx,
            )
            .expect("decode 1e16 silver rows");
            let plan = AdmittedPlan {
                query_ir_digest: ir_digest,
                cut_digest: resolved.cut_id.clone(),
                catalog_digest: catalog_pair.base_digest,
                obligations: Vec::new(),
            };
            let provider = BranchCutProvider::for_baseline(&resolved.cut_id, relation, silver_rows);
            let output_rows =
                execute_with_budget(&plan, &ir, &provider, &ctx, ExactBudget::default())
                    .expect("execute 1e16 baseline");
            let digest = canonical_result_digest_hex(&output_rows).expect("1e16 result digest");
            let wire_rows = encode_rows_to_wire(&output_rows).expect("encode 1e16 wire rows");
            let expected_result_val = json!({
                "version": "ken.expected-result/v1",
                "resultDigest": digest,
                "rowCount": wire_rows.len(),
                "rows": wire_rows,
            });
            let expected_result_jcs = canonicalize_value_jcs(&expected_result_val)
                .expect("canonicalize 1e16 expected result as RFC 8785 JCS");
            let expected_result_str =
                std::str::from_utf8(&expected_result_jcs).expect("UTF-8 JCS expected result");
            assert!(
                expected_result_str.contains(r#""total":10000000000000000"#),
                "RFC 8785 JCS must encode 1e16 as bare positional integer 10000000000000000, got: {expected_result_str}"
            );
            let valid_lineage =
                BranchLineageRecord::from_rows(&output_rows).expect("valid 1e16 lineage");
            let profile_digest =
                profile_digest_hex(NumericProfile::Binary64FiniteV1).expect("profile digest");
            let inputs = BaselineCarrierInputs {
                query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
                base_catalog_json: catalog_pair.base_json,
                evidence_catalog_json: catalog_pair.evidence_json,
                numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                    profile: NumericProfile::Binary64FiniteV1.id().to_owned(),
                    digest: Some(profile_digest),
                })
                .expect("numeric profile json"),
                execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                    profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                })
                .expect("exec profile json"),
                resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                    resolver_version: RESOLVER_VERSION.to_owned(),
                })
                .expect("res profile json"),
                coverage_manifest_json: serde_json::to_vec(&json!({
                    "format": "ken.coverage-manifest/v1",
                    "namespace": namespace,
                    "cutDigest": resolved.cut_id,
                    "segments": [],
                }))
                .expect("coverage manifest json"),
                cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                    .expect("cut manifest jcs")
                    .into_bytes(),
                cut_files,
                expected_result_json: expected_result_jcs.clone(),
                expected_lineage_json: serde_json::to_vec(&valid_lineage)
                    .expect("serialize 1e16 lineage"),
            };
            (inputs, expected_result_jcs)
        }

        /// Oracle: `F-2` / `T09` `CR-8` parity — under `Binary64FiniteV1`, summing
        /// `5000000000000000 + 5000000000000000 = 1e16` serializes via RFC 8785 JCS as bare
        /// positional `10000000000000000`, which `ReplayInvestigation` must accept and match.
        #[test]
        fn replay_investigation_binary64_accepts_canonical_jcs_expected_result_above_2_to_53() {
            let (inputs, _) = build_binary64_1e16_inputs();
            let (_, _, b64) =
                build_baseline_investigation_carrier_v2_base64(inputs, &WasmLimits::default())
                    .expect("build binary64 1e16 carrier");
            let (_, resp) = invoke_native_replay_investigation(&b64, None, false);
            let WasmResponse::Ok { result, .. } = resp else {
                panic!(
                    "expected Ok + Matched for canonical Binary64FiniteV1 1e16 expectedResult, got {resp:?}"
                );
            };
            let parsed: ReplayInvestigationResult =
                serde_json::from_value(result).expect("decode result");
            assert_eq!(parsed.numeric_profile_id, KEN_BINARY64_PROFILE_ID);
            assert_eq!(parsed.replay_match, ReplayMatchStatus::Matched);
            assert_eq!(parsed.rows.len(), 1);
            assert_eq!(
                parsed.rows[0].fields["total"].as_f64().map(f64::to_bits),
                Some(1e16_f64.to_bits())
            );
        }

        /// Oracle: `F-2` — lossy positional integers (`10000000000000001`, `9007199254740993`),
        /// unsafe metadata integers (`rowCount`), and untagged unsafe integers under `ExactV1`
        /// must still fail closed with `MalformedCarrier`.
        #[test]
        fn replay_investigation_binary64_rejects_lossy_and_metadata_unsafe_integers_in_expected_result()
         {
            // 1. Lossy integer 10000000000000001 under Binary64FiniteV1 -> MalformedCarrier.
            let (mut lossy_inputs, valid_jcs) = build_binary64_1e16_inputs();
            let valid_str = std::str::from_utf8(&valid_jcs).expect("UTF-8");
            lossy_inputs.expected_result_json = valid_str
                .replacen(
                    r#""total":10000000000000000"#,
                    r#""total":10000000000000001"#,
                    1,
                )
                .into_bytes();
            let (_, _, lossy_b64) = build_baseline_investigation_carrier_v2_base64(
                lossy_inputs,
                &WasmLimits::default(),
            )
            .expect("build lossy carrier");
            let (_, lossy_resp) = invoke_native_replay_investigation(&lossy_b64, None, false);
            assert!(
                matches!(
                    lossy_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "lossy integer 10000000000000001 must fail closed with MalformedCarrier, got {lossy_resp:?}"
            );

            // 2. Lossy integer 9007199254740993 (2^53 + 1) under Binary64FiniteV1 -> MalformedCarrier.
            let (mut pow53_plus_one_inputs, _) = build_binary64_1e16_inputs();
            pow53_plus_one_inputs.expected_result_json = valid_str
                .replacen(
                    r#""total":10000000000000000"#,
                    r#""total":9007199254740993"#,
                    1,
                )
                .into_bytes();
            let (_, _, pow53_plus_one_b64) = build_baseline_investigation_carrier_v2_base64(
                pow53_plus_one_inputs,
                &WasmLimits::default(),
            )
            .expect("build 2^53+1 lossy carrier");
            let (_, pow53_plus_one_resp) =
                invoke_native_replay_investigation(&pow53_plus_one_b64, None, false);
            assert!(
                matches!(
                    pow53_plus_one_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "lossy integer 9007199254740993 must fail closed with MalformedCarrier, got {pow53_plus_one_resp:?}"
            );

            // 3. Unsafe metadata integer in rowCount under Binary64FiniteV1 -> MalformedCarrier.
            let (mut meta_inputs, _) = build_binary64_1e16_inputs();
            meta_inputs.expected_result_json = valid_str
                .replacen(r#""rowCount":1"#, r#""rowCount":10000000000000000"#, 1)
                .into_bytes();
            let (_, _, meta_b64) =
                build_baseline_investigation_carrier_v2_base64(meta_inputs, &WasmLimits::default())
                    .expect("build unsafe rowCount carrier");
            let (_, meta_resp) = invoke_native_replay_investigation(&meta_b64, None, false);
            assert!(
                matches!(
                    meta_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "unsafe metadata rowCount must fail closed with MalformedCarrier, got {meta_resp:?}"
            );

            // 4. Untagged unsafe integer 10000000000000000 under ExactV1 -> MalformedCarrier.
            let fx = load_fixture();
            let base = compute_baseline_artifacts(&fx.baseline_grouped_totals);
            let mut exact_inputs = base.inputs_base;
            exact_inputs.expected_result_json = format!(
                r#"{{"version":"ken.expected-result/v1","resultDigest":"{}","rowCount":1,"rows":[{{"fields":{{"group":"g1","total":10000000000000000}},"evidenceRefs":[]}}]}}"#,
                base.expected_result_digest
            )
            .into_bytes();
            let (_, _, exact_b64) = build_baseline_investigation_carrier_v2_base64(
                exact_inputs,
                &WasmLimits::default(),
            )
            .expect("build exact unsafe integer carrier");
            let (_, exact_resp) = invoke_native_replay_investigation(&exact_b64, None, false);
            assert!(
                matches!(
                    exact_resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::MalformedCarrier
                ),
                "ExactV1 must reject untagged unsafe integer 10000000000000000 with MalformedCarrier, got {exact_resp:?}"
            );
        }

        /// Oracle: `CR-2` — `ReplayInvestigation` must run semantic admission (`admit_query`)
        /// against the verified relation catalog and reject `SUM` over a `NON_ADDITIVE` field
        /// with `WasmErrorCode::AdmissionRefused` (`E042`).
        #[test]
        fn replay_investigation_rejects_non_additive_sum_with_admission_refused() {
            let fx = load_fixture();
            let mut computed = compute_baseline_artifacts(&fx.baseline_grouped_totals);
            let mut base_catalog: JsonValue =
                serde_json::from_slice(&computed.inputs_base.base_catalog_json)
                    .expect("parse base catalog");
            base_catalog["relations"][0]["fields"][1]["semanticType"]["law"] =
                JsonValue::String("NON_ADDITIVE".to_owned());
            base_catalog["relations"][0]["fields"][1]["semanticType"]["additiveAcross"] = json!([]);
            let new_base_digest = domain_digest_hex("wesley-data-catalog/v2", &base_catalog)
                .expect("recompute non-additive base catalog digest");
            let mut ev_catalog: JsonValue =
                serde_json::from_slice(&computed.inputs_base.evidence_catalog_json)
                    .expect("parse evidence catalog");
            ev_catalog["baseCatalogDigest"] = JsonValue::String(new_base_digest);

            computed.inputs_base.base_catalog_json =
                serde_json::to_vec(&base_catalog).expect("serialize non-additive base catalog");
            computed.inputs_base.evidence_catalog_json =
                serde_json::to_vec(&ev_catalog).expect("serialize re-bound evidence catalog");

            let (_, _, bad_b64) = build_baseline_investigation_carrier_v2_base64(
                computed.inputs_base,
                &WasmLimits::default(),
            )
            .expect("build carrier with NON_ADDITIVE field");

            let (_, resp) = invoke_native_replay_investigation(&bad_b64, None, false);
            assert!(
                matches!(
                    resp,
                    WasmResponse::Error { ref error, .. }
                        if error.code == WasmErrorCode::AdmissionRefused
                            && error.message.contains("E042")
                ),
                "SUM over NON_ADDITIVE field must fail with AdmissionRefused (E042), got {resp:?}"
            );
        }
    }
}
