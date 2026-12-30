//! Acceptance contract tests for `T10` — Show operation-specific coverage in the
//! offline reader (`RFC 13 §1 & §5`, `PR01`, `EF07`, `ADR 0001`, `ADR 0004`,
//! `flyingrobots/ken#102`).
//!
//! Structured into `ken_t10_contract::golden` and `ken_t10_contract::boundary` so:
//! - `cargo test -p ken-wasm --test ken_t10_contract`
//! - `cargo test -p ken-wasm --test ken_t10_contract ken_t10_contract::golden`
//! - `cargo test -p ken-wasm --test ken_t10_contract ken_t10_contract::boundary`
//!
//! Verifies:
//! - **Golden (`ken_t10_contract::golden`)**: On complete history a keyboard-only user
//!   can filter away `g1` (`Filter result rows` -> `g1` absent, `g2 = 20`) or retract
//!   its correction `(r1, run-a, 2)` (`Retract source assertion` -> restores `g1 = 10`,
//!   exact delta `-5`), and `Reset` restores `g1 = 15`. Each request derives a fresh
//!   operation footprint digest, updates visible + ARIA-announced state in lockstep,
//!   labels counterfactual outputs visibly hypothetical, and preserves baseline carrier bytes.
//! - **Boundary (`ken_t10_contract::boundary`)**: On winners-only bundles the resolved
//!   total (`g1 = 15`, `g2 = 20`) remains available, source retraction requests history
//!   (`RequiresEvidence`, zero rows/totals, no fallback to filtering) without exposing
//!   any restricted ID, a new unsupported question returns no total, previous green
//!   status is cleared on every operation change, and rapid request switching never lets
//!   a stale worker response replace the active decision.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t10_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use ken_bundle::{
        BundleLimitsV2, HTML_OFFLINE_READER_SHELL_VERSION, HtmlCarrierLimits, HtmlCarrierProfile,
        OfflineReaderLimits, OfflineReaderShellSpec, decode_carrier_v2,
        extract_carrier_bytes_from_html, write_offline_html_reader_v2_to_path,
    };
    use ken_canon::domain_digest_hex;
    use ken_compiler::evidence::{
        AuthorityKind, CanonicalValue, CompletenessKind, ContentRef, CoverageClaim,
        DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, FieldKeySet, PopulationDomain,
        SegmentDescriptor, TypedFieldRef, witness_digest_hex,
    };
    use ken_compiler::operations::{
        NativeAssertionRef, SourceHistoryInventory, SourceHistoryRole, SourceRoleCoverageState,
        SourceRoleEntry,
    };
    use ken_compiler::trust::OfflineTrustVerifier;
    use ken_compiler::{
        AdmittedPlan, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
        GroupKey, Layer, Measure, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationRef,
        SemanticType, SortDirection, SortKey, query_ir_digest_hex,
    };
    use ken_exec::{
        BranchCutProvider, BranchRelationSchema, ExecContext, ExecutionMetadata,
        RESULT_FILTER_OPERATION_LABEL, canonical_result_digest_hex, decode_silver_rows,
        emit_derivation_receipt, execute_with_budget,
    };
    use ken_history::{
        CaptureInput, CutFileSource, DEFAULT_VERIFIER_PROFILE_ID, PARLEY_ADAPTER_ISSUER_ID,
        RETRACT_SOURCE_ASSERTION_LABEL, ReconstructionAuthority, ReconstructionRequest,
        SegmentSpec, SubjectBinding, build_source_history_inventory_from_cut, capture_manifest,
        parse_authoritative_inventory_json, pin_authoritative_inventory_from_manifest,
        reconstruct_segment_coverage, resolve_verified_cut, serialize_authoritative_inventory_jcs,
        serialize_manifest_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile,
        profile_digest_hex,
    };
    use ken_wasm::{
        BaselineCarrierInputs, CARRIER_CLAIMS_PATH, CARRIER_CUT_INVENTORY_PATH,
        CARRIER_SOURCE_HISTORY_PATH, CarrierExecutionProfileDoc, CarrierNumericProfileDoc,
        CarrierResolutionProfileDoc, EvaluateReaderOperationRequest, EvaluateReaderOperationResult,
        ReaderActionRequest, ReaderCoverageStatus, ReaderRetractionTarget, ReplayMatchStatus,
        WASM_REQUEST_VERSION, WASM_RESPONSE_VERSION, WasmClaimVerificationInput, WasmLimits,
        WasmOperation, WasmRequest, WasmResponse, WasmWitnessProof,
        build_baseline_investigation_carrier_v2_with_pinned_inputs_base64, execute_request_bytes,
        verify_zero_host_imports,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};

    const PR01_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr01_offline_reader_coverage.json");
    const RESOLVER_VERSION: &str = "ken.resolver/v1";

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
    struct FixtureTarget {
        fact_id: String,
        run: String,
        seq: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CompleteHistoryFixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        files: Vec<FixtureFile>,
        expected_baseline_totals: BTreeMap<String, String>,
        expected_filtered_g1_totals: BTreeMap<String, String>,
        retract_correction_target: FixtureTarget,
        retract_predecessor_target: FixtureTarget,
        expected_retracted_correction_totals: BTreeMap<String, String>,
        expected_retracted_correction_delta_g1: String,
        expected_retracted_both_totals: BTreeMap<String, String>,
        supported_question_sql: String,
        expected_supported_question_totals: BTreeMap<String, String>,
        unsupported_question_sqls: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WinnersOnlyFixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        files: Vec<FixtureFile>,
        expected_baseline_totals: BTreeMap<String, String>,
        expected_filtered_g1_totals: BTreeMap<String, String>,
        restricted_canary_ids: Vec<String>,
        unsupported_question_sqls: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr01OfflineReaderFixture {
        complete_history_pr01: CompleteHistoryFixture,
        winners_only_pr01: WinnersOnlyFixture,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserStepSnapshot {
        step: String,
        status: String,
        badge_text: String,
        badge_is_green: bool,
        operation_kind: Option<String>,
        operation_label: Option<String>,
        is_counterfactual: bool,
        hypothetical_banner_visible: bool,
        hypothetical_banner_text: String,
        document_title: String,
        live_announcement: String,
        visible_detail: String,
        request_footprint_digest: Option<String>,
        evidence_coverage_status: Option<String>,
        evidence_coverage_summary: String,
        cov_baseline_text: String,
        cov_filter_text: String,
        cov_retract_text: String,
        rows: Vec<JsonValue>,
        table_cells: Vec<String>,
        delta_texts: Vec<String>,
        page_text: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserInteractionReport {
        mode: String,
        steps: Vec<BrowserStepSnapshot>,
        keyboard_transcript: Vec<JsonValue>,
        external_network_requests: Vec<JsonValue>,
        csp_violations: Vec<JsonValue>,
        console_errors: Vec<String>,
        stale_responses_dropped: Option<u64>,
        final_step: Option<BrowserStepSnapshot>,
    }

    fn load_fixture() -> Pr01OfflineReaderFixture {
        serde_json::from_str(PR01_FIXTURE_JSON).expect("parse pr01_offline_reader_coverage.json")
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
            "ken-t10-contract-{}-{label}-{seq}",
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
                for c in [
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Chromium.app/Contents/MacOS/Chromium",
                    "/usr/bin/google-chrome",
                    "/usr/bin/chromium",
                    "/usr/bin/chromium-browser",
                ] {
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

    fn has_wasm_std(rustc_bin: &Path) -> bool {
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
    }

    fn find_wasm_toolchain_bin() -> Option<PathBuf> {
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

    fn allow_prebuilt_wasm() -> bool {
        matches!(
            std::env::var("KEN_ALLOW_PREBUILT_WASM").as_deref(),
            Ok("1" | "true" | "TRUE")
        )
    }

    fn explicit_prebuilt_wasm_path() -> Option<PathBuf> {
        std::env::var("KEN_PREBUILT_WASM_PATH")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    #[derive(Debug, PartialEq, Eq)]
    enum MissingWasmTargetResolution {
        UsePrebuilt(PathBuf),
        Skip,
        Fail(String),
    }

    /// Resolves what to do when `wasm32-unknown-unknown` is absent so tests NEVER
    /// silently validate against a stale prebuilt `.wasm` artifact (`CR-14`).
    fn resolve_missing_wasm_target(
        require_runtime: bool,
        allow_prebuilt: bool,
        explicit_prebuilt: Option<&Path>,
        default_prebuilt: &Path,
        path_exists: impl Fn(&Path) -> bool,
    ) -> MissingWasmTargetResolution {
        if let Some(explicit) = explicit_prebuilt {
            return if path_exists(explicit) {
                MissingWasmTargetResolution::UsePrebuilt(explicit.to_path_buf())
            } else {
                MissingWasmTargetResolution::Fail(format!(
                    "KEN_PREBUILT_WASM_PATH={} was set, but no .wasm artifact exists at that path",
                    explicit.display()
                ))
            };
        }
        if allow_prebuilt {
            return if path_exists(default_prebuilt) {
                MissingWasmTargetResolution::UsePrebuilt(default_prebuilt.to_path_buf())
            } else {
                MissingWasmTargetResolution::Fail(format!(
                    "KEN_ALLOW_PREBUILT_WASM=1 was set, but no prebuilt .wasm artifact exists at {}",
                    default_prebuilt.display()
                ))
            };
        }
        if require_runtime {
            MissingWasmTargetResolution::Fail(
                "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but optional wasm32-unknown-unknown target is not installed (refusing to silently use a stale prebuilt .wasm; set KEN_ALLOW_PREBUILT_WASM=1 or KEN_PREBUILT_WASM_PATH to opt in explicitly)".to_owned(),
            )
        } else {
            MissingWasmTargetResolution::Skip
        }
    }

    fn ensure_compiled_wasm() -> Option<&'static PathBuf> {
        COMPILED_WASM
            .get_or_init(|| {
                let root = repo_root();
                let default_prebuilt =
                    root.join("target/wasm32-unknown-unknown/release/ken_wasm.wasm");

                if !node_available() {
                    assert!(
                        !require_browser_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but `node` is unavailable"
                    );
                    return None;
                }

                let toolchain_bin = find_wasm_toolchain_bin();
                let current_has_wasm = has_wasm_std(Path::new("rustc"));

                if toolchain_bin.is_none() && !current_has_wasm {
                    let explicit_prebuilt = explicit_prebuilt_wasm_path();
                    return match resolve_missing_wasm_target(
                        require_browser_runtime(),
                        allow_prebuilt_wasm(),
                        explicit_prebuilt.as_deref(),
                        &default_prebuilt,
                        Path::is_file,
                    ) {
                        MissingWasmTargetResolution::UsePrebuilt(path) => Some(path),
                        MissingWasmTargetResolution::Skip => None,
                        MissingWasmTargetResolution::Fail(msg) => panic!("{msg}"),
                    };
                }

                let wasm_target_dir = root.join("target/t10-wasm-contract");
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
                "KEN_REQUIRE_BROWSER_RUNTIME=1 set but no Chrome/Chromium binary found"
            );
            return None;
        }
        Some((wasm.clone(), chrome.expect("checked").clone()))
    }

    fn run_headless_node_wasm(wasm_path: &Path, req_bytes: &[u8]) -> Vec<u8> {
        let script = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut child = Command::new("node")
            .arg(&script)
            .arg(wasm_path)
            .arg("exec")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn headless-runner.mjs");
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

    fn run_browser_interaction(
        mode: &str,
        html_path: &Path,
        chrome_bin: &Path,
    ) -> BrowserInteractionReport {
        let script = repo_root().join("tools/wasm/offline-reader-interaction.mjs");
        let output = Command::new("node")
            .arg(&script)
            .arg(mode)
            .arg(html_path)
            .env("KEN_CHROME_BIN", chrome_bin)
            .output()
            .expect("spawn offline-reader-interaction.mjs");
        assert!(
            output.status.success(),
            "offline-reader-interaction.mjs {mode} failed (exit {:?}):\nstdout: {}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "failed to decode BrowserInteractionReport for {mode}: {e}\nstdout: {}",
                String::from_utf8_lossy(&output.stdout)
            )
        })
    }

    fn build_grouped_sum_ir(relation: &str) -> QueryIr {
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
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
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
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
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

    struct BuiltPr01Carrier {
        artifact_digest: String,
        carrier_bytes: Vec<u8>,
        carrier_b64: String,
        bundle: ken_bundle::PortableBundleV2,
    }

    fn build_pr01_catalog(
        relation: &str,
    ) -> (Vec<u8>, Vec<u8>, String, String, BranchRelationSchema) {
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
                            "physicalType": "Int64",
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
        let evidence_digest = domain_digest_hex("ken.evidence-catalog/v1", &evidence_catalog_val)
            .expect("evidence catalog digest");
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
                    semantic_type: SemanticType::ExactInt,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ],
        };
        (
            serde_json::to_vec(&base_catalog_val).expect("base catalog json"),
            serde_json::to_vec(&evidence_catalog_val).expect("evidence catalog json"),
            base_digest,
            evidence_digest,
            branch_schema,
        )
    }

    fn mount_pr01_cut(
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

    fn build_winners_only_redacted_history(
        relation: &str,
        cut_id: &str,
        restricted_canaries: &[String],
    ) -> SourceHistoryInventory {
        let canary_fact = restricted_canaries
            .first()
            .cloned()
            .unwrap_or_else(|| "restricted-fact-secret-777".to_owned());
        let canary_run = restricted_canaries
            .get(1)
            .cloned()
            .unwrap_or_else(|| "restricted-run-internal-99".to_owned());
        SourceHistoryInventory {
            relation: relation.to_owned(),
            cut_digest: cut_id.to_owned(),
            entries: vec![
                SourceRoleEntry {
                    fact_id: "r1".to_owned(),
                    role: SourceHistoryRole::Winning,
                    state: SourceRoleCoverageState::Complete,
                    assertion_ids: vec![NativeAssertionRef {
                        run: "run-a".to_owned(),
                        seq: 2,
                    }],
                },
                SourceRoleEntry {
                    fact_id: "r1".to_owned(),
                    role: SourceHistoryRole::Excluded,
                    state: SourceRoleCoverageState::Missing,
                    assertion_ids: Vec::new(),
                },
                SourceRoleEntry {
                    fact_id: canary_fact,
                    role: SourceHistoryRole::Considered,
                    state: SourceRoleCoverageState::Redacted,
                    assertion_ids: vec![NativeAssertionRef {
                        run: canary_run,
                        seq: 1,
                    }],
                },
            ],
        }
    }

    struct Pr01CoverageArgs<'a> {
        namespace: &'a str,
        relation: &'a str,
        branch_schema: &'a BranchRelationSchema,
        base_catalog_digest: &'a str,
        evidence_catalog_digest: &'a str,
        numeric_profile_id: &'a str,
        numeric_profile_digest: &'a str,
        cut_manifest: &'a ken_history::CutManifest,
        fs: &'a MemoryFilesystem,
        cut_id: &'a str,
        expected_result_digest: &'a str,
        complete_history: bool,
        restricted_canaries: &'a [String],
    }

    fn reconstruct_pr01_silver_coverage(
        args: &Pr01CoverageArgs<'_>,
        inventory: &ken_history::AuthoritativeInventory,
        silver_segment_id: &str,
        domain: PopulationDomain,
    ) -> ken_history::ReconstructedCoverage {
        reconstruct_segment_coverage(
            args.fs,
            "/cut",
            inventory,
            args.cut_manifest,
            &ReconstructionRequest {
                segment_spec: SegmentSpec {
                    segment_id: silver_segment_id.to_owned(),
                    witness_id: format!("wit-{}-silver", args.namespace),
                    layer: Layer::Silver,
                    relation: args.relation.to_owned(),
                    grain: vec!["group".to_owned()],
                    fields: args.branch_schema.fields.clone(),
                    domain,
                    temporal_axis: None,
                },
                subject_binding: SubjectBinding {
                    resolver_version: RESOLVER_VERSION.to_owned(),
                    catalog_digest: args.base_catalog_digest.to_owned(),
                    evidence_catalog_digest: Some(args.evidence_catalog_digest.to_owned()),
                    numeric_profile_id: args.numeric_profile_id.to_owned(),
                    numeric_profile_digest: args.numeric_profile_digest.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    authorization_scope: "offline-reader:local".to_owned(),
                },
                authority: ReconstructionAuthority {
                    issuer_id: PARLEY_ADAPTER_ISSUER_ID.to_owned(),
                    verifier_profile_id: DEFAULT_VERIFIER_PROFILE_ID.to_owned(),
                    trust_snapshot_digest: None,
                    valid_from: None,
                    valid_until: None,
                    check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                },
            },
        )
        .expect("reconstruct PR01 silver coverage witness")
    }

    fn build_complete_history_coverage(
        args: &Pr01CoverageArgs<'_>,
        silver_segment_id: String,
    ) -> (
        Vec<SegmentDescriptor>,
        Vec<CoverageClaim>,
        BTreeMap<String, Vec<u8>>,
    ) {
        let unrestricted_domain = PopulationDomain {
            unrestricted: true,
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
        };
        let inventory =
            pin_authoritative_inventory_from_manifest("ken.pr01-authority/v1", args.cut_manifest)
                .expect("pin authoritative inventory");
        let source_history = build_source_history_inventory_from_cut(
            args.fs,
            "/cut",
            &inventory,
            args.cut_manifest,
            args.relation,
        )
        .expect("build source history inventory");

        let recon = reconstruct_pr01_silver_coverage(
            args,
            &inventory,
            &silver_segment_id,
            unrestricted_domain.clone(),
        );
        let claim_id = format!("claim:{silver_segment_id}");
        let coverage_claims = vec![CoverageClaim {
            claim_id: claim_id.clone(),
            segment_id: silver_segment_id,
            witness_digest: Some(recon.witness_digest),
            establishment_kind: EstablishmentKind::Reconstructed,
        }];
        let claims_map = BTreeMap::from([(
            claim_id,
            WasmClaimVerificationInput {
                witness: recon.witness,
                proof: WasmWitnessProof::None,
            },
        )]);

        let segments = vec![
            recon.segment,
            SegmentDescriptor {
                segment_id: format!("seg-{}-bronze", args.namespace),
                layer: Layer::Bronze,
                relation: args.relation.to_owned(),
                grain: vec!["group".to_owned()],
                fields: args.branch_schema.fields.clone(),
                domain: unrestricted_domain,
                temporal_axis: None,
                completeness_kind: CompletenessKind::ResolutionHistory,
                content_ref: ContentRef::Local {
                    content_digest: args.cut_id.to_owned(),
                    byte_length: 128,
                },
            },
        ];

        let mut extra_pinned = BTreeMap::new();
        extra_pinned.insert(
            CARRIER_CUT_INVENTORY_PATH.to_owned(),
            serialize_authoritative_inventory_jcs(&inventory)
                .expect("serialize inventory")
                .into_bytes(),
        );
        extra_pinned.insert(
            CARRIER_SOURCE_HISTORY_PATH.to_owned(),
            serde_json::to_vec(&source_history).expect("serialize source history"),
        );
        extra_pinned.insert(
            CARRIER_CLAIMS_PATH.to_owned(),
            serde_json::to_vec(&claims_map).expect("serialize verified claims"),
        );
        (segments, coverage_claims, extra_pinned)
    }

    fn build_winners_only_coverage(
        args: &Pr01CoverageArgs<'_>,
        silver_segment_id: String,
    ) -> (
        Vec<SegmentDescriptor>,
        Vec<CoverageClaim>,
        BTreeMap<String, Vec<u8>>,
    ) {
        let silver_domain = PopulationDomain {
            unrestricted: false,
            equalities: Vec::new(),
            key_sets: vec![FieldKeySet {
                field_id: "group".to_owned(),
                values: vec![
                    CanonicalValue::String("g1".to_owned()),
                    CanonicalValue::String("g2".to_owned()),
                ],
            }],
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
        };
        let segments = vec![SegmentDescriptor {
            segment_id: silver_segment_id,
            layer: Layer::Silver,
            relation: args.relation.to_owned(),
            grain: vec!["group".to_owned()],
            fields: args.branch_schema.fields.clone(),
            domain: silver_domain,
            temporal_axis: None,
            completeness_kind: CompletenessKind::CompleteRange,
            content_ref: ContentRef::Local {
                content_digest: args.expected_result_digest.to_owned(),
                byte_length: 64,
            },
        }];
        let redacted = build_winners_only_redacted_history(
            args.relation,
            args.cut_id,
            args.restricted_canaries,
        );
        let mut extra_pinned = BTreeMap::new();
        extra_pinned.insert(
            CARRIER_SOURCE_HISTORY_PATH.to_owned(),
            serde_json::to_vec(&redacted).expect("serialize redacted history"),
        );
        (segments, Vec::new(), extra_pinned)
    }

    fn build_pr01_coverage_and_pinned(
        args: &Pr01CoverageArgs<'_>,
    ) -> (
        Vec<SegmentDescriptor>,
        Vec<CoverageClaim>,
        BTreeMap<String, Vec<u8>>,
    ) {
        let silver_segment_id = format!("seg-{}-silver", args.namespace);
        if args.complete_history {
            build_complete_history_coverage(args, silver_segment_id)
        } else {
            build_winners_only_coverage(args, silver_segment_id)
        }
    }

    fn execute_pr01_baseline(
        resolved: &ken_history::ResolvedCut,
        relation: &str,
        ir: &QueryIr,
        base_digest: &str,
        branch_schema: &BranchRelationSchema,
    ) -> (String, Vec<String>, String) {
        let ir_digest = query_ir_digest_hex(ir).expect("ir digest");
        let ctx = ExecContext::with_scopes([relation.to_owned()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows =
            decode_silver_rows(&resolved.rows, branch_schema, &mut tracker, &ctx).expect("decode");
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: resolved.cut_id.clone(),
            catalog_digest: base_digest.to_owned(),
            obligations: Vec::new(),
        };
        let provider = BranchCutProvider::for_baseline(&resolved.cut_id, relation, silver_rows);
        let output_rows = execute_with_budget(&plan, ir, &provider, &ctx, ExactBudget::default())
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
            ir,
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
        (
            expected_result_digest,
            expected_lineage_refs,
            baseline_receipt.derivation_digest,
        )
    }

    fn build_pr01_carrier_with_full_override<F>(
        namespace: &str,
        relation: &str,
        files: &[FixtureFile],
        complete_history: bool,
        restricted_canaries: &[String],
        override_all: F,
    ) -> BuiltPr01Carrier
    where
        F: FnOnce(
            &mut Vec<SegmentDescriptor>,
            &mut Vec<CoverageClaim>,
            &mut BTreeMap<String, Vec<u8>>,
        ),
    {
        let (fs, capture_inputs, cut_files) = mount_pr01_cut(files);
        let cut_manifest = capture_manifest(&fs, namespace, &capture_inputs).expect("capture");
        let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve cut");
        let ir = build_grouped_sum_ir(relation);
        let (base_json, evidence_json, base_digest, evidence_digest, branch_schema) =
            build_pr01_catalog(relation);
        let (expected_result_digest, expected_lineage_refs, derivation_digest) =
            execute_pr01_baseline(&resolved, relation, &ir, &base_digest, &branch_schema);
        let profile_digest =
            profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");

        let (mut segments, mut coverage_claims, mut extra_pinned) =
            build_pr01_coverage_and_pinned(&Pr01CoverageArgs {
                namespace,
                relation,
                branch_schema: &branch_schema,
                base_catalog_digest: &base_digest,
                evidence_catalog_digest: &evidence_digest,
                numeric_profile_id: EXACT_PROFILE_ID,
                numeric_profile_digest: &profile_digest,
                cut_manifest: &cut_manifest,
                fs: &fs,
                cut_id: &resolved.cut_id,
                expected_result_digest: &expected_result_digest,
                complete_history,
                restricted_canaries,
            });
        override_all(&mut segments, &mut coverage_claims, &mut extra_pinned);

        let coverage_manifest_val = if coverage_claims.is_empty() {
            json!({
                "format": "ken.coverage-manifest/v1",
                "namespace": namespace,
                "cutDigest": resolved.cut_id,
                "segments": segments,
            })
        } else {
            json!({
                "format": "ken.coverage-manifest/v1",
                "namespace": namespace,
                "cutDigest": resolved.cut_id,
                "segments": segments,
                "coverageClaims": coverage_claims,
            })
        };

        let inputs = BaselineCarrierInputs {
            query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
            base_catalog_json: base_json,
            evidence_catalog_json: evidence_json,
            numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                profile: EXACT_PROFILE_ID.to_owned(),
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
            coverage_manifest_json: serde_json::to_vec(&coverage_manifest_val)
                .expect("coverage manifest json"),
            cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                .expect("cut manifest jcs")
                .into_bytes(),
            cut_files,
            expected_result_json: serde_json::to_vec(&json!({
                "resultDigest": expected_result_digest,
                "derivationDigest": derivation_digest,
            }))
            .expect("expected result json"),
            expected_lineage_json: serde_json::to_vec(&json!({
                "lineageRefs": expected_lineage_refs,
            }))
            .expect("expected lineage json"),
        };

        let (artifact_digest, carrier_bytes, carrier_b64) =
            build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
                inputs,
                extra_pinned,
                &WasmLimits::default(),
            )
            .expect("build PR01 carrier");
        let bundle = decode_carrier_v2(&carrier_bytes, BundleLimitsV2::default())
            .expect("decode PR01 carrier");

        BuiltPr01Carrier {
            artifact_digest,
            carrier_bytes,
            carrier_b64,
            bundle,
        }
    }

    fn build_pr01_carrier_with_coverage_override<F>(
        namespace: &str,
        relation: &str,
        files: &[FixtureFile],
        complete_history: bool,
        restricted_canaries: &[String],
        override_coverage: F,
    ) -> BuiltPr01Carrier
    where
        F: FnOnce(&mut Vec<SegmentDescriptor>, &mut Vec<CoverageClaim>),
    {
        build_pr01_carrier_with_full_override(
            namespace,
            relation,
            files,
            complete_history,
            restricted_canaries,
            |segments, claims, _| override_coverage(segments, claims),
        )
    }

    fn build_pr01_carrier(
        namespace: &str,
        relation: &str,
        files: &[FixtureFile],
        complete_history: bool,
        restricted_canaries: &[String],
    ) -> BuiltPr01Carrier {
        build_pr01_carrier_with_coverage_override(
            namespace,
            relation,
            files,
            complete_history,
            restricted_canaries,
            |_, _| {},
        )
    }

    fn invoke_reader_op(
        carrier_b64: &str,
        action: ReaderActionRequest,
    ) -> (Vec<u8>, EvaluateReaderOperationResult) {
        let req = WasmRequest {
            version: WASM_REQUEST_VERSION.to_owned(),
            limits: None,
            operation: WasmOperation::EvaluateReaderOperation(Box::new(
                EvaluateReaderOperationRequest {
                    carrier_base64: carrier_b64.to_owned(),
                    request: action,
                },
            )),
        };
        let req_bytes = serde_json::to_vec(&req).expect("encode request");
        let resp_bytes = execute_request_bytes(&req_bytes, &AtomicBool::new(false));
        let parsed: WasmResponse = serde_json::from_slice(&resp_bytes).expect("parse WasmResponse");
        let WasmResponse::Ok { version, result } = parsed else {
            panic!("expected WasmResponse::Ok, got {parsed:?}");
        };
        assert_eq!(version, WASM_RESPONSE_VERSION);
        let op_res: EvaluateReaderOperationResult =
            serde_json::from_value(result).expect("decode EvaluateReaderOperationResult");
        (resp_bytes, op_res)
    }

    fn extract_group_totals(rows: &[ken_wasm::WireRowOutput]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for row in rows {
            let group = row.fields["group"].as_str().expect("group string");
            assert_eq!(
                row.fields["total"]["$type"].as_str(),
                Some("ken.int/v1"),
                "exact total must stay tagged ken.int/v1"
            );
            let total = row.fields["total"]["value"]
                .as_str()
                .expect("exact integer decimal text");
            out.insert(group.to_owned(), total.to_owned());
        }
        out
    }

    fn extract_browser_totals(rows: &[JsonValue]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for row in rows {
            let group = row["fields"]["group"].as_str().expect("group string");
            assert_eq!(row["fields"]["total"]["$type"].as_str(), Some("ken.int/v1"));
            let total = row["fields"]["total"]["value"]
                .as_str()
                .expect("exact integer text");
            out.insert(group.to_owned(), total.to_owned());
        }
        out
    }

    fn assert_announced_matches_visible(step: &BrowserStepSnapshot) {
        assert!(
            !step.live_announcement.trim().is_empty(),
            "step {:?} must publish a non-empty ARIA live announcement",
            step.step
        );
        assert!(
            step.live_announcement.contains(&step.badge_text)
                || step
                    .operation_label
                    .as_deref()
                    .is_some_and(|lbl| step.live_announcement.contains(lbl)),
            "step {:?}: ARIA live announcement {:?} must agree with visible badge {:?} / op {:?}",
            step.step,
            step.live_announcement,
            step.badge_text,
            step.operation_label
        );
    }

    mod golden {
        use super::*;

        fn assert_wasm_parity_for_filter_and_retract(
            carrier_b64: &str,
            fx: &CompleteHistoryFixture,
            filter_bytes: &[u8],
            retract_bytes: &[u8],
        ) {
            let Some(wasm_path) = ensure_compiled_wasm() else {
                return;
            };
            let wasm_bytes = fs::read(wasm_path).expect("read compiled wasm");
            verify_zero_host_imports(&wasm_bytes).expect("zero host imports");

            let filter_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::EvaluateReaderOperation(Box::new(
                    EvaluateReaderOperationRequest {
                        carrier_base64: carrier_b64.to_owned(),
                        request: ReaderActionRequest::FilterResultRows {
                            scenario_id: "filter-hide-g1".to_owned(),
                            exclude_field_equals: BTreeMap::from([(
                                "group".to_owned(),
                                "g1".to_owned(),
                            )]),
                            retract_evidence_refs: Vec::new(),
                        },
                    },
                )),
            };
            let wasm_filter =
                run_headless_node_wasm(wasm_path, &serde_json::to_vec(&filter_req).expect("req"));
            assert_eq!(wasm_filter, filter_bytes);

            let retract_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::EvaluateReaderOperation(Box::new(
                    EvaluateReaderOperationRequest {
                        carrier_base64: carrier_b64.to_owned(),
                        request: ReaderActionRequest::RetractSourceAssertion {
                            scenario_id: "retract-r1-correction".to_owned(),
                            targets: vec![ReaderRetractionTarget {
                                fact_id: fx.retract_correction_target.fact_id.clone(),
                                run: fx.retract_correction_target.run.clone(),
                                seq: fx.retract_correction_target.seq.clone(),
                            }],
                        },
                    },
                )),
            };
            let wasm_retract =
                run_headless_node_wasm(wasm_path, &serde_json::to_vec(&retract_req).expect("req"));
            assert_eq!(wasm_retract, retract_bytes);
        }

        fn assert_retract_both_and_questions(
            carrier_b64: &str,
            fx: &CompleteHistoryFixture,
            base_fp: &str,
            base_bytes: &[u8],
        ) {
            let (_, retracted_both) = invoke_reader_op(
                carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "retract-both-r1".to_owned(),
                    targets: vec![
                        ReaderRetractionTarget {
                            fact_id: fx.retract_predecessor_target.fact_id.clone(),
                            run: fx.retract_predecessor_target.run.clone(),
                            seq: fx.retract_predecessor_target.seq.clone(),
                        },
                        ReaderRetractionTarget {
                            fact_id: fx.retract_correction_target.fact_id.clone(),
                            run: fx.retract_correction_target.run.clone(),
                            seq: fx.retract_correction_target.seq.clone(),
                        },
                    ],
                },
            );
            assert_eq!(
                extract_group_totals(&retracted_both.rows),
                fx.expected_retracted_both_totals
            );

            let (_, asked) = invoke_reader_op(
                carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql.clone(),
                },
            );
            assert_eq!(
                asked.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_group_totals(&asked.rows),
                fx.expected_supported_question_totals
            );
            assert_ne!(
                asked.request_footprint_digest.as_deref(),
                Some(base_fp),
                "new SQL question must derive a fresh footprint digest"
            );

            for bad_sql in &fx.unsupported_question_sqls {
                let (_, bad_res) = invoke_reader_op(
                    carrier_b64,
                    ReaderActionRequest::AskQuestion {
                        sql: bad_sql.clone(),
                    },
                );
                assert_ne!(
                    bad_res.evidence_coverage_status,
                    ReaderCoverageStatus::Established
                );
                assert_eq!(bad_res.rows, Vec::new());
                assert!(bad_res.result_digest.is_none());
            }

            let (reset_bytes, reset) = invoke_reader_op(carrier_b64, ReaderActionRequest::Baseline);
            assert_eq!(reset_bytes, base_bytes);
            assert_eq!(
                extract_group_totals(&reset.rows),
                fx.expected_baseline_totals
            );
        }

        #[test]
        fn complete_history_separates_filter_from_source_retraction_and_reset_restores_15() {
            let fx = load_fixture().complete_history_pr01;
            let built = build_pr01_carrier(&fx.namespace, &fx.relation, &fx.files, true, &[]);

            let (base_bytes, baseline) =
                invoke_reader_op(&built.carrier_b64, ReaderActionRequest::Baseline);
            assert_eq!(
                baseline.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(baseline.replay_match, ReplayMatchStatus::Matched);
            assert!(!baseline.is_counterfactual);
            assert!(baseline.hypothetical_label.is_none());
            assert_eq!(
                extract_group_totals(&baseline.rows),
                fx.expected_baseline_totals
            );
            let base_fp = baseline
                .request_footprint_digest
                .as_deref()
                .expect("baseline request footprint digest");
            assert_eq!(base_fp.len(), 64);

            let mut exclude = BTreeMap::new();
            exclude.insert("group".to_owned(), "g1".to_owned());
            let (filter_bytes, filtered) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::FilterResultRows {
                    scenario_id: "filter-hide-g1".to_owned(),
                    exclude_field_equals: exclude,
                    retract_evidence_refs: Vec::new(),
                },
            );
            assert_eq!(filtered.operation_label, RESULT_FILTER_OPERATION_LABEL);
            assert!(filtered.is_counterfactual);
            assert!(filtered.hypothetical_label.is_some());
            assert_eq!(
                filtered.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_group_totals(&filtered.rows),
                fx.expected_filtered_g1_totals
            );
            assert!(filtered.rehearsal_receipt.is_some());
            let filter_fp = filtered
                .request_footprint_digest
                .as_deref()
                .expect("filter request footprint digest");
            assert_ne!(filter_fp, base_fp);

            let (retract_bytes, retracted) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "retract-r1-correction".to_owned(),
                    targets: vec![ReaderRetractionTarget {
                        fact_id: fx.retract_correction_target.fact_id.clone(),
                        run: fx.retract_correction_target.run.clone(),
                        seq: fx.retract_correction_target.seq.clone(),
                    }],
                },
            );
            assert_eq!(retracted.operation_label, RETRACT_SOURCE_ASSERTION_LABEL);
            assert!(retracted.is_counterfactual);
            assert!(retracted.hypothetical_label.is_some());
            assert_eq!(
                retracted.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_group_totals(&retracted.rows),
                fx.expected_retracted_correction_totals
            );
            assert!(retracted.scenario_digest.is_some());
            let g1_delta = retracted
                .delta_summary
                .iter()
                .find(|d| d.group == "g1")
                .expect("g1 delta entry");
            assert_eq!(g1_delta.baseline.as_deref(), Some("15"));
            assert_eq!(g1_delta.current.as_deref(), Some("10"));
            assert_eq!(
                g1_delta.delta.as_deref(),
                Some(fx.expected_retracted_correction_delta_g1.as_str())
            );
            let retract_fp = retracted
                .request_footprint_digest
                .as_deref()
                .expect("retract request footprint digest");
            assert_ne!(retract_fp, base_fp);
            assert_ne!(retract_fp, filter_fp);
            assert_ne!(retracted.result_digest, filtered.result_digest);

            assert_retract_both_and_questions(&built.carrier_b64, &fx, base_fp, &base_bytes);
            assert_wasm_parity_for_filter_and_retract(
                &built.carrier_b64,
                &fx,
                &filter_bytes,
                &retract_bytes,
            );
        }

        fn assert_golden_retract_and_reset_steps(
            s_base: &BrowserStepSnapshot,
            s_filter: &BrowserStepSnapshot,
            s_retract: &BrowserStepSnapshot,
            s_reset: &BrowserStepSnapshot,
            fx: &CompleteHistoryFixture,
        ) {
            assert_eq!(
                s_retract.operation_kind.as_deref(),
                Some("retractSourceAssertion")
            );
            assert_eq!(
                s_retract.operation_label.as_deref(),
                Some(RETRACT_SOURCE_ASSERTION_LABEL)
            );
            assert!(s_retract.is_counterfactual);
            assert!(s_retract.hypothetical_banner_visible);
            assert!(s_retract.document_title.contains("HYPOTHETICAL"));
            assert_eq!(
                extract_browser_totals(&s_retract.rows),
                fx.expected_retracted_correction_totals
            );
            assert!(s_retract.table_cells.contains(&"10".to_owned()));
            assert!(
                s_retract
                    .delta_texts
                    .iter()
                    .any(|t| t.contains("-5") && t.contains("g1")),
                "expected exact -5 delta for g1, got {:?}",
                s_retract.delta_texts
            );
            assert_ne!(
                s_retract.request_footprint_digest,
                s_base.request_footprint_digest
            );
            assert_ne!(
                s_retract.request_footprint_digest,
                s_filter.request_footprint_digest
            );
            assert_announced_matches_visible(s_retract);

            assert_eq!(s_reset.status, "verified");
            assert!(s_reset.badge_is_green);
            assert!(!s_reset.is_counterfactual);
            assert!(!s_reset.hypothetical_banner_visible);
            assert!(!s_reset.document_title.contains("HYPOTHETICAL"));
            assert_eq!(
                extract_browser_totals(&s_reset.rows),
                fx.expected_baseline_totals
            );
            assert!(s_reset.table_cells.contains(&"15".to_owned()));
            assert_announced_matches_visible(s_reset);
        }

        fn assert_golden_keyboard_steps(
            report: &BrowserInteractionReport,
            fx: &CompleteHistoryFixture,
        ) {
            let find_step = |name: &str| -> &BrowserStepSnapshot {
                report
                    .steps
                    .iter()
                    .find(|s| s.step == name)
                    .unwrap_or_else(|| panic!("missing browser step {name:?}"))
            };

            let s_base = find_step("baseline");
            assert_eq!(s_base.status, "verified");
            assert!(s_base.badge_is_green);
            assert!(!s_base.is_counterfactual);
            assert!(!s_base.hypothetical_banner_visible);
            assert_eq!(
                s_base.evidence_coverage_status.as_deref(),
                Some("established")
            );
            assert_ne!(s_base.evidence_coverage_summary, "");
            assert_ne!(s_base.visible_detail, "");
            assert!(
                s_base
                    .cov_baseline_text
                    .contains("Published baseline query")
            );
            assert!(
                s_base
                    .cov_filter_text
                    .contains(RESULT_FILTER_OPERATION_LABEL)
            );
            assert_eq!(
                extract_browser_totals(&s_base.rows),
                fx.expected_baseline_totals
            );
            assert_announced_matches_visible(s_base);

            let s_filter = find_step("filter-g1");
            assert_eq!(s_filter.operation_kind.as_deref(), Some("filterResultRows"));
            assert_eq!(
                s_filter.operation_label.as_deref(),
                Some(RESULT_FILTER_OPERATION_LABEL)
            );
            assert!(s_filter.is_counterfactual);
            assert!(s_filter.hypothetical_banner_visible);
            assert!(
                s_filter
                    .hypothetical_banner_text
                    .contains(RESULT_FILTER_OPERATION_LABEL)
            );
            assert!(s_filter.document_title.contains("HYPOTHETICAL"));
            assert_eq!(
                extract_browser_totals(&s_filter.rows),
                fx.expected_filtered_g1_totals
            );
            assert!(!s_filter.table_cells.contains(&"g1".to_owned()));
            assert_ne!(
                s_filter.request_footprint_digest,
                s_base.request_footprint_digest
            );
            assert_announced_matches_visible(s_filter);

            assert_golden_retract_and_reset_steps(
                s_base,
                s_filter,
                find_step("retract-correction"),
                find_step("reset"),
                fx,
            );
        }

        #[test]
        fn keyboard_only_offline_browser_filters_g1_retracts_correction_to_10_and_resets_to_15() {
            let Some((wasm_path, chrome_bin)) = require_browser_harness() else {
                return;
            };
            let fx = load_fixture().complete_history_pr01;
            let wasm_bytes = fs::read(&wasm_path).expect("read compiled wasm");
            verify_zero_host_imports(&wasm_bytes).expect("zero host imports");

            let built = build_pr01_carrier(&fx.namespace, &fx.relation, &fx.files, true, &[]);
            let dir = scratch_dir("golden-keyboard");
            let html_path = dir.join("pr01-complete-history.html");
            let doc = write_offline_html_reader_v2_to_path(
                &built.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: fx.title.clone(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: fx.static_summary.clone(),
                    auto_replay: true,
                },
                &wasm_bytes,
                &html_path,
                OfflineReaderLimits::default(),
            )
            .expect("write complete-history offline HTML");

            let extracted = extract_carrier_bytes_from_html(
                &doc.html_bytes,
                HtmlCarrierProfile::V1,
                HtmlCarrierLimits::default(),
            )
            .expect("T06 extraction");
            assert_eq!(extracted.carrier_bytes, built.carrier_bytes);
            assert_eq!(doc.artifact_digest, built.artifact_digest);

            let report = run_browser_interaction("golden-keyboard", &html_path, &chrome_bin);
            assert_eq!(report.mode, "golden-keyboard");
            assert_eq!(report.external_network_requests, Vec::<JsonValue>::new());
            assert_eq!(report.csp_violations, Vec::<JsonValue>::new());
            assert_eq!(report.console_errors, Vec::<String>::new());
            assert!(
                !report.keyboard_transcript.is_empty(),
                "keyboard transcript must record Tab/Enter navigation steps"
            );
            assert_golden_keyboard_steps(&report, &fx);

            let _ = fs::remove_dir_all(&dir);
        }
    }

    mod boundary {
        use super::*;

        fn assert_no_canary_in_text(text: &str, canaries: &[String], context: &str) {
            for canary in canaries {
                assert!(
                    !text.contains(canary),
                    "{context} must NEVER expose restricted ID {canary:?}"
                );
            }
        }

        #[test]
        fn winners_only_keeps_resolved_total_refuses_source_retraction_without_leaking_restricted_ids_and_rejects_unsupported_questions()
         {
            let fx = load_fixture().winners_only_pr01;
            let built = build_pr01_carrier(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                false,
                &fx.restricted_canary_ids,
            );

            let (base_bytes, baseline) =
                invoke_reader_op(&built.carrier_b64, ReaderActionRequest::Baseline);
            let base_json = std::str::from_utf8(&base_bytes).expect("utf8");
            assert_eq!(
                baseline.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(baseline.replay_match, ReplayMatchStatus::Matched);
            assert_eq!(
                extract_group_totals(&baseline.rows),
                fx.expected_baseline_totals
            );
            assert!(
                baseline
                    .evidence_coverage_summary
                    .to_ascii_lowercase()
                    .contains("resolved")
            );
            let retract_cap = baseline
                .available_operations
                .iter()
                .find(|c| c.operation_kind == "retractSourceAssertion")
                .expect("retractSourceAssertion capability entry");
            assert_eq!(retract_cap.status, ReaderCoverageStatus::RequiresEvidence);
            assert_no_canary_in_text(base_json, &fx.restricted_canary_ids, "baseline response");

            let (retract_bytes, retracted) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "retract-on-winners-only".to_owned(),
                    targets: vec![ReaderRetractionTarget {
                        fact_id: fx.restricted_canary_ids[0].clone(),
                        run: fx.restricted_canary_ids[1].clone(),
                        seq: "1".to_owned(),
                    }],
                },
            );
            let retract_json = std::str::from_utf8(&retract_bytes).expect("utf8");
            assert_eq!(retracted.operation_label, RETRACT_SOURCE_ASSERTION_LABEL);
            assert_eq!(
                retracted.evidence_coverage_status,
                ReaderCoverageStatus::RequiresEvidence
            );
            assert_eq!(retracted.rows, Vec::new());
            assert!(retracted.result_digest.is_none());
            assert!(retracted.rehearsal_receipt.is_none());
            let reason = retracted
                .safe_reason
                .as_deref()
                .expect("safe reason for RequiresEvidence");
            assert!(reason.to_ascii_lowercase().contains("history"));
            assert_no_canary_in_text(
                retract_json,
                &fx.restricted_canary_ids,
                "winners-only retraction refusal",
            );

            for sql in &fx.unsupported_question_sqls {
                let (q_bytes, q_res) = invoke_reader_op(
                    &built.carrier_b64,
                    ReaderActionRequest::AskQuestion { sql: sql.clone() },
                );
                let q_json = std::str::from_utf8(&q_bytes).expect("utf8");
                assert_ne!(
                    q_res.evidence_coverage_status,
                    ReaderCoverageStatus::Established
                );
                assert_eq!(q_res.rows, Vec::new());
                assert!(q_res.result_digest.is_none());
                assert!(q_res.safe_reason.is_some());
                assert_no_canary_in_text(
                    q_json,
                    &fx.restricted_canary_ids,
                    "unsupported question response",
                );
            }
        }

        fn assert_winners_only_browser_steps(
            win_report: &BrowserInteractionReport,
            win_fx: &WinnersOnlyFixture,
        ) {
            let find_win = |name: &str| -> &BrowserStepSnapshot {
                win_report
                    .steps
                    .iter()
                    .find(|s| s.step == name)
                    .unwrap_or_else(|| panic!("missing winners step {name:?}"))
            };

            let w_base = find_win("baseline");
            assert_eq!(w_base.status, "verified");
            assert!(w_base.badge_is_green);
            assert_eq!(
                extract_browser_totals(&w_base.rows),
                win_fx.expected_baseline_totals
            );
            assert!(
                w_base
                    .cov_retract_text
                    .to_ascii_lowercase()
                    .contains("history required")
            );
            assert_announced_matches_visible(w_base);

            let w_filter = find_win("filter-g1");
            assert_eq!(
                w_filter.operation_label.as_deref(),
                Some(RESULT_FILTER_OPERATION_LABEL)
            );
            assert!(w_filter.is_counterfactual);
            assert_eq!(
                extract_browser_totals(&w_filter.rows),
                win_fx.expected_filtered_g1_totals
            );
            assert_announced_matches_visible(w_filter);

            let w_retract = find_win("retract-unavailable");
            assert_eq!(w_retract.status, "requires-evidence");
            assert!(!w_retract.badge_is_green);
            assert_eq!(w_retract.rows, Vec::<JsonValue>::new());
            assert_eq!(w_retract.table_cells, Vec::<String>::new());
            assert!(
                w_retract
                    .live_announcement
                    .to_ascii_lowercase()
                    .contains("history required")
            );
            assert_announced_matches_visible(w_retract);
            assert_no_canary_in_text(
                &w_retract.page_text,
                &win_fx.restricted_canary_ids,
                "restricted view DOM",
            );
            assert_no_canary_in_text(
                &w_retract.live_announcement,
                &win_fx.restricted_canary_ids,
                "restricted view announcement",
            );

            let w_unsupported = find_win("unsupported-question");
            assert!(
                w_unsupported.status == "requires-evidence" || w_unsupported.status == "rejected"
            );
            assert!(!w_unsupported.badge_is_green);
            assert_eq!(w_unsupported.rows, Vec::<JsonValue>::new());
            assert_eq!(w_unsupported.table_cells, Vec::<String>::new());
            assert_announced_matches_visible(w_unsupported);
        }

        #[test]
        fn winners_only_keyboard_browser_and_rapid_switch_stress_prevent_stale_green_and_leaks() {
            let Some((wasm_path, chrome_bin)) = require_browser_harness() else {
                return;
            };
            let fx = load_fixture();
            let wasm_bytes = fs::read(&wasm_path).expect("read compiled wasm");
            verify_zero_host_imports(&wasm_bytes).expect("zero host imports");

            let dir = scratch_dir("boundary-winners-stress");

            let win_fx = &fx.winners_only_pr01;
            let win_built = build_pr01_carrier(
                &win_fx.namespace,
                &win_fx.relation,
                &win_fx.files,
                false,
                &win_fx.restricted_canary_ids,
            );
            let win_html = dir.join("pr01-winners-only.html");
            let _ = write_offline_html_reader_v2_to_path(
                &win_built.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: win_fx.title.clone(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: win_fx.static_summary.clone(),
                    auto_replay: true,
                },
                &wasm_bytes,
                &win_html,
                OfflineReaderLimits::default(),
            )
            .expect("write winners-only HTML");

            let win_report =
                run_browser_interaction("winners-only-keyboard", &win_html, &chrome_bin);
            assert_eq!(
                win_report.external_network_requests,
                Vec::<JsonValue>::new()
            );
            assert_eq!(win_report.csp_violations, Vec::<JsonValue>::new());
            assert_eq!(win_report.console_errors, Vec::<String>::new());
            assert_winners_only_browser_steps(&win_report, win_fx);

            let comp_fx = &fx.complete_history_pr01;
            let comp_built = build_pr01_carrier(
                &comp_fx.namespace,
                &comp_fx.relation,
                &comp_fx.files,
                true,
                &[],
            );
            let comp_html = dir.join("pr01-stress.html");
            let _ = write_offline_html_reader_v2_to_path(
                &comp_built.bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec {
                    title: comp_fx.title.clone(),
                    shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    static_summary: comp_fx.static_summary.clone(),
                    auto_replay: true,
                },
                &wasm_bytes,
                &comp_html,
                OfflineReaderLimits::default(),
            )
            .expect("write stress HTML");

            let stress_comp =
                run_browser_interaction("rapid-switch-stress", &comp_html, &chrome_bin);
            assert_eq!(
                stress_comp.external_network_requests,
                Vec::<JsonValue>::new()
            );
            assert_eq!(stress_comp.csp_violations, Vec::<JsonValue>::new());
            assert_eq!(stress_comp.console_errors, Vec::<String>::new());
            let final_comp = stress_comp
                .final_step
                .as_ref()
                .expect("stress final_step snapshot");
            assert!(
                final_comp.status == "rejected" || final_comp.status == "requires-evidence",
                "rapid switch ending on unsupported question must settle on refusal, got {:?}",
                final_comp.status
            );
            assert!(!final_comp.badge_is_green);
            assert_eq!(final_comp.rows, Vec::<JsonValue>::new());
            assert_eq!(final_comp.table_cells, Vec::<String>::new());
            assert_announced_matches_visible(final_comp);
            assert!(
                stress_comp.stale_responses_dropped.unwrap_or(0) > 0,
                "stress test must witness at least one dropped stale worker response"
            );

            let _ = fs::remove_dir_all(&dir);
        }

        fn assert_ask_question_requires_evidence(res: &EvaluateReaderOperationResult, case: &str) {
            assert_eq!(
                res.evidence_coverage_status,
                ReaderCoverageStatus::RequiresEvidence,
                "{case}: expected RequiresEvidence"
            );
            assert_eq!(res.rows, Vec::new(), "{case}: expected zero rows");
            assert!(
                res.result_digest.is_none(),
                "{case}: expected result_digest: None"
            );
            assert!(
                res.safe_reason.is_some(),
                "{case}: expected disclosure-safe reason"
            );
            assert!(
                res.request_footprint_digest.is_some(),
                "{case}: expected derived footprint digest on coverage refusal"
            );
        }

        #[test]
        fn ask_question_refuses_sufficient_statistics_silver_segment() {
            let fx = load_fixture().complete_history_pr01;
            let built = build_pr01_carrier_with_coverage_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |segments, _| {
                    let silver = segments
                        .iter_mut()
                        .find(|s| s.layer == Layer::Silver)
                        .expect("silver segment");
                    silver.completeness_kind = CompletenessKind::SufficientStatistics;
                },
            );

            let (_, res) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_ask_question_requires_evidence(&res, "SufficientStatistics silver segment");
        }

        #[test]
        fn ask_question_refuses_external_unresolved_silver_segment() {
            let fx = load_fixture().complete_history_pr01;
            let built = build_pr01_carrier_with_coverage_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |segments, _| {
                    let silver = segments
                        .iter_mut()
                        .find(|s| s.layer == Layer::Silver)
                        .expect("silver segment");
                    silver.content_ref = ContentRef::ExternalUnresolved {
                        uri: "https://example.invalid/silver/items.parquet".to_owned(),
                    };
                },
            );

            let (_, res) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_ask_question_requires_evidence(&res, "ExternalUnresolved silver segment");
        }

        #[test]
        fn ask_question_refuses_silver_segment_missing_demanded_value_field() {
            let fx = load_fixture().complete_history_pr01;
            let built = build_pr01_carrier_with_coverage_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |segments, _| {
                    let silver = segments
                        .iter_mut()
                        .find(|s| s.layer == Layer::Silver)
                        .expect("silver segment");
                    silver.fields.retain(|f| f.field_id != "value");
                },
            );

            let (_, res) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_ask_question_requires_evidence(&res, "silver segment missing demanded value");
        }

        #[test]
        fn ask_question_refuses_silver_segment_with_mismatched_field_semantic_type() {
            let fx = load_fixture().complete_history_pr01;
            let built = build_pr01_carrier_with_coverage_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |segments, _| {
                    let silver = segments
                        .iter_mut()
                        .find(|s| s.layer == Layer::Silver)
                        .expect("silver segment");
                    let value_field = silver
                        .fields
                        .iter_mut()
                        .find(|f| f.field_id == "value")
                        .expect("value field");
                    value_field.semantic_type = SemanticType::String;
                },
            );

            let (_, res) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_ask_question_requires_evidence(
                &res,
                "silver segment with mismatched semantic_type for value",
            );
        }

        fn mutate_silver_claim_witness(
            claims: &mut [CoverageClaim],
            extra_pinned: &mut BTreeMap<String, Vec<u8>>,
            mutate: impl FnOnce(&mut CoverageClaim, &mut WasmClaimVerificationInput),
        ) {
            let raw_claims = extra_pinned
                .get(CARRIER_CLAIMS_PATH)
                .expect("claims entry present");
            let mut wire_map: BTreeMap<String, WasmClaimVerificationInput> =
                serde_json::from_slice(raw_claims).expect("decode claims");
            let claim = claims.first_mut().expect("silver claim");
            let entry = wire_map.get_mut(&claim.claim_id).expect("claim witness");
            mutate(claim, entry);
            extra_pinned.insert(
                CARRIER_CLAIMS_PATH.to_owned(),
                serde_json::to_vec(&wire_map).expect("re-encode claims"),
            );
        }

        fn attach_valid_local_reconstruction_proof(
            claims: &mut [CoverageClaim],
            extra_pinned: &mut BTreeMap<String, Vec<u8>>,
            ts_digest: &str,
        ) {
            let inv_bytes = extra_pinned
                .get(CARRIER_CUT_INVENTORY_PATH)
                .expect("inventory entry");
            let inv = parse_authoritative_inventory_json(
                std::str::from_utf8(inv_bytes).expect("inventory utf8"),
            )
            .expect("parse inventory");
            let prefixes: Vec<String> = inv.entries.iter().map(|e| e.sha256.clone()).collect();
            mutate_silver_claim_witness(claims, extra_pinned, |claim, entry| {
                entry.witness.authority_ref.trust_snapshot_digest = Some(ts_digest.to_owned());
                entry.witness.witness_digest = None;
                let new_wd = witness_digest_hex(&entry.witness).expect("rehash witness");
                entry.witness.witness_digest = Some(new_wd.clone());
                claim.witness_digest = Some(new_wd);
                let proof = OfflineTrustVerifier::build_reconstruction_proof(
                    &entry.witness,
                    ts_digest,
                    "offline-reader:local",
                    &inv.digest,
                    &prefixes,
                    &entry.witness.covered_content_digests,
                )
                .expect("build reconstruction proof");
                entry.proof = WasmWitnessProof::LocalReconstruction { proof };
            });
        }

        #[test]
        fn ask_question_enforces_coverage_claim_establishment_when_claims_present() {
            let fx = load_fixture().complete_history_pr01;
            let silver_id = format!("seg-{}-silver", fx.namespace);
            let witness_digest = "a".repeat(64);

            // 1. Unestablished claim for Silver segment -> RequiresEvidence.
            let unestablished = build_pr01_carrier_with_coverage_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |_, claims| {
                    claims.clear();
                    claims.push(CoverageClaim {
                        claim_id: "claim-silver-unestablished".to_owned(),
                        segment_id: silver_id.clone(),
                        witness_digest: None,
                        establishment_kind: EstablishmentKind::Unestablished,
                    });
                },
            );
            let (_, res_unestablished) = invoke_reader_op(
                &unestablished.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql.clone(),
                },
            );
            assert_ask_question_requires_evidence(
                &res_unestablished,
                "Unestablished coverage claim for silver segment",
            );

            // 2. Non-empty coverage_claims with no claim for Silver segment -> RequiresEvidence.
            let unrelated_claim = build_pr01_carrier_with_coverage_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |_, claims| {
                    claims.clear();
                    claims.push(CoverageClaim {
                        claim_id: "claim-bronze-only".to_owned(),
                        segment_id: format!("seg-{}-bronze", fx.namespace),
                        witness_digest: Some(witness_digest.clone()),
                        establishment_kind: EstablishmentKind::Reconstructed,
                    });
                },
            );
            let (_, res_unrelated) = invoke_reader_op(
                &unrelated_claim.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql.clone(),
                },
            );
            assert_ask_question_requires_evidence(
                &res_unrelated,
                "non-empty coverageClaims missing claim for silver segment",
            );

            // 3. Verified Reconstructed claim with matching witness -> Established.
            let verified = build_pr01_carrier(&fx.namespace, &fx.relation, &fx.files, true, &[]);
            let (_, res_ok) = invoke_reader_op(
                &verified.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql.clone(),
                },
            );
            assert_eq!(
                res_ok.evidence_coverage_status,
                ReaderCoverageStatus::Established,
                "expected Established for verified Reconstructed coverage witness"
            );
            assert_eq!(
                extract_group_totals(&res_ok.rows),
                fx.expected_supported_question_totals
            );

            // 4. Verified Reconstructed claim with matching LocalReconstruction proof -> Established.
            let ts_digest = "7".repeat(64);
            let with_recon_proof = build_pr01_carrier_with_full_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |_, claims, extra_pinned| {
                    attach_valid_local_reconstruction_proof(claims, extra_pinned, &ts_digest);
                },
            );
            let (_, res_proof_ok) = invoke_reader_op(
                &with_recon_proof.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_eq!(
                res_proof_ok.evidence_coverage_status,
                ReaderCoverageStatus::Established,
                "expected Established for verified LocalReconstruction proof"
            );
            assert_eq!(
                extract_group_totals(&res_proof_ok.rows),
                fx.expected_supported_question_totals
            );
        }

        const DELTA_LABEL_HARNESS_JS: &str = r#"
const fs = require("node:fs");
const vm = require("node:vm");
const readerSrc = fs.readFileSync(process.argv[1], "utf8");

function makeEl(id) {
  const attrs = Object.create(null);
  return {
    id,
    attrs,
    children: [],
    hidden: false,
    _text: "",
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); if (this._text === "") this.children = []; },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return k in attrs ? attrs[k] : null; },
    appendChild(child) { this.children.push(child); },
    addEventListener() {}
  };
}

const byId = Object.create(null);
for (const id of [
  "ken-replay-badge", "ken-live-announcer", "ken-status-detail",
  "ken-hypothetical-banner", "ken-results-heading", "ken-delta-list",
  "ken-results-thead", "ken-results-tbody", "ken-results-empty",
  "ken-fact-operation", "ken-fact-transport", "ken-fact-coverage",
  "ken-fact-footprint", "ken-fact-match", "ken-fact-auth",
  "ken-fact-scenario", "ken-fact-profile", "ken-fact-result-digest",
  "ken-fact-lineage", "ken-cov-baseline", "ken-cov-filter",
  "ken-cov-retract", "ken-cov-question", "ken-investigation-payload",
  "ken-wasm-engine", "ken-worker-source"
]) {
  byId[id] = makeEl(id);
}
byId["ken-investigation-payload"].textContent = "AQID";
byId["ken-wasm-engine"].textContent = "AQID";
byId["ken-worker-source"].textContent = "";

const autoMeta = { getAttribute: () => "false" };
const doc = {
  title: "Test Reader",
  documentElement: makeEl("html"),
  getElementById: (id) => byId[id] || null,
  createElement: (tag) => makeEl(tag),
  querySelectorAll: () => [],
  querySelector: (sel) => (sel.includes("ken-auto-replay") ? autoMeta : null),
  addEventListener() {}
};

let nextResponse = null;
class FakeWorker {
  postMessage(msg) {
    const resp = nextResponse;
    Promise.resolve().then(() => {
      if (this.onmessage) {
        this.onmessage({
          data: {
            runId: msg.runId,
            kind: "result",
            responseText: JSON.stringify({ status: "ok", result: resp }),
            telemetry: {}
          }
        });
      }
    });
  }
  terminate() {}
}

const sandbox = {
  document: doc,
  window: {},
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  TextEncoder,
  Uint8Array,
  Blob: class { constructor(parts) { this.parts = parts; } },
  URL: { createObjectURL: () => "blob:test", revokeObjectURL() {} },
  Worker: FakeWorker,
  WebAssembly: { compile: () => Promise.resolve({}) },
  setTimeout,
  clearTimeout
};
sandbox.window = sandbox;
vm.runInNewContext(readerSrc, sandbox);

function makeResult(operationKind, operationLabel) {
  return {
    operationKind,
    operationLabel,
    isCounterfactual: true,
    hypotheticalLabel: "Hypothetical · " + operationLabel,
    requestFootprintDigest: "f".repeat(64),
    offlineComplete: true,
    evidenceCoverageStatus: "established",
    evidenceCoverageSummary: "ok",
    replayMatch: "notProvided",
    numericProfileId: "ken.exact/v1",
    numericProfileDigest: "0".repeat(64),
    availableOperations: [],
    filterableGroups: ["g1", "g2"],
    retractableTargets: [],
    rows: [],
    resultDigest: "e".repeat(64),
    lineageRefs: [],
    deltaSummary: [
      { group: "g1", baseline: "15", current: null, delta: null, status: "absent" },
      { group: "g2", baseline: "20", current: "20", delta: "0", status: "unchanged" }
    ]
  };
}

async function run() {
  nextResponse = makeResult("retractSourceAssertion", "Retract source assertion");
  sandbox.window.__kenReader.retractSource();
  await new Promise((r) => setTimeout(r, 20));
  const retractItems = byId["ken-delta-list"].children.map((c) => c.textContent);

  nextResponse = makeResult("filterResultRows", "Filter result rows");
  sandbox.window.__kenReader.filterGroup("g1");
  await new Promise((r) => setTimeout(r, 20));
  const filterItems = byId["ken-delta-list"].children.map((c) => c.textContent);

  process.stdout.write(JSON.stringify({ retractItems, filterItems }));
}
run();
"#;

        #[test]
        fn reader_delta_list_labels_absent_groups_by_operation_kind() {
            if !node_available() {
                assert!(
                    !require_browser_runtime(),
                    "KEN_REQUIRE_BROWSER_RUNTIME=1 set but `node` is unavailable"
                );
                return;
            }
            let reader_js = repo_root().join("crates/ken-bundle/src/html/assets/reader.js");
            let out = Command::new("node")
                .args(["-e", DELTA_LABEL_HARNESS_JS])
                .arg(&reader_js)
                .output()
                .expect("run node delta label harness");
            assert!(
                out.status.success(),
                "node delta label harness failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: JsonValue =
                serde_json::from_slice(&out.stdout).expect("parse harness output");
            let retract_items: Vec<String> =
                serde_json::from_value(parsed["retractItems"].clone()).expect("retractItems array");
            let filter_items: Vec<String> =
                serde_json::from_value(parsed["filterItems"].clone()).expect("filterItems array");

            assert!(
                retract_items
                    .iter()
                    .any(|s| s == "group g1: 15 -> absent (retracted)"),
                "expected retracted label for retractSourceAssertion, got {retract_items:?}"
            );
            assert!(
                retract_items.iter().all(|s| !s.contains("(filtered)")),
                "retractSourceAssertion must not label absent groups as (filtered), got {retract_items:?}"
            );
            assert!(
                filter_items
                    .iter()
                    .any(|s| s == "group g1: 15 -> absent (filtered)"),
                "expected filtered label for filterResultRows, got {filter_items:?}"
            );
            assert!(
                filter_items.iter().all(|s| !s.contains("(retracted)")),
                "filterResultRows must not label absent groups as (retracted), got {filter_items:?}"
            );
        }

        /// Regression (`CR-14` / PR #148 Linux CI): When `wasm32-unknown-unknown` is
        /// absent, `ken_t10_contract` must NEVER silently fall back to a stale prebuilt
        /// `.wasm` artifact. Without explicit opt-in (`KEN_ALLOW_PREBUILT_WASM=1` or
        /// `KEN_PREBUILT_WASM_PATH`), it must fail loudly when
        /// `KEN_REQUIRE_WASM_RUNTIME=1` or `KEN_REQUIRE_BROWSER_RUNTIME=1` is set and
        /// skip only the WASM/browser portion cleanly otherwise.
        #[test]
        fn cr14_missing_wasm_target_never_silently_uses_stale_prebuilt_artifact() {
            let default_prebuilt =
                Path::new("/fake/target/wasm32-unknown-unknown/release/ken_wasm.wasm");
            let explicit_prebuilt = Path::new("/fake/explicit/ken_wasm.wasm");

            // 1. Runtime required without explicit opt-in -> Fail (even if stale file exists).
            assert!(matches!(
                resolve_missing_wasm_target(true, false, None, default_prebuilt, |_| true),
                MissingWasmTargetResolution::Fail(_)
            ));
            // 2. Runtime not required without explicit opt-in -> Skip (never UsePrebuilt).
            assert_eq!(
                resolve_missing_wasm_target(false, false, None, default_prebuilt, |_| true),
                MissingWasmTargetResolution::Skip
            );
            // 3. Explicit KEN_ALLOW_PREBUILT_WASM=1 with existing file -> UsePrebuilt(default).
            assert_eq!(
                resolve_missing_wasm_target(true, true, None, default_prebuilt, |_| true),
                MissingWasmTargetResolution::UsePrebuilt(default_prebuilt.to_path_buf())
            );
            // 4. Explicit KEN_ALLOW_PREBUILT_WASM=1 with missing file -> Fail.
            assert!(matches!(
                resolve_missing_wasm_target(false, true, None, default_prebuilt, |_| false),
                MissingWasmTargetResolution::Fail(_)
            ));
            // 5. Explicit KEN_PREBUILT_WASM_PATH with existing file -> UsePrebuilt(explicit).
            assert_eq!(
                resolve_missing_wasm_target(
                    true,
                    false,
                    Some(explicit_prebuilt),
                    default_prebuilt,
                    |p| p == explicit_prebuilt
                ),
                MissingWasmTargetResolution::UsePrebuilt(explicit_prebuilt.to_path_buf())
            );
            // 6. Explicit KEN_PREBUILT_WASM_PATH with missing file -> Fail.
            assert!(matches!(
                resolve_missing_wasm_target(
                    false,
                    false,
                    Some(explicit_prebuilt),
                    default_prebuilt,
                    |_| false
                ),
                MissingWasmTargetResolution::Fail(_)
            ));
        }

        fn build_grouped_avg_ir(relation: &str) -> QueryIr {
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
                    op: AggregateOp::Avg,
                    expr: Some(Expr::Field {
                        field_id: "value".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactRational,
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
                            agg: AggregateOp::Avg,
                            semantic_type: SemanticType::ExactRational,
                        },
                        semantic_type: SemanticType::ExactRational,
                    },
                ],
            };
            QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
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

        fn build_custom_pr01_carrier(
            namespace: &str,
            relation: &str,
            files: &[FixtureFile],
            ir: &QueryIr,
        ) -> BuiltPr01Carrier {
            let (fs, capture_inputs, cut_files) = mount_pr01_cut(files);
            let cut_manifest = capture_manifest(&fs, namespace, &capture_inputs).expect("capture");
            let mut resolved =
                resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve cut");
            resolved.rows.retain(|row| {
                row.payload
                    .as_object()
                    .and_then(|o| o.get("relation"))
                    .and_then(|v| v.as_str())
                    .is_none_or(|rel| rel == relation)
            });
            let (base_json, evidence_json, base_digest, evidence_digest, branch_schema) =
                build_pr01_catalog(relation);
            let (expected_result_digest, expected_lineage_refs, derivation_digest) =
                execute_pr01_baseline(&resolved, relation, ir, &base_digest, &branch_schema);
            let profile_digest =
                profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");

            let (segments, coverage_claims, extra_pinned) =
                build_pr01_coverage_and_pinned(&Pr01CoverageArgs {
                    namespace,
                    relation,
                    branch_schema: &branch_schema,
                    base_catalog_digest: &base_digest,
                    evidence_catalog_digest: &evidence_digest,
                    numeric_profile_id: EXACT_PROFILE_ID,
                    numeric_profile_digest: &profile_digest,
                    cut_manifest: &cut_manifest,
                    fs: &fs,
                    cut_id: &resolved.cut_id,
                    expected_result_digest: &expected_result_digest,
                    complete_history: true,
                    restricted_canaries: &[],
                });
            let coverage_manifest_val = json!({
                "format": "ken.coverage-manifest/v1",
                "namespace": namespace,
                "cutDigest": resolved.cut_id,
                "segments": segments,
                "coverageClaims": coverage_claims,
            });
            let inputs = BaselineCarrierInputs {
                query_ir_json: serde_json::to_vec(ir).expect("ir json"),
                base_catalog_json: base_json,
                evidence_catalog_json: evidence_json,
                numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                    profile: EXACT_PROFILE_ID.to_owned(),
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
                coverage_manifest_json: serde_json::to_vec(&coverage_manifest_val)
                    .expect("coverage manifest json"),
                cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                    .expect("cut manifest jcs")
                    .into_bytes(),
                cut_files,
                expected_result_json: serde_json::to_vec(&json!({
                    "resultDigest": expected_result_digest,
                    "derivationDigest": derivation_digest,
                }))
                .expect("expected result json"),
                expected_lineage_json: serde_json::to_vec(&json!({
                    "lineageRefs": expected_lineage_refs,
                }))
                .expect("expected lineage json"),
            };

            let (artifact_digest, carrier_bytes, carrier_b64) =
                build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
                    inputs,
                    extra_pinned,
                    &WasmLimits::default(),
                )
                .expect("build custom PR01 carrier");
            let bundle = decode_carrier_v2(&carrier_bytes, BundleLimitsV2::default())
                .expect("decode custom PR01 carrier");
            BuiltPr01Carrier {
                artifact_digest,
                carrier_bytes,
                carrier_b64,
                bundle,
            }
        }

        fn invoke_reader_op_raw(
            carrier_b64: &str,
            action: ReaderActionRequest,
            limits: Option<ken_wasm::WasmRequestBudgetOverrides>,
        ) -> WasmResponse {
            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits,
                operation: WasmOperation::EvaluateReaderOperation(Box::new(
                    EvaluateReaderOperationRequest {
                        carrier_base64: carrier_b64.to_owned(),
                        request: action,
                    },
                )),
            };
            let req_bytes = serde_json::to_vec(&req).expect("encode request");
            let resp_bytes = execute_request_bytes(&req_bytes, &AtomicBool::new(false));
            serde_json::from_slice(&resp_bytes).expect("parse WasmResponse")
        }

        /// Regression (`CR-8`): A mixed-relation cut containing a schema-compatible foreign
        /// relation payload must NOT pollute the offline baseline, retractable targets,
        /// ad-hoc questions, or retraction deltas.
        #[test]
        fn cr8_mixed_relation_cut_keeps_baseline_and_retraction_consistent() {
            let fx = load_fixture().complete_history_pr01;
            let mut mixed_files: Vec<FixtureFile> = fx
                .files
                .iter()
                .map(|f| FixtureFile {
                    logical_name: f.logical_name.clone(),
                    source: f.source,
                    lines: f.lines.clone(),
                })
                .collect();
            mixed_files.push(FixtureFile {
                logical_name: "foreign.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-foreign","seq":1,"fact_id":"foreign-r1","kind":"assert","effective_at":1,"observed_at":1,"payload":{"relation":"other_items","group":"g1","value":999}}"#.to_owned(),
                ],
            });
            let ir = build_grouped_sum_ir(&fx.relation);
            let built = build_custom_pr01_carrier(&fx.namespace, &fx.relation, &mixed_files, &ir);

            let (_, baseline) = invoke_reader_op(&built.carrier_b64, ReaderActionRequest::Baseline);
            assert_eq!(baseline.replay_match, ReplayMatchStatus::Matched);
            assert_eq!(
                extract_group_totals(&baseline.rows),
                fx.expected_baseline_totals,
                "foreign relation payload must not contaminate baseline totals"
            );
            assert!(
                baseline
                    .retractable_targets
                    .iter()
                    .all(|t| t.fact_id != "foreign-r1"),
                "foreign relation fact must not appear in retractable targets"
            );

            let (_, retracted) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "cr8-retract".to_owned(),
                    targets: vec![ReaderRetractionTarget {
                        fact_id: fx.retract_correction_target.fact_id.clone(),
                        run: fx.retract_correction_target.run.clone(),
                        seq: fx.retract_correction_target.seq.clone(),
                    }],
                },
            );
            assert_eq!(
                retracted.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_group_totals(&retracted.rows),
                fx.expected_retracted_correction_totals
            );
            let g1_delta = retracted
                .delta_summary
                .iter()
                .find(|d| d.group == "g1")
                .expect("g1 delta");
            assert_eq!(g1_delta.baseline.as_deref(), Some("15"));
            assert_eq!(g1_delta.current.as_deref(), Some("10"));
            assert_eq!(
                g1_delta.delta.as_deref(),
                Some(fx.expected_retracted_correction_delta_g1.as_str())
            );

            let (_, question) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql.clone(),
                },
            );
            assert_eq!(
                question.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_group_totals(&question.rows),
                fx.expected_supported_question_totals
            );
        }

        /// Regression (`CR-8`): Conflicting `relation` discriminators on the same `fact_id`
        /// must fail closed with `MalformedCarrier`.
        #[test]
        fn cr8_conflicting_relation_discriminator_fails_closed() {
            let ir = build_grouped_sum_ir("items");
            let conflicting_files = vec![FixtureFile {
                logical_name: "conflict.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-a","seq":1,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":1,"payload":{"relation":"items","group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"run-a","seq":2,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":2,"payload":{"relation":"other_items","group":"g1","value":15}}"#.to_owned(),
                ],
            }];
            let (fs, capture_inputs, cut_files) = mount_pr01_cut(&conflicting_files);
            let cut_manifest =
                capture_manifest(&fs, "cr8-conflict", &capture_inputs).expect("capture");
            let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve");
            let (base_json, evidence_json, base_digest, evidence_digest, branch_schema) =
                build_pr01_catalog("items");
            let (expected_result_digest, expected_lineage_refs, derivation_digest) =
                execute_pr01_baseline(&resolved, "items", &ir, &base_digest, &branch_schema);
            let profile_digest =
                profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");
            let (segments, _claims, extra_pinned) =
                build_pr01_coverage_and_pinned(&Pr01CoverageArgs {
                    namespace: "cr8-conflict",
                    relation: "items",
                    branch_schema: &branch_schema,
                    base_catalog_digest: &base_digest,
                    evidence_catalog_digest: &evidence_digest,
                    numeric_profile_id: EXACT_PROFILE_ID,
                    numeric_profile_digest: &profile_digest,
                    cut_manifest: &cut_manifest,
                    fs: &fs,
                    cut_id: &resolved.cut_id,
                    expected_result_digest: &expected_result_digest,
                    complete_history: false,
                    restricted_canaries: &[],
                });
            let (_, _, conflict_b64) =
                build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
                    BaselineCarrierInputs {
                        query_ir_json: serde_json::to_vec(&ir).expect("ir"),
                        base_catalog_json: base_json,
                        evidence_catalog_json: evidence_json,
                        numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                            profile: EXACT_PROFILE_ID.to_owned(),
                            digest: Some(profile_digest),
                        })
                        .expect("numeric"),
                        execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                            profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                        })
                        .expect("exec"),
                        resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                            resolver_version: RESOLVER_VERSION.to_owned(),
                        })
                        .expect("res"),
                        coverage_manifest_json: serde_json::to_vec(&json!({
                            "format": "ken.coverage-manifest/v1",
                            "namespace": "cr8-conflict",
                            "cutDigest": resolved.cut_id,
                            "segments": segments,
                        }))
                        .expect("cov"),
                        cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                            .expect("manifest")
                            .into_bytes(),
                        cut_files,
                        expected_result_json: serde_json::to_vec(&json!({
                            "resultDigest": expected_result_digest,
                            "derivationDigest": derivation_digest,
                        }))
                        .expect("expected result"),
                        expected_lineage_json: serde_json::to_vec(&json!({
                            "lineageRefs": expected_lineage_refs,
                        }))
                        .expect("expected lineage"),
                    },
                    extra_pinned,
                    &WasmLimits::default(),
                )
                .expect("build conflicting-relation carrier");
            match invoke_reader_op_raw(&conflict_b64, ReaderActionRequest::Baseline, None) {
                WasmResponse::Error { error, .. } => {
                    assert_eq!(error.code, ken_wasm::WasmErrorCode::MalformedCarrier);
                }
                other @ WasmResponse::Ok { .. } => {
                    panic!(
                        "expected MalformedCarrier on conflicting relation discriminators, got {other:?}"
                    );
                }
            }
        }

        /// Regression (`CR-9`): Delta arithmetic budget exhaustion must propagate
        /// `BudgetExhausted` instead of being discarded via `.ok()`.
        #[test]
        fn cr9_delta_arithmetic_budget_overflow_returns_budget_exhausted() {
            let files = vec![FixtureFile {
                logical_name: "events.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-a","seq":1,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":1,"payload":{"group":"g1","value":8}}"#.to_owned(),
                    r#"{"run":"run-a","seq":2,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":2,"payload":{"group":"g1","value":-8}}"#.to_owned(),
                ],
            }];
            let ir = build_grouped_sum_ir("items");
            let built = build_custom_pr01_carrier("cr9-budget", "items", &files, &ir);

            let overrides = ken_wasm::WasmRequestBudgetOverrides {
                max_exact_bits: Some(4),
                ..Default::default()
            };
            // Baseline (-8) fits within 4-bit magnitude budget.
            let base_resp = invoke_reader_op_raw(
                &built.carrier_b64,
                ReaderActionRequest::Baseline,
                Some(overrides.clone()),
            );
            assert!(
                matches!(base_resp, WasmResponse::Ok { .. }),
                "baseline -8 must fit in 4-bit exact budget, got {base_resp:?}"
            );

            // Retracting correction (-8) restores predecessor 8 (also 4 bits),
            // but delta 8 - (-8) = 16 requires 5 bits -> MUST fail with BudgetExhausted.
            let retract_resp = invoke_reader_op_raw(
                &built.carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "cr9-overflow".to_owned(),
                    targets: vec![ReaderRetractionTarget {
                        fact_id: "r1".to_owned(),
                        run: "run-a".to_owned(),
                        seq: "2".to_owned(),
                    }],
                },
                Some(overrides),
            );
            match retract_resp {
                WasmResponse::Error { error, .. } => {
                    assert_eq!(
                        error.code,
                        ken_wasm::WasmErrorCode::BudgetExhausted,
                        "expected BudgetExhausted on 5-bit delta under 4-bit budget, got {error:?}"
                    );
                }
                other @ WasmResponse::Ok { .. } => {
                    panic!("expected WasmResponse::Error(BudgetExhausted), got {other:?}")
                }
            }
        }

        /// Regression (`CR-10`): Exact rational totals (`AVG(value)`) must compute budgeted
        /// exact rational deltas and enforce budget limits on rational subtraction.
        #[test]
        fn cr10_exact_rational_avg_deltas_and_budget_enforcement() {
            let fx = load_fixture().complete_history_pr01;
            let avg_ir = build_grouped_avg_ir(&fx.relation);
            let built = build_custom_pr01_carrier(&fx.namespace, &fx.relation, &fx.files, &avg_ir);

            let (_, retracted) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "cr10-avg-retract".to_owned(),
                    targets: vec![ReaderRetractionTarget {
                        fact_id: fx.retract_correction_target.fact_id.clone(),
                        run: fx.retract_correction_target.run.clone(),
                        seq: fx.retract_correction_target.seq.clone(),
                    }],
                },
            );
            assert_eq!(
                retracted.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            let g1_delta = retracted
                .delta_summary
                .iter()
                .find(|d| d.group == "g1")
                .expect("g1 rational delta");
            assert_eq!(g1_delta.baseline.as_deref(), Some("15/1"));
            assert_eq!(g1_delta.current.as_deref(), Some("10/1"));
            assert_eq!(g1_delta.delta.as_deref(), Some("-5/1"));
            assert_eq!(g1_delta.status, "changed");

            let g2_delta = retracted
                .delta_summary
                .iter()
                .find(|d| d.group == "g2")
                .expect("g2 rational delta");
            assert_eq!(g2_delta.baseline.as_deref(), Some("20/1"));
            assert_eq!(g2_delta.current.as_deref(), Some("20/1"));
            assert_eq!(g2_delta.delta.as_deref(), Some("0/1"));
            assert_eq!(g2_delta.status, "unchanged");

            // Non-integer rational AVG delta: baseline (15 + 10)/2 = 25/2,
            // retracted (10 + 10)/2 = 10/1 -> exact delta -5/2.
            let frac_files = vec![FixtureFile {
                logical_name: "events.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-a","seq":1,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":1,"payload":{"group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"run-a","seq":2,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":2,"payload":{"group":"g1","value":15}}"#.to_owned(),
                    r#"{"run":"run-a","seq":3,"fact_id":"r2","kind":"assert","effective_at":1,"observed_at":1,"payload":{"group":"g1","value":10}}"#.to_owned(),
                ],
            }];
            let frac_built = build_custom_pr01_carrier("cr10-frac", "items", &frac_files, &avg_ir);
            let (_, frac_retracted) = invoke_reader_op(
                &frac_built.carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "cr10-frac-retract".to_owned(),
                    targets: vec![ReaderRetractionTarget {
                        fact_id: "r1".to_owned(),
                        run: "run-a".to_owned(),
                        seq: "2".to_owned(),
                    }],
                },
            );
            let frac_delta = frac_retracted
                .delta_summary
                .iter()
                .find(|d| d.group == "g1")
                .expect("fractional g1 delta");
            assert_eq!(frac_delta.baseline.as_deref(), Some("25/2"));
            assert_eq!(frac_delta.current.as_deref(), Some("10/1"));
            assert_eq!(frac_delta.delta.as_deref(), Some("-5/2"));
            assert_eq!(frac_delta.status, "changed");

            // Rational budget overflow: predecessor 8/1, correction -8/1 under 4-bit budget ->
            // delta 16/1 overflows 4-bit rational budget and must propagate BudgetExhausted.
            let budget_files = vec![FixtureFile {
                logical_name: "events.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-a","seq":1,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":1,"payload":{"group":"g1","value":8}}"#.to_owned(),
                    r#"{"run":"run-a","seq":2,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":2,"payload":{"group":"g1","value":-8}}"#.to_owned(),
                ],
            }];
            let budget_built =
                build_custom_pr01_carrier("cr10-budget", "items", &budget_files, &avg_ir);
            let resp = invoke_reader_op_raw(
                &budget_built.carrier_b64,
                ReaderActionRequest::RetractSourceAssertion {
                    scenario_id: "cr10-budget-overflow".to_owned(),
                    targets: vec![ReaderRetractionTarget {
                        fact_id: "r1".to_owned(),
                        run: "run-a".to_owned(),
                        seq: "2".to_owned(),
                    }],
                },
                Some(ken_wasm::WasmRequestBudgetOverrides {
                    max_exact_bits: Some(4),
                    ..Default::default()
                }),
            );
            match resp {
                WasmResponse::Error { error, .. } => {
                    assert_eq!(error.code, ken_wasm::WasmErrorCode::BudgetExhausted);
                }
                other @ WasmResponse::Ok { .. } => {
                    panic!("expected BudgetExhausted on rational delta overflow, got {other:?}")
                }
            }
        }
        /// Regression (`CR2-3`): Empty `coverageClaims` must NEVER establish Silver segment
        /// coverage for `AskQuestion`; fail closed with `RequiresEvidence`.
        #[test]
        fn cr2_3_ask_question_refuses_empty_coverage_claims() {
            let fx = load_fixture().complete_history_pr01;
            let built = build_pr01_carrier_with_coverage_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |_, claims| {
                    claims.clear();
                },
            );
            let (_, res) = invoke_reader_op(
                &built.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_ask_question_requires_evidence(&res, "empty coverageClaims");
        }

        /// Regression (`CR2-3`): Unverified claims (no witness in `CARRIER_CLAIMS_PATH`,
        /// unauthenticated `Attested` claim, forged witness digest/content, or invalid proof)
        /// must NEVER establish coverage for `AskQuestion`; fail closed with `RequiresEvidence`.
        #[test]
        fn cr2_3_ask_question_refuses_unverified_and_forged_coverage_claims() {
            let fx = load_fixture().complete_history_pr01;
            let silver_id = format!("seg-{}-silver", fx.namespace);
            let fake_digest = "a".repeat(64);

            // 1. Reconstructed / Attested claims with a bare fake witness digest and NO witness.
            for kind in [
                EstablishmentKind::Reconstructed,
                EstablishmentKind::Attested,
            ] {
                let built = build_pr01_carrier_with_full_override(
                    &fx.namespace,
                    &fx.relation,
                    &fx.files,
                    true,
                    &[],
                    |_, claims, extra_pinned| {
                        claims.clear();
                        claims.push(CoverageClaim {
                            claim_id: "claim-unverified".to_owned(),
                            segment_id: silver_id.clone(),
                            witness_digest: Some(fake_digest.clone()),
                            establishment_kind: kind,
                        });
                        extra_pinned.remove(CARRIER_CLAIMS_PATH);
                    },
                );
                let (_, res) = invoke_reader_op(
                    &built.carrier_b64,
                    ReaderActionRequest::AskQuestion {
                        sql: fx.supported_question_sql.clone(),
                    },
                );
                assert_ask_question_requires_evidence(
                    &res,
                    &format!("unverified {kind:?} claim without verified witness"),
                );
            }

            // 2. Forged CoverageWitness with matching claim.witness_digest but tampered content digest.
            let forged_content = build_pr01_carrier_with_full_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |segments, claims, extra_pinned| {
                    mutate_silver_claim_witness(claims, extra_pinned, |claim, entry| {
                        entry.witness.covered_content_digests = vec!["f".repeat(64)];
                        entry.witness.witness_digest = None;
                        let forged_wd = witness_digest_hex(&entry.witness).expect("forged digest");
                        entry.witness.witness_digest = Some(forged_wd.clone());
                        claim.witness_digest = Some(forged_wd);
                    });
                    let silver = segments
                        .iter_mut()
                        .find(|s| s.layer == Layer::Silver)
                        .expect("silver segment");
                    silver.content_ref = ContentRef::Local {
                        content_digest: "f".repeat(64),
                        byte_length: 64,
                    };
                },
            );
            let (_, res_forged) = invoke_reader_op(
                &forged_content.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql.clone(),
                },
            );
            assert_ask_question_requires_evidence(
                &res_forged,
                "forged witness with tampered coveredContentDigests",
            );

            // 3. Unauthenticated Attested claim in keyless offline reader -> RequiresEvidence.
            let attested_claim = build_pr01_carrier_with_full_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |_, claims, extra_pinned| {
                    mutate_silver_claim_witness(claims, extra_pinned, |claim, entry| {
                        claim.establishment_kind = EstablishmentKind::Attested;
                        entry.witness.authority_ref.authority_kind = AuthorityKind::Attested;
                        entry.witness.witness_digest = None;
                        let wd = witness_digest_hex(&entry.witness).expect("attested digest");
                        entry.witness.witness_digest = Some(wd.clone());
                        claim.witness_digest = Some(wd);
                    });
                },
            );
            let (_, res_attested) = invoke_reader_op(
                &attested_claim.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_ask_question_requires_evidence(
                &res_attested,
                "unauthenticated Attested claim in keyless offline reader",
            );
        }

        /// Regression (`CR2-3`): Invalid or tampered reconstruction proofs (`HistoryUnavailable`
        /// or forged `LocalReconstruction` receipts) must fail closed with `RequiresEvidence`.
        #[test]
        fn cr2_3_ask_question_refuses_invalid_reconstruction_proofs() {
            let fx = load_fixture().complete_history_pr01;

            // 1. Valid witness paired with HistoryUnavailable proof -> RequiresEvidence.
            let history_unavail = build_pr01_carrier_with_full_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |_, claims, extra_pinned| {
                    mutate_silver_claim_witness(claims, extra_pinned, |_, entry| {
                        entry.proof = WasmWitnessProof::HistoryUnavailable {
                            detail: "history omitted".to_owned(),
                        };
                    });
                },
            );
            let (_, res_unavail) = invoke_reader_op(
                &history_unavail.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql.clone(),
                },
            );
            assert_ask_question_requires_evidence(
                &res_unavail,
                "valid witness with HistoryUnavailable proof",
            );

            // 2. Valid witness with tampered LocalReconstruction receipt -> RequiresEvidence.
            let tampered_receipt = build_pr01_carrier_with_full_override(
                &fx.namespace,
                &fx.relation,
                &fx.files,
                true,
                &[],
                |_, claims, extra_pinned| {
                    mutate_silver_claim_witness(claims, extra_pinned, |claim, entry| {
                        let ts_digest = "7".repeat(64);
                        entry.witness.authority_ref.trust_snapshot_digest = Some(ts_digest.clone());
                        entry.witness.witness_digest = None;
                        let new_wd = witness_digest_hex(&entry.witness).expect("rehash witness");
                        entry.witness.witness_digest = Some(new_wd.clone());
                        claim.witness_digest = Some(new_wd);
                        let mut proof = OfflineTrustVerifier::build_reconstruction_proof(
                            &entry.witness,
                            &ts_digest,
                            "offline-reader:local",
                            "1".repeat(64),
                            &["2".repeat(64)],
                            &entry.witness.covered_content_digests,
                        )
                        .expect("build forged reconstruction proof");
                        proof.reconstruction_receipt_digest = "0".repeat(64);
                        entry.proof = WasmWitnessProof::LocalReconstruction { proof };
                    });
                },
            );
            let (_, res_tampered) = invoke_reader_op(
                &tampered_receipt.carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: fx.supported_question_sql,
                },
            );
            assert_ask_question_requires_evidence(
                &res_tampered,
                "tampered LocalReconstruction proof receipt",
            );
        }

        fn build_float64_sum_catalog(
            relation: &str,
        ) -> (Vec<u8>, Vec<u8>, String, String, BranchRelationSchema) {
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
                                "physicalType": "Float64",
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
            let evidence_digest =
                domain_digest_hex("ken.evidence-catalog/v1", &evidence_catalog_val)
                    .expect("evidence catalog digest");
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
                        semantic_type: SemanticType::Binary64Finite,
                        unit: Some("count".to_owned()),
                        currency: None,
                        temporal_role: None,
                    },
                ],
            };
            (
                serde_json::to_vec(&base_catalog_val).expect("base catalog json"),
                serde_json::to_vec(&evidence_catalog_val).expect("evidence catalog json"),
                base_digest,
                evidence_digest,
                branch_schema,
            )
        }

        fn build_float64_sum_ir(relation: &str) -> QueryIr {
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
                        semantic_type: SemanticType::Binary64Finite,
                    }),
                    semantic_type: SemanticType::Binary64Finite,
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
                            semantic_type: SemanticType::Binary64Finite,
                        },
                        semantic_type: SemanticType::Binary64Finite,
                    },
                ],
            };
            QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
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

        /// Regression (`CR2-4`): `AskQuestion` must pass `ctx.field_types` into the demand
        /// derivation `FootprintRequest` so `SUM(value)` over a `Float64` field resolves to
        /// `SemanticType::Binary64Finite` and is admitted (`Established`) when the Silver
        /// segment provides verified `Binary64Finite` coverage.
        #[test]
        fn cr2_4_ask_question_admits_sum_over_float64_field_with_binary64_coverage() {
            let namespace = "cr2-4-float64-sum";
            let relation = "items";
            let files = vec![FixtureFile {
                logical_name: "history/items.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"fact_id":"r1","run":"run-a","seq":1,"kind":"assert","observed_at":1000,"effective_at":1000,"payload":{"group":"g1","value":10.5}}"#.to_owned(),
                    r#"{"fact_id":"r1","run":"run-a","seq":2,"kind":"assert","observed_at":2000,"effective_at":2000,"payload":{"group":"g1","value":15.25}}"#.to_owned(),
                    r#"{"fact_id":"r2","run":"run-a","seq":3,"kind":"assert","observed_at":3000,"effective_at":3000,"payload":{"group":"g2","value":20.5}}"#.to_owned(),
                ],
            }];

            let (fs, capture_inputs, cut_files) = mount_pr01_cut(&files);
            let cut_manifest = capture_manifest(&fs, namespace, &capture_inputs).expect("capture");
            let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve cut");
            let (base_json, evidence_json, base_digest, evidence_digest, branch_schema) =
                build_float64_sum_catalog(relation);
            let ir = build_float64_sum_ir(relation);
            let (expected_result_digest, expected_lineage_refs, derivation_digest) =
                execute_pr01_baseline(&resolved, relation, &ir, &base_digest, &branch_schema);
            let profile_digest = profile_digest_hex(NumericProfile::Binary64FiniteV1)
                .expect("binary64 profile digest");

            let (segments, coverage_claims, extra_pinned) =
                build_pr01_coverage_and_pinned(&Pr01CoverageArgs {
                    namespace,
                    relation,
                    branch_schema: &branch_schema,
                    base_catalog_digest: &base_digest,
                    evidence_catalog_digest: &evidence_digest,
                    numeric_profile_id: KEN_BINARY64_PROFILE_ID,
                    numeric_profile_digest: &profile_digest,
                    cut_manifest: &cut_manifest,
                    fs: &fs,
                    cut_id: &resolved.cut_id,
                    expected_result_digest: &expected_result_digest,
                    complete_history: true,
                    restricted_canaries: &[],
                });
            let coverage_manifest_val = json!({
                "format": "ken.coverage-manifest/v1",
                "namespace": namespace,
                "cutDigest": resolved.cut_id,
                "segments": segments,
                "coverageClaims": coverage_claims,
            });
            let (_, _, carrier_b64) =
                build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
                    BaselineCarrierInputs {
                        query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
                        base_catalog_json: base_json,
                        evidence_catalog_json: evidence_json,
                        numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                            profile: KEN_BINARY64_PROFILE_ID.to_owned(),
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
                        coverage_manifest_json: serde_json::to_vec(&coverage_manifest_val)
                            .expect("coverage manifest json"),
                        cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                            .expect("cut manifest jcs")
                            .into_bytes(),
                        cut_files,
                        expected_result_json: serde_json::to_vec(&json!({
                            "resultDigest": expected_result_digest,
                            "derivationDigest": derivation_digest,
                        }))
                        .expect("expected result json"),
                        expected_lineage_json: serde_json::to_vec(&json!({
                            "lineageRefs": expected_lineage_refs,
                        }))
                        .expect("expected lineage json"),
                    },
                    extra_pinned,
                    &WasmLimits::default(),
                )
                .expect("build Float64 PR01 carrier");

            let (_, asked) = invoke_reader_op(
                &carrier_b64,
                ReaderActionRequest::AskQuestion {
                    sql: "SELECT group, SUM(value) AS total FROM items WHERE group = 'g1' GROUP BY group ORDER BY group ASC".to_owned(),
                },
            );
            assert_eq!(
                asked.evidence_coverage_status,
                ReaderCoverageStatus::Established,
                "SUM over Float64 field with verified Binary64Finite coverage must be admitted"
            );
            assert_eq!(asked.rows.len(), 1);
            assert_eq!(asked.rows[0].fields["group"].as_str(), Some("g1"));
            assert_eq!(asked.rows[0].fields["total"].as_f64(), Some(15.25));
        }
    }
}
