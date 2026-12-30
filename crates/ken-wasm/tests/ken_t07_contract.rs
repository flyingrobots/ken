//! Acceptance contract tests for `T07` — Reference execution path for WebAssembly
//! (`RFC 13 §5`, `PR06`, `ADR 0004`, `flyingrobots/ken#99`).
//!
//! Structured into `ken_t07_contract::golden` and `ken_t07_contract::boundary` so:
//! - `cargo test -p ken-wasm --test ken_t07_contract`
//! - `cargo test -p ken-wasm --test ken_t07_contract ken_t07_contract::golden`
//! - `cargo test -p ken-wasm --test ken_t07_contract ken_t07_contract::boundary`
//!
//! When the optional `wasm32-unknown-unknown` target and `node` are available (or
//! strictly enforced when `KEN_REQUIRE_WASM_RUNTIME=1`), every probe also compiles
//! `ken-wasm` to `wasm32-unknown-unknown`, audits the `.wasm` binary for zero host
//! imports, executes the exact same UTF-8 request bytes inside the headless Node
//! WebAssembly runtime fixture (`tools/wasm/headless-runner.mjs`), and asserts
//! byte-for-byte identical canonical JCS responses against native Rust execution.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t07_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Mutex, OnceLock};
    use std::time::Duration;

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, EntryAvailabilityV2,
        ParentRefV2, encode_carrier_v2, export_bundle_v2,
    };
    use ken_canon::{ExactInt, domain_digest_hex};
    use ken_compiler::containment::{CutBoundSegmentStore, SegmentRow};
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageManifest,
        CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceSubject,
        PopulationDomain, SegmentDescriptor, TypedFieldRef, WitnessCheckResult,
        manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey,
        trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
        Expr, GroupKey, Layer, LiteralValue, Measure, NullsOrder, ProjectedField, QueryIr,
        QueryNode, RelationRef, SemanticType, SortDirection, SortKey, query_ir_digest_hex,
    };
    use ken_delta::{
        BRANCH_DELTA_VERSION, BranchDeltaExplanation, BranchDeltaStatus, BranchMeasureAttribution,
        BranchReceipt, BranchReceiptDigest, BranchSilverTransition, BranchTransitionKind,
        CanonicalAdditiveDelta, compute_branch_delta_digest_hex,
        verify_branch_receipt_with_expected_digest,
    };
    use ken_exec::{
        BranchCutProvider, BranchRelationSchema, ExecContext, ExecutionMetadata, Row, Value,
        canonical_result_digest_hex, decode_silver_rows, emit_derivation_receipt,
        execute_with_budget, verify_derivation_receipt,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, CaptureInput, CutFileSource, OverlayBinding,
        PARLEY_PROVIDER_KIND, build_source_history_inventory_from_cut, capture_manifest,
        pin_authoritative_inventory, resolve_verified_cut, scan_verified_cut,
        serialize_assertion_overlay_jcs, serialize_authoritative_inventory_jcs,
        serialize_manifest_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID,
        NumericProfile, profile_digest_hex,
    };
    use ken_wasm::{
        ABI_ERR_LENGTH_MISMATCH, ABI_ERR_UNKNOWN_BUFFER, ABI_OK, CarrierExecutionProfileDoc,
        CarrierNumericProfileDoc, CarrierResolutionProfileDoc, CarrierSegmentRowsDoc,
        ExecuteQueryRequest, ExecuteQueryResult, InspectCarrierResult, ListProfilesResult,
        MAX_ABI_BUFFER_BYTES, ReplayScenarioRequest, ReplayScenarioResult, ScenarioCarrierInputs,
        WASM_ABI_VERSION, WASM_REQUEST_VERSION, WASM_RESPONSE_VERSION, WasmAdmittedPlan,
        WasmClaimVerificationInput, WasmDeltaStrategy, WasmDisclosurePolicy, WasmErrorCode,
        WasmInspectError, WasmLimits, WasmOperation, WasmRequest, WasmRequestBudgetOverrides,
        WasmResponse, WasmVerifierKey, WasmWitnessProof, WireRowInput,
        build_scenario_carrier_v2_base64, decode_base64_bounded, encode_base64,
        execute_request_bytes, execute_request_bytes_with_cancel_arc, inspect_wasm_module,
        ken_wasm_abi_version, ken_wasm_alloc, ken_wasm_dealloc, ken_wasm_execute,
        ken_wasm_live_allocations, ken_wasm_live_bytes, ken_wasm_response_free,
        ken_wasm_response_len, ken_wasm_response_ptr, replay_scenario_from_carrier_with_cancel_arc,
        safe_abi_roundtrip, tagged_binary64_json, tagged_int_json, verify_zero_host_imports,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};

    const PR06_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr06_wasm_reference_cases.json");

    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const PARENT_ARTIFACT_DIGEST: &str =
        "895a199081f1bc2607f066584ca22bfbdc5430a95e9a6080ba2806c0e6a52b11";
    const BASE_CATALOG_DIGEST: &str =
        "455637dd1f608f22e953bb118bd942638ab03d0c70c004bf9f2e81ed5e9faf9a";
    const KEY_ID: &str = "key-t07-offline";
    const KEY_SECRET_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    /// Serializes direct native C-ABI allocation table tests so parallel Rust test
    /// threads do not observe each other's in-flight `ALLOC_TABLE` counts.
    static ABI_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Cached compiled `ken_wasm.wasm` path when the optional `wasm32-unknown-unknown`
    /// target and `node` runtime are available on the machine.
    static COMPILED_WASM: OnceLock<Option<PathBuf>> = OnceLock::new();

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureProfile {
        id: String,
        kind: String,
    }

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
        seq: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Restore10Fixture {
        namespace: String,
        relation: String,
        authorization_scope: String,
        scenario_id: String,
        files: Vec<FixtureFile>,
        targets: Vec<FixtureTarget>,
        expected_baseline_totals: BTreeMap<String, String>,
        expected_branch_totals: BTreeMap<String, String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExactIntProbe {
        input_a: String,
        input_b: String,
        expected_sum: String,
        js_narrowed_wrong_value: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RationalProbe {
        values: Vec<String>,
        expected_avg_num: String,
        expected_avg_den: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct NegZeroProbe {
        literal: String,
        expected_normalized: i64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct NumericProbes {
        exact_int_above_safe: ExactIntProbe,
        exact_rational: RationalProbe,
        binary64_negative_zero: NegZeroProbe,
        binary64_non_finite_literals: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BudgetProbe {
        max_exact_ops: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr06Fixture {
        authority_id: String,
        audience: String,
        evaluation_time: String,
        expected_profiles: Vec<FixtureProfile>,
        baseline_restore_10: Restore10Fixture,
        numeric_probes: NumericProbes,
        unknown_profiles: Vec<String>,
        budget_exhaustion: BudgetProbe,
        stress_iterations: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HeadlessWasmEnvelope {
        response_base64: String,
        wasm_build_id: String,
        imports: Vec<JsonValue>,
        exports: Vec<JsonValue>,
        abi_version: u32,
        live_allocations_after: u32,
        live_bytes_after: usize,
        peak_live_bytes: usize,
        linear_memory_bytes: usize,
        elapsed_ms: f64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HeadlessStressEnvelope {
        response_base64: String,
        wasm_build_id: String,
        imports: Vec<JsonValue>,
        iterations: usize,
        live_allocations_after: u32,
        live_bytes_after: usize,
        max_peak_live_bytes: usize,
        initial_linear_bytes: usize,
        after_first_linear_bytes: usize,
        final_linear_bytes: usize,
        total_elapsed_ms: f64,
    }

    fn load_fixture() -> Pr06Fixture {
        serde_json::from_str(PR06_FIXTURE_JSON).expect("parse pr06_wasm_reference_cases.json")
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn require_wasm_runtime() -> bool {
        matches!(
            std::env::var("KEN_REQUIRE_WASM_RUNTIME").as_deref(),
            Ok("1" | "true" | "TRUE")
        )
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

        if has_wasm_std(Path::new("rustc")) {
            return None; // current PATH rustc already has wasm32-unknown-unknown
        }
        None
    }

    fn node_available() -> bool {
        Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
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
    /// silently validate against a stale prebuilt `.wasm` artifact.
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
                "KEN_REQUIRE_WASM_RUNTIME=1 set but optional wasm32-unknown-unknown target is not installed (refusing to silently use a stale prebuilt .wasm; set KEN_ALLOW_PREBUILT_WASM=1 or KEN_PREBUILT_WASM_PATH to opt in explicitly)".to_owned(),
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
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 set but `node` is not available"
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
                    let explicit_prebuilt = explicit_prebuilt_wasm_path();
                    return match resolve_missing_wasm_target(
                        require_wasm_runtime(),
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

                // Use a dedicated target subdir so parallel `cargo test` never contends on target/.
                let wasm_target_dir = root.join("target/t07-wasm-contract");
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
                    .expect("spawn cargo build for wasm32-unknown-unknown");
                assert!(
                    status.success(),
                    "failed to compile ken-wasm for wasm32-unknown-unknown"
                );
                let built = wasm_target_dir.join("wasm32-unknown-unknown/release/ken_wasm.wasm");
                assert!(
                    built.is_file(),
                    "expected wasm artifact at {}",
                    built.display()
                );
                Some(built)
            })
            .as_ref()
    }

    fn run_headless_wasm_envelope(
        wasm_path: &Path,
        req_bytes: &[u8],
        cancelled: bool,
    ) -> HeadlessWasmEnvelope {
        let runner = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut cmd = Command::new("node");
        cmd.arg(&runner).arg(wasm_path).arg("envelope");
        if cancelled {
            cmd.arg("--cancelled");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn headless-runner.mjs");
        {
            let stdin = child.stdin.as_mut().expect("stdin pipe");
            stdin.write_all(req_bytes).expect("write request bytes");
        }
        let output = child.wait_with_output().expect("wait headless-runner.mjs");
        assert!(
            output.status.success(),
            "headless-runner.mjs failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("parse headless envelope JSON")
    }

    fn run_headless_worker_cancel(wasm_path: &Path, req_bytes: &[u8]) -> HeadlessWasmEnvelope {
        let runner = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut child = Command::new("node")
            .arg(&runner)
            .arg(wasm_path)
            .arg("worker-cancel")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn headless-runner.mjs worker-cancel");
        {
            let stdin = child.stdin.as_mut().expect("stdin pipe");
            stdin.write_all(req_bytes).expect("write request bytes");
        }
        let output = child.wait_with_output().expect("wait worker-cancel");
        assert!(
            output.status.success(),
            "headless worker-cancel failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("parse worker-cancel JSON")
    }

    fn run_headless_stress(
        wasm_path: &Path,
        req_bytes: &[u8],
        iterations: usize,
    ) -> HeadlessStressEnvelope {
        let runner = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut child = Command::new("node")
            .arg(&runner)
            .arg(wasm_path)
            .arg("stress")
            .arg(iterations.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn headless-runner.mjs stress");
        {
            let stdin = child.stdin.as_mut().expect("stdin pipe");
            stdin.write_all(req_bytes).expect("write request bytes");
        }
        let output = child.wait_with_output().expect("wait stress");
        assert!(
            output.status.success(),
            "headless stress failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("parse stress JSON")
    }

    /// Executes `req_bytes` through:
    /// 1. Native `ken_wasm_core::execute_request_bytes`
    /// 2. Native tracked C-ABI `ken_wasm::safe_abi_roundtrip`
    /// 3. Compiled `ken_wasm.wasm` inside the headless Node WebAssembly runtime (when
    ///    `wasm32-unknown-unknown` + `node` are available, or strictly required via
    ///    `KEN_REQUIRE_WASM_RUNTIME=1`)
    ///
    /// Asserts exact **byte-for-byte canonical JCS equality** across all three paths and
    /// zero retained buffers after every invocation.
    fn execute_parity(
        req_bytes: &[u8],
        cancelled: bool,
    ) -> (Vec<u8>, Option<HeadlessWasmEnvelope>) {
        let native = execute_request_bytes(req_bytes, &AtomicBool::new(cancelled));

        let abi_bytes = {
            let _guard = ABI_TEST_LOCK.lock().expect("abi lock");
            let out = safe_abi_roundtrip(req_bytes, cancelled).expect("safe_abi_roundtrip");
            assert_eq!(
                ken_wasm_live_allocations(),
                0,
                "native C-ABI retained live allocations after roundtrip"
            );
            assert_eq!(
                ken_wasm_live_bytes(),
                0,
                "native C-ABI retained live bytes after roundtrip"
            );
            out
        };
        assert_eq!(
            native, abi_bytes,
            "native adapter and C-ABI roundtrip bytes must match identically"
        );

        let headless = ensure_compiled_wasm().map(|wasm_path| {
            let env = run_headless_wasm_envelope(wasm_path, req_bytes, cancelled);
            assert_eq!(env.abi_version, WASM_ABI_VERSION);
            assert_eq!(env.wasm_build_id.len(), 64);
            assert!(env.exports.len() >= 14);
            assert!(
                env.imports.is_empty(),
                "compiled WASM declared host imports: {:?}",
                env.imports
            );
            assert_eq!(
                env.live_allocations_after, 0,
                "WASM leaked live allocations"
            );
            assert_eq!(env.live_bytes_after, 0, "WASM leaked live bytes");
            assert!(env.peak_live_bytes > 0, "expected non-zero peak live bytes");
            assert!(env.linear_memory_bytes > 0);
            assert!(env.elapsed_ms >= 0.0);

            let wasm_resp = decode_base64_bounded(&env.response_base64, 16 * 1024 * 1024)
                .expect("decode headless response base64");
            assert_eq!(
                native,
                wasm_resp,
                "native vs headless WASM canonical response mismatch!\nnative: {}\nwasm:   {}",
                String::from_utf8_lossy(&native),
                String::from_utf8_lossy(&wasm_resp)
            );
            env
        });

        (native, headless)
    }

    fn build_grouped_sum_ir(relation: &str, profile: NumericProfile) -> QueryIr {
        let val_ty = match profile {
            NumericProfile::ExactV1 => SemanticType::ExactInt,
            NumericProfile::Binary64FiniteV1 => SemanticType::Binary64Finite,
        };
        let scan = QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: relation.to_owned(),
                schema_digest: None,
            },
        };
        let grouped = QueryNode::Group {
            input: Box::new(scan),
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
                    semantic_type: val_ty,
                }),
                semantic_type: val_ty,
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
                        semantic_type: val_ty,
                    },
                    semantic_type: val_ty,
                },
            ],
        };
        let sorted = QueryNode::Sort {
            input: Box::new(projected),
            keys: vec![SortKey {
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: sorted,
            parameters: BTreeMap::new(),
            numeric_profile: profile.id().to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    struct CarrierBuildOptions {
        bronze_segment_id: Option<String>,
        extra_bronze_segments: usize,
        extra_silver_segment_rows: usize,
        query_ir_override: Option<QueryIr>,
        tamper_base_catalog_bytes: Option<Vec<u8>>,
        tamper_evidence_catalog_bytes: Option<Vec<u8>>,
        resolution_profile_resolver_version: Option<String>,
        coverage_manifest_resolver_version: Option<String>,
    }

    impl Default for CarrierBuildOptions {
        fn default() -> Self {
            Self {
                bronze_segment_id: Some("seg-bronze".to_owned()),
                extra_bronze_segments: 0,
                extra_silver_segment_rows: 0,
                query_ir_override: None,
                tamper_base_catalog_bytes: None,
                tamper_evidence_catalog_bytes: None,
                resolution_profile_resolver_version: None,
                coverage_manifest_resolver_version: None,
            }
        }
    }

    fn build_canonical_catalog_pair_json(
        relation: &str,
        profile: NumericProfile,
    ) -> (Vec<u8>, Vec<u8>, String, String) {
        let value_physical_type = match profile {
            NumericProfile::ExactV1 => "Int64",
            NumericProfile::Binary64FiniteV1 => "Float64",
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
                        "group": {
                            "nullable": false,
                            "domain": null,
                            "roles": ["public"]
                        },
                        "value": {
                            "nullable": false,
                            "domain": null,
                            "roles": ["public"]
                        }
                    }
                }
            },
            "relationships": {}
        });
        let evidence_digest = domain_digest_hex("ken.evidence-catalog/v1", &evidence_catalog_val)
            .expect("evidence catalog digest");

        (
            serde_json::to_vec(&base_catalog_val).expect("base catalog json"),
            serde_json::to_vec(&evidence_catalog_val).expect("evidence catalog json"),
            base_digest,
            evidence_digest,
        )
    }

    /// Packages the PR06 baseline-15 / restore-10 dataset into a complete, offline-verified
    /// `.ken` v2 binary carrier for the given `NumericProfile`, returning
    /// `(artifact_digest, carrier_bytes, carrier_base64, ReplayScenarioRequest)`.
    fn build_restore_10_carrier(
        fixture: &Pr06Fixture,
        profile: NumericProfile,
    ) -> (String, Vec<u8>, String, ReplayScenarioRequest) {
        build_restore_10_carrier_with_options(fixture, profile, CarrierBuildOptions::default())
    }

    #[allow(clippy::too_many_lines)]
    fn build_restore_10_carrier_with_options(
        fixture: &Pr06Fixture,
        profile: NumericProfile,
        options: CarrierBuildOptions,
    ) -> (String, Vec<u8>, String, ReplayScenarioRequest) {
        let ds = &fixture.baseline_restore_10;
        let val_ty = match profile {
            NumericProfile::ExactV1 => SemanticType::ExactInt,
            NumericProfile::Binary64FiniteV1 => SemanticType::Binary64Finite,
        };

        let (base_cat_json_valid, ev_cat_json_valid, base_cat_digest, ev_cat_digest) =
            build_canonical_catalog_pair_json(&ds.relation, profile);

        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        let root = "/cut";
        let mut capture_inputs = Vec::new();
        let mut raw_cut_files = BTreeMap::new();

        for file in &ds.files {
            let full = format!("{root}/{}", file.logical_name);
            if let Some((parent, _)) = full.rsplit_once('/')
                && !parent.is_empty()
            {
                fs.create_dir_all(parent, Access::Default)
                    .expect("create dir");
            }
            let mut bytes = Vec::new();
            for line in &file.lines {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
            }
            fs.create_new(&full, &bytes, Access::Default)
                .expect("write file");
            raw_cut_files.insert(file.logical_name.clone(), bytes);
            capture_inputs.push(CaptureInput {
                logical_name: file.logical_name.clone(),
                path: full,
                source: file.source,
            });
        }

        let inventory =
            pin_authoritative_inventory(&fs, &ds.namespace, &fixture.authority_id, &capture_inputs)
                .expect("pin inventory");
        let cut_manifest =
            capture_manifest(&fs, &ds.namespace, &capture_inputs).expect("capture manifest");
        let scanned = scan_verified_cut(&fs, root, &cut_manifest).expect("scan cut");
        let source_history = build_source_history_inventory_from_cut(
            &fs,
            root,
            &inventory,
            &cut_manifest,
            &ds.relation,
        )
        .expect("source history");

        let scope_binding =
            ScopeBinding::new(&fixture.audience, &ds.authorization_scope).expect("scope binding");
        let overlay = AssertionOverlay::new(
            &ds.scenario_id,
            OverlayBinding {
                base_cut_digest: scanned.cut_id.clone(),
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: ds.namespace.clone(),
                relation: ds.relation.clone(),
                scope_digest: scope_binding.scope_digest().to_owned(),
            },
            ds.targets
                .iter()
                .map(|t| {
                    AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq).expect("valid target")
                })
                .collect(),
        )
        .expect("assertion overlay");

        let query_ir = options
            .query_ir_override
            .unwrap_or_else(|| build_grouped_sum_ir(&ds.relation, profile));
        let query_ir_digest = query_ir_digest_hex(&query_ir).expect("ir digest");
        let num_digest = profile_digest_hex(profile).expect("profile digest");

        let branch_schema = BranchRelationSchema {
            relation: ds.relation.clone(),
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
                    semantic_type: val_ty,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ],
        };

        // Independently compute expected baseline receipt via native executor.
        let resolved_baseline =
            resolve_verified_cut(&fs, root, &cut_manifest).expect("resolve baseline");
        let exec_ctx = ExecContext::with_scopes([ds.relation.clone()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let baseline_silver_rows = decode_silver_rows(
            &resolved_baseline.rows,
            &branch_schema,
            &mut tracker,
            &exec_ctx,
        )
        .expect("decode silver");
        let provider =
            BranchCutProvider::for_baseline(&scanned.cut_id, &ds.relation, baseline_silver_rows);
        let plan = AdmittedPlan {
            query_ir_digest,
            cut_digest: scanned.cut_id.clone(),
            catalog_digest: base_cat_digest.clone(),
            obligations: Vec::new(),
        };
        let baseline_rows = execute_with_budget(
            &plan,
            &query_ir,
            &provider,
            &exec_ctx,
            ExactBudget::default(),
        )
        .expect("execute baseline");
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &query_ir,
            &exec_ctx,
            &baseline_rows,
            ExecutionMetadata {
                invocation_id: "ken-wasm-deterministic".to_owned(),
                physical_plan_id: "ken-wasm-in-memory".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("emit baseline receipt");

        // Build offline trust snapshot and signed coverage witnesses.
        let verifier_id = "ken.verifier/v1";
        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, KEY_SECRET_HEX)
            .expect("register key");

        let mut trust_snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "snap-t07".to_owned(),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2027-12-31T23:59:59Z".to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: fixture.authority_id.clone(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![
                        AuthorityKind::Attested,
                        AuthorityKind::Reconstructed,
                    ],
                    allowed_verifier_profiles: vec![verifier_id.to_owned()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![ds.namespace.clone()],
                    allowed_audiences: vec![fixture.audience.clone()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![ds.relation.clone()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::ResolutionHistory,
                    ],
                    allowed_scope_digests: Vec::new(),
                },
                pinned_keys: vec![TrustedKey {
                    key_id: KEY_ID.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                revoked: false,
            }],
            revoked_issuers: vec![],
            revoked_key_ids: vec![],
            snapshot_digest: None,
        };
        let trust_digest = trust_snapshot_digest_hex(&trust_snapshot).expect("trust digest");
        trust_snapshot.snapshot_digest = Some(trust_digest.clone());

        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: ds.namespace.clone(),
            native_cut_digest: scanned.cut_id.clone(),
            resolver_version: options
                .coverage_manifest_resolver_version
                .unwrap_or_else(|| RESOLVER_VERSION.to_owned()),
            catalog_digest: base_cat_digest,
            evidence_catalog_digest: Some(ev_cat_digest),
            numeric_profile_id: profile.id().to_owned(),
            numeric_profile_digest: num_digest.clone(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope_binding.scope_digest().to_owned(),
        };

        let sample_row_map = BTreeMap::from([
            ("group".to_owned(), CanonicalValue::String("g1".to_owned())),
            (
                "value".to_owned(),
                CanonicalValue::ExactInt(ExactInt::parse("15").expect("15")),
            ),
        ]);
        let mut silver_row_maps = vec![sample_row_map.clone()];
        for idx in 0..options.extra_silver_segment_rows {
            silver_row_maps.push(BTreeMap::from([
                (
                    "group".to_owned(),
                    CanonicalValue::String(format!("g-pad-{idx:04}")),
                ),
                (
                    "value".to_owned(),
                    CanonicalValue::ExactInt(ExactInt::parse("1").expect("1")),
                ),
            ]));
        }
        let mut store =
            CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, &ds.namespace, &scanned.cut_id)
                .expect("store");
        let (silver_digest, silver_len) = store
            .register_segment_rows(
                "seg-silver",
                silver_row_maps
                    .iter()
                    .map(|m| SegmentRow { values: m.clone() })
                    .collect(),
            )
            .expect("register silver");
        let bronze_digest = source_history
            .canonical_digest_hex()
            .expect("bronze digest");

        let unrestricted_domain = PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        };
        let make_claim = |wid: &str, layer: Layer, kind: CompletenessKind, content_digest: &str| {
            let mut w = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: wid.to_owned(),
                subject: subject.clone(),
                layer,
                relation: ds.relation.clone(),
                claim_kind: kind,
                domain: unrestricted_domain.clone(),
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![content_digest.to_owned()],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: fixture.authority_id.clone(),
                    verifier_profile_id: verifier_id.to_owned(),
                    trust_snapshot_digest: Some(trust_digest.clone()),
                    valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                    valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                },
                instantiated_requirement_digest: None,
                derivation_digest: None,
                witness_digest: None,
                signatures: vec![],
                metadata: None,
            };
            let wd = witness_digest_hex(&w).expect("wd");
            w.witness_digest = Some(wd.clone());
            let att = OfflineTrustVerifier::sign_attestation(
                &w,
                &trust_digest,
                &fixture.audience,
                KEY_ID,
                KEN_HMAC_SHA256_ALG,
                KEY_SECRET_HEX,
            )
            .expect("sign");
            (
                wd,
                WasmClaimVerificationInput {
                    witness: w,
                    proof: WasmWitnessProof::Attestation { proof: att },
                },
            )
        };

        let (silver_wd, silver_claim) = make_claim(
            "w-silver",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            &silver_digest,
        );
        let (bronze_wd, bronze_claim) = make_claim(
            "w-bronze",
            Layer::Bronze,
            CompletenessKind::ResolutionHistory,
            &bronze_digest,
        );

        let make_seg = |id: &str, layer: Layer, kind: CompletenessKind, d: String, len: u64| {
            SegmentDescriptor {
                segment_id: id.to_owned(),
                layer,
                relation: ds.relation.clone(),
                grain: vec!["group".to_owned()],
                fields: branch_schema.fields.clone(),
                domain: unrestricted_domain.clone(),
                temporal_axis: None,
                completeness_kind: kind,
                content_ref: ContentRef::Local {
                    content_digest: d,
                    byte_length: len,
                },
            }
        };

        let mut segments = Vec::new();
        let mut coverage_claims = Vec::new();
        let mut claims_map = BTreeMap::new();

        if let Some(bronze_seg_id) = &options.bronze_segment_id {
            segments.push(make_seg(
                bronze_seg_id,
                Layer::Bronze,
                CompletenessKind::ResolutionHistory,
                bronze_digest.clone(),
                silver_len,
            ));
            coverage_claims.push(CoverageClaim {
                claim_id: "claim:bronze".to_owned(),
                segment_id: bronze_seg_id.clone(),
                witness_digest: Some(bronze_wd),
                establishment_kind: EstablishmentKind::Attested,
            });
            claims_map.insert("claim:bronze".to_owned(), bronze_claim);
        }
        for idx in 0..options.extra_bronze_segments {
            segments.push(make_seg(
                &format!("seg-bronze-extra-{idx:04}"),
                Layer::Bronze,
                CompletenessKind::ResolutionHistory,
                bronze_digest.clone(),
                silver_len,
            ));
        }

        segments.push(make_seg(
            "seg-silver",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            silver_digest,
            silver_len,
        ));
        coverage_claims.push(CoverageClaim {
            claim_id: "claim:silver".to_owned(),
            segment_id: "seg-silver".to_owned(),
            witness_digest: Some(silver_wd),
            establishment_kind: EstablishmentKind::Attested,
        });
        claims_map.insert("claim:silver".to_owned(), silver_claim);

        let mut cov_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject,
            segments,
            coverage_claims,
            issuer_id: fixture.authority_id.clone(),
            verifier_profile_id: verifier_id.to_owned(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        cov_manifest.manifest_digest = Some(manifest_digest_hex(&cov_manifest).expect("md"));

        let segments_doc = CarrierSegmentRowsDoc {
            segments: BTreeMap::from([("seg-silver".to_owned(), silver_row_maps)]),
        };

        let base_catalog_json = options
            .tamper_base_catalog_bytes
            .unwrap_or(base_cat_json_valid);
        let evidence_catalog_json = options
            .tamper_evidence_catalog_bytes
            .unwrap_or(ev_cat_json_valid);

        let (artifact_digest, carrier_bytes, carrier_b64) = build_scenario_carrier_v2_base64(
            ScenarioCarrierInputs {
                query_ir_json: serde_json::to_vec(&query_ir).expect("ir json"),
                base_catalog_json,
                evidence_catalog_json,
                numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                    profile: profile.id().to_owned(),
                    digest: Some(num_digest),
                })
                .expect("num json"),
                execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                    profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                })
                .expect("exec json"),
                resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                    resolver_version: options
                        .resolution_profile_resolver_version
                        .unwrap_or_else(|| RESOLVER_VERSION.to_owned()),
                })
                .expect("res json"),
                coverage_manifest_json: serde_json::to_vec(&cov_manifest).expect("cov json"),
                trust_snapshot_json: serde_json::to_vec(&trust_snapshot).expect("trust json"),
                cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                    .expect("cut manifest jcs")
                    .into_bytes(),
                inventory_json: serialize_authoritative_inventory_jcs(&inventory)
                    .expect("inventory jcs")
                    .into_bytes(),
                claims_json: serde_json::to_vec(&claims_map).expect("claims json"),
                segments_json: Some(serde_json::to_vec(&segments_doc).expect("segments json")),
                cut_files: raw_cut_files,
                overlay_json: serialize_assertion_overlay_jcs(&overlay)
                    .expect("overlay jcs")
                    .into_bytes(),
                baseline_receipt_json: serde_json::to_vec(&baseline_receipt)
                    .expect("baseline receipt json"),
                branch_receipt_commitment_json: br#"{"placeholder":"withheld"}"#.to_vec(),
                expected_result_json: br#"{"placeholder":"withheld"}"#.to_vec(),
                expected_lineage_json: br#"{"placeholder":"withheld"}"#.to_vec(),
            },
            &WasmLimits::default(),
        )
        .expect("build scenario carrier");

        let delta_strategy = match profile {
            NumericProfile::ExactV1 => WasmDeltaStrategy::AdditiveSum {
                grain_fields: vec!["group".to_owned()],
                group_field: "group".to_owned(),
                measure_field: "value".to_owned(),
            },
            NumericProfile::Binary64FiniteV1 => WasmDeltaStrategy::SilverDiffOnly {
                grain_fields: vec!["group".to_owned()],
            },
        };

        let replay_req = ReplayScenarioRequest {
            carrier_base64: carrier_b64.clone(),
            audience: fixture.audience.clone(),
            authorization_scope: ds.authorization_scope.clone(),
            evaluation_time: fixture.evaluation_time.clone(),
            verifier_keys: vec![WasmVerifierKey {
                key_id: KEY_ID.to_owned(),
                algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                secret_hex: KEY_SECRET_HEX.to_owned(),
            }],
            delta_strategy,
            disclosure_policy: WasmDisclosurePolicy::FullInternal,
        };

        (artifact_digest, carrier_bytes, carrier_b64, replay_req)
    }

    fn decode_response(bytes: &[u8]) -> WasmResponse {
        serde_json::from_slice(bytes).expect("decode WasmResponse JSON")
    }

    fn assert_error_response(bytes: &[u8], expected_code: WasmErrorCode) {
        let raw: JsonValue = serde_json::from_slice(bytes).expect("valid JSON error response");
        assert_eq!(
            raw.get("version").and_then(JsonValue::as_str),
            Some(WASM_RESPONSE_VERSION)
        );
        assert_eq!(raw.get("status").and_then(JsonValue::as_str), Some("error"));
        assert!(
            raw.get("result").is_none(),
            "error response must never carry a `result` field: {raw}"
        );
        let parsed = decode_response(bytes);
        match parsed {
            WasmResponse::Error { error, .. } => {
                assert_eq!(
                    error.code, expected_code,
                    "unexpected error code: {error:?}"
                );
            }
            WasmResponse::Ok { result, .. } => {
                panic!("expected error {expected_code:?}, got Ok({result})");
            }
        }
    }

    // =========================================================================
    // GOLDEN ACCEPTANCE SUITE (`ken_t07_contract::golden`)
    // =========================================================================
    pub mod golden {
        use super::*;

        /// Oracle: `flyingrobots/ken#99` Acceptance (`ken_t07_contract::golden`) and `RFC 13 §5`
        /// (`PR06`): Both numeric profile identifiers and digests exported by WASM match the
        /// native `ken-numeric` registry byte-for-byte.
        #[test]
        fn numeric_profile_registry_matches_native() {
            let fixture = load_fixture();
            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ListProfiles,
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize request");
            let (resp_bytes, _headless) = execute_parity(&req_bytes, false);

            let WasmResponse::Ok { version, result } = decode_response(&resp_bytes) else {
                panic!("expected Ok ListProfiles response");
            };
            assert_eq!(version, WASM_RESPONSE_VERSION);
            let parsed: ListProfilesResult =
                serde_json::from_value(result).expect("parse ListProfilesResult");

            assert_eq!(parsed.profiles.len(), fixture.expected_profiles.len());
            for (actual, expected) in parsed.profiles.iter().zip(&fixture.expected_profiles) {
                assert_eq!(actual.id, expected.id);
                assert_eq!(actual.kind, expected.kind);
            }
            let exact_digest = profile_digest_hex(NumericProfile::ExactV1).expect("exact digest");
            let bin64_digest =
                profile_digest_hex(NumericProfile::Binary64FiniteV1).expect("bin64 digest");
            assert_eq!(parsed.profiles[0].id, EXACT_PROFILE_ID);
            assert_eq!(parsed.profiles[0].digest, exact_digest);
            assert_eq!(parsed.profiles[1].id, KEN_BINARY64_PROFILE_ID);
            assert_eq!(parsed.profiles[1].digest, bin64_digest);
        }

        /// Oracle: `flyingrobots/ken#99` Acceptance (`ken_t07_contract::golden`) and `RFC 13 §5`
        /// (`PR06`): Native -> offline WASM -> native replay over an in-memory `.ken` v2 carrier
        /// replays the baseline (15 / 20) and restores 10 using Rust Parley-vous resolution and
        /// exact arithmetic (`bunny.exact/v1`), producing byte-identical canonical responses and
        /// verified `ken.branch-receipt/v1` commitments.
        #[test]
        fn replay_baseline_and_restore_10_exact_profile_parity() {
            let fixture = load_fixture();
            let (artifact_digest, _carrier_bytes, _b64, replay_req) =
                build_restore_10_carrier(&fixture, NumericProfile::ExactV1);

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize ReplayScenario");
            let (resp_bytes, _headless) = execute_parity(&req_bytes, false);

            let WasmResponse::Ok { result, .. } = decode_response(&resp_bytes) else {
                panic!(
                    "expected Ok ReplayScenario response, got {}",
                    String::from_utf8_lossy(&resp_bytes)
                );
            };
            let replayed: ReplayScenarioResult =
                serde_json::from_value(result).expect("parse ReplayScenarioResult");

            assert!(replayed.is_counterfactual);
            assert_eq!(replayed.carrier_artifact_digest, artifact_digest);
            assert_eq!(replayed.numeric_profile_id, EXACT_PROFILE_ID);
            assert_eq!(
                replayed.numeric_profile_digest,
                profile_digest_hex(NumericProfile::ExactV1).expect("exact digest")
            );
            assert_eq!(replayed.delta_status, BranchDeltaStatus::Explained);
            assert!(replayed.branch_delta_digest.is_some());

            // Verify baseline totals (g1 = 15, g2 = 20) using strict tagged exact integers.
            let baseline_map: BTreeMap<String, String> = replayed
                .baseline_rows
                .iter()
                .map(|r| {
                    let g = r.fields["group"].as_str().expect("group str").to_owned();
                    let t = r.fields["total"]["value"]
                        .as_str()
                        .expect("tagged ken.int/v1 total")
                        .to_owned();
                    assert_eq!(r.fields["total"]["$type"].as_str(), Some("ken.int/v1"));
                    (g, t)
                })
                .collect();
            assert_eq!(
                baseline_map,
                fixture.baseline_restore_10.expected_baseline_totals
            );

            // Verify counterfactual branch restores g1 = 10 while preserving g2 = 20.
            let branch_map: BTreeMap<String, String> = replayed
                .branch_rows
                .iter()
                .map(|r| {
                    let g = r.fields["group"].as_str().expect("group str").to_owned();
                    let t = r.fields["total"]["value"]
                        .as_str()
                        .expect("tagged ken.int/v1 total")
                        .to_owned();
                    assert_eq!(r.fields["total"]["$type"].as_str(), Some("ken.int/v1"));
                    (g, t)
                })
                .collect();
            assert_eq!(
                branch_map,
                fixture.baseline_restore_10.expected_branch_totals
            );

            // Native -> WASM -> Native verification of the emitted branch receipt!
            let expected_digest = BranchReceiptDigest::new(&replayed.branch_receipt_digest)
                .expect("valid receipt digest");
            let receipt_reverified: &BranchReceipt = &replayed.branch_receipt;
            verify_branch_receipt_with_expected_digest(
                receipt_reverified,
                expected_digest.as_str(),
            )
            .expect("native re-verification of WASM branch receipt must pass");
            assert!(receipt_reverified.is_counterfactual);
            assert_eq!(
                receipt_reverified.result_digest,
                replayed.branch_result_digest
            );
            assert_eq!(receipt_reverified.scenario_digest, replayed.scenario_digest);
        }

        /// Oracle: `RFC 13 §5` (`PR06`) and `flyingrobots/ken#99`: Both ratified numeric
        /// profiles (`bunny.exact/v1` and `ken.binary64.finite/v1`) replay the baseline and
        /// restore 10 identically across native and offline WASM with distinct profile digests.
        #[test]
        fn replay_baseline_and_restore_10_binary64_profile_parity() {
            let fixture = load_fixture();
            let (_artifact_digest, _carrier_bytes, _b64, replay_req) =
                build_restore_10_carrier(&fixture, NumericProfile::Binary64FiniteV1);

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize binary64 ReplayScenario");
            let (resp_bytes, _headless) = execute_parity(&req_bytes, false);

            let WasmResponse::Ok { result, .. } = decode_response(&resp_bytes) else {
                panic!(
                    "expected Ok binary64 ReplayScenario response, got {}",
                    String::from_utf8_lossy(&resp_bytes)
                );
            };
            let replayed: ReplayScenarioResult =
                serde_json::from_value(result).expect("parse binary64 ReplayScenarioResult");

            assert!(replayed.is_counterfactual);
            assert_eq!(replayed.numeric_profile_id, KEN_BINARY64_PROFILE_ID);
            assert_eq!(
                replayed.numeric_profile_digest,
                profile_digest_hex(NumericProfile::Binary64FiniteV1).expect("bin64 digest")
            );
            let branch_g1 = replayed
                .branch_rows
                .iter()
                .find(|r| r.fields["group"].as_str() == Some("g1"))
                .expect("g1 row");
            assert_eq!(branch_g1.fields["total"].as_f64(), Some(10.0));

            let expected_digest = BranchReceiptDigest::new(&replayed.branch_receipt_digest)
                .expect("valid receipt digest");
            verify_branch_receipt_with_expected_digest(
                &replayed.branch_receipt,
                expected_digest.as_str(),
            )
            .expect("native verification of binary64 branch receipt must pass");
        }

        /// Oracle: `RFC 13 §5` (`PR06`), `evidence-exam.md` (`PR06`), and `#99` Known failure
        /// modes: Exact integer above `2^53` (`9007199254740993 + 2 = 9007199254740995`) stays
        /// tagged `ken.int/v1` across the host boundary and is never narrowed by JS `Number`.
        #[test]
        fn exact_integer_above_2_pow_53_preserved_without_host_narrowing() {
            let fixture = load_fixture();
            let probe = &fixture.numeric_probes.exact_int_above_safe;

            let ir = build_grouped_sum_ir("bigints", NumericProfile::ExactV1);
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: Some(
                        profile_digest_hex(NumericProfile::ExactV1).expect("exact digest"),
                    ),
                    query_ir: ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: ir_digest,
                        cut_digest: "cut-pr06-bigint".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["bigints".to_owned()],
                    relation: "bigints".to_owned(),
                    column_types: BTreeMap::from([
                        ("group".to_owned(), SemanticType::String),
                        ("value".to_owned(), SemanticType::ExactInt),
                    ]),
                    rows: vec![
                        WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("g1")),
                                ("value".to_owned(), tagged_int_json(&probe.input_a)),
                            ]),
                            evidence_refs: vec!["ev-big-1".to_owned()],
                        },
                        WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("g1")),
                                ("value".to_owned(), tagged_int_json(&probe.input_b)),
                            ]),
                            evidence_refs: vec!["ev-big-2".to_owned()],
                        },
                    ],
                    carrier_base64: None,
                })),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize bigint request");
            let (resp_bytes, _headless) = execute_parity(&req_bytes, false);

            let WasmResponse::Ok { result, .. } = decode_response(&resp_bytes) else {
                panic!("expected Ok bigint response");
            };
            let out: ExecuteQueryResult =
                serde_json::from_value(result).expect("parse ExecuteQueryResult");
            assert_eq!(out.rows.len(), 1);
            assert_eq!(
                out.rows[0].fields["total"]["$type"].as_str(),
                Some("ken.int/v1")
            );
            assert_eq!(
                out.rows[0].fields["total"]["value"].as_str(),
                Some(probe.expected_sum.as_str())
            );
            assert_ne!(
                out.rows[0].fields["total"]["value"].as_str(),
                Some(probe.js_narrowed_wrong_value.as_str())
            );

            // Independently verify resultDigest against native `ken-exec` receipt verifier.
            let mut tracker = ExactTracker::new(ExactBudget::default());
            let expected_row = Row::with_evidence(
                BTreeMap::from([
                    ("group".to_owned(), Value::String("g1".to_owned())),
                    (
                        "total".to_owned(),
                        Value::ExactInt(
                            ExactBigInt::parse_str(&probe.expected_sum, &mut tracker)
                                .expect("parse expected sum"),
                        ),
                    ),
                ]),
                vec!["ev-big-1".to_owned(), "ev-big-2".to_owned()],
            );
            verify_derivation_receipt(&out.receipt, &[expected_row])
                .expect("native derivation receipt verification for 2^53+1 sum");
        }

        /// Oracle: `RFC 13 §5` (`PR06`) and `evidence-exam.md` (`PR06`): Exact `AVG` producing
        /// reduced rational `5/6` stays tagged `ken.rational/v1` with `num="5"`, `den="6"`
        /// identically across native and headless WASM.
        #[test]
        fn exact_reduced_rational_5_over_6_parity() {
            let fixture = load_fixture();
            let probe = &fixture.numeric_probes.exact_rational;

            let ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                root: QueryNode::Group {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "scores".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    keys: vec![],
                    measures: vec![Measure {
                        alias: "mean".to_owned(),
                        op: AggregateOp::Avg,
                        expr: Some(Expr::Field {
                            field_id: "value".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactRational,
                    }],
                },
                parameters: BTreeMap::new(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            };
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
            let rows: Vec<WireRowInput> = probe
                .values
                .iter()
                .enumerate()
                .map(|(i, v)| WireRowInput {
                    fields: BTreeMap::from([("value".to_owned(), tagged_int_json(v))]),
                    evidence_refs: vec![format!("ev-rat-{i}")],
                })
                .collect();

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: None,
                    query_ir: ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: ir_digest,
                        cut_digest: "cut-pr06-rational".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["scores".to_owned()],
                    relation: "scores".to_owned(),
                    column_types: BTreeMap::from([("value".to_owned(), SemanticType::ExactInt)]),
                    rows,
                    carrier_base64: None,
                })),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize rational request");
            let (resp_bytes, _headless) = execute_parity(&req_bytes, false);

            let WasmResponse::Ok { result, .. } = decode_response(&resp_bytes) else {
                panic!("expected Ok rational response");
            };
            let out: ExecuteQueryResult =
                serde_json::from_value(result).expect("parse ExecuteQueryResult");
            assert_eq!(out.rows.len(), 1);
            let mean = &out.rows[0].fields["mean"];
            assert_eq!(mean["$type"].as_str(), Some("ken.rational/v1"));
            assert_eq!(mean["num"].as_str(), Some(probe.expected_avg_num.as_str()));
            assert_eq!(mean["den"].as_str(), Some(probe.expected_avg_den.as_str()));
        }

        /// Oracle: `RFC 13 §5` (`PR06`) and `evidence-exam.md` (`PR06`): Negative zero `-0.0`
        /// under `ken.binary64.finite/v1` normalizes to positive `0` identically across native
        /// and headless WASM.
        #[test]
        fn binary64_negative_zero_normalized_to_positive_zero_parity() {
            let fixture = load_fixture();
            let neg_zero = &fixture.numeric_probes.binary64_negative_zero;

            let ir = build_grouped_sum_ir("floats", NumericProfile::Binary64FiniteV1);
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
                    numeric_profile_digest: Some(
                        profile_digest_hex(NumericProfile::Binary64FiniteV1).expect("bin64 digest"),
                    ),
                    query_ir: ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: ir_digest,
                        cut_digest: "cut-pr06-negzero".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["floats".to_owned()],
                    relation: "floats".to_owned(),
                    column_types: BTreeMap::from([
                        ("group".to_owned(), SemanticType::String),
                        ("value".to_owned(), SemanticType::Binary64Finite),
                    ]),
                    rows: vec![
                        WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("z")),
                                ("value".to_owned(), tagged_binary64_json(&neg_zero.literal)),
                            ]),
                            evidence_refs: vec!["ev-nz-1".to_owned()],
                        },
                        WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("z")),
                                ("value".to_owned(), tagged_binary64_json(&neg_zero.literal)),
                            ]),
                            evidence_refs: vec!["ev-nz-2".to_owned()],
                        },
                    ],
                    carrier_base64: None,
                })),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize negzero request");
            let (resp_bytes, _headless) = execute_parity(&req_bytes, false);

            let resp_text = std::str::from_utf8(&resp_bytes).expect("UTF-8");
            assert!(
                !resp_text.contains("-0"),
                "canonical response must normalize -0.0 to positive 0: {resp_text}"
            );
            let WasmResponse::Ok { result, .. } = decode_response(&resp_bytes) else {
                panic!("expected Ok negzero response");
            };
            let out: ExecuteQueryResult =
                serde_json::from_value(result).expect("parse ExecuteQueryResult");
            let total_f = out.rows[0].fields["total"].as_f64().expect("f64 total");
            assert_eq!(total_f.to_bits(), 0.0_f64.to_bits());
            assert_eq!(neg_zero.expected_normalized, 0);

            let expected_row = Row::with_evidence(
                BTreeMap::from([
                    ("group".to_owned(), Value::String("z".to_owned())),
                    ("total".to_owned(), Value::Binary64Finite(0.0)),
                ]),
                vec!["ev-nz-1".to_owned(), "ev-nz-2".to_owned()],
            );
            assert_eq!(
                out.result_digest,
                canonical_result_digest_hex(&[expected_row]).expect("digest")
            );
        }

        /// Oracle: `flyingrobots/ken#99` Risks & Definition of Done: Inspect the compiled `.wasm` import
        /// inventory on every build and fail closed if any undeclared host import is present.
        #[test]
        fn compiled_wasm_module_has_zero_host_imports_and_auditor_catches_injected_import() {
            // 1. Calibrate the pure-Rust import auditor on a synthetic module WITH a host import:
            //    `\0asm` v1 + Type section (1 func ()->()) + Import section (`env::now`, func 0).
            let mut module_with_import = Vec::new();
            module_with_import.extend_from_slice(b"\0asm\x01\x00\x00\x00");
            // Section 1 (Type): 1 func type () -> ()
            module_with_import.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
            // Section 2 (Import): 1 import module="env" (3), name="now" (3), kind=func(0), typeidx=0
            module_with_import.extend_from_slice(&[
                0x02, 0x0b, 0x01, 0x03, b'e', b'n', b'v', 0x03, b'n', b'o', b'w', 0x00, 0x00,
            ]);
            let audited = inspect_wasm_module(&module_with_import).expect("parse synthetic module");
            assert_eq!(audited.imports.len(), 1);
            assert_eq!(audited.imports[0].module, "env");
            assert_eq!(audited.imports[0].name, "now");
            let err = verify_zero_host_imports(&module_with_import)
                .expect_err("injected host import must be rejected");
            assert!(matches!(
                err,
                WasmInspectError::UnexpectedHostImports { count: 1, .. }
            ));

            // 2. Audit the actual compiled `ken_wasm.wasm` binary when target is installed.
            if let Some(wasm_path) = ensure_compiled_wasm() {
                let wasm_bytes = std::fs::read(wasm_path).expect("read compiled ken_wasm.wasm");
                let inv = verify_zero_host_imports(&wasm_bytes)
                    .expect("compiled ken_wasm.wasm must have zero host imports");
                assert_eq!(
                    inv.imports.len(),
                    0,
                    "imports must be empty: {:?}",
                    inv.imports
                );
                assert_eq!(inv.version, 1);
                let export_names: BTreeSet<&str> =
                    inv.exports.iter().map(|e| e.name.as_str()).collect();
                for required in [
                    "memory",
                    "ken_wasm_abi_version",
                    "ken_wasm_alloc",
                    "ken_wasm_dealloc",
                    "ken_wasm_execute",
                    "ken_wasm_response_ptr",
                    "ken_wasm_response_len",
                    "ken_wasm_response_free",
                    "ken_wasm_set_cancelled",
                    "ken_wasm_is_cancelled",
                    "ken_wasm_live_allocations",
                    "ken_wasm_live_bytes",
                    "ken_wasm_peak_live_bytes",
                    "ken_wasm_reset_peak_live_bytes",
                ] {
                    assert!(
                        export_names.contains(required),
                        "compiled WASM missing required export {required:?}"
                    );
                }
            }
        }
    }

    // =========================================================================
    // BOUNDARY & STRESS ACCEPTANCE SUITE (`ken_t07_contract::boundary`)
    // =========================================================================
    pub mod boundary {
        use super::*;

        /// Oracle: `flyingrobots/ken#99` Acceptance (`ken_t07_contract::boundary`):
        /// Every unknown numeric profile ID and mismatched profile digest fails explicitly
        /// with zero successful output, identically in native and headless WASM.
        #[test]
        fn unknown_numeric_profile_fails_explicitly() {
            let fixture = load_fixture();
            let base_ir = build_grouped_sum_ir("items", NumericProfile::ExactV1);

            for bad_profile in &fixture.unknown_profiles {
                let mut ir = base_ir.clone();
                ir.numeric_profile.clone_from(bad_profile);
                let req = WasmRequest {
                    version: WASM_REQUEST_VERSION.to_owned(),
                    limits: None,
                    operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                        numeric_profile: bad_profile.clone(),
                        numeric_profile_digest: None,
                        query_ir: ir,
                        plan: WasmAdmittedPlan {
                            query_ir_digest: "a".repeat(64),
                            cut_digest: "cut-unknown-profile".to_owned(),
                            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                        },
                        authorized_scopes: vec!["items".to_owned()],
                        relation: "items".to_owned(),
                        column_types: BTreeMap::new(),
                        rows: vec![],
                        carrier_base64: None,
                    })),
                };
                let req_bytes = serde_json::to_vec(&req).expect("serialize unknown profile req");
                let (resp_bytes, _headless) = execute_parity(&req_bytes, false);
                assert_error_response(&resp_bytes, WasmErrorCode::UnsupportedNumericProfile);
            }

            // Forged/mismatched profile digest for a valid profile ID also fails explicitly.
            let ir = build_grouped_sum_ir("items", NumericProfile::ExactV1);
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
            let forged_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: Some("0".repeat(64)),
                    query_ir: ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: ir_digest,
                        cut_digest: "cut-forged-profile-digest".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["items".to_owned()],
                    relation: "items".to_owned(),
                    column_types: BTreeMap::new(),
                    rows: vec![],
                    carrier_base64: None,
                })),
            };
            let forged_bytes = serde_json::to_vec(&forged_req).expect("serialize forged digest");
            let (resp_bytes, _headless) = execute_parity(&forged_bytes, false);
            assert_error_response(&resp_bytes, WasmErrorCode::NumericProfileMismatch);
        }

        fn build_external_dependency_carrier_b64() -> String {
            let empty_json = b"{}".to_vec();
            let external_bundle = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: PARENT_ARTIFACT_DIGEST.to_owned(),
                }),
                vec![
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::Query,
                        path: "query/q.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::BaseCatalog,
                        path: "catalog/base.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::EvidenceCatalog,
                        path: "catalog/ev.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::NumericProfile,
                        path: "profiles/num.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::ExecutionProfile,
                        path: "profiles/exec.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::ResolutionProfile,
                        path: "profiles/res.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::CoverageManifest,
                        path: "evidence/cov.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::External {
                        role: BundleRoleV2::PinnedInput,
                        path: "inputs/remote.jsonl".to_owned(),
                        size_bytes: 128,
                        sha256: "a".repeat(64),
                        locator: "https://example.invalid/cut.jsonl".to_owned(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::AssertionOverlay,
                        path: "branch/overlay.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::BaselineReceipt,
                        path: "branch/base.receipt.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::BranchReceipt,
                        path: "branch/branch.receipt.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::ExpectedResult,
                        path: "expected/res.json".to_owned(),
                        bytes: empty_json.clone(),
                    },
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::ExpectedLineage,
                        path: "expected/lin.json".to_owned(),
                        bytes: empty_json,
                    },
                ],
                BundleLimitsV2::default(),
            )
            .expect("export external carrier");
            assert!(
                external_bundle
                    .manifest
                    .entries
                    .iter()
                    .any(|e| matches!(e.availability, EntryAvailabilityV2::External { .. }))
            );
            let ext_bytes = encode_carrier_v2(&external_bundle, BundleLimitsV2::default())
                .expect("encode external carrier");
            encode_base64(&ext_bytes)
        }

        /// Oracle: `flyingrobots/ken#99` Acceptance (`ken_t07_contract::boundary`):
        /// Malformed carriers (bad base64, bad magic, truncated, tampered SHA-256, trailing
        /// bytes, or external dependency) yield no successful output across native and WASM.
        #[test]
        fn malformed_carriers_yield_no_successful_output() {
            let fixture = load_fixture();
            let (_digest, valid_bytes, _valid_b64, base_replay_req) =
                build_restore_10_carrier(&fixture, NumericProfile::ExactV1);

            // Control check: InspectCarrier succeeds on the valid carrier.
            let inspect_ok_req = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::InspectCarrier {
                    carrier_base64: encode_base64(&valid_bytes),
                },
            })
            .expect("inspect req");
            let (ok_resp, _) = execute_parity(&inspect_ok_req, false);
            let WasmResponse::Ok { result, .. } = decode_response(&ok_resp) else {
                panic!("expected valid carrier inspection to succeed");
            };
            let inspected: InspectCarrierResult =
                serde_json::from_value(result).expect("parse InspectCarrierResult");
            assert!(inspected.offline_complete);

            // 1. Malformed carrier variants.
            let bad_cases: Vec<(&str, String, WasmErrorCode)> = vec![
                (
                    "invalid_base64",
                    "!!!not-valid-base64!!!".to_owned(),
                    WasmErrorCode::MalformedCarrier,
                ),
                (
                    "bad_magic",
                    encode_base64(b"NOTAKEN!0000000000000000"),
                    WasmErrorCode::MalformedCarrier,
                ),
                (
                    "truncated",
                    encode_base64(&valid_bytes[..valid_bytes.len() / 2]),
                    WasmErrorCode::MalformedCarrier,
                ),
                (
                    "tampered_byte",
                    {
                        let mut tampered = valid_bytes.clone();
                        let last = tampered.len() - 1;
                        tampered[last] ^= 0xFF;
                        encode_base64(&tampered)
                    },
                    WasmErrorCode::MalformedCarrier,
                ),
                (
                    "trailing_bytes",
                    {
                        let mut trailing = valid_bytes;
                        trailing.extend_from_slice(b"smuggled-tail");
                        encode_base64(&trailing)
                    },
                    WasmErrorCode::MalformedCarrier,
                ),
            ];

            for (label, bad_b64, expected_code) in bad_cases {
                let mut replay = base_replay_req.clone();
                replay.carrier_base64 = bad_b64;
                let req = WasmRequest {
                    version: WASM_REQUEST_VERSION.to_owned(),
                    limits: None,
                    operation: WasmOperation::ReplayScenario(Box::new(replay)),
                };
                let req_bytes = serde_json::to_vec(&req).expect("serialize bad carrier");
                let (resp_bytes, _) = execute_parity(&req_bytes, false);
                assert_error_response(&resp_bytes, expected_code);
                let _ = label;
            }

            // 2. Carrier declaring an external dependency cannot resolve over network/disk.
            let mut ext_replay = base_replay_req;
            ext_replay.carrier_base64 = build_external_dependency_carrier_b64();
            let ext_req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(ext_replay)),
            })
            .expect("serialize external replay");
            let (resp_bytes, _) = execute_parity(&ext_req_bytes, false);
            assert_error_response(&resp_bytes, WasmErrorCode::CarrierNotOfflineComplete);
        }

        /// Oracle: `flyingrobots/ken#99` Acceptance (`ken_t07_contract::boundary`) and
        /// `RFC 13 §5` (`PR06`): Exhausting the exact operation budget yields a deterministic
        /// `BUDGET_EXHAUSTED` error with zero successful output on both native and WASM.
        #[test]
        fn budget_exhaustion_yields_no_successful_output() {
            let fixture = load_fixture();
            let (_digest, _bytes, _b64, replay_req) =
                build_restore_10_carrier(&fixture, NumericProfile::ExactV1);

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: Some(WasmRequestBudgetOverrides {
                    max_exact_ops: Some(fixture.budget_exhaustion.max_exact_ops),
                    ..WasmRequestBudgetOverrides::default()
                }),
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize tight-budget replay");
            let (resp_bytes, _headless) = execute_parity(&req_bytes, false);
            assert_error_response(&resp_bytes, WasmErrorCode::BudgetExhausted);
        }

        /// Oracle: `RFC 13 §5` (`PR06`) and `evidence-exam.md` (`PR06`): Non-finite binary64
        /// inputs (`NaN`, `Infinity`, `-Infinity`, `1e309`) and arithmetic overflow fail closed
        /// with `NON_FINITE_VALUE` and zero successful output across native and WASM.
        #[test]
        fn nonfinite_binary64_rejected_deterministically() {
            let fixture = load_fixture();
            let ir = build_grouped_sum_ir("floats", NumericProfile::Binary64FiniteV1);
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");

            for bad_lit in &fixture.numeric_probes.binary64_non_finite_literals {
                let req = WasmRequest {
                    version: WASM_REQUEST_VERSION.to_owned(),
                    limits: None,
                    operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                        numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
                        numeric_profile_digest: None,
                        query_ir: ir.clone(),
                        plan: WasmAdmittedPlan {
                            query_ir_digest: ir_digest.clone(),
                            cut_digest: "cut-nonfinite-lit".to_owned(),
                            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                        },
                        authorized_scopes: vec!["floats".to_owned()],
                        relation: "floats".to_owned(),
                        column_types: BTreeMap::from([
                            ("group".to_owned(), SemanticType::String),
                            ("value".to_owned(), SemanticType::Binary64Finite),
                        ]),
                        rows: vec![WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("g1")),
                                ("value".to_owned(), tagged_binary64_json(bad_lit)),
                            ]),
                            evidence_refs: vec!["ev-nf".to_owned()],
                        }],
                        carrier_base64: None,
                    })),
                };
                let req_bytes = serde_json::to_vec(&req).expect("serialize nonfinite lit req");
                let (resp_bytes, _) = execute_parity(&req_bytes, false);
                assert_error_response(&resp_bytes, WasmErrorCode::NonFiniteValue);
            }

            // Runtime arithmetic overflow (`1e308 + 1e308` -> +Infinity) also fails deterministically.
            let overflow_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
                    numeric_profile_digest: None,
                    query_ir: ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: ir_digest,
                        cut_digest: "cut-nonfinite-overflow".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["floats".to_owned()],
                    relation: "floats".to_owned(),
                    column_types: BTreeMap::from([
                        ("group".to_owned(), SemanticType::String),
                        ("value".to_owned(), SemanticType::Binary64Finite),
                    ]),
                    rows: vec![
                        WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("g1")),
                                ("value".to_owned(), tagged_binary64_json("1e308")),
                            ]),
                            evidence_refs: vec!["ev-ov-1".to_owned()],
                        },
                        WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("g1")),
                                ("value".to_owned(), tagged_binary64_json("1e308")),
                            ]),
                            evidence_refs: vec!["ev-ov-2".to_owned()],
                        },
                    ],
                    carrier_base64: None,
                })),
            };
            let overflow_bytes = serde_json::to_vec(&overflow_req).expect("serialize overflow req");
            let (resp_bytes, _) = execute_parity(&overflow_bytes, false);
            assert_error_response(&resp_bytes, WasmErrorCode::NonFiniteValue);
        }

        /// Oracle: `flyingrobots/ken#99` Known failure modes: An untagged bare integer above
        /// `2^53 - 1` (`9007199254740993`) is rejected strictly at the byte boundary so a host
        /// JSON parser can never silently narrow an exact integer.
        #[test]
        fn bare_unsafe_integer_rejected_against_host_narrowing() {
            let raw_unsafe_json = format!(
                r#"{{"version":"{WASM_REQUEST_VERSION}","operation":{{"kind":"executeQuery","numericProfile":"bunny.exact/v1","queryIr":{{"version":"data-query-ir/v1","root":{{"op":"scan","relation":{{"layer":"silver","name":"t"}}}},"parameters":{{}},"numericProfile":"bunny.exact/v1","executionProfile":"ken.exec/v1"}},"plan":{{"queryIrDigest":"{}","cutDigest":"c","catalogDigest":"{BASE_CATALOG_DIGEST}"}},"authorizedScopes":["t"],"relation":"t","rows":[{{"fields":{{"v":9007199254740993}}}}]}}}}"#,
                "a".repeat(64)
            );
            let (resp_bytes, _) = execute_parity(raw_unsafe_json.as_bytes(), false);
            assert_error_response(&resp_bytes, WasmErrorCode::InvalidRequest);
        }

        /// Oracle: `flyingrobots/ken#99` Test plan (Edges): A cancelled worker yields a
        /// deterministic `CANCELLED` error with zero successful output and zero retained memory.
        #[test]
        fn cancelled_worker_yields_no_successful_output() {
            let fixture = load_fixture();
            let (_digest, _bytes, _b64, replay_req) =
                build_restore_10_carrier(&fixture, NumericProfile::ExactV1);

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize cancel replay");

            // 1. Native + ABI + main-thread headless WASM with cancelled=true.
            let (native_cancel, _) = execute_parity(&req_bytes, true);
            assert_error_response(&native_cancel, WasmErrorCode::Cancelled);

            // 2. Real Node `worker_threads` cancelled worker when WASM runtime is available.
            if let Some(wasm_path) = ensure_compiled_wasm() {
                let worker_env = run_headless_worker_cancel(wasm_path, &req_bytes);
                assert_eq!(worker_env.imports.len(), 0);
                assert_eq!(worker_env.live_allocations_after, 0);
                assert_eq!(worker_env.live_bytes_after, 0);
                let worker_resp =
                    decode_base64_bounded(&worker_env.response_base64, 16 * 1024 * 1024)
                        .expect("decode worker cancel response");
                assert_eq!(native_cancel, worker_resp);
                assert_error_response(&worker_resp, WasmErrorCode::Cancelled);
            }
        }

        /// Oracle: `flyingrobots/ken#99` Contracts touched: Explicit allocation ownership
        /// tracks every input/output buffer and fails closed on zero/oversized alloc,
        /// unknown/double free, length mismatch, and untracked pointers.
        #[test]
        fn explicit_allocation_ownership_rejects_invalid_and_double_free() {
            let _guard = ABI_TEST_LOCK.lock().expect("abi lock");
            assert_eq!(ken_wasm_abi_version(), WASM_ABI_VERSION);
            assert_eq!(ken_wasm_live_allocations(), 0);
            assert_eq!(ken_wasm_live_bytes(), 0);

            assert!(ken_wasm_alloc(0).is_null());
            assert!(ken_wasm_alloc(MAX_ABI_BUFFER_BYTES + 1).is_null());
            assert_eq!(
                ken_wasm_dealloc(core::ptr::null_mut(), 1),
                ABI_ERR_UNKNOWN_BUFFER
            );
            assert_eq!(ken_wasm_response_free(999_999), ABI_ERR_UNKNOWN_BUFFER);

            let ptr = ken_wasm_alloc(64);
            assert!(!ptr.is_null());
            assert_eq!(ken_wasm_live_allocations(), 1);
            assert_eq!(ken_wasm_live_bytes(), 64);

            // Wrong length rejected without dropping the tracked allocation.
            assert_eq!(ken_wasm_dealloc(ptr, 32), ABI_ERR_LENGTH_MISMATCH);
            assert_eq!(ken_wasm_live_allocations(), 1);
            assert_eq!(ken_wasm_live_bytes(), 64);

            // Untracked pointer passed to execute yields structured INVALID_REQUEST handle.
            let err_handle = ken_wasm_execute(core::ptr::null(), 16);
            assert_ne!(err_handle, 0);
            assert!(!ken_wasm_response_ptr(err_handle).is_null());
            assert!(ken_wasm_response_len(err_handle) > 0);
            assert_eq!(ken_wasm_response_free(err_handle), ABI_OK);

            // Exact dealloc succeeds; second dealloc fails closed as double-free.
            assert_eq!(ken_wasm_dealloc(ptr, 64), ABI_OK);
            assert_eq!(ken_wasm_dealloc(ptr, 64), ABI_ERR_UNKNOWN_BUFFER);
            assert_eq!(ken_wasm_live_allocations(), 0);
            assert_eq!(ken_wasm_live_bytes(), 0);
        }

        /// Oracle: `flyingrobots/ken#99` Test plan (Fuzz and stress): Running repeated small
        /// scenarios in one persistent WASM instance produces deterministic canonical bytes on
        /// every iteration and retains zero tracked allocations/bytes after freeing buffers.
        #[test]
        fn repeated_scenarios_stress_retains_zero_freed_memory() {
            let fixture = load_fixture();
            let (_digest, _bytes, _b64, replay_req) =
                build_restore_10_carrier(&fixture, NumericProfile::ExactV1);

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize stress replay");
            let expected_native = execute_request_bytes(&req_bytes, &AtomicBool::new(false));
            assert!(
                matches!(decode_response(&expected_native), WasmResponse::Ok { .. }),
                "stress scenario must execute successfully, got: {}",
                String::from_utf8_lossy(&expected_native)
            );

            // 1. Native C-ABI repeated stress loop.
            {
                let _guard = ABI_TEST_LOCK.lock().expect("abi lock");
                for _ in 0..fixture.stress_iterations {
                    let out = safe_abi_roundtrip(&req_bytes, false).expect("stress roundtrip");
                    assert_eq!(out, expected_native);
                    assert_eq!(ken_wasm_live_allocations(), 0);
                    assert_eq!(ken_wasm_live_bytes(), 0);
                }
            }

            // 2. Persistent headless WASM instance repeated stress loop.
            if let Some(wasm_path) = ensure_compiled_wasm() {
                let stress = run_headless_stress(wasm_path, &req_bytes, fixture.stress_iterations);
                assert_eq!(stress.imports.len(), 0);
                assert_eq!(stress.iterations, fixture.stress_iterations);
                assert_eq!(stress.live_allocations_after, 0);
                assert_eq!(stress.live_bytes_after, 0);
                assert!(stress.max_peak_live_bytes > 0);
                assert!(stress.total_elapsed_ms >= 0.0);
                assert!(stress.initial_linear_bytes > 0);
                assert!(
                    stress.final_linear_bytes <= stress.after_first_linear_bytes * 2,
                    "WASM linear memory grew unboundedly across {} repeated runs: initial={}, after_first={}, final={}",
                    stress.iterations,
                    stress.initial_linear_bytes,
                    stress.after_first_linear_bytes,
                    stress.final_linear_bytes
                );

                let wasm_bytes = decode_base64_bounded(&stress.response_base64, 16 * 1024 * 1024)
                    .expect("decode stress response");
                assert_eq!(wasm_bytes, expected_native);
                assert_eq!(stress.wasm_build_id.len(), 64);
            }
        }

        // =====================================================================
        // TRAIN J PRE-AUDIT REGRESSION TESTS (`J-1`..`J-5`)
        // =====================================================================

        /// Regression (`J-1`): `ExecuteQuery` must reject mismatched `plan.queryIrDigest`,
        /// invalid `queryIr.version`, and unsupported `queryIr.executionProfile` fail-closed
        /// so attackers cannot forge `DerivationReceipt` bindings.
        #[test]
        fn j1_execute_query_rejects_forged_ir_digest_version_and_execution_profile() {
            let valid_ir = build_grouped_sum_ir("items", NumericProfile::ExactV1);
            let valid_digest = query_ir_digest_hex(&valid_ir).expect("valid ir digest");

            // 1. Mismatched plan.queryIrDigest -> ADMISSION_REFUSED
            let bad_digest_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: None,
                    query_ir: valid_ir.clone(),
                    plan: WasmAdmittedPlan {
                        query_ir_digest: "f".repeat(64),
                        cut_digest: "cut-j1-digest".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["items".to_owned()],
                    relation: "items".to_owned(),
                    column_types: BTreeMap::new(),
                    rows: vec![],
                    carrier_base64: None,
                })),
            };
            let (resp, _) = execute_parity(
                &serde_json::to_vec(&bad_digest_req).expect("serialize bad digest"),
                false,
            );
            assert_error_response(&resp, WasmErrorCode::AdmissionRefused);

            // 2. Invalid queryIr.version -> INVALID_REQUEST
            let mut bad_ver_ir = valid_ir.clone();
            bad_ver_ir.version = "data-query-ir/v99".to_owned();
            let bad_ver_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: None,
                    query_ir: bad_ver_ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: valid_digest.clone(),
                        cut_digest: "cut-j1-version".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["items".to_owned()],
                    relation: "items".to_owned(),
                    column_types: BTreeMap::new(),
                    rows: vec![],
                    carrier_base64: None,
                })),
            };
            let (resp, _) = execute_parity(
                &serde_json::to_vec(&bad_ver_req).expect("serialize bad version"),
                false,
            );
            assert_error_response(&resp, WasmErrorCode::InvalidRequest);

            // 3. Unsupported queryIr.executionProfile -> INVALID_REQUEST
            let mut bad_exec_ir = valid_ir;
            bad_exec_ir.execution_profile = "ken.exec/v999-forged".to_owned();
            let bad_exec_digest = query_ir_digest_hex(&bad_exec_ir).expect("forged exec digest");
            let bad_exec_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: None,
                    query_ir: bad_exec_ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: bad_exec_digest,
                        cut_digest: "cut-j1-exec-profile".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["items".to_owned()],
                    relation: "items".to_owned(),
                    column_types: BTreeMap::new(),
                    rows: vec![],
                    carrier_base64: None,
                })),
            };
            let (resp, _) = execute_parity(
                &serde_json::to_vec(&bad_exec_req).expect("serialize bad exec profile"),
                false,
            );
            assert_error_response(&resp, WasmErrorCode::InvalidRequest);
        }

        /// Regression (`J-2a`): Corrupt or tampered `EvidenceCatalog` must fail closed rather
        /// than being ignored in favor of self-reported digest strings.
        #[test]
        fn j2_replay_rejects_corrupt_or_tampered_evidence_catalog() {
            let fixture = load_fixture();

            // 1. Corrupt (garbage) EvidenceCatalog fails closed.
            let (_, _, _, corrupt_ev_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    tamper_evidence_catalog_bytes: Some(b"not-valid-evidence-catalog!!!".to_vec()),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(corrupt_ev_req)),
            })
            .expect("serialize corrupt evidence catalog");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::MalformedCarrier);

            // 2. Syntactically valid EvidenceCatalog with mutated role (digest disagrees with
            //    CoverageManifest.subject.evidenceCatalogDigest) fails closed.
            let (_, ev_valid, _, _) = build_canonical_catalog_pair_json(
                &fixture.baseline_restore_10.relation,
                NumericProfile::ExactV1,
            );
            let mut ev_val: JsonValue = serde_json::from_slice(&ev_valid).expect("parse ev");
            ev_val["relations"]["items"]["fields"]["value"]["roles"] = json!(["quasi"]);
            let (_, _, _, tampered_ev_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    tamper_evidence_catalog_bytes: Some(
                        serde_json::to_vec(&ev_val).expect("tampered ev json"),
                    ),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(tampered_ev_req)),
            })
            .expect("serialize tampered evidence catalog");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::MalformedCarrier);
        }

        /// Regression (`J-2a`): Tampered `BaseCatalog` content with stale self-reported digests
        /// (or legacy self-reported base-catalog JSON payloads) must fail closed.
        #[test]
        fn j2_replay_rejects_tampered_base_catalog_with_stale_digest() {
            let fixture = load_fixture();

            // 1. Tampered BaseCatalog content while keeping stale EvidenceCatalog.baseCatalogDigest
            //    and CoverageManifest.subject.catalogDigest fails closed.
            let (base_valid, _, base_digest, ev_digest) = build_canonical_catalog_pair_json(
                &fixture.baseline_restore_10.relation,
                NumericProfile::ExactV1,
            );
            let mut base_val: JsonValue = serde_json::from_slice(&base_valid).expect("parse base");
            base_val["relations"][0]["fields"][1]["semanticType"]["unit"] = json!("tampered_unit");
            let (_, _, _, tampered_base_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    tamper_base_catalog_bytes: Some(
                        serde_json::to_vec(&base_val).expect("tampered base json"),
                    ),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(tampered_base_req)),
            })
            .expect("serialize tampered base catalog");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::MalformedCarrier);

            // 2. Legacy self-reported base-catalog JSON payload carrying stale digests is rejected.
            let legacy_spec = json!({
                "catalogDigest": base_digest,
                "evidenceCatalogDigest": ev_digest,
                "relations": {
                    "items": {
                        "name": "items",
                        "grain": ["group"],
                        "fields": {
                            "group": {
                                "fieldId": "group",
                                "quantityKind": "GroupId",
                                "unit": "dimension",
                                "law": "nonAdditive",
                                "additiveAcross": []
                            }
                        }
                    }
                },
                "branchSchema": {
                    "relation": "items",
                    "fields": []
                }
            });
            let (_, _, _, legacy_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    tamper_base_catalog_bytes: Some(
                        serde_json::to_vec(&legacy_spec).expect("legacy spec json"),
                    ),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(legacy_req)),
            })
            .expect("serialize legacy base catalog");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::MalformedCarrier);
        }

        /// Regression (`J-2b`): Carrier replay must register declared `Layer::Bronze` segments
        /// by `seg.segment_id` (not hardcoded `"seg-bronze"`) and fail closed when no Bronze
        /// segment is declared.
        #[test]
        fn j2_replay_accepts_custom_bronze_segment_id_and_rejects_missing_bronze() {
            let fixture = load_fixture();

            // 1. Custom Bronze segment ID `"bronze-history-v1"` replays cleanly with full parity.
            let (_, _, _, custom_bronze_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    bronze_segment_id: Some("bronze-history-v1".to_owned()),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(custom_bronze_req)),
            })
            .expect("serialize custom bronze replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            let WasmResponse::Ok { result, .. } = decode_response(&resp) else {
                panic!(
                    "expected custom Bronze segment ID carrier to replay cleanly, got: {}",
                    String::from_utf8_lossy(&resp)
                );
            };
            let replayed: ReplayScenarioResult =
                serde_json::from_value(result).expect("parse ReplayScenarioResult");
            assert_eq!(replayed.delta_status, BranchDeltaStatus::Explained);

            // 2. Carrier declaring zero Bronze segments fails closed with REQUIRES_EVIDENCE.
            let (_, _, _, missing_bronze_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    bronze_segment_id: None,
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(missing_bronze_req)),
            })
            .expect("serialize missing bronze replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::RequiresEvidence);
        }

        /// Regression (`J-3`): `execute_request_bytes_with_cancel_arc` and
        /// `replay_scenario_from_carrier_with_cancel_arc` share the caller's live
        /// `Arc<AtomicBool>` so flipping cancellation mid-execution stops execution
        /// deterministically with `CANCELLED`.
        #[test]
        fn j3_shared_cancel_arc_stops_execution_mid_flight() {
            // Build a multi-row ExecuteQuery payload large enough to observe live cancellation
            // after `dispatch_request` has passed the entry check and started decoding/executing.
            let ir = build_grouped_sum_ir("bulk", NumericProfile::ExactV1);
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
            let rows: Vec<WireRowInput> = (0..40_000_u64)
                .map(|i| WireRowInput {
                    fields: BTreeMap::from([
                        ("group".to_owned(), json!(format!("g{}", i % 16))),
                        ("value".to_owned(), tagged_int_json(&(i + 1).to_string())),
                    ]),
                    evidence_refs: vec![format!("ev-{i}")],
                })
                .collect();
            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: None,
                    query_ir: ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: ir_digest,
                        cut_digest: "cut-j3-cancel".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["bulk".to_owned()],
                    relation: "bulk".to_owned(),
                    column_types: BTreeMap::from([
                        ("group".to_owned(), SemanticType::String),
                        ("value".to_owned(), SemanticType::ExactInt),
                    ]),
                    rows,
                    carrier_base64: None,
                })),
            };
            let req_bytes = Arc::new(serde_json::to_vec(&req).expect("serialize bulk req"));

            let cancel_arc = Arc::new(AtomicBool::new(false));
            let barrier = Arc::new(Barrier::new(2));

            let worker_req = Arc::clone(&req_bytes);
            let worker_cancel = Arc::clone(&cancel_arc);
            let worker_barrier = Arc::clone(&barrier);
            let handle = std::thread::spawn(move || {
                worker_barrier.wait();
                execute_request_bytes_with_cancel_arc(&worker_req, worker_cancel)
            });

            barrier.wait();
            // Brief yield so the worker enters `dispatch_request` with `cancel_arc == false`
            // before we flip the shared `Arc<AtomicBool>` mid-execution.
            std::thread::sleep(Duration::from_millis(2));
            cancel_arc.store(true, Ordering::SeqCst);

            let resp = handle.join().expect("join cancel worker");
            assert_error_response(&resp, WasmErrorCode::Cancelled);

            // Also verify `replay_scenario_from_carrier_with_cancel_arc` respects the Arc flag.
            let fixture = load_fixture();
            let (_, _, _, replay_req) = build_restore_10_carrier(&fixture, NumericProfile::ExactV1);
            let replay_cancel = Arc::new(AtomicBool::new(true));
            let err = replay_scenario_from_carrier_with_cancel_arc(
                &replay_req,
                &WasmLimits::default(),
                replay_cancel,
            )
            .expect_err("cancelled replay_scenario_from_carrier_with_cancel_arc must fail");
            assert_eq!(err.code, WasmErrorCode::Cancelled);
        }

        /// Regression (`J-4`): Concurrent native `safe_abi_roundtrip` calls with mixed
        /// `cancelled=true` and `cancelled=false` must never race on process-global `CANCEL_FLAG`.
        #[test]
        fn j4_safe_abi_roundtrip_concurrent_cancel_and_uncancelled_never_interfere() {
            let _guard = ABI_TEST_LOCK.lock().expect("abi lock");

            let fixture = load_fixture();
            let (_, _, _, replay_req) = build_restore_10_carrier(&fixture, NumericProfile::ExactV1);
            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            };
            let req_bytes = Arc::new(serde_json::to_vec(&req).expect("serialize req"));
            let expected_ok = Arc::new(execute_request_bytes(&req_bytes, &AtomicBool::new(false)));
            assert!(matches!(
                decode_response(&expected_ok),
                WasmResponse::Ok { .. }
            ));

            let thread_count = 8_usize;
            let iterations = 16_usize;
            let barrier = Arc::new(Barrier::new(thread_count));
            let mut handles = Vec::with_capacity(thread_count);

            for tid in 0..thread_count {
                let cancelled = tid % 2 == 0;
                let req_clone = Arc::clone(&req_bytes);
                let ok_clone = Arc::clone(&expected_ok);
                let barrier_clone = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    barrier_clone.wait();
                    for _ in 0..iterations {
                        let resp =
                            safe_abi_roundtrip(&req_clone, cancelled).expect("safe_abi_roundtrip");
                        if cancelled {
                            assert_error_response(&resp, WasmErrorCode::Cancelled);
                        } else {
                            assert_eq!(
                                resp, *ok_clone,
                                "uncancelled concurrent safe_abi_roundtrip observed interference"
                            );
                        }
                    }
                }));
            }

            for h in handles {
                h.join().expect("join concurrent abi thread");
            }
            assert_eq!(ken_wasm_live_allocations(), 0);
            assert_eq!(ken_wasm_live_bytes(), 0);
        }

        fn build_where_gte_12_grouped_sum_ir(relation: &str) -> QueryIr {
            let where_predicate = Expr::Compare {
                cmp: CompareOp::Gte,
                left: Box::new(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                right: Box::new(Expr::Literal {
                    value: LiteralValue::ExactInt("12".to_owned()),
                }),
            };
            let filtered_scan = QueryNode::Filter {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: relation.to_owned(),
                        schema_digest: None,
                    },
                }),
                predicate: where_predicate,
            };
            let grouped = QueryNode::Group {
                input: Box::new(filtered_scan),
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
                parameters: BTreeMap::new(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            }
        }

        fn expected_branch_delta_digest_for_report(
            replayed: &ReplayScenarioResult,
            g1_before_ev: Vec<String>,
            g1_after_ev: Vec<String>,
            report: &ken_delta::AdditiveDeltaReport,
        ) -> String {
            let explanation = BranchDeltaExplanation {
                version: BRANCH_DELTA_VERSION.to_owned(),
                scenario_digest: replayed.scenario_digest.clone(),
                baseline_derivation_digest: replayed.baseline_receipt.derivation_digest.clone(),
                baseline_result_digest: replayed.baseline_receipt.result_digest.clone(),
                branch_result_digest: replayed.branch_result_digest.clone(),
                branch_lineage_digest: replayed.branch_lineage_digest.clone(),
                silver_transitions: vec![BranchSilverTransition {
                    grain_key: "group=g1".to_owned(),
                    kind: BranchTransitionKind::ChangedValue,
                    before_evidence: g1_before_ev,
                    after_evidence: g1_after_ev,
                }],
                measure_attribution: BranchMeasureAttribution::AdditiveSum {
                    group_field: "group".to_owned(),
                    measure_field: "value".to_owned(),
                    report: CanonicalAdditiveDelta::from_report(report)
                        .expect("canonical additive delta"),
                },
            };
            compute_branch_delta_digest_hex(&explanation).expect("branch delta digest")
        }

        fn execute_replay_ok(replay_req: ReplayScenarioRequest) -> ReplayScenarioResult {
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            })
            .expect("serialize replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            let WasmResponse::Ok { result, .. } = decode_response(&resp) else {
                panic!(
                    "expected Ok replay, got: {}",
                    String::from_utf8_lossy(&resp)
                );
            };
            serde_json::from_value(result).expect("parse ReplayScenarioResult")
        }

        /// Regression (`J-5`): `WHERE` filter predicates (`QueryNode::Filter`) in `QueryIr` must
        /// be evaluated during WASM branch delta attribution (never silently dropped via
        /// `predicate: None`).
        #[test]
        fn j5_replay_applies_where_predicate_in_branch_delta_attribution() {
            let fixture = load_fixture();
            let filtered_ir =
                build_where_gte_12_grouped_sum_ir(&fixture.baseline_restore_10.relation);
            let (_, _, _, filtered_replay_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    query_ir_override: Some(filtered_ir),
                    ..CarrierBuildOptions::default()
                },
            );
            let replayed = execute_replay_ok(filtered_replay_req);
            assert_eq!(replayed.baseline_rows.len(), 2);
            assert_eq!(replayed.branch_rows.len(), 1);
            assert_eq!(replayed.branch_rows[0].fields["group"].as_str(), Some("g2"));
            assert_eq!(replayed.delta_status, BranchDeltaStatus::Explained);
            let filtered_delta_digest = replayed
                .branch_delta_digest
                .as_deref()
                .expect("filtered branch_delta_digest must be present");

            // Retrieve branch g1 evidence ref from unfiltered replay for exact SHA-256 comparison.
            let (_, _, _, unfiltered_replay_req) =
                build_restore_10_carrier(&fixture, NumericProfile::ExactV1);
            let unfiltered = execute_replay_ok(unfiltered_replay_req);

            let mut tracker = ExactTracker::new(ExactBudget::default());
            let row = |g: &str, v: i128, ev: Vec<String>| {
                let t = ExactTracker::new(ExactBudget::default());
                Row::with_evidence(
                    BTreeMap::from([
                        ("group".to_owned(), Value::String(g.to_owned())),
                        (
                            "value".to_owned(),
                            Value::ExactInt(ExactBigInt::from_i128(v, &t).expect("int")),
                        ),
                    ]),
                    ev,
                )
            };
            let g1_before_ev = replayed.baseline_rows[0].evidence_refs.clone();
            let g2_ev = replayed.baseline_rows[1].evidence_refs.clone();
            let g1_after_ev = unfiltered.branch_rows[0].evidence_refs.clone();
            let before_silver = vec![
                row("g1", 15, g1_before_ev.clone()),
                row("g2", 20, g2_ev.clone()),
            ];
            let after_silver = vec![row("g1", 10, g1_after_ev.clone()), row("g2", 20, g2_ev)];
            let twelve = ExactBigInt::from_i128(12, &tracker).expect("12");
            let filtered_report = ken_delta::reconcile_additive_sum(
                &before_silver,
                &after_silver,
                &["group"],
                "group",
                "value",
                |r| matches!(r.fields.get("value"), Some(Value::ExactInt(v)) if v >= &twelve),
                &mut tracker,
            )
            .expect("reconcile filtered sum");
            assert!(filtered_report.contributions.iter().any(|c| {
                c.reason == ken_delta::ContributionReason::WhereExited
                    && c.delta.to_canonical_string() == "-15"
            }));

            let unfiltered_report = ken_delta::reconcile_additive_sum(
                &before_silver,
                &after_silver,
                &["group"],
                "group",
                "value",
                |_| true,
                &mut tracker,
            )
            .expect("reconcile unfiltered sum");

            let expected_filtered_digest = expected_branch_delta_digest_for_report(
                &replayed,
                g1_before_ev.clone(),
                g1_after_ev.clone(),
                &filtered_report,
            );
            let wrong_unfiltered_digest = expected_branch_delta_digest_for_report(
                &replayed,
                g1_before_ev,
                g1_after_ev,
                &unfiltered_report,
            );
            assert_eq!(filtered_delta_digest, expected_filtered_digest);
            assert_ne!(filtered_delta_digest, wrong_unfiltered_digest);

            verify_branch_receipt_with_expected_digest(
                &replayed.branch_receipt,
                &replayed.branch_receipt_digest,
            )
            .expect("filtered branch receipt must verify");
        }

        /// Regression (`J-5`): Post-group `HAVING` filters (`QueryNode::Filter` above
        /// `QueryNode::Group`) must fail closed explicitly rather than being silently dropped
        /// during Silver-row branch delta attribution.
        #[test]
        fn j5_replay_rejects_post_group_having_filter_for_silver_delta_strategy() {
            let fixture = load_fixture();
            let ds = &fixture.baseline_restore_10;
            let having_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                root: QueryNode::Filter {
                    input: Box::new(QueryNode::Group {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: ds.relation.clone(),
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
                    }),
                    predicate: Expr::Compare {
                        cmp: CompareOp::Gte,
                        left: Box::new(Expr::AggregateRef {
                            alias: "total".to_owned(),
                            agg: AggregateOp::Sum,
                            semantic_type: SemanticType::ExactInt,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::ExactInt("15".to_owned()),
                        }),
                    },
                },
                parameters: BTreeMap::new(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            };
            let (_, _, _, having_replay_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    query_ir_override: Some(having_ir),
                    ..CarrierBuildOptions::default()
                },
            );
            let having_req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(having_replay_req)),
            })
            .expect("serialize having replay");
            let (having_resp, _) = execute_parity(&having_req_bytes, false);
            assert_error_response(&having_resp, WasmErrorCode::AttributionError);
        }

        /// Regression (`JB-1`): Replacing `profiles/resolution.json` with an unsupported
        /// resolver version (`ken.resolver/v999`) must fail closed with `MalformedCarrier`
        /// instead of stamping `H("ken.resolver/v999")` into an admitted `BranchReceipt`.
        #[test]
        fn jb1_replay_rejects_unsupported_resolution_profile_version() {
            let fixture = load_fixture();
            let (_, _, _, tampered_res_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    resolution_profile_resolver_version: Some("ken.resolver/v999".to_owned()),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(tampered_res_req)),
            })
            .expect("serialize unsupported resolution profile replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::MalformedCarrier);
        }

        /// Regression (`JB-1`): A `CoverageManifest.subject.resolverVersion` that disagrees
        /// with `profiles/resolution.json` (`ken.resolver/v1`) must fail closed with
        /// `MalformedCarrier` across native, C-ABI, and headless WASM execution.
        #[test]
        fn jb1_replay_rejects_coverage_manifest_resolver_version_mismatch() {
            let fixture = load_fixture();
            let (_, _, _, mismatched_cov_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    coverage_manifest_resolver_version: Some("ken.resolver/v999".to_owned()),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(mismatched_cov_req)),
            })
            .expect("serialize mismatched coverage manifest resolverVersion replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::MalformedCarrier);
        }

        /// Regression (`JB-1`): Even when both `profiles/resolution.json` and
        /// `CoverageManifest.subject.resolverVersion` agree on an unsupported resolver
        /// version (`ken.resolver/v999`), replay must fail closed with `MalformedCarrier`
        /// instead of executing `ken.resolver/v1` while stamping `H("ken.resolver/v999")`.
        #[test]
        fn jb1_replay_rejects_synchronized_unsupported_resolver_version() {
            let fixture = load_fixture();
            let (_, _, _, forged_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    resolution_profile_resolver_version: Some("ken.resolver/v999".to_owned()),
                    coverage_manifest_resolver_version: Some("ken.resolver/v999".to_owned()),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(forged_req)),
            })
            .expect("serialize synchronized unsupported resolver version replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::MalformedCarrier);
        }

        /// Regression (`CR-10`): Declaring many `Layer::Bronze` segments in the coverage
        /// manifest must not amplify `first_rows` clones past `WasmLimits` row or byte
        /// ceilings; `build_in_memory_segment_store` must fail closed with
        /// `BudgetExhausted` BEFORE cloning.
        #[test]
        fn cr10_replay_rejects_bronze_segment_clone_amplification_with_budget_exhausted() {
            let fixture = load_fixture();
            // 501 Silver rows * 250 Bronze segments = 125,250 cloned rows > 100,000 max_rows
            // while remaining well under EvidenceLimits::DEFAULT.max_segments (1,024).
            let (_, _, _, replay_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    extra_silver_segment_rows: 500,
                    extra_bronze_segments: 249,
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            })
            .expect("serialize CR-10 bronze amplification replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::BudgetExhausted);
        }

        /// Regression (`CR-10`, byte cap): Even when cumulative cloned rows remain below
        /// `max_rows`, exceeding the tightened retained-byte ceiling must fail closed with
        /// `BudgetExhausted` BEFORE cloning Bronze rows.
        #[test]
        fn cr10_replay_rejects_bronze_clone_exceeding_byte_cap_with_budget_exhausted() {
            let fixture = load_fixture();
            // 101 Silver rows * 100 Bronze segments = 10,100 rows (< 100,000 max_rows),
            // but cumulative retained bytes exceed a tightened 256 KiB max_carrier_bytes cap
            // while the encoded carrier itself stays well below 256 KiB.
            let (_, carrier_bytes, _, replay_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    extra_silver_segment_rows: 100,
                    extra_bronze_segments: 99,
                    ..CarrierBuildOptions::default()
                },
            );
            assert!(
                carrier_bytes.len() < 256 * 1024,
                "carrier itself must fit under 256 KiB so byte cap trips in segment store (got {})",
                carrier_bytes.len()
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: Some(WasmRequestBudgetOverrides {
                    max_carrier_bytes: Some(256 * 1024),
                    ..WasmRequestBudgetOverrides::default()
                }),
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            })
            .expect("serialize CR-10 byte-cap replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::BudgetExhausted);
        }

        /// Regression (`CR-11`): Scenario resolution budget refusals (e.g.
        /// `max_scenario_targets = 0`) must map to `WasmErrorCode::BudgetExhausted`
        /// with `refusalCode == "BUDGET_EXCEEDED"`, not `ScenarioRejected`.
        #[test]
        fn cr11_replay_maps_scenario_budget_exceeded_to_budget_exhausted() {
            let fixture = load_fixture();
            let (_, _, _, replay_req) = build_restore_10_carrier(&fixture, NumericProfile::ExactV1);
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: Some(WasmRequestBudgetOverrides {
                    max_scenario_targets: Some(0),
                    ..WasmRequestBudgetOverrides::default()
                }),
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            })
            .expect("serialize CR-11 scenario budget replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::BudgetExhausted);
            match decode_response(&resp) {
                WasmResponse::Error { error, .. } => {
                    assert_eq!(error.refusal_code.as_deref(), Some("BUDGET_EXCEEDED"));
                }
                WasmResponse::Ok { .. } => panic!("expected BudgetExhausted error"),
            }
        }

        /// Regression (`CR-12`): An inner `QueryNode::Limit` below `QueryNode::Group`
        /// changes the aggregation population, so Silver-row additive attribution must
        /// fail closed with `WasmErrorCode::AttributionError` instead of silently ignoring it.
        #[test]
        fn cr12_replay_rejects_inner_limit_below_group_for_silver_delta_strategy() {
            let fixture = load_fixture();
            let ds = &fixture.baseline_restore_10;
            let inner_limit_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                root: QueryNode::Group {
                    input: Box::new(QueryNode::Limit {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: ds.relation.clone(),
                                schema_digest: None,
                            },
                        }),
                        count: 1,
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
                },
                parameters: BTreeMap::new(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            };
            let (_, _, _, replay_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    query_ir_override: Some(inner_limit_ir),
                    ..CarrierBuildOptions::default()
                },
            );
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            })
            .expect("serialize CR-12 inner limit replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::AttributionError);
        }

        /// Regression (`CR-12` positive): An outer `QueryNode::Limit` strictly above
        /// `QueryNode::Group` remains valid for `AdditiveWithRankBoundary`.
        #[test]
        fn cr12_replay_allows_outer_limit_above_group_for_additive_with_rank_boundary() {
            let fixture = load_fixture();
            let ds = &fixture.baseline_restore_10;
            let outer_limit_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                root: QueryNode::Limit {
                    input: Box::new(QueryNode::Sort {
                        input: Box::new(QueryNode::Group {
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: ds.relation.clone(),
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
                        }),
                        keys: vec![SortKey {
                            expr: Expr::AggregateRef {
                                alias: "total".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            },
                            direction: SortDirection::Desc,
                            nulls: NullsOrder::Last,
                        }],
                    }),
                    count: 1,
                },
                parameters: BTreeMap::new(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            };
            let (_, _, _, mut replay_req) = build_restore_10_carrier_with_options(
                &fixture,
                NumericProfile::ExactV1,
                CarrierBuildOptions {
                    query_ir_override: Some(outer_limit_ir),
                    ..CarrierBuildOptions::default()
                },
            );
            replay_req.delta_strategy = WasmDeltaStrategy::AdditiveWithRankBoundary {
                grain_fields: vec!["group".to_owned()],
                group_field: "group".to_owned(),
                measure_field: "value".to_owned(),
                rank_field: "group".to_owned(),
                limit: 1,
            };
            let req_bytes = serde_json::to_vec(&WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ReplayScenario(Box::new(replay_req)),
            })
            .expect("serialize CR-12 outer limit replay");
            let (resp, _) = execute_parity(&req_bytes, false);
            match decode_response(&resp) {
                WasmResponse::Ok { .. } => {}
                WasmResponse::Error { error, .. } => {
                    panic!("expected outer Limit above Group to succeed, got {error:?}");
                }
            }
        }

        /// Regression (`CR-13`): A 500,000-digit tagged integer with `maxExactBits = 16`
        /// must fail fast with `BudgetExhausted` via the decimal-digit pre-check before
        /// invoking quadratic `BigInt::from_str` across native, C-ABI, and headless WASM.
        #[test]
        fn cr13_execute_query_rejects_huge_tagged_int_fast_with_budget_exhausted() {
            let ir = build_grouped_sum_ir("huge_exact", NumericProfile::ExactV1);
            let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
            let digits = 500_000usize;
            let huge_literal = "9".repeat(digits);
            let expected_min_bits = (digits as u64 - 1) * 3 + 1;

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: Some(WasmRequestBudgetOverrides {
                    max_exact_bits: Some(16),
                    ..WasmRequestBudgetOverrides::default()
                }),
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: None,
                    query_ir: ir,
                    plan: WasmAdmittedPlan {
                        query_ir_digest: ir_digest,
                        cut_digest: "cut-cr13-huge-int".to_owned(),
                        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    },
                    authorized_scopes: vec!["huge_exact".to_owned()],
                    relation: "huge_exact".to_owned(),
                    column_types: BTreeMap::from([
                        ("group".to_owned(), SemanticType::String),
                        ("value".to_owned(), SemanticType::ExactInt),
                    ]),
                    rows: vec![WireRowInput {
                        fields: BTreeMap::from([
                            ("group".to_owned(), JsonValue::String("g1".to_owned())),
                            ("value".to_owned(), tagged_int_json(&huge_literal)),
                        ]),
                        evidence_refs: vec!["ev-cr13".to_owned()],
                    }],
                    carrier_base64: None,
                })),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize CR-13 request");
            let (resp, _) = execute_parity(&req_bytes, false);
            assert_error_response(&resp, WasmErrorCode::BudgetExhausted);
            match decode_response(&resp) {
                WasmResponse::Error { error, .. } => {
                    assert!(
                        error
                            .message
                            .contains(&format!("actual {expected_min_bits}")),
                        "expected fast digit-count lower bound {expected_min_bits} in error, got: {}",
                        error.message
                    );
                }
                WasmResponse::Ok { .. } => panic!("expected BudgetExhausted error"),
            }
        }

        /// Regression (`CR-14`): When `wasm32-unknown-unknown` is absent, the contract
        /// harness must NEVER silently fall back to a stale prebuilt `.wasm` artifact.
        /// Without `KEN_ALLOW_PREBUILT_WASM=1` or `KEN_PREBUILT_WASM_PATH`, it must fail
        /// when `KEN_REQUIRE_WASM_RUNTIME=1` and skip cleanly otherwise.
        #[test]
        fn cr14_missing_wasm_target_never_silently_uses_stale_prebuilt_artifact() {
            let default_prebuilt =
                Path::new("/fake/target/wasm32-unknown-unknown/release/ken_wasm.wasm");
            let explicit_prebuilt = Path::new("/fake/explicit/ken_wasm.wasm");

            // Even when a stale prebuilt file exists on disk:
            // 1. KEN_REQUIRE_WASM_RUNTIME=1 without explicit opt-in -> Fail.
            assert!(matches!(
                resolve_missing_wasm_target(true, false, None, default_prebuilt, |_| true),
                MissingWasmTargetResolution::Fail(_)
            ));
            // 2. KEN_REQUIRE_WASM_RUNTIME unset without explicit opt-in -> Skip (never UsePrebuilt).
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
    }
}
