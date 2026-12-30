//! Acceptance contract tests for `T12` — Run the native to browser to native replay exam
//! (`RFC 13 §5`, `PR06`, `ADR 0004`, `flyingrobots/ken#104`).
//!
//! Structured into `ken_t12_contract::golden` and `ken_t12_contract::boundary` so:
//! - `cargo test -p ken-wasm --test ken_t12_contract`
//! - `cargo test -p ken-wasm --test ken_t12_contract ken_t12_contract::golden`
//! - `cargo test -p ken-wasm --test ken_t12_contract ken_t12_contract::boundary`
//!
//! **Linux CI compatibility:**
//! - Native differential parity checks (native Rust engine vs `ken-wasm-core` vs tracked
//!   C-ABI vs `ken-cli` trusted native verifier vs `ken-fuzz` independent coverage oracle)
//!   ALWAYS run unconditionally on every platform.
//! - Compiled `wasm32-unknown-unknown` headless Node checks and real cold-profile offline
//!   Chrome checks run whenever `wasm32-unknown-unknown` + `node` (+ Chrome) are present,
//!   and cleanly skip ONLY those host legs when absent AND neither
//!   `KEN_REQUIRE_WASM_RUNTIME=1` nor `KEN_REQUIRE_BROWSER_RUNTIME=1` is set.
//! - Never silently falls back to a stale prebuilt `.wasm` artifact, and ALWAYS fails
//!   loudly when `KEN_REQUIRE_WASM_RUNTIME=1` or `KEN_REQUIRE_BROWSER_RUNTIME=1` is set
//!   without the required toolchain/runtime.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t12_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, ChildAssemblyLimits,
        ChildAssemblyPolicy, ChildPresentationSpec, ChildScenarioSpec,
        HTML_OFFLINE_READER_SHELL_VERSION, HYPOTHETICAL_TITLE_PREFIX, HtmlCarrierProfile,
        OfflineReaderLimits, OfflineReaderShellSpec, PortableBundleV2,
        assemble_staged_child_investigation, decode_carrier_v2, encode_carrier_v2,
        export_bundle_v2, extract_carrier_bytes_from_html, render_offline_html_reader_v2,
    };
    use ken_canon::{ExactInt, canonicalize_value_jcs};
    use ken_catalog::{
        CATALOG_V2_FORMAT, CatalogV2, EVIDENCE_CATALOG_V1_FORMAT, EvidenceCatalogV1, EvidenceRole,
        FieldEvidenceV1, FieldV2, MeasureLaw as CatalogMeasureLaw, RelationEvidenceV1,
        RelationLayer, RelationV2, SemanticProfileId, SemanticTypeV2, catalog_digest_hex,
        evidence_catalog_digest_hex,
    };
    use ken_cli::verify::{
        COVERAGE_CLAIM_PROOFS_FORMAT, CarrierFormat, CoverageClaimProofEntry,
        CoverageClaimProofsEntry, DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST, ExecutionProfileEntry,
        HistoricalTrustMode, HistoricalTrustPolicy, NumericProfileEntry, OverallVerificationStatus,
        PINNED_PARLEY_CUT_FORMAT, PinnedKeyMaterial, PinnedParleyCutEntry, RecipientVerifyPolicy,
        ResolutionProfileEntry, SectionStatus, VerifyLimits, WireWitnessProof,
        encode_rows_to_expected_result, verify_carrier_bytes, verify_carrier_path,
    };
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolveOutcome, CoverageSolverConfig, CutBoundSegmentStore,
        ProofBudget, SegmentRow, VerifyAndSolveRequest, verify_and_solve_coverage,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageManifest,
        CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits,
        EvidenceSubject, ObservationKind, PopulationDomain, SegmentDescriptor, TypedFieldRef,
        WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::operations::{
        DEFAULT_SOURCE_REHEARSAL_VERSION, OperationAdmissionOutcome, OperationAdmissionRequest,
        OperationEvidenceBundle, OperationFootprintVariant, SourceRehearsalSpec,
        SourceRetractionTarget, admit_operation, derive_operation_footprint,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KeyStatus, OfflineTrustVerifier, PinnedCatalogPair,
        ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey,
        UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_VERSION,
        DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer,
        Measure, MeasureLaw, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationMeta,
        RelationRef, SemanticType, SortDirection, SortKey, query_ir_digest_hex,
    };
    use ken_delta::{
        BranchAttributionRequest, BranchDeltaStrategy, BranchLineageRecord, BranchReceipt,
        BranchReceiptMetadata, attribute_executed_branch, canonical_branch_delta_jcs,
        canonical_branch_lineage_jcs, canonical_branch_receipt_jcs,
        canonical_resolution_profile_digest_hex, compute_branch_lineage_digest_hex,
    };
    use ken_exec::{
        BranchCutProvider, BranchExecutionOutcome, BranchRelationSchema, ExecContext,
        ExecutionMetadata, ParleyBranchRequest, Row, Value, canonical_result_digest_hex,
        decode_silver_rows, emit_derivation_receipt, execute_with_budget,
        orchestrate_parley_scenario_branch,
    };
    use ken_fuzz::footprint_conformance::oracle::{
        OracleAssertion, OracleAssertionKind, OracleRow, OracleValue,
        compare_exec_rows_with_oracle, diff_observation_projections, evaluate_oracle_query,
        project_oracle_observations, resolve_oracle_history,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, CaptureInput, CutFileSource, OverlayBinding,
        PARLEY_PROVIDER_KIND, ScenarioResolutionBudget, build_source_history_inventory_from_cut,
        capture_manifest, pin_authoritative_inventory, resolve_verified_cut, scan_verified_cut,
        serialize_assertion_overlay_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile,
        profile_digest_hex,
    };
    use ken_wasm::{
        BranchSemanticCommitments, EvaluateReaderOperationRequest, EvaluateReaderOperationResult,
        ExamHostEnvironment, ExecuteQueryRequest, ExecuteQueryResult, HostRuntimeTelemetry,
        REPLAY_PARITY_REPORT_VERSION, RankBoundaryStressSummary, ReaderActionRequest,
        ReplayMatchStatus, SemanticHostCommitment, SemanticProbeOutcome, WASM_ABI_VERSION,
        WASM_REQUEST_VERSION, WasmAdmittedPlan, WasmErrorCode, WasmOperation, WasmRequest,
        WasmRequestBudgetOverrides, WasmResponse, WireRowInput, WireRowOutput,
        build_replay_parity_report, compare_host_commitments, compute_semantic_commitment_digest,
        decode_base64_bounded, encode_base64, encode_parity_report_jcs, encode_rows_to_wire,
        execute_request_bytes, ken_wasm_live_allocations, ken_wasm_live_bytes, safe_abi_roundtrip,
        tagged_binary64_json, tagged_int_json, verify_zero_host_imports,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};

    const PR06_T12_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr06_t12_replay_exam.json");

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);
    static ABI_TEST_LOCK: Mutex<()> = Mutex::new(());
    static COMPILED_WASM: OnceLock<Option<CompiledWasmInfo>> = OnceLock::new();
    static CHROME_BIN: OnceLock<Option<PathBuf>> = OnceLock::new();

    #[derive(Debug, Clone)]
    struct CompiledWasmInfo {
        path: PathBuf,
        bytes: Vec<u8>,
        build_sha256: String,
        node_version: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureKey {
        key_id: String,
        algorithm: String,
        secret_hex: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        logical_name: String,
        source: CutFileSource,
        lines: Vec<String>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureTarget {
        fact_id: String,
        run: String,
        seq: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExactChildFixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        expected_baseline_totals: BTreeMap<String, String>,
        expected_branch_totals: BTreeMap<String, String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FiniteChildFixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        expected_baseline_totals: BTreeMap<String, f64>,
        expected_branch_totals: BTreeMap<String, f64>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExactBigIntChildFixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        expected_baseline_totals: BTreeMap<String, String>,
        expected_branch_totals: BTreeMap<String, String>,
        js_narrowed_wrong_value: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RationalFixture {
        values: Vec<String>,
        expected_avg_num: String,
        expected_avg_den: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct NegZeroFixture {
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        literal: String,
        expected_normalized: i64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BudgetFixture {
        max_exact_ops: u64,
        max_scenario_assertions: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct E19Fixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        expected_displayed_total: String,
        expected_baseline_evidence_ref: String,
        expected_branch_evidence_ref: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RankBoundaryStressFixture {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        authorization_scope: String,
        lines: Vec<String>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        ranked_limit: usize,
        expected_baseline_winner_group: String,
        expected_baseline_winner_total: String,
        expected_branch_winner_group: String,
        expected_branch_winner_total: String,
        seed: u64,
        shuffle_permutations: usize,
        warm_repeats: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct T12ExamFixture {
        authority_id: String,
        resolver_version: String,
        audience: String,
        issuer_id: String,
        verifier_profile_id: String,
        signing_key: FixtureKey,
        evaluation_time: String,
        peak_memory_regression_ceiling_bytes: u64,
        exact_child_scenario: ExactChildFixture,
        finite_child_scenario: FiniteChildFixture,
        exact_big_int_child_scenario: ExactBigIntChildFixture,
        exact_rational_probe: RationalFixture,
        negative_zero_probe: NegZeroFixture,
        non_finite_literals: Vec<String>,
        budget_exhaustion: BudgetFixture,
        e19_scenario: E19Fixture,
        rank_boundary_stress: RankBoundaryStressFixture,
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

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserWorkerTelemetry {
        abi_version: u32,
        import_count: usize,
        live_allocations_after: u32,
        live_bytes_after: usize,
        peak_live_bytes: usize,
        linear_memory_bytes: usize,
        elapsed_ms: f64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserReplayExportReport {
        browser_version: String,
        node_version: String,
        status: String,
        document_title: String,
        last_error: Option<String>,
        result: Option<EvaluateReaderOperationResult>,
        exported_carrier_base64: String,
        wasm_build_sha256: Option<String>,
        worker_telemetry: Option<BrowserWorkerTelemetry>,
        external_network_requests: Vec<JsonValue>,
        csp_violations: Vec<JsonValue>,
        console_errors: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserDirectWasmProbeReport {
        browser_version: String,
        node_version: String,
        wasm_build_id: String,
        response_base64: String,
        imports: Vec<JsonValue>,
        exports_count: usize,
        abi_version: u32,
        live_allocations_after: u32,
        live_bytes_after: usize,
        peak_live_bytes: usize,
        linear_memory_bytes: usize,
        elapsed_ms: f64,
        external_network_requests: Vec<JsonValue>,
        csp_violations: Vec<JsonValue>,
        console_errors: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserRunSample {
        run_label: String,
        status: String,
        result: Option<EvaluateReaderOperationResult>,
        worker_telemetry: Option<BrowserWorkerTelemetry>,
        external_network_requests: Vec<JsonValue>,
        csp_violations: Vec<JsonValue>,
        console_errors: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserColdVsWarmReport {
        browser_version: String,
        node_version: String,
        wasm_build_sha256: Option<String>,
        cold_runs: Vec<BrowserRunSample>,
        warm_runs: Vec<BrowserRunSample>,
        console_errors: Vec<String>,
    }

    /// Deterministic seeded `XorShift64` PRNG (zero ambient randomness; seed logged on failure).
    struct SeededRng(u64);

    impl SeededRng {
        const fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn shuffle<T>(&mut self, items: &mut [T]) {
            for i in (1..items.len()).rev() {
                let bound = u64::try_from(i + 1).expect("bound fits u64");
                let j = usize::try_from(self.next_u64() % bound).expect("rem fits usize");
                items.swap(i, j);
            }
        }
    }

    fn load_fixture() -> T12ExamFixture {
        serde_json::from_str(PR06_T12_FIXTURE_JSON).expect("parse pr06_t12_replay_exam.json")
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
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-t12-contract-{}-{label}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn require_wasm_runtime() -> bool {
        matches!(
            std::env::var("KEN_REQUIRE_WASM_RUNTIME").as_deref(),
            Ok("1" | "true" | "TRUE")
        ) || require_browser_runtime()
    }

    fn require_browser_runtime() -> bool {
        matches!(
            std::env::var("KEN_REQUIRE_BROWSER_RUNTIME").as_deref(),
            Ok("1" | "true" | "TRUE")
        )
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
                "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set, but wasm32-unknown-unknown target is not installed (refusing to silently use a stale prebuilt .wasm; set KEN_ALLOW_PREBUILT_WASM=1 or KEN_PREBUILT_WASM_PATH to opt in explicitly)".to_owned(),
            )
        } else {
            MissingWasmTargetResolution::Skip
        }
    }

    fn node_version_string() -> Option<String> {
        let out = Command::new("node").arg("--version").output().ok()?;
        if !out.status.success() {
            return None;
        }
        let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if v.is_empty() {
            None
        } else {
            Some(format!("node {v}"))
        }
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

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            write!(&mut out, "{b:02x}").expect("hex write");
        }
        out
    }

    fn ensure_compiled_wasm() -> Option<&'static CompiledWasmInfo> {
        COMPILED_WASM
            .get_or_init(|| {
                let root = repo_root();
                let default_prebuilt =
                    root.join("target/wasm32-unknown-unknown/release/ken_wasm.wasm");

                let Some(node_ver) = node_version_string() else {
                    assert!(
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 set but `node` is not available"
                    );
                    return None;
                };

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

                let wasm_path = if toolchain_bin.is_none() && !current_has_wasm {
                    let explicit = explicit_prebuilt_wasm_path();
                    match resolve_missing_wasm_target(
                        require_wasm_runtime(),
                        allow_prebuilt_wasm(),
                        explicit.as_deref(),
                        &default_prebuilt,
                        Path::is_file,
                    ) {
                        MissingWasmTargetResolution::UsePrebuilt(path) => path,
                        MissingWasmTargetResolution::Skip => return None,
                        MissingWasmTargetResolution::Fail(msg) => panic!("{msg}"),
                    }
                } else {
                    let wasm_target_dir = root.join("target/t12-wasm-contract");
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
                    let built =
                        wasm_target_dir.join("wasm32-unknown-unknown/release/ken_wasm.wasm");
                    assert!(built.is_file(), "expected wasm at {}", built.display());
                    built
                };

                let bytes = fs::read(&wasm_path).expect("read compiled ken_wasm.wasm");
                verify_zero_host_imports(&bytes)
                    .expect("compiled ken_wasm.wasm MUST declare zero host imports");
                let build_sha256 = sha256_hex(&bytes);
                Some(CompiledWasmInfo {
                    path: wasm_path,
                    bytes,
                    build_sha256,
                    node_version: node_ver,
                })
            })
            .as_ref()
    }

    fn find_chrome_binary() -> Option<&'static PathBuf> {
        CHROME_BIN
            .get_or_init(|| {
                if let Ok(explicit) = std::env::var("KEN_CHROME_BIN") {
                    let trimmed = explicit.trim();
                    if !trimmed.is_empty() {
                        let p = PathBuf::from(trimmed);
                        return p.is_file().then_some(p);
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

    fn ensure_browser_harness() -> Option<(&'static CompiledWasmInfo, &'static PathBuf)> {
        let wasm = ensure_compiled_wasm()?;
        let chrome = find_chrome_binary();
        if chrome.is_none() {
            assert!(
                !require_browser_runtime(),
                "KEN_REQUIRE_BROWSER_RUNTIME=1 set but no local Chrome/Chromium binary was found (KEN_CHROME_BIN={:?})",
                std::env::var("KEN_CHROME_BIN").ok()
            );
            return None;
        }
        Some((wasm, chrome.expect("checked")))
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn ms_to_micros(ms: f64) -> u64 {
        if !ms.is_finite() || ms <= 0.0 {
            0
        } else {
            (ms * 1000.0).round() as u64
        }
    }

    fn run_headless_wasm_envelope(
        wasm_info: &CompiledWasmInfo,
        req_bytes: &[u8],
    ) -> HeadlessWasmEnvelope {
        let runner = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut child = Command::new("node")
            .arg(&runner)
            .arg(&wasm_info.path)
            .arg("envelope")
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
            .expect("write request");
        let out = child.wait_with_output().expect("wait headless-runner.mjs");
        assert!(
            out.status.success(),
            "headless-runner.mjs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let env: HeadlessWasmEnvelope =
            serde_json::from_slice(&out.stdout).expect("parse headless envelope");
        assert_eq!(env.abi_version, WASM_ABI_VERSION);
        assert!(env.imports.is_empty(), "WASM declared host imports");
        assert_eq!(env.live_allocations_after, 0);
        assert_eq!(env.live_bytes_after, 0);
        assert_eq!(env.wasm_build_id, wasm_info.build_sha256);
        assert!(env.exports.len() >= 14);
        env
    }

    fn run_headless_wasm_stress(
        wasm_info: &CompiledWasmInfo,
        req_bytes: &[u8],
        iterations: usize,
    ) -> HeadlessStressEnvelope {
        let runner = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut child = Command::new("node")
            .arg(&runner)
            .arg(&wasm_info.path)
            .arg("stress")
            .arg(iterations.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn headless-runner.mjs stress");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(req_bytes)
            .expect("write request");
        let out = child.wait_with_output().expect("wait headless stress");
        assert!(
            out.status.success(),
            "headless-runner.mjs stress failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let env: HeadlessStressEnvelope =
            serde_json::from_slice(&out.stdout).expect("parse headless stress");
        assert!(
            env.imports.is_empty(),
            "headless stress WASM declared host imports: {:?}",
            env.imports
        );
        assert_eq!(env.live_allocations_after, 0);
        assert_eq!(env.live_bytes_after, 0);
        assert_eq!(env.iterations, iterations);
        assert_eq!(env.wasm_build_id, wasm_info.build_sha256);
        env
    }

    fn run_browser_replay_and_export(
        html_path: &Path,
        chrome_bin: &Path,
    ) -> BrowserReplayExportReport {
        let script = repo_root().join("tools/wasm/offline-browser-exam.mjs");
        let out = Command::new("node")
            .arg(&script)
            .arg("replay-and-export")
            .arg(html_path)
            .env("KEN_CHROME_BIN", chrome_bin)
            .output()
            .expect("spawn offline-browser-exam.mjs replay-and-export");
        assert!(
            out.status.success(),
            "offline-browser-exam.mjs replay-and-export failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: BrowserReplayExportReport =
            serde_json::from_slice(&out.stdout).expect("parse BrowserReplayExportReport");
        assert!(
            report.external_network_requests.is_empty(),
            "offline browser made external network requests: {:?}",
            report.external_network_requests
        );
        assert!(
            report.csp_violations.is_empty(),
            "offline browser reported CSP violations: {:?}",
            report.csp_violations
        );
        assert!(
            report.console_errors.is_empty(),
            "offline browser reported console errors: {:?}",
            report.console_errors
        );
        report
    }

    fn run_browser_direct_wasm_probe(
        wasm_info: &CompiledWasmInfo,
        req_bytes: &[u8],
        chrome_bin: &Path,
    ) -> BrowserDirectWasmProbeReport {
        let script = repo_root().join("tools/wasm/offline-browser-exam.mjs");
        let mut child = Command::new("node")
            .arg(&script)
            .arg("direct-wasm-probe")
            .arg(&wasm_info.path)
            .env("KEN_CHROME_BIN", chrome_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn offline-browser-exam.mjs direct-wasm-probe");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(req_bytes)
            .expect("write direct probe request");
        let out = child
            .wait_with_output()
            .expect("wait offline-browser-exam.mjs direct-wasm-probe");
        assert!(
            out.status.success(),
            "offline-browser-exam.mjs direct-wasm-probe failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: BrowserDirectWasmProbeReport =
            serde_json::from_slice(&out.stdout).expect("parse BrowserDirectWasmProbeReport");
        assert!(
            report.imports.is_empty(),
            "browser WASM declared host imports: {:?}",
            report.imports
        );
        assert_eq!(report.abi_version, WASM_ABI_VERSION);
        assert_eq!(report.live_allocations_after, 0);
        assert_eq!(report.live_bytes_after, 0);
        assert!(report.exports_count >= 14);
        assert_eq!(report.wasm_build_id, wasm_info.build_sha256);
        assert!(
            report.external_network_requests.is_empty(),
            "browser direct probe made external requests: {:?}",
            report.external_network_requests
        );
        assert!(
            report.csp_violations.is_empty(),
            "browser direct probe reported CSP violations: {:?}",
            report.csp_violations
        );
        assert!(
            report.console_errors.is_empty(),
            "browser direct probe reported console errors: {:?}",
            report.console_errors
        );
        report
    }

    fn run_browser_cold_vs_warm(
        html_path: &Path,
        warm_repeats: usize,
        chrome_bin: &Path,
    ) -> BrowserColdVsWarmReport {
        let script = repo_root().join("tools/wasm/offline-browser-exam.mjs");
        let out = Command::new("node")
            .arg(&script)
            .arg("cold-vs-warm")
            .arg(html_path)
            .arg(warm_repeats.to_string())
            .env("KEN_CHROME_BIN", chrome_bin)
            .output()
            .expect("spawn offline-browser-exam.mjs cold-vs-warm");
        assert!(
            out.status.success(),
            "offline-browser-exam.mjs cold-vs-warm failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: BrowserColdVsWarmReport =
            serde_json::from_slice(&out.stdout).expect("parse BrowserColdVsWarmReport");
        assert!(
            report.console_errors.is_empty(),
            "offline browser cold-vs-warm reported console errors: {:?}",
            report.console_errors
        );
        report
    }

    struct MultiHostRawExecution {
        native_bytes: Vec<u8>,
        host_runs: Vec<(HostRuntimeTelemetry, Vec<u8>)>,
    }

    /// Executes `req_bytes` across Native Rust, tracked Native C-ABI, compiled Headless Node WASM
    /// (when available), and real Offline Chrome Browser Worker (when available), asserting
    /// exact byte-for-byte canonical JCS equality across every host!
    #[allow(clippy::too_many_lines)]
    fn execute_raw_request_across_all_hosts(req_bytes: &[u8]) -> MultiHostRawExecution {
        let mut host_runs = Vec::new();

        let t0 = Instant::now();
        let native_bytes = execute_request_bytes(req_bytes, &AtomicBool::new(false));
        let native_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        host_runs.push((
            HostRuntimeTelemetry {
                host_label: "native".to_owned(),
                build_id: format!("ken-wasm-core/{}", env!("CARGO_PKG_VERSION")),
                browser_version: None,
                wasm_runner_version: None,
                peak_live_bytes: None,
                linear_memory_bytes: None,
                elapsed_micros: native_us,
                external_network_requests: None,
                csp_violations: None,
            },
            native_bytes.clone(),
        ));

        let abi_bytes = {
            let _guard = ABI_TEST_LOCK.lock().expect("abi lock");
            let t1 = Instant::now();
            let out = safe_abi_roundtrip(req_bytes, false).expect("safe_abi_roundtrip");
            let abi_us = u64::try_from(t1.elapsed().as_micros()).unwrap_or(u64::MAX);
            assert_eq!(ken_wasm_live_allocations(), 0);
            assert_eq!(ken_wasm_live_bytes(), 0);
            host_runs.push((
                HostRuntimeTelemetry {
                    host_label: "native-abi".to_owned(),
                    build_id: format!("ken-wasm-abi/v{WASM_ABI_VERSION}"),
                    browser_version: None,
                    wasm_runner_version: Some(format!("ken-wasm-abi/v{WASM_ABI_VERSION}")),
                    peak_live_bytes: None,
                    linear_memory_bytes: None,
                    elapsed_micros: abi_us,
                    external_network_requests: None,
                    csp_violations: None,
                },
                out.clone(),
            ));
            out
        };
        assert_eq!(native_bytes, abi_bytes, "native vs C-ABI bytes diverged");

        if let Some(wasm_info) = ensure_compiled_wasm() {
            let env = run_headless_wasm_envelope(wasm_info, req_bytes);
            let wasm_bytes = decode_base64_bounded(&env.response_base64, 16 * 1024 * 1024)
                .expect("decode headless wasm response");
            assert_eq!(
                native_bytes,
                wasm_bytes,
                "native vs headless Node WASM bytes diverged!\nnative: {}\nwasm:   {}",
                String::from_utf8_lossy(&native_bytes),
                String::from_utf8_lossy(&wasm_bytes)
            );
            host_runs.push((
                HostRuntimeTelemetry {
                    host_label: "wasm-headless-node".to_owned(),
                    build_id: env.wasm_build_id,
                    browser_version: None,
                    wasm_runner_version: Some(wasm_info.node_version.clone()),
                    peak_live_bytes: Some(u64::try_from(env.peak_live_bytes).unwrap_or(u64::MAX)),
                    linear_memory_bytes: Some(
                        u64::try_from(env.linear_memory_bytes).unwrap_or(u64::MAX),
                    ),
                    elapsed_micros: ms_to_micros(env.elapsed_ms),
                    external_network_requests: None,
                    csp_violations: None,
                },
                wasm_bytes,
            ));

            if let Some((_, chrome_bin)) = ensure_browser_harness() {
                let b_env = run_browser_direct_wasm_probe(wasm_info, req_bytes, chrome_bin);
                let browser_bytes = decode_base64_bounded(&b_env.response_base64, 16 * 1024 * 1024)
                    .expect("decode browser direct probe response");
                assert_eq!(
                    native_bytes,
                    browser_bytes,
                    "native vs offline Chrome WASM worker bytes diverged!\nnative:  {}\nbrowser: {}",
                    String::from_utf8_lossy(&native_bytes),
                    String::from_utf8_lossy(&browser_bytes)
                );
                host_runs.push((
                    HostRuntimeTelemetry {
                        host_label: "offline-browser-chrome".to_owned(),
                        build_id: b_env.wasm_build_id,
                        browser_version: Some(b_env.browser_version),
                        wasm_runner_version: Some(b_env.node_version),
                        peak_live_bytes: Some(
                            u64::try_from(b_env.peak_live_bytes).unwrap_or(u64::MAX),
                        ),
                        linear_memory_bytes: Some(
                            u64::try_from(b_env.linear_memory_bytes).unwrap_or(u64::MAX),
                        ),
                        elapsed_micros: ms_to_micros(b_env.elapsed_ms),
                        external_network_requests: Some(b_env.external_network_requests.len()),
                        csp_violations: Some(b_env.csp_violations.len()),
                    },
                    browser_bytes,
                ));
            }
        }

        MultiHostRawExecution {
            native_bytes,
            host_runs,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn build_catalog_pair(
        relation: &str,
        profile: NumericProfile,
        use_fact_id_grain: bool,
    ) -> (CatalogV2, EvidenceCatalogV1, String, String) {
        let value_physical_type = match profile {
            NumericProfile::ExactV1 => "Int64",
            NumericProfile::Binary64FiniteV1 => "Float64",
        };
        let mut fields = Vec::new();
        let mut ev_fields = BTreeMap::new();
        let grain = if use_fact_id_grain {
            fields.push(FieldV2 {
                id: "fact_id".to_owned(),
                physical_type: "String".to_owned(),
                semantic_type: SemanticTypeV2 {
                    quantity_kind: "FactId".to_owned(),
                    unit: "dimension".to_owned(),
                    currency: None,
                    temporal_role: None,
                    law: CatalogMeasureLaw::NonAdditive,
                    additive_across: vec![],
                    zero_denominator: None,
                },
            });
            ev_fields.insert(
                "fact_id".to_owned(),
                FieldEvidenceV1 {
                    nullable: false,
                    domain: None,
                    roles: vec![EvidenceRole::Public],
                },
            );
            vec!["fact_id".to_owned(), "group".to_owned()]
        } else {
            vec!["group".to_owned()]
        };
        let additive_across = grain.clone();
        fields.push(FieldV2 {
            id: "group".to_owned(),
            physical_type: "String".to_owned(),
            semantic_type: SemanticTypeV2 {
                quantity_kind: "GroupId".to_owned(),
                unit: "dimension".to_owned(),
                currency: None,
                temporal_role: None,
                law: CatalogMeasureLaw::NonAdditive,
                additive_across: vec![],
                zero_denominator: None,
            },
        });
        fields.push(FieldV2 {
            id: "value".to_owned(),
            physical_type: value_physical_type.to_owned(),
            semantic_type: SemanticTypeV2 {
                quantity_kind: "MetricValue".to_owned(),
                unit: "count".to_owned(),
                currency: None,
                temporal_role: None,
                law: CatalogMeasureLaw::Sum,
                additive_across,
                zero_denominator: None,
            },
        });
        ev_fields.insert(
            "group".to_owned(),
            FieldEvidenceV1 {
                nullable: false,
                domain: None,
                roles: vec![EvidenceRole::Public],
            },
        );
        ev_fields.insert(
            "value".to_owned(),
            FieldEvidenceV1 {
                nullable: false,
                domain: None,
                roles: vec![EvidenceRole::Public],
            },
        );
        let base_catalog = CatalogV2 {
            format: CATALOG_V2_FORMAT.to_owned(),
            semantic_profile: SemanticProfileId::try_from("ken.semantic/v1".to_owned())
                .expect("semantic profile"),
            numeric_profiles: vec![
                EXACT_PROFILE_ID.to_owned(),
                KEN_BINARY64_PROFILE_ID.to_owned(),
            ],
            law_ids: vec![
                "D01".to_owned(),
                "D02".to_owned(),
                "D03".to_owned(),
                "D04".to_owned(),
                "D05".to_owned(),
                "D06".to_owned(),
                "S01".to_owned(),
            ],
            relations: vec![RelationV2 {
                name: relation.to_owned(),
                layer: RelationLayer::Silver,
                grain,
                fields,
            }],
        };
        let base_digest = catalog_digest_hex(&base_catalog).expect("base catalog digest");
        let evidence_catalog = EvidenceCatalogV1 {
            format: EVIDENCE_CATALOG_V1_FORMAT.to_owned(),
            base_catalog_digest: base_digest.clone(),
            relations: BTreeMap::from([(
                relation.to_owned(),
                RelationEvidenceV1 {
                    privacy_unit: None,
                    fields: ev_fields,
                },
            )]),
            relationships: BTreeMap::new(),
        };
        let ev_digest =
            evidence_catalog_digest_hex(&evidence_catalog).expect("evidence catalog digest");
        (base_catalog, evidence_catalog, base_digest, ev_digest)
    }

    fn build_grouped_sum_ir(
        relation: &str,
        profile: NumericProfile,
        ranked_limit: Option<usize>,
    ) -> QueryIr {
        let val_ty = match profile {
            NumericProfile::ExactV1 => SemanticType::ExactInt,
            NumericProfile::Binary64FiniteV1 => SemanticType::Binary64Finite,
        };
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
        let root = if let Some(limit) = ranked_limit {
            let sorted = QueryNode::Sort {
                input: Box::new(projected),
                keys: vec![
                    SortKey {
                        expr: Expr::Field {
                            field_id: "total".to_owned(),
                            semantic_type: val_ty,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    },
                    SortKey {
                        expr: Expr::Field {
                            field_id: "group".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    },
                ],
            };
            QueryNode::Limit {
                input: Box::new(sorted),
                count: u64::try_from(limit).expect("limit fits u64"),
            }
        } else {
            QueryNode::Sort {
                input: Box::new(projected),
                keys: vec![SortKey {
                    expr: Expr::Field {
                        field_id: "group".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    direction: SortDirection::Asc,
                    nulls: NullsOrder::Last,
                }],
            }
        };

        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            numeric_profile: profile.id().to_owned(),
            parameters: BTreeMap::new(),
            root,
        }
    }

    fn build_branch_schema(
        relation: &str,
        profile: NumericProfile,
        use_fact_id_grain: bool,
    ) -> BranchRelationSchema {
        let val_ty = match profile {
            NumericProfile::ExactV1 => SemanticType::ExactInt,
            NumericProfile::Binary64FiniteV1 => SemanticType::Binary64Finite,
        };
        let mut fields = Vec::new();
        let fact_id_field = if use_fact_id_grain {
            fields.push(TypedFieldRef {
                field_id: "fact_id".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("dimension".to_owned()),
                currency: None,
                temporal_role: None,
            });
            Some("fact_id".to_owned())
        } else {
            None
        };
        fields.push(TypedFieldRef {
            field_id: "group".to_owned(),
            semantic_type: SemanticType::String,
            unit: Some("dimension".to_owned()),
            currency: None,
            temporal_role: None,
        });
        fields.push(TypedFieldRef {
            field_id: "value".to_owned(),
            semantic_type: val_ty,
            unit: Some("count".to_owned()),
            currency: None,
            temporal_role: None,
        });
        BranchRelationSchema {
            relation: relation.to_owned(),
            fact_id_field,
            fields,
        }
    }

    fn build_relation_catalog_meta(
        relation: &str,
        use_fact_id_grain: bool,
    ) -> BTreeMap<String, RelationMeta> {
        let mut fields = BTreeMap::from([
            (
                "group".to_owned(),
                FieldMeta {
                    field_id: "group".to_owned(),
                    quantity_kind: "GroupId".to_owned(),
                    law: MeasureLaw::NonAdditive,
                    unit: "dimension".to_owned(),
                    currency: None,
                    temporal_role: None,
                    additive_across: BTreeSet::new(),
                },
            ),
            (
                "value".to_owned(),
                FieldMeta {
                    field_id: "value".to_owned(),
                    quantity_kind: "MetricValue".to_owned(),
                    law: MeasureLaw::Sum,
                    unit: "count".to_owned(),
                    currency: None,
                    temporal_role: None,
                    additive_across: BTreeSet::from(["group".to_owned()]),
                },
            ),
        ]);
        let grain = if use_fact_id_grain {
            fields.insert(
                "fact_id".to_owned(),
                FieldMeta {
                    field_id: "fact_id".to_owned(),
                    quantity_kind: "FactId".to_owned(),
                    law: MeasureLaw::NonAdditive,
                    unit: "dimension".to_owned(),
                    currency: None,
                    temporal_role: None,
                    additive_across: BTreeSet::new(),
                },
            );
            if let Some(v) = fields.get_mut("value") {
                v.additive_across.insert("fact_id".to_owned());
            }
            vec!["fact_id".to_owned(), "group".to_owned()]
        } else {
            vec!["group".to_owned()]
        };
        BTreeMap::from([(
            relation.to_owned(),
            RelationMeta {
                name: relation.to_owned(),
                grain,
                fields,
            },
        )])
    }

    fn row_to_canonical_fields(row: &Row) -> BTreeMap<String, CanonicalValue> {
        row.fields
            .iter()
            .map(|(k, v)| {
                let cv = match v {
                    Value::Null => CanonicalValue::Null,
                    Value::Bool(b) => CanonicalValue::Bool(*b),
                    Value::ExactInt(i) => CanonicalValue::ExactInt(
                        ExactInt::parse(&i.to_canonical_string()).expect("exact int"),
                    ),
                    Value::Binary64Finite(f) => {
                        let norm = if *f == 0.0 { 0.0 } else { *f };
                        CanonicalValue::Binary64Finite(norm)
                    }
                    Value::String(s) => CanonicalValue::String(s.clone()),
                    other @ Value::ExactRational(_) => {
                        panic!("unexpected silver value in fixture: {other:?}")
                    }
                };
                (k.clone(), cv)
            })
            .collect()
    }

    struct ScenarioBuildInput<'a> {
        namespace: &'a str,
        relation: &'a str,
        authorization_scope: &'a str,
        files: &'a [FixtureFile],
        scenario_id: &'a str,
        targets: &'a [FixtureTarget],
        profile: NumericProfile,
        ranked_limit: Option<usize>,
        use_fact_id_grain: bool,
    }

    struct BuiltChildScenario {
        parent_bundle: PortableBundleV2,
        scenario_spec: ChildScenarioSpec,
        verify_policy: RecipientVerifyPolicy,
        trust_snapshot_digest: String,
        numeric_profile_digest: String,
        ir: QueryIr,
        branch_receipt: BranchReceipt,
        branch_receipt_digest: String,
        baseline_rows: Vec<Row>,
        branch_rows: Vec<Row>,
        branch_lineage_refs: Vec<String>,
        branch_lineage_digest: String,
        baseline_result_digest: String,
        branch_result_digest: String,
        delta_status: String,
        delta_digest: Option<String>,
        oracle_assertions: Vec<OracleAssertion>,
    }

    fn parse_fixture_lines_to_oracle_assertions(
        files: &[FixtureFile],
        profile: NumericProfile,
    ) -> Vec<OracleAssertion> {
        let mut out = Vec::new();
        for file in files {
            for line in &file.lines {
                let v: JsonValue = serde_json::from_str(line).expect("parse jsonl for oracle");
                let run = v["run"].as_str().expect("run").to_owned();
                let seq = v["seq"].as_u64().expect("seq");
                let fact_id = v["fact_id"].as_str().expect("fact_id").to_owned();
                let effective_at = v["effective_at"].as_i64().expect("effective_at");
                let observed_at = v["observed_at"].as_i64().expect("observed_at");
                let kind_str = v["kind"].as_str().expect("kind");
                let canonical_line =
                    canonicalize_value_jcs(&v).expect("jcs bronze record for oracle");
                let record_sha256 = sha256_hex(&canonical_line);
                let evidence_ref = format!("parley:{fact_id}:{run}:{seq}@{record_sha256}");
                let kind = match kind_str {
                    "assert" => {
                        let payload = v["payload"].as_object().expect("payload obj");
                        let mut fields = BTreeMap::new();
                        for (k, fv) in payload {
                            let ov = if let Some(s) = fv.as_str() {
                                OracleValue::String {
                                    value: s.to_owned(),
                                }
                            } else if let Some(obj) = fv.as_object() {
                                if obj.get("$type").and_then(JsonValue::as_str)
                                    == Some("ken.int/v1")
                                {
                                    let val_i128 = obj["value"]
                                        .as_str()
                                        .expect("ken.int/v1 value")
                                        .parse::<i128>()
                                        .expect("parse i128");
                                    OracleValue::Int { value: val_i128 }
                                } else {
                                    panic!("unexpected tagged oracle payload: {obj:?}");
                                }
                            } else if profile == NumericProfile::Binary64FiniteV1 {
                                OracleValue::binary64(fv.as_f64().expect("f64"))
                                    .expect("finite f64")
                            } else {
                                OracleValue::Int {
                                    value: i128::from(fv.as_i64().expect("i64")),
                                }
                            };
                            fields.insert(k.clone(), ov);
                        }
                        OracleAssertionKind::Assert { fields }
                    }
                    "tombstone" => OracleAssertionKind::Tombstone,
                    other => panic!("unexpected fixture assertion kind: {other}"),
                };
                out.push(OracleAssertion {
                    run,
                    seq,
                    fact_id,
                    effective_at,
                    observed_at,
                    kind,
                    evidence_ref,
                });
            }
        }
        out
    }

    #[allow(clippy::too_many_lines)]
    fn build_parent_and_child_scenario(
        fixture: &T12ExamFixture,
        input: &ScenarioBuildInput<'_>,
    ) -> BuiltChildScenario {
        let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut capture_inputs = Vec::new();
        let mut raw_cut_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for file in input.files {
            let content = format!("{}\n", file.lines.join("\n"));
            let full_path = format!("/cut/{}", file.logical_name);
            if let Some((parent, _)) = full_path.rsplit_once('/') {
                fs_mem
                    .create_dir_all(parent, Access::Default)
                    .expect("create dir");
            }
            fs_mem
                .create_new(&full_path, content.as_bytes(), Access::Default)
                .expect("write bronze file");
            capture_inputs.push(CaptureInput {
                logical_name: file.logical_name.clone(),
                path: full_path,
                source: file.source,
            });
            raw_cut_files.insert(file.logical_name.clone(), content.into_bytes());
        }

        let cut_manifest =
            capture_manifest(&fs_mem, input.namespace, &capture_inputs).expect("capture cut");
        let inventory = pin_authoritative_inventory(
            &fs_mem,
            input.namespace,
            &fixture.authority_id,
            &capture_inputs,
        )
        .expect("pin inventory");
        let scanned = scan_verified_cut(&fs_mem, "/cut", &cut_manifest).expect("scan cut");
        let resolved_baseline =
            resolve_verified_cut(&fs_mem, "/cut", &cut_manifest).expect("resolve baseline");
        let source_history = build_source_history_inventory_from_cut(
            &fs_mem,
            "/cut",
            &inventory,
            &cut_manifest,
            input.relation,
        )
        .expect("source history");

        let (base_catalog, evidence_catalog, base_catalog_digest, evidence_catalog_digest) =
            build_catalog_pair(input.relation, input.profile, input.use_fact_id_grain);
        let ir = build_grouped_sum_ir(input.relation, input.profile, input.ranked_limit);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let numeric_profile_digest = profile_digest_hex(input.profile).expect("profile digest");
        let resolution_profile_digest =
            canonical_resolution_profile_digest_hex(&fixture.resolver_version)
                .expect("resolution profile digest");
        let scope_binding =
            ScopeBinding::new(&fixture.audience, input.authorization_scope).expect("scope binding");
        let catalog_pair = PinnedCatalogPair::new(&base_catalog_digest, &evidence_catalog_digest)
            .expect("catalog pair");

        let schema = build_branch_schema(input.relation, input.profile, input.use_fact_id_grain);
        let relation_meta = build_relation_catalog_meta(input.relation, input.use_fact_id_grain);
        let exec_ctx = ExecContext::with_scopes([input.relation.to_owned()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let baseline_silver_rows =
            decode_silver_rows(&resolved_baseline.rows, &schema, &mut tracker, &exec_ctx)
                .expect("decode silver");

        let plan = AdmittedPlan {
            query_ir_digest: ir_digest.clone(),
            cut_digest: scanned.cut_id.clone(),
            catalog_digest: base_catalog_digest.clone(),
            obligations: Vec::new(),
        };
        let baseline_provider = BranchCutProvider::for_baseline(
            &scanned.cut_id,
            input.relation,
            baseline_silver_rows.clone(),
        );
        let baseline_rows = execute_with_budget(
            &plan,
            &ir,
            &baseline_provider,
            &exec_ctx,
            ExactBudget::default(),
        )
        .expect("execute baseline");
        let baseline_result_digest =
            canonical_result_digest_hex(&baseline_rows).expect("baseline result digest");
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &exec_ctx,
            &baseline_rows,
            ExecutionMetadata {
                invocation_id: "ken-t12/baseline".to_owned(),
                physical_plan_id: "ken-exec/t12/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("baseline receipt");
        let baseline_lineage =
            BranchLineageRecord::from_rows(&baseline_rows).expect("baseline lineage");

        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: input.namespace.to_owned(),
            native_cut_digest: scanned.cut_id.clone(),
            resolver_version: fixture.resolver_version.clone(),
            catalog_digest: base_catalog_digest.clone(),
            evidence_catalog_digest: Some(evidence_catalog_digest.clone()),
            numeric_profile_id: input.profile.id().to_owned(),
            numeric_profile_digest: numeric_profile_digest.clone(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope_binding.scope_digest().to_owned(),
        };

        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(
                &fixture.signing_key.key_id,
                &fixture.signing_key.algorithm,
                &fixture.signing_key.secret_hex,
            )
            .expect("register key");

        let mut trust_snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: format!("snap-pr06-t12-{}", input.namespace),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2027-12-31T23:59:59Z".to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: fixture.issuer_id.clone(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![
                        AuthorityKind::Attested,
                        AuthorityKind::Reconstructed,
                    ],
                    allowed_verifier_profiles: vec![fixture.verifier_profile_id.clone()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![input.namespace.to_owned()],
                    allowed_audiences: vec![fixture.audience.clone()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![input.relation.to_owned()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::ResolutionHistory,
                    ],
                    allowed_scope_digests: vec![],
                },
                pinned_keys: vec![TrustedKey {
                    key_id: fixture.signing_key.key_id.clone(),
                    algorithm: fixture.signing_key.algorithm.clone(),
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
        let trust_snapshot_digest =
            trust_snapshot_digest_hex(&trust_snapshot).expect("trust snapshot digest");
        trust_snapshot.snapshot_digest = Some(trust_snapshot_digest.clone());

        let mut segment_store =
            CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, input.namespace, &scanned.cut_id)
                .expect("segment store");
        let silver_rows_seg: Vec<SegmentRow> = baseline_silver_rows
            .iter()
            .map(|r| SegmentRow {
                values: row_to_canonical_fields(r),
            })
            .collect();
        let silver_seg_id = format!("seg-silver-{}", input.relation);
        let bronze_seg_id = format!("seg-bronze-{}", input.relation);
        let (silver_content_hash, silver_content_len) = segment_store
            .register_segment_rows(&silver_seg_id, silver_rows_seg.clone())
            .expect("register silver segment");
        let bronze_content_hash = source_history
            .canonical_digest_hex()
            .expect("source history digest");
        segment_store
            .register_verified_segment(&bronze_seg_id, &bronze_content_hash, silver_rows_seg)
            .expect("register bronze segment");

        let val_ty = match input.profile {
            NumericProfile::ExactV1 => SemanticType::ExactInt,
            NumericProfile::Binary64FiniteV1 => SemanticType::Binary64Finite,
        };
        let unrestricted = PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: true,
        };

        let make_claim_proof = |claim_id: &str,
                                wid: &str,
                                layer: Layer,
                                claim_kind: CompletenessKind,
                                content_digest: &str| {
            let mut w = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: wid.to_owned(),
                subject: subject.clone(),
                layer,
                relation: input.relation.to_owned(),
                claim_kind,
                domain: unrestricted.clone(),
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![content_digest.to_owned()],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: fixture.issuer_id.clone(),
                    verifier_profile_id: fixture.verifier_profile_id.clone(),
                    trust_snapshot_digest: Some(trust_snapshot_digest.clone()),
                    valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                    valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                },
                instantiated_requirement_digest: None,
                derivation_digest: None,
                witness_digest: None,
                signatures: vec![],
                metadata: None,
            };
            let wd = witness_digest_hex(&w).expect("witness digest");
            w.witness_digest = Some(wd.clone());
            let att = OfflineTrustVerifier::sign_attestation(
                &w,
                &trust_snapshot_digest,
                &fixture.audience,
                &fixture.signing_key.key_id,
                &fixture.signing_key.algorithm,
                &fixture.signing_key.secret_hex,
            )
            .expect("sign attestation");
            let proof = WitnessProof::Attestation(att);
            (
                wd,
                ClaimVerificationInput {
                    witness: w.clone(),
                    proof: proof.clone(),
                },
                CoverageClaimProofEntry {
                    claim_id: claim_id.to_owned(),
                    witness: w,
                    proof: WireWitnessProof::from(&proof),
                },
            )
        };

        let silver_claim_id = "claim-silver-complete".to_owned();
        let bronze_claim_id = "claim-bronze-history".to_owned();
        let (silver_wd, silver_ci, silver_wire) = make_claim_proof(
            &silver_claim_id,
            "wit-silver",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            &silver_content_hash,
        );
        let (bronze_wd, bronze_ci, bronze_wire) = make_claim_proof(
            &bronze_claim_id,
            "wit-bronze",
            Layer::Bronze,
            CompletenessKind::ResolutionHistory,
            &bronze_content_hash,
        );

        let grain_vec = if input.use_fact_id_grain {
            vec!["fact_id".to_owned(), "group".to_owned()]
        } else {
            vec!["group".to_owned()]
        };
        let mut coverage_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: vec![
                SegmentDescriptor {
                    segment_id: silver_seg_id.clone(),
                    layer: Layer::Silver,
                    relation: input.relation.to_owned(),
                    grain: grain_vec.clone(),
                    fields: schema.fields.clone(),
                    domain: unrestricted.clone(),
                    temporal_axis: None,
                    completeness_kind: CompletenessKind::CompleteRelation,
                    content_ref: ContentRef::Local {
                        content_digest: silver_content_hash,
                        byte_length: silver_content_len,
                    },
                },
                SegmentDescriptor {
                    segment_id: bronze_seg_id.clone(),
                    layer: Layer::Bronze,
                    relation: input.relation.to_owned(),
                    grain: grain_vec.clone(),
                    fields: schema.fields.clone(),
                    domain: unrestricted,
                    temporal_axis: None,
                    completeness_kind: CompletenessKind::ResolutionHistory,
                    content_ref: ContentRef::Local {
                        content_digest: bronze_content_hash,
                        byte_length: 1,
                    },
                },
            ],
            coverage_claims: vec![
                CoverageClaim {
                    claim_id: silver_claim_id.clone(),
                    segment_id: silver_seg_id,
                    witness_digest: Some(silver_wd),
                    establishment_kind: EstablishmentKind::Attested,
                },
                CoverageClaim {
                    claim_id: bronze_claim_id.clone(),
                    segment_id: bronze_seg_id,
                    witness_digest: Some(bronze_wd),
                    establishment_kind: EstablishmentKind::Attested,
                },
            ],
            issuer_id: fixture.issuer_id.clone(),
            verifier_profile_id: fixture.verifier_profile_id.clone(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        coverage_manifest.manifest_digest =
            Some(manifest_digest_hex(&coverage_manifest).expect("manifest digest"));

        let claim_inputs =
            BTreeMap::from([(silver_claim_id, silver_ci), (bronze_claim_id, bronze_ci)]);
        let eval_time = UtcTimestamp::parse(&fixture.evaluation_time).expect("eval time");
        let solver_config = CoverageSolverConfig {
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_snapshot_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };

        let mut field_types = BTreeMap::from([
            (
                (input.relation.to_owned(), "group".to_owned()),
                SemanticType::String,
            ),
            ((input.relation.to_owned(), "value".to_owned()), val_ty),
        ]);
        if input.use_fact_id_grain {
            field_types.insert(
                (input.relation.to_owned(), "fact_id".to_owned()),
                SemanticType::String,
            );
        }
        let baseline_variant = OperationFootprintVariant::ValueQuery {
            subject: subject.clone(),
            requested_observations: vec![
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ],
        };
        let baseline_fp = derive_operation_footprint(
            &ir,
            &baseline_variant,
            &relation_meta,
            &field_types,
            FootprintLimits::DEFAULT,
            DomainBudget::DEFAULT,
        )
        .expect("baseline footprint");
        let baseline_solve = verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &baseline_fp.footprint,
                manifest: &coverage_manifest,
                claim_inputs: &claim_inputs,
                catalog_pair: &catalog_pair,
                trust_snapshot: &trust_snapshot,
                audience: &fixture.audience,
                scope_binding: Some(&scope_binding),
                evaluation_time: eval_time,
                live_revocation_verified: false,
                catalog: &relation_meta,
                config: &solver_config,
            },
            &verifier,
            &segment_store,
        )
        .expect("solve baseline coverage");
        let baseline_decision = match baseline_solve {
            CoverageSolveOutcome::Established { decision, .. } => decision,
            other => panic!("expected baseline coverage Established, got {other:?}"),
        };
        let baseline_coverage_decision_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&baseline_decision).expect("bdec val"))
                .expect("bdec jcs");

        // Serialize shared canonical entries for the parent baseline bundle.
        let query_ir_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&ir).expect("ir val")).expect("ir jcs");
        let base_catalog_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&base_catalog).expect("cat val"))
                .expect("cat jcs");
        let evidence_catalog_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&evidence_catalog).expect("ev val"))
                .expect("ev jcs");
        let numeric_profile_bytes = canonicalize_value_jcs(
            &serde_json::to_value(NumericProfileEntry {
                profile: input.profile.id().to_owned(),
                profile_digest: Some(numeric_profile_digest.clone()),
            })
            .expect("num prof val"),
        )
        .expect("num prof jcs");
        let execution_profile_bytes = canonicalize_value_jcs(
            &serde_json::to_value(ExecutionProfileEntry {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("exec prof val"),
        )
        .expect("exec prof jcs");
        let resolution_profile_bytes = canonicalize_value_jcs(
            &serde_json::to_value(ResolutionProfileEntry {
                version: None,
                resolver_version: fixture.resolver_version.clone(),
            })
            .expect("res prof val"),
        )
        .expect("res prof jcs");
        let coverage_manifest_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&coverage_manifest).expect("cm val"))
                .expect("cm jcs");
        let trust_snapshot_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&trust_snapshot).expect("ts val"))
                .expect("ts jcs");
        let pinned_cut_bytes = canonicalize_value_jcs(
            &serde_json::to_value(PinnedParleyCutEntry {
                format: PINNED_PARLEY_CUT_FORMAT.to_owned(),
                inventory: inventory.clone(),
                manifest: cut_manifest.clone(),
            })
            .expect("pinned cut val"),
        )
        .expect("pinned cut jcs");
        let claim_proofs_bytes = canonicalize_value_jcs(
            &serde_json::to_value(CoverageClaimProofsEntry {
                format: COVERAGE_CLAIM_PROOFS_FORMAT.to_owned(),
                claims: vec![silver_wire, bronze_wire],
            })
            .expect("claim proofs val"),
        )
        .expect("claim proofs jcs");

        let baseline_expected_result =
            encode_rows_to_expected_result(&baseline_rows).expect("encode baseline expected");
        let baseline_expected_result_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&baseline_expected_result).expect("baseline exp val"),
        )
        .expect("baseline exp jcs");
        let baseline_expected_lineage_bytes = canonical_branch_lineage_jcs(&baseline_lineage)
            .expect("baseline lineage jcs")
            .into_bytes();
        let baseline_receipt_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&baseline_receipt).expect("receipt val"))
                .expect("receipt jcs");

        let mut parent_entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: query_ir_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.v2.json".to_owned(),
                bytes: base_catalog_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.v1.json".to_owned(),
                bytes: evidence_catalog_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: numeric_profile_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: execution_profile_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: resolution_profile_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage.manifest.json".to_owned(),
                bytes: coverage_manifest_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageDecision,
                path: "evidence/coverage.decision.json".to_owned(),
                bytes: baseline_coverage_decision_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::TrustSnapshot,
                path: "trust/snapshot.v1.json".to_owned(),
                bytes: trust_snapshot_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/pinned-parley-cut.json".to_owned(),
                bytes: pinned_cut_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/coverage-claim-proofs.json".to_owned(),
                bytes: claim_proofs_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: baseline_expected_result_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: baseline_expected_lineage_bytes,
            },
        ];
        for (logical_name, bytes) in raw_cut_files {
            parent_entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: format!("inputs/cut/files/{logical_name}"),
                bytes,
            });
        }

        let parent_bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            parent_entries,
            BundleLimitsV2::default(),
        )
        .expect("export parent baseline bundle");

        // Build assertion overlay + F08 checked operation admission + native branch execution + attribution.
        let targets: Vec<AssertionOverlayTarget> = input
            .targets
            .iter()
            .map(|t| {
                AssertionOverlayTarget::new(t.fact_id.clone(), t.run.clone(), t.seq)
                    .expect("overlay target")
            })
            .collect();
        let overlay = AssertionOverlay::new(
            input.scenario_id.to_owned(),
            OverlayBinding {
                base_cut_digest: scanned.cut_id.clone(),
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: input.namespace.to_owned(),
                relation: input.relation.to_owned(),
                scope_digest: scope_binding.scope_digest().to_owned(),
            },
            targets,
        )
        .expect("assertion overlay");
        let overlay_digest =
            ken_history::compute_assertion_overlay_digest(&overlay).expect("overlay digest");
        let overlay_bytes = serialize_assertion_overlay_jcs(&overlay)
            .expect("overlay jcs")
            .into_bytes();

        let auth = CheckedAuthorization {
            audience: fixture.audience.clone(),
            grant: AudienceGrant::Entitled,
            population_scope: input.authorization_scope.to_owned(),
            authorized_relations: BTreeSet::from([input.relation.to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        };

        let variant = OperationFootprintVariant::SourceRehearsal {
            spec: SourceRehearsalSpec {
                baseline_subject: subject,
                scenario_id: overlay.scenario_id().to_owned(),
                scenario_digest: overlay_digest,
                explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
                targets: overlay
                    .targets()
                    .iter()
                    .map(|t| SourceRetractionTarget {
                        fact_id: t.fact_id().to_owned(),
                        run: t.run().to_owned(),
                        seq: t.seq(),
                    })
                    .collect(),
                competing_fact_ids: resolved_baseline
                    .rows
                    .iter()
                    .map(|r| r.fact_id.clone())
                    .collect(),
            },
        };
        let op_footprint = derive_operation_footprint(
            &ir,
            &variant,
            &relation_meta,
            &field_types,
            FootprintLimits::DEFAULT,
            DomainBudget::DEFAULT,
        )
        .expect("derive rehearsal footprint");

        let branch_solve = verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &op_footprint.footprint,
                manifest: &coverage_manifest,
                claim_inputs: &claim_inputs,
                catalog_pair: &catalog_pair,
                trust_snapshot: &trust_snapshot,
                audience: &fixture.audience,
                scope_binding: Some(&scope_binding),
                evaluation_time: eval_time,
                live_revocation_verified: false,
                catalog: &relation_meta,
                config: &solver_config,
            },
            &verifier,
            &segment_store,
        )
        .expect("solve branch coverage");
        let decision = match branch_solve {
            CoverageSolveOutcome::Established { decision, .. } => decision,
            other => panic!("expected branch coverage Established, got {other:?}"),
        };

        let empty_disjoint = BTreeSet::new();
        let admission_outcome = admit_operation(
            &OperationAdmissionRequest {
                ir: &ir,
                variant: &variant,
                catalog: &relation_meta,
                catalog_pair: &catalog_pair,
                field_types: &field_types,
                evidence: OperationEvidenceBundle::SingleSubject {
                    manifest: &coverage_manifest,
                    claim_inputs: &claim_inputs,
                    content_adapter: &segment_store,
                    source_history: Some(&source_history),
                },
                trust_snapshot: &trust_snapshot,
                authorization: &auth,
                evaluation_time: eval_time,
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &empty_disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &solver_config,
            },
            &verifier,
        );
        let OperationAdmissionOutcome::Admitted(token) = admission_outcome else {
            panic!("expected admitted source rehearsal, got {admission_outcome:?}");
        };

        let branch_req = ParleyBranchRequest {
            inventory: &inventory,
            manifest: &cut_manifest,
            overlay: &overlay,
            relation: input.relation,
            authorization_scope: input.authorization_scope,
            source_history: Some(&source_history),
            admission_token: &token,
            plan: &plan,
            ir: &ir,
            schema: &schema,
            expected_baseline_receipt: &baseline_receipt,
            exec_ctx: &exec_ctx,
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            scenario_budget: ScenarioResolutionBudget::DEFAULT,
            exec_budget: ExactBudget::default(),
        };
        let branch_outcome = orchestrate_parley_scenario_branch(&fs_mem, "/cut", &branch_req);
        let BranchExecutionOutcome::Executed(executed) = branch_outcome else {
            panic!("expected executed branch, got {branch_outcome:?}");
        };

        let grain_fields: Vec<&str> = grain_vec.iter().map(String::as_str).collect();
        let strategy = if let Some(limit) = input.ranked_limit {
            BranchDeltaStrategy::AdditiveWithRankBoundary {
                grain_fields: &grain_fields,
                group_field: "group",
                measure_field: "value",
                rank_field: "group",
                limit,
                predicate: None,
            }
        } else if input.profile == NumericProfile::Binary64FiniteV1 {
            BranchDeltaStrategy::SilverDiffOnly {
                grain_fields: &grain_fields,
            }
        } else {
            BranchDeltaStrategy::AdditiveSum {
                grain_fields: &grain_fields,
                group_field: "group",
                measure_field: "value",
                predicate: None,
            }
        };

        let attributed = attribute_executed_branch(&BranchAttributionRequest {
            executed: &executed,
            overlay: &overlay,
            admission_token: &token,
            parent_artifact_digest: parent_bundle.artifact_digest(),
            evidence_catalog_digest: &evidence_catalog_digest,
            resolution_profile_digest: &resolution_profile_digest,
            strategy,
            budget: ExactBudget::default(),
            metadata: &BranchReceiptMetadata {
                invocation_id: "ken-t12/branch".to_owned(),
                physical_plan_id: "ken-exec/t12/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
                viewer_build: None,
            },
        })
        .expect("attribute executed branch");

        let branch_expected_result =
            encode_rows_to_expected_result(&executed.branch_rows).expect("branch expected result");
        let branch_expected_result_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&branch_expected_result).expect("branch exp val"),
        )
        .expect("branch exp jcs");
        let branch_expected_lineage_bytes = canonical_branch_lineage_jcs(&attributed.lineage)
            .expect("branch lineage jcs")
            .into_bytes();
        let branch_lineage_digest =
            compute_branch_lineage_digest_hex(&attributed.lineage).expect("branch lineage digest");
        let branch_lineage_refs: Vec<String> = executed
            .branch_rows
            .iter()
            .flat_map(|r| r.evidence_refs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let branch_result_digest =
            canonical_result_digest_hex(&executed.branch_rows).expect("branch result digest");
        let branch_receipt_bytes = canonical_branch_receipt_jcs(&attributed.receipt)
            .expect("branch receipt jcs")
            .into_bytes();
        let branch_explanation_bytes = attributed.explanation.as_ref().map(|exp| {
            canonical_branch_delta_jcs(exp)
                .expect("branch delta jcs")
                .into_bytes()
        });
        let coverage_decision_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&decision).expect("decision val"))
                .expect("decision jcs");
        let delta_status = serde_json::to_value(attributed.receipt.delta_status)
            .expect("delta status value")
            .as_str()
            .expect("delta status str")
            .to_owned();
        let delta_digest = attributed.receipt.delta_digest.clone();

        let verify_policy = RecipientVerifyPolicy {
            audience: fixture.audience.clone(),
            authorization_scope: input.authorization_scope.to_owned(),
            allowed_relations: BTreeSet::from([input.relation.to_owned()]),
            allowed_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            evaluation_time: eval_time,
            current_trust_snapshot: trust_snapshot,
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            pinned_keys: vec![PinnedKeyMaterial {
                key_id: fixture.signing_key.key_id.clone(),
                algorithm: fixture.signing_key.algorithm.clone(),
                secret_hex: fixture.signing_key.secret_hex.clone(),
            }],
            local_reconstructor: None,
            authorized_inventory_digests: BTreeSet::from([inventory.digest]),
            historical_trust: HistoricalTrustPolicy {
                mode: HistoricalTrustMode::AllowPinned,
                evaluation_time: eval_time,
                authorized_snapshot_digests: BTreeSet::from([trust_snapshot_digest.clone()]),
                pinned_keys: vec![PinnedKeyMaterial {
                    key_id: fixture.signing_key.key_id.clone(),
                    algorithm: fixture.signing_key.algorithm.clone(),
                    secret_hex: fixture.signing_key.secret_hex.clone(),
                }],
            },
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            exact_budget: ExactBudget::default(),
            scenario_budget: ScenarioResolutionBudget::DEFAULT,
        };

        let scenario_spec = ChildScenarioSpec {
            assertion_overlay_json: overlay_bytes,
            baseline_receipt_json: baseline_receipt_bytes,
            branch_receipt_json: branch_receipt_bytes,
            expected_result_json: branch_expected_result_bytes,
            expected_lineage_json: branch_expected_lineage_bytes,
            expected_explanation_json: branch_explanation_bytes,
            coverage_decision_json: Some(coverage_decision_bytes),
            resolution_profile_json: None,
            trust_snapshot_json: Some(trust_snapshot_bytes),
        };

        let oracle_assertions =
            parse_fixture_lines_to_oracle_assertions(input.files, input.profile);

        BuiltChildScenario {
            parent_bundle,
            scenario_spec,
            verify_policy,
            trust_snapshot_digest,
            numeric_profile_digest,
            ir,
            branch_receipt: attributed.receipt,
            branch_receipt_digest: attributed.receipt_digest.into_inner(),
            baseline_rows,
            branch_rows: executed.branch_rows,
            branch_lineage_refs,
            branch_lineage_digest,
            baseline_result_digest,
            branch_result_digest,
            delta_status,
            delta_digest,
            oracle_assertions,
        }
    }

    /// Evaluates the independent F10 coverage oracle on `assertions` with optional retracted
    /// `(fact_id, run, seq)` targets, returning `OracleRow`s for cross-checking against
    /// native and browser results.
    fn eval_independent_oracle_branch(
        assertions: &[OracleAssertion],
        retract_targets: &[FixtureTarget],
        ir: &QueryIr,
    ) -> Vec<OracleRow> {
        let mut with_retractions = assertions.to_vec();
        let mut next_seq = 10_000_u64;
        for target in retract_targets {
            next_seq += 1;
            with_retractions.push(OracleAssertion {
                run: "oracle-retract".to_owned(),
                seq: next_seq,
                fact_id: target.fact_id.clone(),
                effective_at: 9_999_999,
                observed_at: 9_999_999,
                kind: OracleAssertionKind::Retract {
                    target_run: target.run.clone(),
                    target_seq: target.seq,
                },
                evidence_ref: format!("oracle-retract:{next_seq}"),
            });
        }
        let resolved = resolve_oracle_history(&with_retractions).expect("oracle resolve history");
        let obs = [
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ];
        let outcome = evaluate_oracle_query(ir, &resolved.silver_rows, &obs)
            .expect("independent F10 oracle eval");
        match outcome {
            ken_fuzz::footprint_conformance::oracle::OracleEvalOutcome::Deterministic(rows) => rows,
            other => panic!("independent F10 oracle non-deterministic outcome: {other:?}"),
        }
    }

    fn compute_wire_rows_lineage_digest(rows: &[WireRowOutput]) -> String {
        let exec_rows: Vec<Row> = rows
            .iter()
            .map(|r| Row::with_evidence(BTreeMap::new(), r.evidence_refs.clone()))
            .collect();
        let lin = BranchLineageRecord::from_rows(&exec_rows).expect("lineage from wire rows");
        compute_branch_lineage_digest_hex(&lin).expect("lineage digest")
    }

    struct RoundTripResult {
        comparison: ken_wasm::ParityProbeComparison,
        child_ken_bytes: Vec<u8>,
        wasm_runner_version: Option<String>,
        browser_version: Option<String>,
    }

    /// Executes the full native → staged child → offline WASM & Chrome browser → exported
    /// staged child → trusted native verifier (`ken_cli::verify`) differential exam for one
    /// scenario under `built.verify_policy` (`TrustSnapshot`).
    #[allow(clippy::too_many_lines)]
    fn run_native_browser_native_child_exam(
        probe_id: &str,
        title: &str,
        static_summary: &str,
        profile: NumericProfile,
        built: &BuiltChildScenario,
        targets: &[FixtureTarget],
    ) -> RoundTripResult {
        // 1. Cross-check native branch rows against independent F10 oracle first.
        let oracle_branch_rows =
            eval_independent_oracle_branch(&built.oracle_assertions, targets, &built.ir);
        compare_exec_rows_with_oracle(
            &built.branch_rows,
            &oracle_branch_rows,
            &[
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ],
        )
        .expect("native branch rows must agree with independent F10 oracle");

        let wasm_info = ensure_compiled_wasm();
        let browser_pair = ensure_browser_harness();

        // 2. Assemble independently replayable staged child investigation (T11).
        let presentation = ChildPresentationSpec {
            title: title.to_owned(),
            static_summary: static_summary.to_owned(),
            inert_shell_version: "ken.shell-inert/v1".to_owned(),
            offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
            wasm_bytes: wasm_info.map(|w| w.bytes.clone()),
            auto_replay: true,
            require_explicit_hypothetical_marker: false,
        };
        let staged = assemble_staged_child_investigation(
            &built.parent_bundle,
            built.scenario_spec.clone(),
            &ChildAssemblyPolicy::default(),
            &presentation,
            ChildAssemblyLimits::default(),
        )
        .expect("assemble staged child investigation");

        let child_ken_bytes = staged.ken_carrier_bytes().to_vec();
        let child_artifact_digest = staged.bundle().artifact_digest().to_owned();
        let parent_artifact_digest = built.parent_bundle.artifact_digest().to_owned();
        let canonical_wire_rows =
            encode_rows_to_wire(&built.branch_rows).expect("encode native branch rows");

        let branch_commitments = BranchSemanticCommitments {
            parent_artifact_digest: parent_artifact_digest.clone(),
            child_artifact_digest: child_artifact_digest.clone(),
            scenario_digest: built.branch_receipt.scenario_digest.clone(),
            overlay_digest: built.branch_receipt.overlay_digest.clone(),
            baseline_result_digest: built.baseline_result_digest.clone(),
            branch_receipt_digest: built.branch_receipt_digest.clone(),
            branch_trace_digest: built.branch_receipt.resolution_trace_digest.clone(),
            delta_status: built.delta_status.clone(),
            delta_digest: built.delta_digest.clone(),
            replay_match: ReplayMatchStatus::Matched,
        };

        let reference_commitment = SemanticHostCommitment {
            probe_id: probe_id.to_owned(),
            numeric_profile_id: profile.id().to_owned(),
            numeric_profile_digest: built.numeric_profile_digest.clone(),
            trust_snapshot_digest: built.trust_snapshot_digest.clone(),
            outcome: SemanticProbeOutcome::Success {
                canonical_rows: canonical_wire_rows.clone(),
                result_digest: built.branch_result_digest.clone(),
                lineage_refs: built.branch_lineage_refs.clone(),
                lineage_digest: built.branch_lineage_digest.clone(),
                branch_commitments: Some(Box::new(branch_commitments.clone())),
            },
        };

        let mut host_entries: Vec<(HostRuntimeTelemetry, SemanticHostCommitment)> = Vec::new();

        // Host 1: Native reference engine.
        host_entries.push((
            HostRuntimeTelemetry {
                host_label: "native".to_owned(),
                build_id: format!("ken-exec/{}", env!("CARGO_PKG_VERSION")),
                browser_version: None,
                wasm_runner_version: None,
                peak_live_bytes: None,
                linear_memory_bytes: None,
                elapsed_micros: 0,
                external_network_requests: None,
                csp_violations: None,
            },
            reference_commitment.clone(),
        ));

        // Host 2 & 3: EvaluateReaderOperation over the staged child carrier in native ken-wasm-core,
        // tracked C-ABI, and compiled Headless Node WASM.
        let reader_req = WasmRequest {
            version: WASM_REQUEST_VERSION.to_owned(),
            limits: None,
            operation: WasmOperation::EvaluateReaderOperation(Box::new(
                EvaluateReaderOperationRequest {
                    carrier_base64: encode_base64(&child_ken_bytes),
                    request: ReaderActionRequest::Baseline,
                },
            )),
        };
        let reader_req_bytes = serde_json::to_vec(&reader_req).expect("serialize reader req");

        let t_abi = Instant::now();
        let abi_resp_bytes = {
            let _guard = ABI_TEST_LOCK.lock().expect("abi lock");
            let out = safe_abi_roundtrip(&reader_req_bytes, false).expect("safe_abi_roundtrip");
            assert_eq!(ken_wasm_live_allocations(), 0);
            assert_eq!(ken_wasm_live_bytes(), 0);
            out
        };
        let abi_us = u64::try_from(t_abi.elapsed().as_micros()).unwrap_or(u64::MAX);
        let native_adapter_bytes =
            execute_request_bytes(&reader_req_bytes, &AtomicBool::new(false));
        assert_eq!(
            native_adapter_bytes, abi_resp_bytes,
            "native adapter vs C-ABI mismatch on staged child"
        );
        let WasmResponse::Ok { result, .. } =
            serde_json::from_slice(&abi_resp_bytes).expect("parse wasm resp")
        else {
            panic!("expected Ok from EvaluateReaderOperation on staged child");
        };
        let abi_op_res: EvaluateReaderOperationResult =
            serde_json::from_value(result).expect("parse EvaluateReaderOperationResult");
        assert_eq!(abi_op_res.replay_match, ReplayMatchStatus::Matched);
        assert!(abi_op_res.is_counterfactual);

        let abi_commitment = SemanticHostCommitment {
            probe_id: probe_id.to_owned(),
            numeric_profile_id: abi_op_res.numeric_profile_id.clone(),
            numeric_profile_digest: abi_op_res.numeric_profile_digest.clone(),
            trust_snapshot_digest: built.trust_snapshot_digest.clone(),
            outcome: SemanticProbeOutcome::Success {
                canonical_rows: abi_op_res.rows.clone(),
                result_digest: abi_op_res.result_digest.clone().expect("result digest"),
                lineage_refs: abi_op_res.lineage_refs.clone(),
                lineage_digest: compute_wire_rows_lineage_digest(&abi_op_res.rows),
                branch_commitments: Some(Box::new(BranchSemanticCommitments {
                    scenario_digest: abi_op_res.scenario_digest.clone().expect("scenario digest"),
                    child_artifact_digest: abi_op_res.carrier_artifact_digest.clone(),
                    replay_match: abi_op_res.replay_match,
                    ..branch_commitments.clone()
                })),
            },
        };
        host_entries.push((
            HostRuntimeTelemetry {
                host_label: "native-abi".to_owned(),
                build_id: format!("ken-wasm-abi/v{WASM_ABI_VERSION}"),
                browser_version: None,
                wasm_runner_version: Some(format!("ken-wasm-abi/v{WASM_ABI_VERSION}")),
                peak_live_bytes: None,
                linear_memory_bytes: None,
                elapsed_micros: abi_us,
                external_network_requests: None,
                csp_violations: None,
            },
            abi_commitment,
        ));

        let mut wasm_runner_version = None;
        let mut browser_version = None;
        let mut exported_child_bytes_for_native_verifier = child_ken_bytes.clone();

        if let Some(winfo) = wasm_info {
            wasm_runner_version = Some(winfo.node_version.clone());
            let env = run_headless_wasm_envelope(winfo, &reader_req_bytes);
            let wasm_resp_bytes = decode_base64_bounded(&env.response_base64, 16 * 1024 * 1024)
                .expect("decode headless wasm response");
            assert_eq!(
                native_adapter_bytes, wasm_resp_bytes,
                "native vs headless Node WASM mismatch on staged child {probe_id}"
            );
            let WasmResponse::Ok { result, .. } =
                serde_json::from_slice(&wasm_resp_bytes).expect("parse headless resp")
            else {
                panic!("expected Ok from headless Node WASM on staged child");
            };
            let wasm_op_res: EvaluateReaderOperationResult =
                serde_json::from_value(result).expect("parse headless op result");
            host_entries.push((
                HostRuntimeTelemetry {
                    host_label: "wasm-headless-node".to_owned(),
                    build_id: env.wasm_build_id,
                    browser_version: None,
                    wasm_runner_version: Some(winfo.node_version.clone()),
                    peak_live_bytes: Some(u64::try_from(env.peak_live_bytes).unwrap_or(u64::MAX)),
                    linear_memory_bytes: Some(
                        u64::try_from(env.linear_memory_bytes).unwrap_or(u64::MAX),
                    ),
                    elapsed_micros: ms_to_micros(env.elapsed_ms),
                    external_network_requests: None,
                    csp_violations: None,
                },
                SemanticHostCommitment {
                    probe_id: probe_id.to_owned(),
                    numeric_profile_id: wasm_op_res.numeric_profile_id,
                    numeric_profile_digest: wasm_op_res.numeric_profile_digest,
                    trust_snapshot_digest: built.trust_snapshot_digest.clone(),
                    outcome: SemanticProbeOutcome::Success {
                        lineage_digest: compute_wire_rows_lineage_digest(&wasm_op_res.rows),
                        canonical_rows: wasm_op_res.rows,
                        result_digest: wasm_op_res.result_digest.expect("wasm result digest"),
                        lineage_refs: wasm_op_res.lineage_refs,
                        branch_commitments: Some(Box::new(BranchSemanticCommitments {
                            scenario_digest: wasm_op_res
                                .scenario_digest
                                .expect("wasm scenario digest"),
                            child_artifact_digest: wasm_op_res.carrier_artifact_digest,
                            replay_match: wasm_op_res.replay_match,
                            ..branch_commitments.clone()
                        })),
                    },
                },
            ));
        }

        // Host 4: Real cold-profile offline Chrome executing the rendered offline HTML reader,
        // then exporting the staged child carrier bytes back out to the trusted native verifier!
        if let Some((winfo, chrome_bin)) = browser_pair {
            let reader_doc = staged
                .offline_reader_html()
                .expect("offline reader HTML must be rendered when wasm bytes supplied");
            let browser_dir = scratch_dir(&format!("browser-{probe_id}"));
            let reader_html_path = browser_dir.join("child-reader.html");
            fs::write(&reader_html_path, &reader_doc.html_bytes)
                .expect("write child offline reader html");

            let browser_rep = run_browser_replay_and_export(&reader_html_path, chrome_bin);
            browser_version = Some(browser_rep.browser_version.clone());
            assert_eq!(
                browser_rep.status, "hypothetical",
                "offline Chrome must show hypothetical status for staged child {probe_id}, got status={} err={:?}",
                browser_rep.status, browser_rep.last_error
            );
            assert!(
                browser_rep
                    .document_title
                    .contains(HYPOTHETICAL_TITLE_PREFIX),
                "browser document title must preserve [HYPOTHETICAL] marker"
            );
            assert_eq!(
                browser_rep.wasm_build_sha256.as_deref(),
                Some(winfo.build_sha256.as_str())
            );
            let telem = browser_rep
                .worker_telemetry
                .expect("browser worker telemetry");
            assert_eq!(telem.import_count, 0, "browser WASM must have 0 imports");
            assert_eq!(telem.abi_version, WASM_ABI_VERSION);
            assert_eq!(telem.live_allocations_after, 0);
            assert_eq!(telem.live_bytes_after, 0);

            let browser_op_res = browser_rep
                .result
                .expect("browser EvaluateReaderOperationResult");
            assert_eq!(browser_op_res.replay_match, ReplayMatchStatus::Matched);

            // Export the staged child carrier bytes directly from the browser page DOM!
            let browser_exported_ken =
                decode_base64_bounded(&browser_rep.exported_carrier_base64, 64 * 1024 * 1024)
                    .expect("decode browser exported carrier base64");
            assert_eq!(
                browser_exported_ken, child_ken_bytes,
                "carrier bytes exported from offline browser DOM must match staged child bytes identically"
            );
            exported_child_bytes_for_native_verifier = browser_exported_ken;

            // Also verify data-only HTML extraction recovers identical carrier bytes.
            let extracted_from_html = extract_carrier_bytes_from_html(
                &reader_doc.html_bytes,
                HtmlCarrierProfile::V1,
                OfflineReaderLimits::default().html,
            )
            .expect("extract carrier from offline reader html");
            assert_eq!(extracted_from_html.carrier_bytes, child_ken_bytes);

            host_entries.push((
                HostRuntimeTelemetry {
                    host_label: "offline-browser-chrome".to_owned(),
                    build_id: winfo.build_sha256.clone(),
                    browser_version: Some(browser_rep.browser_version),
                    wasm_runner_version: Some(browser_rep.node_version),
                    peak_live_bytes: Some(u64::try_from(telem.peak_live_bytes).unwrap_or(u64::MAX)),
                    linear_memory_bytes: Some(
                        u64::try_from(telem.linear_memory_bytes).unwrap_or(u64::MAX),
                    ),
                    elapsed_micros: ms_to_micros(telem.elapsed_ms),
                    external_network_requests: Some(browser_rep.external_network_requests.len()),
                    csp_violations: Some(browser_rep.csp_violations.len()),
                },
                SemanticHostCommitment {
                    probe_id: probe_id.to_owned(),
                    numeric_profile_id: browser_op_res.numeric_profile_id,
                    numeric_profile_digest: browser_op_res.numeric_profile_digest,
                    trust_snapshot_digest: built.trust_snapshot_digest.clone(),
                    outcome: SemanticProbeOutcome::Success {
                        lineage_digest: compute_wire_rows_lineage_digest(&browser_op_res.rows),
                        canonical_rows: browser_op_res.rows,
                        result_digest: browser_op_res.result_digest.expect("browser result digest"),
                        lineage_refs: browser_op_res.lineage_refs,
                        branch_commitments: Some(Box::new(BranchSemanticCommitments {
                            scenario_digest: browser_op_res
                                .scenario_digest
                                .expect("browser scenario digest"),
                            child_artifact_digest: browser_op_res.carrier_artifact_digest,
                            replay_match: browser_op_res.replay_match,
                            ..branch_commitments.clone()
                        })),
                    },
                },
            ));
        }

        // Host 5: Trusted native verifier (`ken-cli` / PR05) on the browser-exported staged child
        // `.ken` bytes AND the inert `.html` carrier under the EXACT SAME pinned TrustSnapshot!
        let t_ver = Instant::now();
        let native_ver_ken = verify_carrier_bytes(
            &exported_child_bytes_for_native_verifier,
            CarrierFormat::Ken,
            &built.verify_policy,
            VerifyLimits::default(),
        )
        .expect("trusted native verifier on exported child .ken");
        let ver_us = u64::try_from(t_ver.elapsed().as_micros()).unwrap_or(u64::MAX);

        let html_dir = scratch_dir(&format!("verify-html-{probe_id}"));
        let inert_html_path = html_dir.join("child.html");
        fs::write(&inert_html_path, &staged.inert_html().html_bytes)
            .expect("write staged child inert html");
        let native_ver_html = verify_carrier_path(
            &inert_html_path,
            CarrierFormat::Html,
            &built.verify_policy,
            VerifyLimits::default(),
        )
        .expect("trusted native verifier on staged child .html");

        assert_eq!(
            native_ver_ken.facts, native_ver_html.facts,
            "trusted native verifier facts must be identical across .ken and .html carriers"
        );
        assert_eq!(
            native_ver_ken.facts.overall_status,
            OverallVerificationStatus::Verified,
            "trusted native verifier must pass on exported staged child {probe_id}: {:?}",
            native_ver_ken.facts
        );
        assert_eq!(
            native_ver_ken
                .evaluator_access_trace
                .expected_output_read_count,
            0,
            "trusted native verifier evaluator must never read expected outputs before comparison"
        );
        assert_eq!(
            native_ver_ken.facts.coverage.current_trust_snapshot_digest,
            built.trust_snapshot_digest
        );
        assert_eq!(
            native_ver_ken
                .facts
                .byte_integrity
                .parent_artifact_digest
                .as_deref(),
            Some(parent_artifact_digest.as_str())
        );

        let replay_facts = &native_ver_ken.facts.replay;
        let verifier_commitment = SemanticHostCommitment {
            probe_id: probe_id.to_owned(),
            numeric_profile_id: profile.id().to_owned(),
            numeric_profile_digest: built.numeric_profile_digest.clone(),
            trust_snapshot_digest: native_ver_ken
                .facts
                .coverage
                .current_trust_snapshot_digest
                .clone(),
            outcome: SemanticProbeOutcome::Success {
                canonical_rows: canonical_wire_rows,
                result_digest: replay_facts
                    .replayed_result_digest
                    .clone()
                    .expect("verifier replayed result digest"),
                lineage_refs: built.branch_lineage_refs.clone(),
                lineage_digest: replay_facts
                    .replayed_lineage_digest
                    .clone()
                    .expect("verifier replayed lineage digest"),
                branch_commitments: Some(Box::new(BranchSemanticCommitments {
                    parent_artifact_digest: native_ver_ken
                        .facts
                        .byte_integrity
                        .parent_artifact_digest
                        .clone()
                        .expect("parent digest"),
                    child_artifact_digest: native_ver_ken
                        .facts
                        .byte_integrity
                        .artifact_digest
                        .clone(),
                    scenario_digest: replay_facts
                        .branch_scenario_digest
                        .clone()
                        .expect("branch scenario digest"),
                    overlay_digest: built.branch_receipt.overlay_digest.clone(),
                    baseline_result_digest: built.baseline_result_digest.clone(),
                    branch_receipt_digest: replay_facts
                        .branch_receipt_digest
                        .clone()
                        .expect("branch receipt digest"),
                    branch_trace_digest: replay_facts
                        .branch_trace_digest
                        .clone()
                        .expect("branch trace digest"),
                    delta_status: replay_facts
                        .branch_delta_status
                        .clone()
                        .expect("branch delta status"),
                    delta_digest: replay_facts.explanation_digest.clone(),
                    replay_match: ReplayMatchStatus::Matched,
                })),
            },
        };
        host_entries.push((
            HostRuntimeTelemetry {
                host_label: "native-verifier".to_owned(),
                build_id: format!("ken-cli/{}", env!("CARGO_PKG_VERSION")),
                browser_version: None,
                wasm_runner_version: None,
                peak_live_bytes: None,
                linear_memory_bytes: None,
                elapsed_micros: ver_us,
                external_network_requests: None,
                csp_violations: None,
            },
            verifier_commitment,
        ));

        let comparison = compare_host_commitments(reference_commitment, &host_entries)
            .expect("compare host commitments");
        assert!(
            comparison.passed,
            "differential parity failed for {probe_id}: {:?}",
            comparison.host_verdicts
        );

        RoundTripResult {
            comparison,
            child_ken_bytes,
            wasm_runner_version,
            browser_version,
        }
    }

    mod golden {
        use super::*;

        /// Acceptance (`ken_t12_contract::golden`, `PR06`):
        /// Both supported profiles (`bunny.exact/v1` and `ken.binary64.finite/v1`) agree
        /// across native, C-ABI, compiled 0-import headless WASM, real cold-profile offline
        /// Chrome browser, exported staged child, trusted native verifier (`ken_cli::verify`
        /// under the same `TrustSnapshot` with zero evaluator expected-output reads), and
        /// independent F10 coverage oracle on canonical rows, lineage, and branch commitments.
        /// Emits a complete `ken.replay-parity-report/v1` keeping build IDs, memory, latency,
        /// browser version, and WASM runner version strictly outside semantic identities.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn exact_and_finite_profiles_agree_native_to_browser_to_native() {
            let fixture = load_fixture();

            // 1. Exact profile (`bunny.exact/v1`) full native -> browser -> native child exam.
            let ex = &fixture.exact_child_scenario;
            let built_exact = build_parent_and_child_scenario(
                &fixture,
                &ScenarioBuildInput {
                    namespace: &ex.namespace,
                    relation: &ex.relation,
                    authorization_scope: &ex.authorization_scope,
                    files: &ex.files,
                    scenario_id: &ex.scenario_id,
                    targets: &ex.targets,
                    profile: NumericProfile::ExactV1,
                    ranked_limit: None,
                    use_fact_id_grain: false,
                },
            );
            let mut exact_baseline_totals = BTreeMap::new();
            for r in &built_exact.baseline_rows {
                let g = match r.fields.get("group") {
                    Some(Value::String(s)) => s.clone(),
                    other => panic!("expected group string, got {other:?}"),
                };
                let t = match r.fields.get("total") {
                    Some(Value::ExactInt(v)) => v.to_canonical_string(),
                    other => panic!("expected ExactInt total, got {other:?}"),
                };
                exact_baseline_totals.insert(g, t);
            }
            assert_eq!(exact_baseline_totals, ex.expected_baseline_totals);
            let mut exact_totals = BTreeMap::new();
            for r in &built_exact.branch_rows {
                let g = match r.fields.get("group") {
                    Some(Value::String(s)) => s.clone(),
                    other => panic!("expected group string, got {other:?}"),
                };
                let t = match r.fields.get("total") {
                    Some(Value::ExactInt(v)) => v.to_canonical_string(),
                    other => panic!("expected ExactInt total, got {other:?}"),
                };
                exact_totals.insert(g, t);
            }
            assert_eq!(exact_totals, ex.expected_branch_totals);

            let exact_rt = run_native_browser_native_child_exam(
                "pr06-t12-exact-child",
                &ex.title,
                &ex.static_summary,
                NumericProfile::ExactV1,
                &built_exact,
                &ex.targets,
            );

            // 2. Finite binary64 profile (`ken.binary64.finite/v1`) full native -> browser -> native child exam.
            let fin = &fixture.finite_child_scenario;
            let built_finite = build_parent_and_child_scenario(
                &fixture,
                &ScenarioBuildInput {
                    namespace: &fin.namespace,
                    relation: &fin.relation,
                    authorization_scope: &fin.authorization_scope,
                    files: &fin.files,
                    scenario_id: &fin.scenario_id,
                    targets: &fin.targets,
                    profile: NumericProfile::Binary64FiniteV1,
                    ranked_limit: None,
                    use_fact_id_grain: false,
                },
            );
            let mut finite_baseline_totals = BTreeMap::new();
            for r in &built_finite.baseline_rows {
                let g = match r.fields.get("group") {
                    Some(Value::String(s)) => s.clone(),
                    other => panic!("expected group string, got {other:?}"),
                };
                let t = match r.fields.get("total") {
                    Some(Value::Binary64Finite(f)) => *f,
                    other => panic!("expected Binary64Finite total, got {other:?}"),
                };
                finite_baseline_totals.insert(g, t);
            }
            assert_eq!(finite_baseline_totals, fin.expected_baseline_totals);
            let mut finite_totals = BTreeMap::new();
            for r in &built_finite.branch_rows {
                let g = match r.fields.get("group") {
                    Some(Value::String(s)) => s.clone(),
                    other => panic!("expected group string, got {other:?}"),
                };
                let t = match r.fields.get("total") {
                    Some(Value::Binary64Finite(f)) => *f,
                    other => panic!("expected Binary64Finite total, got {other:?}"),
                };
                finite_totals.insert(g, t);
            }
            assert_eq!(finite_totals, fin.expected_branch_totals);

            let finite_rt = run_native_browser_native_child_exam(
                "pr06-t12-finite-child",
                &fin.title,
                &fin.static_summary,
                NumericProfile::Binary64FiniteV1,
                &built_finite,
                &fin.targets,
            );

            // 3. Assemble separate `ken.replay-parity-report/v1` artifacts per trust snapshot
            //    (exact and finite scenarios carry distinct pinned trust snapshots) and verify
            //    canonical JCS serialization and strict separation of host telemetry from
            //    semantic identities.
            assert_ne!(
                built_exact.trust_snapshot_digest, built_finite.trust_snapshot_digest,
                "exact and finite scenarios must carry distinct pinned trust snapshots"
            );
            let wasm_info = ensure_compiled_wasm();
            let browser_executed = ensure_browser_harness().is_some();
            let profile_reports = [
                (
                    "PR06-T12-golden-exact",
                    "T12_GOLDEN_EXACT_PARITY_REPORT",
                    &built_exact.trust_snapshot_digest,
                    exact_rt,
                ),
                (
                    "PR06-T12-golden-finite",
                    "T12_GOLDEN_FINITE_PARITY_REPORT",
                    &built_finite.trust_snapshot_digest,
                    finite_rt,
                ),
            ];
            for (exam_id, report_env_label, trust_snapshot_digest, rt) in profile_reports {
                let host_env = ExamHostEnvironment {
                    native_build_id: format!("ken-wasm/{}", env!("CARGO_PKG_VERSION")),
                    wasm_build_sha256: wasm_info.map(|w| w.build_sha256.clone()),
                    wasm_abi_version: WASM_ABI_VERSION,
                    wasm_import_count: wasm_info.map(|_| 0),
                    wasm_runner_version: rt.wasm_runner_version,
                    browser_version: rt.browser_version,
                    wasm_executed: wasm_info.is_some(),
                    browser_executed,
                    peak_memory_regression_ceiling_bytes: fixture
                        .peak_memory_regression_ceiling_bytes,
                };
                let report = build_replay_parity_report(
                    exam_id,
                    trust_snapshot_digest,
                    host_env,
                    vec![rt.comparison],
                    None,
                    Vec::new(),
                )
                .expect("build parity report");
                assert_eq!(report.version, REPLAY_PARITY_REPORT_VERSION);
                assert_eq!(&report.trust_snapshot_digest, trust_snapshot_digest);
                assert_eq!(report.probes.len(), 1);
                assert!(report.probes[0].passed);
                assert!(report.overall_passed);
                assert!(
                    report.minimized_failing_seeds.is_empty(),
                    "expected zero failing seeds, got {:?}",
                    report.minimized_failing_seeds
                );
                assert_eq!(report.semantic_corpus_digest.len(), 64);

                let report_jcs =
                    encode_parity_report_jcs(&report).expect("encode parity report jcs");
                let reparsed: ken_wasm::ReplayParityReport =
                    serde_json::from_slice(&report_jcs).expect("reparse parity report");
                assert_eq!(reparsed, report);
                if matches!(
                    std::env::var("KEN_T12_PRINT_REPORT").as_deref(),
                    Ok("1" | "true")
                ) {
                    println!(
                        "{report_env_label}={}",
                        String::from_utf8_lossy(&report_jcs)
                    );
                }
            }
        }

        /// Acceptance (`ken_t12_contract::golden`, `PR06`):
        /// A tagged exact integer above `2^53` (`9007199254740993 + 2 = 9007199254740995`)
        /// and a reduced exact rational (`AVG([0, 0, 1, 1, 1, 2]) = 5/6`) survive the exact
        /// path across native, C-ABI, compiled 0-import headless WASM, real offline Chrome
        /// browser worker, exported staged child, trusted native verifier, and independent
        /// F10 oracle without JavaScript `Number` narrowing.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn exact_int_above_2_pow_53_and_reduced_rational_survive_exact_path() {
            let fixture = load_fixture();
            let big = &fixture.exact_big_int_child_scenario;
            let exact_profile_digest =
                profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");

            // Part A: Full native -> staged child -> offline Chrome -> trusted native verifier
            // round-trip for tagged integer > 2^53 (`9007199254740993 + 2 = 9007199254740995`).
            let built_big = build_parent_and_child_scenario(
                &fixture,
                &ScenarioBuildInput {
                    namespace: &big.namespace,
                    relation: &big.relation,
                    authorization_scope: &big.authorization_scope,
                    files: &big.files,
                    scenario_id: &big.scenario_id,
                    targets: &big.targets,
                    profile: NumericProfile::ExactV1,
                    ranked_limit: None,
                    use_fact_id_grain: true,
                },
            );
            assert_eq!(
                built_big.baseline_rows[0].fields.get("total"),
                Some(&Value::ExactInt(
                    ken_numeric::ExactBigInt::from_i128(
                        big.expected_baseline_totals["g_big"]
                            .parse::<i128>()
                            .unwrap(),
                        &ExactTracker::new(ExactBudget::default())
                    )
                    .unwrap()
                ))
            );
            assert_eq!(
                built_big.branch_rows[0].fields.get("total"),
                Some(&Value::ExactInt(
                    ken_numeric::ExactBigInt::from_i128(
                        big.expected_branch_totals["g_big"].parse::<i128>().unwrap(),
                        &ExactTracker::new(ExactBudget::default())
                    )
                    .unwrap()
                ))
            );
            let big_rt = run_native_browser_native_child_exam(
                "pr06-t12-exact-bigint-child",
                &big.title,
                &big.static_summary,
                NumericProfile::ExactV1,
                &built_big,
                &big.targets,
            );
            let SemanticProbeOutcome::Success { canonical_rows, .. } =
                &big_rt.comparison.reference_commitment.outcome
            else {
                panic!("expected Success for bigint child");
            };
            assert_eq!(canonical_rows.len(), 1);
            assert_eq!(
                canonical_rows[0].fields.get("total"),
                Some(&tagged_int_json("9007199254740995")),
                "exact sum > 2^53 must survive intact as tagged ken.int/v1"
            );
            let big_json = serde_json::to_string(canonical_rows).expect("serialize rows");
            assert!(
                !big_json.contains(&big.js_narrowed_wrong_value),
                "JS-narrowed value {} must never appear",
                big.js_narrowed_wrong_value
            );

            // Part B: Direct ExecuteQuery parity for exact reduced rational `AVG([0,0,1,1,1,2]) = 5/6`
            // across Native == C-ABI == Headless Node WASM == Offline Chrome Direct WASM Worker
            // AND independent F10 oracle.
            let rat = &fixture.exact_rational_probe;
            let avg_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Group {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "samples".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        keys: vec![],
                        measures: vec![Measure {
                            alias: "avg_val".to_owned(),
                            op: AggregateOp::Avg,
                            expr: Some(Expr::Field {
                                field_id: "x".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactRational,
                        }],
                    }),
                    fields: vec![ProjectedField {
                        alias: "avg_val".to_owned(),
                        expr: Expr::AggregateRef {
                            alias: "avg_val".to_owned(),
                            agg: AggregateOp::Avg,
                            semantic_type: SemanticType::ExactRational,
                        },
                        semantic_type: SemanticType::ExactRational,
                    }],
                },
            };
            let avg_ir_digest = query_ir_digest_hex(&avg_ir).expect("avg ir digest");

            let wire_rows: Vec<WireRowInput> = rat
                .values
                .iter()
                .enumerate()
                .map(|(idx, v)| WireRowInput {
                    fields: BTreeMap::from([("x".to_owned(), tagged_int_json(v))]),
                    evidence_refs: vec![format!("run-rat:{}", idx + 1)],
                })
                .collect();

            let avg_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    plan: WasmAdmittedPlan {
                        query_ir_digest: avg_ir_digest,
                        cut_digest:
                            "1111111111111111111111111111111111111111111111111111111111111111"
                                .to_owned(),
                        catalog_digest:
                            "2222222222222222222222222222222222222222222222222222222222222222"
                                .to_owned(),
                    },
                    query_ir: avg_ir.clone(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: Some(exact_profile_digest.clone()),
                    authorized_scopes: vec!["samples".to_owned()],
                    relation: "samples".to_owned(),
                    column_types: BTreeMap::from([("x".to_owned(), SemanticType::ExactInt)]),
                    rows: wire_rows,
                    carrier_base64: None,
                })),
            };
            let avg_req_bytes = serde_json::to_vec(&avg_req).expect("serialize avg req");
            let MultiHostRawExecution {
                native_bytes,
                host_runs,
            } = execute_raw_request_across_all_hosts(&avg_req_bytes);

            let WasmResponse::Ok { result, .. } =
                serde_json::from_slice(&native_bytes).expect("parse avg resp")
            else {
                panic!("expected Ok for rational AVG probe");
            };
            let exec_res: ExecuteQueryResult =
                serde_json::from_value(result).expect("parse ExecuteQueryResult");
            assert_eq!(exec_res.rows.len(), 1);
            assert_eq!(
                exec_res.rows[0].fields.get("avg_val"),
                Some(&json!({
                    "$type": "ken.rational/v1",
                    "den": rat.expected_avg_den,
                    "num": rat.expected_avg_num,
                })),
                "reduced exact rational 5/6 must survive across native, WASM, and offline Chrome"
            );

            // Cross-check reduced exact rational against independent F10 oracle.
            let oracle_silver: Vec<OracleRow> = rat
                .values
                .iter()
                .enumerate()
                .map(|(idx, v)| OracleRow {
                    fields: BTreeMap::from([(
                        "x".to_owned(),
                        OracleValue::Int {
                            value: v.parse::<i128>().expect("parse i128"),
                        },
                    )]),
                    evidence_refs: vec![format!("run-rat:{}", idx + 1)],
                })
                .collect();
            let ken_fuzz::footprint_conformance::oracle::OracleEvalOutcome::Deterministic(
                oracle_out,
            ) = evaluate_oracle_query(
                &avg_ir,
                &oracle_silver,
                &[ObservationKind::Values, ObservationKind::Lineage],
            )
            .expect("oracle AVG eval")
            else {
                panic!("oracle AVG non-deterministic");
            };
            assert_eq!(oracle_out.len(), 1);
            assert_eq!(
                oracle_out[0].fields.get("avg_val"),
                OracleValue::rational(
                    rat.expected_avg_num.parse().expect("num"),
                    rat.expected_avg_den.parse().expect("den"),
                )
                .as_ref()
            );

            // Build parity comparison for the rational probe across all executed hosts.
            let make_rat_commitment = |resp_bytes: &[u8]| -> SemanticHostCommitment {
                let WasmResponse::Ok { result, .. } =
                    serde_json::from_slice(resp_bytes).expect("parse resp")
                else {
                    panic!("expected Ok");
                };
                let er: ExecuteQueryResult =
                    serde_json::from_value(result).expect("parse exec res");
                let lineage_refs: Vec<String> = er
                    .rows
                    .iter()
                    .flat_map(|r| r.evidence_refs.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                SemanticHostCommitment {
                    probe_id: "pr06-t12-exact-rational-5-6".to_owned(),
                    numeric_profile_id: er.numeric_profile_id,
                    numeric_profile_digest: er.numeric_profile_digest,
                    trust_snapshot_digest: built_big.trust_snapshot_digest.clone(),
                    outcome: SemanticProbeOutcome::Success {
                        lineage_digest: compute_wire_rows_lineage_digest(&er.rows),
                        canonical_rows: er.rows,
                        result_digest: er.result_digest,
                        lineage_refs,
                        branch_commitments: None,
                    },
                }
            };

            let rat_ref = make_rat_commitment(&native_bytes);
            let rat_hosts: Vec<_> = host_runs
                .into_iter()
                .map(|(t, b)| (t, make_rat_commitment(&b)))
                .collect();
            let rat_cmp =
                compare_host_commitments(rat_ref, &rat_hosts).expect("compare rational hosts");
            assert!(rat_cmp.passed);
        }
    }

    mod boundary {
        use super::*;

        /// Acceptance (`ken_t12_contract::boundary`, `PR06`):
        /// - Negative zero (`-0.0`) normalizes to `+0.0` (`0`) on the `ken.binary64.finite/v1`
        ///   path across Native, C-ABI, Headless Node WASM, Offline Chrome Browser Worker, AND
        ///   an offline HTML reader -> trusted native verifier round-trip.
        /// - Nonfinite inputs (`NaN`, `Infinity`, `-Infinity`, `1e309`) return matching
        ///   `NON_FINITE_VALUE` failure classes with zero successful output across all hosts.
        /// - Deterministic budget exhaustion (`maxExactOps: 1` and `maxScenarioAssertions: 1`)
        ///   returns matching `BUDGET_EXHAUSTED` failure classes with zero successful output
        ///   across all hosts.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn negative_zero_normalizes_and_nonfinite_and_budget_exhaustion_match_failure_classes() {
            let fixture = load_fixture();
            let finite_profile_digest =
                profile_digest_hex(NumericProfile::Binary64FiniteV1).expect("finite digest");
            let exact_profile_digest =
                profile_digest_hex(NumericProfile::ExactV1).expect("exact digest");
            let dummy_trust_digest =
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();

            // 1. Negative zero normalization on finite path (direct query across all hosts).
            let neg_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "zeros".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    fields: vec![ProjectedField {
                        alias: "v".to_owned(),
                        expr: Expr::Field {
                            field_id: "v".to_owned(),
                            semantic_type: SemanticType::Binary64Finite,
                        },
                        semantic_type: SemanticType::Binary64Finite,
                    }],
                },
            };
            let neg_ir_digest = query_ir_digest_hex(&neg_ir).expect("neg ir digest");
            let neg_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    plan: WasmAdmittedPlan {
                        query_ir_digest: neg_ir_digest.clone(),
                        cut_digest:
                            "3333333333333333333333333333333333333333333333333333333333333333"
                                .to_owned(),
                        catalog_digest:
                            "4444444444444444444444444444444444444444444444444444444444444444"
                                .to_owned(),
                    },
                    query_ir: neg_ir.clone(),
                    numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
                    numeric_profile_digest: Some(finite_profile_digest.clone()),
                    authorized_scopes: vec!["zeros".to_owned()],
                    relation: "zeros".to_owned(),
                    column_types: BTreeMap::from([("v".to_owned(), SemanticType::Binary64Finite)]),
                    rows: vec![WireRowInput {
                        fields: BTreeMap::from([(
                            "v".to_owned(),
                            tagged_binary64_json(&fixture.negative_zero_probe.literal),
                        )]),
                        evidence_refs: vec!["run-z:1".to_owned()],
                    }],
                    carrier_base64: None,
                })),
            };
            let neg_req_bytes = serde_json::to_vec(&neg_req).expect("serialize neg zero req");
            let MultiHostRawExecution {
                native_bytes: neg_native_bytes,
                ..
            } = execute_raw_request_across_all_hosts(&neg_req_bytes);
            let neg_resp_text = std::str::from_utf8(&neg_native_bytes).expect("utf8");
            assert!(
                !neg_resp_text.contains("-0"),
                "canonical JCS response must normalize -0.0 to 0, got: {neg_resp_text}"
            );
            let WasmResponse::Ok { result, .. } =
                serde_json::from_slice(&neg_native_bytes).expect("parse neg resp")
            else {
                panic!("expected Ok for -0.0 normalization");
            };
            let neg_exec_result: ExecuteQueryResult =
                serde_json::from_value(result).expect("parse res");
            let val_f = neg_exec_result.rows[0]
                .fields
                .get("v")
                .and_then(JsonValue::as_f64)
                .expect("finite f64");
            assert_eq!(val_f.to_bits(), 0.0_f64.to_bits());
            assert_eq!(fixture.negative_zero_probe.expected_normalized, 0);

            // Also verify `-0.0` in a Parley-vous cut -> offline HTML reader -> Chrome -> native verifier!
            let nz = &fixture.negative_zero_probe;
            let nz_built = build_parent_and_child_scenario(
                &fixture,
                &ScenarioBuildInput {
                    namespace: &nz.namespace,
                    relation: &nz.relation,
                    authorization_scope: &nz.authorization_scope,
                    files: &nz.files,
                    scenario_id: "t12-neg-zero-retract-z2",
                    targets: &[FixtureTarget {
                        fact_id: "z2".to_owned(),
                        run: "run-z".to_owned(),
                        seq: 2,
                    }],
                    profile: NumericProfile::Binary64FiniteV1,
                    ranked_limit: None,
                    use_fact_id_grain: true,
                },
            );
            let nz_rt = run_native_browser_native_child_exam(
                "pr06-t12-neg-zero-child",
                "PR06 T12 Negative Zero Child",
                "Negative zero normalizes to 0 on binary64 finite path.",
                NumericProfile::Binary64FiniteV1,
                &nz_built,
                &[FixtureTarget {
                    fact_id: "z2".to_owned(),
                    run: "run-z".to_owned(),
                    seq: 2,
                }],
            );
            assert!(nz_rt.comparison.passed);
            if let Some((winfo, chrome_bin)) = ensure_browser_harness() {
                let reader = render_offline_html_reader_v2(
                    &nz_built.parent_bundle,
                    HtmlCarrierProfile::V1,
                    &OfflineReaderShellSpec {
                        title: "PR06 T12 Negative Zero Baseline".to_owned(),
                        shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                        static_summary: "Negative zero baseline sum = 0.".to_owned(),
                        auto_replay: true,
                    },
                    &winfo.bytes,
                    OfflineReaderLimits::default(),
                )
                .expect("render neg zero baseline html");
                let dir = scratch_dir("neg-zero-baseline");
                let html_path = dir.join("neg-zero.html");
                fs::write(&html_path, &reader.html_bytes).expect("write neg zero html");
                let rep = run_browser_replay_and_export(&html_path, chrome_bin);
                assert_eq!(rep.status, "verified");
                let op_res = rep.result.expect("neg zero browser result");
                assert_eq!(op_res.replay_match, ReplayMatchStatus::Matched);
                let total_f = op_res.rows[0]
                    .fields
                    .get("total")
                    .and_then(JsonValue::as_f64)
                    .expect("total f64");
                assert_eq!(total_f.to_bits(), 0.0_f64.to_bits());
            }

            // 2. Nonfinite inputs (`NaN`, `Infinity`, `-Infinity`, `1e309`) return matching
            //    `NON_FINITE_VALUE` failure class across all hosts.
            for literal in &fixture.non_finite_literals {
                let nf_req = WasmRequest {
                    version: WASM_REQUEST_VERSION.to_owned(),
                    limits: None,
                    operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                        plan: WasmAdmittedPlan {
                            query_ir_digest: neg_ir_digest.clone(),
                            cut_digest:
                                "3333333333333333333333333333333333333333333333333333333333333333"
                                    .to_owned(),
                            catalog_digest:
                                "4444444444444444444444444444444444444444444444444444444444444444"
                                    .to_owned(),
                        },
                        query_ir: neg_ir.clone(),
                        numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
                        numeric_profile_digest: Some(finite_profile_digest.clone()),
                        authorized_scopes: vec!["zeros".to_owned()],
                        relation: "zeros".to_owned(),
                        column_types: BTreeMap::from([(
                            "v".to_owned(),
                            SemanticType::Binary64Finite,
                        )]),
                        rows: vec![WireRowInput {
                            fields: BTreeMap::from([(
                                "v".to_owned(),
                                tagged_binary64_json(literal),
                            )]),
                            evidence_refs: vec!["run-nf:1".to_owned()],
                        }],
                        carrier_base64: None,
                    })),
                };
                let req_bytes = serde_json::to_vec(&nf_req).expect("serialize nonfinite req");
                let MultiHostRawExecution {
                    native_bytes,
                    host_runs,
                } = execute_raw_request_across_all_hosts(&req_bytes);
                let parse_failure = |bytes: &[u8]| -> SemanticHostCommitment {
                    let resp: WasmResponse = serde_json::from_slice(bytes).expect("parse resp");
                    let WasmResponse::Error { error, .. } = resp else {
                        panic!("nonfinite literal {literal} MUST fail closed, got {resp:?}");
                    };
                    assert_eq!(error.code, WasmErrorCode::NonFiniteValue);
                    SemanticHostCommitment {
                        probe_id: format!("pr06-t12-nonfinite-{literal}"),
                        numeric_profile_id: KEN_BINARY64_PROFILE_ID.to_owned(),
                        numeric_profile_digest: finite_profile_digest.clone(),
                        trust_snapshot_digest: dummy_trust_digest.clone(),
                        outcome: SemanticProbeOutcome::DeterministicFailure {
                            error_code: error.code,
                            failure_class: "NON_FINITE_VALUE".to_owned(),
                        },
                    }
                };
                let nf_reference = parse_failure(&native_bytes);
                let nf_hosts: Vec<_> = host_runs
                    .into_iter()
                    .map(|(t, b)| (t, parse_failure(&b)))
                    .collect();
                let nf_cmp = compare_host_commitments(nf_reference, &nf_hosts)
                    .expect("compare nonfinite hosts");
                assert!(nf_cmp.passed);
            }

            // 3. Deterministic budget exhaustion (`maxExactOps: 1` AND `maxScenarioAssertions: 1`)
            //    returns matching `BUDGET_EXHAUSTED` failure class across all hosts.
            let sum_ir = build_grouped_sum_ir("items", NumericProfile::ExactV1, None);
            let sum_ir_digest = query_ir_digest_hex(&sum_ir).expect("sum ir digest");
            let budget_query_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: Some(WasmRequestBudgetOverrides {
                    max_exact_ops: Some(fixture.budget_exhaustion.max_exact_ops),
                    ..WasmRequestBudgetOverrides::default()
                }),
                operation: WasmOperation::ExecuteQuery(Box::new(ExecuteQueryRequest {
                    plan: WasmAdmittedPlan {
                        query_ir_digest: sum_ir_digest,
                        cut_digest:
                            "5555555555555555555555555555555555555555555555555555555555555555"
                                .to_owned(),
                        catalog_digest:
                            "6666666666666666666666666666666666666666666666666666666666666666"
                                .to_owned(),
                    },
                    query_ir: sum_ir,
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: Some(exact_profile_digest.clone()),
                    authorized_scopes: vec!["items".to_owned()],
                    relation: "items".to_owned(),
                    column_types: BTreeMap::from([
                        ("group".to_owned(), SemanticType::String),
                        ("value".to_owned(), SemanticType::ExactInt),
                    ]),
                    rows: (1..=6)
                        .map(|i| WireRowInput {
                            fields: BTreeMap::from([
                                ("group".to_owned(), json!("g1")),
                                ("value".to_owned(), tagged_int_json(&i.to_string())),
                            ]),
                            evidence_refs: vec![format!("run-b:{i}")],
                        })
                        .collect(),
                    carrier_base64: None,
                })),
            };
            let bq_bytes = serde_json::to_vec(&budget_query_req).expect("serialize budget req");
            let MultiHostRawExecution {
                native_bytes: bq_native_bytes,
                host_runs: bq_hosts,
            } = execute_raw_request_across_all_hosts(&bq_bytes);
            let parse_budget_failure = |probe_id: &str, bytes: &[u8]| -> SemanticHostCommitment {
                let resp: WasmResponse = serde_json::from_slice(bytes).expect("parse resp");
                let WasmResponse::Error { error, .. } = resp else {
                    panic!("budget exhaustion {probe_id} MUST fail closed, got {resp:?}");
                };
                assert_eq!(error.code, WasmErrorCode::BudgetExhausted);
                SemanticHostCommitment {
                    probe_id: probe_id.to_owned(),
                    numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: exact_profile_digest.clone(),
                    trust_snapshot_digest: dummy_trust_digest.clone(),
                    outcome: SemanticProbeOutcome::DeterministicFailure {
                        error_code: error.code,
                        failure_class: "BUDGET_EXHAUSTED".to_owned(),
                    },
                }
            };
            let bq_ref = parse_budget_failure("pr06-t12-budget-exact-ops", &bq_native_bytes);
            let bq_entries: Vec<_> = bq_hosts
                .into_iter()
                .map(|(t, b)| (t, parse_budget_failure("pr06-t12-budget-exact-ops", &b)))
                .collect();
            assert!(
                compare_host_commitments(bq_ref, &bq_entries)
                    .expect("compare budget hosts")
                    .passed
            );

            // Also verify budget exhaustion on a full staged child replay via `EvaluateReaderOperation`!
            let ex = &fixture.exact_child_scenario;
            let built_exact = build_parent_and_child_scenario(
                &fixture,
                &ScenarioBuildInput {
                    namespace: &ex.namespace,
                    relation: &ex.relation,
                    authorization_scope: &ex.authorization_scope,
                    files: &ex.files,
                    scenario_id: &ex.scenario_id,
                    targets: &ex.targets,
                    profile: NumericProfile::ExactV1,
                    ranked_limit: None,
                    use_fact_id_grain: false,
                },
            );
            let staged_exact = assemble_staged_child_investigation(
                &built_exact.parent_bundle,
                built_exact.scenario_spec,
                &ChildAssemblyPolicy::default(),
                &ChildPresentationSpec::default(),
                ChildAssemblyLimits::default(),
            )
            .expect("assemble exact child for budget test");
            let child_budget_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: Some(WasmRequestBudgetOverrides {
                    max_exact_ops: Some(fixture.budget_exhaustion.max_exact_ops),
                    max_scenario_assertions: Some(
                        fixture.budget_exhaustion.max_scenario_assertions,
                    ),
                    ..WasmRequestBudgetOverrides::default()
                }),
                operation: WasmOperation::EvaluateReaderOperation(Box::new(
                    EvaluateReaderOperationRequest {
                        carrier_base64: encode_base64(staged_exact.ken_carrier_bytes()),
                        request: ReaderActionRequest::Baseline,
                    },
                )),
            };
            let cb_bytes =
                serde_json::to_vec(&child_budget_req).expect("serialize child budget req");
            let MultiHostRawExecution {
                native_bytes: cb_native_bytes,
                host_runs: cb_hosts,
            } = execute_raw_request_across_all_hosts(&cb_bytes);
            let cb_ref = parse_budget_failure("pr06-t12-budget-child-replay", &cb_native_bytes);
            let cb_entries: Vec<_> = cb_hosts
                .into_iter()
                .map(|(t, b)| (t, parse_budget_failure("pr06-t12-budget-child-replay", &b)))
                .collect();
            assert!(
                compare_host_commitments(cb_ref, &cb_entries)
                    .expect("compare child budget hosts")
                    .passed
            );
        }

        /// Acceptance (`ken_t12_contract::boundary`, `PR06`, `PR03`):
        /// E19 changes winning evidence (`run-e19:2` -> `run-e19:1`) with ZERO numeric delta
        /// (`150` -> `150`). Proves:
        /// 1. Native, C-ABI, Headless WASM, Offline Chrome, and Trusted Native Verifier all
        ///    agree on the branch result, changed lineage, changed `resultDigest`, and
        ///    changed `lineageDigest`.
        /// 2. Independent F10 oracle (`diff_observation_projections`) observes ZERO numeric
        ///    diff on `ObservationKind::Values` alone, and a NON-EMPTY diff when
        ///    `ObservationKind::Lineage` is included.
        /// 3. Negative control: substituting baseline lineage (`run-e19:2`) into a
        ///    structurally valid child carrier with identical total `150` is caught by the
        ///    trusted native verifier, the offline WASM reader, and `compare_host_commitments`.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn e19_evidence_only_change_zero_numeric_delta_detected_independently() {
            let fixture = load_fixture();
            let e19 = &fixture.e19_scenario;

            let built = build_parent_and_child_scenario(
                &fixture,
                &ScenarioBuildInput {
                    namespace: &e19.namespace,
                    relation: &e19.relation,
                    authorization_scope: &e19.authorization_scope,
                    files: &e19.files,
                    scenario_id: &e19.scenario_id,
                    targets: &e19.targets,
                    profile: NumericProfile::ExactV1,
                    ranked_limit: None,
                    use_fact_id_grain: false,
                },
            );

            // Verify zero numeric delta (`150 == 150`) alongside distinct lineage & result digests!
            assert_eq!(built.baseline_rows.len(), 1);
            assert_eq!(built.branch_rows.len(), 1);
            assert_eq!(
                built.baseline_rows[0].fields, built.branch_rows[0].fields,
                "E19 must have zero numeric delta between baseline and branch"
            );
            assert_eq!(
                built.baseline_rows[0].fields.get("total"),
                Some(&Value::ExactInt(
                    ken_numeric::ExactBigInt::from_i128(
                        e19.expected_displayed_total.parse::<i128>().unwrap(),
                        &ExactTracker::new(ExactBudget::default())
                    )
                    .unwrap()
                ))
            );
            assert_eq!(built.baseline_rows[0].evidence_refs.len(), 1);
            assert!(
                built.baseline_rows[0].evidence_refs[0].starts_with(&format!(
                    "parley:e1:{}@",
                    e19.expected_baseline_evidence_ref
                )),
                "expected baseline evidence ref prefix {}, got {:?}",
                e19.expected_baseline_evidence_ref,
                built.baseline_rows[0].evidence_refs
            );
            assert_eq!(built.branch_rows[0].evidence_refs.len(), 1);
            assert!(
                built.branch_rows[0].evidence_refs[0]
                    .starts_with(&format!("parley:e1:{}@", e19.expected_branch_evidence_ref)),
                "expected branch evidence ref prefix {}, got {:?}",
                e19.expected_branch_evidence_ref,
                built.branch_rows[0].evidence_refs
            );
            assert_ne!(
                built.baseline_rows[0].evidence_refs,
                built.branch_rows[0].evidence_refs
            );
            assert_ne!(
                built.baseline_result_digest, built.branch_result_digest,
                "E19 resultDigest MUST change when evidence refs change even at equal totals"
            );

            // Independent F10 oracle observation comparison: Values-only sees zero delta,
            // Values+Lineage detects the evidence-only change!
            let oracle_base =
                eval_independent_oracle_branch(&built.oracle_assertions, &[], &built.ir);
            let oracle_branch =
                eval_independent_oracle_branch(&built.oracle_assertions, &e19.targets, &built.ir);

            let base_values_only =
                project_oracle_observations(&oracle_base, &[ObservationKind::Values]);
            let branch_values_only =
                project_oracle_observations(&oracle_branch, &[ObservationKind::Values]);
            assert!(
                diff_observation_projections(&base_values_only, &branch_values_only).is_ok(),
                "E19 must have zero delta on Values alone"
            );

            let base_with_lineage = project_oracle_observations(
                &oracle_base,
                &[ObservationKind::Values, ObservationKind::Lineage],
            );
            let branch_with_lineage = project_oracle_observations(
                &oracle_branch,
                &[ObservationKind::Values, ObservationKind::Lineage],
            );
            let lineage_diff =
                diff_observation_projections(&base_with_lineage, &branch_with_lineage);
            assert!(
                lineage_diff.is_err(),
                "independent F10 oracle MUST detect E19 evidence-only lineage change"
            );

            // Run full native -> browser -> native differential exam on E19.
            let rt = run_native_browser_native_child_exam(
                "pr06-t12-e19-evidence-only",
                &e19.title,
                &e19.static_summary,
                NumericProfile::ExactV1,
                &built,
                &e19.targets,
            );
            assert!(rt.comparison.passed);

            // Negative control: re-seal a structurally valid child whose ExpectedResult &
            // ExpectedLineage claim the baseline lineage (`run-e19:2`) with identical total `150`.
            let valid_bundle =
                decode_carrier_v2(&rt.child_ken_bytes, BundleLimitsV2::default()).unwrap();
            let baseline_exp_result =
                encode_rows_to_expected_result(&built.baseline_rows).expect("baseline exp");
            let baseline_exp_result_bytes =
                canonicalize_value_jcs(&serde_json::to_value(&baseline_exp_result).unwrap())
                    .unwrap();
            let baseline_lin = BranchLineageRecord::from_rows(&built.baseline_rows).unwrap();
            let baseline_lin_bytes = canonical_branch_lineage_jcs(&baseline_lin)
                .unwrap()
                .into_bytes();

            let tampered_entries: Vec<BundleEntryInputV2> = valid_bundle
                .manifest
                .entries
                .iter()
                .map(|e| {
                    let bytes = match e.role {
                        BundleRoleV2::ExpectedResult => baseline_exp_result_bytes.clone(),
                        BundleRoleV2::ExpectedLineage => baseline_lin_bytes.clone(),
                        _ => valid_bundle
                            .files
                            .iter()
                            .find(|(p, _)| p == &e.path)
                            .unwrap()
                            .1
                            .clone(),
                    };
                    BundleEntryInputV2::Embedded {
                        role: e.role,
                        path: e.path.clone(),
                        bytes,
                    }
                })
                .collect();
            let tampered_bundle = export_bundle_v2(
                BundleKindV2::Branch,
                valid_bundle.manifest.parent.clone(),
                tampered_entries,
                BundleLimitsV2::default(),
            )
            .expect("export tampered E19 bundle");
            let tampered_ken =
                encode_carrier_v2(&tampered_bundle, BundleLimitsV2::default()).unwrap();

            // 1. Trusted native verifier catches stale baseline lineage at equal displayed total 150.
            let native_tampered = verify_carrier_bytes(
                &tampered_ken,
                CarrierFormat::Ken,
                &built.verify_policy,
                VerifyLimits::default(),
            )
            .expect("native verifier returns structured report");
            assert_eq!(
                native_tampered.facts.overall_status,
                OverallVerificationStatus::Failed
            );
            assert_eq!(native_tampered.facts.replay.status, SectionStatus::Failed);

            // 2. Offline WASM reader catches stale baseline lineage at equal displayed total 150.
            let tampered_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::EvaluateReaderOperation(Box::new(
                    EvaluateReaderOperationRequest {
                        carrier_base64: encode_base64(&tampered_ken),
                        request: ReaderActionRequest::Baseline,
                    },
                )),
            };
            let tampered_req_bytes = serde_json::to_vec(&tampered_req).unwrap();
            let MultiHostRawExecution {
                native_bytes: tampered_resp_bytes,
                ..
            } = execute_raw_request_across_all_hosts(&tampered_req_bytes);
            let WasmResponse::Ok { result, .. } =
                serde_json::from_slice(&tampered_resp_bytes).unwrap()
            else {
                panic!("expected Ok with mismatch replayMatch");
            };
            let op_res: EvaluateReaderOperationResult = serde_json::from_value(result).unwrap();
            assert_eq!(
                op_res.replay_match,
                ReplayMatchStatus::Mismatch,
                "WASM/browser reader MUST detect E19 stale lineage even when total=150 matches"
            );

            // 3. Parity comparator catches E19 lineage divergence directly.
            let mut stale_commitment = rt.comparison.reference_commitment.clone();
            if let SemanticProbeOutcome::Success {
                ref mut lineage_refs,
                ..
            } = stale_commitment.outcome
            {
                *lineage_refs = vec![e19.expected_baseline_evidence_ref.clone()];
            }
            let div = compare_host_commitments(
                rt.comparison.reference_commitment,
                &[(
                    HostRuntimeTelemetry {
                        host_label: "stale-lineage-host".to_owned(),
                        build_id: "tampered".to_owned(),
                        browser_version: None,
                        wasm_runner_version: None,
                        peak_live_bytes: None,
                        linear_memory_bytes: None,
                        elapsed_micros: 1,
                        external_network_requests: None,
                        csp_violations: None,
                    },
                    stale_commitment,
                )],
            )
            .expect("compare stale E19 commitment");
            assert!(!div.passed);
            assert!(div.host_verdicts[0].divergence_reason.is_some());
        }

        /// Known failure mode & calibration guard (`ken_t12_contract::boundary`, `PR06`):
        /// - Proves build IDs, elapsed latency, peak memory, browser version, and WASM runner
        ///   version NEVER pollute `semantic_identity_digest` or `semantic_corpus_digest`.
        /// - Proves mutating ANY semantic field (row value, lineage, branch receipt digest,
        ///   trust snapshot digest, or failure class) flips `passed == false` and records an
        ///   actionable divergence reason.
        /// - Proves peak-memory regression ceiling fails `overall_passed` without altering
        ///   `semantic_corpus_digest`.
        /// - Proves `resolve_missing_wasm_target` never silently falls back to a stale
        ///   prebuilt `.wasm` artifact and fails loudly when required env vars are set.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn timing_and_build_fields_never_pollute_semantic_identities_and_ci_fallback_guard() {
            let exact_digest =
                profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");
            let trust_a =
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
            let trust_b =
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned();

            let base_commitment = SemanticHostCommitment {
                probe_id: "pr06-t12-isolation-probe".to_owned(),
                numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                numeric_profile_digest: exact_digest.clone(),
                trust_snapshot_digest: trust_a.clone(),
                outcome: SemanticProbeOutcome::Success {
                    canonical_rows: vec![WireRowOutput {
                        fields: BTreeMap::from([
                            ("group".to_owned(), json!("g1")),
                            ("total".to_owned(), tagged_int_json("10")),
                        ]),
                        evidence_refs: vec!["run-a:1".to_owned()],
                    }],
                    result_digest:
                        "1111111111111111111111111111111111111111111111111111111111111111"
                            .to_owned(),
                    lineage_refs: vec!["run-a:1".to_owned()],
                    lineage_digest:
                        "2222222222222222222222222222222222222222222222222222222222222222"
                            .to_owned(),
                    branch_commitments: Some(Box::new(BranchSemanticCommitments {
                        parent_artifact_digest:
                            "3333333333333333333333333333333333333333333333333333333333333333"
                                .to_owned(),
                        child_artifact_digest:
                            "4444444444444444444444444444444444444444444444444444444444444444"
                                .to_owned(),
                        scenario_digest:
                            "5555555555555555555555555555555555555555555555555555555555555555"
                                .to_owned(),
                        overlay_digest:
                            "6666666666666666666666666666666666666666666666666666666666666666"
                                .to_owned(),
                        baseline_result_digest:
                            "7777777777777777777777777777777777777777777777777777777777777777"
                                .to_owned(),
                        branch_receipt_digest:
                            "8888888888888888888888888888888888888888888888888888888888888888"
                                .to_owned(),
                        branch_trace_digest:
                            "9999999999999999999999999999999999999999999999999999999999999999"
                                .to_owned(),
                        delta_status: "explained".to_owned(),
                        delta_digest: Some(
                            "abababababababababababababababababababababababababababababababab"
                                .to_owned(),
                        ),
                        replay_match: ReplayMatchStatus::Matched,
                    })),
                },
            };

            let telem_run_a = HostRuntimeTelemetry {
                host_label: "offline-browser-chrome".to_owned(),
                build_id: "build-alpha-0001".to_owned(),
                browser_version: Some("HeadlessChrome/158.0.0.1".to_owned()),
                wasm_runner_version: Some("node v24.0.0".to_owned()),
                peak_live_bytes: Some(128_000),
                linear_memory_bytes: Some(2_097_152),
                elapsed_micros: 1_234,
                external_network_requests: Some(0),
                csp_violations: Some(0),
            };
            let telem_run_b = HostRuntimeTelemetry {
                host_label: "offline-browser-chrome".to_owned(),
                build_id: "build-beta-9999".to_owned(),
                browser_version: Some("HeadlessChrome/159.0.8154.113".to_owned()),
                wasm_runner_version: Some("node v26.13.1".to_owned()),
                peak_live_bytes: Some(999_000),
                linear_memory_bytes: Some(4_194_304),
                elapsed_micros: 987_654,
                external_network_requests: Some(0),
                csp_violations: Some(0),
            };

            let cmp_a = compare_host_commitments(
                base_commitment.clone(),
                &[(telem_run_a, base_commitment.clone())],
            )
            .expect("cmp_a");
            let cmp_b = compare_host_commitments(
                base_commitment.clone(),
                &[(telem_run_b, base_commitment.clone())],
            )
            .expect("cmp_b");
            assert!(cmp_a.passed);
            assert!(cmp_b.passed);
            assert_eq!(
                cmp_a.semantic_identity_digest, cmp_b.semantic_identity_digest,
                "changing build IDs, memory, latency, browser version, or runner version MUST NOT alter semantic_identity_digest"
            );

            let report_a = build_replay_parity_report(
                "PR06-T12",
                &trust_a,
                ExamHostEnvironment {
                    native_build_id: "native-build-A".to_owned(),
                    wasm_build_sha256: Some("aaaa".repeat(16)),
                    wasm_abi_version: 1,
                    wasm_import_count: Some(0),
                    wasm_runner_version: Some("node v24.0.0".to_owned()),
                    browser_version: Some("HeadlessChrome/158.0.0.1".to_owned()),
                    wasm_executed: true,
                    browser_executed: true,
                    peak_memory_regression_ceiling_bytes: 16 * 1024 * 1024,
                },
                vec![cmp_a],
                None,
                Vec::new(),
            )
            .expect("report_a");

            let report_b = build_replay_parity_report(
                "PR06-T12",
                &trust_a,
                ExamHostEnvironment {
                    native_build_id: "native-build-B".to_owned(),
                    wasm_build_sha256: Some("bbbb".repeat(16)),
                    wasm_abi_version: 1,
                    wasm_import_count: Some(0),
                    wasm_runner_version: Some("node v26.13.1".to_owned()),
                    browser_version: Some("HeadlessChrome/159.0.8154.113".to_owned()),
                    wasm_executed: true,
                    browser_executed: true,
                    peak_memory_regression_ceiling_bytes: 16 * 1024 * 1024,
                },
                vec![cmp_b],
                None,
                Vec::new(),
            )
            .expect("report_b");
            assert!(report_a.overall_passed);
            assert!(report_b.overall_passed);
            assert_eq!(
                report_a.semantic_corpus_digest, report_b.semantic_corpus_digest,
                "changing host environment metadata MUST NOT alter semantic_corpus_digest"
            );

            // Peak-memory regression guard: breaching ceiling fails overall_passed while
            // keeping semantic_corpus_digest identical!
            let cmp_mem = compare_host_commitments(
                base_commitment.clone(),
                &[(
                    HostRuntimeTelemetry {
                        host_label: "offline-browser-chrome".to_owned(),
                        build_id: "build-mem".to_owned(),
                        browser_version: None,
                        wasm_runner_version: None,
                        peak_live_bytes: Some(20_000_000),
                        linear_memory_bytes: Some(32_000_000),
                        elapsed_micros: 100,
                        external_network_requests: Some(0),
                        csp_violations: Some(0),
                    },
                    base_commitment.clone(),
                )],
            )
            .expect("cmp_mem");
            let report_mem = build_replay_parity_report(
                "PR06-T12",
                &trust_a,
                ExamHostEnvironment {
                    native_build_id: "native-build-mem".to_owned(),
                    wasm_build_sha256: None,
                    wasm_abi_version: 1,
                    wasm_import_count: None,
                    wasm_runner_version: None,
                    browser_version: None,
                    wasm_executed: false,
                    browser_executed: false,
                    peak_memory_regression_ceiling_bytes: 10_000_000,
                },
                vec![cmp_mem],
                None,
                Vec::new(),
            )
            .expect("report_mem");
            assert!(
                !report_mem.overall_passed,
                "exceeding peak_memory_regression_ceiling_bytes MUST fail overall_passed"
            );
            assert_eq!(
                report_mem.semantic_corpus_digest, report_a.semantic_corpus_digest,
                "peak memory regression MUST NOT alter semantic_corpus_digest"
            );

            // Semantic divergence calibration: mutating any semantic field changes digest & fails.
            let base_digest =
                compute_semantic_commitment_digest(&base_commitment).expect("base digest");
            let mutations: Vec<(&str, SemanticHostCommitment)> = vec![
                ("row_value", {
                    let mut m = base_commitment.clone();
                    if let SemanticProbeOutcome::Success {
                        ref mut canonical_rows,
                        ..
                    } = m.outcome
                    {
                        canonical_rows[0]
                            .fields
                            .insert("total".to_owned(), tagged_int_json("11"));
                    }
                    m
                }),
                ("lineage_ref", {
                    let mut m = base_commitment.clone();
                    if let SemanticProbeOutcome::Success {
                        ref mut lineage_refs,
                        ..
                    } = m.outcome
                    {
                        *lineage_refs = vec!["run-a:2".to_owned()];
                    }
                    m
                }),
                ("branch_receipt_digest", {
                    let mut m = base_commitment.clone();
                    if let SemanticProbeOutcome::Success {
                        branch_commitments: Some(ref mut bc),
                        ..
                    } = m.outcome
                    {
                        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                            .clone_into(&mut bc.branch_receipt_digest);
                    }
                    m
                }),
                ("trust_snapshot_digest", {
                    let mut m = base_commitment.clone();
                    m.trust_snapshot_digest = trust_b;
                    m
                }),
                ("failure_vs_success", {
                    let mut m = base_commitment.clone();
                    m.outcome = SemanticProbeOutcome::DeterministicFailure {
                        error_code: WasmErrorCode::BudgetExhausted,
                        failure_class: "BUDGET_EXHAUSTED".to_owned(),
                    };
                    m
                }),
            ];
            for (label, mutated) in mutations {
                let mut_digest =
                    compute_semantic_commitment_digest(&mutated).expect("mutated digest");
                assert_ne!(
                    base_digest, mut_digest,
                    "mutation {label} MUST change semantic commitment digest"
                );
                let cmp = compare_host_commitments(
                    base_commitment.clone(),
                    &[(
                        HostRuntimeTelemetry {
                            host_label: format!("mutated-{label}"),
                            build_id: "test".to_owned(),
                            browser_version: None,
                            wasm_runner_version: None,
                            peak_live_bytes: None,
                            linear_memory_bytes: None,
                            elapsed_micros: 0,
                            external_network_requests: None,
                            csp_violations: None,
                        },
                        mutated,
                    )],
                )
                .expect("compare mutated");
                assert!(
                    !cmp.passed,
                    "mutation {label} MUST fail differential comparison"
                );
                assert!(
                    cmp.host_verdicts[0].divergence_reason.is_some(),
                    "mutation {label} MUST report a divergence reason"
                );
            }

            // Linux CI guard: missing wasm32-unknown-unknown NEVER silently uses a stale prebuilt .wasm!
            let default_prebuilt = Path::new("/tmp/fake-stale-ken_wasm.wasm");
            assert_eq!(
                resolve_missing_wasm_target(false, false, None, default_prebuilt, |_| true),
                MissingWasmTargetResolution::Skip,
                "absent wasm32 target without opt-in must skip cleanly even if a stale .wasm exists"
            );
            assert!(
                matches!(
                    resolve_missing_wasm_target(true, false, None, default_prebuilt, |_| true),
                    MissingWasmTargetResolution::Fail(_)
                ),
                "KEN_REQUIRE_WASM_RUNTIME=1 / KEN_REQUIRE_BROWSER_RUNTIME=1 must fail loudly when wasm32 target is absent"
            );
            assert_eq!(
                resolve_missing_wasm_target(true, true, None, default_prebuilt, |_| true),
                MissingWasmTargetResolution::UsePrebuilt(default_prebuilt.to_path_buf()),
                "explicit KEN_ALLOW_PREBUILT_WASM=1 may opt in to an existing prebuilt artifact"
            );
        }

        /// Fuzz and stress (`ken_t12_contract::boundary`, `PR06`, `PR03`):
        /// Repeats the rank-boundary case (`15, 12, 10` under `LIMIT 1`, where retracting
        /// `g1 = 15` drops `g1` to `10` and promotes runner-up `g2 = 12`) across seeded
        /// shuffled Bronze inputs AND compares cold vs warm runs across Headless Node WASM
        /// and real offline Chrome, verifying:
        /// - Every shuffled input permutation produces identical canonical rows (`g2 = 12`),
        ///   identical `resultDigest`, identical `lineageDigest`, and agrees with the
        ///   independent F10 oracle and trusted native verifier.
        /// - Cold and warm runs produce 100% identical semantic commitments with zero
        ///   retained WASM allocations/bytes and peak memory within regression ceiling.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn fuzz_stress_rank_boundary_shuffled_input_and_cold_vs_warm_parity() {
            let fixture = load_fixture();
            let rk = &fixture.rank_boundary_stress;
            let seed = rk.seed;
            let mut rng = SeededRng::new(seed);

            // Reference canonical ordering first.
            let canonical_files = vec![FixtureFile {
                logical_name: "history/ranked.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: rk.lines.clone(),
            }];
            let canonical_built = build_parent_and_child_scenario(
                &fixture,
                &ScenarioBuildInput {
                    namespace: &rk.namespace,
                    relation: &rk.relation,
                    authorization_scope: &rk.authorization_scope,
                    files: &canonical_files,
                    scenario_id: &rk.scenario_id,
                    targets: &rk.targets,
                    profile: NumericProfile::ExactV1,
                    ranked_limit: Some(rk.ranked_limit),
                    use_fact_id_grain: false,
                },
            );

            assert_eq!(canonical_built.baseline_rows.len(), 1);
            assert_eq!(
                canonical_built.baseline_rows[0].fields.get("group"),
                Some(&Value::String(rk.expected_baseline_winner_group.clone()))
            );
            assert_eq!(
                canonical_built.baseline_rows[0].fields.get("total"),
                Some(&Value::ExactInt(
                    ken_numeric::ExactBigInt::from_i128(
                        rk.expected_baseline_winner_total.parse::<i128>().unwrap(),
                        &ExactTracker::new(ExactBudget::default())
                    )
                    .unwrap()
                ))
            );
            assert_eq!(canonical_built.branch_rows.len(), 1);
            assert_eq!(
                canonical_built.branch_rows[0].fields.get("group"),
                Some(&Value::String(rk.expected_branch_winner_group.clone()))
            );
            assert_eq!(
                canonical_built.branch_rows[0].fields.get("total"),
                Some(&Value::ExactInt(
                    ken_numeric::ExactBigInt::from_i128(
                        rk.expected_branch_winner_total.parse::<i128>().unwrap(),
                        &ExactTracker::new(ExactBudget::default())
                    )
                    .unwrap()
                ))
            );

            // 1. Shuffled input permutation stress: verify permutation-invariant semantic result,
            //    lineage, and independent oracle parity across all seeded shuffles!
            let expected_result_digest = canonical_built.branch_result_digest.clone();
            let expected_lineage_digest = canonical_built.branch_lineage_digest.clone();
            let expected_lineage_refs = canonical_built.branch_lineage_refs.clone();
            let expected_wire_rows =
                encode_rows_to_wire(&canonical_built.branch_rows).expect("encode wire rows");

            for perm_idx in 0..rk.shuffle_permutations {
                let mut shuffled_lines = rk.lines.clone();
                rng.shuffle(&mut shuffled_lines);
                let split_at = 1 + (perm_idx % (shuffled_lines.len() - 1));
                let perm_files = vec![
                    FixtureFile {
                        logical_name: format!("history/part_a_{perm_idx:02}.jsonl"),
                        source: CutFileSource::History,
                        lines: shuffled_lines[..split_at].to_vec(),
                    },
                    FixtureFile {
                        logical_name: format!("history/part_b_{perm_idx:02}.jsonl"),
                        source: CutFileSource::History,
                        lines: shuffled_lines[split_at..].to_vec(),
                    },
                ];

                let perm_built = build_parent_and_child_scenario(
                    &fixture,
                    &ScenarioBuildInput {
                        namespace: &rk.namespace,
                        relation: &rk.relation,
                        authorization_scope: &rk.authorization_scope,
                        files: &perm_files,
                        scenario_id: &rk.scenario_id,
                        targets: &rk.targets,
                        profile: NumericProfile::ExactV1,
                        ranked_limit: Some(rk.ranked_limit),
                        use_fact_id_grain: false,
                    },
                );

                assert_eq!(
                    perm_built.branch_result_digest, expected_result_digest,
                    "seed={seed} perm={perm_idx}: shuffled rank-boundary resultDigest diverged"
                );
                assert_eq!(
                    perm_built.branch_lineage_digest, expected_lineage_digest,
                    "seed={seed} perm={perm_idx}: shuffled rank-boundary lineageDigest diverged"
                );
                assert_eq!(
                    perm_built.branch_lineage_refs, expected_lineage_refs,
                    "seed={seed} perm={perm_idx}: shuffled rank-boundary lineageRefs diverged"
                );
                assert_eq!(
                    encode_rows_to_wire(&perm_built.branch_rows).unwrap(),
                    expected_wire_rows,
                    "seed={seed} perm={perm_idx}: shuffled rank-boundary canonical rows diverged"
                );

                // Cross-check shuffled input against independent F10 oracle.
                let oracle_rows = eval_independent_oracle_branch(
                    &perm_built.oracle_assertions,
                    &rk.targets,
                    &perm_built.ir,
                );
                compare_exec_rows_with_oracle(
                    &perm_built.branch_rows,
                    &oracle_rows,
                    &[
                        ObservationKind::Values,
                        ObservationKind::RowMultiplicity,
                        ObservationKind::RowOrder,
                        ObservationKind::Lineage,
                    ],
                )
                .unwrap_or_else(|e| {
                    panic!("seed={seed} perm={perm_idx}: F10 oracle disagreed: {e}")
                });

                // Verify staged child on native verifier AND ken-wasm-core adapter.
                let perm_staged = assemble_staged_child_investigation(
                    &perm_built.parent_bundle,
                    perm_built.scenario_spec,
                    &ChildAssemblyPolicy::default(),
                    &ChildPresentationSpec::default(),
                    ChildAssemblyLimits::default(),
                )
                .unwrap_or_else(|e| panic!("seed={seed} perm={perm_idx}: child assembly: {e}"));
                let ver = verify_carrier_bytes(
                    perm_staged.ken_carrier_bytes(),
                    CarrierFormat::Ken,
                    &perm_built.verify_policy,
                    VerifyLimits::default(),
                )
                .unwrap_or_else(|e| panic!("seed={seed} perm={perm_idx}: native verify: {e}"));
                assert_eq!(
                    ver.facts.overall_status,
                    OverallVerificationStatus::Verified,
                    "seed={seed} perm={perm_idx}: native verifier failed"
                );
                assert_eq!(ver.evaluator_access_trace.expected_output_read_count, 0);
                assert_eq!(
                    ver.facts.replay.replayed_result_digest.as_deref(),
                    Some(expected_result_digest.as_str())
                );
            }

            // 2. Cold vs Warm run parity on the canonical rank-boundary staged child.
            let wasm_info = ensure_compiled_wasm();
            let browser_pair = ensure_browser_harness();
            let staged_canon = assemble_staged_child_investigation(
                &canonical_built.parent_bundle,
                canonical_built.scenario_spec.clone(),
                &ChildAssemblyPolicy::default(),
                &ChildPresentationSpec {
                    title: rk.title.clone(),
                    static_summary: rk.static_summary.clone(),
                    inert_shell_version: "ken.shell-inert/v1".to_owned(),
                    offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    wasm_bytes: wasm_info.map(|w| w.bytes.clone()),
                    auto_replay: true,
                    require_explicit_hypothetical_marker: false,
                },
                ChildAssemblyLimits::default(),
            )
            .expect("assemble canonical rank-boundary child");

            let req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::EvaluateReaderOperation(Box::new(
                    EvaluateReaderOperationRequest {
                        carrier_base64: encode_base64(staged_canon.ken_carrier_bytes()),
                        request: ReaderActionRequest::Baseline,
                    },
                )),
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize rank req");
            let native_resp_bytes = execute_request_bytes(&req_bytes, &AtomicBool::new(false));

            let mut semantic_digests = BTreeSet::new();
            let mut cold_runs_checked = 0_usize;
            let mut warm_runs_checked = 0_usize;
            let mut max_cold_peak: Option<u64> = None;
            let mut max_warm_peak: Option<u64> = None;
            let mut max_linear: Option<u64> = None;

            let commitment_from_op = |op: &EvaluateReaderOperationResult| -> String {
                let c = SemanticHostCommitment {
                    probe_id: "pr06-t12-rank-boundary-cold-warm".to_owned(),
                    numeric_profile_id: op.numeric_profile_id.clone(),
                    numeric_profile_digest: op.numeric_profile_digest.clone(),
                    trust_snapshot_digest: canonical_built.trust_snapshot_digest.clone(),
                    outcome: SemanticProbeOutcome::Success {
                        lineage_digest: compute_wire_rows_lineage_digest(&op.rows),
                        canonical_rows: op.rows.clone(),
                        result_digest: op.result_digest.clone().expect("result digest"),
                        lineage_refs: op.lineage_refs.clone(),
                        branch_commitments: None,
                    },
                };
                compute_semantic_commitment_digest(&c).expect("semantic digest")
            };

            let WasmResponse::Ok { result, .. } =
                serde_json::from_slice(&native_resp_bytes).unwrap()
            else {
                panic!("expected Ok from native rank-boundary replay");
            };
            let native_op: EvaluateReaderOperationResult = serde_json::from_value(result).unwrap();
            assert_eq!(
                native_op.result_digest.as_deref(),
                Some(expected_result_digest.as_str())
            );
            semantic_digests.insert(commitment_from_op(&native_op));

            // Headless Node WASM cold (fresh instance) vs warm (16 iterations in persistent instance).
            if let Some(winfo) = wasm_info {
                let cold_env = run_headless_wasm_envelope(winfo, &req_bytes);
                let cold_bytes = decode_base64_bounded(&cold_env.response_base64, 16 * 1024 * 1024)
                    .expect("decode cold wasm resp");
                assert_eq!(cold_bytes, native_resp_bytes);
                cold_runs_checked += 1;
                let cold_peak = u64::try_from(cold_env.peak_live_bytes).unwrap_or(u64::MAX);
                max_cold_peak = Some(max_cold_peak.map_or(cold_peak, |p| p.max(cold_peak)));
                let cold_lin = u64::try_from(cold_env.linear_memory_bytes).unwrap_or(u64::MAX);
                max_linear = Some(max_linear.map_or(cold_lin, |l| l.max(cold_lin)));

                let warm_stress = run_headless_wasm_stress(winfo, &req_bytes, 16);
                let warm_bytes =
                    decode_base64_bounded(&warm_stress.response_base64, 16 * 1024 * 1024)
                        .expect("decode warm stress resp");
                assert_eq!(warm_bytes, native_resp_bytes);
                assert_eq!(
                    warm_stress.after_first_linear_bytes,
                    warm_stress.final_linear_bytes,
                    "warm repeated WASM execution must not leak or grow linear memory after warmup (initial={}, after_first={}, final={})",
                    warm_stress.initial_linear_bytes,
                    warm_stress.after_first_linear_bytes,
                    warm_stress.final_linear_bytes
                );
                assert!(warm_stress.total_elapsed_ms >= 0.0);
                warm_runs_checked += warm_stress.iterations;
                let warm_peak = u64::try_from(warm_stress.max_peak_live_bytes).unwrap_or(u64::MAX);
                max_warm_peak = Some(max_warm_peak.map_or(warm_peak, |p| p.max(warm_peak)));
                let warm_lin = u64::try_from(warm_stress.final_linear_bytes).unwrap_or(u64::MAX);
                max_linear = Some(max_linear.map_or(warm_lin, |l| l.max(warm_lin)));
            }

            // Real offline Chrome cold (2 fresh profiles) vs warm (`rk.warm_repeats` in-page replays).
            let mut browser_version = None;
            if let Some((winfo, chrome_bin)) = browser_pair {
                let reader_doc = staged_canon
                    .offline_reader_html()
                    .expect("offline reader HTML for rank-boundary stress");
                let dir = scratch_dir("rank-boundary-cold-warm");
                let html_path = dir.join("rank-child.html");
                fs::write(&html_path, &reader_doc.html_bytes).expect("write rank html");

                let cw = run_browser_cold_vs_warm(&html_path, rk.warm_repeats, chrome_bin);
                assert_ne!(cw.node_version, "");
                browser_version = Some(cw.browser_version.clone());
                assert_eq!(
                    cw.wasm_build_sha256.as_deref(),
                    Some(winfo.build_sha256.as_str())
                );
                assert_eq!(cw.cold_runs.len(), 2);
                assert_eq!(cw.warm_runs.len(), rk.warm_repeats);

                for sample in &cw.cold_runs {
                    assert_eq!(
                        sample.status, "hypothetical",
                        "cold run {} failed",
                        sample.run_label
                    );
                    assert!(
                        sample.external_network_requests.is_empty(),
                        "cold run {} made external requests: {:?}",
                        sample.run_label,
                        sample.external_network_requests
                    );
                    assert!(
                        sample.csp_violations.is_empty(),
                        "cold run {} reported CSP violations: {:?}",
                        sample.run_label,
                        sample.csp_violations
                    );
                    assert!(
                        sample.console_errors.is_empty(),
                        "cold run {} reported console errors: {:?}",
                        sample.run_label,
                        sample.console_errors
                    );
                    let op = sample.result.as_ref().expect("cold op result");
                    assert_eq!(op.replay_match, ReplayMatchStatus::Matched);
                    semantic_digests.insert(commitment_from_op(op));
                    let telem = sample.worker_telemetry.as_ref().expect("cold telemetry");
                    assert_eq!(telem.import_count, 0);
                    assert_eq!(telem.live_allocations_after, 0);
                    assert_eq!(telem.live_bytes_after, 0);
                    let pk = u64::try_from(telem.peak_live_bytes).unwrap_or(u64::MAX);
                    max_cold_peak = Some(max_cold_peak.map_or(pk, |p| p.max(pk)));
                    let lm = u64::try_from(telem.linear_memory_bytes).unwrap_or(u64::MAX);
                    max_linear = Some(max_linear.map_or(lm, |l| l.max(lm)));
                    cold_runs_checked += 1;
                }
                for sample in &cw.warm_runs {
                    assert_eq!(
                        sample.status, "hypothetical",
                        "warm run {} failed",
                        sample.run_label
                    );
                    assert!(
                        sample.external_network_requests.is_empty(),
                        "warm run {} made external requests: {:?}",
                        sample.run_label,
                        sample.external_network_requests
                    );
                    assert!(
                        sample.csp_violations.is_empty(),
                        "warm run {} reported CSP violations: {:?}",
                        sample.run_label,
                        sample.csp_violations
                    );
                    assert!(
                        sample.console_errors.is_empty(),
                        "warm run {} reported console errors: {:?}",
                        sample.run_label,
                        sample.console_errors
                    );
                    let op = sample.result.as_ref().expect("warm op result");
                    assert_eq!(op.replay_match, ReplayMatchStatus::Matched);
                    semantic_digests.insert(commitment_from_op(op));
                    let telem = sample.worker_telemetry.as_ref().expect("warm telemetry");
                    assert_eq!(telem.import_count, 0);
                    assert_eq!(telem.live_allocations_after, 0);
                    assert_eq!(telem.live_bytes_after, 0);
                    let pk = u64::try_from(telem.peak_live_bytes).unwrap_or(u64::MAX);
                    max_warm_peak = Some(max_warm_peak.map_or(pk, |p| p.max(pk)));
                    let lm = u64::try_from(telem.linear_memory_bytes).unwrap_or(u64::MAX);
                    max_linear = Some(max_linear.map_or(lm, |l| l.max(lm)));
                    warm_runs_checked += 1;
                }
            } else {
                // Native-only cold vs warm check when Chrome is unavailable (e.g. Linux CI):
                // execute 2 fresh `execute_request_bytes` calls (cold) and `rk.warm_repeats`
                // tracked `safe_abi_roundtrip` calls (warm), verifying byte equality with
                // `native_resp_bytes` and recording each semantic digest.
                for cold_idx in 0..2 {
                    let cold_bytes = execute_request_bytes(&req_bytes, &AtomicBool::new(false));
                    assert_eq!(
                        cold_bytes, native_resp_bytes,
                        "seed={seed}: native cold replay {cold_idx} diverged from baseline"
                    );
                    let WasmResponse::Ok { result, .. } = serde_json::from_slice(&cold_bytes)
                        .expect("decode native cold WasmResponse")
                    else {
                        panic!("seed={seed}: expected Ok from native cold replay {cold_idx}");
                    };
                    let op: EvaluateReaderOperationResult =
                        serde_json::from_value(result).expect("decode native cold op result");
                    assert_eq!(
                        op.replay_match,
                        ReplayMatchStatus::Matched,
                        "seed={seed}: native cold replay {cold_idx} did not match"
                    );
                    semantic_digests.insert(commitment_from_op(&op));
                    cold_runs_checked += 1;
                }

                let _guard = ABI_TEST_LOCK.lock().expect("abi lock");
                for warm_idx in 0..rk.warm_repeats {
                    let warm_bytes =
                        safe_abi_roundtrip(&req_bytes, false).expect("safe_abi_roundtrip");
                    assert_eq!(ken_wasm_live_allocations(), 0);
                    assert_eq!(ken_wasm_live_bytes(), 0);
                    assert_eq!(
                        warm_bytes, native_resp_bytes,
                        "seed={seed}: native ABI warm replay {warm_idx} diverged from baseline"
                    );
                    let WasmResponse::Ok { result, .. } = serde_json::from_slice(&warm_bytes)
                        .expect("decode native ABI warm WasmResponse")
                    else {
                        panic!("seed={seed}: expected Ok from native ABI warm replay {warm_idx}");
                    };
                    let op: EvaluateReaderOperationResult =
                        serde_json::from_value(result).expect("decode native ABI warm op result");
                    assert_eq!(
                        op.replay_match,
                        ReplayMatchStatus::Matched,
                        "seed={seed}: native ABI warm replay {warm_idx} did not match"
                    );
                    semantic_digests.insert(commitment_from_op(&op));
                    warm_runs_checked += 1;
                }
            }

            assert_eq!(
                semantic_digests.len(),
                1,
                "seed={seed}: cold and warm runs produced divergent semantic digests: {semantic_digests:?}"
            );
            let ceiling = fixture.peak_memory_regression_ceiling_bytes;
            let within_ceiling = max_cold_peak.is_none_or(|p| p <= ceiling)
                && max_warm_peak.is_none_or(|p| p <= ceiling);
            assert!(
                within_ceiling,
                "peak memory regression exceeded ceiling {ceiling}: cold={max_cold_peak:?} warm={max_warm_peak:?}"
            );

            let stress_summary = RankBoundaryStressSummary {
                seed: seed.to_string(),
                shuffle_permutations_checked: rk.shuffle_permutations,
                cold_runs_checked,
                warm_runs_checked,
                distinct_semantic_digests: semantic_digests.len(),
                max_cold_peak_live_bytes: max_cold_peak,
                max_warm_peak_live_bytes: max_warm_peak,
                max_linear_memory_bytes: max_linear,
                peak_memory_within_ceiling: within_ceiling,
            };

            let rank_rt = run_native_browser_native_child_exam(
                "pr06-t12-rank-boundary-canonical",
                &rk.title,
                &rk.static_summary,
                NumericProfile::ExactV1,
                &canonical_built,
                &rk.targets,
            );
            let stress_report = build_replay_parity_report(
                "PR06-T12-rank-boundary-stress",
                &canonical_built.trust_snapshot_digest,
                ExamHostEnvironment {
                    native_build_id: format!("ken-wasm/{}", env!("CARGO_PKG_VERSION")),
                    wasm_build_sha256: wasm_info.map(|w| w.build_sha256.clone()),
                    wasm_abi_version: WASM_ABI_VERSION,
                    wasm_import_count: wasm_info.map(|_| 0),
                    wasm_runner_version: wasm_info.map(|w| w.node_version.clone()),
                    browser_version: browser_version.or(rank_rt.browser_version),
                    wasm_executed: wasm_info.is_some(),
                    browser_executed: ensure_browser_harness().is_some(),
                    peak_memory_regression_ceiling_bytes: ceiling,
                },
                vec![rank_rt.comparison],
                Some(stress_summary),
                Vec::new(),
            )
            .expect("build rank-boundary stress parity report");
            assert!(stress_report.overall_passed);
            if matches!(
                std::env::var("KEN_T12_PRINT_REPORT").as_deref(),
                Ok("1" | "true")
            ) {
                let jcs = encode_parity_report_jcs(&stress_report).expect("stress report jcs");
                println!("T12_STRESS_PARITY_REPORT={}", String::from_utf8_lossy(&jcs));
            }
        }
    }
}
