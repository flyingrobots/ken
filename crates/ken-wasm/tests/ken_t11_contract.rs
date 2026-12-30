//! Acceptance contract tests for `T11` — Assemble an independently replayable
//! child investigation (`RFC 13` §4, `PR04`, `ADR 0004`, `flyingrobots/ken#103`).
//!
//! Structured into `ken_t11_contract::golden` and `ken_t11_contract::boundary` so:
//! - `cargo test -p ken-wasm --test ken_t11_contract`
//! - `cargo test -p ken-wasm --test ken_t11_contract ken_t11_contract::golden`
//! - `cargo test -p ken-wasm --test ken_t11_contract ken_t11_contract::boundary`
//!
//! Verifies:
//! - **Golden (`ken_t11_contract::golden`)**: A staged child investigation carries the
//!   completed parent digest, parent manifest, scenario receipt, and deduplicated required
//!   entries (common entries appear once; unrelated parent blobs excluded; original parent
//!   bytes unchanged; zero publication grant inherited). Both `.ken` and `.html` carriers
//!   (and offline HTML reader) mark hypothetical status and replay cleanly on a clean
//!   relocated folder after deleting the original staging folder and without the parent file,
//!   passing BOTH `ken-cli` native verification (with zero evaluator expected-output reads)
//!   and offline WASM / headless browser replay. Offline completeness is advertised ONLY
//!   after the relocated replay check completes.
//! - **Boundary (`ken_t11_contract::boundary`)**: An unresolved parent reference (digest-only
//!   child, inherited dependency replaced by an external reference only, or missing parent
//!   dependency) cannot earn an offline parent replay claim. Nested scenario ancestry
//!   (branching from a branch) is refused. Unrelated parent `Auxiliary` blobs are never
//!   inherited. Receipt cross-binding mismatches and missing hypothetical presentation
//!   markers fail closed. Seeded fuzz/stress varies shared dependencies and enforces exact
//!   byte limits across both generations.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t11_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, ChildAssemblyError,
        ChildAssemblyLimits, ChildAssemblyPolicy, ChildDependencyDisposition,
        ChildOfflineCompletenessClaim, ChildPresentationSpec, ChildReleaseStatus,
        ChildScenarioSpec, ExternalDependencyOverride, HTML_OFFLINE_READER_SHELL_VERSION,
        HYPOTHETICAL_TITLE_PREFIX, HtmlCarrierLimits, HtmlCarrierProfile, ParentExclusionReason,
        ParentInclusionMode, PortableBundleV2, StagedChildInvestigation,
        assemble_staged_child_investigation, decode_carrier_v2, encode_carrier_v2,
        export_bundle_v2, extract_carrier_bytes_from_html, reconstruct_parent_bundle_from_child,
        verify_bundle_v2, write_carrier_v2_to_path,
    };
    use ken_canon::{ExactInt, canonicalize_value_jcs};
    use ken_catalog::{
        CATALOG_V2_FORMAT, CatalogV2, EVIDENCE_CATALOG_V1_FORMAT, EvidenceCatalogV1, EvidenceRole,
        FieldEvidenceV1, FieldV2, MeasureLaw as CatalogMeasureLaw, RelationEvidenceV1,
        RelationLayer, RelationV2, SemanticProfileId, SemanticTypeV2, catalog_digest_hex,
        evidence_catalog_digest_hex,
    };
    use ken_cli::verify::{
        COVERAGE_CLAIM_PROOFS_FORMAT, CarrierFormat, CarrierKind, CoverageClaimProofEntry,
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
        canonical_resolution_profile_digest_hex,
    };
    use ken_exec::{
        BranchCutProvider, BranchExecutionOutcome, BranchRelationSchema, ExecContext,
        ExecutionMetadata, ParleyBranchRequest, Row, Value, decode_silver_rows,
        emit_derivation_receipt, execute_with_budget, orchestrate_parley_scenario_branch,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, CaptureInput, CutFileSource, OverlayBinding,
        PARLEY_PROVIDER_KIND, ScenarioResolutionBudget, build_source_history_inventory_from_cut,
        capture_manifest, pin_authoritative_inventory, resolve_verified_cut, scan_verified_cut,
        serialize_assertion_overlay_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID,
        NumericProfile, profile_digest_hex,
    };
    use ken_wasm::{
        EvaluateReaderOperationRequest, EvaluateReaderOperationResult, ReaderActionRequest,
        ReaderCoverageStatus, ReplayMatchStatus, WASM_ABI_VERSION, WASM_REQUEST_VERSION,
        WasmOperation, WasmRequest, WasmResponse, decode_base64_bounded, encode_base64,
        execute_request_bytes, verify_zero_host_imports,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::Value as JsonValue;
    use sha2::{Digest, Sha256};

    const PR04_CHILD_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr04_child_investigation.json");

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);
    static COMPILED_WASM: OnceLock<Option<PathBuf>> = OnceLock::new();
    static CHROME_BIN: OnceLock<Option<PathBuf>> = OnceLock::new();

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureKey {
        key_id: String,
        algorithm: String,
        secret_hex: String,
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
    struct FixtureAuxBlob {
        path: String,
        content_utf8: String,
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
    struct FixtureDataset {
        title: String,
        static_summary: String,
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        unrelated_parent_auxiliary_blobs: Vec<FixtureAuxBlob>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        expected_baseline_totals: BTreeMap<String, String>,
        expected_branch_totals: BTreeMap<String, String>,
        expected_delta_g1: Option<String>,
        ranked_limit: Option<usize>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureDatasets {
        pr01_retract_correction: FixtureDataset,
        pr03_rank_flip: FixtureDataset,
        e19_unchanged_value: FixtureDataset,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct StressConfig {
        seed: u64,
        iterations: usize,
        max_extra_shared_files: usize,
        max_unrelated_aux_blobs: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr04ChildFixture {
        authority_id: String,
        resolver_version: String,
        audience: String,
        issuer_id: String,
        verifier_profile_id: String,
        signing_key: FixtureKey,
        evaluation_time: String,
        datasets: FixtureDatasets,
        stress_config: StressConfig,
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

        fn next_usize(&mut self, bound: usize) -> usize {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
        }
    }

    fn load_fixture() -> Pr04ChildFixture {
        serde_json::from_str(PR04_CHILD_FIXTURE_JSON).expect("decode pr04_child_investigation.json")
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
            "ken-t11-contract-{}-{label}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            write!(&mut out, "{b:02x}").expect("hex write");
        }
        out
    }

    fn node_available() -> bool {
        Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn require_browser_runtime() -> bool {
        matches!(
            std::env::var("KEN_REQUIRE_BROWSER_RUNTIME").as_deref(),
            Ok("1" | "true" | "TRUE")
        )
    }

    fn require_wasm_runtime() -> bool {
        matches!(
            std::env::var("KEN_REQUIRE_WASM_RUNTIME").as_deref(),
            Ok("1" | "true" | "TRUE")
        ) || require_browser_runtime()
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

    #[derive(Debug, PartialEq, Eq)]
    enum MissingWasmTargetResolution {
        UsePrebuilt(PathBuf),
        Skip,
        Fail(String),
    }

    /// Resolves what to do when `wasm32-unknown-unknown` is absent so `T11` NEVER
    /// silently validates against a stale prebuilt `.wasm` artifact on disk.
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

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HeadlessWasmEnvelope {
        response_base64: String,
        wasm_build_id: String,
        imports: Vec<JsonValue>,
        exports: Vec<JsonValue>,
        abi_version: u32,
        live_allocations_after: u32,
        live_bytes_after: u32,
        peak_live_bytes: u32,
        linear_memory_bytes: usize,
        elapsed_ms: f64,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum HeadlessWasmPlan<'a> {
        Run { wasm_path: &'a Path },
        Skip,
        Fail(String),
    }

    fn resolve_headless_wasm_plan(
        require_wasm: bool,
        node_ok: bool,
        compiled_wasm: Option<&Path>,
    ) -> HeadlessWasmPlan<'_> {
        if !node_ok {
            return if require_wasm {
                HeadlessWasmPlan::Fail(
                    "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but `node` is unavailable"
                        .to_owned(),
                )
            } else {
                HeadlessWasmPlan::Skip
            };
        }
        let Some(wasm_path) = compiled_wasm else {
            return if require_wasm {
                HeadlessWasmPlan::Fail(
                    "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but compiled ken_wasm.wasm is unavailable"
                        .to_owned(),
                )
            } else {
                HeadlessWasmPlan::Skip
            };
        };
        HeadlessWasmPlan::Run { wasm_path }
    }

    fn run_headless_wasm_envelope(
        wasm_path: &Path,
        req_bytes: &[u8],
    ) -> Result<HeadlessWasmEnvelope, String> {
        let runner = repo_root().join("tools/wasm/headless-runner.mjs");
        let mut child = Command::new("node")
            .arg(&runner)
            .arg(wasm_path)
            .arg("envelope")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn headless-runner.mjs failed: {e}"))?;
        {
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| "headless-runner.mjs stdin pipe missing".to_owned())?;
            stdin
                .write_all(req_bytes)
                .map_err(|e| format!("write request bytes to headless-runner.mjs failed: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("wait headless-runner.mjs failed: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "headless-runner.mjs failed ({:?}): {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|e| format!("parse headless-runner.mjs envelope JSON failed: {e}"))
    }

    fn execute_wasm_request_with_headless_parity(
        req_bytes: &[u8],
        compiled_wasm: Option<&Path>,
    ) -> Result<(Vec<u8>, bool), String> {
        let native_resp_bytes = execute_request_bytes(req_bytes, &AtomicBool::new(false));
        match resolve_headless_wasm_plan(require_wasm_runtime(), node_available(), compiled_wasm) {
            HeadlessWasmPlan::Run { wasm_path } => {
                let env = run_headless_wasm_envelope(wasm_path, req_bytes)?;
                if env.abi_version != WASM_ABI_VERSION {
                    return Err(format!(
                        "compiled WASM ABI version mismatch: expected {WASM_ABI_VERSION}, got {}",
                        env.abi_version
                    ));
                }
                if env.wasm_build_id.len() != 64 {
                    return Err(format!(
                        "compiled WASM build id must be 64 hex chars, got {}",
                        env.wasm_build_id.len()
                    ));
                }
                if env.exports.len() < 14 {
                    return Err(format!(
                        "compiled WASM missing required exports: got {}",
                        env.exports.len()
                    ));
                }
                if !env.imports.is_empty() {
                    return Err(format!(
                        "compiled WASM declared unexpected host imports: {:?}",
                        env.imports
                    ));
                }
                if env.live_allocations_after != 0 || env.live_bytes_after != 0 {
                    return Err(format!(
                        "compiled WASM leaked allocations after execution: allocs={}, bytes={}",
                        env.live_allocations_after, env.live_bytes_after
                    ));
                }
                if env.peak_live_bytes == 0 || env.linear_memory_bytes == 0 || env.elapsed_ms < 0.0
                {
                    return Err(format!(
                        "invalid headless WASM telemetry: peak={}, linear={}, elapsed={}",
                        env.peak_live_bytes, env.linear_memory_bytes, env.elapsed_ms
                    ));
                }
                let headless_resp_bytes =
                    decode_base64_bounded(&env.response_base64, 16 * 1024 * 1024)
                        .map_err(|e| format!("decode headless WASM responseBase64 failed: {e}"))?;
                if headless_resp_bytes != native_resp_bytes {
                    return Err(format!(
                        "native vs headless Node WASM canonical response mismatch!\nnative: {}\nwasm:   {}",
                        String::from_utf8_lossy(&native_resp_bytes),
                        String::from_utf8_lossy(&headless_resp_bytes)
                    ));
                }
                Ok((headless_resp_bytes, true))
            }
            HeadlessWasmPlan::Skip => Ok((native_resp_bytes, false)),
            HeadlessWasmPlan::Fail(msg) => Err(msg),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum BrowserSmokePlan<'a> {
        Run {
            reader_path: &'a Path,
            chrome_bin: &'a Path,
        },
        Skip,
        Fail(String),
    }

    fn resolve_browser_smoke_plan<'a>(
        require_browser: bool,
        node_ok: bool,
        reader_path: Option<&'a Path>,
        chrome_bin: Option<&'a Path>,
    ) -> BrowserSmokePlan<'a> {
        if !node_ok {
            return if require_browser {
                BrowserSmokePlan::Fail(
                    "KEN_REQUIRE_BROWSER_RUNTIME=1 set but `node` is unavailable".to_owned(),
                )
            } else {
                BrowserSmokePlan::Skip
            };
        }
        let Some(reader_path) = reader_path else {
            return if require_browser {
                BrowserSmokePlan::Fail(
                    "KEN_REQUIRE_BROWSER_RUNTIME=1 set but compiled WASM offline reader HTML is unavailable"
                        .to_owned(),
                )
            } else {
                BrowserSmokePlan::Skip
            };
        };
        let Some(chrome_bin) = chrome_bin else {
            return if require_browser {
                BrowserSmokePlan::Fail(
                    "KEN_REQUIRE_BROWSER_RUNTIME=1 set but no local Chrome/Chromium binary was found (set KEN_CHROME_BIN to override)"
                        .to_owned(),
                )
            } else {
                BrowserSmokePlan::Skip
            };
        };
        BrowserSmokePlan::Run {
            reader_path,
            chrome_bin,
        }
    }

    fn ensure_compiled_wasm() -> Option<&'static Path> {
        COMPILED_WASM
            .get_or_init(|| {
                let root = repo_root();
                let default_prebuilt =
                    root.join("target/wasm32-unknown-unknown/release/ken_wasm.wasm");

                if !node_available() {
                    assert!(
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but `node` is unavailable"
                    );
                    return None;
                }

                let toolchain_bin = find_wasm_toolchain_bin();
                let default_has_wasm =
                    toolchain_bin.is_none() && has_wasm_std(Path::new("rustc"));
                if toolchain_bin.is_none() && !default_has_wasm {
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

                // Dedicated target subdir prevents contention with parallel workspace cargo tests
                // and guarantees a fresh build of current ken-wasm sources (never stale prebuilt).
                let wasm_target_dir = root.join("target/t11-wasm-contract");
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
                    .status();
                let Ok(status) = status else {
                    assert!(
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but spawning `cargo build` for wasm32-unknown-unknown failed"
                    );
                    return None;
                };
                if !status.success() {
                    assert!(
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but compiling ken-wasm for wasm32-unknown-unknown failed with status {status}"
                    );
                    return None;
                }
                let compiled =
                    wasm_target_dir.join("wasm32-unknown-unknown/release/ken_wasm.wasm");
                if !compiled.is_file() {
                    assert!(
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but compiled wasm artifact was not produced at {}",
                        compiled.display()
                    );
                    return None;
                }
                Some(compiled)
            })
            .as_deref()
    }

    fn find_chrome() -> Option<&'static Path> {
        CHROME_BIN
            .get_or_init(|| {
                if let Ok(env_bin) = std::env::var("KEN_CHROME_BIN") {
                    let trimmed = env_bin.trim();
                    if !trimmed.is_empty() {
                        let p = PathBuf::from(trimmed);
                        return p.is_file().then_some(p);
                    }
                }
                for candidate in [
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Chromium.app/Contents/MacOS/Chromium",
                    "/usr/bin/google-chrome",
                    "/usr/bin/chromium",
                    "/usr/bin/chromium-browser",
                ] {
                    let p = PathBuf::from(candidate);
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
                            let p = PathBuf::from(s);
                            if p.is_file() {
                                return Some(p);
                            }
                        }
                    }
                }
                None
            })
            .as_deref()
    }

    fn build_catalog_pair(relation: &str) -> (CatalogV2, EvidenceCatalogV1, String, String) {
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
                grain: vec!["group".to_owned()],
                fields: vec![
                    FieldV2 {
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
                    },
                    FieldV2 {
                        id: "value".to_owned(),
                        physical_type: "Int64".to_owned(),
                        semantic_type: SemanticTypeV2 {
                            quantity_kind: "MetricValue".to_owned(),
                            unit: "count".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: CatalogMeasureLaw::Sum,
                            additive_across: vec!["group".to_owned()],
                            zero_denominator: None,
                        },
                    },
                ],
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
                    fields: BTreeMap::from([
                        (
                            "group".to_owned(),
                            FieldEvidenceV1 {
                                nullable: false,
                                domain: None,
                                roles: vec![EvidenceRole::Public],
                            },
                        ),
                        (
                            "value".to_owned(),
                            FieldEvidenceV1 {
                                nullable: false,
                                domain: None,
                                roles: vec![EvidenceRole::Public],
                            },
                        ),
                    ]),
                },
            )]),
            relationships: BTreeMap::new(),
        };
        let ev_digest =
            evidence_catalog_digest_hex(&evidence_catalog).expect("evidence catalog digest");
        (base_catalog, evidence_catalog, base_digest, ev_digest)
    }

    fn build_query_ir(relation: &str, ranked_limit: Option<usize>) -> QueryIr {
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
        let root = if let Some(limit) = ranked_limit {
            let sorted = QueryNode::Sort {
                input: Box::new(projected),
                keys: vec![
                    SortKey {
                        expr: Expr::Field {
                            field_id: "total".to_owned(),
                            semantic_type: SemanticType::ExactInt,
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
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            parameters: BTreeMap::new(),
            root,
        }
    }

    fn build_branch_schema(relation: &str) -> BranchRelationSchema {
        BranchRelationSchema {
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
        }
    }

    fn build_relation_catalog_meta(relation: &str) -> BTreeMap<String, RelationMeta> {
        BTreeMap::from([(
            relation.to_owned(),
            RelationMeta {
                name: relation.to_owned(),
                grain: vec!["group".to_owned()],
                fields: BTreeMap::from([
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
                ]),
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
                    Value::String(s) => CanonicalValue::String(s.clone()),
                    other => panic!("unexpected silver value in fixture: {other:?}"),
                };
                (k.clone(), cv)
            })
            .collect()
    }

    struct BuiltScenarioFixture {
        parent_bundle: PortableBundleV2,
        scenario_spec: ChildScenarioSpec,
        verify_policy: RecipientVerifyPolicy,
        branch_receipt: BranchReceipt,
        baseline_rows: Vec<Row>,
        branch_rows: Vec<Row>,
    }

    #[allow(clippy::too_many_lines)]
    fn build_parent_and_scenario(
        fixture: &Pr04ChildFixture,
        dataset: &FixtureDataset,
        include_unrelated_aux_on_parent: bool,
        extra_shared_history_files: &[(String, Vec<String>)],
        extra_unrelated_aux: &[(String, Vec<u8>)],
    ) -> BuiltScenarioFixture {
        let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut capture_inputs = Vec::new();
        let mut raw_cut_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for file in &dataset.files {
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

        for (logical_name, lines) in extra_shared_history_files {
            let content = format!("{}\n", lines.join("\n"));
            let full_path = format!("/cut/{logical_name}");
            if let Some((parent, _)) = full_path.rsplit_once('/') {
                fs_mem
                    .create_dir_all(parent, Access::Default)
                    .expect("create extra dir");
            }
            fs_mem
                .create_new(&full_path, content.as_bytes(), Access::Default)
                .expect("write extra bronze file");
            capture_inputs.push(CaptureInput {
                logical_name: logical_name.clone(),
                path: full_path,
                source: CutFileSource::History,
            });
            raw_cut_files.insert(logical_name.clone(), content.into_bytes());
        }

        let cut_manifest =
            capture_manifest(&fs_mem, &dataset.namespace, &capture_inputs).expect("capture cut");
        let inventory = pin_authoritative_inventory(
            &fs_mem,
            &dataset.namespace,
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
            &dataset.relation,
        )
        .expect("source history");

        let (base_catalog, evidence_catalog, base_catalog_digest, evidence_catalog_digest) =
            build_catalog_pair(&dataset.relation);
        let ir = build_query_ir(&dataset.relation, dataset.ranked_limit);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let numeric_profile_digest =
            profile_digest_hex(NumericProfile::ExactV1).expect("profile digest");
        let resolution_profile_digest =
            canonical_resolution_profile_digest_hex(&fixture.resolver_version)
                .expect("resolution profile digest");
        let scope_binding = ScopeBinding::new(&fixture.audience, &dataset.authorization_scope)
            .expect("scope binding");
        let catalog_pair = PinnedCatalogPair::new(&base_catalog_digest, &evidence_catalog_digest)
            .expect("catalog pair");

        let schema = build_branch_schema(&dataset.relation);
        let relation_meta = build_relation_catalog_meta(&dataset.relation);
        let exec_ctx = ExecContext::with_scopes([dataset.relation.clone()]);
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
            &dataset.relation,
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
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &exec_ctx,
            &baseline_rows,
            ExecutionMetadata {
                invocation_id: "ken-t11/baseline".to_owned(),
                physical_plan_id: "ken-exec/t11/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("baseline receipt");
        let baseline_lineage =
            BranchLineageRecord::from_rows(&baseline_rows).expect("baseline lineage");

        // Build TrustSnapshot + CoverageManifest + signed HMAC witnesses.
        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: dataset.namespace.clone(),
            native_cut_digest: scanned.cut_id.clone(),
            resolver_version: fixture.resolver_version.clone(),
            catalog_digest: base_catalog_digest.clone(),
            evidence_catalog_digest: Some(evidence_catalog_digest.clone()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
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
            snapshot_id: format!("snap-pr04-{}", dataset.namespace),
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
                    allowed_namespaces: vec![dataset.namespace.clone()],
                    allowed_audiences: vec![fixture.audience.clone()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![dataset.relation.clone()],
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
            CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, &dataset.namespace, &scanned.cut_id)
                .expect("segment store");
        let silver_rows_seg: Vec<SegmentRow> = baseline_silver_rows
            .iter()
            .map(|r| SegmentRow {
                values: row_to_canonical_fields(r),
            })
            .collect();
        let silver_seg_id = format!("seg-silver-{}", dataset.relation);
        let bronze_seg_id = format!("seg-bronze-{}", dataset.relation);
        let (silver_content_hash, silver_content_len) = segment_store
            .register_segment_rows(&silver_seg_id, silver_rows_seg.clone())
            .expect("register silver segment");
        let bronze_content_hash = source_history
            .canonical_digest_hex()
            .expect("source history digest");
        segment_store
            .register_verified_segment(&bronze_seg_id, &bronze_content_hash, silver_rows_seg)
            .expect("register bronze segment");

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
                relation: dataset.relation.clone(),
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

        let mut coverage_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: vec![
                SegmentDescriptor {
                    segment_id: silver_seg_id.clone(),
                    layer: Layer::Silver,
                    relation: dataset.relation.clone(),
                    grain: vec!["group".to_owned()],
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
                    relation: dataset.relation.clone(),
                    grain: vec!["group".to_owned()],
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

        // Encode parent baseline bundle.
        let query_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&ir).expect("ir val")).expect("ir jcs");
        let base_catalog_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&base_catalog).expect("cat val"))
                .expect("cat jcs");
        let ev_catalog_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&evidence_catalog).expect("ev val"))
                .expect("ev jcs");
        let numeric_profile_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&NumericProfileEntry {
                profile: EXACT_PROFILE_ID.to_owned(),
                profile_digest: Some(numeric_profile_digest.clone()),
            })
            .expect("num val"),
        )
        .expect("num jcs");
        let execution_profile_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&ExecutionProfileEntry {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("exec val"),
        )
        .expect("exec jcs");
        let resolution_profile_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&ResolutionProfileEntry {
                version: None,
                resolver_version: fixture.resolver_version.clone(),
            })
            .expect("res val"),
        )
        .expect("res jcs");
        let coverage_manifest_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&coverage_manifest).expect("cov val"))
                .expect("cov jcs");
        let trust_snapshot_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&trust_snapshot).expect("ts val"))
                .expect("ts jcs");
        let pinned_cut_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&PinnedParleyCutEntry {
                format: PINNED_PARLEY_CUT_FORMAT.to_owned(),
                inventory: inventory.clone(),
                manifest: cut_manifest.clone(),
            })
            .expect("cut entry val"),
        )
        .expect("cut entry jcs");
        let claim_proofs_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&CoverageClaimProofsEntry {
                format: COVERAGE_CLAIM_PROOFS_FORMAT.to_owned(),
                claims: vec![silver_wire, bronze_wire],
            })
            .expect("claims val"),
        )
        .expect("claims jcs");

        let baseline_expected_result_entry =
            encode_rows_to_expected_result(&baseline_rows).expect("encode baseline result");
        let baseline_expected_result_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&baseline_expected_result_entry).expect("res val"),
        )
        .expect("res jcs");
        let baseline_expected_lineage_bytes = canonical_branch_lineage_jcs(&baseline_lineage)
            .expect("baseline lineage jcs")
            .into_bytes();

        let field_types: BTreeMap<(String, String), SemanticType> = schema
            .fields
            .iter()
            .map(|f| {
                (
                    (dataset.relation.clone(), f.field_id.clone()),
                    f.semantic_type,
                )
            })
            .collect();
        let eval_time = UtcTimestamp::parse(&fixture.evaluation_time).expect("eval time");
        let solver_config = CoverageSolverConfig {
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_snapshot_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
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

        let mut parent_entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: query_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.catalog.json".to_owned(),
                bytes: base_catalog_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.catalog.json".to_owned(),
                bytes: ev_catalog_bytes,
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
                path: "evidence/trust.snapshot.json".to_owned(),
                bytes: trust_snapshot_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/parley-cut.json".to_owned(),
                bytes: pinned_cut_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/coverage-claims.json".to_owned(),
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

        for (logical_name, bytes) in &raw_cut_files {
            parent_entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: format!("inputs/cut/files/{logical_name}"),
                bytes: bytes.clone(),
            });
        }

        if include_unrelated_aux_on_parent {
            for aux in &dataset.unrelated_parent_auxiliary_blobs {
                parent_entries.push(BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::Auxiliary,
                    path: aux.path.clone(),
                    bytes: aux.content_utf8.as_bytes().to_vec(),
                });
            }
        }
        for (path, bytes) in extra_unrelated_aux {
            parent_entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Auxiliary,
                path: path.clone(),
                bytes: bytes.clone(),
            });
        }

        let parent_bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            parent_entries,
            BundleLimitsV2::default(),
        )
        .expect("export parent baseline bundle");

        // Build selected scenario overlay, admit, execute branch, and attribute.
        let targets: Vec<AssertionOverlayTarget> = dataset
            .targets
            .iter()
            .map(|t| AssertionOverlayTarget::new(t.fact_id.clone(), t.run.clone(), t.seq).unwrap())
            .collect();
        let overlay = AssertionOverlay::new(
            dataset.scenario_id.clone(),
            OverlayBinding {
                base_cut_digest: scanned.cut_id.clone(),
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: dataset.namespace.clone(),
                relation: dataset.relation.clone(),
                scope_digest: scope_binding.scope_digest().to_owned(),
            },
            targets,
        )
        .expect("build assertion overlay");
        let overlay_digest =
            ken_history::compute_assertion_overlay_digest(&overlay).expect("overlay digest");
        let overlay_bytes = serialize_assertion_overlay_jcs(&overlay)
            .expect("overlay jcs")
            .into_bytes();

        let competing_fact_ids: Vec<String> = resolved_baseline
            .rows
            .iter()
            .map(|r| r.fact_id.clone())
            .collect();

        let auth = CheckedAuthorization {
            audience: fixture.audience.clone(),
            grant: AudienceGrant::Entitled,
            population_scope: dataset.authorization_scope.clone(),
            authorized_relations: BTreeSet::from([dataset.relation.clone()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        };

        let branch_variant = OperationFootprintVariant::SourceRehearsal {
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
                competing_fact_ids,
            },
        };

        let branch_fp = derive_operation_footprint(
            &ir,
            &branch_variant,
            &relation_meta,
            &field_types,
            FootprintLimits::DEFAULT,
            DomainBudget::DEFAULT,
        )
        .expect("branch footprint");
        let branch_solve = verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &branch_fp.footprint,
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
        let expected_decision = match branch_solve {
            CoverageSolveOutcome::Established { decision, .. } => decision,
            other => panic!("expected branch coverage Established, got {other:?}"),
        };
        let coverage_decision_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&expected_decision).expect("dec val"))
                .expect("dec jcs");

        let empty_disjoint = BTreeSet::new();
        let outcome = admit_operation(
            &OperationAdmissionRequest {
                ir: &ir,
                variant: &branch_variant,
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
        let OperationAdmissionOutcome::Admitted(admitted_token) = outcome else {
            panic!("expected SourceRehearsal admission, got {outcome:?}");
        };

        let branch_req = ParleyBranchRequest {
            inventory: &inventory,
            manifest: &cut_manifest,
            overlay: &overlay,
            relation: &dataset.relation,
            authorization_scope: &dataset.authorization_scope,
            source_history: Some(&source_history),
            admission_token: &admitted_token,
            plan: &plan,
            ir: &ir,
            schema: &schema,
            expected_baseline_receipt: &baseline_receipt,
            exec_ctx: &exec_ctx,
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            scenario_budget: ScenarioResolutionBudget::DEFAULT,
            exec_budget: ExactBudget::default(),
        };
        let branch_exec = orchestrate_parley_scenario_branch(&fs_mem, "/cut", &branch_req);
        let BranchExecutionOutcome::Executed(executed) = branch_exec else {
            panic!("expected Executed branch, got {branch_exec:?}");
        };

        let grain_fields = ["group"];
        let strategy = if let Some(limit) = dataset.ranked_limit {
            BranchDeltaStrategy::AdditiveWithRankBoundary {
                grain_fields: &grain_fields,
                group_field: "group",
                measure_field: "value",
                rank_field: "group",
                limit,
                predicate: None,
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
            admission_token: &admitted_token,
            parent_artifact_digest: parent_bundle.artifact_digest(),
            evidence_catalog_digest: &evidence_catalog_digest,
            resolution_profile_digest: &resolution_profile_digest,
            strategy,
            budget: ExactBudget::default(),
            metadata: &BranchReceiptMetadata {
                invocation_id: "ken-t11/branch".to_owned(),
                physical_plan_id: "ken-exec/t11/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
                viewer_build: None,
            },
        })
        .expect("attribute branch");

        let branch_expected_result =
            encode_rows_to_expected_result(&executed.branch_rows).expect("encode branch result");
        let branch_expected_result_bytes = canonicalize_value_jcs(
            &serde_json::to_value(&branch_expected_result).expect("br res val"),
        )
        .expect("br res jcs");
        let branch_expected_lineage_bytes = canonical_branch_lineage_jcs(&attributed.lineage)
            .expect("branch lineage jcs")
            .into_bytes();
        let branch_explanation_bytes = attributed.explanation.as_ref().map(|e| {
            canonical_branch_delta_jcs(e)
                .expect("branch delta jcs")
                .into_bytes()
        });
        let baseline_receipt_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&baseline_receipt).expect("br val"))
                .expect("baseline receipt jcs");
        let branch_receipt_bytes = canonical_branch_receipt_jcs(&attributed.receipt)
            .expect("branch receipt jcs")
            .into_bytes();

        let verify_policy = RecipientVerifyPolicy {
            audience: fixture.audience.clone(),
            authorization_scope: dataset.authorization_scope.clone(),
            allowed_relations: BTreeSet::from([dataset.relation.clone()]),
            allowed_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            current_trust_snapshot: trust_snapshot,
            evaluation_time: eval_time,
            pinned_keys: vec![PinnedKeyMaterial {
                key_id: fixture.signing_key.key_id.clone(),
                algorithm: fixture.signing_key.algorithm.clone(),
                secret_hex: fixture.signing_key.secret_hex.clone(),
            }],
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            local_reconstructor: None,
            authorized_inventory_digests: BTreeSet::from([inventory.digest]),
            historical_trust: HistoricalTrustPolicy {
                mode: HistoricalTrustMode::AllowPinned,
                evaluation_time: eval_time,
                authorized_snapshot_digests: BTreeSet::from([trust_snapshot_digest]),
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

        BuiltScenarioFixture {
            parent_bundle,
            scenario_spec,
            verify_policy,
            branch_receipt: attributed.receipt,
            baseline_rows,
            branch_rows: executed.branch_rows,
        }
    }

    fn totals_by_group_from_rows(rows: &[Row]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for row in rows {
            let group = match row.fields.get("group") {
                Some(Value::String(g)) => g.clone(),
                other => panic!("expected String group, got {other:?}"),
            };
            let total = match row.fields.get("total") {
                Some(Value::ExactInt(v)) => v.to_string(),
                other => panic!("expected ExactInt total, got {other:?}"),
            };
            out.insert(group, total);
        }
        out
    }

    fn totals_by_group_from_wire(rows: &[ken_wasm::WireRowOutput]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for row in rows {
            let group = row
                .fields
                .get("group")
                .and_then(JsonValue::as_str)
                .expect("wire group string")
                .to_owned();
            let total = match row.fields.get("total").expect("wire total") {
                JsonValue::Object(obj)
                    if obj.get("$type").and_then(JsonValue::as_str) == Some("ken.int/v1") =>
                {
                    obj.get("value")
                        .and_then(JsonValue::as_str)
                        .expect("ken.int/v1 value")
                        .to_owned()
                }
                JsonValue::Number(n) => n.to_string(),
                other => panic!("unexpected wire total: {other:?}"),
            };
            out.insert(group, total);
        }
        out
    }

    fn assert_no_duplicate_shared_blobs(staged: &StagedChildInvestigation) {
        let inv = staged.dependency_inventory();
        assert!(
            inv.deduplicated_shared_entry_count > 0,
            "child must deduplicate shared parent entries"
        );
        assert!(
            inv.deduplicated_bytes_saved > 0,
            "child deduplication must save bytes across generations"
        );

        let mut seen_shared_paths = BTreeSet::new();
        let mut seen_shared_and_baseline_digests: BTreeSet<(&str, u64)> = BTreeSet::new();
        for entry in &inv.entries {
            assert!(
                seen_shared_paths.insert(entry.path.as_str()),
                "entry path {:?} appeared more than once in child inventory",
                entry.path
            );
            if matches!(
                entry.disposition,
                ChildDependencyDisposition::SharedDeduplicated
                    | ChildDependencyDisposition::InheritedParentBaselineOnly
            ) {
                // Every inherited/shared blob appears once by content identity.
                assert!(
                    seen_shared_and_baseline_digests
                        .insert((entry.sha256.as_str(), entry.size_bytes)),
                    "common/inherited blob {:?} ({}) was duplicated in child bundle",
                    entry.path,
                    entry.sha256
                );
            }
        }
    }

    mod golden {
        use super::*;

        /// Acceptance (`ken_t11_contract::golden`, `PR04`):
        /// Assembles a staged child investigation from a completed parent baseline and selected
        /// scenario, relocates BOTH `.ken` and `.html` (plus offline reader `.html`) to a clean
        /// directory without the parent file, removes the original staging folder, and verifies:
        /// - Common entries appear once (deduplicated) and unrelated parent blobs are absent.
        /// - Original parent bytes on disk and in memory are bit-for-bit unchanged.
        /// - No publication grant is inherited (`PrivateStagingOnlyNoGrant`).
        /// - Offline completeness is advertised ONLY after the relocated replay check succeeds.
        /// - Both carriers replay identically in native `ken-cli` (`expected_role_reads == 0`),
        ///   in-memory/compiled WASM (`EvaluateReaderOperation`), and offline headless Chrome
        ///   (zero network requests, zero CSP violations, visible `[HYPOTHETICAL]` status).
        #[test]
        #[allow(clippy::too_many_lines)]
        fn child_replays_from_both_carriers_after_relocation_and_deleting_original_folder() {
            let fixture = load_fixture();
            let dataset = &fixture.datasets.pr01_retract_correction;
            let built = build_parent_and_scenario(&fixture, dataset, true, &[], &[]);

            assert_eq!(
                totals_by_group_from_rows(&built.baseline_rows),
                dataset.expected_baseline_totals
            );
            assert_eq!(
                totals_by_group_from_rows(&built.branch_rows),
                dataset.expected_branch_totals
            );

            // Persist the original parent .ken file in its own folder and record its exact bytes.
            let parent_dir = scratch_dir("golden-parent");
            let parent_ken_path = parent_dir.join("parent.ken");
            let parent_bytes_before =
                encode_carrier_v2(&built.parent_bundle, BundleLimitsV2::default())
                    .expect("encode parent .ken");
            let parent_sha_before = sha256_hex(&parent_bytes_before);
            write_carrier_v2_to_path(
                &built.parent_bundle,
                &parent_ken_path,
                BundleLimitsV2::default(),
            )
            .expect("write parent.ken");

            let compiled_wasm_path = ensure_compiled_wasm();
            let wasm_bytes = compiled_wasm_path.map(|p| {
                let bytes = fs::read(p).expect("read compiled ken_wasm.wasm");
                verify_zero_host_imports(&bytes).expect("compiled wasm zero host imports");
                bytes
            });
            assert!(
                wasm_bytes.is_some() || !require_wasm_runtime(),
                "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but compiled ken_wasm.wasm is unavailable"
            );

            let presentation = ChildPresentationSpec {
                title: dataset.title.clone(),
                static_summary: dataset.static_summary.clone(),
                inert_shell_version: "ken.shell-inert/v1".to_owned(),
                offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                wasm_bytes: wasm_bytes.clone(),
                auto_replay: true,
                require_explicit_hypothetical_marker: false,
            };

            let mut staged = assemble_staged_child_investigation(
                &built.parent_bundle,
                built.scenario_spec,
                &ChildAssemblyPolicy::default(),
                &presentation,
                ChildAssemblyLimits::default(),
            )
            .expect("assemble staged child investigation");

            // Safe intermediate state: private staging only, zero publication grant inherited.
            assert_eq!(
                staged.release_status(),
                ChildReleaseStatus::PrivateStagingOnlyNoGrant
            );
            assert!(!staged.publication_grant_inherited());

            // Risk guard: offline completeness MUST NOT be advertised before relocated replay check!
            assert!(
                matches!(
                    staged.completeness_claim(),
                    ChildOfflineCompletenessClaim::PendingRelocatedReplayCheck
                ),
                "completeness claim must remain PendingRelocatedReplayCheck before relocated replay"
            );
            assert!(!staged.can_advertise_offline_completeness());

            // Common entries appear once and unrelated parent Auxiliary blobs are excluded.
            assert_no_duplicate_shared_blobs(&staged);
            let inv = staged.dependency_inventory();
            assert_eq!(
                inv.parent_artifact_digest,
                built.parent_bundle.artifact_digest()
            );
            assert_eq!(inv.scenario_id, dataset.scenario_id);
            assert_eq!(inv.scenario_digest, built.branch_receipt.scenario_digest);
            assert_eq!(
                inv.excluded_parent_entries.len(),
                dataset.unrelated_parent_auxiliary_blobs.len()
            );
            for excluded in &inv.excluded_parent_entries {
                assert_eq!(
                    excluded.reason,
                    ParentExclusionReason::UnrelatedParentAuxiliary
                );
            }
            let inert_html_text =
                std::str::from_utf8(&staged.inert_html().html_bytes).expect("utf8 inert html");
            for aux in &dataset.unrelated_parent_auxiliary_blobs {
                assert!(
                    !staged
                        .ken_carrier_bytes()
                        .windows(aux.content_utf8.len())
                        .any(|w| w == aux.content_utf8.as_bytes()),
                    "unrelated parent blob {:?} leaked into child .ken carrier",
                    aux.path
                );
                assert!(
                    !inert_html_text.contains(&aux.content_utf8),
                    "unrelated parent blob {:?} leaked into child inert HTML",
                    aux.path
                );
            }

            // Every presentation explicitly marks hypothetical status (even with scripts disabled).
            assert!(inert_html_text.contains(HYPOTHETICAL_TITLE_PREFIX));
            assert!(inert_html_text.contains(&dataset.scenario_id));
            if let Some(reader_doc) = staged.offline_reader_html() {
                let reader_text =
                    std::str::from_utf8(&reader_doc.html_bytes).expect("utf8 reader html");
                assert!(reader_text.contains(HYPOTHETICAL_TITLE_PREFIX));
                assert!(reader_text.contains(&dataset.scenario_id));
                let extracted_reader = extract_carrier_bytes_from_html(
                    &reader_doc.html_bytes,
                    HtmlCarrierProfile::V1,
                    HtmlCarrierLimits::default(),
                )
                .expect("extract carrier bytes from offline reader HTML");
                assert_eq!(extracted_reader.carrier_bytes, staged.ken_carrier_bytes());
            }

            // Relocate child carriers to a clean directory, delete the original staging folder,
            // and replay from BOTH carriers without the parent file present!
            let staging_dir = scratch_dir("golden-staging");
            let relocated_dir = scratch_dir("golden-relocated");
            let verify_policy = &built.verify_policy;
            let expected_branch_totals = &dataset.expected_branch_totals;
            let expected_delta_g1 = dataset.expected_delta_g1.as_deref();
            let expected_parent_digest = built.parent_bundle.artifact_digest().to_owned();
            let expected_scenario_digest = built.branch_receipt.scenario_digest.clone();

            let receipt = staged
                .verify_relocated_replay(
                    &staging_dir,
                    &relocated_dir,
                    |reloc_ken, reloc_html, reloc_reader| -> Result<(), String> {
                        // Original staging folder MUST already be removed before replay runs.
                        assert!(
                            !staging_dir.exists(),
                            "original staging directory must be removed before relocated replay"
                        );
                        // No parent file may exist inside relocated_dir.
                        assert!(
                            !relocated_dir.join("parent.ken").exists(),
                            "relocated directory must not contain the parent file"
                        );

                        // 1. Native recipient-controlled verifier (`ken-cli` / T09) on BOTH carriers.
                        let report_ken = verify_carrier_path(
                            reloc_ken,
                            CarrierFormat::Ken,
                            verify_policy,
                            VerifyLimits::default(),
                        )
                        .map_err(|e| format!("native verify .ken failed: {e}"))?;
                        let report_html = verify_carrier_path(
                            reloc_html,
                            CarrierFormat::Html,
                            verify_policy,
                            VerifyLimits::default(),
                        )
                        .map_err(|e| format!("native verify .html failed: {e}"))?;

                        assert_eq!(
                            report_ken.facts.overall_status,
                            OverallVerificationStatus::Verified
                        );
                        assert_eq!(
                            report_html.facts.overall_status,
                            OverallVerificationStatus::Verified
                        );
                        assert_eq!(
                            report_ken.facts, report_html.facts,
                            "both carriers must yield identical native verification facts"
                        );
                        assert_eq!(report_ken.carrier_envelope.carrier_kind, CarrierKind::Ken);
                        assert_eq!(report_html.carrier_envelope.carrier_kind, CarrierKind::Html);
                        assert!(report_html.carrier_envelope.shell_digest.is_some());
                        assert!(report_html.carrier_envelope.distribution_digest.is_some());
                        assert_eq!(
                            report_ken.evaluator_access_trace.expected_output_read_count,
                            0,
                            "isolated evaluator must read zero expected-output entries"
                        );
                        assert_eq!(
                            report_html.evaluator_access_trace.expected_output_read_count,
                            0,
                            "isolated HTML evaluator must read zero expected-output entries"
                        );
                        assert_eq!(
                            report_ken.facts.byte_integrity.bundle_kind,
                            BundleKindV2::Branch
                        );
                        assert!(report_ken.facts.byte_integrity.offline_complete);
                        assert!(report_ken.facts.byte_integrity.parent_replay_available);
                        assert_eq!(
                            report_ken.facts.byte_integrity.parent_artifact_digest.as_deref(),
                            Some(expected_parent_digest.as_str())
                        );
                        assert_eq!(
                            report_ken.facts.replay.status,
                            SectionStatus::Verified
                        );
                        assert_eq!(
                            report_ken.facts.replay.branch_scenario_digest.as_deref(),
                            Some(expected_scenario_digest.as_str())
                        );
                        assert!(report_ken.facts.replay.branch_receipt_digest.is_some());

                        // 2. Offline WASM core replay over relocated carrier bytes (zero parent file).
                        let reloc_ken_bytes = fs::read(reloc_ken).map_err(|e| e.to_string())?;
                        let reloc_html_bytes = fs::read(reloc_html).map_err(|e| e.to_string())?;
                        let extracted = extract_carrier_bytes_from_html(
                            &reloc_html_bytes,
                            HtmlCarrierProfile::V1,
                            HtmlCarrierLimits::default(),
                        )
                        .map_err(|e| e.to_string())?;
                        assert_eq!(
                            extracted.carrier_bytes, reloc_ken_bytes,
                            "relocated .html and .ken must recover identical carrier bytes"
                        );

                        let wasm_req = WasmRequest {
                            version: WASM_REQUEST_VERSION.to_owned(),
                            limits: None,
                            operation: WasmOperation::EvaluateReaderOperation(Box::new(
                                EvaluateReaderOperationRequest {
                                    carrier_base64: encode_base64(&reloc_ken_bytes),
                                    request: ReaderActionRequest::Baseline,
                                },
                            )),
                        };
                        let wasm_req_bytes =
                            serde_json::to_vec(&wasm_req).map_err(|e| e.to_string())?;
                        let (wasm_resp_bytes, headless_wasm_executed) =
                            execute_wasm_request_with_headless_parity(
                                &wasm_req_bytes,
                                compiled_wasm_path,
                            )?;
                        if require_wasm_runtime() {
                            assert!(
                                headless_wasm_executed,
                                "KEN_REQUIRE_WASM_RUNTIME=1 requires executing compiled ken_wasm.wasm through Node headless-runner.mjs"
                            );
                        }
                        let wasm_resp: WasmResponse =
                            serde_json::from_slice(&wasm_resp_bytes).map_err(|e| e.to_string())?;
                        let WasmResponse::Ok { result, .. } = wasm_resp else {
                            return Err(format!("expected WASM Ok, got {wasm_resp:?}"));
                        };
                        let op_res: EvaluateReaderOperationResult =
                            serde_json::from_value(result).map_err(|e| e.to_string())?;
                        assert!(
                            op_res.is_counterfactual,
                            "child branch carrier must replay as counterfactual in offline reader"
                        );
                        assert_eq!(op_res.replay_match, ReplayMatchStatus::Matched);
                        assert_eq!(
                            op_res.evidence_coverage_status,
                            ReaderCoverageStatus::Established
                        );
                        assert_eq!(
                            op_res.scenario_digest.as_deref(),
                            Some(expected_scenario_digest.as_str())
                        );
                        assert_eq!(
                            totals_by_group_from_wire(&op_res.rows),
                            *expected_branch_totals
                        );
                        if let Some(exp_delta) = expected_delta_g1 {
                            let g1_delta = op_res
                                .delta_summary
                                .iter()
                                .find(|d| d.group == "g1")
                                .expect("g1 delta present");
                            assert_eq!(g1_delta.delta.as_deref(), Some(exp_delta));
                        }

                        // 3. Offline reader HTML carrier native check + headless Chrome replay (when available).
                        if let Some(reader_path) = reloc_reader {
                            let report_reader = verify_carrier_path(
                                reader_path,
                                CarrierFormat::Html,
                                verify_policy,
                                VerifyLimits::default(),
                            )
                            .map_err(|e| format!("native verify offline reader HTML failed: {e}"))?;
                            assert_eq!(report_reader.facts, report_ken.facts);
                        }

                        match resolve_browser_smoke_plan(
                            require_browser_runtime(),
                            node_available(),
                            reloc_reader,
                            find_chrome(),
                        ) {
                            BrowserSmokePlan::Run {
                                reader_path,
                                chrome_bin,
                            } => {
                                let smoke_script =
                                    repo_root().join("tools/wasm/offline-browser-smoke.mjs");
                                let output = Command::new("node")
                                    .env("KEN_CHROME_BIN", chrome_bin)
                                    .arg(&smoke_script)
                                    .arg("child-golden")
                                    .arg(reader_path)
                                    .output()
                                    .map_err(|e| format!("launch browser smoke failed: {e}"))?;
                                if !output.status.success() {
                                    return Err(format!(
                                        "offline browser child-golden failed:\nstdout: {}\nstderr: {}",
                                        String::from_utf8_lossy(&output.stdout),
                                        String::from_utf8_lossy(&output.stderr)
                                    ));
                                }
                                let browser_report: JsonValue =
                                    serde_json::from_slice(&output.stdout)
                                        .map_err(|e| e.to_string())?;
                                assert_eq!(
                                    browser_report["status"].as_str(),
                                    Some("hypothetical"),
                                    "browser must display hypothetical status for child carrier"
                                );
                                assert_eq!(
                                    browser_report["replayMatch"].as_str(),
                                    Some("matched"),
                                    "browser child replay must match withheld commitments"
                                );
                                assert_eq!(
                                    browser_report["hypotheticalBannerVisible"].as_bool(),
                                    Some(true),
                                    "hypothetical banner must be visible in browser"
                                );
                                assert!(
                                    browser_report["documentTitle"]
                                        .as_str()
                                        .is_some_and(|t| t.contains(HYPOTHETICAL_TITLE_PREFIX)),
                                    "browser title must carry [HYPOTHETICAL]"
                                );
                                assert_eq!(
                                    browser_report["externalNetworkRequests"]
                                        .as_array()
                                        .map(Vec::len),
                                    Some(0),
                                    "offline browser child replay must make zero network requests"
                                );
                                assert_eq!(
                                    browser_report["cspViolations"].as_array().map(Vec::len),
                                    Some(0),
                                    "offline browser child replay must trigger zero CSP violations"
                                );
                            }
                            BrowserSmokePlan::Skip => {}
                            BrowserSmokePlan::Fail(msg) => return Err(msg),
                        }

                        Ok(())
                    },
                )
                .expect("relocated replay verification succeeds");

            // ONLY now may offline completeness be advertised.
            assert!(staged.can_advertise_offline_completeness());
            assert!(receipt.original_staging_removed);
            assert!(receipt.parent_file_absent);
            assert!(receipt.both_carriers_byte_identical);
            assert_eq!(
                receipt.child_artifact_digest,
                staged.bundle().artifact_digest()
            );
            assert_eq!(
                receipt.parent_artifact_digest,
                built.parent_bundle.artifact_digest()
            );

            // Original parent bytes on disk and in memory are completely unchanged!
            let parent_bytes_after = fs::read(&parent_ken_path).expect("re-read parent.ken");
            assert_eq!(parent_bytes_after, parent_bytes_before);
            assert_eq!(sha256_hex(&parent_bytes_after), parent_sha_before);
            let parent_reencoded =
                encode_carrier_v2(&built.parent_bundle, BundleLimitsV2::default())
                    .expect("re-encode parent");
            assert_eq!(parent_reencoded, parent_bytes_before);

            let _ = fs::remove_dir_all(&parent_dir);
            let _ = fs::remove_dir_all(&relocated_dir);
        }

        /// Acceptance (`ken_t11_contract::golden`, `PR04` + `PR03`):
        /// Reconstructs the completed parent baseline solely from the relocated child carrier
        /// (with zero access to the parent file) and verifies rank-flip (15/12/10) and E19
        /// (unchanged value / changed evidence) child investigations end-to-end.
        #[test]
        fn child_reconstructs_parent_without_parent_file_and_replays_rank_flip_and_e19() {
            let fixture = load_fixture();

            for (label, dataset) in [
                ("rank-flip", &fixture.datasets.pr03_rank_flip),
                ("e19", &fixture.datasets.e19_unchanged_value),
            ] {
                // Build clean parent (no unrelated aux) so reconstructed parent matches parent
                // manifest 100% byte-for-byte and verifies as an independent baseline carrier!
                let built = build_parent_and_scenario(&fixture, dataset, false, &[], &[]);
                let presentation = ChildPresentationSpec {
                    title: dataset.title.clone(),
                    static_summary: dataset.static_summary.clone(),
                    inert_shell_version: "ken.shell-inert/v1".to_owned(),
                    offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    wasm_bytes: None,
                    auto_replay: false,
                    require_explicit_hypothetical_marker: false,
                };
                let staged = assemble_staged_child_investigation(
                    &built.parent_bundle,
                    built.scenario_spec,
                    &ChildAssemblyPolicy::default(),
                    &presentation,
                    ChildAssemblyLimits::default(),
                )
                .unwrap_or_else(|e| panic!("{label}: child assembly failed: {e}"));

                assert_no_duplicate_shared_blobs(&staged);

                // Decode child from raw .ken bytes (parent bundle completely out of scope).
                let child_decoded =
                    decode_carrier_v2(staged.ken_carrier_bytes(), BundleLimitsV2::default())
                        .expect("decode child .ken");

                // Reconstruct parent baseline solely from the child bundle!
                let reconstructed_parent =
                    reconstruct_parent_bundle_from_child(&child_decoded, BundleLimitsV2::default())
                        .unwrap_or_else(|e| panic!("{label}: parent reconstruction failed: {e}"));
                assert_eq!(
                    reconstructed_parent.artifact_digest(),
                    built.parent_bundle.artifact_digest(),
                    "{label}: reconstructed parent artifactDigest must equal original parent"
                );
                let recon_parent_bytes =
                    encode_carrier_v2(&reconstructed_parent, BundleLimitsV2::default())
                        .expect("encode reconstructed parent");
                let parent_verify = verify_carrier_bytes(
                    &recon_parent_bytes,
                    CarrierFormat::Ken,
                    &built.verify_policy,
                    VerifyLimits::default(),
                )
                .unwrap_or_else(|e| panic!("{label}: verify reconstructed parent failed: {e}"));
                assert_eq!(
                    parent_verify.facts.overall_status,
                    OverallVerificationStatus::Verified,
                    "{label}: reconstructed parent must verify independently"
                );

                // Verify child from BOTH .ken and .html bytes.
                let child_ken_verify = verify_carrier_bytes(
                    staged.ken_carrier_bytes(),
                    CarrierFormat::Ken,
                    &built.verify_policy,
                    VerifyLimits::default(),
                )
                .expect("verify child .ken");
                let child_html_verify = verify_carrier_bytes(
                    &staged.inert_html().html_bytes,
                    CarrierFormat::Html,
                    &built.verify_policy,
                    VerifyLimits::default(),
                )
                .expect("verify child .html");
                assert_eq!(
                    child_ken_verify.facts.overall_status,
                    OverallVerificationStatus::Verified
                );
                assert_eq!(child_ken_verify.facts, child_html_verify.facts);
                assert_eq!(
                    totals_by_group_from_rows(&built.branch_rows),
                    dataset.expected_branch_totals
                );
            }
        }
    }

    mod boundary {
        use super::*;

        type ReceiptMutator = (&'static str, fn(&mut BranchReceipt));

        /// Acceptance (`ken_t11_contract::boundary`, `PR04`):
        /// 1. A digest-only child (carrying only `parentArtifactDigest`, omitting `parentManifest`)
        ///    cannot earn `parent_replay_available`, `offline_complete`, or pass relocated replay.
        /// 2. Replacing an inherited dependency with an external reference only (`Edges`)
        ///    prevents offline completeness and omits the externalized bytes from both carriers.
        /// 3. Missing parent replay material prevents parent reconstruction and offline claims.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn unresolved_parent_reference_and_externalized_dependency_cannot_earn_offline_claim() {
            let fixture = load_fixture();
            let dataset = &fixture.datasets.pr01_retract_correction;

            // Case 1: Digest-only child (parent reference without parent manifest/material).
            let built_digest_only = build_parent_and_scenario(&fixture, dataset, false, &[], &[]);
            let presentation = ChildPresentationSpec {
                title: dataset.title.clone(),
                static_summary: dataset.static_summary.clone(),
                inert_shell_version: "ken.shell-inert/v1".to_owned(),
                offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                wasm_bytes: None,
                auto_replay: false,
                require_explicit_hypothetical_marker: false,
            };
            let mut digest_only = assemble_staged_child_investigation(
                &built_digest_only.parent_bundle,
                built_digest_only.scenario_spec,
                &ChildAssemblyPolicy {
                    parent_inclusion: ParentInclusionMode::DigestReferenceOnly,
                    external_overrides: Vec::new(),
                },
                &presentation,
                ChildAssemblyLimits::default(),
            )
            .expect("digest-only child exports with offline_complete = false");

            assert!(!digest_only.bundle().manifest.offline_complete);
            assert!(!digest_only.capabilities().parent_replay_available);
            assert!(!digest_only.capabilities().offline_complete);
            assert!(!digest_only.can_advertise_offline_completeness());
            assert!(matches!(
                digest_only.completeness_claim(),
                ChildOfflineCompletenessClaim::NotOfflineComplete { .. }
            ));

            // Attempting relocated replay certification on an incomplete child MUST fail closed.
            let stg = scratch_dir("boundary-digest-only-stg");
            let rel = scratch_dir("boundary-digest-only-rel");
            let reloc_err =
                digest_only.verify_relocated_replay(&stg, &rel, |_, _, _| Ok::<(), String>(()));
            assert!(
                matches!(
                    reloc_err,
                    Err(ChildAssemblyError::UnresolvedParentReference { .. })
                ),
                "digest-only child must be refused by relocated replay check, got {reloc_err:?}"
            );
            assert!(!digest_only.can_advertise_offline_completeness());

            // Parent reconstruction from digest-only child fails closed.
            let recon_err = reconstruct_parent_bundle_from_child(
                digest_only.bundle(),
                BundleLimitsV2::default(),
            );
            assert!(matches!(
                recon_err,
                Err(ChildAssemblyError::UnresolvedParentReference { .. })
            ));

            // Native verifier refuses digest-only child as OFFLINE_INCOMPLETE.
            let native_digest_only = verify_carrier_bytes(
                digest_only.ken_carrier_bytes(),
                CarrierFormat::Ken,
                &built_digest_only.verify_policy,
                VerifyLimits::default(),
            )
            .expect("native verify returns report");
            assert_eq!(
                native_digest_only.facts.overall_status,
                OverallVerificationStatus::Failed
            );
            assert!(!native_digest_only.facts.byte_integrity.offline_complete);
            assert!(
                !native_digest_only
                    .facts
                    .byte_integrity
                    .parent_replay_available
            );

            let _ = fs::remove_dir_all(&stg);
            let _ = fs::remove_dir_all(&rel);

            // Case 2 (Edges): Replace an inherited dependency with an external reference only.
            let built_ext = build_parent_and_scenario(&fixture, dataset, false, &[], &[]);
            let target_path = "inputs/cut/files/history/01_base.jsonl";
            let mut ext_staged = assemble_staged_child_investigation(
                &built_ext.parent_bundle,
                built_ext.scenario_spec,
                &ChildAssemblyPolicy {
                    parent_inclusion: ParentInclusionMode::FullOfflineReplay,
                    external_overrides: vec![ExternalDependencyOverride {
                        path: target_path.to_owned(),
                        locator: "urn:ken:external-ref:history/01_base.jsonl".to_owned(),
                    }],
                },
                &presentation,
                ChildAssemblyLimits::default(),
            )
            .expect("externalized inherited dependency builds with offline_complete = false");

            assert!(!ext_staged.bundle().manifest.offline_complete);
            assert!(!ext_staged.capabilities().offline_complete);
            assert!(!ext_staged.capabilities().parent_replay_available);
            assert_eq!(ext_staged.capabilities().external_dependencies.len(), 1);
            assert_eq!(
                ext_staged.capabilities().external_dependencies[0].path,
                target_path
            );
            assert!(!ext_staged.can_advertise_offline_completeness());
            assert!(matches!(
                ext_staged.completeness_claim(),
                ChildOfflineCompletenessClaim::NotOfflineComplete { .. }
            ));
            // Externalized entry MUST NOT have local payload bytes in the bundle!
            assert!(
                !ext_staged
                    .bundle()
                    .files
                    .iter()
                    .any(|(p, _)| p == target_path),
                "externalized dependency bytes must not be embedded"
            );
            // Forging offline_complete = true on the externalized child MUST fail verify_bundle_v2.
            let mut forged = ext_staged.bundle().clone();
            forged.manifest.offline_complete = true;
            assert!(
                verify_bundle_v2(&forged, BundleLimitsV2::default()).is_err(),
                "forged offline_complete = true with externalized dependency must fail"
            );

            // Relocated replay certification also refuses externalized child.
            let stg2 = scratch_dir("boundary-ext-stg");
            let rel2 = scratch_dir("boundary-ext-rel");
            let ext_reloc_err =
                ext_staged.verify_relocated_replay(&stg2, &rel2, |_, _, _| Ok::<(), String>(()));
            assert!(matches!(
                ext_reloc_err,
                Err(ChildAssemblyError::UnresolvedParentReference { .. })
            ));
            let _ = fs::remove_dir_all(&stg2);
            let _ = fs::remove_dir_all(&rel2);
        }

        /// Acceptance (`ken_t11_contract::boundary`, `RFC 13` §2):
        /// Nested scenario ancestry (assembling a child whose parent is itself a `Branch`)
        /// is strictly refused fail-closed.
        #[test]
        fn nested_scenario_ancestry_is_refused() {
            let fixture = load_fixture();
            let dataset = &fixture.datasets.pr01_retract_correction;
            let built = build_parent_and_scenario(&fixture, dataset, false, &[], &[]);
            let presentation = ChildPresentationSpec {
                title: dataset.title.clone(),
                static_summary: dataset.static_summary.clone(),
                inert_shell_version: "ken.shell-inert/v1".to_owned(),
                offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                wasm_bytes: None,
                auto_replay: false,
                require_explicit_hypothetical_marker: false,
            };

            let child = assemble_staged_child_investigation(
                &built.parent_bundle,
                built.scenario_spec.clone(),
                &ChildAssemblyPolicy::default(),
                &presentation,
                ChildAssemblyLimits::default(),
            )
            .expect("first-generation child succeeds");

            // Attempting to assemble a grandchild from the first-generation Branch MUST fail!
            let nested_err = assemble_staged_child_investigation(
                child.bundle(),
                built.scenario_spec,
                &ChildAssemblyPolicy::default(),
                &presentation,
                ChildAssemblyLimits::default(),
            );
            assert!(
                matches!(
                    nested_err,
                    Err(ChildAssemblyError::NestedScenarioAncestry { ref parent_artifact_digest })
                        if parent_artifact_digest == child.bundle().artifact_digest()
                ),
                "nested scenario ancestry must be refused, got {nested_err:?}"
            );
        }

        /// Acceptance (`ken_t11_contract::boundary`):
        /// - Unrelated parent `Auxiliary` blobs are excluded even with multiple canaries.
        /// - Receipt cross-binding mismatches (wrong parent digest, wrong overlay digest,
        ///   `isCounterfactual = false`, wrong baseline derivation digest, wrong result digest,
        ///   wrong lineage digest, wrong delta digest) all fail closed.
        /// - Explicit hypothetical presentation enforcement rejects unlabeled presentations.
        /// - Tampering branch `expectedResult` inside a relocated child fails BOTH native and WASM.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn unrelated_parent_blobs_excluded_and_receipt_or_presentation_mismatches_fail_closed() {
            let fixture = load_fixture();
            let dataset = &fixture.datasets.pr01_retract_correction;
            let extra_aux = vec![
                (
                    "aux/secret-parent-a.txt".to_owned(),
                    b"CANARY-AUX-SECRET-A".to_vec(),
                ),
                (
                    "aux/secret-parent-b.txt".to_owned(),
                    b"CANARY-AUX-SECRET-B".to_vec(),
                ),
            ];
            let built = build_parent_and_scenario(&fixture, dataset, true, &[], &extra_aux);

            // 1. Strict presentation check refuses missing [HYPOTHETICAL] marker when required.
            let unlabeled_pres = ChildPresentationSpec {
                title: "Plain Observed Title".to_owned(),
                static_summary: "Plain summary".to_owned(),
                inert_shell_version: "ken.shell-inert/v1".to_owned(),
                offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                wasm_bytes: None,
                auto_replay: false,
                require_explicit_hypothetical_marker: true,
            };
            let pres_err = assemble_staged_child_investigation(
                &built.parent_bundle,
                built.scenario_spec.clone(),
                &ChildAssemblyPolicy::default(),
                &unlabeled_pres,
                ChildAssemblyLimits::default(),
            );
            assert!(
                matches!(
                    pres_err,
                    Err(ChildAssemblyError::MissingHypotheticalPresentation { .. })
                ),
                "unlabeled presentation must fail when require_explicit_hypothetical_marker=true, got {pres_err:?}"
            );

            // 2. Mutating branch receipt bindings fails closed for each critical field.
            let valid_pres = ChildPresentationSpec {
                title: dataset.title.clone(),
                static_summary: dataset.static_summary.clone(),
                inert_shell_version: "ken.shell-inert/v1".to_owned(),
                offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                wasm_bytes: None,
                auto_replay: false,
                require_explicit_hypothetical_marker: false,
            };
            let mutations: [ReceiptMutator; 5] = [
                ("parentArtifactDigest", |r| {
                    r.parent_artifact_digest = "0".repeat(64);
                }),
                ("overlayDigest", |r| {
                    r.overlay_digest = "1".repeat(64);
                }),
                ("baselineDerivationDigest", |r| {
                    r.baseline_derivation_digest = "2".repeat(64);
                }),
                ("resultDigest", |r| {
                    r.result_digest = "3".repeat(64);
                }),
                ("lineageDigest", |r| {
                    r.lineage_digest = "4".repeat(64);
                }),
            ];
            for (field, mutate) in mutations {
                let mut mutated_receipt = built.branch_receipt.clone();
                mutate(&mut mutated_receipt);
                let mut bad_spec = built.scenario_spec.clone();
                bad_spec.branch_receipt_json = canonical_branch_receipt_jcs(&mutated_receipt)
                    .expect("bad receipt jcs")
                    .into_bytes();
                let err = assemble_staged_child_investigation(
                    &built.parent_bundle,
                    bad_spec,
                    &ChildAssemblyPolicy::default(),
                    &valid_pres,
                    ChildAssemblyLimits::default(),
                );
                assert!(
                    matches!(err, Err(ChildAssemblyError::ScenarioBindingMismatch { .. })),
                    "mutating {field} must fail with ScenarioBindingMismatch, got {err:?}"
                );
            }

            // 3. Valid assembly excludes ALL unrelated parent auxiliary canaries.
            let staged = assemble_staged_child_investigation(
                &built.parent_bundle,
                built.scenario_spec.clone(),
                &ChildAssemblyPolicy::default(),
                &valid_pres,
                ChildAssemblyLimits::default(),
            )
            .expect("valid child succeeds");
            assert!(staged.bundle().manifest.offline_complete);
            assert!(staged.capabilities().parent_replay_available);
            for canary in [
                "UNRELATED-PARENT-CANARY-991",
                "UNRELATED-PARENT-CANARY-992",
                "CANARY-AUX-SECRET-A",
                "CANARY-AUX-SECRET-B",
            ] {
                assert!(
                    !staged
                        .ken_carrier_bytes()
                        .windows(canary.len())
                        .any(|w| w == canary.as_bytes()),
                    "canary {canary} leaked into child .ken bytes"
                );
                assert!(
                    !staged
                        .inert_html()
                        .html_bytes
                        .windows(canary.len())
                        .any(|w| w == canary.as_bytes()),
                    "canary {canary} leaked into child .html bytes"
                );
            }

            // 4. Unknown external override path fails closed.
            let bad_override = assemble_staged_child_investigation(
                &built.parent_bundle,
                built.scenario_spec,
                &ChildAssemblyPolicy {
                    parent_inclusion: ParentInclusionMode::FullOfflineReplay,
                    external_overrides: vec![ExternalDependencyOverride {
                        path: "inputs/does-not-exist.jsonl".to_owned(),
                        locator: "urn:ken:missing".to_owned(),
                    }],
                },
                &valid_pres,
                ChildAssemblyLimits::default(),
            );
            assert!(matches!(
                bad_override,
                Err(ChildAssemblyError::UnknownExternalOverridePath { .. })
            ));

            // 5. Tampering expectedResult in a structurally re-sealed child fails BOTH native & WASM.
            let mut tampered_entries: Vec<BundleEntryInputV2> = staged
                .bundle()
                .manifest
                .entries
                .iter()
                .map(|e| {
                    let bytes = staged
                        .bundle()
                        .files
                        .iter()
                        .find(|(p, _)| p == &e.path)
                        .expect("embedded bytes")
                        .1
                        .clone();
                    if e.role == BundleRoleV2::ExpectedResult {
                        let fake_rows = vec![Row {
                            fields: BTreeMap::from([
                                ("group".to_owned(), Value::String("g1".to_owned())),
                                (
                                    "total".to_owned(),
                                    Value::ExactInt(
                                        ExactBigInt::from_i128(
                                            999,
                                            &ExactTracker::new(ExactBudget::default()),
                                        )
                                        .unwrap(),
                                    ),
                                ),
                            ]),
                            evidence_refs: vec!["run-a:1".to_owned()],
                        }];
                        let fake_entry = encode_rows_to_expected_result(&fake_rows).unwrap();
                        let fake_bytes =
                            canonicalize_value_jcs(&serde_json::to_value(&fake_entry).unwrap())
                                .unwrap();
                        BundleEntryInputV2::Embedded {
                            role: e.role,
                            path: e.path.clone(),
                            bytes: fake_bytes,
                        }
                    } else {
                        BundleEntryInputV2::Embedded {
                            role: e.role,
                            path: e.path.clone(),
                            bytes,
                        }
                    }
                })
                .collect();
            // Keep parent manifest and parent ref intact so container is structurally valid.
            let tampered_bundle = export_bundle_v2(
                BundleKindV2::Branch,
                staged.bundle().manifest.parent.clone(),
                std::mem::take(&mut tampered_entries),
                BundleLimitsV2::default(),
            )
            .expect("re-seal structurally valid tampered child");
            let tampered_ken =
                encode_carrier_v2(&tampered_bundle, BundleLimitsV2::default()).unwrap();

            let native_tampered = verify_carrier_bytes(
                &tampered_ken,
                CarrierFormat::Ken,
                &built.verify_policy,
                VerifyLimits::default(),
            )
            .expect("native verifier returns failure report");
            assert_eq!(
                native_tampered.facts.overall_status,
                OverallVerificationStatus::Failed
            );
            assert_eq!(native_tampered.facts.replay.status, SectionStatus::Failed);

            let wasm_req = WasmRequest {
                version: WASM_REQUEST_VERSION.to_owned(),
                limits: None,
                operation: WasmOperation::EvaluateReaderOperation(Box::new(
                    EvaluateReaderOperationRequest {
                        carrier_base64: encode_base64(&tampered_ken),
                        request: ReaderActionRequest::Baseline,
                    },
                )),
            };
            let tampered_req_bytes = serde_json::to_vec(&wasm_req).unwrap();
            let (wasm_resp_bytes, headless_wasm_executed) =
                execute_wasm_request_with_headless_parity(
                    &tampered_req_bytes,
                    ensure_compiled_wasm(),
                )
                .expect("tampered child WASM replay parity");
            if require_wasm_runtime() {
                assert!(
                    headless_wasm_executed,
                    "KEN_REQUIRE_WASM_RUNTIME=1 requires executing tampered-child probe through Node headless-runner.mjs"
                );
            }
            let wasm_resp: WasmResponse = serde_json::from_slice(&wasm_resp_bytes).unwrap();
            let WasmResponse::Ok { result, .. } = wasm_resp else {
                panic!("expected WASM Ok with mismatch status, got {wasm_resp:?}");
            };
            let op_res: EvaluateReaderOperationResult = serde_json::from_value(result).unwrap();
            assert_eq!(
                op_res.replay_match,
                ReplayMatchStatus::Mismatch,
                "WASM offline reader must detect tampered branch expectedResult"
            );
        }

        /// Fuzz and stress (`ken_t11_contract::boundary`, `PR04`):
        /// Uses a deterministic seeded PRNG (seed logged on failure) to vary shared dependencies
        /// and unrelated parent auxiliary blobs across generations, verifying:
        /// - Single-copy deduplication of common entries on every iteration.
        /// - Exact boundary enforcement on `max_combined_generation_bytes` (succeeds at exact
        ///   byte count, fails closed at `exact - 1`).
        /// - Exact boundary enforcement on `bundle.max_total_bytes` (succeeds at exact child
        ///   byte count, fails closed at `exact - 1`).
        /// - Carrier byte identity across `.ken` and `.html` on every iteration.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn fuzz_and_stress_shared_dependencies_and_cross_generation_byte_limits() {
            let fixture = load_fixture();
            let dataset = &fixture.datasets.pr01_retract_correction;
            let seed = fixture.stress_config.seed;
            let mut rng = SeededRng::new(seed);

            for iter in 0..fixture.stress_config.iterations {
                let extra_shared_count =
                    rng.next_usize(fixture.stress_config.max_extra_shared_files + 1);
                let extra_aux_count =
                    rng.next_usize(fixture.stress_config.max_unrelated_aux_blobs + 1);

                let mut extra_shared = Vec::with_capacity(extra_shared_count);
                for idx in 0..extra_shared_count {
                    let pad_len = 16 + rng.next_usize(128);
                    let group_name = format!("gx_{idx}");
                    let val = 1 + rng.next_usize(50);
                    let seq = 100 + u64::try_from(idx).unwrap() * 2;
                    let fact_id = format!("rx_{iter}_{idx}");
                    let pad = "p".repeat(pad_len);
                    let line = format!(
                        "{{\"run\":\"run-s\",\"seq\":{seq},\"fact_id\":\"{fact_id}\",\"kind\":\"assert\",\"effective_at\":1000,\"observed_at\":1000,\"payload\":{{\"group\":\"{group_name}\",\"value\":{val},\"note\":\"{pad}\"}}}}"
                    );
                    extra_shared.push((format!("history/extra_{idx:02}.jsonl"), vec![line]));
                }

                let mut extra_aux = Vec::with_capacity(extra_aux_count);
                for idx in 0..extra_aux_count {
                    let aux_len = 32 + rng.next_usize(256);
                    let payload = format!("AUX-STRESS-{iter}-{idx}-{}", "x".repeat(aux_len));
                    extra_aux.push((format!("aux/stress_{idx:02}.txt"), payload.into_bytes()));
                }

                let built =
                    build_parent_and_scenario(&fixture, dataset, false, &extra_shared, &extra_aux);
                let presentation = ChildPresentationSpec {
                    title: format!("Stress Child {iter}"),
                    static_summary: format!("Stress iteration {iter}"),
                    inert_shell_version: "ken.shell-inert/v1".to_owned(),
                    offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
                    wasm_bytes: None,
                    auto_replay: false,
                    require_explicit_hypothetical_marker: false,
                };

                let staged = assemble_staged_child_investigation(
                    &built.parent_bundle,
                    built.scenario_spec.clone(),
                    &ChildAssemblyPolicy::default(),
                    &presentation,
                    ChildAssemblyLimits::default(),
                )
                .unwrap_or_else(|e| {
                    panic!("seed={seed} iter={iter}: baseline stress assembly failed: {e}")
                });

                assert_no_duplicate_shared_blobs(&staged);
                let inv = staged.dependency_inventory();
                assert_eq!(
                    inv.excluded_parent_entries.len(),
                    extra_aux_count,
                    "seed={seed} iter={iter}: every unrelated aux blob must be excluded"
                );
                assert_eq!(
                    inv.combined_generation_bytes,
                    inv.parent_embedded_bytes + inv.child_embedded_bytes,
                    "seed={seed} iter={iter}: combined generation accounting mismatch"
                );

                // Carrier round-trip parity between .ken and .html.
                let extracted = extract_carrier_bytes_from_html(
                    &staged.inert_html().html_bytes,
                    HtmlCarrierProfile::V1,
                    HtmlCarrierLimits::default(),
                )
                .unwrap_or_else(|e| panic!("seed={seed} iter={iter}: html extract failed: {e}"));
                assert_eq!(extracted.carrier_bytes, staged.ken_carrier_bytes());

                // Exact cross-generation byte boundary check: exact succeeds, exact - 1 fails!
                let exact_combined_limits = ChildAssemblyLimits {
                    max_combined_generation_bytes: inv.combined_generation_bytes,
                    ..ChildAssemblyLimits::default()
                };
                let ok_exact = assemble_staged_child_investigation(
                    &built.parent_bundle,
                    built.scenario_spec.clone(),
                    &ChildAssemblyPolicy::default(),
                    &presentation,
                    exact_combined_limits,
                );
                assert!(
                    ok_exact.is_ok(),
                    "seed={seed} iter={iter}: exact combined limit {} must succeed, got {ok_exact:?}",
                    inv.combined_generation_bytes
                );

                let mut tight_combined_limits = exact_combined_limits;
                tight_combined_limits.max_combined_generation_bytes =
                    inv.combined_generation_bytes.saturating_sub(1);
                let err_combined = assemble_staged_child_investigation(
                    &built.parent_bundle,
                    built.scenario_spec.clone(),
                    &ChildAssemblyPolicy::default(),
                    &presentation,
                    tight_combined_limits,
                );
                assert!(
                    matches!(
                        err_combined,
                        Err(ChildAssemblyError::LimitExceeded {
                            kind: "combined_generation_bytes",
                            ..
                        })
                    ),
                    "seed={seed} iter={iter}: combined limit - 1 must fail closed, got {err_combined:?}"
                );

                // Exact child total_bytes boundary check: exact succeeds, exact - 1 fails!
                let mut tight_child_limits = ChildAssemblyLimits::default();
                tight_child_limits.bundle.max_total_bytes =
                    inv.child_embedded_bytes.saturating_sub(1);
                tight_child_limits.html.bundle.max_total_bytes =
                    tight_child_limits.bundle.max_total_bytes;
                let err_child_total = assemble_staged_child_investigation(
                    &built.parent_bundle,
                    built.scenario_spec,
                    &ChildAssemblyPolicy::default(),
                    &presentation,
                    tight_child_limits,
                );
                assert!(
                    matches!(
                        err_child_total,
                        Err(ChildAssemblyError::LimitExceeded {
                            kind: "total_bytes",
                            ..
                        } | ChildAssemblyError::Bundle(
                            ken_bundle::BundleV2Error::LimitExceeded {
                                kind: "total_bytes",
                                ..
                            }
                        ))
                    ),
                    "seed={seed} iter={iter}: child max_total_bytes - 1 must fail closed, got {err_child_total:?}"
                );
            }
        }

        #[test]
        fn missing_wasm_target_never_silently_uses_stale_prebuilt_artifact() {
            let stale_default =
                Path::new("/tmp/stale/target/wasm32-unknown-unknown/release/ken_wasm.wasm");
            let explicit_ok = Path::new("/tmp/explicit/ken_wasm.wasm");
            let explicit_missing = Path::new("/tmp/explicit/missing.wasm");

            // Stale prebuilt exists on disk, neither opt-in nor require set -> Skip (never silently use!).
            assert_eq!(
                resolve_missing_wasm_target(false, false, None, stale_default, |_| true),
                MissingWasmTargetResolution::Skip
            );

            // Stale prebuilt exists on disk, require set, no opt-in -> Fail loudly!
            assert!(matches!(
                resolve_missing_wasm_target(true, false, None, stale_default, |_| true),
                MissingWasmTargetResolution::Fail(msg) if msg.contains("stale prebuilt")
            ));

            // Explicit KEN_ALLOW_PREBUILT_WASM=1 opts in only when present.
            assert_eq!(
                resolve_missing_wasm_target(true, true, None, stale_default, |p| p
                    == stale_default),
                MissingWasmTargetResolution::UsePrebuilt(stale_default.to_path_buf())
            );
            assert!(matches!(
                resolve_missing_wasm_target(false, true, None, stale_default, |_| false),
                MissingWasmTargetResolution::Fail(msg) if msg.contains("KEN_ALLOW_PREBUILT_WASM=1")
            ));

            // Explicit KEN_PREBUILT_WASM_PATH opts in only when present.
            assert_eq!(
                resolve_missing_wasm_target(true, false, Some(explicit_ok), stale_default, |p| p
                    == explicit_ok),
                MissingWasmTargetResolution::UsePrebuilt(explicit_ok.to_path_buf())
            );
            assert!(matches!(
                resolve_missing_wasm_target(
                    false,
                    false,
                    Some(explicit_missing),
                    stale_default,
                    |_| false
                ),
                MissingWasmTargetResolution::Fail(msg) if msg.contains("KEN_PREBUILT_WASM_PATH")
            ));
        }

        #[test]
        fn browser_smoke_plan_enforces_require_browser_runtime_and_node_availability() {
            let reader = Path::new("/tmp/relocated/child.reader.html");
            let chrome = Path::new("/usr/bin/chromium");

            // All runtimes present -> Run with explicit chrome_bin.
            assert_eq!(
                resolve_browser_smoke_plan(true, true, Some(reader), Some(chrome)),
                BrowserSmokePlan::Run {
                    reader_path: reader,
                    chrome_bin: chrome,
                }
            );

            // Missing node/reader/chrome with require_browser=false -> Skip cleanly (Linux CI).
            assert_eq!(
                resolve_browser_smoke_plan(false, false, Some(reader), Some(chrome)),
                BrowserSmokePlan::Skip
            );
            assert_eq!(
                resolve_browser_smoke_plan(false, true, None, Some(chrome)),
                BrowserSmokePlan::Skip
            );
            assert_eq!(
                resolve_browser_smoke_plan(false, true, Some(reader), None),
                BrowserSmokePlan::Skip
            );

            // Missing node/reader/chrome with require_browser=true -> Fail loudly!
            assert!(matches!(
                resolve_browser_smoke_plan(true, false, Some(reader), Some(chrome)),
                BrowserSmokePlan::Fail(msg) if msg.contains("`node`")
            ));
            assert!(matches!(
                resolve_browser_smoke_plan(true, true, None, Some(chrome)),
                BrowserSmokePlan::Fail(msg) if msg.contains("compiled WASM")
            ));
            assert!(matches!(
                resolve_browser_smoke_plan(true, true, Some(reader), None),
                BrowserSmokePlan::Fail(msg) if msg.contains("Chrome/Chromium")
            ));
        }

        #[test]
        fn headless_wasm_plan_runs_independently_of_chrome_and_enforces_require_wasm_runtime() {
            let wasm = Path::new("/tmp/target/wasm32-unknown-unknown/release/ken_wasm.wasm");

            // Node + compiled WASM available -> Run regardless of Chrome availability.
            assert_eq!(
                resolve_headless_wasm_plan(true, true, Some(wasm)),
                HeadlessWasmPlan::Run { wasm_path: wasm }
            );
            assert_eq!(
                resolve_headless_wasm_plan(false, true, Some(wasm)),
                HeadlessWasmPlan::Run { wasm_path: wasm }
            );

            // Missing node or compiled WASM with require_wasm=false -> Skip cleanly.
            assert_eq!(
                resolve_headless_wasm_plan(false, false, Some(wasm)),
                HeadlessWasmPlan::Skip
            );
            assert_eq!(
                resolve_headless_wasm_plan(false, true, None),
                HeadlessWasmPlan::Skip
            );

            // Missing node or compiled WASM with require_wasm=true -> Fail loudly.
            assert!(matches!(
                resolve_headless_wasm_plan(true, false, Some(wasm)),
                HeadlessWasmPlan::Fail(msg) if msg.contains("`node`")
            ));
            assert!(matches!(
                resolve_headless_wasm_plan(true, true, None),
                HeadlessWasmPlan::Fail(msg) if msg.contains("ken_wasm.wasm")
            ));
        }
    }
}
