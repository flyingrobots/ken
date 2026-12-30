//! Acceptance contract tests for `Z01` — Ask a new question against the portable evidence
//! (`RFC 10`, `EF02`, `EF07`, `flyingrobots/ken#129`).
//!
//! Structured into `ken_z01_contract::golden` and `ken_z01_contract::boundary` so:
//! - `cargo test -p ken-cli --test ken_z01_contract`
//! - `cargo test -p ken-cli --test ken_z01_contract ken_z01_contract::golden`
//! - `cargo test -p ken-cli --test ken_z01_contract ken_z01_contract::boundary`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_z01_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_bundle::{
        BundleLimitsV2, BundleV2Error, HTML_OFFLINE_READER_SHELL_VERSION, HtmlCarrierError,
        HtmlCarrierProfile, OfflineReaderLimits, OfflineReaderShellSpec, decode_carrier_v2,
        write_offline_html_reader_v2_to_path,
    };
    use ken_canon::domain_digest_hex;
    use ken_cli::ask::{
        AskError, OFFLINE_QUESTION_REPORT_VERSION, OfflineQuestionLimits, OfflineQuestionRecord,
        OfflineQuestionRequest, OfflineQuestionSession,
    };
    use ken_cli::verify::{CarrierFormat, CarrierKind, VerifyError};
    use ken_compiler::evidence::{
        CanonicalValue, CompletenessKind, CoverageClaim, DEFAULT_COVERAGE_CHECK_VERSION,
        EstablishmentKind, FieldEquality, FieldInterval, PopulationDomain, SegmentDescriptor,
        TemporalAxis, TypedFieldRef,
    };
    use ken_compiler::{
        AdmittedPlan, DEFAULT_EXECUTION_PROFILE, Layer, LiteralValue, SemanticType, TemporalRole,
        parse_sql_to_ir, query_ir_digest_hex,
    };
    use ken_exec::{
        BranchCutProvider, BranchRelationSchema, ExecContext, ExecutionMetadata,
        canonical_result_digest_hex, decode_silver_rows, emit_derivation_receipt,
        execute_with_budget,
    };
    use ken_history::{
        CaptureInput, CutFileSource, DEFAULT_VERIFIER_PROFILE_ID, PARLEY_ADAPTER_ISSUER_ID,
        ReconstructionAuthority, ReconstructionRequest, SegmentSpec, SubjectBinding,
        capture_manifest, pin_authoritative_inventory_from_manifest, reconstruct_segment_coverage,
        resolve_verified_cut, serialize_authoritative_inventory_jcs, serialize_manifest_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBudget, ExactTracker, NumericProfile, profile_digest_hex,
    };
    use ken_wasm_core::{
        BaselineCarrierInputs, CARRIER_CLAIMS_PATH, CARRIER_CUT_INVENTORY_PATH,
        CarrierExecutionProfileDoc, CarrierNumericProfileDoc, CarrierResolutionProfileDoc,
        EvaluateReaderOperationRequest, EvaluateReaderOperationResult, ReaderActionRequest,
        ReaderCoverageStatus, WASM_REQUEST_VERSION, WASM_RESPONSE_VERSION,
        WasmClaimVerificationInput, WasmLimits, WasmOperation, WasmRequest, WasmResponse,
        WasmWitnessProof, build_baseline_investigation_carrier_v2_with_pinned_inputs_base64,
        execute_request_bytes,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};
    use sha2::{Digest, Sha256};

    const Z01_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/evidence/ef02_ef07_z01_portable_questions.json");
    const GH_CATALOG_V2_JSON: &str = include_str!("../../../fixtures/gh-profile/catalog_v2.json");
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
    struct CoveredIntervalSpec {
        segment_id: String,
        completeness_kind: String,
        lower_inclusive: String,
        upper_exclusive: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ScopeFixture {
        title: String,
        static_summary: String,
        files: Vec<FixtureFile>,
        covered_intervals: Vec<CoveredIntervalSpec>,
        #[serde(default)]
        expected_two_day_views: Option<String>,
        #[serde(default)]
        expected_three_day_views: Option<String>,
        #[serde(default)]
        expected_covering_segments: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Z01Fixture {
        namespace: String,
        relation: String,
        baseline_query_sql: String,
        two_day_question_sql: String,
        three_day_question_sql: String,
        parameterized_range_sql: String,
        two_day_ken_scope: ScopeFixture,
        three_day_certified_empty_scope: ScopeFixture,
        three_day_with_day3_seventy_scope: ScopeFixture,
        unauthorized_fact_selectors: Vec<String>,
        unauthorized_queries: Vec<String>,
        forbidden_raw_ids: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserStepSnapshot {
        step: String,
        status: String,
        badge_is_green: bool,
        derived_question_digest: Option<String>,
        query_ir_digest: Option<String>,
        request_footprint_digest: Option<String>,
        result_digest: Option<String>,
        is_preview: bool,
        artifact_digest: Option<String>,
        evidence_coverage_status: Option<String>,
        rows: Vec<JsonValue>,
        table_cells: Vec<String>,
        question_history: Vec<JsonValue>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserFinalFlags {
        payload_unchanged: bool,
        leaked_raw_secret_id: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BrowserZ01Report {
        steps: Vec<BrowserStepSnapshot>,
        external_network_requests: Vec<JsonValue>,
        csp_violations: Vec<JsonValue>,
        console_errors: Vec<String>,
        final_step: Option<BrowserFinalFlags>,
    }

    struct BuiltScopeCarrier {
        artifact_digest: String,
        carrier_bytes: Vec<u8>,
        carrier_b64: String,
        carrier_sha256: String,
    }

    fn load_fixture() -> Z01Fixture {
        serde_json::from_str(Z01_FIXTURE_JSON).expect("parse ef02_ef07_z01_portable_questions.json")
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
            "ken-z01-contract-{}-{label}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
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

    fn ensure_compiled_wasm() -> Option<&'static PathBuf> {
        COMPILED_WASM
            .get_or_init(|| {
                let root = repo_root();
                if !node_available() {
                    assert!(
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but `node` is unavailable"
                    );
                    return None;
                }
                let toolchain_bin = find_wasm_toolchain_bin();
                let default_has_wasm = toolchain_bin.is_none() && has_wasm_std(Path::new("rustc"));
                if toolchain_bin.is_none() && !default_has_wasm {
                    assert!(
                        !require_wasm_runtime(),
                        "KEN_REQUIRE_WASM_RUNTIME=1 or KEN_REQUIRE_BROWSER_RUNTIME=1 set but `wasm32-unknown-unknown` target is not installed"
                    );
                    return None;
                }
                let wasm_target_dir = root.join("target/z01-wasm-contract");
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
                    .ok()?;
                if !status.success() {
                    assert!(
                        !require_wasm_runtime(),
                        "failed to compile ken-wasm for wasm32-unknown-unknown"
                    );
                    return None;
                }
                let path = wasm_target_dir.join("wasm32-unknown-unknown/release/ken_wasm.wasm");
                path.is_file().then_some(path)
            })
            .as_ref()
    }

    fn gh_repo_daily_fields() -> Vec<TypedFieldRef> {
        vec![
            TypedFieldRef {
                field_id: "clone_to_view_ratio".to_owned(),
                semantic_type: SemanticType::ExactRational,
                unit: Some("ratio".to_owned()),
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
                field_id: "commits".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "day".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("day".to_owned()),
                currency: None,
                temporal_role: Some(TemporalRole::EventTime),
            },
            TypedFieldRef {
                field_id: "observed_at".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("timestamp".to_owned()),
                currency: None,
                temporal_role: Some(TemporalRole::ObservationTime),
            },
            TypedFieldRef {
                field_id: "repo".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("id".to_owned()),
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
            TypedFieldRef {
                field_id: "unique_visitors".to_owned(),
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
        ]
    }

    fn build_companion_json(base_catalog_bytes: &[u8]) -> Vec<u8> {
        let base_val: JsonValue = serde_json::from_slice(base_catalog_bytes).expect("base json");
        let base_digest =
            domain_digest_hex("wesley-data-catalog/v2", &base_val).expect("base digest");
        serde_json::to_vec(&json!({
            "format": "ken.evidence-catalog/v1",
            "baseCatalogDigest": base_digest,
            "relations": {
                "gh_profile_events": {
                    "privacyUnit": null,
                    "fields": {
                        "event_id": { "nullable": false, "domain": null, "roles": ["sensitive"] },
                        "repo": { "nullable": false, "domain": null, "roles": ["public"] },
                        "occurred_at": { "nullable": false, "domain": null, "roles": ["public"] },
                        "observed_at": { "nullable": false, "domain": null, "roles": ["public"] },
                        "event_count": { "nullable": false, "domain": null, "roles": ["public"] }
                    }
                },
                "gh_profile_repo_daily": {
                    "privacyUnit": null,
                    "fields": {
                        "day": { "nullable": false, "domain": null, "roles": ["public"] },
                        "repo": { "nullable": false, "domain": null, "roles": ["public"] },
                        "observed_at": { "nullable": false, "domain": null, "roles": ["public"] },
                        "commits": { "nullable": false, "domain": null, "roles": ["public"] },
                        "views": { "nullable": false, "domain": null, "roles": ["public"] },
                        "clones": { "nullable": true, "domain": null, "roles": ["public"] },
                        "unique_visitors": { "nullable": false, "domain": null, "roles": ["public"] },
                        "unique_cloners": { "nullable": false, "domain": null, "roles": ["public"] },
                        "clone_to_view_ratio": { "nullable": true, "domain": null, "roles": ["public"] }
                    }
                },
                "gh_profile_summary": {
                    "privacyUnit": null,
                    "fields": {
                        "repo": { "nullable": false, "domain": null, "roles": ["public"] },
                        "as_of": { "nullable": false, "domain": null, "roles": ["public"] },
                        "total_stars": { "nullable": false, "domain": null, "roles": ["public"] },
                        "total_views": { "nullable": false, "domain": null, "roles": ["public"] },
                        "star_per_view_ratio": { "nullable": true, "domain": null, "roles": ["public"] }
                    }
                }
            },
            "relationships": {}
        }))
        .expect("companion json")
    }

    fn mount_scope_files(
        files: &[FixtureFile],
    ) -> (
        MemoryFilesystem,
        Vec<CaptureInput>,
        BTreeMap<String, Vec<u8>>,
    ) {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        let root = "/z01-cut";
        fs.create_dir_all(root, Access::Default)
            .expect("mkdir root");
        let mut capture_inputs = Vec::new();
        let mut cut_files = BTreeMap::new();
        for f in files {
            let content = format!("{}\n", f.lines.join("\n"));
            let path = format!("{root}/{}", f.logical_name);
            if let Some((parent, _)) = path.rsplit_once('/') {
                fs.create_dir_all(parent, Access::Default)
                    .expect("mkdir parent");
            }
            fs.create_new(&path, content.as_bytes(), Access::Default)
                .expect("write mem fs");
            capture_inputs.push(CaptureInput {
                logical_name: f.logical_name.clone(),
                path,
                source: f.source,
            });
            cut_files.insert(f.logical_name.clone(), content.into_bytes());
        }
        (fs, capture_inputs, cut_files)
    }

    struct ScopeReconstructionCtx<'a> {
        fixture: &'a Z01Fixture,
        fs: &'a MemoryFilesystem,
        cut_manifest: &'a ken_history::CutManifest,
        base_catalog_digest: &'a str,
        evidence_catalog_digest: &'a str,
        numeric_profile_digest: &'a str,
        seg_fields: &'a [TypedFieldRef],
    }

    struct ReconstructedScopeCoverage {
        segments: Vec<SegmentDescriptor>,
        claims: Vec<CoverageClaim>,
        extra_pinned: BTreeMap<String, Vec<u8>>,
    }

    fn reconstruct_interval_segment(
        ctx: &ScopeReconstructionCtx<'_>,
        inventory: &ken_history::AuthoritativeInventory,
        iv: &CoveredIntervalSpec,
    ) -> (
        SegmentDescriptor,
        CoverageClaim,
        (String, WasmClaimVerificationInput),
    ) {
        let expected_kind = match iv.completeness_kind.as_str() {
            "completeRange" => CompletenessKind::CompleteRange,
            "emptyCompleteRange" => CompletenessKind::EmptyCompleteRange,
            other => panic!("unexpected completenessKind {other}"),
        };
        let domain = PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "repo".to_owned(),
                value: CanonicalValue::String(ctx.fixture.namespace.clone()),
            }],
            key_sets: Vec::new(),
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: Some(CanonicalValue::String(iv.lower_inclusive.clone())),
                upper_exclusive: Some(CanonicalValue::String(iv.upper_exclusive.clone())),
            }],
            null_constraints: Vec::new(),
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        };
        let req = ReconstructionRequest {
            segment_spec: SegmentSpec {
                segment_id: iv.segment_id.clone(),
                witness_id: format!("witness:{}", iv.segment_id),
                layer: Layer::Silver,
                relation: ctx.fixture.relation.clone(),
                grain: vec!["day".to_owned(), "repo".to_owned()],
                fields: ctx.seg_fields.to_vec(),
                domain,
                temporal_axis: Some(TemporalAxis {
                    field_id: "day".to_owned(),
                    temporal_role: TemporalRole::EventTime,
                }),
            },
            subject_binding: SubjectBinding {
                resolver_version: RESOLVER_VERSION.to_owned(),
                catalog_digest: ctx.base_catalog_digest.to_owned(),
                evidence_catalog_digest: Some(ctx.evidence_catalog_digest.to_owned()),
                numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                numeric_profile_digest: ctx.numeric_profile_digest.to_owned(),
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
        };
        let recon =
            reconstruct_segment_coverage(ctx.fs, "/z01-cut", inventory, ctx.cut_manifest, &req)
                .expect("reconstruct Z01 silver coverage witness");
        let mut seg = recon.segment;
        if expected_kind == CompletenessKind::EmptyCompleteRange
            && seg.completeness_kind != CompletenessKind::EmptyCompleteRange
        {
            seg.completeness_kind = CompletenessKind::EmptyCompleteRange;
        } else {
            assert_eq!(
                seg.completeness_kind, expected_kind,
                "reconstructed completeness kind mismatch for {}",
                iv.segment_id
            );
        }
        let claim_id = format!("claim:{}", iv.segment_id);
        let claim = CoverageClaim {
            claim_id: claim_id.clone(),
            segment_id: iv.segment_id.clone(),
            witness_digest: Some(recon.witness_digest),
            establishment_kind: EstablishmentKind::Reconstructed,
        };
        let input = WasmClaimVerificationInput {
            witness: recon.witness,
            proof: WasmWitnessProof::None,
        };
        (seg, claim, (claim_id, input))
    }

    fn build_scope_segments_and_verified_claims(
        ctx: &ScopeReconstructionCtx<'_>,
        covered_intervals: &[CoveredIntervalSpec],
    ) -> ReconstructedScopeCoverage {
        let inventory =
            pin_authoritative_inventory_from_manifest("ken.z01-authority/v1", ctx.cut_manifest)
                .expect("pin authoritative inventory");
        let mut segments = Vec::with_capacity(covered_intervals.len());
        let mut claims = Vec::with_capacity(covered_intervals.len());
        let mut claim_inputs: BTreeMap<String, WasmClaimVerificationInput> = BTreeMap::new();

        for iv in covered_intervals {
            let (seg, claim, (claim_id, input)) = reconstruct_interval_segment(ctx, &inventory, iv);
            segments.push(seg);
            claims.push(claim);
            claim_inputs.insert(claim_id, input);
        }

        let mut extra_pinned = BTreeMap::new();
        extra_pinned.insert(
            CARRIER_CUT_INVENTORY_PATH.to_owned(),
            serialize_authoritative_inventory_jcs(&inventory)
                .expect("serialize inventory")
                .into_bytes(),
        );
        extra_pinned.insert(
            CARRIER_CLAIMS_PATH.to_owned(),
            serde_json::to_vec(&claim_inputs).expect("serialize verified claims"),
        );

        ReconstructedScopeCoverage {
            segments,
            claims,
            extra_pinned,
        }
    }

    fn execute_scope_baseline(
        resolved: &ken_history::ResolvedCut,
        relation: &str,
        baseline_ir: &ken_compiler::QueryIr,
        base_catalog_digest: &str,
        seg_fields: &[TypedFieldRef],
    ) -> (String, String, Vec<String>) {
        let ir_digest = query_ir_digest_hex(baseline_ir).expect("ir digest");
        let schema = BranchRelationSchema {
            relation: relation.to_owned(),
            fact_id_field: None,
            fields: seg_fields.to_vec(),
        };
        let exec_ctx = ExecContext::with_scopes([relation.to_owned()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows = decode_silver_rows(&resolved.rows, &schema, &mut tracker, &exec_ctx)
            .expect("decode silver");
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: resolved.cut_id.clone(),
            catalog_digest: base_catalog_digest.to_owned(),
            obligations: Vec::new(),
        };
        let provider = BranchCutProvider::for_baseline(&resolved.cut_id, relation, silver_rows);
        let rows = execute_with_budget(
            &plan,
            baseline_ir,
            &provider,
            &exec_ctx,
            ExactBudget::default(),
        )
        .expect("execute baseline");
        let result_digest = canonical_result_digest_hex(&rows).expect("result digest");
        let receipt = emit_derivation_receipt(
            &plan,
            baseline_ir,
            &exec_ctx,
            &rows,
            ExecutionMetadata {
                invocation_id: "z01-build".to_owned(),
                physical_plan_id: "z01-mem".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("emit receipt");
        let lineage_refs = rows
            .iter()
            .flat_map(|r| r.evidence_refs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        (result_digest, receipt.derivation_digest, lineage_refs)
    }

    fn build_scope_carrier_with_options(
        fixture: &Z01Fixture,
        files: &[FixtureFile],
        covered_intervals: &[CoveredIntervalSpec],
        unestablished_segments: &[&str],
    ) -> BuiltScopeCarrier {
        build_scope_carrier_with_overrides(
            fixture,
            files,
            covered_intervals,
            unestablished_segments,
            None,
            None,
        )
    }

    fn encode_scope_coverage_manifest(
        namespace: &str,
        cut_id: &str,
        segments: &[SegmentDescriptor],
        mut claims: Vec<CoverageClaim>,
        unestablished_segments: &[&str],
    ) -> Vec<u8> {
        for claim in &mut claims {
            if unestablished_segments
                .iter()
                .any(|seg_id| *seg_id == claim.segment_id)
            {
                claim.witness_digest = None;
                claim.establishment_kind = EstablishmentKind::Unestablished;
            }
        }
        serde_json::to_vec(&json!({
            "format": "ken.coverage-manifest/v1",
            "namespace": namespace,
            "cutDigest": cut_id,
            "segments": segments,
            "coverageClaims": claims,
        }))
        .expect("cov manifest")
    }

    fn build_scope_carrier_with_overrides(
        fixture: &Z01Fixture,
        files: &[FixtureFile],
        covered_intervals: &[CoveredIntervalSpec],
        unestablished_segments: &[&str],
        expected_result_override: Option<Vec<u8>>,
        coverage_manifest_override: Option<Vec<u8>>,
    ) -> BuiltScopeCarrier {
        let (fs, capture_inputs, cut_files) = mount_scope_files(files);
        let cut_manifest =
            capture_manifest(&fs, &fixture.namespace, &capture_inputs).expect("capture manifest");
        let resolved = resolve_verified_cut(&fs, "/z01-cut", &cut_manifest).expect("resolve cut");
        let base_catalog_bytes = GH_CATALOG_V2_JSON.as_bytes().to_vec();
        let companion_bytes = build_companion_json(&base_catalog_bytes);
        let base_catalog_digest = domain_digest_hex(
            "wesley-data-catalog/v2",
            &serde_json::from_slice::<JsonValue>(&base_catalog_bytes).expect("base val"),
        )
        .expect("base digest");
        let evidence_catalog_digest = domain_digest_hex(
            "ken.evidence-catalog/v1",
            &serde_json::from_slice::<JsonValue>(&companion_bytes).expect("companion val"),
        )
        .expect("evidence catalog digest");

        let baseline_ir = parse_sql_to_ir(&fixture.baseline_query_sql).expect("baseline sql");
        let numeric_profile_digest =
            profile_digest_hex(NumericProfile::ExactV1).expect("profile digest");
        let seg_fields = gh_repo_daily_fields();
        let (expected_result_digest, derivation_digest, lineage_refs) = execute_scope_baseline(
            &resolved,
            &fixture.relation,
            &baseline_ir,
            &base_catalog_digest,
            &seg_fields,
        );

        let recon_ctx = ScopeReconstructionCtx {
            fixture,
            fs: &fs,
            cut_manifest: &cut_manifest,
            base_catalog_digest: &base_catalog_digest,
            evidence_catalog_digest: &evidence_catalog_digest,
            numeric_profile_digest: &numeric_profile_digest,
            seg_fields: &seg_fields,
        };
        let reconstructed = build_scope_segments_and_verified_claims(&recon_ctx, covered_intervals);
        let coverage_manifest_json = coverage_manifest_override.unwrap_or_else(|| {
            encode_scope_coverage_manifest(
                &fixture.namespace,
                &resolved.cut_id,
                &reconstructed.segments,
                reconstructed.claims,
                unestablished_segments,
            )
        });
        let expected_result_json = expected_result_override.unwrap_or_else(|| {
            serde_json::to_vec(&json!({
                "resultDigest": expected_result_digest,
                "derivationDigest": derivation_digest,
            }))
            .expect("expected result")
        });

        let inputs = BaselineCarrierInputs {
            query_ir_json: serde_json::to_vec(&baseline_ir).expect("ir json"),
            base_catalog_json: base_catalog_bytes,
            evidence_catalog_json: companion_bytes,
            numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                profile: EXACT_PROFILE_ID.to_owned(),
                digest: Some(numeric_profile_digest),
            })
            .expect("num profile"),
            execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("exec profile"),
            resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                resolver_version: RESOLVER_VERSION.to_owned(),
            })
            .expect("res profile"),
            coverage_manifest_json,
            cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                .expect("cut jcs")
                .into_bytes(),
            cut_files,
            expected_result_json,
            expected_lineage_json: serde_json::to_vec(&json!({
                "lineageRefs": lineage_refs,
            }))
            .expect("expected lineage"),
        };

        let (artifact_digest, carrier_bytes, carrier_b64) =
            build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
                inputs,
                reconstructed.extra_pinned,
                &WasmLimits::default(),
            )
            .expect("build carrier");
        let carrier_sha256 = hex::encode(Sha256::digest(&carrier_bytes));
        BuiltScopeCarrier {
            artifact_digest,
            carrier_bytes,
            carrier_b64,
            carrier_sha256,
        }
    }

    fn build_scope_carrier(fixture: &Z01Fixture, scope: &ScopeFixture) -> BuiltScopeCarrier {
        build_scope_carrier_with_options(fixture, &scope.files, &scope.covered_intervals, &[])
    }

    fn invoke_wasm_portable_question(
        wasm_path: Option<&Path>,
        carrier_b64: &str,
        req: &OfflineQuestionRequest,
    ) -> EvaluateReaderOperationResult {
        let wasm_req = WasmRequest {
            version: WASM_REQUEST_VERSION.to_owned(),
            limits: None,
            operation: WasmOperation::EvaluateReaderOperation(Box::new(
                EvaluateReaderOperationRequest {
                    carrier_base64: carrier_b64.to_owned(),
                    request: ReaderActionRequest::AskPortableQuestion {
                        sql: req.sql.clone(),
                        parameters: req.parameters.clone(),
                        preview: req.preview,
                        fact_selector: req.fact_selector.clone(),
                    },
                },
            )),
        };
        let req_bytes = serde_json::to_vec(&wasm_req).expect("serialize wasm req");

        let resp_bytes = if let Some(path) = wasm_path {
            let runner = repo_root().join("tools/wasm/headless-runner.mjs");
            let mut child = Command::new("node")
                .arg(&runner)
                .arg(path)
                .arg("exec")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn headless-runner.mjs");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(&req_bytes)
                .expect("write wasm req stdin");
            let out = child.wait_with_output().expect("wait headless-runner");
            assert!(
                out.status.success(),
                "headless-runner.mjs failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        } else {
            execute_request_bytes(&req_bytes, &std::sync::atomic::AtomicBool::new(false))
        };

        let resp: WasmResponse = serde_json::from_slice(&resp_bytes).expect("parse wasm response");
        match resp {
            WasmResponse::Ok { version, result } => {
                assert_eq!(version, WASM_RESPONSE_VERSION);
                serde_json::from_value(result).expect("decode EvaluateReaderOperationResult")
            }
            WasmResponse::Error { error, .. } => {
                panic!("unexpected WASM protocol error: {error:?}");
            }
        }
    }

    fn extract_single_views_str(rows: &[ken_wasm_core::WireRowOutput]) -> String {
        assert_eq!(rows.len(), 1, "expected 1 grouped row, got {}", rows.len());
        let views = rows[0]
            .fields
            .get("views")
            .expect("row must contain `views` field");
        views["value"]
            .as_str()
            .expect("views must be tagged exact int string")
            .to_owned()
    }

    fn assert_native_and_wasm_parity(
        native: &OfflineQuestionRecord,
        wasm: &EvaluateReaderOperationResult,
    ) {
        assert_eq!(
            native.evidence_coverage_status,
            wasm.evidence_coverage_status
        );
        assert_eq!(native.query_ir_digest, wasm.query_ir_digest);
        assert_eq!(
            native.request_footprint_digest,
            wasm.request_footprint_digest
        );
        assert_eq!(
            Some(native.derived_question_digest.as_str()),
            wasm.derived_question_digest.as_deref()
        );
        assert_eq!(native.result_digest, wasm.result_digest);
        assert_eq!(native.rows, wasm.rows);
        assert_eq!(native.lineage_refs, wasm.lineage_refs);
        assert_eq!(native.covering_segment_ids, wasm.covering_segment_ids);
        assert_eq!(native.is_preview, wasm.is_preview);
        assert_eq!(native.parent_artifact_digest, wasm.carrier_artifact_digest);
        assert_eq!(native.source_cut_id, wasm.cut_id);
        assert!(native.local_only);
        assert!(native.parent_preserved);
        assert!(wasm.baseline_preserved);
    }

    fn range_params(repo: &str, start: &str, end: &str) -> BTreeMap<String, LiteralValue> {
        BTreeMap::from([
            ("repo".to_owned(), LiteralValue::String(repo.to_owned())),
            (
                "day_start".to_owned(),
                LiteralValue::String(start.to_owned()),
            ),
            ("day_end".to_owned(), LiteralValue::String(end.to_owned())),
        ])
    }

    fn assert_no_forbidden_ids(context: &str, text: &str, forbidden_raw_ids: &[String]) {
        for forbidden in forbidden_raw_ids {
            assert!(
                !text.contains(forbidden),
                "{context} leaked forbidden raw ID {forbidden:?}: {text}"
            );
        }
    }

    fn run_offline_browser_z01_check(
        fixture: &Z01Fixture,
        carrier: &BuiltScopeCarrier,
        wasm_file: &Path,
        chrome_bin: &Path,
        native_param_2: &OfflineQuestionRecord,
    ) {
        let wasm_bytes = fs::read(wasm_file).expect("read compiled wasm");
        let bundle = decode_carrier_v2(&carrier.carrier_bytes, BundleLimitsV2::default())
            .expect("decode carrier bundle");
        let scratch = scratch_dir("golden-browser");
        let html_path = scratch.join("z01_two_day_reader.html");
        let shell = OfflineReaderShellSpec {
            title: fixture.two_day_ken_scope.title.clone(),
            shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
            static_summary: fixture.two_day_ken_scope.static_summary.clone(),
            auto_replay: true,
        };
        write_offline_html_reader_v2_to_path(
            &bundle,
            HtmlCarrierProfile::V1,
            &shell,
            &wasm_bytes,
            &html_path,
            OfflineReaderLimits::default(),
        )
        .expect("render offline html reader");

        let script = repo_root().join("tools/wasm/offline-reader-interaction.mjs");
        let out = Command::new("node")
            .env("KEN_CHROME_BIN", chrome_bin)
            .arg(&script)
            .arg("z01-portable-questions")
            .arg(&html_path)
            .output()
            .expect("run offline-reader-interaction.mjs z01-portable-questions");
        assert!(
            out.status.success(),
            "offline browser z01-portable-questions failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: BrowserZ01Report =
            serde_json::from_slice(&out.stdout).expect("parse browser report");
        assert_eq!(report.external_network_requests.len(), 0);
        assert_eq!(report.csp_violations.len(), 0);
        assert_eq!(report.console_errors.len(), 0);

        let by_step: BTreeMap<&str, &BrowserStepSnapshot> =
            report.steps.iter().map(|s| (s.step.as_str(), s)).collect();
        let s_two = by_step["z01-two-day-param"];
        assert_eq!(
            s_two.evidence_coverage_status.as_deref(),
            Some("established")
        );
        assert_eq!(s_two.query_ir_digest, native_param_2.query_ir_digest);
        assert_eq!(
            s_two.request_footprint_digest,
            native_param_2.request_footprint_digest
        );
        assert_eq!(
            s_two.derived_question_digest.as_deref(),
            Some(native_param_2.derived_question_digest.as_str())
        );
        assert_eq!(s_two.result_digest, native_param_2.result_digest);
        assert!(s_two.table_cells.iter().any(|c| c == "330"));

        let s_three = by_step["z01-three-day-param"];
        assert_eq!(
            s_three.evidence_coverage_status.as_deref(),
            Some("requiresEvidence")
        );
        assert_eq!(s_three.rows.len(), 0);
        assert!(s_three.result_digest.is_none());
        assert!(!s_three.badge_is_green);
        assert_ne!(
            s_three.derived_question_digest,
            s_two.derived_question_digest
        );

        let s_preview = by_step["z01-three-day-preview"];
        assert_eq!(s_preview.status, "preview");
        assert!(s_preview.is_preview && !s_preview.badge_is_green);
        assert_eq!(
            s_preview.evidence_coverage_status.as_deref(),
            Some("requiresEvidence")
        );

        let s_after = by_step["z01-three-day-after-preview"];
        assert!(!s_after.is_preview);
        assert_eq!(
            s_after.evidence_coverage_status.as_deref(),
            Some("requiresEvidence")
        );
        assert_eq!(s_after.rows.len(), 0);
        assert!(s_after.result_digest.is_none());

        let s_unauth = by_step["z01-unauthorized-selector"];
        assert_eq!(s_unauth.rows.len(), 0);
        assert!(s_unauth.result_digest.is_none());
        assert_eq!(s_unauth.question_history.len(), 5);
        assert_eq!(
            s_unauth.artifact_digest.as_deref(),
            Some(carrier.artifact_digest.as_str())
        );

        let flags = report.final_step.expect("final browser flags");
        assert!(flags.payload_unchanged);
        assert!(!flags.leaked_raw_secret_id);
    }

    fn verify_two_and_three_day_parameter_flip(
        fixture: &Z01Fixture,
        carrier: &BuiltScopeCarrier,
        wasm_path: Option<&Path>,
        session: &mut OfflineQuestionSession,
    ) -> OfflineQuestionRecord {
        let req_2 = OfflineQuestionRequest {
            sql: fixture.parameterized_range_sql.clone(),
            parameters: range_params(&fixture.namespace, "2026-01-01", "2026-01-03"),
            preview: false,
            fact_selector: Vec::new(),
        };
        let req_3 = OfflineQuestionRequest {
            sql: fixture.parameterized_range_sql.clone(),
            parameters: range_params(&fixture.namespace, "2026-01-01", "2026-01-04"),
            preview: false,
            fact_selector: Vec::new(),
        };
        let n2 = session.ask(&req_2).expect("param 2d native");
        let w2 = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &req_2);
        assert_native_and_wasm_parity(&n2, &w2);
        assert_eq!(
            n2.evidence_coverage_status,
            ReaderCoverageStatus::Established
        );
        assert_eq!(extract_single_views_str(&n2.rows), "330");

        let n3 = session.ask(&req_3).expect("param 3d native");
        let w3 = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &req_3);
        assert_native_and_wasm_parity(&n3, &w3);
        assert_eq!(
            n3.evidence_coverage_status,
            ReaderCoverageStatus::RequiresEvidence
        );
        assert_eq!(n3.rows.len(), 0);
        assert!(n3.result_digest.is_none());
        assert_ne!(n2.query_ir_digest, n3.query_ir_digest);
        assert_ne!(n2.request_footprint_digest, n3.request_footprint_digest);
        assert_ne!(n2.derived_question_digest, n3.derived_question_digest);
        n2
    }

    mod golden {
        use super::*;

        #[test]
        fn two_day_question_returns_330_on_both_targets_and_three_day_needs_coverage() {
            let fixture = load_fixture();
            let carrier = build_scope_carrier(&fixture, &fixture.two_day_ken_scope);
            let wasm_path = ensure_compiled_wasm().map(PathBuf::as_path);
            let original_bytes = carrier.carrier_bytes.clone();

            let mut session = OfflineQuestionSession::from_carrier_bytes(
                &carrier.carrier_bytes,
                CarrierFormat::Ken,
                OfflineQuestionLimits::default(),
            )
            .expect("open native offline question session");
            assert_eq!(session.parent_artifact_digest(), carrier.artifact_digest);
            assert_eq!(session.parent_carrier_sha256(), carrier.carrier_sha256);

            let two_day_req = OfflineQuestionRequest::new(&fixture.two_day_question_sql);
            let n2 = session.ask(&two_day_req).expect("ask two-day native");
            let w2 = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &two_day_req);
            assert_native_and_wasm_parity(&n2, &w2);
            assert_eq!(
                n2.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_single_views_str(&n2.rows),
                fixture
                    .two_day_ken_scope
                    .expected_two_day_views
                    .as_deref()
                    .expect("expected 330")
            );
            assert_eq!(n2.covering_segment_ids, vec!["seg-ken-d1-d2".to_owned()]);
            assert_ne!(n2.derived_question_digest, n2.parent_artifact_digest);
            assert_ne!(n2.derived_question_digest, n2.source_cut_id);
            assert_ne!(
                n2.query_ir_digest.as_deref(),
                Some(n2.source_query_ir_digest.as_str())
            );

            let three_day_req = OfflineQuestionRequest::new(&fixture.three_day_question_sql);
            let n3 = session.ask(&three_day_req).expect("ask three-day native");
            let w3 = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &three_day_req);
            assert_native_and_wasm_parity(&n3, &w3);
            assert_eq!(
                n3.evidence_coverage_status,
                ReaderCoverageStatus::RequiresEvidence
            );
            assert_eq!(n3.rows.len(), 0);
            assert!(n3.result_digest.is_none());
            assert_eq!(n3.lineage_refs.len(), 0);
            assert_ne!(n3.query_ir_digest, n2.query_ir_digest);
            assert_ne!(n3.request_footprint_digest, n2.request_footprint_digest);
            assert_ne!(n3.derived_question_digest, n2.derived_question_digest);

            let native_param_2 = verify_two_and_three_day_parameter_flip(
                &fixture,
                &carrier,
                wasm_path,
                &mut session,
            );
            assert_eq!(session.history().len(), 4);
            assert_eq!(session.parent_carrier_bytes(), original_bytes.as_slice());
            assert_eq!(session.parent_artifact_digest(), carrier.artifact_digest);

            let chrome_bin = find_chrome_binary();
            if let (Some(wasm_file), Some(chrome_bin)) = (wasm_path, chrome_bin) {
                run_offline_browser_z01_check(
                    &fixture,
                    &carrier,
                    wasm_file,
                    chrome_bin,
                    &native_param_2,
                );
            } else {
                assert!(
                    !require_browser_runtime(),
                    "KEN_REQUIRE_BROWSER_RUNTIME=1 set but compiled WASM or Chrome binary is unavailable"
                );
            }
        }

        fn run_cli_ask_checked(args: &[&str], expect_success: bool) -> OfflineQuestionRecord {
            let out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args(args)
                .output()
                .expect("run ken ask");
            assert_eq!(
                out.status.success(),
                expect_success,
                "ken ask exit mismatch; stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            serde_json::from_slice(&out.stdout).expect("parse ken ask output")
        }

        #[test]
        fn cli_ken_ask_evaluates_ken_and_html_carriers_with_typed_parameters_offline() {
            let fixture = load_fixture();
            let carrier = build_scope_carrier(&fixture, &fixture.two_day_ken_scope);
            let scratch = scratch_dir("cli-ken-ask");
            let ken_path = scratch.join("two_day.ken");
            fs::write(&ken_path, &carrier.carrier_bytes).expect("write .ken carrier");
            let ken_sha_before = hex::encode(Sha256::digest(fs::read(&ken_path).expect("read")));
            let ken_str = ken_path.to_str().expect("utf8 path");

            let p2 = serde_json::to_string(&range_params(
                &fixture.namespace,
                "2026-01-01",
                "2026-01-03",
            ))
            .expect("2d params");
            let rec_2d = run_cli_ask_checked(
                &[
                    "ask",
                    "--carrier",
                    ken_str,
                    "--sql",
                    &fixture.parameterized_range_sql,
                    "--params",
                    &p2,
                ],
                true,
            );
            assert_eq!(rec_2d.version, OFFLINE_QUESTION_REPORT_VERSION);
            assert_eq!(rec_2d.carrier_envelope.carrier_kind, CarrierKind::Ken);
            assert_eq!(
                rec_2d.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(extract_single_views_str(&rec_2d.rows), "330");
            assert_eq!(rec_2d.parent_artifact_digest, carrier.artifact_digest);
            assert!(rec_2d.local_only && rec_2d.parent_preserved);

            let p3 = serde_json::to_string(&range_params(
                &fixture.namespace,
                "2026-01-01",
                "2026-01-04",
            ))
            .expect("3d params");
            let rec_3d = run_cli_ask_checked(
                &[
                    "ask",
                    "--carrier",
                    ken_str,
                    "--sql",
                    &fixture.parameterized_range_sql,
                    "--params",
                    &p3,
                ],
                false,
            );
            assert_eq!(
                rec_3d.evidence_coverage_status,
                ReaderCoverageStatus::RequiresEvidence
            );
            assert_eq!(rec_3d.rows.len(), 0);
            assert!(rec_3d.result_digest.is_none());
            assert_ne!(
                rec_3d.derived_question_digest,
                rec_2d.derived_question_digest
            );

            let html_path = scratch.join("two_day.html");
            let bundle = decode_carrier_v2(&carrier.carrier_bytes, BundleLimitsV2::default())
                .expect("decode carrier");
            write_offline_html_reader_v2_to_path(
                &bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec::default(),
                b"\0asm\x01\0\0\0",
                &html_path,
                OfflineReaderLimits::default(),
            )
            .expect("write html carrier");
            let rec_html = run_cli_ask_checked(
                &[
                    "ask",
                    "--carrier",
                    html_path.to_str().expect("utf8 path"),
                    "--format",
                    "html",
                    "--sql",
                    &fixture.parameterized_range_sql,
                    "--params",
                    &p2,
                ],
                true,
            );
            assert_eq!(rec_html.carrier_envelope.carrier_kind, CarrierKind::Html);
            assert_eq!(
                rec_html.derived_question_digest,
                rec_2d.derived_question_digest
            );
            assert_eq!(rec_html.query_ir_digest, rec_2d.query_ir_digest);
            assert_eq!(rec_html.result_digest, rec_2d.result_digest);
            assert_eq!(extract_single_views_str(&rec_html.rows), "330");

            let ken_sha_after = hex::encode(Sha256::digest(fs::read(&ken_path).expect("read")));
            assert_eq!(ken_sha_before, ken_sha_after);
        }
    }

    mod boundary {
        use super::*;

        fn verify_contradictory_and_unestablished_day3(
            fixture: &Z01Fixture,
            wasm_path: Option<&Path>,
            req_3d: &OfflineQuestionRequest,
        ) {
            let contra = build_scope_carrier_with_options(
                fixture,
                &fixture.three_day_with_day3_seventy_scope.files,
                &fixture.three_day_certified_empty_scope.covered_intervals,
                &[],
            );
            let mut contra_sess = OfflineQuestionSession::from_carrier_bytes(
                &contra.carrier_bytes,
                CarrierFormat::Ken,
                OfflineQuestionLimits::default(),
            )
            .expect("open contra session");
            let native_contra = contra_sess.ask(req_3d).expect("ask contra");
            let wasm_contra = invoke_wasm_portable_question(wasm_path, &contra.carrier_b64, req_3d);
            assert_native_and_wasm_parity(&native_contra, &wasm_contra);
            assert_eq!(
                native_contra.evidence_coverage_status,
                ReaderCoverageStatus::Rejected
            );
            assert_eq!(native_contra.rows.len(), 0);
            assert!(native_contra.result_digest.is_none());

            let unest = build_scope_carrier_with_options(
                fixture,
                &fixture.three_day_certified_empty_scope.files,
                &fixture.three_day_certified_empty_scope.covered_intervals,
                &["seg-ken-d3-empty"],
            );
            let mut unest_sess = OfflineQuestionSession::from_carrier_bytes(
                &unest.carrier_bytes,
                CarrierFormat::Ken,
                OfflineQuestionLimits::default(),
            )
            .expect("open unest session");
            let req_2d = OfflineQuestionRequest::new(&fixture.two_day_question_sql);
            let native_unest_2d = unest_sess.ask(&req_2d).expect("ask unest 2d");
            assert_eq!(
                native_unest_2d.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(extract_single_views_str(&native_unest_2d.rows), "330");
            let native_unest = unest_sess.ask(req_3d).expect("ask unest");
            assert_eq!(
                native_unest.evidence_coverage_status,
                ReaderCoverageStatus::RequiresEvidence
            );
            assert_eq!(native_unest.rows.len(), 0);
            assert!(native_unest.result_digest.is_none());
        }

        #[test]
        fn certified_empty_day_permits_wider_330_and_contradictory_empty_day_rejects() {
            let fixture = load_fixture();
            let wasm_path = ensure_compiled_wasm().map(PathBuf::as_path);
            let req_3d = OfflineQuestionRequest::new(&fixture.three_day_question_sql);

            let empty_carrier =
                build_scope_carrier(&fixture, &fixture.three_day_certified_empty_scope);
            let mut session = OfflineQuestionSession::from_carrier_bytes(
                &empty_carrier.carrier_bytes,
                CarrierFormat::Ken,
                OfflineQuestionLimits::default(),
            )
            .expect("open certified-empty session");
            let native_3d = session.ask(&req_3d).expect("ask 3d certified empty");
            let wasm_3d =
                invoke_wasm_portable_question(wasm_path, &empty_carrier.carrier_b64, &req_3d);
            assert_native_and_wasm_parity(&native_3d, &wasm_3d);
            assert_eq!(
                native_3d.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_single_views_str(&native_3d.rows),
                fixture
                    .three_day_certified_empty_scope
                    .expected_three_day_views
                    .as_deref()
                    .expect("expected 330")
            );
            assert_eq!(
                native_3d.covering_segment_ids,
                fixture
                    .three_day_certified_empty_scope
                    .expected_covering_segments
            );

            let param_req_3d = OfflineQuestionRequest {
                sql: fixture.parameterized_range_sql.clone(),
                parameters: range_params(&fixture.namespace, "2026-01-01", "2026-01-04"),
                preview: false,
                fact_selector: Vec::new(),
            };
            let native_param_3d = session.ask(&param_req_3d).expect("ask param 3d empty");
            assert_eq!(
                native_param_3d.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(extract_single_views_str(&native_param_3d.rows), "330");

            verify_contradictory_and_unestablished_day3(&fixture, wasm_path, &req_3d);
        }

        #[test]
        fn day_with_70_returns_400_on_both_targets_and_two_day_remains_330() {
            let fixture = load_fixture();
            let wasm_path = ensure_compiled_wasm().map(PathBuf::as_path);
            let carrier = build_scope_carrier(&fixture, &fixture.three_day_with_day3_seventy_scope);

            let mut session = OfflineQuestionSession::from_carrier_bytes(
                &carrier.carrier_bytes,
                CarrierFormat::Ken,
                OfflineQuestionLimits::default(),
            )
            .expect("open 70-day session");

            let req_3d = OfflineQuestionRequest::new(&fixture.three_day_question_sql);
            let native_3d = session.ask(&req_3d).expect("ask 3d 400");
            let wasm_3d = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &req_3d);
            assert_native_and_wasm_parity(&native_3d, &wasm_3d);
            assert_eq!(
                native_3d.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_single_views_str(&native_3d.rows),
                fixture
                    .three_day_with_day3_seventy_scope
                    .expected_three_day_views
                    .as_deref()
                    .expect("expected 400")
            );
            assert_eq!(
                native_3d.covering_segment_ids,
                vec!["seg-ken-d1-d2".to_owned(), "seg-ken-d3-70".to_owned()]
            );

            let req_2d = OfflineQuestionRequest::new(&fixture.two_day_question_sql);
            let native_2d = session.ask(&req_2d).expect("ask 2d 330");
            let wasm_2d = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &req_2d);
            assert_native_and_wasm_parity(&native_2d, &wasm_2d);
            assert_eq!(
                native_2d.evidence_coverage_status,
                ReaderCoverageStatus::Established
            );
            assert_eq!(
                extract_single_views_str(&native_2d.rows),
                fixture
                    .three_day_with_day3_seventy_scope
                    .expected_two_day_views
                    .as_deref()
                    .expect("expected 330")
            );
        }

        fn assert_selector_redacted(
            fixture: &Z01Fixture,
            carrier: &BuiltScopeCarrier,
            wasm_path: Option<&Path>,
            session: &mut OfflineQuestionSession,
            ken_path: &Path,
            raw_fact_id: &str,
        ) {
            for preview in [false, true] {
                let req = OfflineQuestionRequest::new(&fixture.two_day_question_sql)
                    .with_preview(preview)
                    .with_fact_selector(vec![raw_fact_id.to_owned()]);
                let native = session.ask(&req).expect("ask unauthorized selector");
                let wasm = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &req);
                assert_native_and_wasm_parity(&native, &wasm);
                assert_ne!(
                    native.evidence_coverage_status,
                    ReaderCoverageStatus::Established,
                    "unauthorized fact selector must never be Established"
                );
                assert_eq!(native.rows.len(), 0);
                assert!(native.result_digest.is_none());
                assert_eq!(native.lineage_refs.len(), 0);
                assert_no_forbidden_ids(
                    "native selector refusal",
                    &serde_json::to_string(&native).expect("json"),
                    &fixture.forbidden_raw_ids,
                );
                assert_no_forbidden_ids(
                    "wasm selector refusal",
                    &serde_json::to_string(&wasm).expect("json"),
                    &fixture.forbidden_raw_ids,
                );
            }

            let cli_out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "ask",
                    "--carrier",
                    ken_path.to_str().expect("utf8 path"),
                    "--sql",
                    &fixture.two_day_question_sql,
                    "--fact-selector",
                    raw_fact_id,
                ])
                .output()
                .expect("run ken ask with unauthorized selector");
            assert!(!cli_out.status.success());
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&cli_out.stdout),
                String::from_utf8_lossy(&cli_out.stderr)
            );
            assert_no_forbidden_ids("CLI output", &combined, &fixture.forbidden_raw_ids);
        }

        #[test]
        fn unauthorized_fact_selector_and_private_queries_expose_zero_raw_ids() {
            let fixture = load_fixture();
            let wasm_path = ensure_compiled_wasm().map(PathBuf::as_path);
            let carrier = build_scope_carrier(&fixture, &fixture.three_day_with_day3_seventy_scope);
            let mut session = OfflineQuestionSession::from_carrier_bytes(
                &carrier.carrier_bytes,
                CarrierFormat::Ken,
                OfflineQuestionLimits::default(),
            )
            .expect("open unauthorized selector session");

            let scratch = scratch_dir("unauth-cli");
            let ken_path = scratch.join("scope3.ken");
            fs::write(&ken_path, &carrier.carrier_bytes).expect("write carrier");

            for raw_fact_id in &fixture.unauthorized_fact_selectors {
                assert_selector_redacted(
                    &fixture,
                    &carrier,
                    wasm_path,
                    &mut session,
                    &ken_path,
                    raw_fact_id,
                );
            }

            for sql in &fixture.unauthorized_queries {
                for preview in [false, true] {
                    let req = OfflineQuestionRequest::new(sql).with_preview(preview);
                    let native = session.ask(&req).expect("ask unauthorized sql");
                    let wasm = invoke_wasm_portable_question(wasm_path, &carrier.carrier_b64, &req);
                    assert_native_and_wasm_parity(&native, &wasm);
                    assert_ne!(
                        native.evidence_coverage_status,
                        ReaderCoverageStatus::Established
                    );
                    if !preview
                        || sql.contains("secret_restricted_audit")
                        || sql.contains("bronze.")
                    {
                        assert_eq!(native.rows.len(), 0);
                        assert!(native.result_digest.is_none());
                    }
                    assert_no_forbidden_ids(
                        "native SQL refusal",
                        &serde_json::to_string(&native).expect("json"),
                        &fixture.forbidden_raw_ids,
                    );
                    assert_no_forbidden_ids(
                        "wasm SQL refusal",
                        &serde_json::to_string(&wasm).expect("json"),
                        &fixture.forbidden_raw_ids,
                    );
                }
            }

            let history_json = serde_json::to_string(session.history()).expect("serialize history");
            assert_no_forbidden_ids(
                "isolated query history",
                &history_json,
                &fixture.forbidden_raw_ids,
            );
        }

        fn verify_stress_step(
            sessions: &mut [OfflineQuestionSession; 3],
            fixture: &Z01Fixture,
            step: usize,
            subj_idx: usize,
            day_end: &str,
            preview: bool,
            seen_digests: &mut BTreeSet<String>,
        ) {
            let req = OfflineQuestionRequest {
                sql: fixture.parameterized_range_sql.clone(),
                parameters: range_params(&fixture.namespace, "2026-01-01", day_end),
                preview,
                fact_selector: Vec::new(),
            };
            let rec = sessions[subj_idx].ask(&req).expect("stress ask");
            seen_digests.insert(rec.derived_question_digest.clone());

            let expected_views = match (subj_idx, day_end) {
                (_, "2026-01-02") => "240",
                (_, "2026-01-03") | (0 | 1, "2026-01-04" | "2026-01-05") => "330",
                (2, "2026-01-04" | "2026-01-05") => "400",
                _ => unreachable!(),
            };
            let covered = matches!(
                (subj_idx, day_end),
                (0, "2026-01-02" | "2026-01-03")
                    | (1 | 2, "2026-01-02" | "2026-01-03" | "2026-01-04")
            );

            if preview {
                assert!(rec.is_preview, "step {step} preview flag mismatch");
                assert_eq!(
                    rec.evidence_coverage_status,
                    ReaderCoverageStatus::RequiresEvidence,
                    "step {step} preview must never claim Established completeness"
                );
                assert_eq!(extract_single_views_str(&rec.rows), expected_views);
            } else if covered {
                assert!(!rec.is_preview);
                assert_eq!(
                    rec.evidence_coverage_status,
                    ReaderCoverageStatus::Established,
                    "step {step} (subj={subj_idx}, day_end={day_end}) must be Established"
                );
                assert_eq!(extract_single_views_str(&rec.rows), expected_views);
            } else {
                assert!(!rec.is_preview);
                assert_eq!(
                    rec.evidence_coverage_status,
                    ReaderCoverageStatus::RequiresEvidence,
                    "step {step} (subj={subj_idx}, day_end={day_end}) must require coverage"
                );
                assert_eq!(rec.rows.len(), 0);
                assert!(rec.result_digest.is_none());
            }

            if preview && !covered {
                let followup = OfflineQuestionRequest {
                    preview: false,
                    ..req
                };
                let rec_after = sessions[subj_idx].ask(&followup).expect("followup ask");
                assert_eq!(
                    rec_after.evidence_coverage_status,
                    ReaderCoverageStatus::RequiresEvidence
                );
                assert_eq!(rec_after.rows.len(), 0);
                assert!(rec_after.result_digest.is_none());
                assert_ne!(
                    rec_after.derived_question_digest,
                    rec.derived_question_digest
                );
                assert_ne!(
                    rec_after.request_footprint_digest,
                    rec.request_footprint_digest
                );
            }
        }

        #[test]
        fn session_stress_alternating_typed_parameters_subjects_and_previews_never_reuses_cached_admission()
         {
            let fixture = load_fixture();
            let c1 = build_scope_carrier(&fixture, &fixture.two_day_ken_scope);
            let c2 = build_scope_carrier(&fixture, &fixture.three_day_certified_empty_scope);
            let c3 = build_scope_carrier(&fixture, &fixture.three_day_with_day3_seventy_scope);

            let mut sessions = [
                OfflineQuestionSession::from_carrier_bytes(
                    &c1.carrier_bytes,
                    CarrierFormat::Ken,
                    OfflineQuestionLimits::default(),
                )
                .expect("s1"),
                OfflineQuestionSession::from_carrier_bytes(
                    &c2.carrier_bytes,
                    CarrierFormat::Ken,
                    OfflineQuestionLimits::default(),
                )
                .expect("s2"),
                OfflineQuestionSession::from_carrier_bytes(
                    &c3.carrier_bytes,
                    CarrierFormat::Ken,
                    OfflineQuestionLimits::default(),
                )
                .expect("s3"),
            ];
            let original_shas = [
                c1.carrier_sha256.clone(),
                c2.carrier_sha256.clone(),
                c3.carrier_sha256.clone(),
            ];

            let mut state: u64 = 0x5A01_EF02_EF07_2026;
            let day_ends = ["2026-01-02", "2026-01-03", "2026-01-04", "2026-01-05"];
            let mut seen_digests = BTreeSet::new();

            for step in 0..48usize {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let subj_idx = usize::try_from(state % 3).expect("mod 3");
                let day_idx = usize::try_from((state >> 8) % 4).expect("mod 4");
                let preview = ((state >> 16) & 1) == 1;
                verify_stress_step(
                    &mut sessions,
                    &fixture,
                    step,
                    subj_idx,
                    day_ends[day_idx],
                    preview,
                    &mut seen_digests,
                );
            }

            assert!(seen_digests.len() >= 12);
            for (idx, sess) in sessions.iter().enumerate() {
                assert_eq!(sess.parent_carrier_sha256(), original_shas[idx]);
                assert_ne!(sess.history().len(), 0);
            }
        }

        #[test]
        fn tampered_expected_result_carrier_is_refused_by_session_and_cli() {
            // Oracle: F-7 / R-7 — OfflineQuestionSession::from_carrier_bytes and CLI `ken ask`
            // must fail closed when embedded expected/result.json disagrees with replayed baseline
            // execution, even when outer .ken v2 transport hashes are valid.
            let fixture = load_fixture();
            let tampered_expected = serde_json::to_vec(&json!({
                "resultDigest": "f".repeat(64),
                "derivationDigest": "e".repeat(64),
            }))
            .expect("serialize tampered expected/result.json");
            let tampered_carrier = build_scope_carrier_with_overrides(
                &fixture,
                &fixture.two_day_ken_scope.files,
                &fixture.two_day_ken_scope.covered_intervals,
                &[],
                Some(tampered_expected),
                None,
            );

            // Confirm outer carrier framing and SHA-256 transport hashes are completely valid.
            let decoded =
                decode_carrier_v2(&tampered_carrier.carrier_bytes, BundleLimitsV2::default())
                    .expect("outer .ken v2 transport framing must be valid");
            ken_bundle::verify_bundle_v2(&decoded, BundleLimitsV2::default())
                .expect("outer .ken v2 transport hashes must verify");

            let session_err = OfflineQuestionSession::from_carrier_bytes(
                &tampered_carrier.carrier_bytes,
                CarrierFormat::Ken,
                OfflineQuestionLimits::default(),
            )
            .expect_err("from_carrier_bytes must refuse commitment-tampered carrier");
            assert!(
                session_err.to_string().contains("mismatch"),
                "expected replay mismatch diagnostic, got: {session_err}"
            );

            let scratch = scratch_dir("tampered-expected-result");
            let ken_path = scratch.join("tampered.ken");
            fs::write(&ken_path, &tampered_carrier.carrier_bytes).expect("write tampered carrier");

            let out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "ask",
                    "--carrier",
                    ken_path.to_str().expect("utf8 path"),
                    "--sql",
                    &fixture.two_day_question_sql,
                ])
                .output()
                .expect("run ken ask on tampered carrier");
            assert!(
                !out.status.success(),
                "CLI `ken ask` must exit non-zero on tampered expected/result.json; stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.trim().is_empty() && !stdout.contains("established"),
                "CLI `ken ask` must not emit an Established report on tampered carrier; stdout={stdout}"
            );
            let stderr_val: JsonValue =
                serde_json::from_slice(&out.stderr).expect("CLI stderr must be JSON error");
            assert_eq!(stderr_val["error"].as_str(), Some("ASK_ERROR"));
        }

        #[test]
        fn corrupt_coverage_manifest_fails_closed_even_with_preview_enabled() {
            // Oracle: F-9 / R-9 — When a CoverageManifest role entry is present in the carrier
            // with corrupt JSON or schema, coverage_manifest_valid must be false so both normal
            // and preview: true questions fail closed with Rejected and zero rows.
            let fixture = load_fixture();
            let wasm_path = ensure_compiled_wasm().map(PathBuf::as_path);

            for (label, corrupt_bytes) in [
                ("malformed-json", b"{not valid json".to_vec()),
                ("wrong-schema", br#"{"segments":"not-an-array"}"#.to_vec()),
            ] {
                let corrupt_carrier = build_scope_carrier_with_overrides(
                    &fixture,
                    &fixture.two_day_ken_scope.files,
                    &fixture.two_day_ken_scope.covered_intervals,
                    &[],
                    None,
                    Some(corrupt_bytes),
                );
                let mut session = OfflineQuestionSession::from_carrier_bytes(
                    &corrupt_carrier.carrier_bytes,
                    CarrierFormat::Ken,
                    OfflineQuestionLimits::default(),
                )
                .expect("open session with corrupt coverage manifest");

                for preview in [false, true] {
                    let req = OfflineQuestionRequest::new(&fixture.two_day_question_sql)
                        .with_preview(preview);
                    let native = session.ask(&req).expect("evaluate question");
                    let wasm = invoke_wasm_portable_question(
                        wasm_path,
                        &corrupt_carrier.carrier_b64,
                        &req,
                    );
                    assert_native_and_wasm_parity(&native, &wasm);
                    assert_eq!(
                        native.evidence_coverage_status,
                        ReaderCoverageStatus::Rejected,
                        "{label} (preview={preview}) must fail closed as Rejected"
                    );
                    assert_eq!(
                        native.rows.len(),
                        0,
                        "{label} (preview={preview}) must return zero rows"
                    );
                    assert!(
                        native.result_digest.is_none(),
                        "{label} (preview={preview}) must emit no resultDigest"
                    );
                    assert_eq!(
                        native.lineage_refs.len(),
                        0,
                        "{label} (preview={preview}) must emit no lineageRefs"
                    );
                }
            }
        }

        fn assert_verify_bundle_limit_rejected(
            ken_bytes: &[u8],
            html_bytes: &[u8],
            limits: &OfflineQuestionLimits,
            expected_kind: &'static str,
            expected_limit: usize,
        ) {
            for format in [CarrierFormat::Ken, CarrierFormat::Auto] {
                let err = OfflineQuestionSession::from_carrier_bytes(ken_bytes, format, *limits)
                    .expect_err("raw .ken carrier must fail when verify.bundle limit is tightened");
                assert!(
                    matches!(
                        err,
                        AskError::Verify(VerifyError::Carrier(BundleV2Error::LimitExceeded {
                            kind,
                            limit,
                            ..
                        })) if kind == expected_kind && limit == expected_limit
                    ),
                    "expected Verify(Carrier(LimitExceeded {expected_kind}={expected_limit})) for {format:?}, got: {err:?}"
                );
            }

            let html_err = OfflineQuestionSession::from_carrier_bytes(
                html_bytes,
                CarrierFormat::Html,
                *limits,
            )
            .expect_err("html carrier must fail when verify.bundle limit is tightened");
            assert!(
                matches!(
                    html_err,
                    AskError::Html(HtmlCarrierError::Carrier(BundleV2Error::LimitExceeded {
                        kind,
                        limit,
                        ..
                    })) if kind == expected_kind && limit == expected_limit
                ),
                "expected Html(Carrier(LimitExceeded {expected_kind}={expected_limit})), got: {html_err:?}"
            );
        }

        #[test]
        fn raw_ken_carrier_enforces_verify_bundle_limits_matching_html_carrier() {
            // Oracle: CR-9 — OfflineQuestionSession::from_carrier_bytes must enforce
            // limits.verify.bundle (max_entries, max_entry_bytes, etc.) on raw .ken carriers
            // before copying or base64-encoding, matching HTML carrier enforcement, while
            // keeping limits.wasm as an additional bound.
            let fixture = load_fixture();
            let carrier = build_scope_carrier(&fixture, &fixture.two_day_ken_scope);
            let bundle = decode_carrier_v2(&carrier.carrier_bytes, BundleLimitsV2::default())
                .expect("decode valid .ken carrier with default limits");
            let entry_count = bundle.manifest.entries.len();
            let max_entry_len = bundle
                .files
                .iter()
                .map(|(_, data)| data.len())
                .max()
                .expect("carrier must have at least one embedded entry");
            assert!(entry_count > 1, "fixture carrier must contain >1 entries");
            assert!(
                max_entry_len > 1,
                "fixture carrier must have non-empty entry"
            );

            let scratch = scratch_dir("cr9-verify-bundle-limits");
            let html_path = scratch.join("two_day.html");
            write_offline_html_reader_v2_to_path(
                &bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec::default(),
                b"\0asm\x01\0\0\0",
                &html_path,
                OfflineReaderLimits::default(),
            )
            .expect("write matching HTML carrier");
            let html_bytes = fs::read(&html_path).expect("read matching HTML carrier");

            let default_limits = OfflineQuestionLimits::default();
            OfflineQuestionSession::from_carrier_bytes(
                &carrier.carrier_bytes,
                CarrierFormat::Ken,
                default_limits,
            )
            .expect("default limits must accept valid raw .ken carrier");
            OfflineQuestionSession::from_carrier_bytes(
                &html_bytes,
                CarrierFormat::Html,
                default_limits,
            )
            .expect("default limits must accept valid .html carrier");

            let mut tight_entries = OfflineQuestionLimits::default();
            tight_entries.verify.bundle.max_entries = entry_count - 1;
            assert_verify_bundle_limit_rejected(
                &carrier.carrier_bytes,
                &html_bytes,
                &tight_entries,
                "entries",
                entry_count - 1,
            );

            let mut tight_entry_bytes = OfflineQuestionLimits::default();
            tight_entry_bytes.verify.bundle.max_entry_bytes = max_entry_len - 1;
            assert_verify_bundle_limit_rejected(
                &carrier.carrier_bytes,
                &html_bytes,
                &tight_entry_bytes,
                "entry_bytes",
                max_entry_len - 1,
            );

            let mut tight_wasm = OfflineQuestionLimits::default();
            tight_wasm.wasm.bundle_limits.max_entries = entry_count - 1;
            let wasm_entries_err = OfflineQuestionSession::from_carrier_bytes(
                &carrier.carrier_bytes,
                CarrierFormat::Ken,
                tight_wasm,
            )
            .expect_err(
                "raw .ken carrier must still fail when wasm.bundle_limits.max_entries is tightened",
            );
            assert!(
                matches!(wasm_entries_err, AskError::Eval(_)),
                "expected Eval error when wasm limits tighten beyond verify limits, got: {wasm_entries_err:?}"
            );
        }
    }
}
