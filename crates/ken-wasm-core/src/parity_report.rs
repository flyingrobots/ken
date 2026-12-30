//! Conformance and differential parity report contract (`ken.replay-parity-report/v1`)
//! for the native → offline browser → trusted native verifier replay exam (`T12`, `PR06`).
//!
//! Strictly separates typed semantic commitments ([`SemanticHostCommitment`]) from host
//! runtime telemetry ([`HostRuntimeTelemetry`]: build IDs, memory, elapsed latency,
//! browser version, and WASM runner version) so timing or build differences can never
//! cause a false semantic mismatch while any semantic divergence fails closed.

use std::collections::BTreeMap;

use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::protocol::{ReplayMatchStatus, WasmAdapterError, WasmErrorCode};
use crate::value_codec::WireRowOutput;

/// Wire version tag for canonical `T12` replay parity reports (`PR06`).
pub const REPLAY_PARITY_REPORT_VERSION: &str = "ken.replay-parity-report/v1";

/// Canonical G0 digest domain for a single probe's typed semantic commitment.
pub const REPLAY_PARITY_SEMANTIC_DOMAIN: &str = "ken.replay-parity-semantic/v1";

/// Canonical G0 digest domain for the full exam semantic corpus digest.
pub const REPLAY_PARITY_CORPUS_DOMAIN: &str = "ken.replay-parity-corpus/v1";

/// Branch-specific typed semantic commitments bound when a probe exercises a
/// counterfactual child investigation (`ken.branch-receipt/v1`, `T11`, `T12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchSemanticCommitments {
    /// Canonical v2 `artifactDigest` of the completed parent baseline investigation.
    pub parent_artifact_digest: String,
    /// Canonical v2 `artifactDigest` of the exported staged child investigation.
    pub child_artifact_digest: String,
    /// Canonical `ken.scenario/v1` digest.
    pub scenario_digest: String,
    /// Canonical `ken.assertion-overlay/v1` digest.
    pub overlay_digest: String,
    /// Canonical `ken.derivation-result/v1` digest of the observed baseline rows.
    pub baseline_result_digest: String,
    /// Canonical `ken.branch-receipt/v1` digest.
    pub branch_receipt_digest: String,
    /// Canonical `ken.branch-trace/v1` digest.
    pub branch_trace_digest: String,
    /// Canonical branch delta status label (`explained`, `evidence_only`, `unsupported`, etc.).
    pub delta_status: String,
    /// Canonical `ken.branch-delta/v1` digest when an explanation was produced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_digest: Option<String>,
    /// Independent post-replay match status reported by the host.
    pub replay_match: ReplayMatchStatus,
}

/// Mutually exclusive typed semantic outcome for a parity exam probe (`PR06`, `T12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SemanticProbeOutcome {
    /// Probe succeeded and produced canonical rows, lineage, and optional branch commitments.
    Success {
        /// Canonical output rows with exact integers/rationals strictly tagged.
        canonical_rows: Vec<WireRowOutput>,
        /// Canonical `ken.derivation-result/v1` SHA-256 hex digest.
        result_digest: String,
        /// Sorted deduplicated native evidence references backing `canonical_rows`.
        lineage_refs: Vec<String>,
        /// Canonical `ken.branch-lineage/v1` SHA-256 hex digest.
        lineage_digest: String,
        /// Optional counterfactual branch commitments when the probe replays a child branch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch_commitments: Option<Box<BranchSemanticCommitments>>,
    },
    /// Probe failed closed with a deterministic machine-readable failure class.
    DeterministicFailure {
        /// Stable `WasmErrorCode` failure class (`NON_FINITE_VALUE`, `BUDGET_EXHAUSTED`, etc.).
        error_code: WasmErrorCode,
        /// Normalized failure class label compared across hosts.
        failure_class: String,
    },
}

/// Typed semantic commitment produced by one host under a pinned trust snapshot.
///
/// Deliberately omits all host build IDs, elapsed timings, memory footprints, browser
/// versions, and runner versions so semantic identity digests remain host-invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SemanticHostCommitment {
    /// Stable probe identifier within the `T12` exam corpus.
    pub probe_id: String,
    /// Active ratified numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_id: String,
    /// Canonical `ken.numeric-profile/v1` SHA-256 hex digest.
    pub numeric_profile_digest: String,
    /// Pinned `ken.trust-snapshot/v1` SHA-256 hex digest under which the exam compared hosts.
    pub trust_snapshot_digest: String,
    /// Typed semantic outcome (either canonical success or deterministic failure class).
    pub outcome: SemanticProbeOutcome,
}

/// Non-semantic host execution telemetry recorded strictly outside semantic identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostRuntimeTelemetry {
    /// Logical host label (`native`, `native-abi`, `wasm-headless-node`, `offline-browser-chrome`, `native-verifier`).
    pub host_label: String,
    /// Host build identifier (e.g. compiled `.wasm` SHA-256 or native build version).
    pub build_id: String,
    /// Browser product/version string observed via CDP `Browser.getVersion` (browser host only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_version: Option<String>,
    /// WASM runner version string (e.g. `node v26.13.1` or `ken-wasm-abi/v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_runner_version: Option<String>,
    /// Peak tracked linear-memory allocation bytes observed during this probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_live_bytes: Option<u64>,
    /// Total WebAssembly linear memory bytes after execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linear_memory_bytes: Option<u64>,
    /// Elapsed execution duration in integer microseconds (excluded from semantic digests).
    pub elapsed_micros: u64,
    /// Count of external network requests observed by the browser harness (must be `Some(0)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_network_requests: Option<usize>,
    /// Count of CSP violations observed by the browser harness (must be `Some(0)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csp_violations: Option<usize>,
}

/// Per-host comparison verdict against a probe's reference semantic commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostParityVerdict {
    /// Logical host label.
    pub host_label: String,
    /// Canonical `ken.replay-parity-semantic/v1` digest computed for this host's commitment.
    pub semantic_digest: String,
    /// `true` iff this host's commitment and digest matched the reference commitment identically.
    pub matches_reference: bool,
    /// Explicit diagnostic explaining the first semantic divergence when `matches_reference == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divergence_reason: Option<String>,
}

/// Differential parity result for a single `T12` exam probe across all executed hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParityProbeComparison {
    /// Stable probe identifier.
    pub probe_id: String,
    /// Canonical `ken.replay-parity-semantic/v1` digest over `reference_commitment` only.
    pub semantic_identity_digest: String,
    /// Reference typed semantic commitment (excluded from runtime telemetry).
    pub reference_commitment: SemanticHostCommitment,
    /// Per-host semantic equality verdicts.
    pub host_verdicts: Vec<HostParityVerdict>,
    /// Separate non-semantic runtime telemetry per host (build IDs, memory, latency, versions).
    pub runtime_telemetry: Vec<HostRuntimeTelemetry>,
    /// `true` iff at least one host ran and every executed host matched `reference_commitment`.
    pub passed: bool,
}

/// Host toolchain, browser, and WASM runner environment metadata stored outside semantic digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExamHostEnvironment {
    /// Native Rust toolchain/package build identifier.
    pub native_build_id: String,
    /// Compiled zero-import `ken_wasm.wasm` SHA-256 hex digest when compiled WASM ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_build_sha256: Option<String>,
    /// Tracked C-ABI version (`ken_wasm_abi_version()`).
    pub wasm_abi_version: u32,
    /// Audited WebAssembly host import count (must be `0` when WASM ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_import_count: Option<usize>,
    /// Headless WASM runner version (e.g. `node v26.13.1`) when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_runner_version: Option<String>,
    /// Local Chrome/Chromium version observed via CDP `Browser.getVersion` when browser ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_version: Option<String>,
    /// `true` iff compiled `wasm32-unknown-unknown` execution ran.
    pub wasm_executed: bool,
    /// `true` iff real cold-profile offline Chrome execution ran.
    pub browser_executed: bool,
    /// Configured peak live-allocation regression ceiling in bytes.
    pub peak_memory_regression_ceiling_bytes: u64,
}

/// Summary of the shuffled rank-boundary fuzz and cold-vs-warm stress exercise (`T12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RankBoundaryStressSummary {
    /// Deterministic PRNG seed used to generate input shuffles.
    pub seed: String,
    /// Number of shuffled input permutations verified.
    pub shuffle_permutations_checked: usize,
    /// Number of cold runs executed (fresh WASM instances / fresh browser profiles).
    pub cold_runs_checked: usize,
    /// Number of warm runs executed (reused WASM instance / repeated in-page replays).
    pub warm_runs_checked: usize,
    /// Number of distinct semantic commitment digests observed across all runs (must be `1`).
    pub distinct_semantic_digests: usize,
    /// Maximum peak live allocation bytes observed across cold runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cold_peak_live_bytes: Option<u64>,
    /// Maximum peak live allocation bytes observed across warm runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_warm_peak_live_bytes: Option<u64>,
    /// Maximum linear memory bytes observed across all runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_linear_memory_bytes: Option<u64>,
    /// `true` iff peak memory stayed within the configured regression ceiling.
    pub peak_memory_within_ceiling: bool,
}

/// Top-level `ken.replay-parity-report/v1` conformance artifact (`T12`, `PR06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplayParityReport {
    /// Wire version tag (`ken.replay-parity-report/v1`).
    pub version: String,
    /// Exam identifier (e.g. `"PR06-T12"`).
    pub exam_id: String,
    /// Pinned `ken.trust-snapshot/v1` SHA-256 hex digest shared across all compared hosts.
    pub trust_snapshot_digest: String,
    /// Canonical `ken.replay-parity-corpus/v1` digest over ONLY the sorted `(probeId, semanticIdentityDigest)` pairs.
    pub semantic_corpus_digest: String,
    /// Host toolchain, build IDs, browser version, and WASM runner version (outside semantic digests).
    pub host_environment: ExamHostEnvironment,
    /// Per-probe differential parity results.
    pub probes: Vec<ParityProbeComparison>,
    /// Optional rank-boundary shuffle & cold-vs-warm stress summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuzz_stress_summary: Option<RankBoundaryStressSummary>,
    /// Minimized failing seeds recorded on divergence (empty on passing exam).
    #[serde(default)]
    pub minimized_failing_seeds: Vec<String>,
    /// `true` iff every probe passed, peak memory stayed within ceiling, and zero failing seeds exist.
    pub overall_passed: bool,
}

/// Encodes a [`SemanticHostCommitment`] into canonical RFC 8785 JCS UTF-8 bytes.
fn canonical_commitment_jcs(
    commitment: &SemanticHostCommitment,
) -> Result<Vec<u8>, WasmAdapterError> {
    let val = serde_json::to_value(commitment).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to encode semantic host commitment: {e}"),
        )
    })?;
    canonicalize_value_jcs(&val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to canonicalize semantic host commitment: {e}"),
        )
    })
}

/// Computes the canonical `ken.replay-parity-semantic/v1` digest over a typed
/// [`SemanticHostCommitment`] (strictly excluding build IDs, timing, and memory).
///
/// # Errors
///
/// Returns [`WasmAdapterError`] on canonical encoding failure.
pub fn compute_semantic_commitment_digest(
    commitment: &SemanticHostCommitment,
) -> Result<String, WasmAdapterError> {
    let val = serde_json::to_value(commitment).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to encode semantic host commitment: {e}"),
        )
    })?;
    domain_digest_hex(REPLAY_PARITY_SEMANTIC_DOMAIN, &val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to hash semantic host commitment: {e}"),
        )
    })
}

/// Explains the first semantic difference between `expected` and `observed`.
fn explain_semantic_divergence(
    expected: &SemanticHostCommitment,
    observed: &SemanticHostCommitment,
) -> String {
    if expected.probe_id != observed.probe_id {
        return format!(
            "probe_id mismatch: expected {:?}, observed {:?}",
            expected.probe_id, observed.probe_id
        );
    }
    if expected.numeric_profile_id != observed.numeric_profile_id
        || expected.numeric_profile_digest != observed.numeric_profile_digest
    {
        return format!(
            "numeric profile mismatch: expected {} ({}), observed {} ({})",
            expected.numeric_profile_id,
            expected.numeric_profile_digest,
            observed.numeric_profile_id,
            observed.numeric_profile_digest
        );
    }
    if expected.trust_snapshot_digest != observed.trust_snapshot_digest {
        return format!(
            "trust snapshot digest mismatch: expected {}, observed {}",
            expected.trust_snapshot_digest, observed.trust_snapshot_digest
        );
    }

    match (&expected.outcome, &observed.outcome) {
        (
            SemanticProbeOutcome::Success {
                canonical_rows: exp_rows,
                result_digest: exp_result_digest,
                lineage_refs: exp_lin,
                lineage_digest: exp_lineage_digest,
                branch_commitments: exp_bc,
            },
            SemanticProbeOutcome::Success {
                canonical_rows: obs_rows,
                result_digest: obs_result_digest,
                lineage_refs: obs_lin,
                lineage_digest: obs_lineage_digest,
                branch_commitments: obs_bc,
            },
        ) => {
            let rows_equal = serde_json::to_value(exp_rows)
                .ok()
                .and_then(|v| canonicalize_value_jcs(&v).ok())
                .zip(
                    serde_json::to_value(obs_rows)
                        .ok()
                        .and_then(|v| canonicalize_value_jcs(&v).ok()),
                )
                .is_some_and(|(a, b)| a == b);
            if exp_result_digest != obs_result_digest {
                format!(
                    "result_digest mismatch: expected {exp_result_digest}, observed {obs_result_digest}"
                )
            } else if !rows_equal {
                format!(
                    "canonical_rows mismatch: expected {} row(s), observed {} row(s)",
                    exp_rows.len(),
                    obs_rows.len()
                )
            } else if exp_lin != obs_lin {
                format!("lineage_refs mismatch: expected {exp_lin:?}, observed {obs_lin:?}")
            } else if exp_lineage_digest != obs_lineage_digest {
                format!(
                    "lineage_digest mismatch: expected {exp_lineage_digest}, observed {obs_lineage_digest}"
                )
            } else if exp_bc != obs_bc {
                "branch_commitments mismatch between hosts".to_owned()
            } else {
                "canonical semantic digest mismatch".to_owned()
            }
        }
        (
            SemanticProbeOutcome::DeterministicFailure {
                error_code: exp_code,
                failure_class: exp_cls,
            },
            SemanticProbeOutcome::DeterministicFailure {
                error_code: obs_code,
                failure_class: obs_cls,
            },
        ) => format!(
            "failure class mismatch: expected {exp_code:?}/{exp_cls}, observed {obs_code:?}/{obs_cls}"
        ),
        (
            SemanticProbeOutcome::Success { .. },
            SemanticProbeOutcome::DeterministicFailure { error_code, .. },
        ) => {
            format!(
                "outcome kind mismatch: expected Success, observed DeterministicFailure({error_code:?})"
            )
        }
        (
            SemanticProbeOutcome::DeterministicFailure { error_code, .. },
            SemanticProbeOutcome::Success { .. },
        ) => {
            format!(
                "outcome kind mismatch: expected DeterministicFailure({error_code:?}), observed Success"
            )
        }
    }
}

/// Compares one or more host commitments (and their separate runtime telemetry) against
/// `reference`, returning a [`ParityProbeComparison`] that fails closed on any semantic divergence.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if `hosts` is empty or canonical digest computation fails.
pub fn compare_host_commitments(
    reference: SemanticHostCommitment,
    hosts: &[(HostRuntimeTelemetry, SemanticHostCommitment)],
) -> Result<ParityProbeComparison, WasmAdapterError> {
    if hosts.is_empty() {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            "compare_host_commitments requires at least one executed host",
        ));
    }

    let semantic_identity_digest = compute_semantic_commitment_digest(&reference)?;
    let reference_jcs = canonical_commitment_jcs(&reference)?;
    let mut host_verdicts = Vec::with_capacity(hosts.len());
    let mut runtime_telemetry = Vec::with_capacity(hosts.len());
    let mut all_passed = true;

    for (telemetry, commitment) in hosts {
        let host_digest = compute_semantic_commitment_digest(commitment)?;
        let host_jcs = canonical_commitment_jcs(commitment)?;
        let matches_reference =
            host_digest == semantic_identity_digest && host_jcs == reference_jcs;
        let divergence_reason = if matches_reference {
            None
        } else {
            all_passed = false;
            Some(explain_semantic_divergence(&reference, commitment))
        };
        host_verdicts.push(HostParityVerdict {
            host_label: telemetry.host_label.clone(),
            semantic_digest: host_digest,
            matches_reference,
            divergence_reason,
        });
        runtime_telemetry.push(telemetry.clone());
    }

    Ok(ParityProbeComparison {
        probe_id: reference.probe_id.clone(),
        semantic_identity_digest,
        reference_commitment: reference,
        host_verdicts,
        runtime_telemetry,
        passed: all_passed,
    })
}

/// Assembles a complete [`ReplayParityReport`] with a host-invariant
/// `semantic_corpus_digest` and explicit peak-memory regression checks.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if `probes` is empty, contains duplicate probe IDs,
/// contains a probe whose `reference_commitment.trust_snapshot_digest` disagrees with
/// the report's pinned `trust_snapshot_digest`, or canonical digest computation fails.
pub fn build_replay_parity_report(
    exam_id: impl Into<String>,
    trust_snapshot_digest: impl Into<String>,
    host_environment: ExamHostEnvironment,
    probes: Vec<ParityProbeComparison>,
    fuzz_stress_summary: Option<RankBoundaryStressSummary>,
    minimized_failing_seeds: Vec<String>,
) -> Result<ReplayParityReport, WasmAdapterError> {
    if probes.is_empty() {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            "replay parity report requires at least one probe comparison",
        ));
    }

    let exam_id = exam_id.into();
    let trust_snapshot_digest = trust_snapshot_digest.into();

    let mut semantic_index = BTreeMap::new();
    let mut peak_within_ceiling = true;
    let ceiling = host_environment.peak_memory_regression_ceiling_bytes;

    for probe in &probes {
        if probe.reference_commitment.trust_snapshot_digest != trust_snapshot_digest {
            return Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!(
                    "probe {:?} trust_snapshot_digest mismatch: expected {}, observed {}",
                    probe.probe_id,
                    trust_snapshot_digest,
                    probe.reference_commitment.trust_snapshot_digest
                ),
            ));
        }
        if semantic_index
            .insert(
                probe.probe_id.clone(),
                probe.semantic_identity_digest.clone(),
            )
            .is_some()
        {
            return Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("duplicate probe_id {:?} in parity report", probe.probe_id),
            ));
        }
        for telem in &probe.runtime_telemetry {
            if let Some(peak) = telem.peak_live_bytes
                && ceiling > 0
                && peak > ceiling
            {
                peak_within_ceiling = false;
            }
            if telem.external_network_requests.is_some_and(|n| n > 0)
                || telem.csp_violations.is_some_and(|n| n > 0)
            {
                peak_within_ceiling = false;
            }
        }
    }

    let wasm_imports_ok = host_environment
        .wasm_import_count
        .is_none_or(|count| count == 0);
    let stress_ok = fuzz_stress_summary
        .as_ref()
        .is_none_or(|s| s.distinct_semantic_digests == 1 && s.peak_memory_within_ceiling);
    let all_probes_passed = probes.iter().all(|p| p.passed);
    let overall_passed = all_probes_passed
        && peak_within_ceiling
        && wasm_imports_ok
        && stress_ok
        && minimized_failing_seeds.is_empty();

    // Canonical corpus digest commits ONLY to sorted `(probe_id, semantic_identity_digest)`
    // pairs and the pinned trust snapshot digest — NEVER to host timing, memory, build IDs,
    // browser versions, or WASM runner versions!
    let semantic_corpus_digest = domain_digest_hex(
        REPLAY_PARITY_CORPUS_DOMAIN,
        &json!({
            "trustSnapshotDigest": trust_snapshot_digest,
            "probes": semantic_index,
        }),
    )
    .map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to compute semantic_corpus_digest: {e}"),
        )
    })?;

    Ok(ReplayParityReport {
        version: REPLAY_PARITY_REPORT_VERSION.to_owned(),
        exam_id,
        trust_snapshot_digest,
        semantic_corpus_digest,
        host_environment,
        probes,
        fuzz_stress_summary,
        minimized_failing_seeds,
        overall_passed,
    })
}

/// Encodes a [`ReplayParityReport`] into deterministic canonical JCS UTF-8 bytes.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if JCS canonicalization fails.
pub fn encode_parity_report_jcs(report: &ReplayParityReport) -> Result<Vec<u8>, WasmAdapterError> {
    let val = serde_json::to_value(report).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to serialize parity report: {e}"),
        )
    })?;
    canonicalize_value_jcs(&val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("failed to canonicalize parity report JCS: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value_codec::tagged_int_json;

    fn sample_commitment(total: &str) -> SemanticHostCommitment {
        SemanticHostCommitment {
            probe_id: "probe-exact".to_owned(),
            numeric_profile_id: "bunny.exact/v1".to_owned(),
            numeric_profile_digest: "11".repeat(32),
            trust_snapshot_digest: "22".repeat(32),
            outcome: SemanticProbeOutcome::Success {
                canonical_rows: vec![WireRowOutput {
                    fields: BTreeMap::from([("total".to_owned(), tagged_int_json(total))]),
                    evidence_refs: vec!["run-a:1".to_owned()],
                }],
                result_digest: "33".repeat(32),
                lineage_refs: vec!["run-a:1".to_owned()],
                lineage_digest: "44".repeat(32),
                branch_commitments: None,
            },
        }
    }

    fn sample_telemetry(host: &str, build: &str, elapsed: u64, peak: u64) -> HostRuntimeTelemetry {
        HostRuntimeTelemetry {
            host_label: host.to_owned(),
            build_id: build.to_owned(),
            browser_version: Some("HeadlessChrome/159.0".to_owned()),
            wasm_runner_version: Some("node v26.13.1".to_owned()),
            peak_live_bytes: Some(peak),
            linear_memory_bytes: Some(2_097_152),
            elapsed_micros: elapsed,
            external_network_requests: Some(0),
            csp_violations: Some(0),
        }
    }

    fn sample_host_environment() -> ExamHostEnvironment {
        ExamHostEnvironment {
            native_build_id: "native-test-build".to_owned(),
            wasm_build_sha256: Some("aa".repeat(32)),
            wasm_abi_version: 1,
            wasm_import_count: Some(0),
            wasm_runner_version: Some("node v26.13.1".to_owned()),
            browser_version: Some("HeadlessChrome/159.0".to_owned()),
            wasm_executed: true,
            browser_executed: true,
            peak_memory_regression_ceiling_bytes: 16 * 1024 * 1024,
        }
    }

    #[test]
    fn build_replay_parity_report_rejects_mixed_probe_trust_snapshots() {
        let pinned_trust = "22".repeat(32);
        let other_trust = "99".repeat(32);

        let exact_commitment = sample_commitment("10");
        let mut finite_commitment = sample_commitment("10");
        finite_commitment.probe_id = "probe-finite".to_owned();
        finite_commitment.numeric_profile_id = "ken.binary64.finite/v1".to_owned();
        finite_commitment.trust_snapshot_digest = other_trust.clone();

        let exact_cmp = compare_host_commitments(
            exact_commitment.clone(),
            &[(
                sample_telemetry("browser", "build-1", 10, 50_000),
                exact_commitment,
            )],
        )
        .expect("exact cmp");
        let finite_cmp = compare_host_commitments(
            finite_commitment.clone(),
            &[(
                sample_telemetry("browser", "build-1", 10, 50_000),
                finite_commitment,
            )],
        )
        .expect("finite cmp");
        assert!(exact_cmp.passed);
        assert!(finite_cmp.passed);

        // Oracle: ReplayParityReport::trust_snapshot_digest is pinned across every probe in the report.
        let err = build_replay_parity_report(
            "PR06-T12-mixed-trust",
            &pinned_trust,
            sample_host_environment(),
            vec![exact_cmp, finite_cmp],
            None,
            Vec::new(),
        )
        .expect_err("mixed-snapshot probe list must be rejected");
        assert_eq!(err.code, WasmErrorCode::InvalidRequest);
        assert!(
            err.message.contains("probe-finite")
                && err.message.contains("trust_snapshot_digest")
                && err.message.contains(&pinned_trust)
                && err.message.contains(&other_trust),
            "expected actionable trust_snapshot_digest mismatch error, got: {}",
            err.message
        );
    }

    #[test]
    fn build_replay_parity_report_accepts_multiple_probes_sharing_pinned_trust_snapshot() {
        let pinned_trust = "22".repeat(32);

        let exact_commitment = sample_commitment("10");
        let mut second_commitment = sample_commitment("20");
        second_commitment.probe_id = "probe-exact-2".to_owned();

        let cmp_a = compare_host_commitments(
            exact_commitment.clone(),
            &[(
                sample_telemetry("browser", "build-1", 10, 50_000),
                exact_commitment,
            )],
        )
        .expect("cmp_a");
        let cmp_b = compare_host_commitments(
            second_commitment.clone(),
            &[(
                sample_telemetry("browser", "build-1", 12, 60_000),
                second_commitment,
            )],
        )
        .expect("cmp_b");

        let report = build_replay_parity_report(
            "PR06-T12-shared-trust",
            &pinned_trust,
            sample_host_environment(),
            vec![cmp_a, cmp_b],
            None,
            Vec::new(),
        )
        .expect("shared-snapshot probes must succeed");
        assert!(report.overall_passed);
        assert_eq!(report.trust_snapshot_digest, pinned_trust);
        assert_eq!(report.probes.len(), 2);
    }

    #[test]
    fn telemetry_changes_leave_semantic_digest_invariant() {
        let c = sample_commitment("10");
        let cmp1 = compare_host_commitments(
            c.clone(),
            &[(
                sample_telemetry("browser", "build-1", 10, 50_000),
                c.clone(),
            )],
        )
        .expect("cmp1");
        let cmp2 = compare_host_commitments(
            c.clone(),
            &[(
                sample_telemetry("browser", "build-2", 999_999, 150_000),
                c.clone(),
            )],
        )
        .expect("cmp2");
        assert!(cmp1.passed);
        assert!(cmp2.passed);
        assert_eq!(cmp1.semantic_identity_digest, cmp2.semantic_identity_digest);
    }

    #[test]
    fn semantic_divergence_fails_closed_with_reason() {
        let expected = sample_commitment("10");
        let observed = sample_commitment("11");
        let cmp = compare_host_commitments(
            expected,
            &[(sample_telemetry("browser", "build-1", 10, 50_000), observed)],
        )
        .expect("cmp");
        assert!(!cmp.passed);
        assert!(!cmp.host_verdicts[0].matches_reference);
        assert!(
            cmp.host_verdicts[0]
                .divergence_reason
                .as_deref()
                .is_some_and(|r| r.contains("canonical_rows"))
        );
    }

    #[test]
    fn canonical_jcs_equality_treats_float_zero_and_int_zero_identically() {
        let mut expected = sample_commitment("0");
        expected.numeric_profile_id = "ken.binary64.finite/v1".to_owned();
        if let SemanticProbeOutcome::Success {
            ref mut canonical_rows,
            ..
        } = expected.outcome
        {
            canonical_rows[0].fields.insert(
                "total".to_owned(),
                serde_json::Value::Number(serde_json::Number::from_f64(0.0).expect("f64 0.0")),
            );
        }

        let mut observed = expected.clone();
        if let SemanticProbeOutcome::Success {
            ref mut canonical_rows,
            ..
        } = observed.outcome
        {
            canonical_rows[0]
                .fields
                .insert("total".to_owned(), serde_json::json!(0));
        }

        let cmp = compare_host_commitments(
            expected,
            &[(sample_telemetry("browser", "build-1", 10, 50_000), observed)],
        )
        .expect("cmp");
        assert!(cmp.passed);
        assert!(cmp.host_verdicts[0].matches_reference);
    }
}
