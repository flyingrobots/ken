//! Separately launched trusted connected reader (`RFC 13` §5, `PR08`, `T13`).
//!
//! This module owns:
//! - Strict local-only provider configuration (`ken.local-provider-config/v1`) with
//!   explicit single-provider Parley-vous scope (no automatic discovery, no following
//!   endpoints embedded inside imported carriers).
//! - Hexagonal source comparison port [`ParleySourcePort`] and read-only local
//!   adapter [`LocalParleyProviderAdapter`].
//! - Stateful [`TrustedReaderSession`] that imports checked `.ken` or `.html`
//!   carriers strictly as data (zero script/WASM execution), preserves the original
//!   pinned investigation immutably, reports distinct [`SourceStatus`] values,
//!   computes separate fresh-cut investigations on verified source advances, and
//!   never leaks private source coordinates or credentials.

pub mod config;
pub mod parley_adapter;
pub mod port;
pub mod session;

use std::path::{Path, PathBuf};

use ken_bundle::BundleKindV2;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use config::{
    LOCAL_PROVIDER_CONFIG_VERSION, LocalProviderConfig, LocalProviderFileSpec,
    LocalSourceAuthority, SecretCredential, is_local_source_authorized,
    load_local_provider_config_path, parse_local_provider_config_json,
    validate_local_provider_config,
};
pub use parley_adapter::LocalParleyProviderAdapter;
pub use port::{ParleyLiveSnapshot, ParleySourceError, ParleySourcePort};
pub use session::{
    ProtectedExportInputs, TrustedReaderSession, export_fresh_carrier_to_path,
    export_fresh_carrier_to_path_protected,
};

use crate::verify::{
    CarrierEnvelope, CarrierFormat, RecipientVerifyPolicy, VerificationReport, VerifyError,
    VerifyLimits,
};

/// Wire version tag for canonical connected trusted-reader reports (`PR08`, `T13`).
pub const CONNECTED_READ_REPORT_VERSION: &str = "ken.connected-read-report/v1";

/// Distinct live-source comparison status reported separately from offline replay (`PR08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SourceStatus {
    /// Local source was not consulted (offline-only mode).
    OfflineOnly,
    /// Local authorized source matched the pinned cut exactly.
    Matched,
    /// Local authorized source verified the pinned prefix and carried appended events.
    Advanced,
    /// Local authority denied access; zero private source coordinates disclosed.
    Denied,
    /// Configured local source was unreachable or disconnected.
    Disconnected,
    /// Live source contradicted the pinned prefix or cut integrity rules.
    Diverged,
}

/// Resource limits enforced by the connected trusted reader before decoding or allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectedReadLimits {
    /// Underlying offline carrier verification limits.
    pub verify: VerifyLimits,
    /// Maximum byte size of a local provider configuration JSON file.
    pub max_provider_config_bytes: usize,
    /// Maximum byte size of any single live Parley-vous JSONL file.
    pub max_source_file_bytes: usize,
    /// Maximum combined byte size across all live Parley-vous files.
    pub max_total_source_bytes: usize,
    /// Maximum number of unique `(run, seq)` records scanned from the live cut.
    pub max_source_records: usize,
}

impl Default for ConnectedReadLimits {
    fn default() -> Self {
        Self {
            verify: VerifyLimits::default(),
            max_provider_config_bytes: 512 * 1024,
            max_source_file_bytes: 16 * 1024 * 1024,
            max_total_source_bytes: 64 * 1024 * 1024,
            max_source_records: 250_000,
        }
    }
}

/// Immutable summary of the imported and offline-verified pinned investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedInvestigationSummary {
    /// Canonical `ken.investigation-bundle/v2` `artifactDigest` (never mutated).
    pub artifact_digest: String,
    /// SHA-256 hex digest of the canonical `.ken` v2 carrier bytes.
    pub carrier_sha256: String,
    /// Container envelope metadata (`ken` vs `html`, shell/distribution digests).
    pub carrier_envelope: CarrierEnvelope,
    /// Bundle kind (`baseline` or `branch`).
    pub bundle_kind: BundleKindV2,
    /// Parent `artifactDigest` when `bundle_kind == Branch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_digest: Option<String>,
    /// Verified pinned observed cut identity (`cut_id`).
    pub pinned_cut_id: String,
    /// Verified pinned observed cut manifest digest.
    pub pinned_cut_manifest_digest: String,
    /// Verified pinned result digest.
    pub pinned_result_digest: String,
    /// Verified pinned lineage digest.
    pub pinned_lineage_digest: String,
    /// Full offline verification report from the data-only `T09` verifier.
    pub offline_verification: VerificationReport,
}

/// Structured comparison summary between the pinned cut and the fresh cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CutDeltaSummary {
    /// Pinned observed cut identity.
    pub pinned_cut_id: String,
    /// Fresh observed cut identity.
    pub fresh_cut_id: String,
    /// Total bytes appended on pinned files beyond their committed prefixes.
    pub appended_bytes: u64,
    /// Number of newly added files in the live cut not present in the pinned cut.
    pub new_file_count: usize,
    /// Number of additional unique `(run, seq)` records in the live cut.
    pub appended_record_count: usize,
    /// `true` iff the canonical result digest changed between pinned and fresh cuts.
    pub result_changed: bool,
    /// `true` iff the canonical lineage digest changed between pinned and fresh cuts.
    pub lineage_changed: bool,
    /// Optional canonical `ken-delta` Silver delta digest when compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silver_delta_digest: Option<String>,
    /// Optional Silver transition count from `ken-delta`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silver_transition_count: Option<usize>,
}

/// Separate investigation computed over a verified advanced live cut (`PR08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FreshCutInvestigation {
    /// Separate `ken.investigation-bundle/v2` `artifactDigest` for the fresh cut.
    pub artifact_digest: String,
    /// Preserved original pinned `artifactDigest` this fresh cut was compared against.
    pub compared_against_artifact_digest: String,
    /// Distinct fresh cut identity (`cut_id`).
    pub cut_id: String,
    /// Distinct fresh cut manifest digest.
    pub cut_manifest_digest: String,
    /// Fresh coverage decision digest under current local authority.
    pub coverage_decision_digest: String,
    /// Fresh baseline derivation receipt digest.
    pub derivation_digest: String,
    /// Fresh canonical `ken.derivation-result/v1` digest.
    pub result_digest: String,
    /// Fresh canonical `ken.branch-lineage/v1` digest.
    pub lineage_digest: String,
    /// Number of output rows in the fresh investigation.
    pub row_count: usize,
    /// Structured comparison delta against the pinned cut.
    pub delta: CutDeltaSummary,
}

/// Distinct live-source comparison facts separated from offline replay (`PR08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceComparisonFacts {
    /// Distinct live-source comparison status.
    pub source_status: SourceStatus,
    /// `true` iff the pinned investigation's cut prefix verified intact against the live source.
    pub pinned_cut_verified_against_source: bool,
    /// `true` iff the original imported carrier remained completely unmutated.
    pub original_carrier_unchanged: bool,
    /// Redaction-safe status explanation (zero private source coordinates or credentials).
    pub reason: String,
    /// Separate fresh-cut investigation (populated strictly when `source_status == Advanced`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_investigation: Option<FreshCutInvestigation>,
}

/// Append-only transcript entry recorded for every comparison step in a reader session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceCheckTranscriptEntry {
    /// 1-based monotonic sequence index within the reader session.
    pub step: usize,
    /// Distinct live-source status observed at this step.
    pub source_status: SourceStatus,
    /// Unchanged pinned `artifactDigest`.
    pub pinned_artifact_digest: String,
    /// Unchanged pinned `cut_id`.
    pub pinned_cut_id: String,
    /// Fresh cut identity if `source_status == Advanced`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_cut_id: Option<String>,
    /// Fresh `artifactDigest` if `source_status == Advanced`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_artifact_digest: Option<String>,
    /// Always `true`: original carrier was never modified.
    pub original_carrier_unchanged: bool,
    /// Redaction-safe status summary.
    pub reason: String,
}

/// Complete connected trusted-reader report (`ken.connected-read-report/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedReadReport {
    /// Wire version tag (`ken.connected-read-report/v1`).
    pub version: String,
    /// Immutable summary of the imported and offline-verified pinned investigation.
    pub pinned: PinnedInvestigationSummary,
    /// Distinct live-source comparison facts.
    pub source_comparison: SourceComparisonFacts,
    /// Append-only session transcript up to and including this comparison.
    pub source_status_transcript: Vec<SourceCheckTranscriptEntry>,
}

impl ConnectedReadReport {
    /// Returns `true` when offline verification succeeded and live comparison did not fail.
    #[must_use]
    pub const fn passed(&self, require_historical_trust: bool) -> bool {
        if !self
            .pinned
            .offline_verification
            .passed(require_historical_trust)
        {
            return false;
        }
        matches!(
            self.source_comparison.source_status,
            SourceStatus::OfflineOnly | SourceStatus::Matched | SourceStatus::Advanced
        )
    }
}

/// Typed errors emitted by the separately launched trusted connected reader.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReaderError {
    /// Underlying offline carrier verification failed before any live read.
    #[error("offline carrier verification failed: {0}")]
    Verify(#[from] VerifyError),
    /// Imported carrier did not pass offline verification (checked data required).
    #[error("imported carrier failed offline verification and cannot enter connected comparison")]
    UncheckedCarrierRefused,
    /// Invalid local provider configuration.
    #[error("invalid local provider configuration: {detail}")]
    InvalidProviderConfig {
        /// Validation detail.
        detail: String,
    },
    /// Export path would overwrite or mutate the original imported carrier.
    #[error("export refused: destination would mutate the original imported carrier")]
    ExportWouldMutateOriginalCarrier,
    /// Export path would overwrite or mutate a configured input file
    /// (such as a policy file, provider config file, or configured source file).
    #[error("export refused: destination would mutate a configured input file")]
    ExportWouldMutateProtectedInput,
    /// Export failed due to I/O, unsafe path, or bundle build error.
    #[error("fresh investigation export failed: {detail}")]
    ExportFailed {
        /// Failure detail.
        detail: String,
    },
}

/// Options for [`read_and_compare_carrier_path_with_options`].
#[derive(Debug, Clone)]
pub struct ReadComparePathOptions<'a> {
    /// Carrier container format (`Auto`, `Ken`, or `Html`).
    pub format: CarrierFormat,
    /// Require historical trust checks during offline verification.
    pub require_historical_trust: bool,
    /// Optional separate `.ken` export destination written when live source advances.
    pub export_fresh_path: Option<&'a Path>,
    /// Additional configured input file paths (such as `--policy` and `--provider-config`)
    /// that `--export-fresh` must never overwrite or truncate.
    pub protected_input_paths: Vec<PathBuf>,
    /// Resource limits enforced across offline verification and live source reads.
    pub limits: ConnectedReadLimits,
}

/// Opens a carrier from disk strictly as data, verifies offline, optionally compares
/// against a locally configured Parley-vous source, and optionally exports a separate
/// fresh-cut `.ken` carrier on advance while protecting `carrier_path`, all
/// `options.protected_input_paths`, and all configured Parley-vous source files from
/// being overwritten or truncated.
///
/// # Errors
///
/// Returns [`ReaderError`] on carrier verification failure, invalid local provider
/// config, or export refusal/I/O error.
pub fn read_and_compare_carrier_path_with_options(
    carrier_path: &Path,
    policy: &RecipientVerifyPolicy,
    provider_config: Option<&LocalProviderConfig>,
    options: &ReadComparePathOptions<'_>,
) -> Result<ConnectedReadReport, ReaderError> {
    let mut protected = ProtectedExportInputs::for_original_carrier(Some(carrier_path));
    for path in &options.protected_input_paths {
        protected.add_protected_path(path.clone());
    }
    if let Some(cfg) = provider_config {
        protected.add_provider_source_files(cfg);
    }

    if let Some(dest) = options.export_fresh_path {
        session::check_export_destination_not_protected(&protected, dest)?;
    }

    let mut reader_session = TrustedReaderSession::open_carrier_path(
        carrier_path,
        options.format,
        policy,
        options.require_historical_trust,
        options.limits,
    )?;

    let report = match provider_config {
        Some(cfg) => {
            let adapter = LocalParleyProviderAdapter::from_config(cfg);
            reader_session.compare_with_source(cfg, &adapter)?
        }
        None => reader_session.offline_report(),
    };

    if let (Some(dest), Some(fresh_bytes)) = (
        options.export_fresh_path,
        reader_session.last_fresh_carrier_bytes(),
    ) {
        export_fresh_carrier_to_path_protected(&protected, dest, fresh_bytes)?;
    }

    Ok(report)
}

/// Top-level convenience entry point: opens a carrier from disk strictly as data,
/// verifies offline, optionally compares against a locally configured Parley-vous
/// source, and optionally exports a separate fresh-cut `.ken` carrier on advance.
///
/// Automatically protects `carrier_path` and all explicitly configured source files
/// in `provider_config`. Callers with additional input files on disk (such as policy
/// or provider config JSON files) should use [`read_and_compare_carrier_path_with_options`].
///
/// # Errors
///
/// Returns [`ReaderError`] on carrier verification failure, invalid local provider
/// config, or export refusal/I/O error.
pub fn read_and_compare_carrier_path(
    carrier_path: &Path,
    format: CarrierFormat,
    policy: &RecipientVerifyPolicy,
    provider_config: Option<&LocalProviderConfig>,
    require_historical_trust: bool,
    export_fresh_path: Option<&Path>,
    limits: ConnectedReadLimits,
) -> Result<ConnectedReadReport, ReaderError> {
    let options = ReadComparePathOptions {
        format,
        require_historical_trust,
        export_fresh_path,
        protected_input_paths: Vec::new(),
        limits,
    };
    read_and_compare_carrier_path_with_options(carrier_path, policy, provider_config, &options)
}
