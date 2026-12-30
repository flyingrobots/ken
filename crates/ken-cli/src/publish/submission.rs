//! File-backed `ken publish submit` execution and restricted privileged audit log
//! persistence (`RFC 12` §6, `DC08`, `U13`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ken_bundle::publisher::{
    AdapterInterface, AnalysisLimits, ApprovedColumnSpec, AtomicFileDeliverySink, AuditEntryMeta,
    BranchValueBasis, CandidateCellComponent, CandidateCellRole, CandidateQuerySpec,
    CatalogPairBinding, CellResolutionRequest, CheckedCellAnchor, CommitCandidateInput,
    ContributionRecord, DisclosureClassifier, DisclosureContext, DisclosureDecision,
    ExactContributionBounds, HistoryAvailability, HistoryQueryRequest, HistoryResolutionOutcome,
    HistoryWatermarkCheck, KnownUnitDisclosure, ManagedPublicResponse, ManagedPublicationGate,
    OverlapResolution, PreaggregationMode, PrivilegedAuditLog, PrivilegedAuditReason,
    PrivilegedAuditRecord, ProjectedScalar, ProjectionOutcome, ProjectionRequest, ProjectionSpec,
    ProtectedUnitKey, ProtectionUnitSpec, PublicationTarget, QueryAccessState, RedactedPublicLog,
    ReleaseAuthRequest, ReleaseCoverageBinding, ReleaseMode, ReleasePolicy, ReleaseVerdict,
    RendererApproval, RestrictedCompositionInput, SessionExportState, SourceFanout,
    StagedCandidateInput, StagedCarrierKind, StagedProjection, StagingBlockReason, StagingLimits,
    StagingOutcome, StagingRequest, StagingTarget, SubmitterSecret, SurfaceAttachment, SurfaceKind,
    UnitKeyValue, UnitMapping, UnitResolutionOutcome, build_bundle_v2_from_staged_projection,
    build_projected_claim, resolve_cell_contributions, resolve_history_snapshot, stage_publication,
};
use ken_bundle::{
    BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HtmlCarrierProfile,
    HtmlShellSpec, PortableBundleV2, export_bundle_v2,
};
use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use ken_catalog::{CheckedCatalogPair, EvidenceRole, load_checked_catalog_pair_json};
use ken_compiler::evidence::ObservationKind;
use ken_compiler::trust::UtcTimestamp;
use ken_compiler::{
    AdmittedPlan, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField,
    QueryIr, QueryNode, RelationRef, SemanticType, query_ir_digest_hex,
};
use ken_exec::receipt::{ExecutionMetadata, emit_derivation_receipt};
use ken_exec::{
    CHECKED_EXECUTION_RECEIPT_DOMAIN, CHECKED_EXECUTION_RECEIPT_VERSION, CheckedExecutionReceipt,
    CheckedExecutionResult, ExecContext, Row, Value, verify_checked_execution_receipt,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};
use serde::Deserialize;
use serde_json::{Value as JsonValue, json};

use crate::verify::io::read_regular_file_bounded;

use super::adapter::{CANONICAL_BLOCKED_JSON, CliManagedPublishRequest, ManagedCliPublisher};
use super::config::{
    MANAGED_PUBLISH_REQUEST_VERSION, ManagedPublishCliConfig, ManagedPublishCliError,
    ManagedPublishLimits, map_verify_io_err,
};

const AUDIT_LOCK_MAX_ATTEMPTS: usize = 500;
const AUDIT_LOCK_RETRY_DELAY: Duration = Duration::from_millis(5);
const AUDIT_EXPORT_RECOVERY_NOTICE: &str =
    "privileged audit log export failed after commit or delivery; operator recovery required";

static IN_PROCESS_AUDIT_LOCKS: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>> =
    Mutex::new(BTreeMap::new());

/// Outcome of executing a file-backed `ken publish submit` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliSubmissionOutcome {
    /// Uniform public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Redacted public operational log entry.
    pub public_log: RedactedPublicLog,
    /// Canonical JCS JSON written to stdout.
    pub stdout_json: String,
    /// `true` iff approved and delivered to `--out`.
    pub success: bool,
    /// Committed delivery intent identifier (present strictly on `Allowed`).
    pub committed_intent_id: Option<String>,
    /// Bytes written to the sink during this invocation (`0` on pre-handoff refusals).
    pub delivered_bytes_count: u64,
    /// `true` iff a configured `--audit-log` file was durably persisted.
    pub audit_log_persisted: bool,
    /// Redacted operator-recovery warning when `--audit-log` export failed after commit
    /// or partial delivery (never echoed into `public_response` or `stdout_json`).
    pub audit_export_error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireAdmissionEvidence {
    coverage_established: bool,
    #[serde(default)]
    coverage_decision_digest: Option<String>,
    #[serde(default)]
    footprint_digest: Option<String>,
    operation_kind: String,
    source_cut_digests: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireApprovedColumn {
    source_field: String,
    public_label: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireProjectionSpec {
    public_relation: String,
    #[serde(default)]
    approved_labels: Vec<WireApprovedColumn>,
    approved_measures: Vec<WireApprovedColumn>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireContributionRecord {
    grain_id: String,
    unit_keys: BTreeMap<String, Option<String>>,
    contribution_minor_units: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRestrictedCell {
    component_id: String,
    cell_id: String,
    #[serde(default = "default_baseline_role")]
    role: CandidateCellRole,
    #[serde(default)]
    public_labels: BTreeMap<String, String>,
    records: Vec<WireContributionRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireKnownUnit {
    unit_keys: BTreeMap<String, Option<String>>,
    #[serde(default)]
    known_contribution_minor_units: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRestrictedComposition {
    cut_digest: String,
    measure_name: String,
    time_basis: String,
    unit_domain: String,
    unit_key_fields: Vec<String>,
    candidate_cells: Vec<WireRestrictedCell>,
    #[serde(default)]
    additional_known_units: Vec<WireKnownUnit>,
}

const fn default_baseline_role() -> CandidateCellRole {
    CandidateCellRole::Baseline
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WirePublishRequest {
    version: String,
    request_id: String,
    submitter_id: String,
    #[serde(default)]
    submitter_credential: Option<String>,
    artifact_name: String,
    session_export_authorized: bool,
    policy_id: String,
    policy_revision: u64,
    principal: String,
    audience: String,
    purpose: String,
    destination: String,
    operation: String,
    provider_namespace: String,
    scope: String,
    mode: ReleaseMode,
    requested_fields: BTreeSet<String>,
    #[serde(default)]
    requested_relationships: BTreeSet<String>,
    #[serde(default)]
    requested_transformations: BTreeSet<String>,
    output_shape: String,
    template: String,
    #[serde(default)]
    distribution_conditions: BTreeSet<String>,
    /// Historical request timestamp kept separate from live trusted authorization time.
    #[serde(default)]
    evaluated_at_epoch_secs: Option<i64>,
    #[serde(default)]
    overlap_resolution: Option<OverlapResolution>,
    #[serde(default)]
    history_availability: Option<HistoryAvailability>,
    #[serde(default)]
    active_review_triggers: BTreeSet<String>,
    base_catalog_path: String,
    companion_catalog_path: String,
    declared_composition_domain: String,
    carrier_kind: StagedCarrierKind,
    bundle_label: String,
    #[serde(default)]
    bundle_note: Option<String>,
    #[serde(default)]
    protected_markers: BTreeSet<String>,
    #[serde(default)]
    admission: Option<WireAdmissionEvidence>,
    #[serde(default)]
    result_rows: Vec<BTreeMap<String, JsonValue>>,
    #[serde(default)]
    projection: Option<WireProjectionSpec>,
    #[serde(default)]
    restricted_composition: Option<WireRestrictedComposition>,
}

struct ResolvedAdmission {
    query_access: QueryAccessState,
    coverage: ReleaseCoverageBinding,
    source_cut_digests: BTreeSet<String>,
}

struct ResolvedRestricted {
    composition: RestrictedCompositionInput,
    cell_anchors: BTreeMap<BTreeMap<String, ProjectedScalar>, CheckedCellAnchor>,
}

struct StagedCliArtifacts {
    staging_outcome: Option<StagingOutcome>,
    staged_projection: Option<StagedProjection>,
}

struct AuditLogLockGuard {
    path: PathBuf,
}

impl Drop for AuditLogLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Executes a file-backed `ken publish submit` request through [`ManagedCliPublisher`]
/// and [`AtomicFileDeliverySink`] using the system wall clock as the trusted authorization clock.
///
/// Enforces opt-in gate enablement, publisher-only submitter authentication, and
/// restricted-aggregate explicit approval BEFORE reading catalogs or opening the store
/// so unauthenticated callers cannot probe private policy state (`RFC 12` §6, `DC08`).
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unsafe CLI paths (`O_NOFOLLOW`, symlink, FIFO,
/// byte ceiling, existing output target), malformed CLI wire JSON, or when an already-delivered
/// replay does not create `output_path`. All policy, disclosure, auth, and staging refusals
/// return `Ok(CliSubmissionOutcome { success: false, .. })` with uniform `RELEASE_BLOCKED`.
pub fn run_cli_submission_from_path(
    config: &ManagedPublishCliConfig,
    request_path: &Path,
    output_path: &Path,
    credential_override: Option<&SubmitterSecret>,
    audit_log_path: Option<&Path>,
    limits: ManagedPublishLimits,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    let trusted_now_epoch_secs = current_trusted_epoch_secs()?;
    run_cli_submission_from_path_at(
        config,
        request_path,
        output_path,
        credential_override,
        audit_log_path,
        trusted_now_epoch_secs,
        limits,
    )
}

/// Executes a file-backed `ken publish submit` request using an explicitly injected trusted
/// authorization timestamp (`trusted_now_epoch_secs`) instead of the request JSON's historical
/// timestamp (`RFC 12` §6, `DC08`, `U13`).
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unsafe CLI paths, malformed wire JSON, or when an
/// `AlreadyDelivered` replay fails to materialize `output_path`. If privileged audit export fails
/// *after* commit or partial delivery, the authoritative [`CliSubmissionOutcome`] is preserved
/// with `audit_log_persisted = false` and `audit_export_error = Some(...)`.
pub fn run_cli_submission_from_path_at(
    config: &ManagedPublishCliConfig,
    request_path: &Path,
    output_path: &Path,
    credential_override: Option<&SubmitterSecret>,
    audit_log_path: Option<&Path>,
    trusted_now_epoch_secs: i64,
    limits: ManagedPublishLimits,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    run_cli_submission_with_lock_policy(
        config,
        request_path,
        output_path,
        credential_override,
        audit_log_path,
        trusted_now_epoch_secs,
        limits,
        AUDIT_LOCK_MAX_ATTEMPTS,
        AUDIT_LOCK_RETRY_DELAY,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal submission driver parameterized for deterministic lock-retry testing"
)]
fn run_cli_submission_with_lock_policy(
    config: &ManagedPublishCliConfig,
    request_path: &Path,
    output_path: &Path,
    credential_override: Option<&SubmitterSecret>,
    audit_log_path: Option<&Path>,
    trusted_now_epoch_secs: i64,
    limits: ManagedPublishLimits,
    lock_max_attempts: usize,
    lock_retry_delay: Duration,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    validate_output_path_safe(output_path)?;
    audit_log_path
        .map(validate_audit_log_path_safe)
        .transpose()?;
    let wire = load_wire_request(request_path, limits)?;

    let audit_secret = config
        .audit_access_secret
        .clone()
        .unwrap_or_else(|| SubmitterSecret::new("internal-audit-sealed"));
    let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
    let presented_secret = credential_override.cloned().unwrap_or_else(|| {
        SubmitterSecret::new(wire.submitter_credential.clone().unwrap_or_default())
    });

    if let Some(early_reason) = preflight_cli_submission(config, &wire, &presented_secret) {
        return finalize_blocked_submission(
            &mut audit_log,
            audit_log_path,
            &audit_secret,
            &wire,
            trusted_now_epoch_secs,
            early_reason,
            lock_max_attempts,
            lock_retry_delay,
        );
    }

    let publisher = ManagedCliPublisher::from_config(config)?;
    let Some(gate) = publisher.gate() else {
        return finalize_blocked_submission(
            &mut audit_log,
            audit_log_path,
            &audit_secret,
            &wire,
            trusted_now_epoch_secs,
            PrivilegedAuditReason::ManagedPublishingDisabled,
            lock_max_attempts,
            lock_retry_delay,
        );
    };

    execute_staged_cli_publish(
        &publisher,
        gate,
        wire,
        &presented_secret,
        output_path,
        audit_log_path,
        &mut audit_log,
        &audit_secret,
        trusted_now_epoch_secs,
        limits,
        lock_max_attempts,
        lock_retry_delay,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "executes catalog loading, staging, atomic delivery, and locked audit export after preflight"
)]
fn execute_staged_cli_publish(
    publisher: &ManagedCliPublisher,
    gate: &ManagedPublicationGate,
    wire: WirePublishRequest,
    presented_secret: &SubmitterSecret,
    output_path: &Path,
    audit_log_path: Option<&Path>,
    audit_log: &mut PrivilegedAuditLog,
    audit_secret: &SubmitterSecret,
    trusted_now_epoch_secs: i64,
    limits: ManagedPublishLimits,
    lock_max_attempts: usize,
    lock_retry_delay: Duration,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    let catalog_pair = load_catalog_pair_bounded(&wire, limits)?;
    let admission = resolve_verified_admission(&wire);
    let auth_request =
        build_auth_request_from_wire(&wire, &catalog_pair, &admission, trusted_now_epoch_secs)?;
    let history_request = build_history_request_from_wire(&wire);
    let query_spec = build_query_spec_from_wire(&wire, &catalog_pair);
    let resolved_restricted = resolve_restricted_composition_from_wire(gate, &wire)?;
    let staged_artifacts = stage_cli_candidate(
        gate,
        &catalog_pair,
        &auth_request,
        &history_request,
        &query_spec,
        &admission,
        resolved_restricted.as_ref(),
        &wire,
        trusted_now_epoch_secs,
    );
    let staged_input = match &staged_artifacts.staging_outcome {
        Some(StagingOutcome::Staged(c)) => StagedCandidateInput::Staged(c),
        Some(blocked @ StagingOutcome::Blocked { .. }) => StagedCandidateInput::Blocked(blocked),
        None => StagedCandidateInput::NotReached,
    };

    let queries = [query_spec];
    let empty_labels = BTreeMap::new();
    let candidate = build_commit_candidate(
        &wire,
        &auth_request,
        &catalog_pair,
        &queries,
        &empty_labels,
        &admission,
        &history_request,
        staged_input,
        staged_artifacts.staged_projection.as_ref(),
        resolved_restricted.as_ref().map(|r| &r.composition),
        trusted_now_epoch_secs,
    );

    let mut audit_file = audit_log_path
        .map(open_privileged_audit_file_for_append)
        .transpose()?;

    let session_export = auth_request.session_export;
    let mut sink = AtomicFileDeliverySink::new(&wire.destination, output_path);
    let outcome = publisher.publish(
        &CliManagedPublishRequest {
            submitter_id: wire.submitter_id,
            submitter_credential: presented_secret,
            session_export,
            candidate,
        },
        &mut sink,
        audit_log,
    );

    finalize_post_publish_outcome(
        outcome,
        &sink,
        output_path,
        audit_log,
        audit_secret,
        audit_log_path,
        audit_file.as_mut(),
        lock_max_attempts,
        lock_retry_delay,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "preserves committed delivery on post-publish audit failure and enforces CR-5 target materialization"
)]
fn finalize_post_publish_outcome(
    outcome: super::adapter::CliPublishOutcome,
    sink: &AtomicFileDeliverySink,
    output_path: &Path,
    audit_log: &PrivilegedAuditLog,
    audit_secret: &SubmitterSecret,
    audit_log_path: Option<&Path>,
    audit_file: Option<&mut File>,
    lock_max_attempts: usize,
    lock_retry_delay: Duration,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    let committed_or_delivered =
        outcome.committed_intent_id.is_some() || outcome.delivered_bytes_count > 0;
    let (audit_log_persisted, audit_export_error) = match (audit_log_path, audit_file) {
        (Some(log_path), Some(file)) => {
            match persist_audit_log_to_file_locked(
                audit_log,
                audit_secret,
                log_path,
                file,
                lock_max_attempts,
                lock_retry_delay,
            ) {
                Ok(()) => (true, None),
                Err(_) if committed_or_delivered => {
                    (false, Some(AUDIT_EXPORT_RECOVERY_NOTICE.to_owned()))
                }
                Err(err) => return Err(err),
            }
        }
        _ => (false, None),
    };

    if outcome.public_response.is_allowed()
        && (sink.write_invocations() == 0 || !is_regular_non_symlink(output_path))
    {
        return Err(ManagedPublishCliError::AlreadyDeliveredTargetMissing);
    }

    Ok(CliSubmissionOutcome {
        success: outcome.exit_code == 0,
        public_response: outcome.public_response,
        public_log: outcome.public_log,
        stdout_json: outcome.stdout_json,
        committed_intent_id: outcome.committed_intent_id,
        delivered_bytes_count: outcome.delivered_bytes_count,
        audit_log_persisted,
        audit_export_error,
    })
}

/// Appends privileged audit records to a restricted (`0o600`, non-symlink) JSONL audit file,
/// serialized across concurrent threads and OS processes via an exclusive sidecar lock file.
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unsafe path or I/O failure.
pub fn append_privileged_audit_records_path(
    path: &Path,
    records: &[PrivilegedAuditRecord],
) -> Result<(), ManagedPublishCliError> {
    validate_audit_log_path_safe(path)?;
    with_audit_log_lock(
        path,
        AUDIT_LOCK_MAX_ATTEMPTS,
        AUDIT_LOCK_RETRY_DELAY,
        || {
            let mut file = open_privileged_audit_file_for_append(path)?;
            write_privileged_audit_records_to_file(&mut file, records)
        },
    )
}

fn current_trusted_epoch_secs() -> Result<i64, ManagedPublishCliError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ManagedPublishCliError::Io)?;
    i64::try_from(dur.as_secs()).map_err(|_| ManagedPublishCliError::Io)
}

fn audit_lock_path(audit_log_path: &Path) -> PathBuf {
    let mut os: OsString = audit_log_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn per_path_audit_mutex(lock_path: &Path) -> Arc<Mutex<()>> {
    let mut map = IN_PROCESS_AUDIT_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(
        map.entry(lock_path.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

fn with_audit_log_lock<T>(
    audit_log_path: &Path,
    max_attempts: usize,
    retry_delay: Duration,
    op: impl FnOnce() -> Result<T, ManagedPublishCliError>,
) -> Result<T, ManagedPublishCliError> {
    let lock_path = audit_lock_path(audit_log_path);
    let path_mutex = per_path_audit_mutex(&lock_path);
    let _in_process = path_mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _file_lock = acquire_audit_log_file_lock(&lock_path, max_attempts, retry_delay)?;
    op()
}

fn acquire_audit_log_file_lock(
    lock_path: &Path,
    max_attempts: usize,
    retry_delay: Duration,
) -> Result<AuditLogLockGuard, ManagedPublishCliError> {
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        if let Ok(meta) = fs::symlink_metadata(lock_path)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(ManagedPublishCliError::UnsafePath {
                reason: "audit log lock path must not be a symlink or non-regular file",
            });
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(
                crate::verify::io::UNIX_O_NOFOLLOW | crate::verify::io::UNIX_O_NONBLOCK,
            );
        }

        match opts.open(lock_path) {
            Ok(_file) => {
                return Ok(AuditLogLockGuard {
                    path: lock_path.to_path_buf(),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if attempt + 1 < attempts && !retry_delay.is_zero() {
                    thread::sleep(retry_delay);
                }
            }
            Err(_) => return Err(ManagedPublishCliError::Io),
        }
    }
    Err(ManagedPublishCliError::Io)
}

fn open_privileged_audit_file_for_append(path: &Path) -> Result<File, ManagedPublishCliError> {
    if path.as_os_str().is_empty() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log path must not be empty",
        });
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log path must be a regular non-symlink file",
        });
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::verify::io::UNIX_O_NOFOLLOW | crate::verify::io::UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|_| ManagedPublishCliError::Io)?;
    let meta = file.metadata().map_err(|_| ManagedPublishCliError::Io)?;
    if !meta.is_file() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log descriptor must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(ManagedPublishCliError::UnsafePath {
                reason: "audit log file must not have group or world permissions",
            });
        }
    }
    Ok(file)
}

fn write_privileged_audit_records_to_file(
    file: &mut File,
    records: &[PrivilegedAuditRecord],
) -> Result<(), ManagedPublishCliError> {
    if records.is_empty() {
        return Ok(());
    }
    let mut batch_buf = Vec::new();
    for rec in records {
        let val = serde_json::to_value(rec).map_err(|_| ManagedPublishCliError::Io)?;
        let line = canonicalize_value_jcs(&val).map_err(|_| ManagedPublishCliError::Io)?;
        batch_buf.extend_from_slice(&line);
        batch_buf.push(b'\n');
    }
    file.write_all(&batch_buf)
        .map_err(|_| ManagedPublishCliError::Io)?;
    file.sync_all().map_err(|_| ManagedPublishCliError::Io)?;
    Ok(())
}

/// Reads privileged audit records from a restricted JSONL file after verifying separate
/// audit access authority.
///
/// # Errors
///
/// Returns [`ManagedPublishCliError`] on unauthorized credential, unsafe path, or invalid JSON.
pub fn read_privileged_audit_records_path(
    config: &ManagedPublishCliConfig,
    audit_log_path: &Path,
    presented_audit_secret: &SubmitterSecret,
    limits: ManagedPublishLimits,
) -> Result<Vec<PrivilegedAuditRecord>, ManagedPublishCliError> {
    if !config
        .to_gate_config()
        .verify_audit_access(presented_audit_secret)
    {
        return Err(ManagedPublishCliError::Unauthorized);
    }
    let bytes = read_regular_file_bounded(
        audit_log_path,
        limits.max_audit_log_bytes,
        "privileged_audit_log_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ManagedPublishCliError::Io)?;
    let mut records = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: PrivilegedAuditRecord =
            serde_json::from_str(trimmed).map_err(|_| ManagedPublishCliError::Io)?;
        records.push(rec);
    }
    Ok(records)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn validate_output_path_safe(output_path: &Path) -> Result<(), ManagedPublishCliError> {
    if output_path.as_os_str().is_empty() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "output path must not be empty",
        });
    }
    match fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(ManagedPublishCliError::UnsafePath {
                    reason: "output path must not be a symlink",
                })
            } else {
                Err(ManagedPublishCliError::UnsafePath {
                    reason: "output path already exists; refusing overwrite",
                })
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ManagedPublishCliError::Io),
    }
}

fn validate_audit_log_path_safe(path: &Path) -> Result<(), ManagedPublishCliError> {
    if path.as_os_str().is_empty() {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log path must not be empty",
        });
    }
    let lock_path = audit_lock_path(path);
    if let Ok(lock_meta) = fs::symlink_metadata(&lock_path)
        && (lock_meta.file_type().is_symlink() || !lock_meta.is_file())
    {
        return Err(ManagedPublishCliError::UnsafePath {
            reason: "audit log lock path must not be a symlink or non-regular file",
        });
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ManagedPublishCliError::UnsafePath {
                    reason: "audit log path must be a regular non-symlink file",
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(ManagedPublishCliError::UnsafePath {
                        reason: "audit log file must not have group or world permissions",
                    });
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => validate_audit_parent_dir(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
            Err(ManagedPublishCliError::UnsafePath {
                reason: "audit log parent path must be a directory",
            })
        }
        Err(_) => Err(ManagedPublishCliError::Io),
    }
}

fn validate_audit_parent_dir(path: &Path) -> Result<(), ManagedPublishCliError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::metadata(parent) {
            Ok(parent_meta) if parent_meta.is_dir() => {}
            Ok(_) => {
                return Err(ManagedPublishCliError::UnsafePath {
                    reason: "audit log parent path must be a directory",
                });
            }
            Err(parent_err) if parent_err.kind() == std::io::ErrorKind::NotFound => {
                return Err(ManagedPublishCliError::UnsafePath {
                    reason: "audit log parent directory does not exist",
                });
            }
            Err(parent_err) if parent_err.kind() == std::io::ErrorKind::NotADirectory => {
                return Err(ManagedPublishCliError::UnsafePath {
                    reason: "audit log parent path must be a directory",
                });
            }
            Err(_) => return Err(ManagedPublishCliError::Io),
        }
    }
    Ok(())
}

fn preflight_cli_submission(
    config: &ManagedPublishCliConfig,
    wire: &WirePublishRequest,
    presented_secret: &SubmitterSecret,
) -> Option<PrivilegedAuditReason> {
    if !config.enabled {
        return Some(PrivilegedAuditReason::ManagedPublishingDisabled);
    }
    if !config
        .to_gate_config()
        .verify_submitter(&wire.submitter_id, presented_secret)
    {
        return Some(PrivilegedAuditReason::UnauthorizedSubmitter {
            submitter_id: wire.submitter_id.clone(),
        });
    }
    if !wire.session_export_authorized {
        return Some(PrivilegedAuditReason::SessionExportNotAuthorized {
            detail: "session export authorization required prior to managed publication".to_owned(),
        });
    }
    if wire.mode == ReleaseMode::RestrictedAggregate && !config.allow_restricted_aggregate {
        return Some(PrivilegedAuditReason::RestrictedAggregateNotApprovedByOperator);
    }
    None
}

fn load_wire_request(
    request_path: &Path,
    limits: ManagedPublishLimits,
) -> Result<WirePublishRequest, ManagedPublishCliError> {
    let raw_req_bytes = read_regular_file_bounded(
        request_path,
        limits.max_request_bytes,
        "publish_request_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let raw_req = std::str::from_utf8(&raw_req_bytes).map_err(|_| {
        ManagedPublishCliError::InvalidRequest {
            detail: "request file was not valid UTF-8".to_owned(),
        }
    })?;
    parse_wire_request(raw_req)
}

fn parse_wire_request(raw: &str) -> Result<WirePublishRequest, ManagedPublishCliError> {
    if raw.contains('\0') {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "request must not contain NUL bytes".to_owned(),
        });
    }
    let val =
        decode_strict_json(raw.as_bytes()).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "invalid strict JSON in publish request".to_owned(),
        })?;
    let wire: WirePublishRequest =
        serde_json::from_value(val).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "request did not match ken.managed-publish-request/v1 schema".to_owned(),
        })?;
    if wire.version != MANAGED_PUBLISH_REQUEST_VERSION {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: format!(
                "unsupported request version (expected {MANAGED_PUBLISH_REQUEST_VERSION})"
            ),
        });
    }
    if wire.requested_fields.is_empty() {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "requestedFields must contain at least one non-empty field name".to_owned(),
        });
    }
    if wire.requested_fields.iter().any(|f| f.trim().is_empty()) {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "requestedFields must not contain empty or whitespace-only field names"
                .to_owned(),
        });
    }
    validate_wire_admission(wire.admission.as_ref())?;
    validate_wire_restricted(wire.restricted_composition.as_ref())?;
    let _ = wire.evaluated_at_epoch_secs;
    Ok(wire)
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_wire_admission(
    admission: Option<&WireAdmissionEvidence>,
) -> Result<(), ManagedPublishCliError> {
    let Some(adm) = admission else {
        return Ok(());
    };
    if adm.operation_kind.trim().is_empty() {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "admission.operationKind must be non-empty".to_owned(),
        });
    }
    if let Some(d) = adm.coverage_decision_digest.as_deref()
        && !is_valid_sha256_hex(d)
    {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "admission.coverageDecisionDigest must be 64 lowercase hex characters"
                .to_owned(),
        });
    }
    if let Some(d) = adm.footprint_digest.as_deref()
        && !is_valid_sha256_hex(d)
    {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "admission.footprintDigest must be 64 lowercase hex characters".to_owned(),
        });
    }
    for d in &adm.source_cut_digests {
        if !is_valid_sha256_hex(d) {
            return Err(ManagedPublishCliError::InvalidRequest {
                detail: "admission.sourceCutDigests entries must be 64 lowercase hex characters"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_wire_restricted(
    restricted: Option<&WireRestrictedComposition>,
) -> Result<(), ManagedPublishCliError> {
    let Some(rc) = restricted else {
        return Ok(());
    };
    if !is_valid_sha256_hex(&rc.cut_digest) {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "restrictedComposition.cutDigest must be 64 lowercase hex characters"
                .to_owned(),
        });
    }
    if rc.measure_name.trim().is_empty()
        || rc.time_basis.trim().is_empty()
        || rc.unit_domain.trim().is_empty()
        || rc.unit_key_fields.is_empty()
    {
        return Err(ManagedPublishCliError::InvalidRequest {
            detail: "restrictedComposition identifiers and unitKeyFields must be non-empty"
                .to_owned(),
        });
    }
    for cell in &rc.candidate_cells {
        if cell.component_id.trim().is_empty() || cell.cell_id.trim().is_empty() {
            return Err(ManagedPublishCliError::InvalidRequest {
                detail: "restrictedComposition cell componentId and cellId must be non-empty"
                    .to_owned(),
            });
        }
        for rec in &cell.records {
            if rec.contribution_minor_units.parse::<i128>().is_err() {
                return Err(ManagedPublishCliError::InvalidRequest {
                    detail: "restrictedComposition contributionMinorUnits must be a base-10 integer string".to_owned(),
                });
            }
        }
    }
    for ku in &rc.additional_known_units {
        if let Some(val) = ku.known_contribution_minor_units.as_deref()
            && val.parse::<i128>().is_err()
        {
            return Err(ManagedPublishCliError::InvalidRequest {
                detail: "restrictedComposition additionalKnownUnits value must be a base-10 integer string".to_owned(),
            });
        }
    }
    Ok(())
}

fn resolve_verified_admission(wire: &WirePublishRequest) -> ResolvedAdmission {
    let Some(adm) = wire.admission.as_ref() else {
        return ResolvedAdmission {
            query_access: QueryAccessState::RequiresEvidence,
            coverage: ReleaseCoverageBinding {
                query_access: QueryAccessState::RequiresEvidence,
                coverage_decision_digest: None,
                footprint_digest: None,
                operation_kind: None,
            },
            source_cut_digests: BTreeSet::new(),
        };
    };

    let restricted_cut_bound = wire
        .restricted_composition
        .as_ref()
        .is_none_or(|rc| adm.source_cut_digests.contains(&rc.cut_digest));

    let fully_established = adm.coverage_established
        && adm.coverage_decision_digest.is_some()
        && adm.footprint_digest.is_some()
        && !adm.source_cut_digests.is_empty()
        && restricted_cut_bound;

    let query_access = if fully_established {
        QueryAccessState::Established
    } else if !adm.coverage_established {
        QueryAccessState::Denied
    } else {
        QueryAccessState::RequiresEvidence
    };

    ResolvedAdmission {
        query_access,
        coverage: ReleaseCoverageBinding {
            query_access,
            coverage_decision_digest: adm.coverage_decision_digest.clone(),
            footprint_digest: adm.footprint_digest.clone(),
            operation_kind: Some(adm.operation_kind.clone()),
        },
        source_cut_digests: adm.source_cut_digests.clone(),
    }
}

fn load_catalog_pair_bounded(
    wire: &WirePublishRequest,
    limits: ManagedPublishLimits,
) -> Result<CheckedCatalogPair, ManagedPublishCliError> {
    let base_bytes = read_regular_file_bounded(
        Path::new(&wire.base_catalog_path),
        limits.max_catalog_bytes,
        "base_catalog_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let comp_bytes = read_regular_file_bounded(
        Path::new(&wire.companion_catalog_path),
        limits.max_catalog_bytes,
        "companion_catalog_bytes",
    )
    .map_err(|e| map_verify_io_err(&e))?;
    let base_str =
        std::str::from_utf8(&base_bytes).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "base catalog was not valid UTF-8".to_owned(),
        })?;
    let comp_str =
        std::str::from_utf8(&comp_bytes).map_err(|_| ManagedPublishCliError::InvalidRequest {
            detail: "companion catalog was not valid UTF-8".to_owned(),
        })?;
    load_checked_catalog_pair_json(base_str, comp_str).map_err(|_| {
        ManagedPublishCliError::InvalidRequest {
            detail: "base and companion catalog pair failed verification".to_owned(),
        }
    })
}

fn build_auth_request_from_wire(
    wire: &WirePublishRequest,
    catalog_pair: &CheckedCatalogPair,
    admission: &ResolvedAdmission,
    trusted_now_epoch_secs: i64,
) -> Result<ReleaseAuthRequest, ManagedPublishCliError> {
    let catalog_binding =
        CatalogPairBinding::new(catalog_pair.base_digest(), catalog_pair.companion_digest())
            .map_err(|_| ManagedPublishCliError::InvalidRequest {
                detail: "catalog pair binding failed".to_owned(),
            })?;
    let transformations = if wire.requested_transformations.is_empty() {
        BTreeSet::from(["identity".to_owned(), "rename".to_owned()])
    } else {
        wire.requested_transformations.clone()
    };
    let session_export = if wire.session_export_authorized {
        SessionExportState::Authorized
    } else {
        SessionExportState::Denied
    };
    Ok(ReleaseAuthRequest {
        policy_id: wire.policy_id.clone(),
        policy_revision: wire.policy_revision,
        principal: wire.principal.clone(),
        audience: wire.audience.clone(),
        purpose: wire.purpose.clone(),
        destination: wire.destination.clone(),
        operation: wire.operation.clone(),
        catalog_pair: catalog_binding,
        provider_namespace: wire.provider_namespace.clone(),
        scope: wire.scope.clone(),
        mode: wire.mode,
        requested_fields: wire.requested_fields.clone(),
        requested_relationships: wire.requested_relationships.clone(),
        requested_transformations: transformations,
        output_shape: wire.output_shape.clone(),
        template: wire.template.clone(),
        distribution_conditions: wire.distribution_conditions.clone(),
        evaluated_at_epoch_secs: trusted_now_epoch_secs,
        query_access: admission.query_access,
        session_export,
        overlap_resolution: wire
            .overlap_resolution
            .unwrap_or(OverlapResolution::Resolved),
        history_availability: wire
            .history_availability
            .unwrap_or(HistoryAvailability::Available),
        active_review_triggers: wire.active_review_triggers.clone(),
    })
}

fn build_history_request_from_wire(wire: &WirePublishRequest) -> HistoryQueryRequest {
    HistoryQueryRequest {
        target_audience: wire.audience.clone(),
        policy_id: wire.policy_id.clone(),
        policy_revision: wire.policy_revision,
        candidate_composition_domain: wire.declared_composition_domain.clone(),
        candidate_artifact_name: wire.artifact_name.clone(),
        limits: AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        },
        watermark_check: HistoryWatermarkCheck::LedgerOnly,
    }
}

fn semantic_type_for_field(
    catalog_pair: &CheckedCatalogPair,
    relation_name: &str,
    field_id: &str,
) -> SemanticType {
    let physical = catalog_pair
        .base()
        .relations
        .iter()
        .find(|r| r.name == relation_name)
        .and_then(|r| r.fields.iter().find(|f| f.id == field_id))
        .map(|f| f.physical_type.as_str());
    match physical {
        Some("Int64" | "Int" | "ExactInt") => SemanticType::ExactInt,
        Some("Bool" | "Boolean") => SemanticType::Bool,
        Some("Float64") => SemanticType::Binary64Finite,
        _ => SemanticType::String,
    }
}

fn text_contains_protected_marker(text: &str, markers: &BTreeSet<String>) -> bool {
    let lower = text.to_ascii_lowercase();
    markers
        .iter()
        .filter(|m| !m.is_empty())
        .any(|m| lower.contains(&m.to_ascii_lowercase()))
}

fn build_prose_surface_attachment(
    logical_location: &str,
    surface_kind: SurfaceKind,
    text: &str,
    protected_markers: &BTreeSet<String>,
) -> SurfaceAttachment {
    let has_marker = text_contains_protected_marker(text, protected_markers);
    let explicit_roles = if has_marker {
        BTreeSet::from([EvidenceRole::Direct])
    } else {
        BTreeSet::from([EvidenceRole::Public])
    };
    SurfaceAttachment {
        logical_location: logical_location.to_owned(),
        surface_kind,
        source_fields: BTreeSet::new(),
        stable_references: BTreeSet::new(),
        explicit_roles,
        association_label: None,
        unclassified: has_marker,
    }
}

fn build_query_spec_from_wire(
    wire: &WirePublishRequest,
    catalog_pair: &CheckedCatalogPair,
) -> CandidateQuerySpec {
    let mut extra_surfaces = vec![build_prose_surface_attachment(
        "artifact.bundle_label",
        SurfaceKind::Metadata,
        &wire.bundle_label,
        &wire.protected_markers,
    )];
    if let Some(note) = wire.bundle_note.as_deref() {
        extra_surfaces.push(build_prose_surface_attachment(
            "artifact.bundle_note",
            SurfaceKind::BranchNote,
            note,
            &wire.protected_markers,
        ));
    }

    CandidateQuerySpec {
        dataset_id: format!("cli.{}", wire.request_id),
        query: QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Project {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        name: wire.scope.clone(),
                        layer: Layer::Silver,
                        schema_digest: None,
                    },
                }),
                fields: wire
                    .requested_fields
                    .iter()
                    .map(|field| {
                        let sem = semantic_type_for_field(catalog_pair, &wire.scope, field);
                        ProjectedField {
                            alias: field.clone(),
                            expr: Expr::Field {
                                field_id: field.clone(),
                                semantic_type: sem,
                            },
                            semantic_type: sem,
                        }
                    })
                    .collect(),
            },
        },
        hidden_joins: Vec::new(),
        extra_surfaces,
        stable_references: Vec::new(),
    }
}

fn resolve_restricted_composition_from_wire(
    gate: &ManagedPublicationGate,
    wire: &WirePublishRequest,
) -> Result<Option<ResolvedRestricted>, ManagedPublishCliError> {
    let Some(wire_rc) = wire.restricted_composition.as_ref() else {
        return Ok(None);
    };
    let snap = gate
        .worker()
        .store()
        .read_snapshot()
        .map_err(|_| ManagedPublishCliError::StoreUnavailable)?;
    let Some(policy) = snap
        .policy_registry()
        .resolve(&wire.policy_id, wire.policy_revision)
    else {
        return Ok(None);
    };
    let Some(rules) = policy.restricted_aggregate() else {
        return Ok(None);
    };

    let unit_spec =
        ProtectionUnitSpec::new(wire_rc.unit_domain.clone(), wire_rc.unit_key_fields.clone())
            .map_err(|_| ManagedPublishCliError::InvalidRequest {
                detail: "invalid restrictedComposition unitSpec".to_owned(),
            })?;
    let bounds = ExactContributionBounds::new(
        i128::from(rules.contribution_bounds().min_minor_units()),
        i128::from(rules.contribution_bounds().max_minor_units()),
    )
    .map_err(|_| ManagedPublishCliError::InvalidConfig {
        detail: "policy restrictedAggregate contributionBounds invalid".to_owned(),
    })?;

    let mut candidate_cells = Vec::with_capacity(wire_rc.candidate_cells.len());
    let mut cell_anchors = BTreeMap::new();
    for cell in &wire_rc.candidate_cells {
        let (component, anchor) = resolve_restricted_cell(
            wire_rc,
            cell,
            &unit_spec,
            rules.min_distinct_units(),
            bounds,
            policy.analysis_limits(),
        )?;
        if let Some((label_key, cell_anchor)) = anchor {
            cell_anchors.insert(label_key, cell_anchor);
        }
        candidate_cells.push(component);
    }

    let additional_known_units =
        decode_known_unit_disclosures(&unit_spec, &wire_rc.additional_known_units)?;

    Ok(Some(ResolvedRestricted {
        composition: RestrictedCompositionInput {
            cut_digest: wire_rc.cut_digest.clone(),
            measure_name: wire_rc.measure_name.clone(),
            time_basis: wire_rc.time_basis.clone(),
            unit_spec,
            candidate_cells,
            additional_known_units,
        },
        cell_anchors,
    }))
}

type CellAnchorEntry = (BTreeMap<String, ProjectedScalar>, CheckedCellAnchor);

fn resolve_restricted_cell(
    wire_rc: &WireRestrictedComposition,
    cell: &WireRestrictedCell,
    unit_spec: &ProtectionUnitSpec,
    min_distinct_units: u64,
    bounds: ExactContributionBounds,
    limits: AnalysisLimits,
) -> Result<(CandidateCellComponent, Option<CellAnchorEntry>), ManagedPublishCliError> {
    let mut records = Vec::with_capacity(cell.records.len());
    for rec in &cell.records {
        let val: i128 = rec.contribution_minor_units.parse().map_err(|_| {
            ManagedPublishCliError::InvalidRequest {
                detail: "invalid contributionMinorUnits integer".to_owned(),
            }
        })?;
        let mapped = rec
            .unit_keys
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_ref().map(|s| UnitKeyValue::String(s.clone())),
                )
            })
            .collect();
        records.push(ContributionRecord {
            grain_id: rec.grain_id.clone(),
            mapping: UnitMapping::Resolved(mapped),
            contribution_minor_units: val,
            source_fanout: SourceFanout::None,
        });
    }
    let outcome = resolve_cell_contributions(&CellResolutionRequest {
        cell_id: cell.cell_id.clone(),
        cut_digest: wire_rc.cut_digest.clone(),
        measure_name: wire_rc.measure_name.clone(),
        time_basis: wire_rc.time_basis.clone(),
        unit_spec: unit_spec.clone(),
        min_distinct_units,
        bounds,
        preaggregation: PreaggregationMode::OneRecordPerUnit,
        limits,
        records,
    })
    .map_err(|_| ManagedPublishCliError::InvalidRequest {
        detail: "restrictedComposition cell resolution request was malformed".to_owned(),
    })?;
    let anchor = if let UnitResolutionOutcome::Checked(checked) = &outcome
        && !cell.public_labels.is_empty()
    {
        let label_key = cell
            .public_labels
            .iter()
            .map(|(k, v)| (k.clone(), ProjectedScalar::String(v.clone())))
            .collect();
        Some((label_key, CheckedCellAnchor::from_checked_cell(checked)))
    } else {
        None
    };
    let component = CandidateCellComponent::from_resolution_outcome(
        cell.component_id.clone(),
        cell.cell_id.clone(),
        cell.role,
        BranchValueBasis::FrozenContributions,
        outcome,
    );
    Ok((component, anchor))
}

fn decode_known_unit_disclosures(
    unit_spec: &ProtectionUnitSpec,
    raw_known_units: &[WireKnownUnit],
) -> Result<Vec<KnownUnitDisclosure>, ManagedPublishCliError> {
    let mut out = Vec::with_capacity(raw_known_units.len());
    for ku in raw_known_units {
        let mut components = Vec::with_capacity(unit_spec.key_fields().len());
        for field in unit_spec.key_fields() {
            let Some(Some(raw_val)) = ku.unit_keys.get(field) else {
                return Err(ManagedPublishCliError::InvalidRequest {
                    detail: "invalid restrictedComposition additionalKnownUnits key".to_owned(),
                });
            };
            components.push(UnitKeyValue::String(raw_val.clone()));
        }
        let unit = ProtectedUnitKey::new(unit_spec.domain(), components).map_err(|_| {
            ManagedPublishCliError::InvalidRequest {
                detail: "invalid restrictedComposition additionalKnownUnits key".to_owned(),
            }
        })?;
        let disclosure = match ku.known_contribution_minor_units.as_deref() {
            Some(raw_val) => {
                let val: i128 =
                    raw_val
                        .parse()
                        .map_err(|_| ManagedPublishCliError::InvalidRequest {
                            detail: "invalid knownContributionMinorUnits integer".to_owned(),
                        })?;
                KnownUnitDisclosure::with_value(unit, val)
            }
            None => KnownUnitDisclosure::opaque(unit),
        };
        out.push(disclosure);
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "assembles CommitCandidateInput from verified request, catalog, admission, projection, and restricted composition"
)]
fn build_commit_candidate<'a>(
    wire: &WirePublishRequest,
    auth_request: &'a ReleaseAuthRequest,
    catalog_pair: &'a CheckedCatalogPair,
    queries: &'a [CandidateQuerySpec],
    empty_labels: &'a BTreeMap<String, String>,
    admission: &ResolvedAdmission,
    history_request: &'a HistoryQueryRequest,
    staged_input: StagedCandidateInput<'a>,
    staged_projection: Option<&'a StagedProjection>,
    restricted_composition: Option<&'a RestrictedCompositionInput>,
    trusted_now_epoch_secs: i64,
) -> CommitCandidateInput<'a> {
    CommitCandidateInput {
        request_id: wire.request_id.clone(),
        package_id: None,
        artifact_name: wire.artifact_name.clone(),
        auth_request,
        catalog_pair,
        candidate_queries: queries,
        auxiliary_associations: &[],
        trusted_association_labels: empty_labels,
        coverage: admission.coverage.clone(),
        source_cut_digests: admission.source_cut_digests.clone(),
        parent_artifact_digest: None,
        scenario_digest: None,
        overlay_digest: None,
        branch_receipt_digest: None,
        staged_projection,
        history_request,
        staged_candidate: staged_input,
        restricted_composition,
        cross_policy_comparison: None,
        non_restricted_witness: None,
        recorded_at_epoch_secs: trusted_now_epoch_secs,
    }
}

fn validate_result_rows_against_requested_fields(
    wire: &WirePublishRequest,
) -> Result<(), StagingBlockReason> {
    for row in &wire.result_rows {
        for key in row.keys() {
            if !wire.requested_fields.contains(key) {
                return Err(StagingBlockReason::ProjectionBindingMismatch {
                    detail: format!(
                        "resultRows contained unprojected field {key:?} not in requestedFields"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn decode_wire_rows_to_exec(
    wire_rows: &[BTreeMap<String, JsonValue>],
    budget: ExactBudget,
) -> Option<Vec<Row>> {
    let tracker = ExactTracker::new(budget);
    let mut rows = Vec::with_capacity(wire_rows.len());
    for raw_row in wire_rows {
        let mut fields = BTreeMap::new();
        for (k, v) in raw_row {
            let val = match v {
                JsonValue::Null => Value::Null,
                JsonValue::Bool(b) => Value::Bool(*b),
                JsonValue::String(s) => Value::String(s.clone()),
                JsonValue::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        let bi = ExactBigInt::from_i128(i128::from(i), &tracker).ok()?;
                        Value::ExactInt(bi)
                    } else {
                        let f = n.as_f64()?;
                        if !f.is_finite() {
                            return None;
                        }
                        Value::Binary64Finite(if f == 0.0 { 0.0 } else { f })
                    }
                }
                _ => return None,
            };
            fields.insert(k.clone(), val);
        }
        rows.push(Row::new(fields));
    }
    Some(rows)
}

fn epoch_secs_to_utc_timestamp(epoch_secs: i64) -> Option<UtcTimestamp> {
    if epoch_secs < 0 {
        return None;
    }
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Civil date from Unix epoch days (Howard Hinnant's Euclidean affine algorithm).
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let formatted = format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z");
    UtcTimestamp::parse(&formatted).ok()
}

struct CheckedReceiptBindings {
    context_binding: String,
    manifest: String,
    trust_snapshot: String,
    scope: String,
    witness: String,
}

#[expect(
    clippy::too_many_arguments,
    reason = "derives canonical CheckedExecutionReceipt binding digests from verified CLI admission inputs"
)]
fn compute_checked_receipt_bindings(
    wire: &WirePublishRequest,
    policy: &ReleasePolicy,
    base_catalog_digest: &str,
    cut_digest: &str,
    decision_digest: &str,
    footprint_digest: &str,
    operation_kind: &str,
    source_cut_digests: &BTreeSet<String>,
) -> Option<CheckedReceiptBindings> {
    let context_binding = domain_digest_hex(
        "ken.cli-checked-context/v1",
        &json!({
            "audience": wire.audience,
            "catalogDigest": base_catalog_digest,
            "cutDigest": cut_digest,
            "decisionDigest": decision_digest,
            "footprintDigest": footprint_digest,
            "requestId": wire.request_id,
        }),
    )
    .ok()?;
    let manifest = domain_digest_hex(
        "ken.cli-coverage-manifest/v1",
        &json!({
            "decisionDigest": decision_digest,
            "footprintDigest": footprint_digest,
            "operationKind": operation_kind,
            "sourceCutDigests": source_cut_digests,
        }),
    )
    .ok()?;
    let trust_snapshot = domain_digest_hex(
        "ken.cli-trust-snapshot/v1",
        &json!({
            "policyDigest": policy.policy_digest(),
            "policyId": policy.policy_id(),
            "policyRevision": policy.revision(),
        }),
    )
    .ok()?;
    let scope = domain_digest_hex(
        "ken.cli-scope/v1",
        &json!({
            "audience": wire.audience,
            "scope": wire.scope,
        }),
    )
    .ok()?;
    let witness = domain_digest_hex(
        "ken.cli-coverage-witness/v1",
        &json!({
            "cutDigest": cut_digest,
            "decisionDigest": decision_digest,
            "footprintDigest": footprint_digest,
        }),
    )
    .ok()?;
    Some(CheckedReceiptBindings {
        context_binding,
        manifest,
        trust_snapshot,
        scope,
        witness,
    })
}

fn compute_checked_receipt_canonical_digest(receipt: &CheckedExecutionReceipt) -> Option<String> {
    let payload = json!({
        "acceptedWitnessDigests": receipt.accepted_witness_digests,
        "admissionPolicyDigest": receipt.admission_policy_digest,
        "admittedAt": receipt.admitted_at.to_canonical_string(),
        "audience": receipt.audience,
        "contextBindingDigest": receipt.context_binding_digest,
        "decisionDigest": receipt.decision_digest,
        "derivationDigest": receipt.derivation_receipt.derivation_digest,
        "dispatchedAt": receipt.dispatched_at.to_canonical_string(),
        "footprintDigest": receipt.footprint_digest,
        "manifestDigest": receipt.manifest_digest,
        "providerScanCount": receipt.provider_scan_count,
        "requestedObservations": receipt.requested_observations,
        "resultDigest": receipt.derivation_receipt.result_digest,
        "scopeDigest": receipt.scope_digest,
        "selectedAlternativeId": receipt.selected_alternative_id,
        "selectedSegmentIds": receipt.selected_segment_ids,
        "trustSnapshotDigest": receipt.trust_snapshot_digest,
        "version": receipt.version,
    });
    domain_digest_hex(CHECKED_EXECUTION_RECEIPT_DOMAIN, &payload).ok()
}

#[expect(
    clippy::too_many_arguments,
    reason = "constructs and independently verifies a CheckedExecutionResult bound to the CLI candidate"
)]
fn build_verified_checked_execution(
    wire: &WirePublishRequest,
    policy: &ReleasePolicy,
    catalog_pair: &CheckedCatalogPair,
    query_spec: &CandidateQuerySpec,
    admission: &ResolvedAdmission,
    restricted: Option<&ResolvedRestricted>,
    trusted_now_epoch_secs: i64,
    budget: ExactBudget,
) -> Option<CheckedExecutionResult> {
    let rows = decode_wire_rows_to_exec(&wire.result_rows, budget)?;
    let cut_digest = restricted
        .map(|r| r.composition.cut_digest.clone())
        .or_else(|| admission.source_cut_digests.iter().next().cloned())?;
    let decision_digest = admission.coverage.coverage_decision_digest.clone()?;
    let footprint_digest = admission.coverage.footprint_digest.clone()?;
    let operation_kind = admission.coverage.operation_kind.clone()?;
    let query_ir_digest = query_ir_digest_hex(&query_spec.query).ok()?;

    let plan = AdmittedPlan {
        query_ir_digest,
        cut_digest: cut_digest.clone(),
        catalog_digest: catalog_pair.base_digest().to_owned(),
        obligations: Vec::new(),
    };
    let exec_ctx = ExecContext::with_scopes([wire.scope.as_str()]);
    let derivation_receipt = emit_derivation_receipt(
        &plan,
        &query_spec.query,
        &exec_ctx,
        &rows,
        ExecutionMetadata {
            invocation_id: format!("cli.{}", wire.request_id),
            physical_plan_id: "ken.cli.projection/v1".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    )
    .ok()?;

    let ts = epoch_secs_to_utc_timestamp(trusted_now_epoch_secs)?;
    let bindings = compute_checked_receipt_bindings(
        wire,
        policy,
        catalog_pair.base_digest(),
        &cut_digest,
        &decision_digest,
        &footprint_digest,
        &operation_kind,
        &admission.source_cut_digests,
    )?;

    let mut receipt = CheckedExecutionReceipt {
        version: CHECKED_EXECUTION_RECEIPT_VERSION.to_owned(),
        checked_receipt_digest: String::new(),
        derivation_receipt,
        context_binding_digest: bindings.context_binding,
        footprint_digest,
        manifest_digest: bindings.manifest,
        decision_digest,
        selected_alternative_id: operation_kind,
        accepted_witness_digests: vec![bindings.witness],
        selected_segment_ids: vec![format!("cli.{}", wire.scope)],
        trust_snapshot_digest: bindings.trust_snapshot,
        admission_policy_digest: policy.policy_digest().to_owned(),
        audience: wire.audience.clone(),
        scope_digest: bindings.scope,
        requested_observations: vec![ObservationKind::Values],
        admitted_at: ts,
        dispatched_at: ts,
        provider_scan_count: 1,
    };
    receipt.checked_receipt_digest = compute_checked_receipt_canonical_digest(&receipt)?;

    verify_checked_execution_receipt(&receipt, &rows).ok()?;
    Some(CheckedExecutionResult { rows, receipt })
}

#[expect(
    clippy::too_many_arguments,
    reason = "builds a verified U06 StagedProjection for CLI staging and commit binding"
)]
fn build_cli_staged_projection(
    wire: &WirePublishRequest,
    proj_wire: &WireProjectionSpec,
    policy: &ReleasePolicy,
    catalog_pair: &CheckedCatalogPair,
    query_spec: &CandidateQuerySpec,
    disclosure: &DisclosureDecision,
    admission: &ResolvedAdmission,
    restricted: Option<&ResolvedRestricted>,
    trusted_now_epoch_secs: i64,
) -> Result<StagedProjection, StagingBlockReason> {
    let budget = ExactBudget::default();
    let Some(checked_exec) = build_verified_checked_execution(
        wire,
        policy,
        catalog_pair,
        query_spec,
        admission,
        restricted,
        trusted_now_epoch_secs,
        budget,
    ) else {
        return Err(StagingBlockReason::ProjectionBindingMismatch {
            detail: "unable to build verified checked execution result for CLI projection"
                .to_owned(),
        });
    };

    let approved_labels: Vec<ApprovedColumnSpec> = proj_wire
        .approved_labels
        .iter()
        .map(|c| ApprovedColumnSpec {
            source_field: c.source_field.clone(),
            public_label: c.public_label.clone(),
            semantic_type: semantic_type_for_field(catalog_pair, &wire.scope, &c.source_field),
        })
        .collect();
    let approved_measures: Vec<ApprovedColumnSpec> = proj_wire
        .approved_measures
        .iter()
        .map(|c| ApprovedColumnSpec {
            source_field: c.source_field.clone(),
            public_label: c.public_label.clone(),
            semantic_type: semantic_type_for_field(catalog_pair, &wire.scope, &c.source_field),
        })
        .collect();

    let mut public_fields = Vec::with_capacity(approved_labels.len() + approved_measures.len());
    for col in approved_labels.iter().chain(approved_measures.iter()) {
        public_fields.push(ProjectedField {
            alias: col.public_label.clone(),
            expr: Expr::Field {
                field_id: col.public_label.clone(),
                semantic_type: col.semantic_type,
            },
            semantic_type: col.semantic_type,
        });
    }
    let public_query = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Project {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    name: proj_wire.public_relation.clone(),
                    layer: Layer::Silver,
                    schema_digest: None,
                },
            }),
            fields: public_fields,
        },
    };

    let checked_cell_anchors = restricted
        .map(|r| r.cell_anchors.clone())
        .unwrap_or_default();

    let spec = ProjectionSpec {
        public_relation: proj_wire.public_relation.clone(),
        approved_labels,
        approved_measures,
        approved_cell_keys: None,
        require_all_approved_cells: false,
        checked_cell_anchors,
        public_query,
    };

    match build_projected_claim(&ProjectionRequest {
        private_source: &checked_exec,
        disclosure_decision: disclosure,
        release_mode: wire.mode,
        spec,
        target: PublicationTarget::RestrictedAggregateReport,
        branch_provenance: None,
        limits: policy.analysis_limits(),
        exec_budget: budget,
    }) {
        Ok(ProjectionOutcome::Staged(staged)) => Ok(*staged),
        Ok(ProjectionOutcome::Blocked { .. }) | Err(_) => {
            Err(StagingBlockReason::ProjectionBindingMismatch {
                detail: "U06 projection staging refused candidate payload".to_owned(),
            })
        }
    }
}

fn build_cli_bundle(
    wire: &WirePublishRequest,
    catalog_pair: &CheckedCatalogPair,
    query_spec: &CandidateQuerySpec,
    admission: &ResolvedAdmission,
) -> Option<PortableBundleV2> {
    let query_val = serde_json::to_value(&query_spec.query).ok()?;
    let query_json = canonicalize_value_jcs(&query_val).ok()?;
    let query_ir_digest = query_ir_digest_hex(&query_spec.query).ok()?;

    let base_catalog_val = serde_json::to_value(catalog_pair.base()).ok()?;
    let base_catalog_bytes = canonicalize_value_jcs(&base_catalog_val).ok()?;
    let companion_catalog_bytes = catalog_pair.companion_canonical_bytes().ok()?;

    let numeric_profile_bytes = canonicalize_value_jcs(&json!({
        "numericProfile": query_spec.query.numeric_profile,
    }))
    .ok()?;
    let execution_profile_bytes = canonicalize_value_jcs(&json!({
        "executionProfile": query_spec.query.execution_profile,
    }))
    .ok()?;
    let coverage_manifest_bytes = canonicalize_value_jcs(&json!({
        "queryAccess": admission.query_access,
        "coverageDecisionDigest": admission.coverage.coverage_decision_digest,
        "footprintDigest": admission.coverage.footprint_digest,
        "operationKind": admission.coverage.operation_kind,
        "sourceCutDigests": admission.source_cut_digests,
        "queryIrDigest": query_ir_digest,
    }))
    .ok()?;
    let pinned_json = canonicalize_value_jcs(&json!({
        "label": wire.bundle_label,
        "scope": wire.scope,
        "sourceCutDigests": admission.source_cut_digests,
    }))
    .ok()?;
    let result_json = canonicalize_value_jcs(&json!({
        "label": wire.bundle_label,
        "scope": wire.scope,
        "requestedFields": wire.requested_fields,
        "rows": wire.result_rows,
        "note": wire.bundle_note,
    }))
    .ok()?;
    let lineage_json = canonicalize_value_jcs(&json!({
        "lineage": [],
        "queryIrDigest": query_ir_digest,
        "sourceCutDigests": admission.source_cut_digests,
    }))
    .ok()?;

    let entries = vec![
        BundleEntryInputV2::Embedded {
            path: "query/public.json".to_owned(),
            role: BundleRoleV2::Query,
            bytes: query_json,
        },
        BundleEntryInputV2::Embedded {
            path: "catalog/base.json".to_owned(),
            role: BundleRoleV2::BaseCatalog,
            bytes: base_catalog_bytes,
        },
        BundleEntryInputV2::Embedded {
            path: "catalog/evidence.json".to_owned(),
            role: BundleRoleV2::EvidenceCatalog,
            bytes: companion_catalog_bytes,
        },
        BundleEntryInputV2::Embedded {
            path: "profiles/numeric.json".to_owned(),
            role: BundleRoleV2::NumericProfile,
            bytes: numeric_profile_bytes,
        },
        BundleEntryInputV2::Embedded {
            path: "profiles/execution.json".to_owned(),
            role: BundleRoleV2::ExecutionProfile,
            bytes: execution_profile_bytes,
        },
        BundleEntryInputV2::Embedded {
            path: "coverage/manifest.json".to_owned(),
            role: BundleRoleV2::CoverageManifest,
            bytes: coverage_manifest_bytes,
        },
        BundleEntryInputV2::Embedded {
            path: "inputs/pinned.json".to_owned(),
            role: BundleRoleV2::PinnedInput,
            bytes: pinned_json,
        },
        BundleEntryInputV2::Embedded {
            path: "expected/result.json".to_owned(),
            role: BundleRoleV2::ExpectedResult,
            bytes: result_json,
        },
        BundleEntryInputV2::Embedded {
            path: "expected/lineage.json".to_owned(),
            role: BundleRoleV2::ExpectedLineage,
            bytes: lineage_json,
        },
    ];
    export_bundle_v2(
        BundleKindV2::Baseline,
        None,
        entries,
        BundleLimitsV2::default(),
    )
    .ok()
}

fn evaluate_cli_disclosure_against_store(
    gate: &ManagedPublicationGate,
    catalog_pair: &CheckedCatalogPair,
    auth_request: &ReleaseAuthRequest,
    history_request: &HistoryQueryRequest,
    query_spec: &CandidateQuerySpec,
    wire: &WirePublishRequest,
) -> Option<(ReleasePolicy, DisclosureDecision)> {
    let snap = gate.worker().store().read_snapshot().ok()?;
    let authorizer = snap.authorizer();
    let policy = snap
        .policy_registry()
        .resolve(&wire.policy_id, wire.policy_revision)?
        .clone();
    let mut prior_releases = match resolve_history_snapshot(
        snap.overlap_index(),
        snap.ledger(),
        history_request,
    )
    .ok()?
    {
        HistoryResolutionOutcome::Resolved(hist) => hist.prior_release_summaries(),
        HistoryResolutionOutcome::Blocked { .. } => Vec::new(),
    };
    if snap.request_binding(&wire.request_id).is_some() {
        prior_releases.retain(|summary| summary.release_id != wire.request_id);
    }
    let context = DisclosureContext {
        prior_releases,
        auxiliary_associations: Vec::new(),
        trusted_association_labels: BTreeMap::new(),
    };
    let disclosure = DisclosureClassifier::new()
        .evaluate(
            catalog_pair,
            &authorizer,
            auth_request,
            query_spec,
            &context,
        )
        .ok()?;
    if disclosure.verdict().blocks_release() {
        return None;
    }
    Some((policy, disclosure))
}

#[expect(
    clippy::too_many_arguments,
    reason = "runs disclosure classification, optional U06 projection, and U07 deterministic staging"
)]
fn stage_cli_candidate(
    gate: &ManagedPublicationGate,
    catalog_pair: &CheckedCatalogPair,
    auth_request: &ReleaseAuthRequest,
    history_request: &HistoryQueryRequest,
    query_spec: &CandidateQuerySpec,
    admission: &ResolvedAdmission,
    restricted: Option<&ResolvedRestricted>,
    wire: &WirePublishRequest,
    trusted_now_epoch_secs: i64,
) -> StagedCliArtifacts {
    if wire.mode == ReleaseMode::RestrictedAggregate && restricted.is_none() {
        return StagedCliArtifacts {
            staging_outcome: None,
            staged_projection: None,
        };
    }

    if let Err(reason) = validate_result_rows_against_requested_fields(wire) {
        return StagedCliArtifacts {
            staging_outcome: Some(StagingOutcome::Blocked {
                verdict: ReleaseVerdict::Deny,
                deny_reasons: vec![reason],
                review_reasons: Vec::new(),
            }),
            staged_projection: None,
        };
    }

    let Some((policy, disclosure)) = evaluate_cli_disclosure_against_store(
        gate,
        catalog_pair,
        auth_request,
        history_request,
        query_spec,
        wire,
    ) else {
        return StagedCliArtifacts {
            staging_outcome: None,
            staged_projection: None,
        };
    };

    let staged_projection = if let Some(proj_wire) = wire.projection.as_ref() {
        match build_cli_staged_projection(
            wire,
            proj_wire,
            &policy,
            catalog_pair,
            query_spec,
            &disclosure,
            admission,
            restricted,
            trusted_now_epoch_secs,
        ) {
            Ok(proj) => Some(proj),
            Err(reason) => {
                return StagedCliArtifacts {
                    staging_outcome: Some(StagingOutcome::Blocked {
                        verdict: ReleaseVerdict::Deny,
                        deny_reasons: vec![reason],
                        review_reasons: Vec::new(),
                    }),
                    staged_projection: None,
                };
            }
        }
    } else {
        None
    };

    let bundle_opt = match staged_projection.as_ref() {
        Some(proj) => build_bundle_v2_from_staged_projection(proj, BundleLimitsV2::default()).ok(),
        None => build_cli_bundle(wire, catalog_pair, query_spec, admission),
    };
    let Some(bundle) = bundle_opt else {
        return StagedCliArtifacts {
            staging_outcome: None,
            staged_projection,
        };
    };
    let Some((target, renderer)) = build_staging_target_and_renderer(wire) else {
        return StagedCliArtifacts {
            staging_outcome: None,
            staged_projection,
        };
    };
    let staging_outcome = stage_publication(&StagingRequest {
        policy: &policy,
        disclosure_decision: &disclosure,
        staged_projection: staged_projection.as_ref(),
        bundle: &bundle,
        renderer: &renderer,
        target: &target,
        protected_markers: wire.protected_markers.clone(),
        limits: StagingLimits::default(),
    })
    .ok();

    StagedCliArtifacts {
        staging_outcome,
        staged_projection,
    }
}

fn build_staging_target_and_renderer(
    wire: &WirePublishRequest,
) -> Option<(StagingTarget, RendererApproval)> {
    match wire.carrier_kind {
        StagedCarrierKind::KenBinaryV2 => Some((
            StagingTarget::KenBinaryV2,
            RendererApproval {
                template_id: wire.template.clone(),
                output_shape: wire.output_shape.clone(),
                carrier_kind: StagedCarrierKind::KenBinaryV2,
                approved_shell_version: None,
                approved_wasm_sha256: None,
                approved_script_sha256_integrity: None,
                approved_style_sha256_integrity: None,
                approved_worker_sha256: None,
                allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
                allow_nested_carriers: false,
                allow_external_entries: false,
            },
        )),
        StagedCarrierKind::HtmlInertV1 => Some((
            StagingTarget::HtmlInertV1 {
                profile: HtmlCarrierProfile::V1,
                shell: HtmlShellSpec {
                    title: format!("KEN Managed Report {}", wire.bundle_label),
                    shell_version: "ken.shell-inert/v1".to_owned(),
                    static_summary: wire
                        .bundle_note
                        .clone()
                        .unwrap_or_else(|| "Approved managed summary".to_owned()),
                },
            },
            RendererApproval {
                template_id: wire.template.clone(),
                output_shape: wire.output_shape.clone(),
                carrier_kind: StagedCarrierKind::HtmlInertV1,
                approved_shell_version: Some("ken.shell-inert/v1".to_owned()),
                approved_wasm_sha256: None,
                approved_script_sha256_integrity: None,
                approved_style_sha256_integrity: None,
                approved_worker_sha256: None,
                allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
                allow_nested_carriers: false,
                allow_external_entries: false,
            },
        )),
        StagedCarrierKind::HtmlOfflineReaderV1 => None,
    }
}

fn persist_audit_log_to_file_locked(
    audit_log: &PrivilegedAuditLog,
    audit_secret: &SubmitterSecret,
    audit_log_path: &Path,
    file: &mut File,
    lock_max_attempts: usize,
    lock_retry_delay: Duration,
) -> Result<(), ManagedPublishCliError> {
    let records = audit_log
        .read_authorized(audit_secret)
        .map_err(|_| ManagedPublishCliError::Unauthorized)?;
    with_audit_log_lock(audit_log_path, lock_max_attempts, lock_retry_delay, || {
        write_privileged_audit_records_to_file(file, records)
    })
}

fn persist_audit_log_if_configured(
    audit_log: &PrivilegedAuditLog,
    audit_secret: &SubmitterSecret,
    audit_log_path: Option<&Path>,
    lock_max_attempts: usize,
    lock_retry_delay: Duration,
) -> Result<bool, ManagedPublishCliError> {
    if let Some(log_path) = audit_log_path {
        let mut file = open_privileged_audit_file_for_append(log_path)?;
        persist_audit_log_to_file_locked(
            audit_log,
            audit_secret,
            log_path,
            &mut file,
            lock_max_attempts,
            lock_retry_delay,
        )?;
        return Ok(true);
    }
    Ok(false)
}

#[expect(
    clippy::too_many_arguments,
    reason = "records early preflight refusal with trusted clock and locked audit persistence"
)]
fn finalize_blocked_submission(
    audit_log: &mut PrivilegedAuditLog,
    audit_log_path: Option<&Path>,
    audit_secret: &SubmitterSecret,
    wire: &WirePublishRequest,
    trusted_now_epoch_secs: i64,
    reason: PrivilegedAuditReason,
    lock_max_attempts: usize,
    lock_retry_delay: Duration,
) -> Result<CliSubmissionOutcome, ManagedPublishCliError> {
    audit_log.record_entry(
        AuditEntryMeta {
            recorded_at_epoch_secs: trusted_now_epoch_secs,
            interface: AdapterInterface::Cli,
            submitter_id: &wire.submitter_id,
            request_id: &wire.request_id,
            destination: &wire.destination,
        },
        false,
        reason,
    );
    let audit_log_persisted = persist_audit_log_if_configured(
        audit_log,
        audit_secret,
        audit_log_path,
        lock_max_attempts,
        lock_retry_delay,
    )?;
    Ok(CliSubmissionOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(AdapterInterface::Cli),
        stdout_json: CANONICAL_BLOCKED_JSON.to_owned(),
        success: false,
        committed_intent_id: None,
        delivered_bytes_count: 0,
        audit_log_persisted,
        audit_export_error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_secs_converts_known_utc_timestamps() {
        let ts0 = epoch_secs_to_utc_timestamp(0);
        assert_eq!(
            ts0.map(UtcTimestamp::to_canonical_string),
            Some("1970-01-01T00:00:00Z".to_owned())
        );
        let ts_leap = epoch_secs_to_utc_timestamp(1_709_164_800);
        assert_eq!(
            ts_leap.map(UtcTimestamp::to_canonical_string),
            Some("2024-02-29T00:00:00Z".to_owned())
        );
        assert!(epoch_secs_to_utc_timestamp(-1).is_none());
    }
}
