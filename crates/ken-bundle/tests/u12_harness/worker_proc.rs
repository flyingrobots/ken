//! Real multi-process OS worker harness for `U12` (`DC07`).
//!
//! Spawns a fresh OS child process via `std::env::current_exe()` for every worker,
//! recovery, and retry phase so ZERO in-memory store or delivery state can cross
//! process boundaries.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ken_bundle::publisher::{
    AmbiguousCommitResolution, CommitAndDeliverOutcome, CommitOutcome, CommitStatement,
    DeliveryError, DeliveryHandoffOutcome, DomainWatermark, ExpectedDeliverySubject, FaultPlan,
    HandoffRequest, HistoryWatermarkCheck, PublicReleaseStatus, PublisherDeliveryWorker,
    PublisherStore, ReconciliationReport, ReleaseMode, StoreError, StoreLimits,
};
use serde::{Deserialize, Serialize};

use super::fixture::{
    StoreProfile, build_auth_request, build_commit_input, build_restricted_input,
    load_dc03_catalog_pair, load_u12_fixture, make_history_request, policy_for_profile,
    public_projection_query, stage_candidate_for_store, unrelated_public_witness,
};
use super::sink::{PrivateRecordingSink, PrivateSinkMode};

pub const WORKER_JOB_ENV: &str = "KEN_U12_WORKER_JOB";
const WORKER_TEST_FILTER: &str = "ken_u12_contract::harness::subprocess_worker_entry";
const WORKER_TIMEOUT: Duration = Duration::from_secs(30);
const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(5);

static WORKER_SPAWN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommitFaultSpec {
    None,
    Before { statement: CommitStatement },
    After { statement: CommitStatement },
}

impl CommitFaultSpec {
    pub const fn to_fault_plan(&self) -> FaultPlan {
        match self {
            Self::None => FaultPlan::none(),
            Self::Before { statement } => FaultPlan::abort_before(*statement),
            Self::After { statement } => FaultPlan::abort_after(*statement),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatermarkCheckSpec {
    LedgerOnly,
    RequireSingleDomain {
        domain_id: String,
        min_expected_sequence: u64,
        expected_head_digest: Option<String>,
    },
}

impl WatermarkCheckSpec {
    fn to_history_check(&self) -> HistoryWatermarkCheck {
        match self {
            Self::LedgerOnly => HistoryWatermarkCheck::LedgerOnly,
            Self::RequireSingleDomain {
                domain_id,
                min_expected_sequence,
                expected_head_digest,
            } => HistoryWatermarkCheck::RequireWatermarks(vec![DomainWatermark {
                domain_id: domain_id.clone(),
                min_expected_sequence: *min_expected_sequence,
                expected_head_digest: expected_head_digest.clone(),
            }]),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WorkerAction {
    CommitAndDeliver {
        profile: StoreProfile,
        request_id: String,
        candidate_key: Option<String>,
        payload_tag: String,
        audience: String,
        destination: String,
        composition_domain: String,
        mode: ReleaseMode,
        fault: CommitFaultSpec,
        sink_mode: PrivateSinkMode,
        watermark: WatermarkCheckSpec,
        crash_exit_code_on_fault: Option<i32>,
        recorded_at_epoch_secs: i64,
    },
    DeliverRetry {
        profile: StoreProfile,
        request_id: String,
        payload_tag: String,
        audience: String,
        destination: String,
        mode: ReleaseMode,
        sink_mode: PrivateSinkMode,
        recorded_at_epoch_secs: i64,
    },
    Reconcile {
        break_stale_lock_first: bool,
    },
    MarkAmbiguousCommit {
        request_id: String,
        detail: String,
        recorded_at_epoch_secs: i64,
    },
    ReconcileAmbiguousCommit {
        request_id: String,
        resolution: AmbiguousCommitResolution,
        recorded_at_epoch_secs: i64,
    },
    SimulateStaleLockCrash {
        exit_code: i32,
    },
    AttemptLockedOpenWithFastTimeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerJob {
    pub store_dir: PathBuf,
    pub sink_log_path: PathBuf,
    pub receipt_path: PathBuf,
    pub action: WorkerAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WorkerOutcome {
    CommittedAndDelivered {
        attempt_number: u64,
        bytes_written: u64,
        exposure_count: usize,
        committed_byte_digest: String,
        committed_byte_len: usize,
        reused_existing_allow: bool,
    },
    CommittedAndAlreadyDelivered {
        exposure_count: usize,
    },
    CommittedAndInterrupted {
        attempt_number: u64,
        bytes_written: u64,
        receipt_unknown: bool,
        exposure_count: usize,
    },
    CommittedAndBlockedAmbiguous {
        public_code: String,
        exposure_count: usize,
    },
    CommittedAndBlockedReauth {
        public_code: String,
        exposure_count: usize,
    },
    CommitRefused {
        verdict: String,
        public_code: String,
        reason_debug: String,
    },
    Reconciled {
        report: ReconciliationReport,
        broke_stale_lock: bool,
    },
    MarkedAmbiguous {
        intent_id: String,
    },
    ReconciledAmbiguous {
        intent_id: String,
        new_state_debug: String,
    },
    InjectedCommitFault {
        crash_point_id: String,
        detail: String,
    },
    Error {
        error_kind: String,
        detail: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerReceipt {
    pub worker_pid: u32,
    pub outcome: WorkerOutcome,
}

#[derive(Debug, Clone)]
pub struct SpawnResult {
    pub exit_code: Option<i32>,
    pub receipt: Option<WorkerReceipt>,
    pub stdout: String,
    pub stderr: String,
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    const fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        match child.try_wait()? {
            Some(status) => {
                self.child = None;
                Ok(Some(status))
            }
            None => Ok(None),
        }
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

fn create_unique_log_file(path: &Path) -> fs::File {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .unwrap_or_else(|err| panic!("create worker log file {}: {err}", path.display()))
}

fn read_log_lossy(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    }
}

/// Spawns a fresh OS child process to execute `job` against on-disk storage and the
/// private recording sink, returning exit status and any written [`WorkerReceipt`].
///
/// Child `stdout` and `stderr` are redirected to unique per-job log files inside
/// `jobs_dir` so pipe buffers can never deadlock, and the child is polled under a
/// bounded [`WORKER_TIMEOUT`] with RAII kill-and-reap cleanup on timeout or panic.
pub fn run_worker_subprocess(jobs_dir: &Path, label: &str, job: &WorkerJob) -> SpawnResult {
    let seq = WORKER_SPAWN_SEQ.fetch_add(1, Ordering::Relaxed);
    let job_path = jobs_dir.join(format!("{label}.job.json"));
    let stdout_path = jobs_dir.join(format!("{label}.{seq}.stdout.log"));
    let stderr_path = jobs_dir.join(format!("{label}.{seq}.stderr.log"));

    let job_json = serde_json::to_vec_pretty(job).expect("serialize worker job");
    fs::write(&job_path, job_json).expect("write worker job file");

    let stdout_file = create_unique_log_file(&stdout_path);
    let stderr_file = create_unique_log_file(&stderr_path);

    let exe = std::env::current_exe().expect("resolve current test executable");
    let child = Command::new(exe)
        .arg("--exact")
        .arg(WORKER_TEST_FILTER)
        .arg("--nocapture")
        .env(WORKER_JOB_ENV, &job_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn separate OS worker process");

    let mut guard = ChildGuard::new(child);
    let started = Instant::now();
    let deadline = started + WORKER_TIMEOUT;

    let status = loop {
        if let Some(status) = guard
            .try_wait()
            .expect("poll separate OS worker process status")
        {
            break status;
        }
        let now = Instant::now();
        if now >= deadline {
            let pid = guard.id();
            guard.kill_and_reap();
            let elapsed = started.elapsed();
            let stdout = read_log_lossy(&stdout_path);
            let stderr = read_log_lossy(&stderr_path);
            panic!(
                "worker subprocess {label:?} (pid={pid}) timed out after {elapsed:?} \
                 (limit {WORKER_TIMEOUT:?}); killed and reaped.\n\
                 --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
            );
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(WORKER_POLL_INTERVAL.min(remaining));
    };

    let stdout = read_log_lossy(&stdout_path);
    let stderr = read_log_lossy(&stderr_path);

    let receipt = if job.receipt_path.exists() {
        let raw = fs::read_to_string(&job.receipt_path).expect("read worker receipt");
        Some(serde_json::from_str(&raw).expect("parse worker receipt"))
    } else {
        None
    };

    SpawnResult {
        exit_code: status.code(),
        receipt,
        stdout,
        stderr,
    }
}

fn write_receipt_synced(path: &Path, outcome: WorkerOutcome) {
    let receipt = WorkerReceipt {
        worker_pid: std::process::id(),
        outcome,
    };
    let bytes = serde_json::to_vec_pretty(&receipt).expect("serialize worker receipt");
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .expect("create worker receipt file");
    file.write_all(&bytes).expect("write worker receipt");
    file.flush().expect("flush worker receipt");
    file.sync_all().expect("sync worker receipt");
}

fn classify_delivery_error(err: &DeliveryError) -> (&'static str, String) {
    match err {
        DeliveryError::SubjectConflict { .. } => ("subject_conflict", err.to_string()),
        DeliveryError::Store(StoreError::RequestIdSubjectConflict { .. }) => {
            ("subject_conflict", err.to_string())
        }
        DeliveryError::Store(StoreError::IntegrityCheckFailed { violations }) => {
            ("integrity_failed", format!("{violations:?}"))
        }
        DeliveryError::Store(StoreError::LockAcquisitionTimeout { .. }) => {
            ("lock_timeout", err.to_string())
        }
        DeliveryError::Store(StoreError::InjectedFault {
            crash_point_id,
            detail,
            ..
        }) => ("injected_fault", format!("{crash_point_id}: {detail}")),
        other => ("delivery_error", other.to_string()),
    }
}

fn public_status_code(status: PublicReleaseStatus) -> String {
    match status {
        PublicReleaseStatus::Allowed => "ALLOWED".to_owned(),
        PublicReleaseStatus::Blocked { code } => code.to_owned(),
    }
}

fn map_handoff_outcome(
    handoff: DeliveryHandoffOutcome,
    reused_existing_allow: bool,
) -> WorkerOutcome {
    match handoff {
        DeliveryHandoffOutcome::Delivered {
            intent,
            attempt_number,
            bytes_written_this_attempt,
            exposure_ids,
            ..
        } => WorkerOutcome::CommittedAndDelivered {
            attempt_number,
            bytes_written: bytes_written_this_attempt,
            exposure_count: exposure_ids.len(),
            committed_byte_digest: intent.final_byte_digest().to_owned(),
            committed_byte_len: intent.final_byte_len(),
            reused_existing_allow,
        },
        DeliveryHandoffOutcome::AlreadyDelivered { exposure_ids, .. } => {
            WorkerOutcome::CommittedAndAlreadyDelivered {
                exposure_count: exposure_ids.len(),
            }
        }
        DeliveryHandoffOutcome::InterruptedTransfer {
            attempt_number,
            bytes_written_this_attempt,
            receipt_unknown,
            exposure_ids,
            ..
        } => WorkerOutcome::CommittedAndInterrupted {
            attempt_number,
            bytes_written: bytes_written_this_attempt,
            receipt_unknown,
            exposure_count: exposure_ids.len(),
        },
        DeliveryHandoffOutcome::BlockedAmbiguousCommit {
            public_status,
            exposure_ids,
            ..
        } => WorkerOutcome::CommittedAndBlockedAmbiguous {
            public_code: public_status_code(public_status),
            exposure_count: exposure_ids.len(),
        },
        DeliveryHandoffOutcome::BlockedReauthorization {
            public_status,
            exposure_ids,
            ..
        } => WorkerOutcome::CommittedAndBlockedReauth {
            public_code: public_status_code(public_status),
            exposure_count: exposure_ids.len(),
        },
    }
}

/// Entrypoint executed inside each spawned child OS process.
pub fn execute_worker_job_from_env(job_path: &Path) {
    let raw = fs::read_to_string(job_path).expect("child read worker job");
    let job: WorkerJob = serde_json::from_str(&raw).expect("child parse worker job");

    match job.action {
        WorkerAction::CommitAndDeliver {
            profile,
            request_id,
            candidate_key,
            payload_tag,
            audience,
            destination,
            composition_domain,
            mode,
            fault,
            sink_mode,
            watermark,
            crash_exit_code_on_fault,
            recorded_at_epoch_secs,
        } => {
            let store = match PublisherStore::open(&job.store_dir) {
                Ok(store) => store,
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&DeliveryError::Store(err));
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                    return;
                }
            };
            let fixture = load_u12_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = policy_for_profile(profile, &pair, &fixture);
            let auth_req = build_auth_request(
                &pair,
                policy.policy_id(),
                policy.revision(),
                &audience,
                mode,
                &destination,
            );
            let artifact_name = format!("artifact-{payload_tag}.ken");
            let history_req = make_history_request(
                policy.policy_id(),
                policy.revision(),
                &audience,
                &composition_domain,
                &artifact_name,
                watermark.to_history_check(),
            );
            let query = public_projection_query(&format!("dataset.{payload_tag}"));
            let staged = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &query,
                &payload_tag,
                Some(&request_id),
            );
            let restricted = candidate_key
                .as_deref()
                .map(|k| build_restricted_input(&fixture.worked_trace, k));
            let non_restricted_witness = match mode {
                ReleaseMode::PublicMaterial => {
                    Some(unrelated_public_witness(&fixture.worked_trace))
                }
                ReleaseMode::RestrictedAggregate | ReleaseMode::FullDisclosure => None,
            };
            let queries = vec![query];
            let empty_labels = BTreeMap::new();
            let commit_input = build_commit_input(
                &request_id,
                &artifact_name,
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                restricted.as_ref(),
                non_restricted_witness,
                &fixture.worked_trace.cut_digest,
                recorded_at_epoch_secs,
            );

            let worker = PublisherDeliveryWorker::new(store);
            let mut sink = PrivateRecordingSink::open(&destination, &job.sink_log_path, sink_mode)
                .expect("open private recording sink");
            let fault_plan = fault.to_fault_plan();

            match worker.commit_with_faults_and_deliver(&commit_input, &fault_plan, &mut sink) {
                Ok(CommitAndDeliverOutcome::CommitRefused { commit }) => {
                    let outcome = match *commit {
                        CommitOutcome::CommittedRefusal {
                            decision,
                            public_status,
                            ..
                        } => WorkerOutcome::CommitRefused {
                            verdict: format!("{:?}", decision.verdict()),
                            public_code: public_status_code(public_status),
                            reason_debug: format!(
                                "deny={:?} review={:?}",
                                decision.deny_reasons(),
                                decision.review_reasons()
                            ),
                        },
                        CommitOutcome::Conflict { reasons, .. } => WorkerOutcome::Error {
                            error_kind: "snapshot_conflict".to_owned(),
                            detail: format!("{reasons:?}"),
                        },
                        other => WorkerOutcome::Error {
                            error_kind: "unexpected_commit_outcome".to_owned(),
                            detail: format!("{other:?}"),
                        },
                    };
                    write_receipt_synced(&job.receipt_path, outcome);
                }
                Ok(CommitAndDeliverOutcome::CommittedAndHandled { commit, handoff }) => {
                    let reused = matches!(*commit, CommitOutcome::ReusedExistingAllow { .. });
                    let total_exposures = worker
                        .store()
                        .read_snapshot()
                        .expect("read post-handoff snapshot")
                        .total_exposure_count();
                    let mut outcome = map_handoff_outcome(*handoff, reused);
                    // Record total store exposure count consistently for single-domain assertions.
                    match &mut outcome {
                        WorkerOutcome::CommittedAndDelivered { exposure_count, .. }
                        | WorkerOutcome::CommittedAndAlreadyDelivered { exposure_count }
                        | WorkerOutcome::CommittedAndInterrupted { exposure_count, .. }
                        | WorkerOutcome::CommittedAndBlockedAmbiguous { exposure_count, .. }
                        | WorkerOutcome::CommittedAndBlockedReauth { exposure_count, .. } => {
                            *exposure_count = total_exposures;
                        }
                        _ => {}
                    }
                    write_receipt_synced(&job.receipt_path, outcome);
                }
                Err(DeliveryError::Store(StoreError::InjectedFault {
                    crash_point_id,
                    detail,
                    ..
                })) => {
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::InjectedCommitFault {
                            crash_point_id: crash_point_id.to_owned(),
                            detail,
                        },
                    );
                    if let Some(code) = crash_exit_code_on_fault {
                        std::process::exit(code);
                    }
                }
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&err);
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                }
            }
        }
        WorkerAction::DeliverRetry {
            profile,
            request_id,
            payload_tag,
            audience,
            destination,
            mode,
            sink_mode,
            recorded_at_epoch_secs,
        } => {
            let store = match PublisherStore::open(&job.store_dir) {
                Ok(store) => store,
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&DeliveryError::Store(err));
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                    return;
                }
            };
            let fixture = load_u12_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = policy_for_profile(profile, &pair, &fixture);
            let auth_req = build_auth_request(
                &pair,
                policy.policy_id(),
                policy.revision(),
                &audience,
                mode,
                &destination,
            );
            let artifact_name = format!("artifact-{payload_tag}.ken");
            let history_req = make_history_request(
                policy.policy_id(),
                policy.revision(),
                &audience,
                policy.composition_domain(),
                &artifact_name,
                HistoryWatermarkCheck::LedgerOnly,
            );
            let query = public_projection_query(&format!("dataset.{payload_tag}"));
            let staged = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &query,
                &payload_tag,
                Some(&request_id),
            );

            let worker = PublisherDeliveryWorker::new(store);
            let mut sink = PrivateRecordingSink::open(&destination, &job.sink_log_path, sink_mode)
                .expect("open private recording sink");
            let handoff_req = HandoffRequest {
                request_id,
                auth_request: &auth_req,
                expected_subject: ExpectedDeliverySubject {
                    staged_bytes: Some(staged.staged_bytes()),
                    staged_candidate_digest: Some(staged.candidate_digest()),
                    expected_final_byte_digest: Some(staged.final_file_sha256()),
                    expected_final_byte_len: Some(staged.final_byte_len()),
                },
                recorded_at_epoch_secs,
            };
            match worker.deliver_request(&handoff_req, &mut sink) {
                Ok(handoff) => {
                    let total_exposures = worker
                        .store()
                        .read_snapshot()
                        .expect("read post-retry snapshot")
                        .total_exposure_count();
                    let mut outcome = map_handoff_outcome(handoff, true);
                    match &mut outcome {
                        WorkerOutcome::CommittedAndDelivered { exposure_count, .. }
                        | WorkerOutcome::CommittedAndAlreadyDelivered { exposure_count }
                        | WorkerOutcome::CommittedAndInterrupted { exposure_count, .. }
                        | WorkerOutcome::CommittedAndBlockedAmbiguous { exposure_count, .. }
                        | WorkerOutcome::CommittedAndBlockedReauth { exposure_count, .. } => {
                            *exposure_count = total_exposures;
                        }
                        _ => {}
                    }
                    write_receipt_synced(&job.receipt_path, outcome);
                }
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&err);
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                }
            }
        }
        WorkerAction::Reconcile {
            break_stale_lock_first,
        } => {
            let broke_stale_lock = if break_stale_lock_first {
                match PublisherStore::break_stale_lock(&job.store_dir) {
                    Ok(removed) => removed,
                    Err(err) => {
                        let (kind, detail) = classify_delivery_error(&DeliveryError::Store(err));
                        write_receipt_synced(
                            &job.receipt_path,
                            WorkerOutcome::Error {
                                error_kind: kind.to_owned(),
                                detail,
                            },
                        );
                        return;
                    }
                }
            } else {
                false
            };

            match PublisherDeliveryWorker::open_and_reconcile(&job.store_dir) {
                Ok((_worker, report)) => {
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Reconciled {
                            report,
                            broke_stale_lock,
                        },
                    );
                }
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&err);
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                }
            }
        }
        WorkerAction::MarkAmbiguousCommit {
            request_id,
            detail,
            recorded_at_epoch_secs,
        } => {
            let store = PublisherStore::open(&job.store_dir).expect("open store for mark");
            let worker = PublisherDeliveryWorker::new(store);
            match worker.mark_ambiguous_commit(&request_id, detail, recorded_at_epoch_secs) {
                Ok(intent) => write_receipt_synced(
                    &job.receipt_path,
                    WorkerOutcome::MarkedAmbiguous {
                        intent_id: intent.intent_id().to_owned(),
                    },
                ),
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&err);
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                }
            }
        }
        WorkerAction::ReconcileAmbiguousCommit {
            request_id,
            resolution,
            recorded_at_epoch_secs,
        } => {
            let store = PublisherStore::open(&job.store_dir).expect("open store for reconcile");
            let worker = PublisherDeliveryWorker::new(store);
            match worker.reconcile_ambiguous_commit(&request_id, resolution, recorded_at_epoch_secs)
            {
                Ok(intent) => write_receipt_synced(
                    &job.receipt_path,
                    WorkerOutcome::ReconciledAmbiguous {
                        intent_id: intent.intent_id().to_owned(),
                        new_state_debug: format!("{:?}", intent.state()),
                    },
                ),
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&err);
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                }
            }
        }
        WorkerAction::SimulateStaleLockCrash { exit_code } => {
            // Create a restricted `store.lock` exclusively and exit immediately without
            // releasing it, simulating `SIGKILL` or abrupt power loss while holding the lock.
            let lock_path = job.store_dir.join("store.lock");
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&lock_path).expect("create simulated stale lock");
            let meta = format!("pid={}\n", std::process::id());
            file.write_all(meta.as_bytes()).expect("write stale lock");
            file.sync_all().expect("sync stale lock");
            std::process::exit(exit_code);
        }
        WorkerAction::AttemptLockedOpenWithFastTimeout => {
            let fast_limits = StoreLimits {
                max_lock_wait_attempts: 2,
                lock_retry_delay_ms: 1,
                ..StoreLimits::default()
            };
            let store = PublisherStore::open_with_limits(&job.store_dir, fast_limits)
                .expect("open read handle with fast limits");
            match store.enable_publication() {
                Ok(_) => write_receipt_synced(
                    &job.receipt_path,
                    WorkerOutcome::Error {
                        error_kind: "unexpected_lock_acquired".to_owned(),
                        detail: "writer unexpectedly acquired lock while store.lock existed"
                            .to_owned(),
                    },
                ),
                Err(err) => {
                    let (kind, detail) = classify_delivery_error(&DeliveryError::Store(err));
                    write_receipt_synced(
                        &job.receipt_path,
                        WorkerOutcome::Error {
                            error_kind: kind.to_owned(),
                            detail,
                        },
                    );
                }
            }
        }
    }
}
