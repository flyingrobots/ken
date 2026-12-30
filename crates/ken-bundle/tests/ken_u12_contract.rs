//! Contract tests for `U12` — Exercise crash recovery at the publication boundary
//! (`RFC 12` §5–§6, `DC07`, `flyingrobots/ken#117`).
//!
//! Structured into `ken_u12_contract::golden`, `ken_u12_contract::boundary`, and
//! `ken_u12_contract::harness` so:
//! - `cargo test -p ken-bundle --test ken_u12_contract`
//! - `cargo test -p ken-bundle --test ken_u12_contract ken_u12_contract::golden`
//! - `cargo test -p ken-bundle --test ken_u12_contract ken_u12_contract::boundary`
//!
//! execute the exact multi-process crash-recovery exam for `flyingrobots/ken#117`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod u12_harness;

mod ken_u12_contract {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    use ken_bundle::publisher::{
        AmbiguousCommitResolution, CommitStatement, DeliveryIntentState, PublisherStore,
        RELEASE_BLOCKED_CODE, ReconciledIntentClassification, ReconciliationReport, ReleaseMode,
    };

    use crate::u12_harness::fixture::{
        EVAL_EPOCH_SECS, StoreProfile, TempExamDir, init_enabled_store, load_u12_fixture,
        sha256_hex, xorshift64,
    };
    use crate::u12_harness::matrix::{
        ExamFinding, RestartMatrixRow, RestartPhaseCounts, audit_restart_row,
        format_restart_matrix_markdown,
    };
    use crate::u12_harness::sink::{
        PrivateRecordingSink, PrivateSinkMode, PrivateSinkSnapshot,
        assert_private_sink_log_permissions,
    };
    use crate::u12_harness::worker_proc::{
        CommitFaultSpec, SpawnResult, WORKER_JOB_ENV, WatermarkCheckSpec, WorkerAction, WorkerJob,
        WorkerOutcome, execute_worker_job_from_env, run_worker_subprocess,
    };

    fn counts_from_store_and_sink(store_dir: &Path, sink_log_path: &Path) -> RestartPhaseCounts {
        let store = PublisherStore::open(store_dir).expect("open store for phase counts");
        let snap = store.read_snapshot().expect("read store snapshot");
        let trailing = store
            .inspect_uncommitted_trailing_commits()
            .expect("inspect trailing commits");
        let sink = PrivateSinkSnapshot::load(sink_log_path).expect("load private sink snapshot");

        let mut pending = 0usize;
        let mut in_progress = 0usize;
        let mut blocked_reauth = 0usize;
        let mut ambiguous = 0usize;
        let mut delivered = 0usize;
        for intent in snap.delivery_intents().values() {
            match intent.state() {
                DeliveryIntentState::Pending => pending += 1,
                DeliveryIntentState::InProgress { .. } => in_progress += 1,
                DeliveryIntentState::BlockedOnReauthorization { .. } => blocked_reauth += 1,
                DeliveryIntentState::AmbiguousCommit { .. } => ambiguous += 1,
                DeliveryIntentState::Delivered { .. } => delivered += 1,
            }
        }

        RestartPhaseCounts {
            committed_generation: snap.generation(),
            exposure_count: snap.total_exposure_count(),
            pending_intents: pending,
            in_progress_intents: in_progress,
            blocked_reauth_intents: blocked_reauth,
            ambiguous_intents: ambiguous,
            delivered_intents: delivered,
            uncommitted_trailing_commits: trailing.len(),
            temp_files_cleaned: 0,
            sink_calls: sink.call_count(),
            sink_bytes_written: sink.total_bytes_written(),
        }
    }

    fn counts_from_reconciliation(
        report: &ReconciliationReport,
        sink_log_path: &Path,
    ) -> RestartPhaseCounts {
        let sink = PrivateSinkSnapshot::load(sink_log_path).expect("load private sink snapshot");
        let mut pending = 0usize;
        let mut in_progress = 0usize;
        let mut blocked_reauth = 0usize;
        let mut ambiguous = 0usize;
        let mut delivered = 0usize;
        for entry in &report.intents {
            match entry.classification {
                ReconciledIntentClassification::PendingReady => pending += 1,
                ReconciledIntentClassification::InterruptedTransferRecoverable { .. } => {
                    in_progress += 1;
                }
                ReconciledIntentClassification::BlockedOnReauthorization { .. } => {
                    blocked_reauth += 1;
                }
                ReconciledIntentClassification::BlockedAmbiguousCommit { .. } => ambiguous += 1,
                ReconciledIntentClassification::AlreadyDelivered { .. } => delivered += 1,
            }
        }

        RestartPhaseCounts {
            committed_generation: report.committed_generation,
            exposure_count: report.total_exposure_count,
            pending_intents: pending,
            in_progress_intents: in_progress,
            blocked_reauth_intents: blocked_reauth,
            ambiguous_intents: ambiguous,
            delivered_intents: delivered,
            uncommitted_trailing_commits: report.uncommitted_trailing_commits.len(),
            temp_files_cleaned: report.store_recovery.aborted_temp_files_cleaned.len(),
            sink_calls: sink.call_count(),
            sink_bytes_written: sink.total_bytes_written(),
        }
    }

    fn run_job(dir: &TempExamDir, label: &str, action: WorkerAction) -> SpawnResult {
        let jobs_dir = dir.jobs_dir();
        let job = WorkerJob {
            store_dir: dir.store_dir(),
            sink_log_path: dir.sink_log_path(),
            receipt_path: jobs_dir.join(format!("{label}.receipt.json")),
            action,
        };
        run_worker_subprocess(&jobs_dir, label, &job)
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).expect("create backup dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(src).expect("src dir metadata");
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.permissions().mode()));
        }
        for entry in fs::read_dir(src).expect("read src dir") {
            let entry = entry.expect("dir entry");
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            let meta = fs::symlink_metadata(&src_path).expect("entry metadata");
            if meta.is_dir() {
                copy_dir_recursive(&src_path, &dst_path);
            } else {
                fs::copy(&src_path, &dst_path).expect("copy store file");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(
                        &dst_path,
                        fs::Permissions::from_mode(meta.permissions().mode()),
                    );
                }
            }
        }
    }

    mod golden {
        use super::*;

        /// Acceptance: `ken_u12_contract::golden` — The first interruption leaves zero bytes.
        /// Each later interruption retains one exposure even when the reported transfer is
        /// incomplete. Runs every phase in a separate OS child process against restartable
        /// on-disk storage and the private recording sink, auditing the complete restart matrix.
        #[test]
        fn interruption_sequence_before_commit_after_commit_and_mid_write_across_processes() {
            let fixture = load_u12_fixture();
            assert_eq!(fixture.fixture_version, "ken.dc07-crash-recovery-exam/v1");
            assert_eq!(fixture.probe, "DC07");
            assert_eq!(fixture.card, "U12");

            let parent_pid = std::process::id();
            let mut rows = Vec::new();

            for case in &fixture.restart_matrix_cases {
                let dir = TempExamDir::new(&case.scenario_id);
                let (_store, _fx, _pair) = init_enabled_store(
                    &dir.store_dir(),
                    &format!("store.u12.{}", case.scenario_id),
                    StoreProfile::SingleDomainSolo,
                );

                let request_id = format!("req.u12.{}", case.scenario_id);
                let payload_tag = format!("payload.{}", case.scenario_id);

                let (fault, sink_mode, crash_exit_on_fault, expected_hard_exit) =
                    match case.interruption_kind.as_str() {
                        "before_publish_head" => (
                            CommitFaultSpec::Before {
                                statement: CommitStatement::PublishHead,
                            },
                            PrivateSinkMode::AcceptFull,
                            Some(42),
                            Some(42),
                        ),
                        "after_publish_head" => (
                            CommitFaultSpec::After {
                                statement: CommitStatement::PublishHead,
                            },
                            PrivateSinkMode::AcceptFull,
                            Some(43),
                            Some(43),
                        ),
                        "mid_write_partial_reported" => (
                            CommitFaultSpec::None,
                            PrivateSinkMode::InterruptAfterBytes {
                                bytes_to_write: case.interrupt_after_bytes.unwrap_or(64),
                                detail: format!(
                                    "simulated partial write stop at {} bytes",
                                    case.interrupt_after_bytes.unwrap_or(64)
                                ),
                            },
                            None,
                            None,
                        ),
                        "mid_write_unknown_receipt" => (
                            CommitFaultSpec::None,
                            PrivateSinkMode::FailUnknownReceiptAfterBytes {
                                bytes_to_write: case.interrupt_after_bytes.unwrap_or(96),
                                detail: "transport dropped before receipt ack".to_owned(),
                            },
                            None,
                            None,
                        ),
                        "mid_write_hard_exit" => (
                            CommitFaultSpec::None,
                            PrivateSinkMode::HardCrashAfterBytes {
                                bytes_to_write: case.interrupt_after_bytes.unwrap_or(128),
                                exit_code: 77,
                            },
                            None,
                            Some(77),
                        ),
                        other => panic!("unsupported fixture interruptionKind: {other}"),
                    };

                // Phase 1: Separate OS worker process executes until interruption point.
                let worker_run = run_job(
                    &dir,
                    "01_worker_interrupt",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: request_id.clone(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: payload_tag.clone(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault,
                        sink_mode,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: crash_exit_on_fault,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                );

                let worker_pid = if let Some(expected_code) = expected_hard_exit {
                    assert_eq!(
                        worker_run.exit_code,
                        Some(expected_code),
                        "scenario {} expected child crash exit code {expected_code}, got {:?} (stdout: {}, stderr: {})",
                        case.scenario_id,
                        worker_run.exit_code,
                        worker_run.stdout,
                        worker_run.stderr
                    );
                    if let Some(receipt) = &worker_run.receipt {
                        receipt.worker_pid
                    } else {
                        // Hard crash inside write_committed_bytes exits before writing worker receipt;
                        // recover the exact child OS PID from the durable private recording sink!
                        let sink_snap = PrivateSinkSnapshot::load(&dir.sink_log_path())
                            .expect("load sink after hard exit");
                        assert_eq!(
                            sink_snap.entries.len(),
                            1,
                            "scenario {} hard exit must have flushed partial sink entry",
                            case.scenario_id
                        );
                        assert_eq!(
                            sink_snap.entries[0].hard_crash_exit_code,
                            Some(expected_code)
                        );
                        sink_snap.entries[0].worker_pid
                    }
                } else {
                    assert_eq!(
                        worker_run.exit_code,
                        Some(0),
                        "scenario {} expected clean interrupted worker exit, stderr: {}",
                        case.scenario_id,
                        worker_run.stderr
                    );
                    let receipt = worker_run
                        .receipt
                        .as_ref()
                        .expect("worker receipt on cooperative interruption");
                    assert!(
                        matches!(
                            receipt.outcome,
                            WorkerOutcome::CommittedAndInterrupted { .. }
                        ),
                        "scenario {} expected CommittedAndInterrupted, got {:?}",
                        case.scenario_id,
                        receipt.outcome
                    );
                    receipt.worker_pid
                };
                assert_ne!(
                    worker_pid, parent_pid,
                    "scenario {} worker must execute in a separate OS process",
                    case.scenario_id
                );

                let before_recovery =
                    counts_from_store_and_sink(&dir.store_dir(), &dir.sink_log_path());
                assert_eq!(
                    before_recovery.sink_bytes_written, case.expected_sink_bytes_after_interrupt,
                    "scenario {} sink bytes before recovery",
                    case.scenario_id
                );
                assert_eq!(
                    before_recovery.exposure_count, case.expected_exposures_after_interrupt,
                    "scenario {} exposure count before recovery",
                    case.scenario_id
                );

                // Phase 2: Brand-new OS recovery process reopens store and reconciles.
                // A hard OS exit (`std::process::exit(77)`) mid-write terminates without running
                // Rust `Drop` on `IntentHandoffLockGuard`, leaving `<root>/locks/intent-*.lock`
                // on disk; after confirming child exit, operator recovery breaks the stale lock.
                let hard_mid_write_exit = case.interruption_kind == "mid_write_hard_exit";
                let recovery_run = run_job(
                    &dir,
                    "02_recovery_reconcile",
                    WorkerAction::Reconcile {
                        break_stale_lock_first: hard_mid_write_exit,
                    },
                );
                assert_eq!(
                    recovery_run.exit_code,
                    Some(0),
                    "scenario {} recovery failed: {}",
                    case.scenario_id,
                    recovery_run.stderr
                );
                let recovery_receipt = recovery_run.receipt.expect("recovery receipt");
                let recovery_pid = recovery_receipt.worker_pid;
                assert_ne!(recovery_pid, parent_pid);
                assert_ne!(
                    recovery_pid, worker_pid,
                    "scenario {} recovery must run in a distinct OS process from interrupted worker",
                    case.scenario_id
                );

                let WorkerOutcome::Reconciled {
                    report,
                    broke_stale_lock,
                } = recovery_receipt.outcome
                else {
                    panic!(
                        "scenario {} expected Reconciled outcome, got {:?}",
                        case.scenario_id, recovery_receipt.outcome
                    );
                };
                assert_eq!(
                    broke_stale_lock, hard_mid_write_exit,
                    "scenario {} stale per-intent lock must exist iff child hard-exited mid-write",
                    case.scenario_id
                );
                let after_recovery = counts_from_reconciliation(&report, &dir.sink_log_path());

                assert_eq!(
                    after_recovery.exposure_count, case.expected_exposures_after_recovery,
                    "scenario {} exposure count after recovery",
                    case.scenario_id
                );
                assert_eq!(
                    after_recovery.uncommitted_trailing_commits,
                    case.expected_uncommitted_trailing_commits,
                    "scenario {} uncommitted trailing commits",
                    case.scenario_id
                );

                if case.expected_committed_before_recovery {
                    let entry = report
                        .intent_for_request(&request_id)
                        .expect("committed intent must survive process stop");
                    assert_eq!(entry.exposure_ids.len(), 1);
                    if case.interruption_kind == "after_publish_head" {
                        assert_eq!(
                            entry.classification,
                            ReconciledIntentClassification::PendingReady
                        );
                        assert!(
                            !report.store_recovery.aborted_temp_files_cleaned.is_empty(),
                            "post-PublishHead crash should leave ephemeral tmp files cleaned on recovery"
                        );
                    } else {
                        assert!(
                            matches!(
                                entry.classification,
                                ReconciledIntentClassification::InterruptedTransferRecoverable { .. }
                            ),
                            "mid-write interruption must classify as InterruptedTransferRecoverable, got {:?}",
                            entry.classification
                        );
                    }
                } else {
                    assert_eq!(
                        after_recovery.sink_bytes_written, 0,
                        "pre-commit interruption must leave zero bytes"
                    );
                    assert_eq!(after_recovery.sink_calls, 0);
                    assert_eq!(report.intents.len(), 0);
                }

                // Phase 3: Third distinct OS process retries the same request_id to completion.
                let retry_run = run_job(
                    &dir,
                    "03_retry_deliver",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: request_id.clone(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: payload_tag.clone(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                    },
                );
                assert_eq!(
                    retry_run.exit_code,
                    Some(0),
                    "scenario {} retry failed: {}",
                    case.scenario_id,
                    retry_run.stderr
                );
                let retry_receipt = retry_run.receipt.expect("retry receipt");
                let retry_pid = retry_receipt.worker_pid;
                assert_ne!(retry_pid, parent_pid);
                assert_ne!(retry_pid, worker_pid);
                assert_ne!(retry_pid, recovery_pid);

                let WorkerOutcome::CommittedAndDelivered {
                    attempt_number,
                    bytes_written,
                    exposure_count,
                    committed_byte_digest,
                    committed_byte_len,
                    reused_existing_allow,
                } = retry_receipt.outcome
                else {
                    panic!(
                        "scenario {} expected CommittedAndDelivered on retry, got {:?}",
                        case.scenario_id, retry_receipt.outcome
                    );
                };

                assert_eq!(exposure_count, case.expected_exposures_after_retry);
                assert_eq!(
                    reused_existing_allow,
                    case.expected_committed_before_recovery
                );
                assert_eq!(
                    bytes_written,
                    u64::try_from(committed_byte_len).expect("usize fits u64")
                );
                if case.interruption_kind.starts_with("mid_write") {
                    assert_eq!(
                        attempt_number, 2,
                        "mid-write retry must advance to attempt 2"
                    );
                } else {
                    assert_eq!(attempt_number, 1);
                }

                let sink_after_retry =
                    PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("load final sink");
                assert_private_sink_log_permissions(&dir.sink_log_path());
                let accepted_bytes = sink_after_retry
                    .accepted_bytes_for_request(&request_id)
                    .expect("accepted payload recorded in private sink");
                let retry_delivered_exact_committed_bytes = accepted_bytes.len()
                    == committed_byte_len
                    && sha256_hex(&accepted_bytes) == committed_byte_digest;
                assert!(
                    retry_delivered_exact_committed_bytes,
                    "scenario {} accepted bytes must match committed SHA-256 exactly",
                    case.scenario_id
                );

                let after_retry =
                    counts_from_store_and_sink(&dir.store_dir(), &dir.sink_log_path());
                assert_eq!(after_retry.delivered_intents, 1);
                assert_eq!(after_retry.pending_intents, 0);
                assert_eq!(after_retry.in_progress_intents, 0);

                let row = RestartMatrixRow {
                    scenario_id: case.scenario_id.clone(),
                    interruption_point: case.interruption_kind.clone(),
                    expected_committed_before_recovery: case.expected_committed_before_recovery,
                    expected_exposures_after_interrupt: case.expected_exposures_after_interrupt,
                    expected_exposures_after_recovery: case.expected_exposures_after_recovery,
                    expected_exposures_after_retry: case.expected_exposures_after_retry,
                    expected_sink_bytes_after_interrupt: case.expected_sink_bytes_after_interrupt,
                    expected_total_intents_after_recovery: usize::from(
                        case.expected_committed_before_recovery,
                    ),
                    expected_total_intents_after_retry: 1,
                    worker_pid,
                    recovery_pid,
                    retry_pid,
                    before_recovery,
                    after_recovery,
                    after_retry,
                    retry_delivered_exact_committed_bytes,
                };
                let findings = audit_restart_row(&row);
                assert!(
                    findings.is_empty(),
                    "scenario {} failed restart exam audit: {findings:?}",
                    case.scenario_id
                );
                rows.push(row);
            }

            assert_eq!(rows.len(), fixture.restart_matrix_cases.len());
            let markdown = format_restart_matrix_markdown(&rows);
            assert!(markdown.contains("pre_commit_before_publish_head"));
            assert!(markdown.contains("mid_write_hard_process_exit_128"));
            println!("\n{markdown}");
        }

        /// Risks: Audit pending, in-progress, and completed deliveries together after recovery,
        /// and verify an incomplete mid-write transfer (`B`) still blocks conflicting composition
        /// candidate `C` across OS process restarts (`RFC 12` §4–§5 worked trace A/B/C).
        #[test]
        fn reopening_audits_pending_in_progress_and_completed_deliveries_together_with_composition_accounting()
         {
            let fixture = load_u12_fixture();
            let dir = TempExamDir::new("combined-audit-abc");
            let (_store, _fx, _pair) = init_enabled_store(
                &dir.store_dir(),
                "store.u12.combined-audit",
                StoreProfile::MultiDomainOverlap,
            );

            // Process 1: Commit and completely deliver candidate A (11 units, sum 267).
            let run_a = run_job(
                &dir,
                "01_deliver_a",
                WorkerAction::CommitAndDeliver {
                    profile: StoreProfile::MultiDomainOverlap,
                    request_id: "req.u12.a".to_owned(),
                    candidate_key: Some("A".to_owned()),
                    payload_tag: "cand-a".to_owned(),
                    audience: "audience.partner-a".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    composition_domain: fixture.domains.partner_a_domain.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    fault: CommitFaultSpec::None,
                    sink_mode: PrivateSinkMode::AcceptFull,
                    watermark: WatermarkCheckSpec::LedgerOnly,
                    crash_exit_code_on_fault: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                },
            );
            assert_eq!(run_a.exit_code, Some(0), "A stderr: {}", run_a.stderr);
            let rec_a = run_a.receipt.expect("A receipt");
            assert!(matches!(
                rec_a.outcome,
                WorkerOutcome::CommittedAndDelivered { .. }
            ));

            // Process 2: Commit candidate B (units 1..5, sum 100) and HARD-CRASH mid-write at 64 bytes!
            let run_b = run_job(
                &dir,
                "02_crash_mid_write_b",
                WorkerAction::CommitAndDeliver {
                    profile: StoreProfile::MultiDomainOverlap,
                    request_id: "req.u12.b".to_owned(),
                    candidate_key: Some("B".to_owned()),
                    payload_tag: "cand-b".to_owned(),
                    audience: "audience.partner-b".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    composition_domain: fixture.domains.partner_a_domain.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    fault: CommitFaultSpec::None,
                    sink_mode: PrivateSinkMode::HardCrashAfterBytes {
                        bytes_to_write: 64,
                        exit_code: 77,
                    },
                    watermark: WatermarkCheckSpec::LedgerOnly,
                    crash_exit_code_on_fault: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                },
            );
            assert_eq!(
                run_b.exit_code,
                Some(77),
                "B expected hard crash exit 77, receipt={:?} stderr={}",
                run_b.receipt,
                run_b.stderr
            );

            // Process 3: Commit public release P and crash immediately AFTER PublishHead (Pending, 0 sink bytes).
            let run_p = run_job(
                &dir,
                "03_crash_post_commit_p",
                WorkerAction::CommitAndDeliver {
                    profile: StoreProfile::MultiDomainOverlap,
                    request_id: "req.u12.p".to_owned(),
                    candidate_key: None,
                    payload_tag: "cand-p".to_owned(),
                    audience: "audience.partner-a".to_owned(),
                    destination: fixture.destinations.public_sink.clone(),
                    composition_domain: fixture.domains.partner_a_domain.clone(),
                    mode: ReleaseMode::PublicMaterial,
                    fault: CommitFaultSpec::After {
                        statement: CommitStatement::PublishHead,
                    },
                    sink_mode: PrivateSinkMode::AcceptFull,
                    watermark: WatermarkCheckSpec::LedgerOnly,
                    crash_exit_code_on_fault: Some(43),
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 30,
                },
            );
            assert_eq!(
                run_p.exit_code,
                Some(43),
                "P expected post-PublishHead exit 43, receipt={:?} stderr={}",
                run_p.receipt,
                run_p.stderr
            );

            // Process 4: Reopen and audit pending, in-progress, and completed deliveries TOGETHER!
            // Process 2 hard-exited (`exit(77)`) mid-write while holding B's per-intent handoff
            // lock; after confirming exit, operator recovery clears that stale intent lock.
            let run_rec = run_job(
                &dir,
                "04_reconcile_all",
                WorkerAction::Reconcile {
                    break_stale_lock_first: true,
                },
            );
            assert_eq!(run_rec.exit_code, Some(0), "rec stderr: {}", run_rec.stderr);
            let (rec_report, broke_stale_lock) =
                match run_rec.receipt.expect("reconcile receipt").outcome {
                    WorkerOutcome::Reconciled {
                        report,
                        broke_stale_lock,
                    } => (report, broke_stale_lock),
                    other => panic!("expected Reconciled, got {other:?}"),
                };
            assert!(
                broke_stale_lock,
                "hard mid-write exit of B must leave a stale per-intent lock cleared by recovery"
            );

            assert_eq!(rec_report.intents.len(), 3);
            assert_eq!(rec_report.delivered_intents().len(), 1);
            assert_eq!(rec_report.recoverable_intents().len(), 2);
            assert!(matches!(
                rec_report
                    .intent_for_request("req.u12.a")
                    .expect("A")
                    .classification,
                ReconciledIntentClassification::AlreadyDelivered { .. }
            ));
            assert!(matches!(
                rec_report
                    .intent_for_request("req.u12.b")
                    .expect("B")
                    .classification,
                ReconciledIntentClassification::InterruptedTransferRecoverable {
                    attempt_count: 1,
                    bytes_written: 0,
                }
            ));
            assert_eq!(
                rec_report
                    .intent_for_request("req.u12.p")
                    .expect("P")
                    .classification,
                ReconciledIntentClassification::PendingReady
            );
            // A (3 overlapping domains) + B (3 overlapping domains) + P (public + 3 overlapping = 4) = 10 exposures retained.
            assert_eq!(rec_report.total_exposure_count, 10);

            // Process 5: Attempt candidate C (units 6..10, sum 150) BEFORE B finishes delivering.
            // Because B's exposure is retained across process death, C MUST be DENIED with 0 bytes written!
            let sink_bytes_before_c = PrivateSinkSnapshot::load(&dir.sink_log_path())
                .expect("sink before C")
                .total_bytes_written();
            let run_c = run_job(
                &dir,
                "05_attempt_conflicting_c",
                WorkerAction::CommitAndDeliver {
                    profile: StoreProfile::MultiDomainOverlap,
                    request_id: "req.u12.c".to_owned(),
                    candidate_key: Some("C".to_owned()),
                    payload_tag: "cand-c".to_owned(),
                    audience: "audience.partner-c".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    composition_domain: fixture.domains.partner_a_domain.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    fault: CommitFaultSpec::None,
                    sink_mode: PrivateSinkMode::AcceptFull,
                    watermark: WatermarkCheckSpec::LedgerOnly,
                    crash_exit_code_on_fault: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 40,
                },
            );
            assert_eq!(run_c.exit_code, Some(0), "C stderr: {}", run_c.stderr);
            let rec_c = run_c.receipt.expect("C receipt");
            assert!(
                matches!(
                    rec_c.outcome,
                    WorkerOutcome::CommitRefused {
                        ref verdict,
                        ref public_code,
                        ..
                    } if verdict == "Deny" && public_code == RELEASE_BLOCKED_CODE
                ),
                "C must be denied because interrupted B retained its exposure, got {:?}",
                rec_c.outcome
            );
            let sink_after_c =
                PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("sink after C");
            assert_eq!(sink_after_c.total_bytes_written(), sink_bytes_before_c);
            assert_eq!(sink_after_c.bytes_written_for_request("req.u12.c"), 0);

            // Process 6 & 7: Retry B and P to completion; exposure count stays 10 and all 3 are Delivered.
            let retry_b = run_job(
                &dir,
                "06_retry_b",
                WorkerAction::DeliverRetry {
                    profile: StoreProfile::MultiDomainOverlap,
                    request_id: "req.u12.b".to_owned(),
                    payload_tag: "cand-b".to_owned(),
                    audience: "audience.partner-b".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    sink_mode: PrivateSinkMode::AcceptFull,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 50,
                },
            );
            assert_eq!(
                retry_b.exit_code,
                Some(0),
                "retry B stderr: {}",
                retry_b.stderr
            );
            assert!(matches!(
                retry_b.receipt.expect("retry B receipt").outcome,
                WorkerOutcome::CommittedAndDelivered {
                    attempt_number: 2,
                    ..
                }
            ));

            let retry_p = run_job(
                &dir,
                "07_retry_p",
                WorkerAction::DeliverRetry {
                    profile: StoreProfile::MultiDomainOverlap,
                    request_id: "req.u12.p".to_owned(),
                    payload_tag: "cand-p".to_owned(),
                    audience: "audience.partner-a".to_owned(),
                    destination: fixture.destinations.public_sink.clone(),
                    mode: ReleaseMode::PublicMaterial,
                    sink_mode: PrivateSinkMode::AcceptFull,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 60,
                },
            );
            assert_eq!(
                retry_p.exit_code,
                Some(0),
                "retry P stderr: {}",
                retry_p.stderr
            );
            assert!(matches!(
                retry_p.receipt.expect("retry P receipt").outcome,
                WorkerOutcome::CommittedAndDelivered {
                    attempt_number: 1,
                    ..
                }
            ));

            let final_rec = run_job(
                &dir,
                "08_final_audit",
                WorkerAction::Reconcile {
                    break_stale_lock_first: false,
                },
            );
            let final_report = match final_rec.receipt.expect("final rec").outcome {
                WorkerOutcome::Reconciled { report, .. } => report,
                other => panic!("expected Reconciled, got {other:?}"),
            };
            assert_eq!(final_report.total_exposure_count, 10);
            assert_eq!(final_report.delivered_intents().len(), 3);
            assert_eq!(final_report.recoverable_intents().len(), 0);
            assert_private_sink_log_permissions(&dir.sink_log_path());
        }

        /// Negative control (`evidence-exam.md` §1.4 & `#117` Outcome / Known failure modes):
        /// proves the restart exam oracle detects premature bytes, lost exposures after process
        /// exit, duplicated exposures on retry, same-process in-memory mocks, and incomplete
        /// pending+completed delivery audits.
        #[test]
        fn restart_exam_oracle_negative_control_detects_premature_bytes_lost_exposures_and_in_memory_mocks()
         {
            let clean_post_commit = RestartMatrixRow {
                scenario_id: "clean_baseline".to_owned(),
                interruption_point: "after_publish_head".to_owned(),
                expected_committed_before_recovery: true,
                expected_exposures_after_interrupt: 1,
                expected_exposures_after_recovery: 1,
                expected_exposures_after_retry: 1,
                expected_sink_bytes_after_interrupt: 0,
                expected_total_intents_after_recovery: 1,
                expected_total_intents_after_retry: 1,
                worker_pid: 1001,
                recovery_pid: 1002,
                retry_pid: 1003,
                before_recovery: RestartPhaseCounts {
                    committed_generation: 2,
                    exposure_count: 1,
                    pending_intents: 1,
                    ..RestartPhaseCounts::default()
                },
                after_recovery: RestartPhaseCounts {
                    committed_generation: 2,
                    exposure_count: 1,
                    pending_intents: 1,
                    ..RestartPhaseCounts::default()
                },
                after_retry: RestartPhaseCounts {
                    committed_generation: 4,
                    exposure_count: 1,
                    delivered_intents: 1,
                    sink_calls: 1,
                    sink_bytes_written: 512,
                    ..RestartPhaseCounts::default()
                },
                retry_delivered_exact_committed_bytes: true,
            };
            assert_eq!(audit_restart_row(&clean_post_commit), Vec::new());

            // 1. Premature bytes written on a pre-commit interruption MUST be detected.
            let mut premature = clean_post_commit.clone();
            premature.scenario_id = "buggy_premature_bytes".to_owned();
            premature.expected_committed_before_recovery = false;
            premature.expected_exposures_after_interrupt = 0;
            premature.expected_exposures_after_recovery = 0;
            premature.expected_total_intents_after_recovery = 0;
            premature.before_recovery.exposure_count = 0;
            premature.before_recovery.pending_intents = 0;
            premature.before_recovery.sink_calls = 1;
            premature.before_recovery.sink_bytes_written = 12;
            premature.after_recovery.exposure_count = 0;
            premature.after_recovery.pending_intents = 0;
            premature.after_recovery.sink_calls = 1;
            premature.after_recovery.sink_bytes_written = 12;
            assert!(
                audit_restart_row(&premature).iter().any(|f| matches!(
                    f,
                    ExamFinding::PrematureBytesDetected {
                        observed_sink_bytes: 12,
                        ..
                    }
                )),
                "oracle must flag premature bytes"
            );

            // 2. Lost exposure after process exit (in-memory mock failure mode) MUST be detected.
            let mut lost_exposure = clean_post_commit.clone();
            lost_exposure.scenario_id = "buggy_lost_exposure".to_owned();
            lost_exposure.after_recovery.exposure_count = 0;
            assert!(
                audit_restart_row(&lost_exposure).iter().any(|f| matches!(
                    f,
                    ExamFinding::LostExposureRecord {
                        phase: "after_recovery",
                        expected: 1,
                        observed: 0,
                        ..
                    }
                )),
                "oracle must flag lost exposure record after restart"
            );

            // 3. Duplicate exposure on retry MUST be detected.
            let mut dup_exposure = clean_post_commit.clone();
            dup_exposure.scenario_id = "buggy_duplicate_exposure".to_owned();
            dup_exposure.after_retry.exposure_count = 2;
            assert!(
                audit_restart_row(&dup_exposure).iter().any(|f| matches!(
                    f,
                    ExamFinding::DuplicateExposureRecord {
                        phase: "after_retry",
                        expected: 1,
                        observed: 2,
                        ..
                    }
                )),
                "oracle must flag duplicated exposure on retry"
            );

            // 4. Same-process in-memory mock (no real OS restart) MUST be detected.
            let mut same_proc = clean_post_commit.clone();
            same_proc.scenario_id = "buggy_in_memory_same_pid".to_owned();
            same_proc.recovery_pid = same_proc.worker_pid;
            assert!(
                audit_restart_row(&same_proc)
                    .iter()
                    .any(|f| matches!(f, ExamFinding::SameProcessNotRestarted { .. })),
                "oracle must flag same-process mock"
            );

            // 5. Missing completed/pending delivery from combined audit MUST be detected.
            let mut missing_audit = clean_post_commit.clone();
            missing_audit.scenario_id = "buggy_dropped_intent_audit".to_owned();
            missing_audit.after_recovery.pending_intents = 0;
            assert!(
                audit_restart_row(&missing_audit).iter().any(|f| matches!(
                    f,
                    ExamFinding::PendingAndCompletedAuditMismatch {
                        phase: "after_recovery",
                        ..
                    }
                )),
                "oracle must flag incomplete pending+completed audit"
            );

            // 6. Premature sink bytes on a post-commit pre-handoff crash (`after_publish_head`,
            //    expected_committed_before_recovery == true, expected_sink_bytes_after_interrupt == 0)
            //    MUST be detected.
            let mut post_commit_premature = clean_post_commit.clone();
            post_commit_premature.scenario_id = "buggy_post_commit_premature_bytes".to_owned();
            post_commit_premature.before_recovery.sink_calls = 1;
            post_commit_premature.before_recovery.sink_bytes_written = 12;
            post_commit_premature.after_recovery.sink_calls = 1;
            post_commit_premature.after_recovery.sink_bytes_written = 12;
            assert!(
                audit_restart_row(&post_commit_premature)
                    .iter()
                    .any(|f| matches!(
                        f,
                        ExamFinding::PrematureBytesDetected {
                            observed_sink_bytes: 12,
                            ..
                        }
                    )),
                "oracle must flag premature bytes on post-commit pre-handoff crash"
            );

            // 7. Post-retry intent still pending instead of delivered MUST be detected even when
            //    total_classified_intents() equals expected_total_intents_after_retry.
            let mut pending_after_retry = clean_post_commit.clone();
            pending_after_retry.scenario_id = "buggy_pending_after_retry".to_owned();
            pending_after_retry.after_retry.pending_intents = 1;
            pending_after_retry.after_retry.delivered_intents = 0;
            assert!(
                audit_restart_row(&pending_after_retry)
                    .iter()
                    .any(|f| matches!(
                        f,
                        ExamFinding::UndeliveredIntentsAfterRetry {
                            expected_delivered_intents: 1,
                            observed_delivered_intents: 0,
                            pending_intents: 1,
                            ..
                        }
                    )),
                "oracle must flag undelivered pending intent after retry"
            );

            // 8. Observed interrupt sink bytes below expected_sink_bytes_after_interrupt MUST be detected.
            let mut underwritten_interrupt = clean_post_commit;
            underwritten_interrupt.scenario_id = "buggy_underwritten_interrupt_bytes".to_owned();
            underwritten_interrupt.interruption_point = "mid_write_partial_reported".to_owned();
            underwritten_interrupt.expected_sink_bytes_after_interrupt = 64;
            underwritten_interrupt.before_recovery.sink_calls = 1;
            underwritten_interrupt.before_recovery.sink_bytes_written = 32;
            underwritten_interrupt.after_recovery.sink_calls = 1;
            underwritten_interrupt.after_recovery.sink_bytes_written = 32;
            assert!(
                audit_restart_row(&underwritten_interrupt)
                    .iter()
                    .any(|f| matches!(
                        f,
                        ExamFinding::UnexpectedInterruptSinkBytes {
                            phase: "before_recovery",
                            expected_sink_bytes: 64,
                            observed_sink_bytes: 32,
                            ..
                        }
                    )),
                "oracle must flag underwritten interrupt sink bytes"
            );
        }
    }

    mod boundary {
        use super::*;

        /// Acceptance: `ken_u12_contract::boundary` (1/2) — An ambiguous commit blocks retry
        /// across separate OS processes until explicit reconciliation, never leaking bytes
        /// or discarding exposures. Also exercises explicit stale-lock recovery after a
        /// `SIGKILL`-style lock-holding worker crash.
        #[test]
        fn ambiguous_commit_blocks_retry_across_processes_until_explicit_reconciliation() {
            let fixture = load_u12_fixture();
            let dir = TempExamDir::new("ambiguous-commit-boundary");
            let (_store, _fx, _pair) = init_enabled_store(
                &dir.store_dir(),
                "store.u12.ambiguous",
                StoreProfile::SingleDomainSolo,
            );

            // Process 1: Commit req.ambig and stop immediately after PublishHead (0 sink bytes, 1 exposure).
            let req_id = "req.u12.ambig";
            let run_commit = run_job(
                &dir,
                "01_commit_stop_post_head",
                WorkerAction::CommitAndDeliver {
                    profile: StoreProfile::SingleDomainSolo,
                    request_id: req_id.to_owned(),
                    candidate_key: Some("A".to_owned()),
                    payload_tag: "ambig-a".to_owned(),
                    audience: "audience.solo".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    composition_domain: fixture.domains.solo_domain.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    fault: CommitFaultSpec::After {
                        statement: CommitStatement::PublishHead,
                    },
                    sink_mode: PrivateSinkMode::AcceptFull,
                    watermark: WatermarkCheckSpec::LedgerOnly,
                    crash_exit_code_on_fault: Some(43),
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                },
            );
            assert_eq!(run_commit.exit_code, Some(43));

            // Process 2: Flag req.ambig as AmbiguousCommit.
            let run_flag = run_job(
                &dir,
                "02_mark_ambiguous",
                WorkerAction::MarkAmbiguousCommit {
                    request_id: req_id.to_owned(),
                    detail: "commit confirmation timed out across power boundary".to_owned(),
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                },
            );
            assert_eq!(
                run_flag.exit_code,
                Some(0),
                "flag stderr: {}",
                run_flag.stderr
            );
            assert!(matches!(
                run_flag.receipt.expect("flag receipt").outcome,
                WorkerOutcome::MarkedAmbiguous { .. }
            ));

            // Process 3: Reopen and reconcile; intent must be classified BlockedAmbiguousCommit.
            let run_rec = run_job(
                &dir,
                "03_reconcile_ambiguous",
                WorkerAction::Reconcile {
                    break_stale_lock_first: false,
                },
            );
            assert_eq!(run_rec.exit_code, Some(0));
            let report = match run_rec.receipt.expect("rec").outcome {
                WorkerOutcome::Reconciled { report, .. } => report,
                other => panic!("expected Reconciled, got {other:?}"),
            };
            assert_eq!(report.total_exposure_count, 1);
            assert_eq!(report.ambiguous_commit_intents().len(), 1);
            assert_eq!(report.recoverable_intents().len(), 0);

            // Process 4: Attempt deliver_request retry -> MUST block with RELEASE_BLOCKED and 0 sink bytes.
            let run_blocked_deliver = run_job(
                &dir,
                "04_retry_blocked_deliver",
                WorkerAction::DeliverRetry {
                    profile: StoreProfile::SingleDomainSolo,
                    request_id: req_id.to_owned(),
                    payload_tag: "ambig-a".to_owned(),
                    audience: "audience.solo".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    sink_mode: PrivateSinkMode::AcceptFull,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 30,
                },
            );
            assert_eq!(run_blocked_deliver.exit_code, Some(0));
            assert!(matches!(
                run_blocked_deliver.receipt.expect("blocked deliver").outcome,
                WorkerOutcome::CommittedAndBlockedAmbiguous {
                    ref public_code,
                    exposure_count: 1,
                } if public_code == RELEASE_BLOCKED_CODE
            ));

            // Process 5: Attempt commit_and_deliver replay -> MUST also block with RELEASE_BLOCKED and 0 bytes.
            let run_blocked_commit = run_job(
                &dir,
                "05_retry_blocked_commit_and_deliver",
                WorkerAction::CommitAndDeliver {
                    profile: StoreProfile::SingleDomainSolo,
                    request_id: req_id.to_owned(),
                    candidate_key: Some("A".to_owned()),
                    payload_tag: "ambig-a".to_owned(),
                    audience: "audience.solo".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    composition_domain: fixture.domains.solo_domain.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    fault: CommitFaultSpec::None,
                    sink_mode: PrivateSinkMode::AcceptFull,
                    watermark: WatermarkCheckSpec::LedgerOnly,
                    crash_exit_code_on_fault: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 40,
                },
            );
            assert_eq!(run_blocked_commit.exit_code, Some(0));
            assert!(matches!(
                run_blocked_commit.receipt.expect("blocked commit").outcome,
                WorkerOutcome::CommittedAndBlockedAmbiguous {
                    ref public_code,
                    exposure_count: 1,
                } if public_code == RELEASE_BLOCKED_CODE
            ));
            let sink_before_reconcile =
                PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("sink before reconcile");
            assert_eq!(sink_before_reconcile.call_count(), 0);
            assert_eq!(sink_before_reconcile.total_bytes_written(), 0);

            // Process 6: Simulate SIGKILL-style stale store.lock crash and verify safe lock boundary.
            let run_stale = run_job(
                &dir,
                "06_stale_lock_crash",
                WorkerAction::SimulateStaleLockCrash { exit_code: 88 },
            );
            assert_eq!(run_stale.exit_code, Some(88));
            assert!(dir.store_dir().join("store.lock").exists());

            // Process 7: Writer with fast timeout refuses to auto-break stale lock.
            let run_locked = run_job(
                &dir,
                "07_refuse_auto_break_lock",
                WorkerAction::AttemptLockedOpenWithFastTimeout,
            );
            assert_eq!(run_locked.exit_code, Some(0));
            assert!(matches!(
                run_locked.receipt.expect("locked receipt").outcome,
                WorkerOutcome::Error {
                    ref error_kind,
                    ..
                } if error_kind == "lock_timeout"
            ));

            // Process 8: Explicit operator stale-lock break + reopen & reconcile succeeds with 1 exposure retained.
            let run_break = run_job(
                &dir,
                "08_break_lock_and_reconcile",
                WorkerAction::Reconcile {
                    break_stale_lock_first: true,
                },
            );
            assert_eq!(run_break.exit_code, Some(0));
            assert!(matches!(
                run_break.receipt.expect("break receipt").outcome,
                WorkerOutcome::Reconciled {
                    broke_stale_lock: true,
                    ref report,
                } if report.total_exposure_count == 1 && report.ambiguous_commit_intents().len() == 1
            ));

            // Process 8b: Invalid ConfirmDelivered byte count MUST be rejected without altering state.
            let run_bad_confirm = run_job(
                &dir,
                "08b_reject_bad_confirm_delivered",
                WorkerAction::ReconcileAmbiguousCommit {
                    request_id: req_id.to_owned(),
                    resolution: AmbiguousCommitResolution::ConfirmDelivered {
                        attempt_count: 1,
                        bytes_delivered: 1,
                        audit_note: "wrong byte count should fail closed".to_owned(),
                    },
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 45,
                },
            );
            assert_eq!(run_bad_confirm.exit_code, Some(0));
            assert!(matches!(
                run_bad_confirm.receipt.expect("bad confirm").outcome,
                WorkerOutcome::Error {
                    ref error_kind,
                    ref detail,
                } if error_kind == "delivery_error" && detail.contains("invalid reconciliation")
            ));

            // Process 9: Explicitly reconcile ambiguous commit -> AllowRetryAfterVerification.
            let run_resolve = run_job(
                &dir,
                "09_reconcile_allow_retry",
                WorkerAction::ReconcileAmbiguousCommit {
                    request_id: req_id.to_owned(),
                    resolution: AmbiguousCommitResolution::AllowRetryAfterVerification {
                        audit_note: "verified sealed tx/state/blob integrity after restart"
                            .to_owned(),
                    },
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 50,
                },
            );
            assert_eq!(run_resolve.exit_code, Some(0));
            assert!(matches!(
                run_resolve.receipt.expect("resolve receipt").outcome,
                WorkerOutcome::ReconciledAmbiguous { .. }
            ));

            // Process 10: Retry now succeeds, writing exact committed bytes once with 1 exposure retained!
            let run_retry = run_job(
                &dir,
                "10_retry_after_reconciliation",
                WorkerAction::DeliverRetry {
                    profile: StoreProfile::SingleDomainSolo,
                    request_id: req_id.to_owned(),
                    payload_tag: "ambig-a".to_owned(),
                    audience: "audience.solo".to_owned(),
                    destination: fixture.destinations.primary.clone(),
                    mode: ReleaseMode::RestrictedAggregate,
                    sink_mode: PrivateSinkMode::AcceptFull,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 60,
                },
            );
            assert_eq!(
                run_retry.exit_code,
                Some(0),
                "retry stderr: {}",
                run_retry.stderr
            );
            let retry_receipt = run_retry.receipt.expect("retry receipt");
            assert!(matches!(
                retry_receipt.outcome,
                WorkerOutcome::CommittedAndDelivered {
                    attempt_number: 1,
                    exposure_count: 1,
                    ..
                }
            ));
            let final_sink = PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("final sink");
            assert_private_sink_log_permissions(&dir.sink_log_path());
            assert_eq!(final_sink.call_count(), 1);
            assert!(final_sink.accepted_bytes_for_request(req_id).is_some());
        }

        /// Acceptance: `ken_u12_contract::boundary` (2/2) — A missing history segment prevents
        /// a fresh delivery under a different request ID, writing zero bytes across all three
        /// missing-segment modes (deleted tx segment, stale backup missing a committed segment
        /// against known watermark, and missing domain ledger partition).
        #[test]
        fn missing_history_segment_prevents_fresh_delivery_under_different_request_id() {
            let fixture = load_u12_fixture();

            // Mode A: Deleted sealed transaction history segment (`tx/gen-00000000000000000002.tx`).
            {
                let dir = TempExamDir::new("missing-tx-segment");
                let (_store, _fx, _pair) = init_enabled_store(
                    &dir.store_dir(),
                    "store.u12.missing-tx",
                    StoreProfile::SingleDomainSolo,
                );

                // Process 1: Commit and deliver request #1 (generation 2).
                let run_1 = run_job(
                    &dir,
                    "01_commit_origin",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: "req.u12.origin-1".to_owned(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: "origin-1".to_owned(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                );
                assert_eq!(run_1.exit_code, Some(0), "origin stderr: {}", run_1.stderr);
                let sink_bytes_after_origin = PrivateSinkSnapshot::load(&dir.sink_log_path())
                    .expect("sink after origin")
                    .total_bytes_written();
                assert!(sink_bytes_after_origin > 0);

                // Delete history segment `tx/gen-00000000000000000002.tx` on disk.
                let missing_tx = dir
                    .store_dir()
                    .join("tx")
                    .join("gen-00000000000000000002.tx");
                assert!(missing_tx.exists());
                fs::remove_file(&missing_tx).expect("remove tx segment");

                // Process 2: Attempt fresh delivery under a DIFFERENT request_id -> MUST fail closed with 0 new bytes!
                let run_fresh = run_job(
                    &dir,
                    "02_fresh_request_after_missing_tx",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: "req.u12.fresh-different-id-a".to_owned(),
                        candidate_key: Some("B".to_owned()),
                        payload_tag: "fresh-b".to_owned(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                    },
                );
                assert_eq!(run_fresh.exit_code, Some(0));
                let fresh_receipt = run_fresh.receipt.expect("fresh receipt");
                assert!(
                    matches!(
                        fresh_receipt.outcome,
                        WorkerOutcome::Error {
                            ref error_kind,
                            ref detail,
                        } if error_kind == "integrity_failed"
                            && detail.contains("TransactionChainBroken")
                    ),
                    "missing tx segment must fail closed with TransactionChainBroken, got {:?}",
                    fresh_receipt.outcome
                );

                // Process 3: Reconcile also fails closed on missing history segment.
                let run_rec = run_job(
                    &dir,
                    "03_reconcile_missing_tx",
                    WorkerAction::Reconcile {
                        break_stale_lock_first: false,
                    },
                );
                assert_eq!(run_rec.exit_code, Some(0));
                assert!(matches!(
                    run_rec.receipt.expect("rec receipt").outcome,
                    WorkerOutcome::Error {
                        ref error_kind,
                        ..
                    } if error_kind == "integrity_failed"
                ));

                let final_sink =
                    PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("final sink");
                assert_eq!(final_sink.total_bytes_written(), sink_bytes_after_origin);
                assert_eq!(
                    final_sink.bytes_written_for_request("req.u12.fresh-different-id-a"),
                    0
                );
            }

            // Mode B: Stale/incomplete backup restore missing a committed history segment
            // (reverted to generation 1, missing generation 2's exposure against known watermark).
            {
                let dir = TempExamDir::new("missing-segment-stale-backup");
                let (_store, _fx, _pair) = init_enabled_store(
                    &dir.store_dir(),
                    "store.u12.stale-backup",
                    StoreProfile::SingleDomainSolo,
                );

                // Save generation-1 backup before origin release is committed.
                let backup_dir = dir.path().join("gen1_backup");
                copy_dir_recursive(&dir.store_dir(), &backup_dir);

                // Process 1: Commit and deliver origin request (advances soloDomain to sequence 1).
                let run_1 = run_job(
                    &dir,
                    "01_commit_origin_b",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: "req.u12.origin-b".to_owned(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: "origin-b".to_owned(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                );
                assert_eq!(run_1.exit_code, Some(0));

                // Capture the known committed watermark for soloDomain before incomplete restore.
                let known_head = PublisherStore::open(dir.store_dir())
                    .expect("open post-origin store")
                    .read_snapshot()
                    .expect("snap")
                    .domain_heads()
                    .get(&fixture.domains.solo_domain)
                    .cloned()
                    .expect("solo domain head");
                assert_eq!(known_head.head_sequence, 1);

                let sink_bytes_before = PrivateSinkSnapshot::load(&dir.sink_log_path())
                    .expect("sink before")
                    .total_bytes_written();

                // Restore incomplete gen-1 backup (missing gen-2 history segment!).
                fs::remove_dir_all(dir.store_dir()).expect("remove current store");
                copy_dir_recursive(&backup_dir, &dir.store_dir());

                // Process 2: Fresh delivery under a DIFFERENT request_id MUST be refused (`Review`), 0 bytes!
                let run_fresh = run_job(
                    &dir,
                    "02_fresh_request_after_stale_restore",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: "req.u12.fresh-different-id-b".to_owned(),
                        candidate_key: Some("B".to_owned()),
                        payload_tag: "fresh-b-stale".to_owned(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::RequireSingleDomain {
                            domain_id: fixture.domains.solo_domain.clone(),
                            min_expected_sequence: known_head.head_sequence,
                            expected_head_digest: Some(known_head.head_digest),
                        },
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 30,
                    },
                );
                assert_eq!(run_fresh.exit_code, Some(0));
                let receipt = run_fresh.receipt.expect("fresh stale receipt");
                assert!(
                    matches!(
                        receipt.outcome,
                        WorkerOutcome::CommitRefused {
                            ref verdict,
                            ref public_code,
                            ref reason_debug,
                        } if verdict == "Review"
                            && public_code == RELEASE_BLOCKED_CODE
                            && reason_debug.contains("UnexplainedHistoryDrop")
                            && reason_debug.contains("MissingHistory")
                    ),
                    "stale restore missing history segment must yield Review/UnexplainedHistoryDrop, got {:?}",
                    receipt.outcome
                );

                let final_sink =
                    PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("final sink");
                assert_eq!(final_sink.total_bytes_written(), sink_bytes_before);
                assert_eq!(
                    final_sink.bytes_written_for_request("req.u12.fresh-different-id-b"),
                    0
                );
            }

            // Mode C: Missing composition-domain history partition for a fresh request_id.
            {
                let dir = TempExamDir::new("missing-domain-partition");
                let (_store, _fx, _pair) = init_enabled_store(
                    &dir.store_dir(),
                    "store.u12.missing-partition",
                    StoreProfile::SingleDomainSolo,
                );

                let run_fresh = run_job(
                    &dir,
                    "01_fresh_request_missing_partition",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: "req.u12.fresh-different-id-c".to_owned(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: "fresh-missing-dom".to_owned(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::RequireSingleDomain {
                            domain_id: "comp.u12.unmounted-missing-segment".to_owned(),
                            min_expected_sequence: 1,
                            expected_head_digest: None,
                        },
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                );
                assert_eq!(run_fresh.exit_code, Some(0));
                let receipt = run_fresh.receipt.expect("missing partition receipt");
                assert!(
                    matches!(
                        receipt.outcome,
                        WorkerOutcome::CommitRefused {
                            ref verdict,
                            ref public_code,
                            ref reason_debug,
                        } if verdict == "Review"
                            && public_code == RELEASE_BLOCKED_CODE
                            && reason_debug.contains("MissingLedgerPartition")
                    ),
                    "missing domain history partition must yield Review/MissingLedgerPartition, got {:?}",
                    receipt.outcome
                );
                let final_sink =
                    PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("final sink");
                assert_eq!(final_sink.call_count(), 0);
                assert_eq!(final_sink.total_bytes_written(), 0);
            }
        }

        /// Edge test: Interruption at EVERY pre-commit statement boundary (`AcquireLock` through
        /// `PublishHead` before) in a separate OS process leaves zero bytes and zero exposures,
        /// and cleanly recovers on retry.
        #[test]
        fn pre_commit_fault_at_every_statement_boundary_leaves_zero_bytes_and_zero_exposures() {
            let fixture = load_u12_fixture();
            let pre_commit_faults = [
                (
                    "before_acquire_lock",
                    CommitFaultSpec::Before {
                        statement: CommitStatement::AcquireLock,
                    },
                ),
                (
                    "after_acquire_lock",
                    CommitFaultSpec::After {
                        statement: CommitStatement::AcquireLock,
                    },
                ),
                (
                    "before_load_state",
                    CommitFaultSpec::Before {
                        statement: CommitStatement::LoadAndVerifyCurrentState,
                    },
                ),
                (
                    "after_verify_snapshot",
                    CommitFaultSpec::After {
                        statement: CommitStatement::VerifySnapshotAndRecheck,
                    },
                ),
                (
                    "after_stage_blob",
                    CommitFaultSpec::After {
                        statement: CommitStatement::StageProtectedBlob,
                    },
                ),
                (
                    "after_stage_decision",
                    CommitFaultSpec::After {
                        statement: CommitStatement::StageDecisionRecord,
                    },
                ),
                (
                    "after_stage_domain_0",
                    CommitFaultSpec::After {
                        statement: CommitStatement::StageDomainExposure { domain_index: 0 },
                    },
                ),
                (
                    "after_stage_intent",
                    CommitFaultSpec::After {
                        statement: CommitStatement::StageDeliveryIntent,
                    },
                ),
                (
                    "after_write_tx",
                    CommitFaultSpec::After {
                        statement: CommitStatement::WriteTransactionRecord,
                    },
                ),
                (
                    "after_write_state",
                    CommitFaultSpec::After {
                        statement: CommitStatement::WriteStateSnapshot,
                    },
                ),
                (
                    "before_publish_head",
                    CommitFaultSpec::Before {
                        statement: CommitStatement::PublishHead,
                    },
                ),
            ];

            for (label, fault) in pre_commit_faults {
                let dir = TempExamDir::new(&format!("precommit-{label}"));
                let (_store, _fx, _pair) = init_enabled_store(
                    &dir.store_dir(),
                    &format!("store.u12.{label}"),
                    StoreProfile::SingleDomainSolo,
                );
                let req_id = format!("req.u12.{label}");

                let crash = run_job(
                    &dir,
                    "01_precommit_crash",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: req_id.clone(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: format!("tag-{label}"),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: Some(42),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                );
                assert_eq!(crash.exit_code, Some(42), "pre-commit fault {label} exit");

                let sink_snap =
                    PrivateSinkSnapshot::load(&dir.sink_log_path()).expect("sink after precommit");
                assert_eq!(
                    sink_snap.call_count(),
                    0,
                    "{label}: zero sink calls allowed before commit"
                );
                assert_eq!(
                    sink_snap.total_bytes_written(),
                    0,
                    "{label}: zero premature bytes allowed before commit"
                );

                let rec = run_job(
                    &dir,
                    "02_reconcile",
                    WorkerAction::Reconcile {
                        break_stale_lock_first: false,
                    },
                );
                assert_eq!(rec.exit_code, Some(0));
                let report = match rec.receipt.expect("rec").outcome {
                    WorkerOutcome::Reconciled { report, .. } => report,
                    other => panic!("{label}: expected Reconciled, got {other:?}"),
                };
                assert_eq!(
                    report.total_exposure_count, 0,
                    "{label}: zero exposures allowed before PublishHead"
                );
                assert!(
                    report.intents.is_empty(),
                    "{label}: zero delivery intents allowed before PublishHead"
                );
                assert_eq!(report.committed_generation, 1);

                // Clean retry in fresh process now commits once and delivers.
                let retry = run_job(
                    &dir,
                    "03_retry",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: req_id,
                        candidate_key: Some("A".to_owned()),
                        payload_tag: format!("tag-{label}"),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                    },
                );
                assert_eq!(retry.exit_code, Some(0));
                assert!(matches!(
                    retry.receipt.expect("retry").outcome,
                    WorkerOutcome::CommittedAndDelivered {
                        exposure_count: 1,
                        reused_existing_allow: false,
                        ..
                    }
                ));
            }
        }

        /// Fuzz and stress: Deterministically cycle interruption points across request replays,
        /// changed payloads, changed destinations, changed audiences, and idempotent post-delivery
        /// replays across separate OS processes.
        #[test]
        fn stress_cycle_interruption_points_across_request_replays_and_changed_payloads() {
            let fixture = load_u12_fixture();
            let seed = fixture.stress_config.seed;
            let mut rng = seed;
            let offsets = &fixture.stress_config.partial_write_offsets;
            let mut seen_pids = BTreeSet::new();

            for cycle in 0..fixture.stress_config.replay_cycles {
                let dir = TempExamDir::new(&format!("stress-cycle-{cycle}"));
                let (_store, _fx, _pair) = init_enabled_store(
                    &dir.store_dir(),
                    &format!("store.u12.stress.{cycle}"),
                    StoreProfile::SingleDomainSolo,
                );

                let req_id = format!("req.u12.stress.{cycle}");
                let base_tag = format!("stress-payload-{cycle}");
                let mutated_tag = format!("stress-payload-{cycle}-mutated");
                let offset_idx = usize::try_from(xorshift64(&mut rng) % (offsets.len() as u64))
                    .expect("offset idx");
                let partial_offset = offsets[offset_idx];

                let mode_sel = cycle % 4;
                let (fault, sink_mode, crash_code, expect_committed) = match mode_sel {
                    0 => (
                        CommitFaultSpec::Before {
                            statement: CommitStatement::PublishHead,
                        },
                        PrivateSinkMode::AcceptFull,
                        Some(42),
                        false,
                    ),
                    1 => (
                        CommitFaultSpec::After {
                            statement: CommitStatement::PublishHead,
                        },
                        PrivateSinkMode::AcceptFull,
                        Some(43),
                        true,
                    ),
                    2 => (
                        CommitFaultSpec::None,
                        PrivateSinkMode::InterruptAfterBytes {
                            bytes_to_write: partial_offset,
                            detail: format!("seed={seed} cycle={cycle} offset={partial_offset}"),
                        },
                        None,
                        true,
                    ),
                    _ => (
                        CommitFaultSpec::None,
                        PrivateSinkMode::HardCrashAfterBytes {
                            bytes_to_write: partial_offset,
                            exit_code: 77,
                        },
                        None,
                        true,
                    ),
                };

                // Step 1: Interrupted worker subprocess.
                let w1 = run_job(
                    &dir,
                    "01_interrupt",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: req_id.clone(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: base_tag.clone(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault,
                        sink_mode,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: crash_code,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                );
                if let Some(code) = crash_code {
                    assert_eq!(w1.exit_code, Some(code), "seed={seed} cycle={cycle}");
                } else if mode_sel == 3 {
                    assert_eq!(w1.exit_code, Some(77), "seed={seed} cycle={cycle}");
                } else {
                    assert_eq!(w1.exit_code, Some(0), "seed={seed} cycle={cycle}");
                }
                if let Some(r) = &w1.receipt {
                    seen_pids.insert(r.worker_pid);
                }

                // Step 2: Reconcile in a fresh OS process (clearing stale per-intent lock iff
                // mode 3 hard-exited inside `write_committed_bytes` after confirming child exit).
                let hard_mid_write_exit = mode_sel == 3;
                let rec = run_job(
                    &dir,
                    "02_reconcile",
                    WorkerAction::Reconcile {
                        break_stale_lock_first: hard_mid_write_exit,
                    },
                );
                assert_eq!(rec.exit_code, Some(0), "seed={seed} cycle={cycle}");
                let rec_receipt = rec.receipt.expect("rec receipt");
                seen_pids.insert(rec_receipt.worker_pid);
                let WorkerOutcome::Reconciled {
                    report,
                    broke_stale_lock,
                } = rec_receipt.outcome
                else {
                    panic!("seed={seed} cycle={cycle}: expected Reconciled");
                };
                assert_eq!(
                    broke_stale_lock, hard_mid_write_exit,
                    "seed={seed} cycle={cycle}: stale per-intent lock must exist iff hard mid-write exit"
                );
                assert_eq!(
                    report.total_exposure_count,
                    usize::from(expect_committed),
                    "seed={seed} cycle={cycle}"
                );

                // Step 3: For committed interruptions, test changed payload/destination/audience rejections!
                if expect_committed {
                    let bytes_before_bad_retries = PrivateSinkSnapshot::load(&dir.sink_log_path())
                        .expect("sink")
                        .total_bytes_written();

                    // 3a. Changed payload bytes under same request_id MUST fail closed with 0 extra bytes.
                    let bad_payload = run_job(
                        &dir,
                        "03a_changed_payload",
                        WorkerAction::CommitAndDeliver {
                            profile: StoreProfile::SingleDomainSolo,
                            request_id: req_id.clone(),
                            candidate_key: Some("A".to_owned()),
                            payload_tag: mutated_tag,
                            audience: "audience.solo".to_owned(),
                            destination: fixture.destinations.primary.clone(),
                            composition_domain: fixture.domains.solo_domain.clone(),
                            mode: ReleaseMode::RestrictedAggregate,
                            fault: CommitFaultSpec::None,
                            sink_mode: PrivateSinkMode::AcceptFull,
                            watermark: WatermarkCheckSpec::LedgerOnly,
                            crash_exit_code_on_fault: None,
                            recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                        },
                    );
                    assert_eq!(bad_payload.exit_code, Some(0));
                    assert!(
                        matches!(
                            bad_payload.receipt.expect("bad payload").outcome,
                            WorkerOutcome::Error {
                                ref error_kind,
                                ..
                            } if error_kind == "subject_conflict"
                        ),
                        "seed={seed} cycle={cycle}: changed payload under same request_id must fail closed"
                    );

                    // 3b. Changed destination under same request_id MUST fail closed with 0 extra bytes.
                    let bad_dest = run_job(
                        &dir,
                        "03b_changed_destination",
                        WorkerAction::DeliverRetry {
                            profile: StoreProfile::SingleDomainSolo,
                            request_id: req_id.clone(),
                            payload_tag: base_tag.clone(),
                            audience: "audience.solo".to_owned(),
                            destination: fixture.destinations.alternate.clone(),
                            mode: ReleaseMode::RestrictedAggregate,
                            sink_mode: PrivateSinkMode::AcceptFull,
                            recorded_at_epoch_secs: EVAL_EPOCH_SECS + 25,
                        },
                    );
                    assert_eq!(bad_dest.exit_code, Some(0));
                    assert!(
                        matches!(
                            bad_dest.receipt.expect("bad dest").outcome,
                            WorkerOutcome::Error {
                                ref error_kind,
                                ..
                            } if error_kind == "subject_conflict"
                        ),
                        "seed={seed} cycle={cycle}: changed destination under same request_id must fail closed"
                    );

                    // 3c. Changed audience under same request_id MUST fail closed with 0 extra bytes.
                    let bad_aud = run_job(
                        &dir,
                        "03c_changed_audience",
                        WorkerAction::DeliverRetry {
                            profile: StoreProfile::SingleDomainSolo,
                            request_id: req_id.clone(),
                            payload_tag: base_tag.clone(),
                            audience: "audience.other".to_owned(),
                            destination: fixture.destinations.primary.clone(),
                            mode: ReleaseMode::RestrictedAggregate,
                            sink_mode: PrivateSinkMode::AcceptFull,
                            recorded_at_epoch_secs: EVAL_EPOCH_SECS + 28,
                        },
                    );
                    assert_eq!(bad_aud.exit_code, Some(0));
                    assert!(
                        matches!(
                            bad_aud.receipt.expect("bad aud").outcome,
                            WorkerOutcome::Error {
                                ref error_kind,
                                ..
                            } if error_kind == "subject_conflict"
                        ),
                        "seed={seed} cycle={cycle}: changed audience under same request_id must fail closed"
                    );

                    let bytes_after_bad_retries = PrivateSinkSnapshot::load(&dir.sink_log_path())
                        .expect("sink")
                        .total_bytes_written();
                    assert_eq!(
                        bytes_after_bad_retries, bytes_before_bad_retries,
                        "seed={seed} cycle={cycle}: rejected replays must write zero extra bytes"
                    );
                }

                // Step 4: Identical replay completes delivery with exact exposure count = 1.
                let replay = run_job(
                    &dir,
                    "04_identical_replay",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: req_id.clone(),
                        candidate_key: Some("A".to_owned()),
                        payload_tag: base_tag.clone(),
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 35,
                    },
                );
                assert_eq!(replay.exit_code, Some(0), "seed={seed} cycle={cycle}");
                let replay_receipt = replay.receipt.expect("replay receipt");
                seen_pids.insert(replay_receipt.worker_pid);
                assert!(
                    matches!(
                        replay_receipt.outcome,
                        WorkerOutcome::CommittedAndDelivered {
                            exposure_count: 1,
                            ..
                        }
                    ),
                    "seed={seed} cycle={cycle}: expected CommittedAndDelivered, got {:?}",
                    replay_receipt.outcome
                );

                // Step 5: Post-delivery idempotent replay writes ZERO extra bytes.
                let sink_bytes_delivered = PrivateSinkSnapshot::load(&dir.sink_log_path())
                    .expect("sink delivered")
                    .total_bytes_written();
                let idempotent = run_job(
                    &dir,
                    "05_post_delivery_idempotent",
                    WorkerAction::CommitAndDeliver {
                        profile: StoreProfile::SingleDomainSolo,
                        request_id: req_id,
                        candidate_key: Some("A".to_owned()),
                        payload_tag: base_tag,
                        audience: "audience.solo".to_owned(),
                        destination: fixture.destinations.primary.clone(),
                        composition_domain: fixture.domains.solo_domain.clone(),
                        mode: ReleaseMode::RestrictedAggregate,
                        fault: CommitFaultSpec::None,
                        sink_mode: PrivateSinkMode::AcceptFull,
                        watermark: WatermarkCheckSpec::LedgerOnly,
                        crash_exit_code_on_fault: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 45,
                    },
                );
                assert_eq!(idempotent.exit_code, Some(0));
                assert!(matches!(
                    idempotent.receipt.expect("idempotent").outcome,
                    WorkerOutcome::CommittedAndAlreadyDelivered { exposure_count: 1 }
                ));
                assert_eq!(
                    PrivateSinkSnapshot::load(&dir.sink_log_path())
                        .expect("sink final")
                        .total_bytes_written(),
                    sink_bytes_delivered,
                    "seed={seed} cycle={cycle}: post-delivery replay must write zero extra bytes"
                );
            }

            assert!(
                !seen_pids.contains(&std::process::id()),
                "stress suite worker PIDs must exclude parent test process PID {}",
                std::process::id()
            );
            assert!(
                seen_pids.len() >= fixture.stress_config.replay_cycles,
                "stress suite must execute across distinct OS processes"
            );
        }
    }

    mod harness {
        use super::*;

        /// Subprocess worker entry point AND safe-intermediate-state self-check.
        ///
        /// When `KEN_U12_WORKER_JOB` is set by a parent test, executes that single
        /// worker job inside this fresh OS process (zero shared memory with parent).
        /// Otherwise validates that [`PrivateRecordingSink`] refuses every real
        /// network/recipient endpoint in the DC07 fixture.
        #[test]
        fn subprocess_worker_entry() {
            if let Ok(job_path) = std::env::var(WORKER_JOB_ENV) {
                execute_worker_job_from_env(Path::new(&job_path));
                return;
            }

            let fixture = load_u12_fixture();
            let dir = TempExamDir::new("sink-isolation-check");

            for disallowed in &fixture.disallowed_real_recipient_endpoints {
                let err = PrivateRecordingSink::open(
                    disallowed,
                    dir.sink_log_path(),
                    PrivateSinkMode::AcceptFull,
                )
                .err()
                .unwrap_or_else(|| {
                    panic!(
                        "private recording sink MUST refuse real recipient endpoint {disallowed:?}"
                    )
                });
                assert!(
                    err.contains("disallowed"),
                    "unexpected error for {disallowed:?}: {err}"
                );
            }

            let sink = PrivateRecordingSink::open(
                &fixture.destinations.primary,
                dir.sink_log_path(),
                PrivateSinkMode::AcceptFull,
            )
            .expect("safe private recording destination should open");
            assert_eq!(
                ken_bundle::publisher::DeliverySink::destination_id(&sink),
                fixture.destinations.primary
            );
        }
    }
}
