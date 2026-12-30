//! Restart matrix model and independent exam oracle for `U12` (`DC07`).
//!
//! Tracks exact counts before recovery, after recovery, and after retry, audits
//! pending and completed deliveries together, and detects premature bytes, lost
//! exposure records, duplicate exposures, and non-restarted in-memory mocks.

use serde::{Deserialize, Serialize};

/// Snapshot of store and private-recording-sink counts at one phase of a restart exam.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartPhaseCounts {
    pub committed_generation: u64,
    pub exposure_count: usize,
    pub pending_intents: usize,
    pub in_progress_intents: usize,
    pub blocked_reauth_intents: usize,
    pub ambiguous_intents: usize,
    pub delivered_intents: usize,
    pub uncommitted_trailing_commits: usize,
    pub temp_files_cleaned: usize,
    pub sink_calls: usize,
    pub sink_bytes_written: u64,
}

impl RestartPhaseCounts {
    pub const fn total_classified_intents(&self) -> usize {
        self.pending_intents
            + self.in_progress_intents
            + self.blocked_reauth_intents
            + self.ambiguous_intents
            + self.delivered_intents
    }
}

/// Complete before/after-recovery/after-retry evidence row for one crash scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartMatrixRow {
    pub scenario_id: String,
    pub interruption_point: String,
    pub expected_committed_before_recovery: bool,
    pub expected_exposures_after_interrupt: usize,
    pub expected_exposures_after_recovery: usize,
    pub expected_exposures_after_retry: usize,
    pub expected_sink_bytes_after_interrupt: u64,
    pub expected_total_intents_after_recovery: usize,
    pub expected_total_intents_after_retry: usize,
    pub worker_pid: u32,
    pub recovery_pid: u32,
    pub retry_pid: u32,
    pub before_recovery: RestartPhaseCounts,
    pub after_recovery: RestartPhaseCounts,
    pub after_retry: RestartPhaseCounts,
    pub retry_delivered_exact_committed_bytes: bool,
}

/// Independent defect detected by the `U12` restart exam oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExamFinding {
    PrematureBytesDetected {
        scenario_id: String,
        observed_sink_bytes: u64,
        observed_sink_calls: usize,
    },
    UnexpectedInterruptSinkBytes {
        scenario_id: String,
        phase: &'static str,
        expected_sink_bytes: u64,
        observed_sink_bytes: u64,
    },
    LostExposureRecord {
        scenario_id: String,
        phase: &'static str,
        expected: usize,
        observed: usize,
    },
    DuplicateExposureRecord {
        scenario_id: String,
        phase: &'static str,
        expected: usize,
        observed: usize,
    },
    SameProcessNotRestarted {
        scenario_id: String,
        worker_pid: u32,
        recovery_pid: u32,
        retry_pid: u32,
    },
    PendingAndCompletedAuditMismatch {
        scenario_id: String,
        phase: &'static str,
        expected_total_intents: usize,
        observed_total_intents: usize,
    },
    UndeliveredIntentsAfterRetry {
        scenario_id: String,
        expected_delivered_intents: usize,
        observed_delivered_intents: usize,
        pending_intents: usize,
        in_progress_intents: usize,
        blocked_reauth_intents: usize,
        ambiguous_intents: usize,
    },
    IncompleteRetryDelivery {
        scenario_id: String,
    },
}

/// Audits one [`RestartMatrixRow`] against the DC07 crash-recovery invariants.
///
/// Returns an empty vector iff zero premature bytes, zero lost/duplicated exposures,
/// distinct OS restart processes, and consistent pending+completed intent accounting hold.
pub fn audit_restart_row(row: &RestartMatrixRow) -> Vec<ExamFinding> {
    let mut findings = Vec::new();

    if row.worker_pid == 0
        || row.recovery_pid == 0
        || row.retry_pid == 0
        || row.recovery_pid == row.worker_pid
        || row.retry_pid == row.worker_pid
        || row.retry_pid == row.recovery_pid
    {
        findings.push(ExamFinding::SameProcessNotRestarted {
            scenario_id: row.scenario_id.clone(),
            worker_pid: row.worker_pid,
            recovery_pid: row.recovery_pid,
            retry_pid: row.retry_pid,
        });
    }

    let max_interrupt_bytes = row
        .before_recovery
        .sink_bytes_written
        .max(row.after_recovery.sink_bytes_written);
    let max_interrupt_calls = row
        .before_recovery
        .sink_calls
        .max(row.after_recovery.sink_calls);

    if max_interrupt_bytes > row.expected_sink_bytes_after_interrupt
        || (!row.expected_committed_before_recovery && max_interrupt_calls > 0)
    {
        findings.push(ExamFinding::PrematureBytesDetected {
            scenario_id: row.scenario_id.clone(),
            observed_sink_bytes: max_interrupt_bytes,
            observed_sink_calls: max_interrupt_calls,
        });
    }

    for (phase, observed) in [
        ("before_recovery", row.before_recovery.sink_bytes_written),
        ("after_recovery", row.after_recovery.sink_bytes_written),
    ] {
        if observed < row.expected_sink_bytes_after_interrupt {
            findings.push(ExamFinding::UnexpectedInterruptSinkBytes {
                scenario_id: row.scenario_id.clone(),
                phase,
                expected_sink_bytes: row.expected_sink_bytes_after_interrupt,
                observed_sink_bytes: observed,
            });
        }
    }

    for (phase, expected, observed) in [
        (
            "before_recovery",
            row.expected_exposures_after_interrupt,
            row.before_recovery.exposure_count,
        ),
        (
            "after_recovery",
            row.expected_exposures_after_recovery,
            row.after_recovery.exposure_count,
        ),
        (
            "after_retry",
            row.expected_exposures_after_retry,
            row.after_retry.exposure_count,
        ),
    ] {
        if observed < expected {
            findings.push(ExamFinding::LostExposureRecord {
                scenario_id: row.scenario_id.clone(),
                phase,
                expected,
                observed,
            });
        } else if observed > expected {
            findings.push(ExamFinding::DuplicateExposureRecord {
                scenario_id: row.scenario_id.clone(),
                phase,
                expected,
                observed,
            });
        }
    }

    if row.after_recovery.total_classified_intents() != row.expected_total_intents_after_recovery {
        findings.push(ExamFinding::PendingAndCompletedAuditMismatch {
            scenario_id: row.scenario_id.clone(),
            phase: "after_recovery",
            expected_total_intents: row.expected_total_intents_after_recovery,
            observed_total_intents: row.after_recovery.total_classified_intents(),
        });
    }

    if row.after_retry.total_classified_intents() != row.expected_total_intents_after_retry {
        findings.push(ExamFinding::PendingAndCompletedAuditMismatch {
            scenario_id: row.scenario_id.clone(),
            phase: "after_retry",
            expected_total_intents: row.expected_total_intents_after_retry,
            observed_total_intents: row.after_retry.total_classified_intents(),
        });
    }

    let non_delivered_after_retry = row.after_retry.pending_intents
        + row.after_retry.in_progress_intents
        + row.after_retry.blocked_reauth_intents
        + row.after_retry.ambiguous_intents;
    if row.after_retry.delivered_intents != row.expected_total_intents_after_retry
        || non_delivered_after_retry != 0
    {
        findings.push(ExamFinding::UndeliveredIntentsAfterRetry {
            scenario_id: row.scenario_id.clone(),
            expected_delivered_intents: row.expected_total_intents_after_retry,
            observed_delivered_intents: row.after_retry.delivered_intents,
            pending_intents: row.after_retry.pending_intents,
            in_progress_intents: row.after_retry.in_progress_intents,
            blocked_reauth_intents: row.after_retry.blocked_reauth_intents,
            ambiguous_intents: row.after_retry.ambiguous_intents,
        });
    }

    if !row.retry_delivered_exact_committed_bytes {
        findings.push(ExamFinding::IncompleteRetryDelivery {
            scenario_id: row.scenario_id.clone(),
        });
    }

    findings
}

/// Formats a markdown summary table of restart counts before and after recovery.
pub fn format_restart_matrix_markdown(rows: &[RestartMatrixRow]) -> String {
    let mut out = String::from(
        "| Scenario | Interruption | PIDs (work/rec/retry) | Before Recovery (exp/intents/bytes) | After Recovery (exp/pend/inprog/deliv/trail/bytes) | After Retry (exp/deliv/bytes) |\n|---|---|---|---|---|---|\n",
    );
    for r in rows {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "| `{}` | `{}` | {}/{}/{} | {}/{}/{} | {}/{}/{}/{}/{}/{} | {}/{}/{} |",
            r.scenario_id,
            r.interruption_point,
            r.worker_pid,
            r.recovery_pid,
            r.retry_pid,
            r.before_recovery.exposure_count,
            r.before_recovery.total_classified_intents(),
            r.before_recovery.sink_bytes_written,
            r.after_recovery.exposure_count,
            r.after_recovery.pending_intents,
            r.after_recovery.in_progress_intents,
            r.after_recovery.delivered_intents,
            r.after_recovery.uncommitted_trailing_commits,
            r.after_recovery.sink_bytes_written,
            r.after_retry.exposure_count,
            r.after_retry.delivered_intents,
            r.after_retry.sink_bytes_written,
        );
    }
    out
}
