//! Delivery sink boundary trait and deterministic [`InstrumentedSink`] for safe
//! intermediate-state handoff verification (`RFC 12` §5, `DC07`, `U10`, `U11`, `U12`).
//!
//! No user-facing adapter belongs here (`flyingrobots/ken#118`); the worker runs
//! strictly against a [`DeliverySink`] boundary until the full release exam passes.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Immutable, reauthorized committed bytes handed to a [`DeliverySink`] (`RFC 12` §5.4).
///
/// Deliberately carries ONLY the committed immutable bytes and delivery routing identity;
/// private decision records, witnesses, and audit reasons are never inserted into `bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkDeliveryRequest<'a> {
    /// Bound delivery intent identifier.
    pub intent_id: &'a str,
    /// Bound publisher-issued request identifier.
    pub request_id: &'a str,
    /// Designated destination identifier matching the committed intent.
    pub destination: &'a str,
    /// Monotonic transfer attempt number (`>= 1`).
    pub attempt_number: u64,
    /// Exact lowercase SHA-256 hex digest of `bytes`.
    pub final_byte_digest: &'a str,
    /// Exact committed immutable payload bytes.
    pub bytes: &'a [u8],
}

/// Result reported by a [`DeliverySink`] after attempting to transfer committed bytes.
///
/// Note that [`SinkWriteOutcome::PartialTransferInterrupted`] and
/// [`SinkWriteOutcome::TransportFailureUnknownReceipt`] are **never** proof of
/// nondelivery (`RFC 12` §5.5); the committed exposure always remains accounted as seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SinkWriteOutcome {
    /// Sink durably accepted all committed bytes (`bytes_written == bytes.len()`).
    Accepted {
        /// Total immutable bytes accepted by the sink.
        bytes_written: u64,
    },
    /// Transport interrupted partway through (or at zero bytes) before completion.
    PartialTransferInterrupted {
        /// Reported bytes transmitted before interruption (`0..=bytes.len()`).
        bytes_written: u64,
        /// Transport interruption diagnostic.
        detail: String,
    },
    /// Transport failed with unknown external receipt (recipient may have seen all written bytes).
    TransportFailureUnknownReceipt {
        /// Reported bytes pushed into the transport before receipt became uncertain.
        bytes_written: u64,
        /// Transport failure diagnostic.
        detail: String,
    },
}

/// Trust-boundary sink interface receiving only reauthorized committed bytes (`U10`–`U12`).
pub trait DeliverySink {
    /// Explicit destination identifier this sink serves.
    fn destination_id(&self) -> &str;

    /// Attempts to write the committed immutable bytes for `request`.
    fn write_committed_bytes(&mut self, request: &SinkDeliveryRequest<'_>) -> SinkWriteOutcome;
}

/// Programmable deterministic behavior for one transfer attempt on [`InstrumentedSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkFaultAction {
    /// Accept the complete committed payload cleanly.
    AcceptFull,
    /// Write `bytes_to_write` prefix bytes (clamped to payload length) and interrupt transport.
    InterruptAfterBytes {
        /// Number of prefix bytes written before simulated interruption.
        bytes_to_write: usize,
        /// Diagnostic detail recorded on the interrupted attempt.
        detail: String,
    },
    /// Write `bytes_to_write` prefix bytes (clamped to payload length) and fail with unknown receipt.
    FailUnknownReceiptAfterBytes {
        /// Number of prefix bytes written before receipt became uncertain.
        bytes_to_write: usize,
        /// Diagnostic detail recorded on the uncertain attempt.
        detail: String,
    },
}

/// Complete observable record of one sink transfer call recorded by [`InstrumentedSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkAttemptRecord {
    /// 1-based call index on this sink instance.
    pub sink_call_index: usize,
    /// Bound delivery intent identifier.
    pub intent_id: String,
    /// Bound publisher-issued request identifier.
    pub request_id: String,
    /// Destination identifier passed by the worker.
    pub destination: String,
    /// Monotonic worker transfer attempt number (`>= 1`).
    pub worker_attempt_number: u64,
    /// Expected SHA-256 hex digest of the full committed payload.
    pub expected_sha256: String,
    /// Total byte length of the full committed payload.
    pub total_byte_len: usize,
    /// Exact count of bytes written to this sink during this attempt.
    pub bytes_written: usize,
    /// Exact prefix (or full) bytes observed by this sink during this attempt.
    pub written_bytes: Vec<u8>,
    /// Outcome returned to the worker for this attempt.
    pub outcome: SinkWriteOutcome,
}

/// Deterministic, counting in-memory instrumented sink for `U10`–`U12` verification.
///
/// Serves as the safe intermediate delivery target before user-facing adapters ship
/// (`flyingrobots/ken#115`, `flyingrobots/ken#116`, `flyingrobots/ken#117`).
#[derive(Debug, Clone)]
pub struct InstrumentedSink {
    destination_id: String,
    scripted_actions: VecDeque<SinkFaultAction>,
    attempts: Vec<SinkAttemptRecord>,
    total_bytes_written: u64,
}

impl InstrumentedSink {
    /// Creates an instrumented sink bound to `destination_id` that accepts full transfers by default.
    #[must_use]
    pub fn new(destination_id: impl Into<String>) -> Self {
        Self {
            destination_id: destination_id.into(),
            scripted_actions: VecDeque::new(),
            attempts: Vec::new(),
            total_bytes_written: 0,
        }
    }

    /// Creates an instrumented sink with an explicit queue of deterministic fault/accept actions.
    ///
    /// Once the scripted queue is exhausted, subsequent attempts default to [`SinkFaultAction::AcceptFull`].
    #[must_use]
    pub fn with_actions<I>(destination_id: impl Into<String>, actions: I) -> Self
    where
        I: IntoIterator<Item = SinkFaultAction>,
    {
        Self {
            destination_id: destination_id.into(),
            scripted_actions: actions.into_iter().collect(),
            attempts: Vec::new(),
            total_bytes_written: 0,
        }
    }

    /// Appends another deterministic action to this sink's scripted fault queue.
    pub fn push_action(&mut self, action: SinkFaultAction) {
        self.scripted_actions.push_back(action);
    }

    /// Total cumulative bytes observed across all sink transfer attempts.
    #[must_use]
    pub const fn total_bytes_written(&self) -> u64 {
        self.total_bytes_written
    }

    /// Number of sink write invocations observed so far.
    #[must_use]
    pub const fn call_count(&self) -> usize {
        self.attempts.len()
    }

    /// All recorded sink transfer attempts in chronological order.
    #[must_use]
    pub fn attempts(&self) -> &[SinkAttemptRecord] {
        &self.attempts
    }

    /// Cumulative bytes written to this sink for a specific `request_id`.
    #[must_use]
    pub fn bytes_written_for_request(&self, request_id: &str) -> u64 {
        self.attempts
            .iter()
            .filter(|a| a.request_id == request_id)
            .fold(0u64, |acc, a| {
                acc.saturating_add(u64::try_from(a.bytes_written).unwrap_or(u64::MAX))
            })
    }

    /// Returns the exact bytes of all attempts that completed with [`SinkWriteOutcome::Accepted`].
    #[must_use]
    pub fn accepted_payloads(&self) -> Vec<&[u8]> {
        self.attempts
            .iter()
            .filter(|a| matches!(a.outcome, SinkWriteOutcome::Accepted { .. }))
            .map(|a| a.written_bytes.as_slice())
            .collect()
    }

    /// Returns the most recent accepted payload bytes for `request_id`, if any.
    #[must_use]
    pub fn accepted_bytes_for_request(&self, request_id: &str) -> Option<&[u8]> {
        self.attempts
            .iter()
            .rev()
            .find(|a| {
                a.request_id == request_id && matches!(a.outcome, SinkWriteOutcome::Accepted { .. })
            })
            .map(|a| a.written_bytes.as_slice())
    }
}

impl DeliverySink for InstrumentedSink {
    fn destination_id(&self) -> &str {
        &self.destination_id
    }

    fn write_committed_bytes(&mut self, request: &SinkDeliveryRequest<'_>) -> SinkWriteOutcome {
        let action = self
            .scripted_actions
            .pop_front()
            .unwrap_or(SinkFaultAction::AcceptFull);
        let full_len = request.bytes.len();
        let (written_len, outcome) = match action {
            SinkFaultAction::AcceptFull => {
                let n = u64::try_from(full_len).unwrap_or(u64::MAX);
                (full_len, SinkWriteOutcome::Accepted { bytes_written: n })
            }
            SinkFaultAction::InterruptAfterBytes {
                bytes_to_write,
                detail,
            } => {
                let clipped = bytes_to_write.min(full_len);
                let n = u64::try_from(clipped).unwrap_or(u64::MAX);
                (
                    clipped,
                    SinkWriteOutcome::PartialTransferInterrupted {
                        bytes_written: n,
                        detail,
                    },
                )
            }
            SinkFaultAction::FailUnknownReceiptAfterBytes {
                bytes_to_write,
                detail,
            } => {
                let clipped = bytes_to_write.min(full_len);
                let n = u64::try_from(clipped).unwrap_or(u64::MAX);
                (
                    clipped,
                    SinkWriteOutcome::TransportFailureUnknownReceipt {
                        bytes_written: n,
                        detail,
                    },
                )
            }
        };

        let written_bytes = request.bytes.get(..written_len).unwrap_or(&[]).to_vec();
        self.total_bytes_written = self
            .total_bytes_written
            .saturating_add(u64::try_from(written_len).unwrap_or(u64::MAX));
        let sink_call_index = self.attempts.len().saturating_add(1);
        self.attempts.push(SinkAttemptRecord {
            sink_call_index,
            intent_id: request.intent_id.to_owned(),
            request_id: request.request_id.to_owned(),
            destination: request.destination.to_owned(),
            worker_attempt_number: request.attempt_number,
            expected_sha256: request.final_byte_digest.to_owned(),
            total_byte_len: full_len,
            bytes_written: written_len,
            written_bytes,
            outcome: outcome.clone(),
        });
        outcome
    }
}
