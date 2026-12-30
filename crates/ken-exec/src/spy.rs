//! Counting scan-spy wrapper over [`CutProvider`] for auditing provider boundary calls
//! and injecting deterministic cooperative cancellation faults (`F07`: `EF08`, `EF10`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use ken_compiler::{Layer, RelationRef};
use serde::{Deserialize, Serialize};

use crate::exec::{CutProvider, ExecContext, ExecError, Row};

/// Deterministic cancellation fault mode supported by [`ScanSpyProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanSpyFault {
    /// Normal pass-through execution with zero injected faults.
    #[default]
    None,
    /// Requests cooperative cancellation on `ctx` immediately before calling the inner provider.
    CancelBeforeInnerScan,
    /// Requests cooperative cancellation on `ctx` immediately after the inner scan returns rows,
    /// simulating mid-pipeline cancellation before operators complete or receipts emit.
    CancelAfterInnerScan,
}

impl ScanSpyFault {
    const fn to_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::CancelBeforeInnerScan => 1,
            Self::CancelAfterInnerScan => 2,
        }
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::CancelBeforeInnerScan,
            2 => Self::CancelAfterInnerScan,
            _ => Self::None,
        }
    }
}

/// Recorded outcome of one observed [`CutProvider::scan`] invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ScanSpyOutcome {
    /// Inner provider returned rows successfully.
    Succeeded {
        /// Number of rows returned by the scan.
        row_count: usize,
    },
    /// Scan terminated due to cooperative cancellation.
    Cancelled,
    /// Scan was denied by authorization scope checks.
    ScopeDenied,
    /// Requested cut or relation history was unavailable.
    HistoryUnavailable,
    /// Scan failed with another typed execution error.
    Failed {
        /// Diagnostic error text.
        detail: String,
    },
}

/// Single recorded [`CutProvider::scan`] invocation captured by [`ScanSpyProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSpyEvent {
    /// 1-based monotonic invocation sequence number.
    pub sequence: usize,
    /// Cut digest requested at the provider boundary.
    pub cut_digest: String,
    /// Relation name requested at the provider boundary.
    pub relation: String,
    /// Analytical layer requested at the provider boundary.
    pub layer: Layer,
    /// Whether `ctx.is_cancelled()` was already `true` when `scan` entered.
    pub cancelled_before_scan: bool,
    /// Sorted authorized scopes observed on `ctx` at scan entry.
    pub authorized_scopes: Vec<String>,
    /// Observed outcome of the scan call.
    pub outcome: ScanSpyOutcome,
}

/// Serializable audit log of all provider scans observed by a [`ScanSpyProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSpyLog {
    /// Total number of [`CutProvider::scan`] invocations observed.
    pub total_scans: usize,
    /// Ordered list of recorded scan events.
    pub events: Vec<ScanSpyEvent>,
}

/// Counting [`CutProvider`] adapter recording every scan boundary call and supporting
/// deterministic cancellation fault injection (`EF08`, `EF10`).
#[derive(Debug)]
pub struct ScanSpyProvider<P> {
    inner: P,
    scans: AtomicUsize,
    fault: AtomicU8,
    events: Mutex<Vec<ScanSpyEvent>>,
}

impl<P> ScanSpyProvider<P> {
    /// Wraps `inner` with a zero-fault counting scan spy.
    #[must_use]
    pub const fn new(inner: P) -> Self {
        Self {
            inner,
            scans: AtomicUsize::new(0),
            fault: AtomicU8::new(ScanSpyFault::None.to_u8()),
            events: Mutex::new(Vec::new()),
        }
    }

    /// Wraps `inner` with an explicit deterministic [`ScanSpyFault`] mode.
    #[must_use]
    pub const fn with_fault(inner: P, fault: ScanSpyFault) -> Self {
        Self {
            inner,
            scans: AtomicUsize::new(0),
            fault: AtomicU8::new(fault.to_u8()),
            events: Mutex::new(Vec::new()),
        }
    }

    /// Updates the deterministic fault injection mode.
    pub fn set_fault(&self, fault: ScanSpyFault) {
        self.fault.store(fault.to_u8(), Ordering::SeqCst);
    }

    /// Returns the total number of [`CutProvider::scan`] invocations observed so far.
    #[must_use]
    pub fn scan_count(&self) -> usize {
        self.scans.load(Ordering::SeqCst)
    }

    /// Returns a cloned snapshot of all recorded [`ScanSpyEvent`] entries.
    #[must_use]
    pub fn events(&self) -> Vec<ScanSpyEvent> {
        let guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    /// Returns a serializable [`ScanSpyLog`] snapshot of all observed scans.
    #[must_use]
    pub fn log(&self) -> ScanSpyLog {
        ScanSpyLog {
            total_scans: self.scan_count(),
            events: self.events(),
        }
    }

    /// Borrows the wrapped inner provider.
    #[must_use]
    pub const fn inner(&self) -> &P {
        &self.inner
    }
}

impl<P: CutProvider> CutProvider for ScanSpyProvider<P> {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        let sequence = self.scans.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let cancelled_before_scan = ctx.is_cancelled();
        let authorized_scopes: Vec<String> = ctx.authorized_scopes.iter().cloned().collect();
        let fault = ScanSpyFault::from_u8(self.fault.load(Ordering::SeqCst));

        if fault == ScanSpyFault::CancelBeforeInnerScan {
            ctx.cancel();
        }

        let result = self.inner.scan(relation, cut_digest, ctx);

        if fault == ScanSpyFault::CancelAfterInnerScan && result.is_ok() {
            ctx.cancel();
        }

        let outcome = match &result {
            Ok(rows) => ScanSpyOutcome::Succeeded {
                row_count: rows.len(),
            },
            Err(ExecError::Cancelled) => ScanSpyOutcome::Cancelled,
            Err(ExecError::ScopeDenied { .. }) => ScanSpyOutcome::ScopeDenied,
            Err(ExecError::HistoryUnavailable { .. }) => ScanSpyOutcome::HistoryUnavailable,
            Err(other) => ScanSpyOutcome::Failed {
                detail: other.to_string(),
            },
        };

        let event = ScanSpyEvent {
            sequence,
            cut_digest: cut_digest.to_owned(),
            relation: relation.name.clone(),
            layer: relation.layer,
            cancelled_before_scan,
            authorized_scopes,
            outcome,
        };
        {
            let mut guard = self
                .events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(event);
        }

        result
    }
}
