//! This module owns the publisher delivery worker, request identity binding,
//! pre-handoff live reauthorization, instrumented sink boundary, and restart
//! reconciliation for interrupted handoffs (`RFC 12` §5–§6, `DC07`, `U10`).
//!
//! **Safe intermediate state:** The delivery worker transfers committed bytes
//! exclusively through [`DeliverySink`] (verified against [`InstrumentedSink`])
//! until the full release exam passes. User-facing delivery adapters belong to
//! `flyingrobots/ken#118`.

pub mod error;
pub mod records;
pub mod sink;
pub mod worker;

pub use error::{DeliveryError, ReauthorizationBlockReason, SubjectMismatchKind};
pub use records::{
    AmbiguousCommitResolution, CommitAndDeliverOutcome, DELIVERY_REQUEST_IDENTITY_DOMAIN,
    DeliveryHandoffOutcome, DeliveryRequestIdentity, DeliveryStateTrace, DeliveryTraceStep,
    ExpectedDeliverySubject, HandoffRequest, ReconciledIntentClassification, ReconciledIntentEntry,
    ReconciliationReport,
};
pub use sink::{
    DeliverySink, InstrumentedSink, SinkAttemptRecord, SinkDeliveryRequest, SinkFaultAction,
    SinkWriteOutcome,
};
pub use worker::PublisherDeliveryWorker;
