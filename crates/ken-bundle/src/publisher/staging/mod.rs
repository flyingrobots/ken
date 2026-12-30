//! This module owns private publication staging, execution-free carrier reparsing,
//! deterministic rebuild verification, per-surface protected-marker & credential
//! inspection, and bounded full-byte content inventory for both `.ken` and HTML
//! carriers (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`, `U07`).
//!
//! **Safe intermediate state:** staging success returns an immutable private
//! [`StagedPublicationCandidate`] only. Neither [`StagedPublicationCandidate`] nor
//! [`StagedByteInventory`] implements `serde::Serialize`, and staging never writes
//! bytes to any recipient-visible sink.

pub mod inventory;
pub mod pipeline;
pub mod reparser;
pub mod surfaces;

pub use inventory::{
    ApprovedOfflineReaderAssets, RendererApproval, STAGED_BYTE_INVENTORY_DOMAIN,
    STAGED_BYTE_INVENTORY_VERSION, STAGED_CANDIDATE_DOMAIN, STAGED_RENDERER_BINDING_DOMAIN,
    StagedByteInventory, StagedByteRegion, StagedCarrierKind, StagedEntryKind,
    StagedPublicationCandidate, StagingBlockReason, StagingError, StagingLimits, StagingOutcome,
    SurfaceCategory, SurfaceViolationKind, approved_offline_reader_assets,
};
pub use pipeline::{
    StagingRequest, StagingTarget, build_bundle_v2_from_staged_projection, stage_publication,
    verify_and_stage_candidate_bytes,
};
