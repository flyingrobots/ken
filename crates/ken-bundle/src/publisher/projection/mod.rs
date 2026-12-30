//! This module owns publisher projection building, fresh aggregate cut
//! materialization, independent fresh-cut replay, and trusted-side private
//! derivation mapping (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`, `U06`).
//!
//! Restricted reports start from an **empty output**, materialize a fresh
//! [`ProjectedAggregateCut`] (`ken.projected-aggregate-cut/v1`) from permitted
//! aggregate cells and approved public labels, recompute a self-contained
//! [`ProjectedClaim`] (`ken.projected-claim/v1`) over that cut, and retain the
//! original private cut, checked execution receipt, branch mapping, and private
//! lineage references solely inside [`PrivateDerivationMapping`] on the trusted
//! publisher side.

pub mod builder;
pub mod claim;
pub mod cut;
pub mod mapping;

pub use builder::{
    ApprovedColumnSpec, CheckedCellAnchor, IndependentSummaryAssessment, PrivateBranchProvenance,
    ProjectionOutcome, ProjectionReason, ProjectionRequest, ProjectionSpec, PublicationTarget,
    StagedProjection, build_projected_claim,
};
pub use claim::{
    CANONICAL_PROJECTION_INVOCATION_ID, CANONICAL_PROJECTION_PHYSICAL_PLAN_ID,
    IndependentReplayReport, PROJECTED_CLAIM_DOMAIN, PROJECTED_CLAIM_VERSION, ProjectedClaim,
    ProjectedRow, replay_projected_claim, replay_projected_claim_bytes,
};
pub use cut::{
    AuthorizedPublicParentRef, PROJECTED_CATALOG_DOMAIN, PROJECTED_CELL_DOMAIN,
    PROJECTED_CUT_DOMAIN, PROJECTED_CUT_VERSION, PUBLIC_CELL_REF_PREFIX, ProjectedAggregateCut,
    ProjectedCell, ProjectedPublicationKind, ProjectedScalar, ProjectionError, PublicColumnRole,
    PublicColumnSchema,
};
pub use mapping::{
    ByteInventorySurface, PRIVATE_DERIVATION_MAPPING_DOMAIN, PRIVATE_DERIVATION_MAPPING_VERSION,
    PROJECTION_BYTE_INVENTORY_DOMAIN, ParentLinkDisposition, PrivateBranchMapping,
    PrivateCellMapping, PrivateDerivationMapping, ProjectionByteInventory,
};
