//! This module owns publisher release policy validation and independent release
//! authority checks (`RFC 12` §2, `ADR 0003`, `DC01`, `U01`).
//!
//! A validated [`ReleasePolicy`] (`ken.release-policy/v1`) binds trusted issuer,
//! effective interval, principals, audience, purpose, destination, operation,
//! catalog pair, scope, revision, positive allowlists, and field classifications.
//! Validating a policy confers no right to stage or send bytes; every candidate must
//! pass [`ReleaseAuthorizer::authorize`] (or [`authorize_before_staging`]) before
//! private staging.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeSet;
//! use ken_bundle::publisher::{
//!     CatalogPairBinding, HistoryAvailability, OverlapResolution, PreStagingOutcome,
//!     QueryAccessState, ReleaseAuthRequest, ReleaseAuthorizer, ReleaseMode, ReleaseVerdict,
//!     SessionExportState, TrustedPolicyRegistry, authorize_before_staging,
//!     parse_release_policy_json,
//! };
//!
//! let raw = include_str!("../../../../fixtures/publisher/dc01_release_policy_v1.json");
//! let policy = parse_release_policy_json(raw)?;
//! let mut registry = TrustedPolicyRegistry::new(["ken.policy-owner.synthetic/v1"]);
//! registry.register_policy(policy)?;
//! let authorizer = ReleaseAuthorizer::new(registry);
//!
//! let req = ReleaseAuthRequest {
//!     policy_id: "policy.dc01.synthetic".to_owned(),
//!     policy_revision: 1,
//!     principal: "analyst.bob".to_owned(), // no export grant for public-web
//!     audience: "audience.public-web".to_owned(),
//!     purpose: "purpose.public-report".to_owned(),
//!     destination: "dest.public-cdn".to_owned(),
//!     operation: "export_bundle".to_owned(),
//!     catalog_pair: CatalogPairBinding::new(
//!         "1111111111111111111111111111111111111111111111111111111111111111",
//!         "2222222222222222222222222222222222222222222222222222222222222222",
//!     )?,
//!     provider_namespace: "parley.synthetic".to_owned(),
//!     scope: "repo_daily_traffic".to_owned(),
//!     mode: ReleaseMode::PublicMaterial,
//!     requested_fields: BTreeSet::from(["day".to_owned(), "views".to_owned()]),
//!     requested_relationships: BTreeSet::from(["repo_to_traffic".to_owned()]),
//!     requested_transformations: BTreeSet::from(["identity".to_owned()]),
//!     output_shape: "bundle.portable/v1".to_owned(),
//!     template: "template.public-report/v1".to_owned(),
//!     distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
//!     evaluated_at_epoch_secs: 1_775_000_000,
//!     query_access: QueryAccessState::Established,
//!     session_export: SessionExportState::Authorized,
//!     overlap_resolution: OverlapResolution::Resolved,
//!     history_availability: HistoryAvailability::Available,
//!     active_review_triggers: BTreeSet::new(),
//! };
//!
//! let outcome =
//!     authorize_before_staging(&authorizer, &req, |_| Ok::<_, std::convert::Infallible>(()))?;
//! assert!(matches!(
//!     outcome,
//!     PreStagingOutcome::Blocked { decision } if decision.verdict() == ReleaseVerdict::Deny
//! ));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod authority;
pub mod child_gate;
pub mod classifier;
pub mod decision;
pub mod delivery;
pub mod gate;
pub mod history;
pub mod inventory;
pub mod join_disclosure;
mod linkage;
pub mod policy;
pub mod projection;
pub mod residual_classes;
pub mod rollout;
pub mod staging;
pub mod store;
pub mod unit_resolution;

pub use authority::{
    AuthReason, HistoryAvailability, OverlapResolution, PolicyRegistryError, PreStagingOutcome,
    PublicReleaseStatus, QueryAccessState, RELEASE_BLOCKED_CODE, ReleaseAuthDecision,
    ReleaseAuthRequest, ReleaseAuthorizer, ReleaseVerdict, SessionExportState,
    TrustedPolicyRegistry, authorize_before_staging,
};
pub use child_gate::{
    AggregateOnlyAuditSummary, AggregateOnlyChildRequest, AggregateOnlyRebuildError,
    AggregateOnlyRebuildOutcome, CHILD_CARRIER_INVENTORY_DOMAIN, CHILD_CARRIER_INVENTORY_VERSION,
    ChildCandidateCarrier, ChildCarrierInventory, ChildInheritedEvidenceEntry,
    ChildParentLinkPolicy, ChildPublishOutcome, ChildPublishRequest, ChildReleaseBindingError,
    ChildRetryRequest, ChildShellBinding, ChildStableReferences, CommittedChildAudit,
    ManagedChildPublisher, RebuiltAggregateOnlyChild, inspect_child_carrier_inventory,
    rebuild_aggregate_only_child, replayable_child_allowed_roles,
    verify_aggregate_only_carrier_clean, verify_committed_child_release,
    verify_detached_child_decision,
};
pub use classifier::{
    AuxiliaryAssociation, CandidateQuerySpec, DisclosureClassifier, DisclosureContext,
    DisclosureDecision, DisclosurePreStagingOutcome, DisclosureReason, HiddenJoinDependency,
    PriorReleaseSummary, SurfaceAttachment, evaluate_disclosure_before_staging,
};
pub use decision::{
    AuthorizationSnapshotBinding, BranchValueBasis, CandidateCellComponent, CandidateCellPayload,
    CandidateCellRole, CrossCutEquivalenceProof, CrossPolicyComparisonContext,
    DISCLOSURE_RULE_VERSION, DecisionPhase, DecisionReason, DeliveryAuthorityState,
    EXPOSURE_WITNESS_DOMAIN, PriorExposureModeling, PriorExposureWitness,
    ProjectedIdentitiesBinding, ProtectedWitnessStore, RELEASE_DECISION_DOMAIN,
    RELEASE_DECISION_SUBJECT_DOMAIN, RELEASE_DECISION_VERSION, ReleaseCoverageBinding,
    ReleaseDecision, ReleaseEvaluationError, ReleaseEvaluationOutcome, ReleaseEvaluationRequest,
    RestrictedCompositionInput, SourceIdentitiesBinding, StagedCandidateInput,
    StagedSubjectBinding, evaluate_release,
};
pub use delivery::{
    AmbiguousCommitResolution, CommitAndDeliverOutcome, DELIVERY_REQUEST_IDENTITY_DOMAIN,
    DeliveryError, DeliveryHandoffOutcome, DeliveryRequestIdentity, DeliverySink,
    DeliveryStateTrace, DeliveryTraceStep, ExpectedDeliverySubject, HandoffRequest,
    InstrumentedSink, PublisherDeliveryWorker, ReauthorizationBlockReason,
    ReconciledIntentClassification, ReconciledIntentEntry, ReconciliationReport, SinkAttemptRecord,
    SinkDeliveryRequest, SinkFaultAction, SinkWriteOutcome, SubjectMismatchKind,
};
pub use gate::{
    AdapterInterface, AtomicFileDeliverySink, AuditEntryMeta, GateOperatorError,
    InterfaceSinkTrace, MANAGED_GATE_AUDIT_VERSION, MANAGED_PUBLIC_RESPONSE_VERSION,
    ManagedGateConfig, ManagedGateOutcome, ManagedPublicResponse, ManagedPublicationGate,
    ManagedRetrySubmission, ManagedSubmission, PrivilegedAuditLog, PrivilegedAuditReason,
    PrivilegedAuditRecord, RedactedPublicLog, SubmitterSecret, TracingDeliverySink,
};
pub use history::{
    AudienceRecord, DOMAIN_HEAD_DOMAIN, DomainHeadBinding, DomainWatermark, EXPOSURE_RECORD_DOMAIN,
    ExposureKind, ExternalImportApproval, ExternalImportScope, HISTORY_SNAPSHOT_DOMAIN,
    HistoryError, HistoryQueryRequest, HistoryResolutionOutcome, HistoryResolutionReason,
    HistoryWatermarkCheck, LedgerPartition, OVERLAP_INDEX_DOMAIN, OverlapEdge, OverlapIndex,
    OverlapIndexSpec, PartitionRestoreState, PriorExposureRecord, ProtectedHistoryLedger,
    ProtectedHistorySnapshot, ProtectedSnapshotDescriptor, RedactedDomainMatrix, RedactedDomainRow,
    SeparationEvidence, SnapshotFreshness, StalenessReason, WitnessAvailability,
    resolve_history_snapshot,
};
pub use inventory::{
    AssociationKind, AssociationRecord, DISCLOSURE_INVENTORY_DOMAIN, DISCLOSURE_INVENTORY_VERSION,
    DependencyChannel, DependencyEdge, DependencyGraphSnapshot, DisclosureInventory,
    DisclosureInventorySpec, FieldProvenance, InventoryError, SchemaSimplificationAudit,
    SourceFieldRef, StableReference, StableReferenceKind, SurfaceKind,
};
pub use join_disclosure::{
    EarlierAudienceFileReview, JOIN_DISCLOSURE_INVENTORY_DOMAIN, JOIN_DISCLOSURE_INVENTORY_VERSION,
    JoinCandidateSpec, JoinDisclosureClassifier, JoinDisclosureDecision, JoinDisclosureEvalRequest,
    JoinDisclosureInventory, JoinDisclosureReason, JoinMatchLineageSummary,
    JoinedCellResolutionSpec, JoinedUnitRow, ManagedJoinGateOutcome, ManagedJoinPublicationGate,
    ManagedJoinSubmission, evaluate_join_disclosure, resolve_joined_cell_units,
};
pub use policy::{
    AnalysisLimits, CatalogPairBinding, ContributionBounds, EffectiveInterval, FieldClassification,
    GrantEffect, IntervalStatus, PolicyError, RELEASE_POLICY_DOMAIN, RELEASE_POLICY_VERSION,
    RELEASE_SUBJECT_DOMAIN, ReleaseGrant, ReleaseMode, ReleasePolicy, ReleasePolicySpec,
    RestrictedAggregateRules, parse_release_policy_bytes, parse_release_policy_json,
};
pub use projection::{
    ApprovedColumnSpec, AuthorizedPublicParentRef, ByteInventorySurface,
    CANONICAL_PROJECTION_INVOCATION_ID, CANONICAL_PROJECTION_PHYSICAL_PLAN_ID, CheckedCellAnchor,
    IndependentReplayReport, IndependentSummaryAssessment, PRIVATE_DERIVATION_MAPPING_DOMAIN,
    PRIVATE_DERIVATION_MAPPING_VERSION, PROJECTED_CATALOG_DOMAIN, PROJECTED_CELL_DOMAIN,
    PROJECTED_CLAIM_DOMAIN, PROJECTED_CLAIM_VERSION, PROJECTED_CUT_DOMAIN, PROJECTED_CUT_VERSION,
    PROJECTION_BYTE_INVENTORY_DOMAIN, PUBLIC_CELL_REF_PREFIX, ParentLinkDisposition,
    PrivateBranchMapping, PrivateBranchProvenance, PrivateCellMapping, PrivateDerivationMapping,
    ProjectedAggregateCut, ProjectedCell, ProjectedClaim, ProjectedPublicationKind, ProjectedRow,
    ProjectedScalar, ProjectionByteInventory, ProjectionError, ProjectionOutcome, ProjectionReason,
    ProjectionRequest, ProjectionSpec, PublicColumnRole, PublicColumnSchema, PublicationTarget,
    StagedProjection, build_projected_claim, replay_projected_claim, replay_projected_claim_bytes,
};
pub use residual_classes::{
    KnownUnitDisclosure, ModeledCell, ModeledCellRole, RESIDUAL_PARTITION_DOMAIN,
    ResidualClassError, ResidualClassOutcome, ResidualClassReason, ResidualClassReport,
    ResidualClassRequest, ResidualClassSummary, evaluate_residual_classes,
};
pub use rollout::{
    CapabilityEvaluation, CapabilityGateStatus, CapabilityProfile, CapabilityProfileRequest,
    ChecklistError, DisabledPublisherRehearsalReport, EvidenceFamily, EvidenceProbeId,
    GateBlockReason, LegacyV1ReceiptAnchor, LegacyV1VerificationReport, LostHistoryRehearsalReport,
    NegativeControlProof, NegativeControlVerdict, ProbeVerdict, RELEASE_CHECKLIST_DOMAIN,
    RELEASE_CHECKLIST_VERSION, ROLLOUT_REHEARSAL_REPORT_DOMAIN, ROLLOUT_REHEARSAL_REPORT_VERSION,
    RatifiedAdrId, RehearsalError, ReleaseChecklist, ReleaseRolloutProfile, RetainedProbeRun,
    RolloutGateEvaluation, RolloutRehearsalVerdict, VERSION_SUPPORT_MATRIX_VERSION, VersionPin,
    WithdrawnAuthorityRehearsalReport, default_canonical_version_pins,
    rehearse_disabled_publisher_preserves_exposures, rehearse_lost_history_and_operator_recovery,
    rehearse_withdrawn_authority_preserves_exposures, verify_legacy_v1_receipt_readable,
};
pub use staging::{
    ApprovedOfflineReaderAssets, RendererApproval, STAGED_BYTE_INVENTORY_DOMAIN,
    STAGED_BYTE_INVENTORY_VERSION, STAGED_CANDIDATE_DOMAIN, STAGED_RENDERER_BINDING_DOMAIN,
    StagedByteInventory, StagedByteRegion, StagedCarrierKind, StagedEntryKind,
    StagedPublicationCandidate, StagingBlockReason, StagingError, StagingLimits, StagingOutcome,
    StagingRequest, StagingTarget, SurfaceCategory, SurfaceViolationKind,
    approved_offline_reader_assets, build_bundle_v2_from_staged_projection, stage_publication,
    verify_and_stage_candidate_bytes,
};
pub use store::{
    CommitCandidateInput, CommitConflictPolicy, CommitOutcome, CommitStatement,
    CommittedDecisionEntry, CommittedRequestBinding, DELIVERY_INTENT_DOMAIN, DeliveryAttemptKind,
    DeliveryAttemptRecord, DeliveryIntentRecord, DeliveryIntentState, FaultPlan, FaultTiming,
    IntegrityViolation, POLICY_REGISTRY_DOMAIN, PUBLISHER_STORE_FORMAT_VERSION,
    PUBLISHER_STORE_MAGIC, PublisherStore, RecoveryReport, STORE_HEAD_DOMAIN, STORE_STATE_DOMAIN,
    STORE_TX_DOMAIN, SnapshotConflictReason, SnapshotPreflight, StoreError, StoreInitConfig,
    StoreLimits, StoreSnapshot, TraceStep, TransactionTrace, UncommittedTrailingCommit,
};
pub use unit_resolution::{
    CONTRIBUTION_MAP_DOMAIN, CellResolutionRequest, CheckedCellContributions, ContributionRecord,
    ExactContributionBounds, PreaggregationCertificate, PreaggregationMode, ProtectedUnitKey,
    ProtectionUnitSpec, SourceFanout, UnitKeyValue, UnitMapping, UnitResolutionError,
    UnitResolutionOutcome, UnitResolutionReason, resolve_cell_contributions,
};
