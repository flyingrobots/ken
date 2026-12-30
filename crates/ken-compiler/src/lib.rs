//! Compiler frontend IR and canonical identity for KEN (`G3a`: `R01`, `R02`).
//!
//! Defines the versioned tagged logical query IR (`data-query-ir/v1`) with
//! strict validation (rejecting unknown operators, unknown fields, duplicate
//! JSON keys, unratified statistics, and invalid profiles) and domain-separated
//! canonical SHA-256 digests via [`ken_canon`].
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_compiler::{
//!     DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Layer, QueryIr, QueryNode, RelationRef,
//!     query_ir_digest_hex,
//! };
//!
//! let ir = QueryIr {
//!     version: DATA_QUERY_IR_VERSION.to_owned(),
//!     numeric_profile: "bunny.exact/v1".to_owned(),
//!     execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
//!     parameters: BTreeMap::new(),
//!     root: QueryNode::Scan {
//!         relation: RelationRef {
//!             layer: Layer::Silver,
//!             name: "gh_repos".to_owned(),
//!             schema_digest: None,
//!         },
//!     },
//! };
//! let digest = query_ir_digest_hex(&ir)?;
//! assert_eq!(digest.len(), 64);
//! # Ok::<(), ken_compiler::IrError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod admit;
pub mod containment;
pub mod domain;
pub mod evidence;
pub mod footprint;
pub mod ir;
pub mod ir_v2;
pub mod join_coverage;
pub mod join_typecheck;
pub mod operations;
pub mod sql;
pub mod sufficient_stats;
pub mod trust;
pub mod typecheck;

pub use admit::{
    AccessDenialKind, AdmissionError, AdmissionOutcome, AdmittedPlan, AudienceGrant,
    CHECKED_EXECUTION_CONTEXT_DOMAIN, CheckedAdmissionOutcome, CheckedAdmissionRequest,
    CheckedAdmissionWithClaimsRequest, CheckedAuthorization, CheckedExecutionContext,
    CheckedRefusalReason, ConsumerDiagnostic, DiagnosticDisclosurePolicy, Obligation,
    ObligationEvidence, ObligationKind, ObligationStatus, VerifiedSegmentBinding,
    admit_checked_query, admit_checked_query_with_claims,
    admit_checked_query_with_claims_and_rewrite, admit_checked_query_with_rewrite, admit_query,
    run_if_admitted, run_if_checked_admitted,
};
pub use containment::{
    AtomicCell, AxisAtom, CellAssignment, ClaimVerificationInput, ContainmentError, CoverageGap,
    CoverageGapKind, CoveragePlanProposal, CoverageRejection, CoverageRejectionKind,
    CoverageSolveOutcome, CoverageSolverConfig, CutBoundSegmentStore, CutPoint,
    MultiSegmentDischarge, PartitionBudget, ProofBudget, ProofBudgetUsage, RequirementCoveragePlan,
    SEGMENT_ROWS_DOMAIN, SegmentContentAdapter, SegmentContentQuery, SegmentContentResult,
    SegmentRow, VerifiedSegmentClaim, VerifyAndSolveRequest, canonical_segment_rows_digest_hex,
    discharge_demand_over_segments, evaluate_proposal_rows, solve_coverage,
    verify_and_solve_coverage,
};
pub use domain::{
    AxisDomain, AxisSpec, DemandCell, DemandSatisfiability, DischargeRefusal, DischargeVerdict,
    DomainBudget, DomainError, DomainNormalization, ResidualPredicate, ScanDemand, SliceSpec,
    WideningEvent, WideningReason, check_slice_discharge, solve_demand_from_json,
    solve_query_demand,
};
pub use footprint::{
    FootprintAnalysis, FootprintError, FootprintLimits, FootprintRequest, LocatedPredicate,
    MAX_EXPR_DEPTH, MAX_EXPR_NODES, MAX_IR_NODE_DEPTH, NodeFootprintDiagnostic, OperatorKind,
    derive_footprint_from_json, derive_query_footprint,
};

pub use ir::{
    AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_DOMAIN, DATA_QUERY_IR_VERSION,
    DEFAULT_EXECUTION_PROFILE, Expr, GroupKey, IrError, Layer, LiteralValue, Measure, NullsOrder,
    ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType, SortDirection, SortKey,
    decode_query_ir_json, query_ir_digest_hex, validate_ir,
};
pub use ir_v2::{
    DATA_QUERY_IR_V2_DOMAIN, DATA_QUERY_IR_V2_VERSION, ExprV2, GroupKeyV2, IrV2Error, IrV2Limits,
    JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand,
    JoinSide, MAX_IR_V2_BYTES, MAX_IR_V2_EQUALITY_PAIRS, MAX_IR_V2_EXPR_DEPTH,
    MAX_IR_V2_EXPR_NODES, MAX_IR_V2_FIELDS, MAX_IR_V2_IDENTIFIER_BYTES, MAX_IR_V2_JSON_DEPTH,
    MAX_IR_V2_NODE_DEPTH, MAX_IR_V2_PARAMETERS, MeasureV2, ProjectedFieldV2, QueryIrV2,
    QueryNodeV2, SortKeyV2, VersionedIrError, VersionedQueryIr,
    decode_query_ir_v2_for_catalog_pair, decode_query_ir_v2_for_catalog_pair_with_limits,
    decode_query_ir_v2_json, decode_query_ir_v2_json_with_limits, decode_versioned_query_ir_json,
    decode_versioned_query_ir_json_with_limits, query_ir_v2_digest_hex,
    query_ir_v2_digest_hex_with_limits, validate_ir_v2, validate_ir_v2_with_limits,
};
pub use join_coverage::{
    CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
    CheckedJoinExecutionContext, CountingJoinProvider, CutBoundJoinProvider,
    DEFAULT_MAX_DISTINCT_KEYS, DEFAULT_MAX_JOIN_SCAN_ROWS, DEFAULT_MAX_WITNESS_BYTES,
    JOIN_CHECKED_CONTEXT_DOMAIN, JOIN_DECISION_DOMAIN, JOIN_KEY_DEMAND_DOMAIN,
    JOIN_MATCH_WITNESS_DOMAIN, JOIN_PREDICATE_BINDING_DOMAIN, JoinCoverageBudget,
    JoinCoverageError, JoinCoverageGapReason, JoinCoverageRejectionReason, JoinDispatchError,
    JoinEstablishedObligation, JoinEvidenceProducerAuth, JoinEvidenceProvider,
    JoinKeyDomainBinding, JoinKeyMultiplicity, JoinKeyScalar, JoinKeyTuple, JoinMatchCoverageMode,
    JoinMatchInventoryRecord, JoinMatchReconstructionProof, JoinMatchWitness,
    JoinMatchWitnessProof, JoinProducerRequest, JoinProducerSigningMode, JoinProviderError,
    JoinProviderScanEvent, JoinProviderScanMode, JoinProviderScanRequest, JoinSubjectBinding,
    JoinWitnessVerifier, LeftInputEvidence, OfflineJoinWitnessVerifier, ProducedJoinEvidence,
    ReconstructedLeftDemand, RightMatchEvidence, admit_join_checked,
    canonical_join_match_witness_bytes, compute_demanded_keys_digest,
    compute_local_predicates_digest, decode_join_match_witness_json, dispatch_checked_join,
    eval_local_operand_filters, extract_key_tuple, join_match_witness_digest_hex,
    produce_join_evidence, reconstruct_left_key_demand, revalidate_join_dispatch,
    run_if_join_checked_admitted, validate_join_match_witness,
};
pub use join_typecheck::{
    AuthorizedJoin, JoinAuthorizationPolicy, JoinInputSubject, JoinObligationKind,
    JoinPendingObligation, JoinStaticAdmissionOutcome, JoinTypeCheckContext, JoinTypeCheckError,
    ResolvedJoinKeyPair, TypedJoinPlan, admit_join_static, admit_join_static_json,
    enter_coverage_analysis_if_typed, execution_gate_status, run_join_if_admitted,
    typecheck_query_ir_v2, typecheck_query_ir_v2_json,
};
pub use operations::{
    DEFAULT_DELTA_EXPLANATION_VERSION, DEFAULT_SOURCE_REHEARSAL_VERSION,
    DEFAULT_WHY_EXPLANATION_VERSION, DELTA_COMPARISON_SPEC_DOMAIN, DeltaComparisonSpec,
    DeltaSubjectSlot, NativeAssertionRef, OPERATION_ADMISSION_TOKEN_DOMAIN,
    OPERATION_BINDING_DOMAIN, OperationAdmissionOutcome, OperationAdmissionRequest,
    OperationAdmissionToken, OperationCoverageMatrix, OperationError, OperationEvidenceBundle,
    OperationFootprintAnalysis, OperationFootprintVariant, OperationMatrixEntry,
    OperationRefusalReason, SOURCE_HISTORY_INVENTORY_DOMAIN, SOURCE_REHEARSAL_SPEC_DOMAIN,
    SourceHistoryInventory, SourceHistoryRole, SourceRehearsalSpec, SourceRetractionTarget,
    SourceRoleCoverageState, SourceRoleEntry, SubjectEvidenceInput, WHY_SELECTOR_DOMAIN,
    WhySelector, admit_operation, check_delta_subject_compatibility, derive_operation_footprint,
    evaluate_operation_matrix,
};
pub use sql::{
    SqlError, parse_sql_to_ir, parse_sql_to_ir_with_params, parse_sql_to_ir_with_profile,
};
pub use sufficient_stats::{
    CohortDisjointness, CohortGroupStats, CohortMeasureStat, DEFAULT_MAX_COHORT_GROUPS,
    DEFAULT_MAX_COHORTS, ExactPartialSum, SUFFICIENT_STATS_ALT_ID, SUFFICIENT_STATS_COHORT_DOMAIN,
    SUFFICIENT_STATS_REWRITE_RULE_ID, SufficientStatsCohort, SufficientStatsError,
    SufficientStatsGroupKeySpec, SufficientStatsMeasureKind, SufficientStatsMeasureSpec,
    SufficientStatsRefusal, SufficientStatsRewriteAnalysis, SufficientStatsRewriteOutcome,
    SufficientStatsRewritePlan, SufficientStatsRewritePolicy, ZeroDenominatorPolicyWire,
    analyze_sufficient_stats_rewrite, canonical_sufficient_stats_cohort_digest_hex,
    derive_query_output_schema, is_values_only_observation, validate_sufficient_stats_cohort,
};
pub use typecheck::{
    ERR_NON_ADDITIVE_SUM, FieldMeta, MeasureLaw, RatioCohort, RelationMeta, TemporalRole,
    TypeCheckError, ZeroDenominatorPolicy, rollup_ratio_cohorts, typecheck_query_ir,
};
