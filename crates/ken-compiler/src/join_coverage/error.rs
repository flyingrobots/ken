//! Typed errors and admission/dispatch refusal classifications for `V03` aligned
//! match coverage verification (`RFC-11` §J04).

use thiserror::Error;

use crate::admit::AccessDenialKind;
use crate::containment::ContainmentError;
use crate::evidence::EvidenceError;
use crate::ir_v2::{IrV2Error, JoinDirection, JoinKind, JoinSide};
use crate::join_coverage::record::JoinKeyTuple;
use crate::join_typecheck::JoinTypeCheckError;
use crate::trust::{TrustError, WindowStatus, WitnessGapReason, WitnessRejectionReason};

/// Typed errors returned by [`crate::join_coverage::JoinEvidenceProvider`] adapters.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JoinProviderError {
    /// Cooperative cancellation was triggered before or during scanning.
    #[error("join evidence provider scan cancelled")]
    Cancelled,
    /// Requested relation is absent from the authorized execution scopes.
    #[error("relation {relation:?} is not authorized for provider scanning")]
    UnauthorizedScope {
        /// Unauthorized relation name.
        relation: String,
    },
    /// Provider binding disagreed with the requested subject field.
    #[error("provider {field} mismatch: expected {expected:?}, observed {observed:?}")]
    SubjectMismatch {
        /// Disagreed subject field name.
        field: &'static str,
        /// Expected value from the scan request.
        expected: String,
        /// Value bound by the provider adapter.
        observed: String,
    },
    /// Requested Silver relation is unavailable at the bound native cut.
    #[error("history unavailable for relation {relation:?} at cut {cut_digest}")]
    HistoryUnavailable {
        /// Missing relation name.
        relation: String,
        /// Native cut digest requested.
        cut_digest: String,
    },
    /// Scanned row count exceeded the configured scan row budget.
    #[error("scan row limit exceeded on {relation:?}: observed {observed}, max {max}")]
    RowLimitExceeded {
        /// Scanned relation name.
        relation: String,
        /// Observed row count.
        observed: usize,
        /// Configured row cap.
        max: usize,
    },
}

/// Structural, canonicalization, budget, or producer errors in `join_coverage`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JoinCoverageError {
    /// Canonical JCS or SHA-256 framing failed.
    #[error(transparent)]
    Canon(#[from] ken_canon::CanonError),
    /// Underlying RFC 10 evidence record validation failed.
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    /// Underlying trust snapshot, scope binding, or timestamp validation failed.
    #[error(transparent)]
    Trust(#[from] TrustError),
    /// Underlying segment row canonicalization failed.
    #[error(transparent)]
    Containment(#[from] ContainmentError),
    /// Underlying `data-query-ir/v2` validation or digesting failed.
    #[error(transparent)]
    IrV2(#[from] IrV2Error),
    /// Static `V02` join relationship type-checking failed.
    #[error(transparent)]
    TypeCheck(#[from] JoinTypeCheckError),
    /// Provider adapter error during authorized evidence production.
    #[error(transparent)]
    Provider(#[from] JoinProviderError),
    /// Malformed JSON or structural wire shape.
    #[error("invalid join coverage record shape: {0}")]
    InvalidShape(String),
    /// Record format tag disagreed with expected version domain.
    #[error("unsupported join coverage format {found:?}; expected {expected:?}")]
    UnsupportedFormat {
        /// Observed format string.
        found: String,
        /// Expected format string.
        expected: &'static str,
    },
    /// Required identifier was empty or contained NUL bytes.
    #[error("empty or invalid identifier at {context}")]
    EmptyIdentifier {
        /// Structural path of the offending identifier.
        context: String,
    },
    /// Digest string was not 64 lowercase hexadecimal characters.
    #[error("invalid 64-hex digest at {context}: {value:?}")]
    InvalidDigestHex {
        /// Structural path of the offending digest.
        context: String,
        /// Invalid digest string.
        value: String,
    },
    /// Optional self-digest field disagreed with computed canonical digest.
    #[error("self-digest mismatch at {context}: claimed {claimed}, expected {expected}")]
    SelfDigestMismatch {
        /// Structural path of the self-digest field.
        context: String,
        /// Digest claimed in the record.
        claimed: String,
        /// Canonical digest recomputed from semantic fields.
        expected: String,
    },
    /// Duplicate join key tuple appeared in a canonical key set or multiplicity map.
    #[error("duplicate join key {key:?} at {context}")]
    DuplicateKey {
        /// Structural path where duplication occurred.
        context: String,
        /// Canonical rendering of the duplicated key.
        key: String,
    },
    /// Join key scalar value was empty, contained NUL, or was not an exact key type.
    #[error("invalid join key scalar at {context}: {reason}")]
    InvalidKeyScalar {
        /// Structural path of the offending key component.
        context: String,
        /// Failure explanation.
        reason: String,
    },
    /// Explicit resource bound (`maxDistinctKeys`, `maxWitnessBytes`, etc.) was exceeded.
    #[error("{limit} limit exceeded at {context}: observed {observed}, max {max}")]
    LimitExceeded {
        /// Name of the exceeded bound.
        limit: &'static str,
        /// Structural path where the limit was hit.
        context: String,
        /// Observed value.
        observed: usize,
        /// Maximum permitted value.
        max: usize,
    },
    /// Evaluating a local operand filter expression failed.
    #[error("local predicate evaluation failed: {detail}")]
    PredicateEvalError {
        /// Actionable evaluation error detail.
        detail: String,
    },
    /// A join key column was absent from a row due to redaction or incomplete projection.
    #[error("withheld or missing key column {relation}.{field_id} at row {row_index}")]
    WithheldKeyField {
        /// Relation name.
        relation: String,
        /// Missing key field identifier.
        field_id: String,
        /// Zero-based row index.
        row_index: usize,
    },
    /// A column referenced by a local operand filter was absent from a row due to
    /// redaction or incomplete projection (unavailable != SQL NULL).
    #[error("withheld or missing filter column {relation}.{field_id} at row {row_index}")]
    WithheldFilterField {
        /// Relation name.
        relation: String,
        /// Missing filter field identifier.
        field_id: String,
        /// Zero-based row index.
        row_index: usize,
    },
    /// Producer authorization or configuration failed before scanning.
    #[error("producer authorization refused ({reason:?}): {detail}")]
    ProducerAccessDenied {
        /// Structured denial classification.
        reason: AccessDenialKind,
        /// Diagnostic detail.
        detail: String,
    },
    /// Cooperative cancellation interrupted evidence production.
    #[error("join evidence production cancelled")]
    Cancelled,
}

/// Structured reason why join coverage admission returned `RequiresEvidence`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinCoverageGapReason {
    /// Complete left-side input coverage witness was not supplied.
    MissingLeftWitness,
    /// Aligned right-side match witness was not supplied.
    MissingMatchWitness,
    /// Full-right coverage mode lacked its verified F05 full-relation right coverage witness.
    MissingFullRightCoverageWitness,
    /// Left input F05 witness returned `RequiresEvidence`.
    LeftWitnessRequiresEvidence {
        /// Underlying F05 witness gap reasons.
        reasons: Vec<WitnessGapReason>,
    },
    /// Full-right F05 witness returned `RequiresEvidence`.
    FullRightWitnessRequiresEvidence {
        /// Underlying F05 witness gap reasons.
        reasons: Vec<WitnessGapReason>,
    },
    /// Aligned match witness authority/proof/freshness check returned `RequiresEvidence`.
    MatchWitnessRequiresEvidence {
        /// Underlying witness gap reasons.
        reasons: Vec<WitnessGapReason>,
    },
    /// One or more demanded non-null left keys `k in K` were absent from the match witness.
    MissingDemandedKeys {
        /// Canonical sorted list of demanded keys lacking coverage (including zero-match keys).
        missing_keys: Vec<JoinKeyTuple>,
    },
    /// A join key attribute was missing from a verified left row (redaction != SQL NULL).
    WithheldKeyField {
        /// Relation name.
        relation: String,
        /// Missing key field identifier.
        field_id: String,
        /// Zero-based row index.
        row_index: usize,
    },
    /// A local filter attribute was missing from a verified row (redaction != SQL NULL).
    WithheldFilterField {
        /// Relation name.
        relation: String,
        /// Missing filter field identifier.
        field_id: String,
        /// Zero-based row index.
        row_index: usize,
    },
    /// Effective witness or trust validity window was not active at `evaluation_time`.
    StaleEffectiveWindow {
        /// Observed window status (`NotYetValid` or `Expired`).
        status: WindowStatus,
    },
}

impl JoinCoverageGapReason {
    /// Stable machine-readable reason code for this gap.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::MissingLeftWitness => "MISSING_LEFT_WITNESS",
            Self::MissingMatchWitness => "MISSING_MATCH_WITNESS",
            Self::MissingFullRightCoverageWitness => "MISSING_FULL_RIGHT_COVERAGE_WITNESS",
            Self::LeftWitnessRequiresEvidence { .. } => "LEFT_WITNESS_REQUIRES_EVIDENCE",
            Self::FullRightWitnessRequiresEvidence { .. } => "FULL_RIGHT_WITNESS_REQUIRES_EVIDENCE",
            Self::MatchWitnessRequiresEvidence { .. } => "MATCH_WITNESS_REQUIRES_EVIDENCE",
            Self::MissingDemandedKeys { .. } => "MISSING_DEMANDED_KEYS",
            Self::WithheldKeyField { .. } => "WITHHELD_KEY_FIELD",
            Self::WithheldFilterField { .. } => "WITHHELD_FILTER_FIELD",
            Self::StaleEffectiveWindow { .. } => "STALE_EFFECTIVE_WINDOW",
        }
    }
}

/// Structured reason why join coverage admission returned `Rejected`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinCoverageRejectionReason {
    /// Static `V02` relationship, key-tuple, domain, or authorization check failed.
    StaticTypeCheckFailed {
        /// Diagnostic detail.
        detail: String,
    },
    /// Witness, manifest, trust snapshot, or policy input was structurally malformed.
    MalformedInput {
        /// Diagnostic detail.
        detail: String,
    },
    /// Resource cap (`maxDistinctKeys`, `maxWitnessBytes`, `maxLeftRows`, etc.) was exceeded.
    LimitExceeded {
        /// Exceeded limit name.
        limit: &'static str,
        /// Observed size or count.
        observed: usize,
        /// Configured cap.
        max: usize,
    },
    /// Left input F05 witness verification returned `Rejected`.
    LeftWitnessRejected {
        /// Underlying F05 witness rejection reasons.
        reasons: Vec<WitnessRejectionReason>,
    },
    /// Full-right F05 witness verification returned `Rejected`.
    FullRightWitnessRejected {
        /// Underlying F05 witness rejection reasons.
        reasons: Vec<WitnessRejectionReason>,
    },
    /// Left row bag canonical content digest disagreed with verified left witness.
    LeftContentDigestMismatch {
        /// Content digest committed by the left witness.
        expected: String,
        /// Canonical content digest of supplied left rows.
        observed: String,
    },
    /// Match witness authority, signature, reconstruction, or scope check returned `Rejected`.
    MatchWitnessRejected {
        /// Underlying rejection reasons.
        reasons: Vec<WitnessRejectionReason>,
    },
    /// Left and right native cuts disagreed (even when timestamps are identical).
    MisalignedCut {
        /// Left native cut digest.
        left_cut: String,
        /// Right native cut digest.
        right_cut: String,
        /// `true` when both cuts shared the exact same `cutTimestamp` (`RFC-11` §J04).
        same_timestamp: bool,
    },
    /// Top-level witness binding (catalog pair, query IR, relationship, scope, profile, etc.) disagreed.
    BindingMismatch {
        /// Binding field name.
        field: &'static str,
        /// Expected value.
        expected: String,
        /// Observed value in witness.
        observed: String,
    },
    /// Ordered subject binding (`relation`, `layer`, `providerKind`, `namespace`, `resolverVersion`, `branchId`) disagreed.
    OrderedSubjectMismatch {
        /// Join side (`left` or `right`).
        side: JoinSide,
        /// Subject field name.
        field: &'static str,
        /// Expected value.
        expected: String,
        /// Observed value.
        observed: String,
    },
    /// Witness key-domain binding disagreed with the statically resolved relationship key pair.
    KeyDomainMismatch {
        /// Zero-based equality pair index.
        pair_index: usize,
        /// Expected domain/field descriptor.
        expected: String,
        /// Observed domain/field descriptor.
        observed: String,
    },
    /// Local operand filter predicate digest disagreed between plan and witness.
    PredicateMismatch {
        /// Join side (`left` or `right`).
        side: JoinSide,
        /// Expected canonical predicate digest.
        expected: String,
        /// Observed witness predicate digest.
        observed: String,
    },
    /// Witness `obligationId` disagreed with the plan's `AlignedMatchCoverage` obligation ID.
    ObligationIdMismatch {
        /// Expected obligation identifier.
        expected: String,
        /// Observed witness obligation identifier.
        observed: String,
    },
    /// Forward `MANY_TO_ONE` join encountered a target key with multiplicity `> 1` (`RFC-11` §J04–§J05).
    ForwardCardinalityViolation {
        /// Violating key tuple.
        key: JoinKeyTuple,
        /// Observed right multiplicity (`>= 2`).
        observed_multiplicity: u64,
    },
    /// Witness claimed `EmptyLeftNoScan` even though the verified filtered left bag is non-empty.
    EmptyLeftClaimContradicted {
        /// Verified filtered left row count (`> 0`).
        observed_left_rows: u64,
    },
    /// Key-scoped witness claimed extra keys outside the verified left demand `K`.
    ExtraWitnessedKeys {
        /// Unexpected extra key tuples present in the key-scoped witness.
        extra_keys: Vec<JoinKeyTuple>,
    },
    /// Audience grant, scope binding, relation scope, or observation permission denied access.
    AccessDenied {
        /// Structured denial classification.
        reason: AccessDenialKind,
        /// Diagnostic detail.
        detail: String,
    },
    /// Row key component value violated the declared exact key semantic type.
    InvalidKeyValue {
        /// Join side.
        side: JoinSide,
        /// Offending field ID.
        field_id: String,
        /// Diagnostic detail.
        detail: String,
    },
}

impl JoinCoverageRejectionReason {
    /// Stable machine-readable reason code for this rejection.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::StaticTypeCheckFailed { .. } => "STATIC_TYPECHECK_FAILED",
            Self::MalformedInput { .. } => "MALFORMED_INPUT",
            Self::LimitExceeded { .. } => "LIMIT_EXCEEDED",
            Self::LeftWitnessRejected { .. } => "LEFT_WITNESS_REJECTED",
            Self::FullRightWitnessRejected { .. } => "FULL_RIGHT_WITNESS_REJECTED",
            Self::LeftContentDigestMismatch { .. } => "LEFT_CONTENT_DIGEST_MISMATCH",
            Self::MatchWitnessRejected { .. } => "MATCH_WITNESS_REJECTED",
            Self::MisalignedCut { .. } => "MISALIGNED_CUT",
            Self::BindingMismatch { .. } => "BINDING_MISMATCH",
            Self::OrderedSubjectMismatch { .. } => "ORDERED_SUBJECT_MISMATCH",
            Self::KeyDomainMismatch { .. } => "KEY_DOMAIN_MISMATCH",
            Self::PredicateMismatch { .. } => "PREDICATE_MISMATCH",
            Self::ObligationIdMismatch { .. } => "OBLIGATION_ID_MISMATCH",
            Self::ForwardCardinalityViolation { .. } => "FORWARD_CARDINALITY_VIOLATION",
            Self::EmptyLeftClaimContradicted { .. } => "EMPTY_LEFT_CLAIM_CONTRADICTED",
            Self::ExtraWitnessedKeys { .. } => "EXTRA_WITNESSED_KEYS",
            Self::AccessDenied { .. } => "ACCESS_DENIED",
            Self::InvalidKeyValue { .. } => "INVALID_KEY_VALUE",
        }
    }
}

/// Typed errors returned when rechecking a [`crate::join_coverage::CheckedJoinExecutionContext`]
/// at execution dispatch (`RFC-11` §J04).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JoinDispatchError {
    /// Cooperative cancellation was requested before dispatch.
    #[error("checked join dispatch cancelled")]
    Cancelled,
    /// Query IR changed after admission.
    #[error("join query plan digest mismatch: admitted {expected}, observed {observed}")]
    PlanMismatch {
        /// Admitted canonical `data-query-ir/v2` digest.
        expected: String,
        /// Observed canonical `data-query-ir/v2` digest at dispatch.
        observed: String,
    },
    /// Relationship authorization policy no longer permits `(relationship, kind, direction)`.
    #[error(
        "relationship {relationship:?} ({kind:?}, {direction:?}) is not authorized at dispatch"
    )]
    UnauthorizedRelationship {
        /// Relationship identifier.
        relationship: String,
        /// Join kind.
        kind: JoinKind,
        /// Join direction.
        direction: JoinDirection,
    },
    /// Audience grant, scope binding, or relation allowlist denied dispatch.
    #[error("join dispatch access denied ({reason:?}): {detail}")]
    AccessDenied {
        /// Structured denial classification.
        reason: AccessDenialKind,
        /// Diagnostic detail.
        detail: String,
    },
    /// Left and right native cuts are misaligned at dispatch (even with equal timestamps).
    #[error(
        "misaligned join cuts at dispatch: left {left_cut} != right {right_cut} (same_timestamp={same_timestamp})"
    )]
    MisalignedCut {
        /// Left native cut digest.
        left_cut: String,
        /// Right native cut digest.
        right_cut: String,
        /// Whether both cuts carried the same `cutTimestamp`.
        same_timestamp: bool,
    },
    /// Ordered subject binding drifted between admission and dispatch.
    #[error("join {side} subject {field} mismatch: admitted {expected:?}, observed {observed:?}")]
    SubjectMismatch {
        /// Join side.
        side: JoinSide,
        /// Subject field name.
        field: &'static str,
        /// Admitted value.
        expected: String,
        /// Observed dispatch value.
        observed: String,
    },
    /// Catalog pair, trust snapshot, or admission policy contract drifted after admission.
    #[error(
        "join dispatch contract mismatch on {field}: admitted {expected:?}, observed {observed:?}"
    )]
    ContractMismatch {
        /// Contract field name.
        field: &'static str,
        /// Admitted value.
        expected: String,
        /// Observed dispatch value.
        observed: String,
    },
    /// Local operand filter predicate digest drifted between admission and dispatch.
    #[error(
        "join {side} local predicate digest mismatch: admitted {expected}, observed {observed}"
    )]
    PredicateMismatch {
        /// Join side.
        side: JoinSide,
        /// Admitted predicate digest.
        expected: String,
        /// Observed predicate digest.
        observed: String,
    },
    /// Admission token effective validity window was not active at `dispatch_time`.
    #[error(
        "stale join admission token at {dispatch_time}: valid window is [{valid_from}, {valid_until})"
    )]
    StaleAdmissionToken {
        /// Dispatch timestamp observed.
        dispatch_time: String,
        /// Inclusive window start.
        valid_from: String,
        /// Exclusive window end.
        valid_until: String,
    },
    /// Query IR failed structural validation or digesting at dispatch.
    #[error("invalid data-query-ir/v2 at dispatch: {0}")]
    InvalidIr(#[from] IrV2Error),
}
