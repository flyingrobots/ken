//! Static relationship type-checking and zero-scan admission for `data-query-ir/v2`
//! bounded Silver equijoins (`RFC-11` §J03, §J05–J06; `ADR-0002`; `V02`).
//!
//! This module owns:
//! - Static validation of a [`QueryIrV2`] against a validated
//!   [`CheckedCatalogPair`], ordered left/right provider input subjects
//!   ([`JoinInputSubject`]), and a deny-by-default [`JoinAuthorizationPolicy`].
//! - Side-resolved equality-pair checking against the declared relationship's
//!   ordered key mapping, direction law (`inner`/`left` forward-only on
//!   `MANY_TO_ONE`; only `anti` may reverse), target grain equality, exact
//!   physical storage types (UTF-8 strings and exact integers only; no floating
//!   keys or implicit casts), nominal semantic types, and non-null scoped
//!   identity domains.
//! - Post-join operator typing preserving RFC 01 measure-law diagnostics
//!   (`E042`) on left-side rollups while refusing repeated right-side measure
//!   rollups, ambiguous aliases, cross-side range/arbitrary predicates, locale
//!   folding, and right-side column access after an `anti` join.
//! - Zero-scan admission gating ([`admit_join_static`],
//!   [`enter_coverage_analysis_if_typed`], [`run_join_if_admitted`]).
//!
//! **Safe intermediate state:** Only a statically well-typed join reaches
//! coverage analysis ([`JoinStaticAdmissionOutcome::ReadyForCoverage`]), and
//! every typed join remains blocked for execution (`RequiresEvidence`) until
//! downstream coverage verification (`V03`) discharges its input obligations.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_catalog::load_checked_catalog_pair_json;
//! use ken_compiler::{
//!     DATA_QUERY_IR_V2_VERSION, JOIN_EXECUTION_PROFILE_V2, JoinAuthorizationPolicy,
//!     JoinDirection, JoinEqualityPair, JoinInputSubject, JoinKind, JoinNode, JoinOperand,
//!     JoinStaticAdmissionOutcome, JoinTypeCheckContext, Layer, ObligationStatus, QueryIrV2,
//!     QueryNodeV2, RelationRef, admit_join_static, execution_gate_status, run_join_if_admitted,
//! };
//!
//! let base_json = include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
//! let comp_json =
//!     include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
//! let pair = load_checked_catalog_pair_json(base_json, comp_json)?;
//! let subject = JoinInputSubject {
//!     provider_kind: "parley-vous".to_owned(),
//!     namespace: "storeA".to_owned(),
//!     native_cut_digest: "1".repeat(64),
//!     resolver_version: "ken.resolver/v1".to_owned(),
//! };
//! let policy = JoinAuthorizationPolicy::allow(
//!     "purchase",
//!     JoinKind::Left,
//!     JoinDirection::Forward,
//! );
//! let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
//! let ir = QueryIrV2 {
//!     version: DATA_QUERY_IR_V2_VERSION.to_owned(),
//!     companion_digest: pair.companion_digest().to_owned(),
//!     numeric_profile: "bunny.exact/v1".to_owned(),
//!     execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
//!     parameters: BTreeMap::new(),
//!     root: QueryNodeV2::Join(JoinNode {
//!         kind: JoinKind::Left,
//!         relationship: "purchase".to_owned(),
//!         direction: JoinDirection::Forward,
//!         left: JoinOperand::Scan {
//!             relation: RelationRef {
//!                 layer: Layer::Silver,
//!                 name: "Order".to_owned(),
//!                 schema_digest: None,
//!             },
//!         },
//!         right: JoinOperand::Scan {
//!             relation: RelationRef {
//!                 layer: Layer::Silver,
//!                 name: "Customer".to_owned(),
//!                 schema_digest: None,
//!             },
//!         },
//!         equality_pairs: vec![JoinEqualityPair {
//!             left_field: "buyer".to_owned(),
//!             right_field: "id".to_owned(),
//!         }],
//!     }),
//! };
//!
//! let outcome = admit_join_static(&ir, &ctx);
//! assert!(matches!(outcome, JoinStaticAdmissionOutcome::ReadyForCoverage(_)));
//! assert_eq!(execution_gate_status(&outcome), ObligationStatus::RequiresEvidence);
//! assert!(run_join_if_admitted(&outcome, |_| ()).is_none());
//! # Ok::<(), ken_catalog::EvidenceCatalogError>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use ken_catalog::{
    CheckedCatalogPair, EvidenceRole, FieldEvidenceV1, FieldV2, MeasureLaw as CatalogMeasureLaw,
    RelationEvidenceV1, RelationLayer, RelationV2, RelationshipAlignment, RelationshipCardinality,
    RelationshipEvidenceV1, TemporalRole as CatalogTemporalRole,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::admit::{Obligation, ObligationKind, ObligationStatus};
use crate::evidence::EvidenceSubject;
use crate::ir::{AggregateOp, CompareOp, Expr, LiteralValue, SemanticType};
use crate::ir_v2::{
    ExprV2, GroupKeyV2, IrV2Error, IrV2Limits, JoinDirection, JoinEqualityPair, JoinKind, JoinNode,
    JoinOperand, JoinSide, MeasureV2, ProjectedFieldV2, QueryIrV2, QueryNodeV2,
    decode_query_ir_v2_for_catalog_pair_with_limits, query_ir_v2_digest_hex_with_limits,
    validate_ir_v2_with_limits,
};
use crate::typecheck::{FieldMeta, MeasureLaw, TemporalRole, TypeCheckError};

/// Provider, namespace, cut, and resolver identity for one join operand (`RFC-11` §J03–§J04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinInputSubject {
    /// History provider kind (e.g. `"parley-vous"`).
    pub provider_kind: String,
    /// Provider namespace or tenant isolation scope.
    pub namespace: String,
    /// Lowercase 64-hex SHA-256 digest of the committed native provider cut.
    pub native_cut_digest: String,
    /// Historical resolution rule version identifier (e.g. `"ken.resolver/v1"`).
    pub resolver_version: String,
}

impl From<&EvidenceSubject> for JoinInputSubject {
    fn from(subject: &EvidenceSubject) -> Self {
        Self {
            provider_kind: subject.provider_kind.clone(),
            namespace: subject.namespace.clone(),
            native_cut_digest: subject.native_cut_digest.clone(),
            resolver_version: subject.resolver_version.clone(),
        }
    }
}

/// Explicit permission entry granting one `(relationship, kind, direction)`
/// join operation in the execution environment (`RFC-11` §J03).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizedJoin {
    /// Declared relationship name in `ken.evidence-catalog/v1`.
    pub relationship: String,
    /// Permitted join kind (`inner`, `left`, or `anti`).
    pub kind: JoinKind,
    /// Permitted traversal direction (`forward` or `reverse`).
    pub direction: JoinDirection,
}

/// Deny-by-default relationship authorization policy supplied by the execution
/// environment before static join admission (`RFC-11` §J03).
///
/// A field-level read grant never authorizes an association; each permitted
/// `(relationship, kind, direction)` triple must be named explicitly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinAuthorizationPolicy {
    /// Explicit set of permitted `(relationship, kind, direction)` triples.
    pub allowed: BTreeSet<AuthorizedJoin>,
}

impl JoinAuthorizationPolicy {
    /// Returns a deny-all authorization policy with no permitted relationships.
    #[must_use]
    pub const fn deny_all() -> Self {
        Self {
            allowed: BTreeSet::new(),
        }
    }

    /// Creates a policy permitting a single `(relationship, kind, direction)` triple.
    #[must_use]
    pub fn allow(
        relationship: impl Into<String>,
        kind: JoinKind,
        direction: JoinDirection,
    ) -> Self {
        Self::deny_all().with_allowed(relationship, kind, direction)
    }

    /// Adds one permitted `(relationship, kind, direction)` triple to the policy.
    #[must_use]
    pub fn with_allowed(
        mut self,
        relationship: impl Into<String>,
        kind: JoinKind,
        direction: JoinDirection,
    ) -> Self {
        self.allowed.insert(AuthorizedJoin {
            relationship: relationship.into(),
            kind,
            direction,
        });
        self
    }

    /// Returns `true` iff `(relationship, kind, direction)` is explicitly permitted.
    #[must_use]
    pub fn is_authorized(
        &self,
        relationship: &str,
        kind: JoinKind,
        direction: JoinDirection,
    ) -> bool {
        self.allowed.iter().any(|entry| {
            entry.relationship == relationship && entry.kind == kind && entry.direction == direction
        })
    }
}

/// Zero-I/O static type-check context for a `data-query-ir/v2` join plan.
#[derive(Debug, Clone)]
pub struct JoinTypeCheckContext<'a> {
    /// Validated `(wesley-data-catalog/v2, ken.evidence-catalog/v1)` catalog pair.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// Provider/namespace/cut binding for the left join operand.
    pub left_subject: &'a JoinInputSubject,
    /// Provider/namespace/cut binding for the right join operand.
    pub right_subject: &'a JoinInputSubject,
    /// Deny-by-default relationship authorization policy.
    pub authorization: &'a JoinAuthorizationPolicy,
    /// Structural and validation bounds for `data-query-ir/v2`.
    pub limits: IrV2Limits,
}

impl<'a> JoinTypeCheckContext<'a> {
    /// Constructs a static join type-check context using [`IrV2Limits::DEFAULT`].
    #[must_use]
    pub const fn new(
        catalog_pair: &'a CheckedCatalogPair,
        left_subject: &'a JoinInputSubject,
        right_subject: &'a JoinInputSubject,
        authorization: &'a JoinAuthorizationPolicy,
    ) -> Self {
        Self {
            catalog_pair,
            left_subject,
            right_subject,
            authorization,
            limits: IrV2Limits::DEFAULT,
        }
    }

    /// Overrides the structural validation limits on this context.
    #[must_use]
    pub const fn with_limits(mut self, limits: IrV2Limits) -> Self {
        self.limits = limits;
        self
    }
}

/// One resolved, statically verified equality key pair for a typed join plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolvedJoinKeyPair {
    /// Field ID on the left join operand.
    pub left_field: String,
    /// Field ID on the right join operand.
    pub right_field: String,
    /// Verified exact physical storage type shared by both sides.
    pub physical_type: String,
    /// Corresponding exact semantic type (`String` or `ExactInt`).
    pub semantic_type: SemanticType,
    /// Shared nominal quantity kind.
    pub quantity_kind: String,
    /// Shared physical or logical unit.
    pub unit: String,
    /// Optional shared ISO-4217 currency code.
    pub currency: Option<String>,
    /// Optional shared temporal role.
    pub temporal_role: Option<TemporalRole>,
    /// Shared non-null scoped identity domain.
    pub identity_domain: String,
    /// Whether the left key component is declared nullable in the companion.
    pub left_nullable: bool,
    /// Whether the right key component is declared nullable in the companion.
    pub right_nullable: bool,
}

/// Kind of data-dependent coverage obligation pending after `V02` static typing
/// and awaiting verification in `V03` (`RFC-11` §J04).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinObligationKind {
    /// Complete resolved left Silver population after local filtering.
    LeftPopulationCoverage,
    /// Aligned right-side match population covering every distinct non-null left key.
    AlignedMatchCoverage,
}

/// Pending data-dependent coverage obligation attached to a [`TypedJoinPlan`].
///
/// Remains [`ObligationStatus::RequiresEvidence`] throughout `V02` so a typed
/// join cannot execute provider scans before `V03` discharges aligned coverage.
///
/// External crates cannot construct or mutate a `JoinPendingObligation`:
///
/// ```compile_fail
/// use ken_compiler::{JoinObligationKind, JoinPendingObligation, ObligationStatus};
///
/// let _forged = JoinPendingObligation {
///     id: "forged".to_owned(),
///     kind: JoinObligationKind::LeftPopulationCoverage,
///     relation: "Order".to_owned(),
///     status: ObligationStatus::Established,
///     reason: "forged".to_owned(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPendingObligation {
    /// Stable obligation identifier bound by downstream coverage verification.
    id: String,
    /// Kind of coverage obligation.
    kind: JoinObligationKind,
    /// Silver relation whose coverage must be established.
    relation: String,
    /// Current status (always [`ObligationStatus::RequiresEvidence`] in `V02`).
    status: ObligationStatus,
    /// Human-readable explanation of what must be discharged before scanning.
    reason: String,
}

impl JoinPendingObligation {
    /// Returns the stable obligation identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the kind of coverage obligation.
    #[must_use]
    pub const fn kind(&self) -> &JoinObligationKind {
        &self.kind
    }

    /// Returns the Silver relation whose coverage must be established.
    #[must_use]
    pub fn relation(&self) -> &str {
        &self.relation
    }

    /// Returns the current obligation status (always [`ObligationStatus::RequiresEvidence`] in `V02`).
    #[must_use]
    pub const fn status(&self) -> ObligationStatus {
        self.status
    }

    /// Returns the human-readable explanation of what must be discharged before scanning.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Statically verified `data-query-ir/v2` join plan ready for coverage analysis (`V03`).
///
/// **Safe intermediate state:** A `TypedJoinPlan` proves static relationship,
/// key-tuple, domain, alias, and measure-law soundness, but carries undischarged
/// coverage obligations ([`ObligationStatus::RequiresEvidence`]) so it remains
/// blocked from provider execution until `V03` verifies aligned match coverage.
///
/// External crates cannot forge a `TypedJoinPlan` via struct literal:
///
/// ```compile_fail
/// use ken_catalog::{RelationshipAlignment, RelationshipCardinality};
/// use ken_compiler::{JoinDirection, JoinInputSubject, JoinKind, TypedJoinPlan};
///
/// let subject = JoinInputSubject {
///     provider_kind: "parley-vous".to_owned(),
///     namespace: "storeA".to_owned(),
///     native_cut_digest: "1".repeat(64),
///     resolver_version: "ken.resolver/v1".to_owned(),
/// };
/// let _forged = TypedJoinPlan {
///     query_ir_digest: "0".repeat(64),
///     base_catalog_digest: "0".repeat(64),
///     companion_digest: "0".repeat(64),
///     relationship: "purchase".to_owned(),
///     kind: JoinKind::Left,
///     direction: JoinDirection::Forward,
///     cardinality: RelationshipCardinality::ManyToOne,
///     alignment: RelationshipAlignment::SameCut,
///     relationship_roles: Vec::new(),
///     left_subject: subject.clone(),
///     right_subject: subject,
///     left_relation: "Order".to_owned(),
///     right_relation: "Customer".to_owned(),
///     left_grain: vec!["id".to_owned()],
///     right_grain: vec!["id".to_owned()],
///     resolved_key_pairs: Vec::new(),
///     left_local_filter_count: 0,
///     right_local_filter_count: 0,
///     has_post_join_filter: false,
///     pending_obligations: Vec::new(),
/// };
/// ```
///
/// Nor can external crates mutate pending obligations to [`ObligationStatus::Established`]:
///
/// ```compile_fail
/// use ken_compiler::{ObligationStatus, TypedJoinPlan};
///
/// fn forge_discharged(plan: &mut TypedJoinPlan) {
///     plan.pending_obligations[0].status = ObligationStatus::Established;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedJoinPlan {
    /// Canonical `data-query-ir/v2` SHA-256 hex digest.
    query_ir_digest: String,
    /// Canonical `wesley-data-catalog/v2` SHA-256 hex digest.
    base_catalog_digest: String,
    /// Canonical `ken.evidence-catalog/v1` SHA-256 hex digest.
    companion_digest: String,
    /// Declared relationship name verified against the companion and policy.
    relationship: String,
    /// Join kind (`inner`, `left`, or `anti`).
    kind: JoinKind,
    /// Verified traversal direction (`forward` or `reverse`).
    direction: JoinDirection,
    /// Declared relationship cardinality.
    cardinality: RelationshipCardinality,
    /// Declared relationship cut alignment.
    alignment: RelationshipAlignment,
    /// Canonical UTF-8 sorted classification roles of the declared relationship.
    relationship_roles: Vec<EvidenceRole>,
    /// Verified provider/namespace/cut binding for the left operand.
    left_subject: JoinInputSubject,
    /// Verified provider/namespace/cut binding for the right operand.
    right_subject: JoinInputSubject,
    /// Resolved Silver relation name on the left operand.
    left_relation: String,
    /// Resolved Silver relation name on the right operand.
    right_relation: String,
    /// Ordered non-null grain of the left relation (preserved as output grain).
    left_grain: Vec<String>,
    /// Ordered non-null grain of the right relation.
    right_grain: Vec<String>,
    /// Ordered, component-verified equality key pairs in traversal direction.
    resolved_key_pairs: Vec<ResolvedJoinKeyPair>,
    /// Number of local filter stages on the left operand (before the join).
    left_local_filter_count: usize,
    /// Number of local filter stages on the right operand (before the join).
    right_local_filter_count: usize,
    /// Whether any post-join `Filter` node exists above the join.
    has_post_join_filter: bool,
    /// Pending input/match coverage obligations blocking execution until `V03`.
    pending_obligations: Vec<JoinPendingObligation>,
}

impl TypedJoinPlan {
    /// Returns the canonical `data-query-ir/v2` SHA-256 hex digest.
    #[must_use]
    pub fn query_ir_digest(&self) -> &str {
        &self.query_ir_digest
    }

    /// Returns the canonical `wesley-data-catalog/v2` SHA-256 hex digest.
    #[must_use]
    pub fn base_catalog_digest(&self) -> &str {
        &self.base_catalog_digest
    }

    /// Returns the canonical `ken.evidence-catalog/v1` SHA-256 hex digest.
    #[must_use]
    pub fn companion_digest(&self) -> &str {
        &self.companion_digest
    }

    /// Returns the declared relationship name verified against the companion and policy.
    #[must_use]
    pub fn relationship(&self) -> &str {
        &self.relationship
    }

    /// Returns the join kind (`inner`, `left`, or `anti`).
    #[must_use]
    pub const fn kind(&self) -> JoinKind {
        self.kind
    }

    /// Returns the verified traversal direction (`forward` or `reverse`).
    #[must_use]
    pub const fn direction(&self) -> JoinDirection {
        self.direction
    }

    /// Returns the declared relationship cardinality.
    #[must_use]
    pub const fn cardinality(&self) -> RelationshipCardinality {
        self.cardinality
    }

    /// Returns the declared relationship cut alignment.
    #[must_use]
    pub const fn alignment(&self) -> RelationshipAlignment {
        self.alignment
    }

    /// Returns the canonical UTF-8 sorted classification roles of the declared relationship.
    #[must_use]
    pub fn relationship_roles(&self) -> &[EvidenceRole] {
        &self.relationship_roles
    }

    /// Returns the verified provider/namespace/cut binding for the left operand.
    #[must_use]
    pub const fn left_subject(&self) -> &JoinInputSubject {
        &self.left_subject
    }

    /// Returns the verified provider/namespace/cut binding for the right operand.
    #[must_use]
    pub const fn right_subject(&self) -> &JoinInputSubject {
        &self.right_subject
    }

    /// Returns the resolved Silver relation name on the left operand.
    #[must_use]
    pub fn left_relation(&self) -> &str {
        &self.left_relation
    }

    /// Returns the resolved Silver relation name on the right operand.
    #[must_use]
    pub fn right_relation(&self) -> &str {
        &self.right_relation
    }

    /// Returns the ordered non-null grain of the left relation.
    #[must_use]
    pub fn left_grain(&self) -> &[String] {
        &self.left_grain
    }

    /// Returns the ordered non-null grain of the right relation.
    #[must_use]
    pub fn right_grain(&self) -> &[String] {
        &self.right_grain
    }

    /// Returns the ordered, component-verified equality key pairs in traversal direction.
    #[must_use]
    pub fn resolved_key_pairs(&self) -> &[ResolvedJoinKeyPair] {
        &self.resolved_key_pairs
    }

    /// Returns the number of local filter stages on the left operand before the join.
    #[must_use]
    pub const fn left_local_filter_count(&self) -> usize {
        self.left_local_filter_count
    }

    /// Returns the number of local filter stages on the right operand before the join.
    #[must_use]
    pub const fn right_local_filter_count(&self) -> usize {
        self.right_local_filter_count
    }

    /// Returns `true` iff any post-join `Filter` node exists above the join.
    #[must_use]
    pub const fn has_post_join_filter(&self) -> bool {
        self.has_post_join_filter
    }

    /// Returns the pending coverage obligations blocking execution until `V03`.
    #[must_use]
    pub fn pending_obligations(&self) -> &[JoinPendingObligation] {
        &self.pending_obligations
    }

    pub(crate) fn mark_pending_obligations_established(&mut self, reason: &str) {
        for obl in &mut self.pending_obligations {
            obl.status = ObligationStatus::Established;
            reason.clone_into(&mut obl.reason);
        }
    }

    /// Returns `true` when any pending obligation has not been established.
    ///
    /// Always returns `true` for plans produced by `V02`, because aligned match
    /// coverage verification belongs to `V03`.
    #[must_use]
    pub fn is_execution_blocked(&self) -> bool {
        self.pending_obligations.is_empty()
            || self
                .pending_obligations
                .iter()
                .any(|o| o.status != ObligationStatus::Established)
    }
}

/// Result of running the zero-I/O `V02` static relationship gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinStaticAdmissionOutcome {
    /// Plan passed all v2 static relationship, key, alias, and measure-law
    /// checks and may enter coverage analysis (`V03`), while remaining blocked
    /// from execution until input obligations are discharged.
    ReadyForCoverage(Box<TypedJoinPlan>),
    /// Plan failed static validation prior to coverage analysis and prior to
    /// any history provider scan.
    Refused {
        /// Diagnostic obligations (all [`ObligationStatus::Rejected`]).
        obligations: Vec<Obligation>,
        /// Structured v2 static refusal error.
        error: JoinTypeCheckError,
        /// Human-readable summary refusal reason.
        reason: String,
    },
}

/// Static refusal errors returned by `data-query-ir/v2` relationship type-checking (`V02`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JoinTypeCheckError {
    /// Underlying `data-query-ir/v2` structural, digest, or bound failure.
    #[error(transparent)]
    IrV2(#[from] IrV2Error),
    /// Preserved RFC 01 semantic type-check or measure-law diagnostic (`E042`, unit/currency/temporal).
    #[error(transparent)]
    TypeCheck(#[from] TypeCheckError),
    /// Query numeric profile is not enabled in the bound base catalog.
    #[error("numeric profile {found:?} is not enabled in base catalog (supported: {supported:?})")]
    UnsupportedCatalogNumericProfile {
        /// Numeric profile requested by the query IR.
        found: String,
        /// Numeric profiles declared on the bound `wesley-data-catalog/v2`.
        supported: Vec<String>,
    },
    /// Left or right provider input subject contained an empty or malformed field.
    #[error("invalid {side} input subject field {field}: {reason}")]
    InvalidInputSubject {
        /// Join side whose subject was invalid.
        side: JoinSide,
        /// Offending subject field name.
        field: &'static str,
        /// Explanation of the validation failure.
        reason: String,
    },
    /// Left and right operands belong to different history providers.
    #[error(
        "cross-provider join is forbidden: left provider {left_provider:?} != right provider {right_provider:?}"
    )]
    CrossProviderJoin {
        /// Left operand provider kind.
        left_provider: String,
        /// Right operand provider kind.
        right_provider: String,
    },
    /// Left and right operands belong to different provider namespaces / tenant scopes.
    #[error(
        "cross-namespace join is forbidden: left namespace {left_namespace:?} != right namespace {right_namespace:?}"
    )]
    CrossNamespaceJoin {
        /// Left operand namespace.
        left_namespace: String,
        /// Right operand namespace.
        right_namespace: String,
    },
    /// Left and right operands use different historical resolver versions.
    #[error(
        "join operands must share resolver version: left {left_resolver:?} != right {right_resolver:?}"
    )]
    ResolverVersionMismatch {
        /// Left operand resolver version.
        left_resolver: String,
        /// Right operand resolver version.
        right_resolver: String,
    },
    /// Operands have different committed native cuts under a `SAME_CUT` relationship.
    #[error(
        "relationship {relationship:?} requires SAME_CUT alignment: left cut {left_cut} != right cut {right_cut}"
    )]
    MisalignedJoinCut {
        /// Relationship name.
        relationship: String,
        /// Left operand native cut digest.
        left_cut: String,
        /// Right operand native cut digest.
        right_cut: String,
    },
    /// Join referenced a relationship not declared in the bound evidence companion.
    #[error("undeclared relationship {relationship:?} in bound ken.evidence-catalog/v1 companion")]
    UnknownRelationship {
        /// Missing relationship identifier.
        relationship: String,
    },
    /// Only `anti` joins may traverse a `MANY_TO_ONE` relationship in reverse.
    #[error(
        "relationship {relationship:?} does not permit {kind:?} join in {direction:?} direction; only anti-joins may reverse"
    )]
    ReverseDirectionNotAllowed {
        /// Declared relationship name.
        relationship: String,
        /// Disallowed join kind (`inner` or `left`).
        kind: JoinKind,
        /// Traversal direction (`reverse`).
        direction: JoinDirection,
    },
    /// Execution environment authorization policy did not permit `(relationship, kind, direction)`.
    #[error(
        "unauthorized relationship {relationship:?} for {kind:?} join in {direction:?} direction"
    )]
    UnauthorizedRelationship {
        /// Relationship name.
        relationship: String,
        /// Requested join kind.
        kind: JoinKind,
        /// Requested traversal direction.
        direction: JoinDirection,
    },
    /// Join operand scanned a relation absent from the bound catalog pair.
    #[error("unknown {side} relation {relation:?} in bound catalog pair")]
    UnknownRelation {
        /// Join side.
        side: JoinSide,
        /// Missing relation name.
        relation: String,
    },
    /// Base catalog relation layer for a join operand was not `silver`.
    #[error("catalog relation {relation:?} on {side} side must be silver, found {layer:?}")]
    NonSilverCatalogRelation {
        /// Join side.
        side: JoinSide,
        /// Relation name.
        relation: String,
        /// Declared catalog layer.
        layer: RelationLayer,
    },
    /// Operand `schemaDigest` disagreed with the bound base catalog digest.
    #[error(
        "{side} relation {relation:?} schemaDigest mismatch: expected {expected}, found {found}"
    )]
    SchemaDigestMismatch {
        /// Join side.
        side: JoinSide,
        /// Relation name.
        relation: String,
        /// Bound base catalog digest.
        expected: String,
        /// Schema digest declared on the scan node.
        found: String,
    },
    /// Operand relation did not match the declared relationship endpoint for `direction`.
    #[error(
        "relationship {relationship:?} in {direction:?} direction expects {side} relation {expected_relation:?}, found {found_relation:?}"
    )]
    EndpointRelationMismatch {
        /// Declared relationship name.
        relationship: String,
        /// Selected traversal direction.
        direction: JoinDirection,
        /// Join side whose relation disagreed.
        side: JoinSide,
        /// Expected relation name from the declared relationship.
        expected_relation: String,
        /// Relation scanned by the query operand.
        found_relation: String,
    },
    /// Declared relationship target key did not equal the entire ordered target grain.
    #[error(
        "relationship {relationship:?} target key {found_key:?} must equal entire ordered grain {expected_grain:?} of {relation:?}"
    )]
    TargetGrainMismatch {
        /// Declared relationship name.
        relationship: String,
        /// Target relation name.
        relation: String,
        /// Target relation's ordered base grain.
        expected_grain: Vec<String>,
        /// Relationship target key tuple.
        found_key: Vec<String>,
    },
    /// A target grain component was marked nullable in the evidence companion.
    #[error(
        "relationship {relationship:?} target grain component {relation}.{field_id} must not be nullable"
    )]
    NullableTargetGrainComponent {
        /// Declared relationship name.
        relationship: String,
        /// Target relation name.
        relation: String,
        /// Nullable grain field ID.
        field_id: String,
    },
    /// Field referenced by a join key, local filter, or post-join expression does not exist.
    #[error("unknown {side} field {field_id:?} in relation {relation:?}")]
    UnknownField {
        /// Join side.
        side: JoinSide,
        /// Relation name on that side.
        relation: String,
        /// Missing field identifier.
        field_id: String,
    },
    /// Join equality key used a floating-point physical storage type.
    #[error(
        "floating-point join key {relation}.{field_id} ({physical_type:?}) on {side} side is forbidden"
    )]
    FloatingJoinKey {
        /// Join side.
        side: JoinSide,
        /// Relation name.
        relation: String,
        /// Floating key field ID.
        field_id: String,
        /// Disallowed floating physical type.
        physical_type: String,
    },
    /// Join equality key used a physical type outside exact UTF-8 string and exact integers.
    #[error(
        "unsupported join key physical type {physical_type:?} on {side} field {relation}.{field_id}; initial profile requires exact UTF-8 String or exact integer"
    )]
    UnsupportedJoinKeyType {
        /// Join side.
        side: JoinSide,
        /// Relation name.
        relation: String,
        /// Field ID.
        field_id: String,
        /// Unsupported physical type.
        physical_type: String,
    },
    /// Equality pair joined fields with different physical storage types (implicit cast forbidden).
    #[error(
        "join key pair {pair_index} ({left_field} = {right_field}) physical type mismatch: {left_physical_type:?} vs {right_physical_type:?}"
    )]
    JoinKeyPhysicalTypeMismatch {
        /// Zero-based index in `equalityPairs`.
        pair_index: usize,
        /// Left field ID.
        left_field: String,
        /// Right field ID.
        right_field: String,
        /// Left physical storage type.
        left_physical_type: String,
        /// Right physical storage type.
        right_physical_type: String,
    },
    /// Equality pair joined fields with incompatible nominal semantic types.
    #[error(
        "join key pair {pair_index} ({left_field} = {right_field}) nominal {aspect} mismatch: {left_value} vs {right_value}"
    )]
    JoinKeyNominalTypeMismatch {
        /// Zero-based index in `equalityPairs`.
        pair_index: usize,
        /// Left field ID.
        left_field: String,
        /// Right field ID.
        right_field: String,
        /// Incompatible nominal aspect (`"quantityKind"`, `"unit"`, `"currency"`, `"temporalRole"`).
        aspect: &'static str,
        /// Left nominal attribute description.
        left_value: String,
        /// Right nominal attribute description.
        right_value: String,
    },
    /// Join equality key component had a `null` identity domain (no identity comparison permitted).
    #[error(
        "join key field {relation}.{field_id} on {side} side has null identity domain and cannot participate in key equality"
    )]
    NullIdentityDomain {
        /// Join side.
        side: JoinSide,
        /// Relation name.
        relation: String,
        /// Field ID lacking an identity domain.
        field_id: String,
    },
    /// Join equality key components belonged to different scoped identity domains.
    #[error(
        "join key pair {pair_index} ({left_field} = {right_field}) identity domain mismatch: {left_domain:?} vs {right_domain:?}"
    )]
    IdentityDomainMismatch {
        /// Zero-based index in `equalityPairs`.
        pair_index: usize,
        /// Left field ID.
        left_field: String,
        /// Right field ID.
        right_field: String,
        /// Left scoped identity domain.
        left_domain: String,
        /// Right scoped identity domain.
        right_domain: String,
    },
    /// Join `equalityPairs` omitted one or more required declared key components (e.g. tenant key).
    #[error(
        "relationship {relationship:?} ({direction:?}) is missing required join key components: {missing_pairs:?}"
    )]
    MissingJoinKeyComponents {
        /// Declared relationship name.
        relationship: String,
        /// Traversal direction.
        direction: JoinDirection,
        /// Required key pairs omitted from the query.
        missing_pairs: Vec<JoinEqualityPair>,
        /// Complete expected ordered key mapping.
        expected_pairs: Vec<JoinEqualityPair>,
        /// Observed key pairs from the query.
        found_pairs: Vec<JoinEqualityPair>,
    },
    /// Join `equalityPairs` contained the declared pairs in the wrong tuple order.
    #[error(
        "relationship {relationship:?} ({direction:?}) join key order mismatch: expected {expected_pairs:?}, found {found_pairs:?}"
    )]
    JoinKeyOrderMismatch {
        /// Declared relationship name.
        relationship: String,
        /// Traversal direction.
        direction: JoinDirection,
        /// Complete expected ordered key mapping.
        expected_pairs: Vec<JoinEqualityPair>,
        /// Observed key pairs in wrong order.
        found_pairs: Vec<JoinEqualityPair>,
    },
    /// Join `equalityPairs` did not match the declared relationship key tuple.
    #[error(
        "relationship {relationship:?} ({direction:?}) join key tuple mismatch: expected {expected_pairs:?}, found {found_pairs:?}"
    )]
    JoinKeyTupleMismatch {
        /// Declared relationship name.
        relationship: String,
        /// Traversal direction.
        direction: JoinDirection,
        /// Complete expected ordered key mapping.
        expected_pairs: Vec<JoinEqualityPair>,
        /// Observed key pairs from the query.
        found_pairs: Vec<JoinEqualityPair>,
    },
    /// Expression attempted an implicit type cast across incompatible semantic types.
    #[error("implicit cast is forbidden in {context}: expected {expected:?}, found {found:?}")]
    ImplicitCastNotAllowed {
        /// Expression or operator context.
        context: String,
        /// Expected semantic type.
        expected: SemanticType,
        /// Observed incompatible semantic type.
        found: SemanticType,
    },
    /// Untyped [`SemanticType::Null`] was used as a declared alias, group key, or output type.
    #[error("untyped null semantic type is forbidden in {context}")]
    NullSemanticTypeNotAllowed {
        /// Operator or expression context where untyped `Null` appeared.
        context: String,
    },
    /// Non-`COUNT` aggregate measure omitted its required input expression (`expr: None`).
    #[error("aggregate measure {alias:?} with op {op:?} requires an input expression")]
    MissingMeasureExpr {
        /// Offending measure alias.
        alias: String,
        /// Aggregate operator requiring an explicit operand expression.
        op: AggregateOp,
    },
    /// Referenced catalog field declared an unrecognized physical storage type.
    #[error("unsupported physical type {physical_type:?} in {context}")]
    UnsupportedFieldPhysicalType {
        /// Expression context referencing the field.
        context: String,
        /// Unrecognized catalog `physicalType` string.
        physical_type: String,
    },
    /// Case-insensitive pattern matching (`ILIKE`) requires locale folding and is rejected.
    #[error("locale folding (case-insensitive LIKE) is forbidden in {context}")]
    LocaleFoldingNotSupported {
        /// Filter context containing `case_insensitive: true`.
        context: String,
    },
    /// Post-join filter attempted a cross-side ordering comparison (range join).
    #[error("range join predicate ({cmp:?}) across left and right operands is forbidden")]
    RangeJoinNotSupported {
        /// Ordering comparison operator (`<`, `<=`, `>`, `>=`).
        cmp: CompareOp,
    },
    /// Post-join filter attempted an arbitrary cross-side predicate outside the declared equijoin.
    #[error("arbitrary cross-side join predicate in {context} is forbidden")]
    ArbitraryJoinPredicateNotSupported {
        /// Predicate context (`"compare"` or `"in"`).
        context: &'static str,
    },
    /// Post-join operator referenced a right-side column after an `anti` join.
    #[error("right-side field {field_id:?} is unavailable after an anti-join")]
    RightFieldUnavailableInAntiJoin {
        /// Referenced right-side field ID.
        field_id: String,
    },
    /// Raw `JoinField` was referenced after a `Group` or `Project` narrowed scope to aliases.
    #[error(
        "{side} join field {field_id:?} is out of scope after projection or grouping; reference an explicit output alias"
    )]
    JoinFieldOutOfScope {
        /// Join side.
        side: JoinSide,
        /// Field ID no longer directly in scope.
        field_id: String,
    },
    /// Duplicate or whitespace-colliding output alias in a `Group` or `Project` node.
    #[error("ambiguous alias {alias:?} in {context}")]
    AmbiguousAlias {
        /// Operator context (`"group"` or `"project"`).
        context: &'static str,
        /// Colliding or ambiguous alias string.
        alias: String,
    },
    /// `AliasRef` referenced an alias not produced by a lower `Group` or `Project`.
    #[error("unknown output alias {alias:?}")]
    UnknownAlias {
        /// Missing alias name.
        alias: String,
    },
    /// `AggregateRef` referenced an unknown or mismatched aggregate measure alias.
    #[error("unknown or mismatched aggregate alias {alias:?}")]
    UnknownAggregateAlias {
        /// Missing or mismatched aggregate alias name.
        alias: String,
    },
    /// Post-join grouping attempted to roll up a right-side measure across repeated left rows.
    #[error(
        "right-side measure rollup {op:?}({relation}.{field_id}) as {alias:?} is forbidden under MANY_TO_ONE join fan-out"
    )]
    RightSideMeasureRollupForbidden {
        /// Offending measure alias.
        alias: String,
        /// Aggregate operator attempted over the right-side column.
        op: AggregateOp,
        /// Source field ID on the right-side relation.
        field_id: String,
        /// Right-side relation name.
        relation: String,
    },
}

/// Statically type-checks a decoded [`QueryIrV2`] against `ctx` with zero I/O.
///
/// # Errors
///
/// Returns [`JoinTypeCheckError`] on any structural, digest, provider/cut,
/// relationship, authorization, direction, grain, key-tuple, domain, alias,
/// predicate, or measure-law violation.
pub fn typecheck_query_ir_v2(
    ir: &QueryIrV2,
    ctx: &JoinTypeCheckContext<'_>,
) -> Result<TypedJoinPlan, JoinTypeCheckError> {
    validate_ir_v2_with_limits(ir, &ctx.limits).map_err(map_ir_v2_error)?;
    ir.verify_catalog_pair(ctx.catalog_pair)?;
    check_numeric_profile_enabled(ir, ctx.catalog_pair)?;

    validate_input_subject(ctx.left_subject, JoinSide::Left, &ctx.limits)?;
    validate_input_subject(ctx.right_subject, JoinSide::Right, &ctx.limits)?;
    check_subject_alignment_base(ctx.left_subject, ctx.right_subject)?;

    let join = ir.join_node();
    let rel_decl = ctx
        .catalog_pair
        .relationship(&join.relationship)
        .ok_or_else(|| JoinTypeCheckError::UnknownRelationship {
            relationship: join.relationship.clone(),
        })?;

    check_relationship_alignment(
        &join.relationship,
        rel_decl,
        ctx.left_subject,
        ctx.right_subject,
    )?;
    check_direction_and_cardinality(&join.relationship, join.kind, join.direction, rel_decl)?;

    if !ctx
        .authorization
        .is_authorized(&join.relationship, join.kind, join.direction)
    {
        return Err(JoinTypeCheckError::UnauthorizedRelationship {
            relationship: join.relationship.clone(),
            kind: join.kind,
            direction: join.direction,
        });
    }

    let left_rel =
        resolve_side_relation(join.left.scan_relation(), JoinSide::Left, ctx.catalog_pair)?;
    let right_rel = resolve_side_relation(
        join.right.scan_relation(),
        JoinSide::Right,
        ctx.catalog_pair,
    )?;

    check_declared_endpoints(join, rel_decl, left_rel.base, right_rel.base)?;
    check_target_grain(&join.relationship, rel_decl, ctx.catalog_pair)?;

    let resolved_key_pairs = check_equality_pairs(join, rel_decl, &left_rel, &right_rel)?;

    check_local_operand_filters(&join.left, JoinSide::Left, &left_rel)?;
    check_local_operand_filters(&join.right, JoinSide::Right, &right_rel)?;

    let initial_env = build_initial_join_env(join.kind, &left_rel, &right_rel);
    let mut has_post_join_filter = false;
    let _final_env = check_post_join_node(&ir.root, &initial_env, &mut has_post_join_filter)?;

    let query_ir_digest = query_ir_v2_digest_hex_with_limits(ir, &ctx.limits)?;
    let pending_obligations = build_pending_coverage_obligations(
        join,
        left_rel.base,
        right_rel.base,
        &resolved_key_pairs,
    );

    Ok(TypedJoinPlan {
        query_ir_digest,
        base_catalog_digest: ctx.catalog_pair.base_digest().to_owned(),
        companion_digest: ctx.catalog_pair.companion_digest().to_owned(),
        relationship: join.relationship.clone(),
        kind: join.kind,
        direction: join.direction,
        cardinality: rel_decl.cardinality,
        alignment: rel_decl.alignment,
        relationship_roles: rel_decl.roles.clone(),
        left_subject: ctx.left_subject.clone(),
        right_subject: ctx.right_subject.clone(),
        left_relation: left_rel.base.name.clone(),
        right_relation: right_rel.base.name.clone(),
        left_grain: left_rel.base.grain.clone(),
        right_grain: right_rel.base.grain.clone(),
        resolved_key_pairs,
        left_local_filter_count: join.left.local_filters().len(),
        right_local_filter_count: join.right.local_filters().len(),
        has_post_join_filter,
        pending_obligations,
    })
}

/// Strictly decodes a `data-query-ir/v2` JSON string against `ctx.catalog_pair`
/// and runs [`typecheck_query_ir_v2`] with zero I/O.
///
/// # Errors
///
/// Returns [`JoinTypeCheckError`] if JSON decoding, companion digest binding,
/// or any static join type-check rule fails.
pub fn typecheck_query_ir_v2_json(
    raw_json: &str,
    ctx: &JoinTypeCheckContext<'_>,
) -> Result<TypedJoinPlan, JoinTypeCheckError> {
    let ir =
        decode_query_ir_v2_for_catalog_pair_with_limits(raw_json, ctx.catalog_pair, &ctx.limits)
            .map_err(map_ir_v2_error)?;
    typecheck_query_ir_v2(&ir, ctx)
}

/// Runs the zero-I/O `V02` static relationship admission gate on a [`QueryIrV2`].
///
/// Refused plans produce [`JoinStaticAdmissionOutcome::Refused`] with
/// [`ObligationStatus::Rejected`] and never reach coverage analysis or scans.
/// Valid plans produce [`JoinStaticAdmissionOutcome::ReadyForCoverage`] while
/// remaining blocked on execution until `V03` discharges input obligations.
#[must_use]
pub fn admit_join_static(
    ir: &QueryIrV2,
    ctx: &JoinTypeCheckContext<'_>,
) -> JoinStaticAdmissionOutcome {
    match typecheck_query_ir_v2(ir, ctx) {
        Ok(plan) => JoinStaticAdmissionOutcome::ReadyForCoverage(Box::new(plan)),
        Err(error) => refuse_static(error),
    }
}

/// Runs the zero-I/O `V02` static relationship admission gate directly from raw
/// `data-query-ir/v2` JSON bytes.
#[must_use]
pub fn admit_join_static_json(
    raw_json: &str,
    ctx: &JoinTypeCheckContext<'_>,
) -> JoinStaticAdmissionOutcome {
    match typecheck_query_ir_v2_json(raw_json, ctx) {
        Ok(plan) => JoinStaticAdmissionOutcome::ReadyForCoverage(Box::new(plan)),
        Err(error) => refuse_static(error),
    }
}

/// Invokes `analyze` **only** when `outcome` is
/// [`JoinStaticAdmissionOutcome::ReadyForCoverage`].
///
/// Statically refused joins never enter coverage analysis.
#[must_use]
pub fn enter_coverage_analysis_if_typed<T>(
    outcome: &JoinStaticAdmissionOutcome,
    analyze: impl FnOnce(&TypedJoinPlan) -> T,
) -> Option<T> {
    match outcome {
        JoinStaticAdmissionOutcome::ReadyForCoverage(plan) => Some(analyze(plan)),
        JoinStaticAdmissionOutcome::Refused { .. } => None,
    }
}

/// Reports the execution-gate status of a `V02` static admission outcome.
///
/// - [`JoinStaticAdmissionOutcome::Refused`] => [`ObligationStatus::Rejected`].
/// - [`JoinStaticAdmissionOutcome::ReadyForCoverage`] =>
///   [`ObligationStatus::RequiresEvidence`] while any coverage obligation is
///   undischarged (always true in `V02`).
#[must_use]
pub fn execution_gate_status(outcome: &JoinStaticAdmissionOutcome) -> ObligationStatus {
    match outcome {
        JoinStaticAdmissionOutcome::Refused { .. } => ObligationStatus::Rejected,
        JoinStaticAdmissionOutcome::ReadyForCoverage(plan) => {
            if plan.is_execution_blocked() {
                ObligationStatus::RequiresEvidence
            } else {
                ObligationStatus::Established
            }
        }
    }
}

/// Guarded execution helper verifying the `V02` safe intermediate state:
/// unconditionally refuses execution in `V02` and performs zero provider scans.
///
/// Coverage discharge belongs to `V03` and requires an unforgeable discharge
/// proof, so `V02` always returns `None`.
#[must_use]
pub fn run_join_if_admitted<T>(
    outcome: &JoinStaticAdmissionOutcome,
    scan: impl FnOnce(&TypedJoinPlan) -> T,
) -> Option<T> {
    let _ = (outcome, scan);
    None
}

fn refuse_static(error: JoinTypeCheckError) -> JoinStaticAdmissionOutcome {
    let reason = error.to_string();
    JoinStaticAdmissionOutcome::Refused {
        obligations: vec![Obligation {
            id: "static.join_typecheck".to_owned(),
            kind: ObligationKind::StaticRejection {
                detail: reason.clone(),
            },
            status: ObligationStatus::Rejected,
            reason: reason.clone(),
        }],
        error,
        reason,
    }
}

fn map_ir_v2_error(err: IrV2Error) -> JoinTypeCheckError {
    match err {
        IrV2Error::DuplicateAlias { context, alias } => {
            JoinTypeCheckError::AmbiguousAlias { context, alias }
        }
        IrV2Error::ReverseDirectionNotAllowed {
            relationship,
            kind,
            direction,
        } => JoinTypeCheckError::ReverseDirectionNotAllowed {
            relationship,
            kind,
            direction,
        },
        other => JoinTypeCheckError::IrV2(other),
    }
}

fn check_numeric_profile_enabled(
    ir: &QueryIrV2,
    pair: &CheckedCatalogPair,
) -> Result<(), JoinTypeCheckError> {
    let supported = &pair.base().numeric_profiles;
    if !supported.iter().any(|p| p == &ir.numeric_profile) {
        return Err(JoinTypeCheckError::UnsupportedCatalogNumericProfile {
            found: ir.numeric_profile.clone(),
            supported: supported.clone(),
        });
    }
    Ok(())
}

fn validate_input_subject(
    subject: &JoinInputSubject,
    side: JoinSide,
    limits: &IrV2Limits,
) -> Result<(), JoinTypeCheckError> {
    check_subject_identifier(&subject.provider_kind, side, "providerKind", limits)?;
    check_subject_identifier(&subject.namespace, side, "namespace", limits)?;
    check_subject_identifier(&subject.resolver_version, side, "resolverVersion", limits)?;
    if !is_lowercase_sha256_hex(&subject.native_cut_digest) {
        return Err(JoinTypeCheckError::InvalidInputSubject {
            side,
            field: "nativeCutDigest",
            reason: "expected 64 lowercase hexadecimal characters".to_owned(),
        });
    }
    Ok(())
}

fn check_subject_identifier(
    value: &str,
    side: JoinSide,
    field: &'static str,
    limits: &IrV2Limits,
) -> Result<(), JoinTypeCheckError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(JoinTypeCheckError::InvalidInputSubject {
            side,
            field,
            reason: "must be non-empty without NUL bytes".to_owned(),
        });
    }
    if value.len() > limits.max_identifier_bytes {
        return Err(JoinTypeCheckError::InvalidInputSubject {
            side,
            field,
            reason: format!(
                "byte length {} exceeds limit {}",
                value.len(),
                limits.max_identifier_bytes
            ),
        });
    }
    Ok(())
}

fn check_subject_alignment_base(
    left: &JoinInputSubject,
    right: &JoinInputSubject,
) -> Result<(), JoinTypeCheckError> {
    if left.provider_kind != right.provider_kind {
        return Err(JoinTypeCheckError::CrossProviderJoin {
            left_provider: left.provider_kind.clone(),
            right_provider: right.provider_kind.clone(),
        });
    }
    if left.namespace != right.namespace {
        return Err(JoinTypeCheckError::CrossNamespaceJoin {
            left_namespace: left.namespace.clone(),
            right_namespace: right.namespace.clone(),
        });
    }
    if left.resolver_version != right.resolver_version {
        return Err(JoinTypeCheckError::ResolverVersionMismatch {
            left_resolver: left.resolver_version.clone(),
            right_resolver: right.resolver_version.clone(),
        });
    }
    Ok(())
}

fn check_relationship_alignment(
    relationship: &str,
    rel_decl: &RelationshipEvidenceV1,
    left: &JoinInputSubject,
    right: &JoinInputSubject,
) -> Result<(), JoinTypeCheckError> {
    match rel_decl.alignment {
        RelationshipAlignment::SameCut => {
            if left.native_cut_digest != right.native_cut_digest {
                return Err(JoinTypeCheckError::MisalignedJoinCut {
                    relationship: relationship.to_owned(),
                    left_cut: left.native_cut_digest.clone(),
                    right_cut: right.native_cut_digest.clone(),
                });
            }
        }
    }
    Ok(())
}

fn check_direction_and_cardinality(
    relationship: &str,
    kind: JoinKind,
    direction: JoinDirection,
    rel_decl: &RelationshipEvidenceV1,
) -> Result<(), JoinTypeCheckError> {
    match rel_decl.cardinality {
        RelationshipCardinality::ManyToOne => {
            if direction == JoinDirection::Reverse && kind != JoinKind::Anti {
                return Err(JoinTypeCheckError::ReverseDirectionNotAllowed {
                    relationship: relationship.to_owned(),
                    kind,
                    direction,
                });
            }
        }
    }
    Ok(())
}

struct ResolvedRelation<'a> {
    base: &'a RelationV2,
    evidence: &'a RelationEvidenceV1,
    base_fields: BTreeMap<&'a str, &'a FieldV2>,
}

fn resolve_side_relation<'a>(
    relation_ref: &crate::ir::RelationRef,
    side: JoinSide,
    pair: &'a CheckedCatalogPair,
) -> Result<ResolvedRelation<'a>, JoinTypeCheckError> {
    let base = pair
        .base()
        .relations
        .iter()
        .find(|rel| rel.name == relation_ref.name)
        .ok_or_else(|| JoinTypeCheckError::UnknownRelation {
            side,
            relation: relation_ref.name.clone(),
        })?;
    let evidence = pair.relation_evidence(&relation_ref.name).ok_or_else(|| {
        JoinTypeCheckError::UnknownRelation {
            side,
            relation: relation_ref.name.clone(),
        }
    })?;
    if base.layer != RelationLayer::Silver {
        return Err(JoinTypeCheckError::NonSilverCatalogRelation {
            side,
            relation: base.name.clone(),
            layer: base.layer,
        });
    }
    if let Some(digest) = &relation_ref.schema_digest
        && digest != pair.base_digest()
    {
        return Err(JoinTypeCheckError::SchemaDigestMismatch {
            side,
            relation: base.name.clone(),
            expected: pair.base_digest().to_owned(),
            found: digest.clone(),
        });
    }
    let base_fields = base.fields.iter().map(|f| (f.id.as_str(), f)).collect();
    Ok(ResolvedRelation {
        base,
        evidence,
        base_fields,
    })
}

fn check_declared_endpoints(
    join: &JoinNode,
    rel_decl: &RelationshipEvidenceV1,
    left_rel: &RelationV2,
    right_rel: &RelationV2,
) -> Result<(), JoinTypeCheckError> {
    let (expected_left, expected_right) = match join.direction {
        JoinDirection::Forward => (
            rel_decl.from.relation.as_str(),
            rel_decl.to.relation.as_str(),
        ),
        JoinDirection::Reverse => (
            rel_decl.to.relation.as_str(),
            rel_decl.from.relation.as_str(),
        ),
    };
    if left_rel.name != expected_left {
        return Err(JoinTypeCheckError::EndpointRelationMismatch {
            relationship: join.relationship.clone(),
            direction: join.direction,
            side: JoinSide::Left,
            expected_relation: expected_left.to_owned(),
            found_relation: left_rel.name.clone(),
        });
    }
    if right_rel.name != expected_right {
        return Err(JoinTypeCheckError::EndpointRelationMismatch {
            relationship: join.relationship.clone(),
            direction: join.direction,
            side: JoinSide::Right,
            expected_relation: expected_right.to_owned(),
            found_relation: right_rel.name.clone(),
        });
    }
    Ok(())
}

fn check_target_grain(
    relationship: &str,
    rel_decl: &RelationshipEvidenceV1,
    pair: &CheckedCatalogPair,
) -> Result<(), JoinTypeCheckError> {
    let target_name = &rel_decl.to.relation;
    let base_target = pair
        .base()
        .relations
        .iter()
        .find(|r| r.name == *target_name)
        .ok_or_else(|| JoinTypeCheckError::UnknownRelation {
            side: JoinSide::Right,
            relation: target_name.clone(),
        })?;
    let ev_target =
        pair.relation_evidence(target_name)
            .ok_or_else(|| JoinTypeCheckError::UnknownRelation {
                side: JoinSide::Right,
                relation: target_name.clone(),
            })?;

    if rel_decl.to.key != base_target.grain {
        return Err(JoinTypeCheckError::TargetGrainMismatch {
            relationship: relationship.to_owned(),
            relation: target_name.clone(),
            expected_grain: base_target.grain.clone(),
            found_key: rel_decl.to.key.clone(),
        });
    }

    for grain_dim in &base_target.grain {
        let field_ev = ev_target.fields.get(grain_dim.as_str()).ok_or_else(|| {
            JoinTypeCheckError::UnknownField {
                side: JoinSide::Right,
                relation: target_name.clone(),
                field_id: grain_dim.clone(),
            }
        })?;
        if field_ev.nullable {
            return Err(JoinTypeCheckError::NullableTargetGrainComponent {
                relationship: relationship.to_owned(),
                relation: target_name.clone(),
                field_id: grain_dim.clone(),
            });
        }
    }

    Ok(())
}

fn check_equality_pairs(
    join: &JoinNode,
    rel_decl: &RelationshipEvidenceV1,
    left_rel: &ResolvedRelation<'_>,
    right_rel: &ResolvedRelation<'_>,
) -> Result<Vec<ResolvedJoinKeyPair>, JoinTypeCheckError> {
    let mut resolved = Vec::with_capacity(join.equality_pairs.len());
    for (idx, pair) in join.equality_pairs.iter().enumerate() {
        let resolved_pair = check_single_equality_pair(idx, pair, left_rel, right_rel)?;
        resolved.push(resolved_pair);
    }

    let (expected_left_key, expected_right_key) = match join.direction {
        JoinDirection::Forward => (&rel_decl.from.key, &rel_decl.to.key),
        JoinDirection::Reverse => (&rel_decl.to.key, &rel_decl.from.key),
    };
    let expected_pairs: Vec<JoinEqualityPair> = expected_left_key
        .iter()
        .zip(expected_right_key.iter())
        .map(|(l, r)| JoinEqualityPair {
            left_field: l.clone(),
            right_field: r.clone(),
        })
        .collect();

    if join.equality_pairs != expected_pairs {
        let missing_pairs: Vec<JoinEqualityPair> = expected_pairs
            .iter()
            .filter(|exp| !join.equality_pairs.contains(exp))
            .cloned()
            .collect();
        let has_extra = join
            .equality_pairs
            .iter()
            .any(|obs| !expected_pairs.contains(obs));

        if !missing_pairs.is_empty() && !has_extra {
            return Err(JoinTypeCheckError::MissingJoinKeyComponents {
                relationship: join.relationship.clone(),
                direction: join.direction,
                missing_pairs,
                expected_pairs,
                found_pairs: join.equality_pairs.clone(),
            });
        }
        if missing_pairs.is_empty() && !has_extra {
            return Err(JoinTypeCheckError::JoinKeyOrderMismatch {
                relationship: join.relationship.clone(),
                direction: join.direction,
                expected_pairs,
                found_pairs: join.equality_pairs.clone(),
            });
        }
        return Err(JoinTypeCheckError::JoinKeyTupleMismatch {
            relationship: join.relationship.clone(),
            direction: join.direction,
            expected_pairs,
            found_pairs: join.equality_pairs.clone(),
        });
    }

    Ok(resolved)
}

fn check_single_equality_pair(
    pair_index: usize,
    pair: &JoinEqualityPair,
    left_rel: &ResolvedRelation<'_>,
    right_rel: &ResolvedRelation<'_>,
) -> Result<ResolvedJoinKeyPair, JoinTypeCheckError> {
    let (left_base, left_ev) = lookup_rel_field(left_rel, JoinSide::Left, &pair.left_field)?;
    let (right_base, right_ev) = lookup_rel_field(right_rel, JoinSide::Right, &pair.right_field)?;

    let left_sem_type =
        validate_join_key_physical_type(JoinSide::Left, &left_rel.base.name, left_base)?;
    let _right_sem_type =
        validate_join_key_physical_type(JoinSide::Right, &right_rel.base.name, right_base)?;

    if left_base.physical_type != right_base.physical_type {
        return Err(JoinTypeCheckError::JoinKeyPhysicalTypeMismatch {
            pair_index,
            left_field: pair.left_field.clone(),
            right_field: pair.right_field.clone(),
            left_physical_type: left_base.physical_type.clone(),
            right_physical_type: right_base.physical_type.clone(),
        });
    }

    check_key_pair_nominal_types(pair_index, pair, left_base, right_base)?;
    let identity_domain = check_key_pair_domains(
        pair_index,
        pair,
        &left_rel.base.name,
        left_ev,
        &right_rel.base.name,
        right_ev,
    )?;

    Ok(ResolvedJoinKeyPair {
        left_field: pair.left_field.clone(),
        right_field: pair.right_field.clone(),
        physical_type: left_base.physical_type.clone(),
        semantic_type: left_sem_type,
        quantity_kind: left_base.semantic_type.quantity_kind.clone(),
        unit: left_base.semantic_type.unit.clone(),
        currency: left_base.semantic_type.currency.clone(),
        temporal_role: left_base.semantic_type.temporal_role.map(map_temporal_role),
        identity_domain,
        left_nullable: left_ev.nullable,
        right_nullable: right_ev.nullable,
    })
}

fn lookup_rel_field<'a>(
    rel: &ResolvedRelation<'a>,
    side: JoinSide,
    field_id: &str,
) -> Result<(&'a FieldV2, &'a FieldEvidenceV1), JoinTypeCheckError> {
    let base_field =
        rel.base_fields
            .get(field_id)
            .copied()
            .ok_or_else(|| JoinTypeCheckError::UnknownField {
                side,
                relation: rel.base.name.clone(),
                field_id: field_id.to_owned(),
            })?;
    let ev_field =
        rel.evidence
            .fields
            .get(field_id)
            .ok_or_else(|| JoinTypeCheckError::UnknownField {
                side,
                relation: rel.base.name.clone(),
                field_id: field_id.to_owned(),
            })?;
    Ok((base_field, ev_field))
}

fn is_floating_physical_type(physical_type: &str) -> bool {
    let lower = physical_type.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "float"
            | "float32"
            | "float64"
            | "double"
            | "binary32"
            | "binary64"
            | "binary64finite"
            | "f32"
            | "f64"
    )
}

fn validate_join_key_physical_type(
    side: JoinSide,
    relation: &str,
    field: &FieldV2,
) -> Result<SemanticType, JoinTypeCheckError> {
    if is_floating_physical_type(&field.physical_type) {
        return Err(JoinTypeCheckError::FloatingJoinKey {
            side,
            relation: relation.to_owned(),
            field_id: field.id.clone(),
            physical_type: field.physical_type.clone(),
        });
    }
    match field.physical_type.as_str() {
        "String" => Ok(SemanticType::String),
        "Int64" | "Int32" | "Int128" | "ExactInt" => Ok(SemanticType::ExactInt),
        _ => Err(JoinTypeCheckError::UnsupportedJoinKeyType {
            side,
            relation: relation.to_owned(),
            field_id: field.id.clone(),
            physical_type: field.physical_type.clone(),
        }),
    }
}

fn expected_semantic_type_for_physical(physical_type: &str) -> Option<SemanticType> {
    if is_floating_physical_type(physical_type) {
        return Some(SemanticType::Binary64Finite);
    }
    match physical_type {
        "String" => Some(SemanticType::String),
        "Int64" | "Int32" | "Int128" | "ExactInt" => Some(SemanticType::ExactInt),
        "Rational" | "ExactRational" => Some(SemanticType::ExactRational),
        "Bool" | "Boolean" => Some(SemanticType::Bool),
        "Timestamp" | "Date" | "DateTime" => Some(SemanticType::Timestamp),
        _ => None,
    }
}

fn check_key_pair_nominal_types(
    pair_index: usize,
    pair: &JoinEqualityPair,
    left_field: &FieldV2,
    right_field: &FieldV2,
) -> Result<(), JoinTypeCheckError> {
    let left_sem = &left_field.semantic_type;
    let right_sem = &right_field.semantic_type;
    if left_sem.quantity_kind != right_sem.quantity_kind {
        return Err(JoinTypeCheckError::JoinKeyNominalTypeMismatch {
            pair_index,
            left_field: pair.left_field.clone(),
            right_field: pair.right_field.clone(),
            aspect: "quantityKind",
            left_value: left_sem.quantity_kind.clone(),
            right_value: right_sem.quantity_kind.clone(),
        });
    }
    if left_sem.unit != right_sem.unit {
        return Err(JoinTypeCheckError::JoinKeyNominalTypeMismatch {
            pair_index,
            left_field: pair.left_field.clone(),
            right_field: pair.right_field.clone(),
            aspect: "unit",
            left_value: left_sem.unit.clone(),
            right_value: right_sem.unit.clone(),
        });
    }
    if left_sem.currency != right_sem.currency {
        return Err(JoinTypeCheckError::JoinKeyNominalTypeMismatch {
            pair_index,
            left_field: pair.left_field.clone(),
            right_field: pair.right_field.clone(),
            aspect: "currency",
            left_value: format!("{:?}", left_sem.currency),
            right_value: format!("{:?}", right_sem.currency),
        });
    }
    if left_sem.temporal_role != right_sem.temporal_role {
        return Err(JoinTypeCheckError::JoinKeyNominalTypeMismatch {
            pair_index,
            left_field: pair.left_field.clone(),
            right_field: pair.right_field.clone(),
            aspect: "temporalRole",
            left_value: format!("{:?}", left_sem.temporal_role),
            right_value: format!("{:?}", right_sem.temporal_role),
        });
    }
    Ok(())
}

fn check_key_pair_domains(
    pair_index: usize,
    pair: &JoinEqualityPair,
    left_relation: &str,
    left_ev: &FieldEvidenceV1,
    right_relation: &str,
    right_ev: &FieldEvidenceV1,
) -> Result<String, JoinTypeCheckError> {
    let Some(left_domain) = left_ev.domain.as_deref() else {
        return Err(JoinTypeCheckError::NullIdentityDomain {
            side: JoinSide::Left,
            relation: left_relation.to_owned(),
            field_id: pair.left_field.clone(),
        });
    };
    let Some(right_domain) = right_ev.domain.as_deref() else {
        return Err(JoinTypeCheckError::NullIdentityDomain {
            side: JoinSide::Right,
            relation: right_relation.to_owned(),
            field_id: pair.right_field.clone(),
        });
    };
    if left_domain != right_domain {
        return Err(JoinTypeCheckError::IdentityDomainMismatch {
            pair_index,
            left_field: pair.left_field.clone(),
            right_field: pair.right_field.clone(),
            left_domain: left_domain.to_owned(),
            right_domain: right_domain.to_owned(),
        });
    }
    Ok(left_domain.to_owned())
}

fn check_local_operand_filters(
    operand: &JoinOperand,
    side: JoinSide,
    rel: &ResolvedRelation<'_>,
) -> Result<(), JoinTypeCheckError> {
    for predicate in operand.local_filters() {
        let pred_type = check_local_expr(predicate, side, rel)?;
        check_exact_non_null_semantic_type(
            &format!("join.{side}.localFilter"),
            SemanticType::Bool,
            pred_type.semantic_type,
        )?;
    }
    Ok(())
}

struct LocalExprType {
    semantic_type: SemanticType,
    meta: Option<FieldMeta>,
}

fn check_local_expr(
    expr: &Expr,
    side: JoinSide,
    rel: &ResolvedRelation<'_>,
) -> Result<LocalExprType, JoinTypeCheckError> {
    match expr {
        Expr::Field {
            field_id,
            semantic_type,
        } => {
            let (base_field, _) = lookup_rel_field(rel, side, field_id)?;
            check_field_semantic_type(
                &format!("join.{side}.filter.{field_id}"),
                &base_field.physical_type,
                *semantic_type,
            )?;
            Ok(LocalExprType {
                semantic_type: *semantic_type,
                meta: Some(field_meta_from_v2(base_field)),
            })
        }
        Expr::Literal { value } => Ok(LocalExprType {
            semantic_type: literal_semantic_type(value),
            meta: None,
        }),
        Expr::Compare { left, right, .. } => check_local_compare(left, right, side, rel),
        Expr::Boolean { args, .. } => {
            for arg in args {
                let arg_type = check_local_expr(arg, side, rel)?;
                check_exact_non_null_semantic_type(
                    &format!("join.{side}.filter.boolean"),
                    SemanticType::Bool,
                    arg_type.semantic_type,
                )?;
            }
            Ok(LocalExprType {
                semantic_type: SemanticType::Bool,
                meta: None,
            })
        }
        Expr::IsNull { input, .. } => {
            let _ = check_local_expr(input, side, rel)?;
            Ok(LocalExprType {
                semantic_type: SemanticType::Bool,
                meta: None,
            })
        }
        Expr::Like {
            input,
            case_insensitive,
            ..
        } => {
            if *case_insensitive {
                return Err(JoinTypeCheckError::LocaleFoldingNotSupported {
                    context: format!("join.{side}.localFilter"),
                });
            }
            let inner = check_local_expr(input, side, rel)?;
            check_exact_non_null_semantic_type(
                &format!("join.{side}.filter.like"),
                SemanticType::String,
                inner.semantic_type,
            )?;
            Ok(LocalExprType {
                semantic_type: SemanticType::Bool,
                meta: None,
            })
        }
        Expr::In { input, values, .. } => check_local_in(input, values, side, rel),
        Expr::AggregateRef { .. } => Err(JoinTypeCheckError::IrV2(
            IrV2Error::AggregateInLocalFilter { side },
        )),
    }
}

fn check_local_compare(
    left: &Expr,
    right: &Expr,
    side: JoinSide,
    rel: &ResolvedRelation<'_>,
) -> Result<LocalExprType, JoinTypeCheckError> {
    let l = check_local_expr(left, side, rel)?;
    let r = check_local_expr(right, side, rel)?;
    check_operand_types_comparable(
        &format!("join.{side}.filter.compare"),
        l.semantic_type,
        is_null_literal_v1(left),
        r.semantic_type,
        is_null_literal_v1(right),
    )?;
    if let (Some(lm), Some(rm)) = (&l.meta, &r.meta) {
        check_nominal_meta_compatible(lm, rm)?;
    }
    Ok(LocalExprType {
        semantic_type: SemanticType::Bool,
        meta: None,
    })
}

fn check_local_in(
    input: &Expr,
    values: &[Expr],
    side: JoinSide,
    rel: &ResolvedRelation<'_>,
) -> Result<LocalExprType, JoinTypeCheckError> {
    let base = check_local_expr(input, side, rel)?;
    let base_is_null = is_null_literal_v1(input);
    for v in values {
        let vm = check_local_expr(v, side, rel)?;
        check_operand_types_comparable(
            &format!("join.{side}.filter.in"),
            base.semantic_type,
            base_is_null,
            vm.semantic_type,
            is_null_literal_v1(v),
        )?;
        if let (Some(lm), Some(rm)) = (&base.meta, &vm.meta) {
            check_nominal_meta_compatible(lm, rm)?;
        }
    }
    Ok(LocalExprType {
        semantic_type: SemanticType::Bool,
        meta: None,
    })
}

#[derive(Debug, Clone)]
struct ColumnInfo {
    physical_type: String,
    meta: FieldMeta,
}

#[derive(Debug, Clone)]
struct AliasInfo {
    semantic_type: SemanticType,
    meta: Option<FieldMeta>,
    origin_sides: BTreeSet<JoinSide>,
    origin_field: Option<(JoinSide, String, String)>,
    grain_dim: Option<GrainDim>,
    aggregate_op: Option<AggregateOp>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum GrainDim {
    /// Original left-relation catalog field name (eligible to match `additive_across`).
    LeftCatalogField(String),
    /// Original right-relation catalog field name (can never spoof a left catalog
    /// dimension in `additive_across`).
    RightCatalogField(String),
    /// Derived group key with unique creation identity (can never spoof an original
    /// catalog dimension in `additive_across`, and can never be spoofed by a later
    /// group key that merely reuses the same output alias text).
    DerivedKey { id: u64, alias: String },
}

impl GrainDim {
    fn as_str(&self) -> &str {
        match self {
            Self::LeftCatalogField(name)
            | Self::RightCatalogField(name)
            | Self::DerivedKey { alias: name, .. } => name.as_str(),
        }
    }
}

#[derive(Debug, Clone)]
struct JoinEnv {
    join_kind: JoinKind,
    left_relation: String,
    right_relation: String,
    left_grain: Vec<GrainDim>,
    next_derived_key_id: u64,
    raw_join_in_scope: bool,
    left_fields: BTreeMap<String, ColumnInfo>,
    right_fields: BTreeMap<String, ColumnInfo>,
    aliases: BTreeMap<String, AliasInfo>,
}

#[derive(Debug, Clone)]
struct ExprV2Info {
    semantic_type: SemanticType,
    meta: Option<FieldMeta>,
    origin_sides: BTreeSet<JoinSide>,
    origin_field: Option<(JoinSide, String, String)>,
    grain_dim: Option<GrainDim>,
}

fn build_initial_join_env(
    join_kind: JoinKind,
    left_rel: &ResolvedRelation<'_>,
    right_rel: &ResolvedRelation<'_>,
) -> JoinEnv {
    let left_fields = left_rel
        .base
        .fields
        .iter()
        .map(|f| {
            (
                f.id.clone(),
                ColumnInfo {
                    physical_type: f.physical_type.clone(),
                    meta: field_meta_from_v2(f),
                },
            )
        })
        .collect();

    let right_fields = if join_kind == JoinKind::Anti {
        BTreeMap::new()
    } else {
        right_rel
            .base
            .fields
            .iter()
            .map(|f| {
                (
                    f.id.clone(),
                    ColumnInfo {
                        physical_type: f.physical_type.clone(),
                        meta: field_meta_from_v2(f),
                    },
                )
            })
            .collect()
    };

    JoinEnv {
        join_kind,
        left_relation: left_rel.base.name.clone(),
        right_relation: right_rel.base.name.clone(),
        left_grain: left_rel
            .base
            .grain
            .iter()
            .cloned()
            .map(GrainDim::LeftCatalogField)
            .collect(),
        next_derived_key_id: 0,
        raw_join_in_scope: true,
        left_fields,
        right_fields,
        aliases: BTreeMap::new(),
    }
}

fn check_post_join_node(
    node: &QueryNodeV2,
    initial_env: &JoinEnv,
    has_post_join_filter: &mut bool,
) -> Result<JoinEnv, JoinTypeCheckError> {
    match node {
        QueryNodeV2::Join(_) => Ok(initial_env.clone()),
        QueryNodeV2::Filter { input, predicate } => {
            let env = check_post_join_node(input, initial_env, has_post_join_filter)?;
            *has_post_join_filter = true;
            let pred = check_expr_v2(predicate, &env)?;
            check_exact_non_null_semantic_type(
                "post_join.filter",
                SemanticType::Bool,
                pred.semantic_type,
            )?;
            Ok(env)
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            let env = check_post_join_node(input, initial_env, has_post_join_filter)?;
            check_group_node_v2(&env, keys, measures)
        }
        QueryNodeV2::Project { input, fields } => {
            let env = check_post_join_node(input, initial_env, has_post_join_filter)?;
            check_project_node_v2(&env, fields)
        }
        QueryNodeV2::Sort { input, keys } => {
            let env = check_post_join_node(input, initial_env, has_post_join_filter)?;
            for key in keys {
                let _ = check_expr_v2(&key.expr, &env)?;
            }
            Ok(env)
        }
        QueryNodeV2::Limit { input, .. } => {
            check_post_join_node(input, initial_env, has_post_join_filter)
        }
    }
}

fn check_group_node_v2(
    env: &JoinEnv,
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
) -> Result<JoinEnv, JoinTypeCheckError> {
    let mut seen_aliases = BTreeSet::new();
    let mut grouped_dims = BTreeSet::new();
    let mut out_aliases = BTreeMap::new();
    let mut out_grain = Vec::new();
    let mut next_derived_key_id = env.next_derived_key_id;

    for key in keys {
        register_unique_alias(&key.alias, "group", &mut seen_aliases)?;
        let info = check_expr_v2(&key.expr, env)?;
        if info.semantic_type == SemanticType::Null {
            return Err(JoinTypeCheckError::NullSemanticTypeNotAllowed {
                context: format!("group.key.{}", key.alias),
            });
        }
        let grain_dim = if let Some(dim) = info.grain_dim {
            grouped_dims.insert(dim.clone());
            dim
        } else {
            let id = next_derived_key_id;
            next_derived_key_id = next_derived_key_id.saturating_add(1);
            GrainDim::DerivedKey {
                id,
                alias: key.alias.clone(),
            }
        };
        out_aliases.insert(
            key.alias.clone(),
            AliasInfo {
                semantic_type: info.semantic_type,
                meta: info.meta.map(|m| FieldMeta {
                    field_id: key.alias.clone(),
                    ..m
                }),
                origin_sides: info.origin_sides,
                origin_field: info.origin_field,
                grain_dim: Some(grain_dim.clone()),
                aggregate_op: None,
            },
        );
        if !out_grain.contains(&grain_dim) {
            out_grain.push(grain_dim);
        }
    }

    let collapsed_left_grain: Vec<GrainDim> = env
        .left_grain
        .iter()
        .filter(|dim| !grouped_dims.contains(*dim))
        .cloned()
        .collect();

    if !collapsed_left_grain.is_empty() {
        for alias_info in out_aliases.values_mut() {
            if let Some(meta) = &mut alias_info.meta {
                meta.law = MeasureLaw::NonAdditive;
                meta.additive_across.clear();
            }
        }
    }

    for measure in measures {
        register_unique_alias(&measure.alias, "group", &mut seen_aliases)?;
        let alias_info = check_measure_v2(measure, env, &collapsed_left_grain)?;
        out_aliases.insert(measure.alias.clone(), alias_info);
    }

    Ok(JoinEnv {
        join_kind: env.join_kind,
        left_relation: env.left_relation.clone(),
        right_relation: env.right_relation.clone(),
        left_grain: out_grain,
        next_derived_key_id,
        raw_join_in_scope: false,
        left_fields: BTreeMap::new(),
        right_fields: BTreeMap::new(),
        aliases: out_aliases,
    })
}

fn check_measure_v2(
    measure: &MeasureV2,
    env: &JoinEnv,
    collapsed_left_grain: &[GrainDim],
) -> Result<AliasInfo, JoinTypeCheckError> {
    let expr_info = match &measure.expr {
        Some(expr) => Some(check_expr_v2(expr, env)?),
        None => None,
    };

    // Refuse any right-side measure rollup under MANY_TO_ONE join fan-out
    // (direct `JoinField { side: Right, .. }` or indirect via `Project` alias).
    if let Some(info) = &expr_info
        && info.origin_sides.contains(&JoinSide::Right)
    {
        let (field_id, relation) = match &info.origin_field {
            Some((JoinSide::Right, rel, fld)) => (fld.clone(), rel.clone()),
            _ => (measure.alias.clone(), env.right_relation.clone()),
        };
        return Err(JoinTypeCheckError::RightSideMeasureRollupForbidden {
            alias: measure.alias.clone(),
            op: measure.op,
            field_id,
            relation,
        });
    }

    match measure.op {
        AggregateOp::Sum => check_sum_measure_v2(measure, expr_info, collapsed_left_grain),
        AggregateOp::Count => {
            check_exact_non_null_semantic_type(
                &format!("group.measure.{}", measure.alias),
                SemanticType::ExactInt,
                measure.semantic_type,
            )?;
            Ok(AliasInfo {
                semantic_type: measure.semantic_type,
                meta: None,
                origin_sides: expr_info.map(|i| i.origin_sides).unwrap_or_default(),
                origin_field: None,
                grain_dim: None,
                aggregate_op: Some(measure.op),
            })
        }
        _ => check_other_measure_v2(measure, expr_info),
    }
}

fn check_sum_measure_v2(
    measure: &MeasureV2,
    expr_info: Option<ExprV2Info>,
    collapsed_left_grain: &[GrainDim],
) -> Result<AliasInfo, JoinTypeCheckError> {
    let Some(info) = expr_info else {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::UnsupportedSumExpr {
                alias: measure.alias.clone(),
            },
        ));
    };
    if let Some(meta) = &info.meta
        && meta.law != MeasureLaw::Sum
    {
        check_exact_non_null_semantic_type(
            &format!("group.measure.{}", measure.alias),
            info.semantic_type,
            measure.semantic_type,
        )?;
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::NonAdditiveSum {
                field_id: meta.field_id.clone(),
                law: meta.law,
                collapsed: collapsed_left_grain
                    .iter()
                    .map(GrainDim::as_str)
                    .map(str::to_owned)
                    .collect(),
            },
        ));
    }
    let Some((JoinSide::Left, _, _)) = &info.origin_field else {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::UnsupportedSumExpr {
                alias: measure.alias.clone(),
            },
        ));
    };
    let Some(meta) = &info.meta else {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::UnsupportedSumExpr {
                alias: measure.alias.clone(),
            },
        ));
    };
    let context = format!("group.measure.{}", measure.alias);
    let expected_output = match info.semantic_type {
        SemanticType::ExactInt | SemanticType::ExactRational | SemanticType::Binary64Finite => {
            info.semantic_type
        }
        other => {
            return Err(JoinTypeCheckError::ImplicitCastNotAllowed {
                context,
                expected: SemanticType::ExactInt,
                found: other,
            });
        }
    };
    check_exact_non_null_semantic_type(&context, expected_output, measure.semantic_type)?;
    let disallowed: Vec<String> = collapsed_left_grain
        .iter()
        .filter_map(|dim| match dim {
            GrainDim::LeftCatalogField(name) if meta.additive_across.contains(name) => None,
            GrainDim::LeftCatalogField(_)
            | GrainDim::RightCatalogField(_)
            | GrainDim::DerivedKey { .. } => Some(dim.as_str().to_owned()),
        })
        .collect();
    if !disallowed.is_empty() {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::NonAdditiveSum {
                field_id: meta.field_id.clone(),
                law: meta.law,
                collapsed: disallowed,
            },
        ));
    }
    Ok(AliasInfo {
        semantic_type: measure.semantic_type,
        meta: Some(FieldMeta {
            field_id: measure.alias.clone(),
            ..meta.clone()
        }),
        origin_sides: info.origin_sides,
        origin_field: None,
        grain_dim: None,
        aggregate_op: Some(measure.op),
    })
}

fn check_other_measure_v2(
    measure: &MeasureV2,
    expr_info: Option<ExprV2Info>,
) -> Result<AliasInfo, JoinTypeCheckError> {
    let Some(info) = expr_info else {
        return Err(JoinTypeCheckError::MissingMeasureExpr {
            alias: measure.alias.clone(),
            op: measure.op,
        });
    };
    let context = format!("group.measure.{}", measure.alias);
    match measure.op {
        AggregateOp::Avg | AggregateOp::Median => {
            let expected_output = match info.semantic_type {
                SemanticType::ExactInt | SemanticType::ExactRational => SemanticType::ExactRational,
                SemanticType::Binary64Finite => SemanticType::Binary64Finite,
                other => {
                    return Err(JoinTypeCheckError::ImplicitCastNotAllowed {
                        context,
                        expected: SemanticType::ExactRational,
                        found: other,
                    });
                }
            };
            check_exact_non_null_semantic_type(&context, expected_output, measure.semantic_type)?;
        }
        _ => {
            check_exact_non_null_semantic_type(
                &context,
                info.semantic_type,
                measure.semantic_type,
            )?;
        }
    }
    Ok(AliasInfo {
        semantic_type: measure.semantic_type,
        meta: info.meta.map(|m| FieldMeta {
            field_id: measure.alias.clone(),
            law: MeasureLaw::NonAdditive,
            additive_across: BTreeSet::new(),
            ..m
        }),
        origin_sides: info.origin_sides,
        origin_field: None,
        grain_dim: None,
        aggregate_op: Some(measure.op),
    })
}

fn check_project_node_v2(
    env: &JoinEnv,
    fields: &[ProjectedFieldV2],
) -> Result<JoinEnv, JoinTypeCheckError> {
    let mut seen_aliases = BTreeSet::new();
    let mut out_aliases = BTreeMap::new();

    for field in fields {
        register_unique_alias(&field.alias, "project", &mut seen_aliases)?;
        let info = check_expr_v2(&field.expr, env)?;
        check_exact_non_null_semantic_type(
            &format!("project.field.{}", field.alias),
            info.semantic_type,
            field.semantic_type,
        )?;
        out_aliases.insert(
            field.alias.clone(),
            AliasInfo {
                semantic_type: field.semantic_type,
                meta: info.meta,
                origin_sides: info.origin_sides,
                origin_field: info.origin_field,
                grain_dim: info.grain_dim,
                aggregate_op: None,
            },
        );
    }

    Ok(JoinEnv {
        join_kind: env.join_kind,
        left_relation: env.left_relation.clone(),
        right_relation: env.right_relation.clone(),
        left_grain: env.left_grain.clone(),
        next_derived_key_id: env.next_derived_key_id,
        raw_join_in_scope: false,
        left_fields: BTreeMap::new(),
        right_fields: BTreeMap::new(),
        aliases: out_aliases,
    })
}

fn register_unique_alias(
    alias: &str,
    context: &'static str,
    seen_trimmed: &mut BTreeSet<String>,
) -> Result<(), JoinTypeCheckError> {
    let trimmed = alias.trim();
    if trimmed != alias || !seen_trimmed.insert(trimmed.to_owned()) {
        return Err(JoinTypeCheckError::AmbiguousAlias {
            context,
            alias: alias.to_owned(),
        });
    }
    Ok(())
}

fn check_expr_v2(expr: &ExprV2, env: &JoinEnv) -> Result<ExprV2Info, JoinTypeCheckError> {
    match expr {
        ExprV2::JoinField {
            side,
            field_id,
            semantic_type,
        } => resolve_join_field_expr(*side, field_id, *semantic_type, env),
        ExprV2::AliasRef {
            alias,
            semantic_type,
        } => resolve_alias_ref_expr(alias, *semantic_type, env),
        ExprV2::AggregateRef {
            alias,
            agg,
            semantic_type,
        } => resolve_aggregate_ref_expr(alias, *agg, *semantic_type, env),
        ExprV2::Literal { value } => Ok(ExprV2Info {
            semantic_type: literal_semantic_type(value),
            meta: None,
            origin_sides: BTreeSet::new(),
            origin_field: None,
            grain_dim: None,
        }),
        ExprV2::Compare { cmp, left, right } => check_compare_v2(*cmp, left, right, env),
        ExprV2::Boolean { args, .. } => {
            let mut sides = BTreeSet::new();
            for arg in args {
                let info = check_expr_v2(arg, env)?;
                check_exact_non_null_semantic_type(
                    "post_join.boolean",
                    SemanticType::Bool,
                    info.semantic_type,
                )?;
                sides.extend(info.origin_sides);
            }
            Ok(ExprV2Info {
                semantic_type: SemanticType::Bool,
                meta: None,
                origin_sides: sides,
                origin_field: None,
                grain_dim: None,
            })
        }
        ExprV2::IsNull { input, .. } => {
            let inner = check_expr_v2(input, env)?;
            Ok(ExprV2Info {
                semantic_type: SemanticType::Bool,
                meta: None,
                origin_sides: inner.origin_sides,
                origin_field: None,
                grain_dim: None,
            })
        }
        ExprV2::Like {
            input,
            case_insensitive,
            ..
        } => {
            if *case_insensitive {
                return Err(JoinTypeCheckError::LocaleFoldingNotSupported {
                    context: "post_join.like".to_owned(),
                });
            }
            let inner = check_expr_v2(input, env)?;
            check_exact_non_null_semantic_type(
                "post_join.like",
                SemanticType::String,
                inner.semantic_type,
            )?;
            Ok(ExprV2Info {
                semantic_type: SemanticType::Bool,
                meta: None,
                origin_sides: inner.origin_sides,
                origin_field: None,
                grain_dim: None,
            })
        }
        ExprV2::In { input, values, .. } => check_in_v2(input, values, env),
    }
}

fn check_compare_v2(
    cmp: CompareOp,
    left: &ExprV2,
    right: &ExprV2,
    env: &JoinEnv,
) -> Result<ExprV2Info, JoinTypeCheckError> {
    let l = check_expr_v2(left, env)?;
    let r = check_expr_v2(right, env)?;
    if spans_both_sides(&l.origin_sides, &r.origin_sides) {
        return match cmp {
            CompareOp::Lt | CompareOp::Lte | CompareOp::Gt | CompareOp::Gte => {
                Err(JoinTypeCheckError::RangeJoinNotSupported { cmp })
            }
            CompareOp::Eq | CompareOp::Ne => {
                Err(JoinTypeCheckError::ArbitraryJoinPredicateNotSupported { context: "compare" })
            }
        };
    }
    check_operand_types_comparable(
        "post_join.compare",
        l.semantic_type,
        is_null_literal_v2(left),
        r.semantic_type,
        is_null_literal_v2(right),
    )?;
    if let (Some(lm), Some(rm)) = (&l.meta, &r.meta) {
        check_nominal_meta_compatible(lm, rm)?;
    }
    let mut sides = l.origin_sides;
    sides.extend(r.origin_sides);
    Ok(ExprV2Info {
        semantic_type: SemanticType::Bool,
        meta: None,
        origin_sides: sides,
        origin_field: None,
        grain_dim: None,
    })
}

fn check_in_v2(
    input: &ExprV2,
    values: &[ExprV2],
    env: &JoinEnv,
) -> Result<ExprV2Info, JoinTypeCheckError> {
    let base = check_expr_v2(input, env)?;
    let base_is_null = is_null_literal_v2(input);
    let mut sides = base.origin_sides.clone();
    for v in values {
        let vm = check_expr_v2(v, env)?;
        if spans_both_sides(&base.origin_sides, &vm.origin_sides) {
            return Err(JoinTypeCheckError::ArbitraryJoinPredicateNotSupported { context: "in" });
        }
        check_operand_types_comparable(
            "post_join.in",
            base.semantic_type,
            base_is_null,
            vm.semantic_type,
            is_null_literal_v2(v),
        )?;
        if let (Some(lm), Some(rm)) = (&base.meta, &vm.meta) {
            check_nominal_meta_compatible(lm, rm)?;
        }
        sides.extend(vm.origin_sides);
    }
    Ok(ExprV2Info {
        semantic_type: SemanticType::Bool,
        meta: None,
        origin_sides: sides,
        origin_field: None,
        grain_dim: None,
    })
}

fn resolve_join_field_expr(
    side: JoinSide,
    field_id: &str,
    semantic_type: SemanticType,
    env: &JoinEnv,
) -> Result<ExprV2Info, JoinTypeCheckError> {
    if !env.raw_join_in_scope {
        return Err(JoinTypeCheckError::JoinFieldOutOfScope {
            side,
            field_id: field_id.to_owned(),
        });
    }
    if side == JoinSide::Right && env.join_kind == JoinKind::Anti {
        return Err(JoinTypeCheckError::RightFieldUnavailableInAntiJoin {
            field_id: field_id.to_owned(),
        });
    }
    let (relation, fields) = match side {
        JoinSide::Left => (&env.left_relation, &env.left_fields),
        JoinSide::Right => (&env.right_relation, &env.right_fields),
    };
    let col = fields
        .get(field_id)
        .ok_or_else(|| JoinTypeCheckError::UnknownField {
            side,
            relation: relation.clone(),
            field_id: field_id.to_owned(),
        })?;
    check_field_semantic_type(
        &format!("post_join.{side}.{field_id}"),
        &col.physical_type,
        semantic_type,
    )?;
    let grain_dim = match side {
        JoinSide::Left => GrainDim::LeftCatalogField(field_id.to_owned()),
        JoinSide::Right => GrainDim::RightCatalogField(field_id.to_owned()),
    };
    Ok(ExprV2Info {
        semantic_type,
        meta: Some(col.meta.clone()),
        origin_sides: BTreeSet::from([side]),
        origin_field: Some((side, relation.clone(), field_id.to_owned())),
        grain_dim: Some(grain_dim),
    })
}

fn resolve_alias_ref_expr(
    alias: &str,
    semantic_type: SemanticType,
    env: &JoinEnv,
) -> Result<ExprV2Info, JoinTypeCheckError> {
    let info = env
        .aliases
        .get(alias)
        .ok_or_else(|| JoinTypeCheckError::UnknownAlias {
            alias: alias.to_owned(),
        })?;
    check_exact_non_null_semantic_type(
        &format!("post_join.alias.{alias}"),
        info.semantic_type,
        semantic_type,
    )?;
    Ok(ExprV2Info {
        semantic_type,
        meta: info.meta.clone(),
        origin_sides: info.origin_sides.clone(),
        origin_field: info.origin_field.clone(),
        grain_dim: info.grain_dim.clone(),
    })
}

fn resolve_aggregate_ref_expr(
    alias: &str,
    agg: AggregateOp,
    semantic_type: SemanticType,
    env: &JoinEnv,
) -> Result<ExprV2Info, JoinTypeCheckError> {
    let info = env
        .aliases
        .get(alias)
        .ok_or_else(|| JoinTypeCheckError::UnknownAggregateAlias {
            alias: alias.to_owned(),
        })?;
    if info.aggregate_op != Some(agg) {
        return Err(JoinTypeCheckError::UnknownAggregateAlias {
            alias: alias.to_owned(),
        });
    }
    check_exact_non_null_semantic_type(
        &format!("post_join.aggregate.{alias}"),
        info.semantic_type,
        semantic_type,
    )?;
    Ok(ExprV2Info {
        semantic_type,
        meta: info.meta.clone(),
        origin_sides: info.origin_sides.clone(),
        origin_field: None,
        grain_dim: None,
    })
}

fn spans_both_sides(left: &BTreeSet<JoinSide>, right: &BTreeSet<JoinSide>) -> bool {
    let has_left = left.contains(&JoinSide::Left) || right.contains(&JoinSide::Left);
    let has_right = left.contains(&JoinSide::Right) || right.contains(&JoinSide::Right);
    has_left && has_right
}

const fn is_null_literal_v1(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Literal {
            value: LiteralValue::Null
        }
    )
}

const fn is_null_literal_v2(expr: &ExprV2) -> bool {
    matches!(
        expr,
        ExprV2::Literal {
            value: LiteralValue::Null
        }
    )
}

fn check_field_semantic_type(
    context: &str,
    physical_type: &str,
    found: SemanticType,
) -> Result<(), JoinTypeCheckError> {
    let Some(expected) = expected_semantic_type_for_physical(physical_type) else {
        return Err(JoinTypeCheckError::UnsupportedFieldPhysicalType {
            context: context.to_owned(),
            physical_type: physical_type.to_owned(),
        });
    };
    check_exact_non_null_semantic_type(context, expected, found)
}

fn check_exact_non_null_semantic_type(
    context: &str,
    expected: SemanticType,
    found: SemanticType,
) -> Result<(), JoinTypeCheckError> {
    if expected != found {
        return Err(JoinTypeCheckError::ImplicitCastNotAllowed {
            context: context.to_owned(),
            expected,
            found,
        });
    }
    if expected == SemanticType::Null {
        return Err(JoinTypeCheckError::NullSemanticTypeNotAllowed {
            context: context.to_owned(),
        });
    }
    Ok(())
}

fn check_operand_types_comparable(
    context: &str,
    left_type: SemanticType,
    left_is_null_literal: bool,
    right_type: SemanticType,
    right_is_null_literal: bool,
) -> Result<(), JoinTypeCheckError> {
    if left_is_null_literal || right_is_null_literal {
        return Ok(());
    }
    check_exact_non_null_semantic_type(context, left_type, right_type)
}

fn check_nominal_meta_compatible(
    left: &FieldMeta,
    right: &FieldMeta,
) -> Result<(), JoinTypeCheckError> {
    if left.temporal_role != right.temporal_role {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::TemporalRoleMismatch {
                left: left.temporal_role,
                right: right.temporal_role,
            },
        ));
    }
    if left.unit != right.unit {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::UnitMismatch {
                left: left.unit.clone(),
                right: right.unit.clone(),
            },
        ));
    }
    if left.currency != right.currency {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::CurrencyMismatch {
                left: left.currency.clone(),
                right: right.currency.clone(),
            },
        ));
    }
    if left.quantity_kind != right.quantity_kind {
        return Err(JoinTypeCheckError::TypeCheck(
            TypeCheckError::QuantityKindMismatch {
                left: left.quantity_kind.clone(),
                right: right.quantity_kind.clone(),
            },
        ));
    }
    Ok(())
}

fn literal_semantic_type(value: &LiteralValue) -> SemanticType {
    match value {
        LiteralValue::Null => SemanticType::Null,
        LiteralValue::Bool(_) => SemanticType::Bool,
        LiteralValue::String(_) => SemanticType::String,
        LiteralValue::ExactInt(_) => SemanticType::ExactInt,
        LiteralValue::ExactRational(_) => SemanticType::ExactRational,
        LiteralValue::Binary64Finite(_) => SemanticType::Binary64Finite,
    }
}

fn field_meta_from_v2(field: &FieldV2) -> FieldMeta {
    let sem = &field.semantic_type;
    FieldMeta {
        field_id: field.id.clone(),
        quantity_kind: sem.quantity_kind.clone(),
        unit: sem.unit.clone(),
        currency: sem.currency.clone(),
        temporal_role: sem.temporal_role.map(map_temporal_role),
        law: map_measure_law(sem.law),
        additive_across: sem.additive_across.iter().cloned().collect(),
    }
}

const fn map_measure_law(law: CatalogMeasureLaw) -> MeasureLaw {
    match law {
        CatalogMeasureLaw::Sum => MeasureLaw::Sum,
        CatalogMeasureLaw::NonAdditive => MeasureLaw::NonAdditive,
        CatalogMeasureLaw::Ratio => MeasureLaw::Ratio,
    }
}

const fn map_temporal_role(role: CatalogTemporalRole) -> TemporalRole {
    match role {
        CatalogTemporalRole::EventTime => TemporalRole::EventTime,
        CatalogTemporalRole::ObservationTime => TemporalRole::ObservationTime,
    }
}

fn build_pending_coverage_obligations(
    join: &JoinNode,
    left_rel: &RelationV2,
    right_rel: &RelationV2,
    resolved_keys: &[ResolvedJoinKeyPair],
) -> Vec<JoinPendingObligation> {
    let key_summary: Vec<String> = resolved_keys
        .iter()
        .map(|k| {
            format!(
                "{}.{}={}.{}",
                left_rel.name, k.left_field, right_rel.name, k.right_field
            )
        })
        .collect();
    let dir_str = match join.direction {
        JoinDirection::Forward => "forward",
        JoinDirection::Reverse => "reverse",
    };

    vec![
        JoinPendingObligation {
            id: format!(
                "join.coverage.left:{}:{}:{}",
                join.relationship, dir_str, left_rel.name
            ),
            kind: JoinObligationKind::LeftPopulationCoverage,
            relation: left_rel.name.clone(),
            status: ObligationStatus::RequiresEvidence,
            reason: format!(
                "complete left Silver population for {} must be discharged in coverage analysis before scanning",
                left_rel.name
            ),
        },
        JoinPendingObligation {
            id: format!(
                "join.coverage.match:{}:{}:{}",
                join.relationship, dir_str, right_rel.name
            ),
            kind: JoinObligationKind::AlignedMatchCoverage,
            relation: right_rel.name.clone(),
            status: ObligationStatus::RequiresEvidence,
            reason: format!(
                "aligned right-side match population for {} on [{}] must be discharged in coverage analysis before scanning",
                right_rel.name,
                key_summary.join(", ")
            ),
        },
    ]
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
