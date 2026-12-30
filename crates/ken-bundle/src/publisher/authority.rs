//! This module owns trusted policy issuer registration, independent publisher authority
//! evaluation, `Deny`-over-`Review` precedence, and the pre-staging authorization gate
//! (`RFC 12` §2 & §6, `ADR 0003`, `DC01`, `U01`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use super::policy::{
    CatalogPairBinding, FieldClassification, GrantEffect, IntervalStatus, RELEASE_SUBJECT_DOMAIN,
    ReleaseGrant, ReleaseMode, ReleasePolicy,
};

/// Uniform unprivileged public refusal code (`RFC 12` §6, `DC08`).
pub const RELEASE_BLOCKED_CODE: &str = "RELEASE_BLOCKED";

/// Status of query admission and source access prior to publisher authority checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryAccessState {
    /// Query admission and coverage were established for this cut.
    Established,
    /// Query coverage is incomplete or awaits additional evidence.
    RequiresEvidence,
    /// Query admission or source access was denied.
    Denied,
}

/// Status of the existing session-level export gate (`SqlTabSession::authorize_export`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionExportState {
    /// Existing session export check succeeded.
    Authorized,
    /// Existing session export check was refused or absent.
    Denied,
}

/// Whether overlapping audience composition domains were resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapResolution {
    /// Audience overlap was resolved with complete trust.
    Resolved,
    /// Audience overlap could not be established; requires `Review`.
    Unresolved,
}

/// Whether relevant prior release history is available for disclosure checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryAvailability {
    /// Prior release history is intact and readable.
    Available,
    /// Prior release history is missing or incomplete; requires `Review`.
    Missing,
}

/// Publisher authorization verdict (`RFC 12` §2, `ADR 0003`).
///
/// Only [`ReleaseVerdict::Allow`] permits private staging; both [`ReleaseVerdict::Review`]
/// and [`ReleaseVerdict::Deny`] block release. No operation mutates a failed verdict into
/// an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[must_use]
pub enum ReleaseVerdict {
    /// Request satisfied every policy binding, active allow grant, and classification rule.
    Allow,
    /// Request encountered uncertainty (e.g. unknown classification or missing history)
    /// without a known prohibition; blocks release pending review.
    Review,
    /// Request lacked authorization or hit an explicit prohibition; wins over `Review`.
    Deny,
}

impl ReleaseVerdict {
    /// Returns `true` only for [`ReleaseVerdict::Allow`].
    #[must_use]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns `true` for both [`ReleaseVerdict::Review`] and [`ReleaseVerdict::Deny`].
    #[must_use]
    pub const fn blocks_release(self) -> bool {
        !self.is_allow()
    }
}

/// Uniform external status returned to unprivileged callers (`RFC 12` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub enum PublicReleaseStatus {
    /// Policy authorization succeeded for private staging.
    Allowed,
    /// Policy authorization blocked the request without exposing protected details.
    Blocked {
        /// Stable public refusal code (`RELEASE_BLOCKED`).
        code: &'static str,
    },
}

/// Structured internal audit reason explaining why authorization denied or required review.
///
/// Detailed reasons belong exclusively to privileged publisher audit records (`RFC 12` §6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthReason {
    /// Required subject coordinate was empty or contained a forbidden character.
    InvalidRequestedSubject {
        /// Coordinate name that failed validation.
        field: String,
    },
    /// Requested `(policy_id, revision)` was not found in the trusted policy registry.
    PolicyNotFound {
        /// Policy identifier requested.
        policy_id: String,
        /// Revision number requested.
        revision: u64,
    },
    /// Policy issuer is not currently in the trusted issuer set.
    UntrustedIssuer {
        /// Untrusted or revoked issuer identifier.
        issuer: String,
    },
    /// Query admission or source read access was denied.
    QueryAccessDenied,
    /// Query coverage was not established.
    QueryNotEstablished,
    /// Existing session export check did not authorize export.
    SessionExportNotAuthorized,
    /// Policy effective interval has not begun at `evaluated_at_epoch_secs`.
    PolicyNotYetEffective,
    /// Policy effective interval has ended at `evaluated_at_epoch_secs`.
    PolicyExpired,
    /// Principal is not permitted by the policy.
    PrincipalNotPermitted {
        /// Rejected principal.
        principal: String,
    },
    /// Audience is not permitted by the policy.
    AudienceNotPermitted {
        /// Rejected audience.
        audience: String,
    },
    /// Purpose is not permitted by the policy.
    PurposeNotPermitted {
        /// Rejected purpose.
        purpose: String,
    },
    /// Destination is not permitted by the policy.
    DestinationNotPermitted {
        /// Rejected destination.
        destination: String,
    },
    /// Operation is not permitted by the policy.
    OperationNotPermitted {
        /// Rejected operation.
        operation: String,
    },
    /// Base catalog digest did not match the policy's bound base catalog digest.
    BaseCatalogDigestMismatch,
    /// Companion sidecar digest did not match the policy's bound sidecar digest.
    SidecarDigestMismatch,
    /// Provider namespace is not permitted by the policy.
    ProviderNamespaceNotPermitted {
        /// Rejected provider namespace.
        namespace: String,
    },
    /// Cut/relation scope is not permitted by the policy.
    ScopeNotPermitted {
        /// Rejected scope.
        scope: String,
    },
    /// Output shape is not permitted by the policy.
    OutputShapeNotPermitted {
        /// Rejected output shape.
        output_shape: String,
    },
    /// Template is not permitted by the policy.
    TemplateNotPermitted {
        /// Rejected template.
        template: String,
    },
    /// Requested transformation is not permitted by the policy.
    TransformationNotPermitted {
        /// Rejected transformation.
        transformation: String,
    },
    /// Requested field is not on the policy's positive export allowlist.
    FieldNotAuthorized {
        /// Rejected field identifier.
        field: String,
    },
    /// Requested relationship is not on the policy's positive export allowlist.
    RelationshipNotAuthorized {
        /// Rejected relationship identifier.
        relationship: String,
    },
    /// A policy-required distribution condition was not bound by the request.
    MissingDistributionCondition {
        /// Missing distribution condition.
        condition: String,
    },
    /// Restricted aggregate mode was requested without approved restricted aggregate rules.
    RestrictedAggregateNotApproved,
    /// Requested field is classified `Forbidden`.
    ForbiddenClassification {
        /// Forbidden field identifier.
        field: String,
    },
    /// A `Protected` field was requested under [`ReleaseMode::PublicMaterial`].
    ProtectedFieldInPublicMode {
        /// Protected field identifier.
        field: String,
    },
    /// An active explicit `Deny` grant matched the request subject.
    ExplicitGrantDeny {
        /// Matching deny grant identifier.
        grant_id: String,
    },
    /// Matching `Allow` grant exists but has expired at `evaluated_at_epoch_secs`.
    ExpiredGrant {
        /// Expired grant identifier.
        grant_id: String,
    },
    /// Matching `Allow` grant exists but is not yet effective at `evaluated_at_epoch_secs`.
    GrantNotYetEffective {
        /// Future grant identifier.
        grant_id: String,
    },
    /// No `Allow` grant matched the request subject coordinates.
    MissingExportGrant,
    /// Requested field has no known classification in the trusted policy (`Review`).
    UnknownClassification {
        /// Field lacking a known classification.
        field: String,
    },
    /// Audience overlap could not be resolved (`Review`).
    UnresolvedAudienceOverlap,
    /// Prior release history is missing or incomplete (`Review`).
    MissingHistory,
    /// A policy review trigger was active on this request (`Review`).
    ReviewTriggerMatched {
        /// Matched review trigger identifier.
        trigger: String,
    },
}

/// Complete subject coordinates submitted for independent publisher authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAuthRequest {
    /// Policy identifier to resolve from the trusted registry.
    pub policy_id: String,
    /// Exact policy revision to evaluate.
    pub policy_revision: u64,
    /// Requesting principal identifier.
    pub principal: String,
    /// Intended recipient audience identifier.
    pub audience: String,
    /// Declared publication purpose.
    pub purpose: String,
    /// Explicit delivery destination identifier.
    pub destination: String,
    /// Requested publication operation.
    pub operation: String,
    /// Bound base catalog and sidecar digests for the query/candidate.
    pub catalog_pair: CatalogPairBinding,
    /// Provider namespace supplying the underlying cut.
    pub provider_namespace: String,
    /// Cut or relation scope being exported.
    pub scope: String,
    /// Requested publication mode.
    pub mode: ReleaseMode,
    /// Fields present in the requested publication subject.
    pub requested_fields: BTreeSet<String>,
    /// Relationships present in the requested publication subject.
    pub requested_relationships: BTreeSet<String>,
    /// Transformations applied to produce the requested publication subject.
    pub requested_transformations: BTreeSet<String>,
    /// Target output shape identifier.
    pub output_shape: String,
    /// Target publication template identifier.
    pub template: String,
    /// Distribution conditions satisfied and bound by the request.
    pub distribution_conditions: BTreeSet<String>,
    /// Explicit injected evaluation timestamp in UTC epoch seconds.
    pub evaluated_at_epoch_secs: i64,
    /// Prior query admission and source access state.
    pub query_access: QueryAccessState,
    /// Existing session-level export authorization check result.
    pub session_export: SessionExportState,
    /// Audience overlap resolution state.
    pub overlap_resolution: OverlapResolution,
    /// Prior release history availability state.
    pub history_availability: HistoryAvailability,
    /// Active review triggers observed on the candidate.
    pub active_review_triggers: BTreeSet<String>,
}

/// Immutable private authorization decision emitted by [`ReleaseAuthorizer::authorize`].
///
/// No method permits mutating a `Deny` or `Review` decision into `Allow` (`RFC 12` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ReleaseAuthDecision {
    verdict: ReleaseVerdict,
    policy_id: String,
    policy_revision: u64,
    policy_digest: Option<String>,
    subject_digest: String,
    release_mode: ReleaseMode,
    audience: String,
    evaluated_at_epoch_secs: i64,
    matched_grant_ids: Vec<String>,
    deny_reasons: Vec<AuthReason>,
    review_reasons: Vec<AuthReason>,
}

impl ReleaseAuthDecision {
    /// Final authorization verdict (`Allow`, `Review`, or `Deny`).
    pub const fn verdict(&self) -> ReleaseVerdict {
        self.verdict
    }

    /// Uniform public status suitable for unprivileged callers (`RFC 12` §6).
    pub const fn public_status(&self) -> PublicReleaseStatus {
        match self.verdict {
            ReleaseVerdict::Allow => PublicReleaseStatus::Allowed,
            ReleaseVerdict::Review | ReleaseVerdict::Deny => PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
        }
    }

    /// Requested policy identifier.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Requested policy revision.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Canonical digest of the resolved trusted policy, if one was found.
    #[must_use]
    pub fn policy_digest(&self) -> Option<&str> {
        self.policy_digest.as_deref()
    }

    /// Canonical SHA-256 hex digest binding all request subject coordinates.
    #[must_use]
    pub fn subject_digest(&self) -> &str {
        &self.subject_digest
    }

    /// Release mode bound into this authorization decision.
    #[must_use]
    pub const fn release_mode(&self) -> ReleaseMode {
        self.release_mode
    }

    /// Recipient audience bound into this authorization decision.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Evaluation timestamp in UTC epoch seconds.
    #[must_use]
    pub const fn evaluated_at_epoch_secs(&self) -> i64 {
        self.evaluated_at_epoch_secs
    }

    /// Sorted active `Allow` grant identifiers matched during evaluation.
    #[must_use]
    pub fn matched_grant_ids(&self) -> &[String] {
        &self.matched_grant_ids
    }

    /// Sorted internal denial reasons (privileged audit record only).
    #[must_use]
    pub fn deny_reasons(&self) -> &[AuthReason] {
        &self.deny_reasons
    }

    /// Sorted internal review reasons (privileged audit record only).
    #[must_use]
    pub fn review_reasons(&self) -> &[AuthReason] {
        &self.review_reasons
    }
}

/// Errors returned by [`TrustedPolicyRegistry`] registration operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyRegistryError {
    /// Policy issuer is not in the configured trusted issuer set.
    #[error("policy issuer {issuer:?} is not trusted")]
    UntrustedIssuer {
        /// Rejected issuer identifier.
        issuer: String,
    },
    /// A different policy digest was already registered for `(policy_id, revision)`.
    #[error(
        "conflicting policy digest for ({policy_id:?}, rev {revision}): existing {existing_digest}, attempted {attempted_digest}"
    )]
    ConflictingPolicyRevision {
        /// Policy identifier.
        policy_id: String,
        /// Revision number.
        revision: u64,
        /// Already-registered canonical policy digest.
        existing_digest: String,
        /// Conflicting policy digest.
        attempted_digest: String,
    },
}

/// Trusted policy-owner registry mapping `(policy_id, revision)` to validated
/// [`ReleasePolicy`] records from explicitly configured trusted issuers (`RFC 12` §2).
#[derive(Debug, Clone, Default)]
pub struct TrustedPolicyRegistry {
    trusted_issuers: BTreeSet<String>,
    policies: BTreeMap<(String, u64), ReleasePolicy>,
}

impl TrustedPolicyRegistry {
    /// Creates a registry trusting the provided policy issuer identifiers.
    #[must_use]
    pub fn new<I, S>(trusted_issuers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let trusted_issuers = trusted_issuers
            .into_iter()
            .map(Into::into)
            .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
            .collect();
        Self {
            trusted_issuers,
            policies: BTreeMap::new(),
        }
    }

    /// Returns `true` iff `issuer` is currently trusted by this registry.
    #[must_use]
    pub fn is_trusted_issuer(&self, issuer: &str) -> bool {
        self.trusted_issuers.contains(issuer)
    }

    /// Returns all currently trusted policy issuer identifiers in canonical order.
    #[must_use]
    pub const fn trusted_issuers(&self) -> &BTreeSet<String> {
        &self.trusted_issuers
    }

    /// Returns all registered policies keyed canonically by `(policy_id, revision)`.
    #[must_use]
    pub const fn policies(&self) -> &BTreeMap<(String, u64), ReleasePolicy> {
        &self.policies
    }

    /// Adds a trusted policy issuer identifier if non-empty and free of NUL bytes.
    pub fn add_trusted_issuer(&mut self, issuer: impl Into<String>) -> bool {
        let issuer = issuer.into();
        if issuer.trim().is_empty() || issuer.contains('\0') {
            return false;
        }
        self.trusted_issuers.insert(issuer)
    }

    /// Revokes trust in `issuer`; previously registered policies from `issuer`
    /// will evaluate to `Deny(UntrustedIssuer)`.
    pub fn revoke_issuer(&mut self, issuer: &str) -> bool {
        self.trusted_issuers.remove(issuer)
    }

    /// Registers or explicitly replaces a validated [`ReleasePolicy`] from a trusted
    /// issuer for `(policy_id, revision)` (used by the transactional store when a
    /// policy owner updates or revokes grants on an existing revision).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyRegistryError::UntrustedIssuer`] if the policy's issuer is not trusted.
    pub fn upsert_policy(&mut self, policy: ReleasePolicy) -> Result<(), PolicyRegistryError> {
        if !self.is_trusted_issuer(policy.issuer()) {
            return Err(PolicyRegistryError::UntrustedIssuer {
                issuer: policy.issuer().to_owned(),
            });
        }
        let key = (policy.policy_id().to_owned(), policy.revision());
        self.policies.insert(key, policy);
        Ok(())
    }

    /// Registers a validated [`ReleasePolicy`] if its issuer is trusted.
    ///
    /// Re-registering the exact same `(policy_id, revision, policy_digest)` is idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyRegistryError::UntrustedIssuer`] if the policy's issuer is not trusted,
    /// or [`PolicyRegistryError::ConflictingPolicyRevision`] if a different policy already
    /// occupies `(policy_id, revision)`.
    pub fn register_policy(&mut self, policy: ReleasePolicy) -> Result<(), PolicyRegistryError> {
        if !self.is_trusted_issuer(policy.issuer()) {
            return Err(PolicyRegistryError::UntrustedIssuer {
                issuer: policy.issuer().to_owned(),
            });
        }
        let key = (policy.policy_id().to_owned(), policy.revision());
        if let Some(existing) = self.policies.get(&key) {
            if existing.policy_digest() == policy.policy_digest() {
                return Ok(());
            }
            return Err(PolicyRegistryError::ConflictingPolicyRevision {
                policy_id: key.0,
                revision: key.1,
                existing_digest: existing.policy_digest().to_owned(),
                attempted_digest: policy.policy_digest().to_owned(),
            });
        }
        self.policies.insert(key, policy);
        Ok(())
    }

    /// Resolves a registered policy by `(policy_id, revision)`.
    #[must_use]
    pub fn resolve(&self, policy_id: &str, revision: u64) -> Option<&ReleasePolicy> {
        self.policies.get(&(policy_id.to_owned(), revision))
    }
}

/// Independent publisher authorization evaluator backed by a [`TrustedPolicyRegistry`].
#[derive(Debug, Clone)]
pub struct ReleaseAuthorizer {
    registry: TrustedPolicyRegistry,
}

impl ReleaseAuthorizer {
    /// Creates an authorizer over `registry`.
    #[must_use]
    pub const fn new(registry: TrustedPolicyRegistry) -> Self {
        Self { registry }
    }

    /// Borrows the underlying trusted policy registry.
    #[must_use]
    pub const fn registry(&self) -> &TrustedPolicyRegistry {
        &self.registry
    }

    /// Evaluates publisher release authority for `req` independently of query access.
    ///
    /// Evaluates all prohibition and uncertainty checks without short-circuiting so
    /// explicit denials and expired/missing grants always take precedence over `Review`.
    pub fn authorize(&self, req: &ReleaseAuthRequest) -> ReleaseAuthDecision {
        let mut deny_reasons = BTreeSet::new();
        let mut review_reasons = BTreeSet::new();
        let mut matched_grant_ids = BTreeSet::new();

        validate_request_coordinates(req, &mut deny_reasons);
        check_prerequisites(req, &mut deny_reasons);
        check_context_uncertainties(req, &mut review_reasons);

        let subject_digest = compute_subject_digest(req).unwrap_or_else(|| {
            deny_reasons.insert(AuthReason::InvalidRequestedSubject {
                field: "subjectDigest".to_owned(),
            });
            String::new()
        });

        let policy_digest =
            if let Some(policy) = self.registry.resolve(&req.policy_id, req.policy_revision) {
                if !self.registry.is_trusted_issuer(policy.issuer()) {
                    deny_reasons.insert(AuthReason::UntrustedIssuer {
                        issuer: policy.issuer().to_owned(),
                    });
                }
                evaluate_against_policy(
                    policy,
                    req,
                    &mut deny_reasons,
                    &mut review_reasons,
                    &mut matched_grant_ids,
                );
                Some(policy.policy_digest().to_owned())
            } else {
                deny_reasons.insert(AuthReason::PolicyNotFound {
                    policy_id: req.policy_id.clone(),
                    revision: req.policy_revision,
                });
                None
            };

        let verdict = if !deny_reasons.is_empty() {
            ReleaseVerdict::Deny
        } else if !review_reasons.is_empty() {
            ReleaseVerdict::Review
        } else {
            ReleaseVerdict::Allow
        };

        ReleaseAuthDecision {
            verdict,
            policy_id: req.policy_id.clone(),
            policy_revision: req.policy_revision,
            policy_digest,
            subject_digest,
            release_mode: req.mode,
            audience: req.audience.clone(),
            evaluated_at_epoch_secs: req.evaluated_at_epoch_secs,
            matched_grant_ids: matched_grant_ids.into_iter().collect(),
            deny_reasons: deny_reasons.into_iter().collect(),
            review_reasons: review_reasons.into_iter().collect(),
        }
    }
}

/// Result of enforcing publisher authorization prior to private staging (`DC01`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum PreStagingOutcome<T> {
    /// Authorization returned [`ReleaseVerdict::Allow`] and private staging completed.
    Staged {
        /// Immutable authorization decision that admitted staging.
        decision: ReleaseAuthDecision,
        /// Private staged artifact handle returned by the staging callback.
        staged: T,
    },
    /// Authorization returned [`ReleaseVerdict::Deny`] or [`ReleaseVerdict::Review`];
    /// the staging callback was never invoked and zero bytes were staged.
    Blocked {
        /// Immutable blocking authorization decision.
        decision: ReleaseAuthDecision,
    },
}

/// Enforces independent publisher authorization **before** invoking `stage_fn` (`DC01`).
///
/// Guarantees that `stage_fn` is never called unless `authorizer.authorize(req)` yields
/// [`ReleaseVerdict::Allow`]. Delivery remains out of scope and requires a separate
/// committed delivery step.
///
/// # Errors
///
/// Propagates any error returned by `stage_fn` when authorization succeeded.
pub fn authorize_before_staging<F, T, E>(
    authorizer: &ReleaseAuthorizer,
    req: &ReleaseAuthRequest,
    stage_fn: F,
) -> Result<PreStagingOutcome<T>, E>
where
    F: FnOnce(&ReleaseAuthDecision) -> Result<T, E>,
{
    let decision = authorizer.authorize(req);
    if !decision.verdict().is_allow() {
        return Ok(PreStagingOutcome::Blocked { decision });
    }
    let staged = stage_fn(&decision)?;
    Ok(PreStagingOutcome::Staged { decision, staged })
}

fn validate_request_coordinates(req: &ReleaseAuthRequest, deny_reasons: &mut BTreeSet<AuthReason>) {
    let required = [
        ("policyId", req.policy_id.as_str()),
        ("principal", req.principal.as_str()),
        ("audience", req.audience.as_str()),
        ("purpose", req.purpose.as_str()),
        ("destination", req.destination.as_str()),
        ("operation", req.operation.as_str()),
        ("providerNamespace", req.provider_namespace.as_str()),
        ("scope", req.scope.as_str()),
        ("outputShape", req.output_shape.as_str()),
        ("template", req.template.as_str()),
    ];
    for (field, val) in required {
        if val.trim().is_empty() || val.contains('\0') {
            deny_reasons.insert(AuthReason::InvalidRequestedSubject {
                field: field.to_owned(),
            });
        }
    }
    if req.policy_revision == 0 {
        deny_reasons.insert(AuthReason::InvalidRequestedSubject {
            field: "policyRevision".to_owned(),
        });
    }
}

fn check_prerequisites(req: &ReleaseAuthRequest, deny_reasons: &mut BTreeSet<AuthReason>) {
    match req.query_access {
        QueryAccessState::Established => {}
        QueryAccessState::RequiresEvidence => {
            deny_reasons.insert(AuthReason::QueryNotEstablished);
        }
        QueryAccessState::Denied => {
            deny_reasons.insert(AuthReason::QueryAccessDenied);
        }
    }
    if req.session_export != SessionExportState::Authorized {
        deny_reasons.insert(AuthReason::SessionExportNotAuthorized);
    }
}

fn check_context_uncertainties(
    req: &ReleaseAuthRequest,
    review_reasons: &mut BTreeSet<AuthReason>,
) {
    if req.overlap_resolution == OverlapResolution::Unresolved {
        review_reasons.insert(AuthReason::UnresolvedAudienceOverlap);
    }
    if req.history_availability == HistoryAvailability::Missing {
        review_reasons.insert(AuthReason::MissingHistory);
    }
}

fn evaluate_against_policy(
    policy: &ReleasePolicy,
    req: &ReleaseAuthRequest,
    deny_reasons: &mut BTreeSet<AuthReason>,
    review_reasons: &mut BTreeSet<AuthReason>,
    matched_grant_ids: &mut BTreeSet<String>,
) {
    check_policy_interval(policy, req.evaluated_at_epoch_secs, deny_reasons);
    check_policy_bindings(policy, req, deny_reasons);
    check_policy_allowlists_and_mode(policy, req, deny_reasons);
    check_classifications(policy, req, deny_reasons, review_reasons);
    check_review_triggers(policy, req, review_reasons);
    evaluate_grants(policy.grants(), req, deny_reasons, matched_grant_ids);
}

fn check_policy_interval(
    policy: &ReleasePolicy,
    evaluated_at: i64,
    deny_reasons: &mut BTreeSet<AuthReason>,
) {
    match policy.effective_interval().status_at(evaluated_at) {
        IntervalStatus::Active => {}
        IntervalStatus::NotYetEffective => {
            deny_reasons.insert(AuthReason::PolicyNotYetEffective);
        }
        IntervalStatus::Expired => {
            deny_reasons.insert(AuthReason::PolicyExpired);
        }
    }
}

fn check_policy_bindings(
    policy: &ReleasePolicy,
    req: &ReleaseAuthRequest,
    deny_reasons: &mut BTreeSet<AuthReason>,
) {
    let spec = policy.spec();
    if !spec.permitted_principals.contains(&req.principal) {
        deny_reasons.insert(AuthReason::PrincipalNotPermitted {
            principal: req.principal.clone(),
        });
    }
    if !spec.permitted_audiences.contains(&req.audience) {
        deny_reasons.insert(AuthReason::AudienceNotPermitted {
            audience: req.audience.clone(),
        });
    }
    if !spec.permitted_purposes.contains(&req.purpose) {
        deny_reasons.insert(AuthReason::PurposeNotPermitted {
            purpose: req.purpose.clone(),
        });
    }
    if !spec.permitted_destinations.contains(&req.destination) {
        deny_reasons.insert(AuthReason::DestinationNotPermitted {
            destination: req.destination.clone(),
        });
    }
    if !spec.permitted_operations.contains(&req.operation) {
        deny_reasons.insert(AuthReason::OperationNotPermitted {
            operation: req.operation.clone(),
        });
    }
    if spec.catalog_pair.base_catalog_digest() != req.catalog_pair.base_catalog_digest() {
        deny_reasons.insert(AuthReason::BaseCatalogDigestMismatch);
    }
    if spec.catalog_pair.sidecar_digest() != req.catalog_pair.sidecar_digest() {
        deny_reasons.insert(AuthReason::SidecarDigestMismatch);
    }
    if !spec.provider_namespaces.contains(&req.provider_namespace) {
        deny_reasons.insert(AuthReason::ProviderNamespaceNotPermitted {
            namespace: req.provider_namespace.clone(),
        });
    }
    if !spec.permitted_cut_scopes.contains(&req.scope) {
        deny_reasons.insert(AuthReason::ScopeNotPermitted {
            scope: req.scope.clone(),
        });
    }
    if !spec.permitted_output_shapes.contains(&req.output_shape) {
        deny_reasons.insert(AuthReason::OutputShapeNotPermitted {
            output_shape: req.output_shape.clone(),
        });
    }
    if !spec.permitted_templates.contains(&req.template) {
        deny_reasons.insert(AuthReason::TemplateNotPermitted {
            template: req.template.clone(),
        });
    }
}

fn check_policy_allowlists_and_mode(
    policy: &ReleasePolicy,
    req: &ReleaseAuthRequest,
    deny_reasons: &mut BTreeSet<AuthReason>,
) {
    let spec = policy.spec();
    for field in &req.requested_fields {
        if !spec.exportable_fields.contains(field) {
            deny_reasons.insert(AuthReason::FieldNotAuthorized {
                field: field.clone(),
            });
        }
    }
    for rel in &req.requested_relationships {
        if !spec.exportable_relationships.contains(rel) {
            deny_reasons.insert(AuthReason::RelationshipNotAuthorized {
                relationship: rel.clone(),
            });
        }
    }
    for transform in &req.requested_transformations {
        if !spec.permitted_transformations.contains(transform) {
            deny_reasons.insert(AuthReason::TransformationNotPermitted {
                transformation: transform.clone(),
            });
        }
    }
    for cond in &spec.distribution_conditions {
        if !req.distribution_conditions.contains(cond) {
            deny_reasons.insert(AuthReason::MissingDistributionCondition {
                condition: cond.clone(),
            });
        }
    }
    if req.mode == ReleaseMode::RestrictedAggregate
        && (spec.restricted_aggregate.is_none() || spec.unit_of_protection.is_none())
    {
        deny_reasons.insert(AuthReason::RestrictedAggregateNotApproved);
    }
}

fn check_classifications(
    policy: &ReleasePolicy,
    req: &ReleaseAuthRequest,
    deny_reasons: &mut BTreeSet<AuthReason>,
    review_reasons: &mut BTreeSet<AuthReason>,
) {
    let classifications = policy.field_classifications();
    for field in &req.requested_fields {
        match classifications.get(field).copied() {
            Some(FieldClassification::Public) => {}
            Some(FieldClassification::Protected) => {
                if req.mode == ReleaseMode::PublicMaterial {
                    deny_reasons.insert(AuthReason::ProtectedFieldInPublicMode {
                        field: field.clone(),
                    });
                }
            }
            Some(FieldClassification::Forbidden) => {
                deny_reasons.insert(AuthReason::ForbiddenClassification {
                    field: field.clone(),
                });
            }
            Some(FieldClassification::Unknown) | None => {
                review_reasons.insert(AuthReason::UnknownClassification {
                    field: field.clone(),
                });
            }
        }
    }
}

fn check_review_triggers(
    policy: &ReleasePolicy,
    req: &ReleaseAuthRequest,
    review_reasons: &mut BTreeSet<AuthReason>,
) {
    for trigger in &req.active_review_triggers {
        if policy.spec().review_triggers.contains(trigger) {
            review_reasons.insert(AuthReason::ReviewTriggerMatched {
                trigger: trigger.clone(),
            });
        }
    }
}

fn evaluate_grants(
    grants: &[ReleaseGrant],
    req: &ReleaseAuthRequest,
    deny_reasons: &mut BTreeSet<AuthReason>,
    matched_grant_ids: &mut BTreeSet<String>,
) {
    let mut expired_allows = Vec::new();
    let mut future_allows = Vec::new();

    for grant in grants {
        match grant.effect {
            GrantEffect::Deny => {
                if deny_grant_matches(grant, req)
                    && grant
                        .effective_interval
                        .contains(req.evaluated_at_epoch_secs)
                {
                    deny_reasons.insert(AuthReason::ExplicitGrantDeny {
                        grant_id: grant.grant_id.clone(),
                    });
                }
            }
            GrantEffect::Allow => {
                if !allow_grant_matches(grant, req) {
                    continue;
                }
                match grant
                    .effective_interval
                    .status_at(req.evaluated_at_epoch_secs)
                {
                    IntervalStatus::Active => {
                        matched_grant_ids.insert(grant.grant_id.clone());
                    }
                    IntervalStatus::Expired => {
                        expired_allows.push(grant.grant_id.clone());
                    }
                    IntervalStatus::NotYetEffective => {
                        future_allows.push(grant.grant_id.clone());
                    }
                }
            }
        }
    }

    if matched_grant_ids.is_empty() {
        for grant_id in &expired_allows {
            deny_reasons.insert(AuthReason::ExpiredGrant {
                grant_id: grant_id.clone(),
            });
        }
        for grant_id in &future_allows {
            deny_reasons.insert(AuthReason::GrantNotYetEffective {
                grant_id: grant_id.clone(),
            });
        }
        if expired_allows.is_empty() && future_allows.is_empty() {
            deny_reasons.insert(AuthReason::MissingExportGrant);
        }
    }
}

fn grant_matches_core_subject(grant: &ReleaseGrant, req: &ReleaseAuthRequest) -> bool {
    grant.mode == req.mode
        && grant.principals.contains(&req.principal)
        && grant.audience == req.audience
        && grant.purpose == req.purpose
        && grant.destination == req.destination
        && grant.operations.contains(&req.operation)
        && grant.catalog_pair == req.catalog_pair
        && grant.scopes.contains(&req.scope)
}

fn allow_grant_matches(grant: &ReleaseGrant, req: &ReleaseAuthRequest) -> bool {
    grant_matches_core_subject(grant, req)
        && req.requested_fields.is_subset(&grant.allowed_fields)
        && req
            .requested_relationships
            .is_subset(&grant.allowed_relationships)
        && grant.allowed_output_shapes.contains(&req.output_shape)
        && grant.allowed_templates.contains(&req.template)
        && grant
            .distribution_conditions
            .is_subset(&req.distribution_conditions)
}

fn deny_grant_matches(grant: &ReleaseGrant, req: &ReleaseAuthRequest) -> bool {
    if !grant_matches_core_subject(grant, req) {
        return false;
    }
    let has_scope_filter = !grant.allowed_fields.is_empty()
        || !grant.allowed_relationships.is_empty()
        || !grant.allowed_output_shapes.is_empty()
        || !grant.allowed_templates.is_empty();
    if !has_scope_filter {
        return true;
    }
    !grant.allowed_fields.is_disjoint(&req.requested_fields)
        || !grant
            .allowed_relationships
            .is_disjoint(&req.requested_relationships)
        || grant.allowed_output_shapes.contains(&req.output_shape)
        || grant.allowed_templates.contains(&req.template)
}

fn compute_subject_digest(req: &ReleaseAuthRequest) -> Option<String> {
    let payload = json!({
        "audience": req.audience,
        "catalogPair": req.catalog_pair,
        "destination": req.destination,
        "distributionConditions": req.distribution_conditions,
        "mode": req.mode,
        "operation": req.operation,
        "outputShape": req.output_shape,
        "policyId": req.policy_id,
        "policyRevision": req.policy_revision,
        "principal": req.principal,
        "providerNamespace": req.provider_namespace,
        "purpose": req.purpose,
        "requestedFields": req.requested_fields,
        "requestedRelationships": req.requested_relationships,
        "requestedTransformations": req.requested_transformations,
        "scope": req.scope,
        "template": req.template,
    });
    domain_digest_hex(RELEASE_SUBJECT_DOMAIN, &payload).ok()
}
