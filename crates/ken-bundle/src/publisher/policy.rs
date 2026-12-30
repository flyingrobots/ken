//! This module owns the `ken.release-policy/v1` schema, strict decoding, invariant
//! validation, typed grants, effective intervals, and canonical policy digesting
//! (`RFC 12` §2, `DC01`, `U01`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, MAX_SAFE_INT, MIN_SAFE_INT, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

/// Wire version tag for publisher release policy documents (`RFC 12` §2).
pub const RELEASE_POLICY_VERSION: &str = "ken.release-policy/v1";

/// Domain separator for canonical release policy digests.
pub const RELEASE_POLICY_DOMAIN: &str = "ken.release-policy/v1";

/// Domain separator for canonical release authorization subject digests.
pub const RELEASE_SUBJECT_DOMAIN: &str = "ken.release-subject/v1";

/// Status of an [`EffectiveInterval`] at a specific evaluation timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub enum IntervalStatus {
    /// Timestamp precedes `not_before_epoch_secs`.
    NotYetEffective,
    /// Timestamp falls inside `[not_before_epoch_secs, not_after_epoch_secs)`.
    Active,
    /// Timestamp is at or after `not_after_epoch_secs`.
    Expired,
}

/// Validated half-open UTC epoch-second validity interval `[not_before, not_after)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "RawEffectiveInterval")]
pub struct EffectiveInterval {
    /// Inclusive lower bound in UTC epoch seconds.
    not_before_epoch_secs: i64,
    /// Exclusive upper bound in UTC epoch seconds.
    not_after_epoch_secs: i64,
}

impl EffectiveInterval {
    /// Constructs a validated half-open interval `[not_before_epoch_secs, not_after_epoch_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidEffectiveInterval`] if `not_before_epoch_secs >= not_after_epoch_secs`
    /// or either bound falls outside the canonical IEEE-754 safe integer range.
    pub fn new(not_before_epoch_secs: i64, not_after_epoch_secs: i64) -> Result<Self, PolicyError> {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&not_before_epoch_secs)
            || !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&not_after_epoch_secs)
            || not_before_epoch_secs >= not_after_epoch_secs
        {
            return Err(PolicyError::InvalidEffectiveInterval {
                not_before_epoch_secs,
                not_after_epoch_secs,
            });
        }
        Ok(Self {
            not_before_epoch_secs,
            not_after_epoch_secs,
        })
    }

    /// Inclusive lower bound in UTC epoch seconds.
    #[must_use]
    pub const fn not_before_epoch_secs(&self) -> i64 {
        self.not_before_epoch_secs
    }

    /// Exclusive upper bound in UTC epoch seconds.
    #[must_use]
    pub const fn not_after_epoch_secs(&self) -> i64 {
        self.not_after_epoch_secs
    }

    /// Evaluates whether `epoch_secs` is before, inside, or at/after this interval.
    pub const fn status_at(&self, epoch_secs: i64) -> IntervalStatus {
        if epoch_secs < self.not_before_epoch_secs {
            IntervalStatus::NotYetEffective
        } else if epoch_secs >= self.not_after_epoch_secs {
            IntervalStatus::Expired
        } else {
            IntervalStatus::Active
        }
    }

    /// Returns `true` iff `epoch_secs` lies inside `[not_before, not_after)`.
    #[must_use]
    pub const fn contains(&self, epoch_secs: i64) -> bool {
        matches!(self.status_at(epoch_secs), IntervalStatus::Active)
    }
}

/// Binding to a specific base `wesley-data-catalog/v2` digest and its companion sidecar digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "RawCatalogPairBinding")]
pub struct CatalogPairBinding {
    /// Canonical SHA-256 hex digest of the base catalog.
    base_catalog_digest: String,
    /// Canonical SHA-256 hex digest of the companion evidence/disclosure sidecar.
    sidecar_digest: String,
}

impl CatalogPairBinding {
    /// Constructs a validated catalog pair binding.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidField`] if either digest is empty or contains NUL.
    pub fn new(
        base_catalog_digest: impl Into<String>,
        sidecar_digest: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let base_catalog_digest = base_catalog_digest.into();
        let sidecar_digest = sidecar_digest.into();
        validate_identifier("catalogPair.baseCatalogDigest", &base_catalog_digest)?;
        validate_identifier("catalogPair.sidecarDigest", &sidecar_digest)?;
        Ok(Self {
            base_catalog_digest,
            sidecar_digest,
        })
    }

    /// Canonical digest of the base catalog.
    #[must_use]
    pub fn base_catalog_digest(&self) -> &str {
        &self.base_catalog_digest
    }

    /// Canonical digest of the companion sidecar.
    #[must_use]
    pub fn sidecar_digest(&self) -> &str {
        &self.sidecar_digest
    }
}

/// Approved publication release mode (`RFC 12` §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseMode {
    /// Only positively classified public data and approved relationships.
    PublicMaterial,
    /// Audience is explicitly entitled to every shipped byte and linkage.
    FullDisclosure,
    /// Fixed exact-sum family from RFC 12 §4 with approved public labels.
    RestrictedAggregate,
}

/// Trusted policy classification for a field (`RFC 12` §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldClassification {
    /// Positively classified as public material.
    Public,
    /// Protected data permitted only under authorized full disclosure or restricted aggregates.
    Protected,
    /// Explicitly prohibited from disclosure in any release mode.
    Forbidden,
    /// Unclassified or uncertain; blocks automatic release with `Review`.
    Unknown,
}

/// Effect of a typed [`ReleaseGrant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantEffect {
    /// Permits the bound subject when all policy checks pass and no explicit denial applies.
    Allow,
    /// Explicitly prohibits the bound subject, taking precedence over allow grants and uncertainty.
    Deny,
}

/// Common inclusive integer minor-unit contribution bounds `[min_minor_units, max_minor_units]`
/// required for [`ReleaseMode::RestrictedAggregate`] (`RFC 12` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "RawContributionBounds")]
pub struct ContributionBounds {
    /// Inclusive minimum contribution in integer minor units.
    min_minor_units: i64,
    /// Inclusive maximum contribution in integer minor units.
    max_minor_units: i64,
}

impl ContributionBounds {
    /// Constructs validated contribution bounds requiring `min_minor_units < max_minor_units`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidRestrictedAggregate`] if bounds are inverted or outside
    /// canonical safe integer limits.
    pub fn new(min_minor_units: i64, max_minor_units: i64) -> Result<Self, PolicyError> {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&min_minor_units)
            || !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&max_minor_units)
            || min_minor_units >= max_minor_units
        {
            return Err(PolicyError::InvalidRestrictedAggregate {
                detail: format!(
                    "contribution bounds require min < max within safe integer range, got [{min_minor_units}, {max_minor_units}]"
                ),
            });
        }
        Ok(Self {
            min_minor_units,
            max_minor_units,
        })
    }

    /// Inclusive minimum contribution in integer minor units.
    #[must_use]
    pub const fn min_minor_units(&self) -> i64 {
        self.min_minor_units
    }

    /// Inclusive maximum contribution in integer minor units.
    #[must_use]
    pub const fn max_minor_units(&self) -> i64 {
        self.max_minor_units
    }
}

/// Approved parameters for [`ReleaseMode::RestrictedAggregate`] (`RFC 12` §2, §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "RawRestrictedAggregateRules")]
pub struct RestrictedAggregateRules {
    /// Minimum distinct protected units per nonzero residual class (`k >= 2`).
    min_distinct_units: u64,
    /// Common inclusive contribution interval `[l, u]` with `l < u`.
    contribution_bounds: ContributionBounds,
}

impl RestrictedAggregateRules {
    /// Constructs validated restricted aggregate rules (`min_distinct_units >= 2`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidRestrictedAggregate`] if `min_distinct_units < 2` or
    /// exceeds canonical safe integer range.
    pub fn new(
        min_distinct_units: u64,
        contribution_bounds: ContributionBounds,
    ) -> Result<Self, PolicyError> {
        let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
        if min_distinct_units < 2 || min_distinct_units > max_safe {
            return Err(PolicyError::InvalidRestrictedAggregate {
                detail: format!(
                    "min_distinct_units must be at least 2 and within safe integer range, got {min_distinct_units}"
                ),
            });
        }
        Ok(Self {
            min_distinct_units,
            contribution_bounds,
        })
    }

    /// Minimum distinct protected units (`k >= 2`).
    #[must_use]
    pub const fn min_distinct_units(&self) -> u64 {
        self.min_distinct_units
    }

    /// Common inclusive contribution bounds.
    #[must_use]
    pub const fn contribution_bounds(&self) -> ContributionBounds {
        self.contribution_bounds
    }
}

/// Bounded resource limits enforced during disclosure analysis (`RFC 12` §2, §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalysisLimits {
    /// Maximum distinct protected units modeled.
    pub max_units: usize,
    /// Maximum combined released + candidate cells modeled.
    pub max_cells: usize,
    /// Maximum byte size inspected during staging and analysis.
    pub max_bytes: usize,
    /// Maximum analysis work steps before yielding `Review`.
    pub max_work_steps: u64,
}

/// Typed release grant binding principals, audience, purpose, destination, operation,
/// catalog pair, scopes, mode, allowlists, and an effective interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseGrant {
    /// Unique identifier for this grant within the policy.
    pub grant_id: String,
    /// Whether this grant allows or explicitly denies matching subjects.
    pub effect: GrantEffect,
    /// Half-open `[not_before, not_after)` effective window for this grant.
    pub effective_interval: EffectiveInterval,
    /// Approved publication mode bound to this grant.
    pub mode: ReleaseMode,
    /// Principals holding this grant.
    pub principals: BTreeSet<String>,
    /// Explicit recipient audience bound to this grant.
    pub audience: String,
    /// Explicit publication purpose bound to this grant.
    pub purpose: String,
    /// Explicit delivery destination bound to this grant.
    pub destination: String,
    /// Permitted publication operations bound to this grant.
    pub operations: BTreeSet<String>,
    /// Base catalog and sidecar digests bound to this grant.
    pub catalog_pair: CatalogPairBinding,
    /// Permitted cut/relation scopes bound to this grant.
    pub scopes: BTreeSet<String>,
    /// Positive allowlist of fields for `Allow` grants, or prohibited fields for `Deny` grants.
    ///
    /// On a `Deny` grant, when any of `allowed_fields`, `allowed_relationships`,
    /// `allowed_output_shapes`, or `allowed_templates` is non-empty, the denial matches any
    /// request touching at least one prohibited item on those specified dimensions; when all
    /// four are empty, the denial blocks the entire bound subject.
    pub allowed_fields: BTreeSet<String>,
    /// Positive allowlist of relationships for `Allow` grants, or prohibited relationships for `Deny` grants.
    pub allowed_relationships: BTreeSet<String>,
    /// Permitted output shapes for `Allow` grants, or prohibited output shapes for `Deny` grants.
    pub allowed_output_shapes: BTreeSet<String>,
    /// Permitted templates for `Allow` grants, or prohibited templates for `Deny` grants.
    pub allowed_templates: BTreeSet<String>,
    /// Distribution conditions required by `Allow` grants (must be empty on `Deny` grants).
    pub distribution_conditions: BTreeSet<String>,
}

/// Unvalidated specification used to build or inspect a [`ReleasePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePolicySpec {
    /// Wire version tag (must equal [`RELEASE_POLICY_VERSION`]).
    pub version: String,
    /// Unique policy identifier.
    pub policy_id: String,
    /// Positive policy revision number (`>= 1`).
    pub revision: u64,
    /// Trusted issuing authority identifier.
    pub issuer: String,
    /// Policy-level half-open effective interval.
    pub effective_interval: EffectiveInterval,
    /// Principals permitted by this policy.
    pub permitted_principals: BTreeSet<String>,
    /// Audiences permitted by this policy.
    pub permitted_audiences: BTreeSet<String>,
    /// Purposes permitted by this policy.
    pub permitted_purposes: BTreeSet<String>,
    /// Destinations permitted by this policy.
    pub permitted_destinations: BTreeSet<String>,
    /// Distribution conditions required by this policy.
    pub distribution_conditions: BTreeSet<String>,
    /// Bound base catalog and sidecar digests.
    pub catalog_pair: CatalogPairBinding,
    /// Permitted provider namespaces.
    pub provider_namespaces: BTreeSet<String>,
    /// Permitted cut scopes.
    pub permitted_cut_scopes: BTreeSet<String>,
    /// Unit of protection (required when `restricted_aggregate` is present).
    pub unit_of_protection: Option<String>,
    /// Identity domains tracked under this policy.
    pub identity_domains: BTreeSet<String>,
    /// Positive allowlist of exportable fields.
    pub exportable_fields: BTreeSet<String>,
    /// Positive allowlist of exportable relationships.
    pub exportable_relationships: BTreeSet<String>,
    /// Positive allowlist of permitted transformations.
    pub permitted_transformations: BTreeSet<String>,
    /// Positive allowlist of permitted operations.
    pub permitted_operations: BTreeSet<String>,
    /// Positive allowlist of permitted output shapes.
    pub permitted_output_shapes: BTreeSet<String>,
    /// Positive allowlist of permitted templates.
    pub permitted_templates: BTreeSet<String>,
    /// Declared auxiliary knowledge assumptions.
    pub auxiliary_knowledge_assumptions: BTreeSet<String>,
    /// Applicable composition domain identifier.
    pub composition_domain: String,
    /// Optional approved restricted exact-sum configuration.
    pub restricted_aggregate: Option<RestrictedAggregateRules>,
    /// Protected facts governed by this policy.
    pub protected_facts: BTreeSet<String>,
    /// Triggers requiring human/policy-owner review.
    pub review_triggers: BTreeSet<String>,
    /// Bounded analysis limits.
    pub analysis_limits: AnalysisLimits,
    /// Trusted field classifications owned by the policy issuer.
    pub field_classifications: BTreeMap<String, FieldClassification>,
    /// Typed grants sorted canonically by `grant_id` upon validation.
    pub grants: Vec<ReleaseGrant>,
}

/// Validated `ken.release-policy/v1` document with canonical SHA-256 identity.
///
/// A validated [`ReleasePolicy`] confers no right to stage or send bytes on its own;
/// it must be registered under a trusted issuer and evaluated via
/// [`super::ReleaseAuthorizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePolicy {
    policy_digest: String,
    spec: ReleasePolicySpec,
}

impl ReleasePolicy {
    /// Validates `spec` and computes its canonical `ken.release-policy/v1` digest.
    ///
    /// Grants are sorted canonically by `grant_id` so permutation of grant order
    /// produces the same canonical digest and identical authorization behavior.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if any version tag, interval, identifier, grant binding,
    /// or analysis limit violates `ken.release-policy/v1` invariants.
    pub fn from_spec(mut spec: ReleasePolicySpec) -> Result<Self, PolicyError> {
        validate_policy_spec(&spec)?;
        spec.grants.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
        let policy_digest = compute_policy_digest(&spec)?;
        Ok(Self {
            policy_digest,
            spec,
        })
    }

    /// Returns a cloned [`ReleasePolicySpec`] representing this validated policy.
    #[must_use]
    pub fn to_spec(&self) -> ReleasePolicySpec {
        self.spec.clone()
    }

    /// Canonical SHA-256 hex digest over the framed JCS representation of this policy.
    #[must_use]
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    /// Wire version tag (`ken.release-policy/v1`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.spec.version
    }

    /// Policy identifier.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.spec.policy_id
    }

    /// Monotonic policy revision number (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.spec.revision
    }

    /// Issuing authority identifier.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.spec.issuer
    }

    /// Policy-level half-open effective interval.
    #[must_use]
    pub const fn effective_interval(&self) -> EffectiveInterval {
        self.spec.effective_interval
    }

    /// Bound base catalog and sidecar digests.
    #[must_use]
    pub const fn catalog_pair(&self) -> &CatalogPairBinding {
        &self.spec.catalog_pair
    }

    /// Applicable composition domain.
    #[must_use]
    pub fn composition_domain(&self) -> &str {
        &self.spec.composition_domain
    }

    /// Optional approved restricted exact-sum rules.
    #[must_use]
    pub const fn restricted_aggregate(&self) -> Option<RestrictedAggregateRules> {
        self.spec.restricted_aggregate
    }

    /// Optional unit of protection.
    #[must_use]
    pub fn unit_of_protection(&self) -> Option<&str> {
        self.spec.unit_of_protection.as_deref()
    }

    /// Bounded disclosure analysis limits.
    #[must_use]
    pub const fn analysis_limits(&self) -> AnalysisLimits {
        self.spec.analysis_limits
    }

    /// Trusted field classification table.
    #[must_use]
    pub const fn field_classifications(&self) -> &BTreeMap<String, FieldClassification> {
        &self.spec.field_classifications
    }

    /// Canonically ordered slice of typed grants.
    #[must_use]
    pub fn grants(&self) -> &[ReleaseGrant] {
        &self.spec.grants
    }

    pub(crate) const fn spec(&self) -> &ReleasePolicySpec {
        &self.spec
    }

    pub(crate) fn canonical_policy_json(&self) -> serde_json::Value {
        policy_spec_to_json(&self.spec)
    }
}

/// Errors produced when decoding or validating a `ken.release-policy/v1` document.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Policy version tag did not equal [`RELEASE_POLICY_VERSION`].
    #[error("unsupported release policy version {found:?}; expected {RELEASE_POLICY_VERSION:?}")]
    UnsupportedVersion {
        /// Version string found in the document.
        found: String,
    },
    /// Strict JSON canonicalization or decoding failed (e.g. duplicate keys, unsafe ints, NUL).
    #[error("canonical policy decode failed: {0}")]
    Canon(#[from] CanonError),
    /// Schema deserialization failed (e.g. unknown or missing field, wrong type).
    #[error("invalid release policy schema: {0}")]
    InvalidSchema(String),
    /// A required identifier or set field was empty or contained a forbidden character.
    #[error("invalid policy field {field:?}: {detail}")]
    InvalidField {
        /// Field path within the policy.
        field: String,
        /// Validation failure detail.
        detail: String,
    },
    /// Effective interval bounds were inverted or outside safe integer range.
    #[error(
        "invalid effective interval [{not_before_epoch_secs}, {not_after_epoch_secs}): not_before must be strictly less than not_after"
    )]
    InvalidEffectiveInterval {
        /// Inclusive start bound.
        not_before_epoch_secs: i64,
        /// Exclusive end bound.
        not_after_epoch_secs: i64,
    },
    /// Duplicate `grantId` appeared in the policy's grants list.
    #[error("duplicate release grant id {grant_id:?}")]
    DuplicateGrantId {
        /// Duplicated grant identifier.
        grant_id: String,
    },
    /// A grant referenced a coordinate outside the enclosing policy's permitted bounds.
    #[error("grant {grant_id:?} violates policy binding: {detail}")]
    GrantOutOfPolicyScope {
        /// Grant identifier.
        grant_id: String,
        /// Specific policy mismatch detail.
        detail: String,
    },
    /// Restricted aggregate parameters violated `k >= 2`, `l < u`, or unit-of-protection rules.
    #[error("invalid restricted aggregate policy configuration: {detail}")]
    InvalidRestrictedAggregate {
        /// Validation failure detail.
        detail: String,
    },
}

/// Strictly decodes and validates a `ken.release-policy/v1` JSON string.
///
/// Uses [`ken_canon::decode_strict_json`] to reject duplicate keys, invalid UTF-8,
/// NUL characters, and unsafe integers before deserializing with `deny_unknown_fields`.
///
/// # Errors
///
/// Returns [`PolicyError`] on malformed JSON, unknown fields, or violated policy invariants.
pub fn parse_release_policy_json(raw: &str) -> Result<ReleasePolicy, PolicyError> {
    parse_release_policy_bytes(raw.as_bytes())
}

/// Strictly decodes and validates a `ken.release-policy/v1` UTF-8 JSON byte slice.
///
/// # Errors
///
/// Returns [`PolicyError`] on malformed JSON, unknown fields, or violated policy invariants.
pub fn parse_release_policy_bytes(raw: &[u8]) -> Result<ReleasePolicy, PolicyError> {
    let value = decode_strict_json(raw)?;
    let raw_policy: RawReleasePolicy =
        serde_json::from_value(value).map_err(|e| PolicyError::InvalidSchema(e.to_string()))?;
    let spec = raw_policy.into_spec()?;
    ReleasePolicy::from_spec(spec)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEffectiveInterval {
    not_before_epoch_secs: i64,
    not_after_epoch_secs: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCatalogPairBinding {
    base_catalog_digest: String,
    sidecar_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawContributionBounds {
    min_minor_units: i64,
    max_minor_units: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRestrictedAggregateRules {
    min_distinct_units: u64,
    contribution_bounds: RawContributionBounds,
}

impl TryFrom<RawEffectiveInterval> for EffectiveInterval {
    type Error = PolicyError;

    fn try_from(raw: RawEffectiveInterval) -> Result<Self, Self::Error> {
        Self::new(raw.not_before_epoch_secs, raw.not_after_epoch_secs)
    }
}

impl TryFrom<RawCatalogPairBinding> for CatalogPairBinding {
    type Error = PolicyError;

    fn try_from(raw: RawCatalogPairBinding) -> Result<Self, Self::Error> {
        Self::new(raw.base_catalog_digest, raw.sidecar_digest)
    }
}

impl TryFrom<RawContributionBounds> for ContributionBounds {
    type Error = PolicyError;

    fn try_from(raw: RawContributionBounds) -> Result<Self, Self::Error> {
        Self::new(raw.min_minor_units, raw.max_minor_units)
    }
}

impl TryFrom<RawRestrictedAggregateRules> for RestrictedAggregateRules {
    type Error = PolicyError;

    fn try_from(raw: RawRestrictedAggregateRules) -> Result<Self, Self::Error> {
        let bounds = ContributionBounds::try_from(raw.contribution_bounds)?;
        Self::new(raw.min_distinct_units, bounds)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawReleaseGrant {
    grant_id: String,
    effect: GrantEffect,
    effective_interval: RawEffectiveInterval,
    mode: ReleaseMode,
    principals: Vec<String>,
    audience: String,
    purpose: String,
    destination: String,
    operations: Vec<String>,
    catalog_pair: RawCatalogPairBinding,
    scopes: Vec<String>,
    allowed_fields: Vec<String>,
    allowed_relationships: Vec<String>,
    allowed_output_shapes: Vec<String>,
    allowed_templates: Vec<String>,
    distribution_conditions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawReleasePolicy {
    version: String,
    policy_id: String,
    revision: u64,
    issuer: String,
    effective_interval: RawEffectiveInterval,
    permitted_principals: Vec<String>,
    permitted_audiences: Vec<String>,
    permitted_purposes: Vec<String>,
    permitted_destinations: Vec<String>,
    distribution_conditions: Vec<String>,
    catalog_pair: RawCatalogPairBinding,
    provider_namespaces: Vec<String>,
    permitted_cut_scopes: Vec<String>,
    unit_of_protection: Option<String>,
    identity_domains: Vec<String>,
    exportable_fields: Vec<String>,
    exportable_relationships: Vec<String>,
    permitted_transformations: Vec<String>,
    permitted_operations: Vec<String>,
    permitted_output_shapes: Vec<String>,
    permitted_templates: Vec<String>,
    auxiliary_knowledge_assumptions: Vec<String>,
    composition_domain: String,
    restricted_aggregate: Option<RawRestrictedAggregateRules>,
    protected_facts: Vec<String>,
    review_triggers: Vec<String>,
    analysis_limits: AnalysisLimits,
    field_classifications: BTreeMap<String, FieldClassification>,
    grants: Vec<RawReleaseGrant>,
}

impl RawReleasePolicy {
    fn into_spec(self) -> Result<ReleasePolicySpec, PolicyError> {
        let effective_interval = EffectiveInterval::new(
            self.effective_interval.not_before_epoch_secs,
            self.effective_interval.not_after_epoch_secs,
        )?;
        let catalog_pair = CatalogPairBinding::new(
            self.catalog_pair.base_catalog_digest,
            self.catalog_pair.sidecar_digest,
        )?;
        let restricted_aggregate = match self.restricted_aggregate {
            Some(raw) => {
                let bounds = ContributionBounds::new(
                    raw.contribution_bounds.min_minor_units,
                    raw.contribution_bounds.max_minor_units,
                )?;
                Some(RestrictedAggregateRules::new(
                    raw.min_distinct_units,
                    bounds,
                )?)
            }
            None => None,
        };
        let mut grants = Vec::with_capacity(self.grants.len());
        for raw_grant in self.grants {
            grants.push(raw_grant.into_grant()?);
        }

        Ok(ReleasePolicySpec {
            version: self.version,
            policy_id: self.policy_id,
            revision: self.revision,
            issuer: self.issuer,
            effective_interval,
            permitted_principals: dedup_vec("permittedPrincipals", self.permitted_principals)?,
            permitted_audiences: dedup_vec("permittedAudiences", self.permitted_audiences)?,
            permitted_purposes: dedup_vec("permittedPurposes", self.permitted_purposes)?,
            permitted_destinations: dedup_vec(
                "permittedDestinations",
                self.permitted_destinations,
            )?,
            distribution_conditions: dedup_vec(
                "distributionConditions",
                self.distribution_conditions,
            )?,
            catalog_pair,
            provider_namespaces: dedup_vec("providerNamespaces", self.provider_namespaces)?,
            permitted_cut_scopes: dedup_vec("permittedCutScopes", self.permitted_cut_scopes)?,
            unit_of_protection: self.unit_of_protection,
            identity_domains: dedup_vec("identityDomains", self.identity_domains)?,
            exportable_fields: dedup_vec("exportableFields", self.exportable_fields)?,
            exportable_relationships: dedup_vec(
                "exportableRelationships",
                self.exportable_relationships,
            )?,
            permitted_transformations: dedup_vec(
                "permittedTransformations",
                self.permitted_transformations,
            )?,
            permitted_operations: dedup_vec("permittedOperations", self.permitted_operations)?,
            permitted_output_shapes: dedup_vec(
                "permittedOutputShapes",
                self.permitted_output_shapes,
            )?,
            permitted_templates: dedup_vec("permittedTemplates", self.permitted_templates)?,
            auxiliary_knowledge_assumptions: dedup_vec(
                "auxiliaryKnowledgeAssumptions",
                self.auxiliary_knowledge_assumptions,
            )?,
            composition_domain: self.composition_domain,
            restricted_aggregate,
            protected_facts: dedup_vec("protectedFacts", self.protected_facts)?,
            review_triggers: dedup_vec("reviewTriggers", self.review_triggers)?,
            analysis_limits: self.analysis_limits,
            field_classifications: self.field_classifications,
            grants,
        })
    }
}

impl RawReleaseGrant {
    fn into_grant(self) -> Result<ReleaseGrant, PolicyError> {
        let effective_interval = EffectiveInterval::new(
            self.effective_interval.not_before_epoch_secs,
            self.effective_interval.not_after_epoch_secs,
        )?;
        let catalog_pair = CatalogPairBinding::new(
            self.catalog_pair.base_catalog_digest,
            self.catalog_pair.sidecar_digest,
        )?;
        Ok(ReleaseGrant {
            grant_id: self.grant_id,
            effect: self.effect,
            effective_interval,
            mode: self.mode,
            principals: dedup_vec("grants.principals", self.principals)?,
            audience: self.audience,
            purpose: self.purpose,
            destination: self.destination,
            operations: dedup_vec("grants.operations", self.operations)?,
            catalog_pair,
            scopes: dedup_vec("grants.scopes", self.scopes)?,
            allowed_fields: dedup_vec("grants.allowedFields", self.allowed_fields)?,
            allowed_relationships: dedup_vec(
                "grants.allowedRelationships",
                self.allowed_relationships,
            )?,
            allowed_output_shapes: dedup_vec(
                "grants.allowedOutputShapes",
                self.allowed_output_shapes,
            )?,
            allowed_templates: dedup_vec("grants.allowedTemplates", self.allowed_templates)?,
            distribution_conditions: dedup_vec(
                "grants.distributionConditions",
                self.distribution_conditions,
            )?,
        })
    }
}

fn dedup_vec(field: &str, items: Vec<String>) -> Result<BTreeSet<String>, PolicyError> {
    let mut set = BTreeSet::new();
    for item in items {
        validate_identifier(field, &item)?;
        if !set.insert(item.clone()) {
            return Err(PolicyError::InvalidField {
                field: field.to_owned(),
                detail: format!("duplicate entry {item:?}"),
            });
        }
    }
    Ok(set)
}

fn validate_identifier(field: &str, value: &str) -> Result<(), PolicyError> {
    if value.trim().is_empty() {
        return Err(PolicyError::InvalidField {
            field: field.to_owned(),
            detail: "must not be empty or whitespace".to_owned(),
        });
    }
    if value.contains('\0') {
        return Err(PolicyError::InvalidField {
            field: field.to_owned(),
            detail: "must not contain NUL byte".to_owned(),
        });
    }
    Ok(())
}

fn validate_non_empty_set(field: &str, set: &BTreeSet<String>) -> Result<(), PolicyError> {
    if set.is_empty() {
        return Err(PolicyError::InvalidField {
            field: field.to_owned(),
            detail: "must contain at least one entry".to_owned(),
        });
    }
    for item in set {
        validate_identifier(field, item)?;
    }
    Ok(())
}

fn validate_optional_set(field: &str, set: &BTreeSet<String>) -> Result<(), PolicyError> {
    for item in set {
        validate_identifier(field, item)?;
    }
    Ok(())
}

fn validate_policy_spec(spec: &ReleasePolicySpec) -> Result<(), PolicyError> {
    if spec.version != RELEASE_POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            found: spec.version.clone(),
        });
    }
    validate_policy_header(spec)?;
    validate_policy_sets(spec)?;
    validate_analysis_limits(spec.analysis_limits)?;
    validate_restricted_aggregate_binding(spec)?;
    validate_policy_grants(spec)
}

fn validate_policy_header(spec: &ReleasePolicySpec) -> Result<(), PolicyError> {
    validate_identifier("policyId", &spec.policy_id)?;
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    if spec.revision == 0 || spec.revision > max_safe {
        return Err(PolicyError::InvalidField {
            field: "revision".to_owned(),
            detail: format!("revision must be in 1..={max_safe}, got {}", spec.revision),
        });
    }
    validate_identifier("issuer", &spec.issuer)?;
    let _ = EffectiveInterval::new(
        spec.effective_interval.not_before_epoch_secs(),
        spec.effective_interval.not_after_epoch_secs(),
    )?;
    let _ = CatalogPairBinding::new(
        spec.catalog_pair.base_catalog_digest(),
        spec.catalog_pair.sidecar_digest(),
    )?;
    validate_identifier("compositionDomain", &spec.composition_domain)?;
    if let Some(unit) = &spec.unit_of_protection {
        validate_identifier("unitOfProtection", unit)?;
    }
    Ok(())
}

fn validate_policy_sets(spec: &ReleasePolicySpec) -> Result<(), PolicyError> {
    validate_non_empty_set("permittedPrincipals", &spec.permitted_principals)?;
    validate_non_empty_set("permittedAudiences", &spec.permitted_audiences)?;
    validate_non_empty_set("permittedPurposes", &spec.permitted_purposes)?;
    validate_non_empty_set("permittedDestinations", &spec.permitted_destinations)?;
    validate_optional_set("distributionConditions", &spec.distribution_conditions)?;
    validate_non_empty_set("providerNamespaces", &spec.provider_namespaces)?;
    validate_non_empty_set("permittedCutScopes", &spec.permitted_cut_scopes)?;
    validate_optional_set("identityDomains", &spec.identity_domains)?;
    validate_optional_set("exportableFields", &spec.exportable_fields)?;
    validate_optional_set("exportableRelationships", &spec.exportable_relationships)?;
    validate_optional_set("permittedTransformations", &spec.permitted_transformations)?;
    validate_non_empty_set("permittedOperations", &spec.permitted_operations)?;
    validate_non_empty_set("permittedOutputShapes", &spec.permitted_output_shapes)?;
    validate_non_empty_set("permittedTemplates", &spec.permitted_templates)?;
    validate_optional_set(
        "auxiliaryKnowledgeAssumptions",
        &spec.auxiliary_knowledge_assumptions,
    )?;
    validate_optional_set("protectedFacts", &spec.protected_facts)?;
    validate_optional_set("reviewTriggers", &spec.review_triggers)?;
    for field in spec.field_classifications.keys() {
        validate_identifier("fieldClassifications", field)?;
    }
    Ok(())
}

fn validate_analysis_limits(limits: AnalysisLimits) -> Result<(), PolicyError> {
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    let checks = [
        ("analysisLimits.maxUnits", limits.max_units as u64),
        ("analysisLimits.maxCells", limits.max_cells as u64),
        ("analysisLimits.maxBytes", limits.max_bytes as u64),
        ("analysisLimits.maxWorkSteps", limits.max_work_steps),
    ];
    for (field, value) in checks {
        if value == 0 || value > max_safe {
            return Err(PolicyError::InvalidField {
                field: field.to_owned(),
                detail: format!("must be in 1..={max_safe}, got {value}"),
            });
        }
    }
    Ok(())
}

fn validate_restricted_aggregate_binding(spec: &ReleasePolicySpec) -> Result<(), PolicyError> {
    if let Some(rules) = spec.restricted_aggregate {
        if spec.unit_of_protection.is_none() {
            return Err(PolicyError::InvalidRestrictedAggregate {
                detail: "restrictedAggregate requires unitOfProtection to be set".to_owned(),
            });
        }
        let bounds = ContributionBounds::new(
            rules.contribution_bounds().min_minor_units(),
            rules.contribution_bounds().max_minor_units(),
        )?;
        let _ = RestrictedAggregateRules::new(rules.min_distinct_units(), bounds)?;
    }
    Ok(())
}

fn validate_policy_grants(spec: &ReleasePolicySpec) -> Result<(), PolicyError> {
    let mut seen_ids = BTreeSet::new();
    for grant in &spec.grants {
        validate_identifier("grants.grantId", &grant.grant_id)?;
        if !seen_ids.insert(grant.grant_id.as_str()) {
            return Err(PolicyError::DuplicateGrantId {
                grant_id: grant.grant_id.clone(),
            });
        }
        validate_single_grant(spec, grant)?;
    }
    Ok(())
}

fn validate_single_grant(
    spec: &ReleasePolicySpec,
    grant: &ReleaseGrant,
) -> Result<(), PolicyError> {
    let _ = EffectiveInterval::new(
        grant.effective_interval.not_before_epoch_secs(),
        grant.effective_interval.not_after_epoch_secs(),
    )?;
    let _ = CatalogPairBinding::new(
        grant.catalog_pair.base_catalog_digest(),
        grant.catalog_pair.sidecar_digest(),
    )?;
    validate_non_empty_set("grants.principals", &grant.principals)?;
    validate_identifier("grants.audience", &grant.audience)?;
    validate_identifier("grants.purpose", &grant.purpose)?;
    validate_identifier("grants.destination", &grant.destination)?;
    validate_non_empty_set("grants.operations", &grant.operations)?;
    validate_non_empty_set("grants.scopes", &grant.scopes)?;
    validate_optional_set("grants.allowedFields", &grant.allowed_fields)?;
    validate_optional_set("grants.allowedRelationships", &grant.allowed_relationships)?;
    validate_optional_set("grants.allowedOutputShapes", &grant.allowed_output_shapes)?;
    validate_optional_set("grants.allowedTemplates", &grant.allowed_templates)?;
    validate_optional_set(
        "grants.distributionConditions",
        &grant.distribution_conditions,
    )?;

    if grant.effect == GrantEffect::Deny && !grant.distribution_conditions.is_empty() {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: "deny grant must not specify distributionConditions; distribution conditions apply only to allow grants".to_owned(),
        });
    }

    if grant.catalog_pair != spec.catalog_pair {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: "grant catalogPair must match policy catalogPair".to_owned(),
        });
    }
    if !grant.principals.is_subset(&spec.permitted_principals) {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: "grant principals must be a subset of policy permittedPrincipals".to_owned(),
        });
    }
    if !spec.permitted_audiences.contains(&grant.audience) {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: format!(
                "grant audience {:?} not in policy permittedAudiences",
                grant.audience
            ),
        });
    }
    if !spec.permitted_purposes.contains(&grant.purpose) {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: format!(
                "grant purpose {:?} not in policy permittedPurposes",
                grant.purpose
            ),
        });
    }
    if !spec.permitted_destinations.contains(&grant.destination) {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: format!(
                "grant destination {:?} not in policy permittedDestinations",
                grant.destination
            ),
        });
    }
    if !grant.operations.is_subset(&spec.permitted_operations) {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: "grant operations must be a subset of policy permittedOperations".to_owned(),
        });
    }
    if !grant.scopes.is_subset(&spec.permitted_cut_scopes) {
        return Err(PolicyError::GrantOutOfPolicyScope {
            grant_id: grant.grant_id.clone(),
            detail: "grant scopes must be a subset of policy permittedCutScopes".to_owned(),
        });
    }
    Ok(())
}

fn policy_spec_to_json(spec: &ReleasePolicySpec) -> serde_json::Value {
    json!({
        "analysisLimits": spec.analysis_limits,
        "auxiliaryKnowledgeAssumptions": spec.auxiliary_knowledge_assumptions,
        "catalogPair": spec.catalog_pair,
        "compositionDomain": spec.composition_domain,
        "distributionConditions": spec.distribution_conditions,
        "effectiveInterval": spec.effective_interval,
        "exportableFields": spec.exportable_fields,
        "exportableRelationships": spec.exportable_relationships,
        "fieldClassifications": spec.field_classifications,
        "grants": spec.grants,
        "identityDomains": spec.identity_domains,
        "issuer": spec.issuer,
        "permittedAudiences": spec.permitted_audiences,
        "permittedCutScopes": spec.permitted_cut_scopes,
        "permittedDestinations": spec.permitted_destinations,
        "permittedOperations": spec.permitted_operations,
        "permittedOutputShapes": spec.permitted_output_shapes,
        "permittedPrincipals": spec.permitted_principals,
        "permittedPurposes": spec.permitted_purposes,
        "permittedTemplates": spec.permitted_templates,
        "permittedTransformations": spec.permitted_transformations,
        "policyId": spec.policy_id,
        "protectedFacts": spec.protected_facts,
        "providerNamespaces": spec.provider_namespaces,
        "restrictedAggregate": spec.restricted_aggregate,
        "reviewTriggers": spec.review_triggers,
        "revision": spec.revision,
        "unitOfProtection": spec.unit_of_protection,
        "version": spec.version,
    })
}

fn compute_policy_digest(spec: &ReleasePolicySpec) -> Result<String, PolicyError> {
    let payload = policy_spec_to_json(spec);
    Ok(domain_digest_hex(RELEASE_POLICY_DOMAIN, &payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_valid_spec() -> ReleasePolicySpec {
        let interval = EffectiveInterval {
            not_before_epoch_secs: 100,
            not_after_epoch_secs: 200,
        };
        let pair = CatalogPairBinding {
            base_catalog_digest: "1111".to_owned(),
            sidecar_digest: "2222".to_owned(),
        };
        ReleasePolicySpec {
            version: RELEASE_POLICY_VERSION.to_owned(),
            policy_id: "policy.test".to_owned(),
            revision: 1,
            issuer: "issuer.test".to_owned(),
            effective_interval: interval,
            permitted_principals: BTreeSet::from(["alice".to_owned()]),
            permitted_audiences: BTreeSet::from(["public".to_owned()]),
            permitted_purposes: BTreeSet::from(["report".to_owned()]),
            permitted_destinations: BTreeSet::from(["cdn".to_owned()]),
            distribution_conditions: BTreeSet::new(),
            catalog_pair: pair.clone(),
            provider_namespaces: BTreeSet::from(["ns".to_owned()]),
            permitted_cut_scopes: BTreeSet::from(["scope".to_owned()]),
            unit_of_protection: Some("emp_id".to_owned()),
            identity_domains: BTreeSet::new(),
            exportable_fields: BTreeSet::from(["day".to_owned()]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::new(),
            permitted_operations: BTreeSet::from(["export".to_owned()]),
            permitted_output_shapes: BTreeSet::from(["shape".to_owned()]),
            permitted_templates: BTreeSet::from(["tmpl".to_owned()]),
            auxiliary_knowledge_assumptions: BTreeSet::new(),
            composition_domain: "comp.test".to_owned(),
            restricted_aggregate: Some(RestrictedAggregateRules {
                min_distinct_units: 2,
                contribution_bounds: ContributionBounds {
                    min_minor_units: 0,
                    max_minor_units: 10,
                },
            }),
            protected_facts: BTreeSet::new(),
            review_triggers: BTreeSet::new(),
            analysis_limits: AnalysisLimits {
                max_units: 10,
                max_cells: 10,
                max_bytes: 1024,
                max_work_steps: 100,
            },
            field_classifications: BTreeMap::from([(
                "day".to_owned(),
                FieldClassification::Public,
            )]),
            grants: vec![ReleaseGrant {
                grant_id: "g1".to_owned(),
                effect: GrantEffect::Allow,
                effective_interval: interval,
                mode: ReleaseMode::PublicMaterial,
                principals: BTreeSet::from(["alice".to_owned()]),
                audience: "public".to_owned(),
                purpose: "report".to_owned(),
                destination: "cdn".to_owned(),
                operations: BTreeSet::from(["export".to_owned()]),
                catalog_pair: pair,
                scopes: BTreeSet::from(["scope".to_owned()]),
                allowed_fields: BTreeSet::from(["day".to_owned()]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["shape".to_owned()]),
                allowed_templates: BTreeSet::from(["tmpl".to_owned()]),
                distribution_conditions: BTreeSet::new(),
            }],
        }
    }

    #[test]
    fn from_spec_revalidates_nested_value_type_invariants() {
        assert!(ReleasePolicy::from_spec(minimal_valid_spec()).is_ok());

        let mut bad_policy_interval = minimal_valid_spec();
        bad_policy_interval.effective_interval = EffectiveInterval {
            not_before_epoch_secs: 200,
            not_after_epoch_secs: 200,
        };
        assert!(matches!(
            ReleasePolicy::from_spec(bad_policy_interval),
            Err(PolicyError::InvalidEffectiveInterval { .. })
        ));

        let mut bad_catalog_pair = minimal_valid_spec();
        bad_catalog_pair.catalog_pair = CatalogPairBinding {
            base_catalog_digest: "   ".to_owned(),
            sidecar_digest: "2222".to_owned(),
        };
        assert!(matches!(
            ReleasePolicy::from_spec(bad_catalog_pair),
            Err(PolicyError::InvalidField { .. })
        ));

        let mut bad_k = minimal_valid_spec();
        bad_k.restricted_aggregate = Some(RestrictedAggregateRules {
            min_distinct_units: 1,
            contribution_bounds: ContributionBounds {
                min_minor_units: 0,
                max_minor_units: 10,
            },
        });
        assert!(matches!(
            ReleasePolicy::from_spec(bad_k),
            Err(PolicyError::InvalidRestrictedAggregate { .. })
        ));

        let mut bad_bounds = minimal_valid_spec();
        bad_bounds.restricted_aggregate = Some(RestrictedAggregateRules {
            min_distinct_units: 2,
            contribution_bounds: ContributionBounds {
                min_minor_units: 10,
                max_minor_units: 10,
            },
        });
        assert!(matches!(
            ReleasePolicy::from_spec(bad_bounds),
            Err(PolicyError::InvalidRestrictedAggregate { .. })
        ));

        let mut bad_grant_interval = minimal_valid_spec();
        bad_grant_interval.grants[0].effective_interval = EffectiveInterval {
            not_before_epoch_secs: 300,
            not_after_epoch_secs: 200,
        };
        assert!(matches!(
            ReleasePolicy::from_spec(bad_grant_interval),
            Err(PolicyError::InvalidEffectiveInterval { .. })
        ));
    }
}
