//! Pinned offline trust snapshots (`ken.trust-snapshot/v1`), deny-by-default
//! issuer scopes, pinned catalog pairs, and canonical scope bindings (`F05`: `EF04`).

use std::collections::BTreeSet;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::evidence::limits::{EvidenceLimits, SortWorkBudget, precheck_json_bounds};
use crate::evidence::subject::{sort_named_set, validate_digest_hex, validate_identifier};
use crate::evidence::{AuthorityKind, CompletenessKind};
use crate::ir::Layer;
use crate::trust::error::TrustError;
use crate::trust::timestamp::{UtcTimestamp, ValidityWindow};

/// Format tag and digest domain for pinned offline trust snapshots.
pub const TRUST_SNAPSHOT_DOMAIN: &str = "ken.trust-snapshot/v1";

/// Digest domain for canonical `(audience, populationScope)` bindings.
pub const EVIDENCE_SCOPE_DOMAIN: &str = "ken.evidence-scope/v1";

/// Freshness / revocation policy configured by a [`TrustSnapshot`] (`RFC 10 §2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FreshnessPolicy {
    /// Trust snapshot is verified strictly offline within its pinned validity horizon.
    OfflinePinned,
    /// Present-day revocation freshness is required; offline verification without live
    /// revocation confirmation must refuse with `RequiresEvidence`.
    RequireLiveRevocation,
}

/// Lifecycle state of a pinned verification key inside a [`TrustedAuthority`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyStatus {
    /// Key is currently active for verifying attestations from its owning issuer.
    Active,
    /// Key has been explicitly revoked and any witness signed with it must be rejected.
    Revoked,
}

/// Public pinned verification key reference inside a [`TrustedAuthority`].
///
/// Stores only a canonical SHA-256 key commitment (`keyDigest`) — never raw secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedKey {
    /// Unique signing key identifier (UTF-8 sort key within `pinnedKeys`).
    pub key_id: String,
    /// Signature / MAC algorithm identifier (e.g. `"ken-hmac-sha256/v1"`).
    pub algorithm: String,
    /// Lowercase 64-hex SHA-256 commitment to the pinned verification key material.
    pub key_digest: String,
    /// Key lifecycle status (`active` or `revoked`).
    pub status: KeyStatus,
}

/// Deny-by-default scope restricting what an authorized issuer may establish (`RFC 10 §2`).
///
/// Every allowlist set (except optional `allowed_scope_digests`) must be non-empty;
/// omission never grants wildcard authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityScope {
    /// Permitted authority kinds (`reconstructed` and/or `attested`).
    pub allowed_authority_kinds: Vec<AuthorityKind>,
    /// Permitted verifier profile identifiers.
    pub allowed_verifier_profiles: Vec<String>,
    /// Permitted history provider kinds (e.g. `"parley-vous"`).
    pub allowed_providers: Vec<String>,
    /// Permitted provider namespaces / tenant isolation scopes.
    pub allowed_namespaces: Vec<String>,
    /// Permitted target audiences.
    pub allowed_audiences: Vec<String>,
    /// Permitted analytical data layers (`bronze`, `silver`, `gold`).
    pub allowed_layers: Vec<Layer>,
    /// Permitted catalog relation names.
    pub allowed_relations: Vec<String>,
    /// Permitted completeness claim kinds.
    pub allowed_claim_kinds: Vec<CompletenessKind>,
    /// Optional explicit set of permitted lowercase 64-hex `scopeDigest` values.
    /// When empty, scope digests are governed by `allowedAudiences` and the request's scope binding.
    #[serde(default)]
    pub allowed_scope_digests: Vec<String>,
}

/// Explicitly trusted issuer entry inside a [`TrustSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedAuthority {
    /// Unique issuer identifier (UTF-8 sort key within `authorities`).
    pub issuer_id: String,
    /// Deny-by-default scope granted to this issuer.
    pub scope: AuthorityScope,
    /// Pinned verification keys (required non-empty when `Attested` is permitted).
    #[serde(default)]
    pub pinned_keys: Vec<TrustedKey>,
    /// Optional issuer-specific validity lower bound (`YYYY-MM-DDTHH:MM:SSZ`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    /// Optional issuer-specific validity upper bound (`YYYY-MM-DDTHH:MM:SSZ`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// When `true`, this issuer is explicitly revoked even if still listed.
    #[serde(default)]
    pub revoked: bool,
}

impl TrustedAuthority {
    /// Looks up a pinned key by `key_id` for this issuer.
    #[must_use]
    pub fn pinned_key(&self, key_id: &str) -> Option<&TrustedKey> {
        self.pinned_keys.iter().find(|k| k.key_id == key_id)
    }
}

/// Canonical pinned offline trust snapshot (`ken.trust-snapshot/v1`, `RFC 10 §2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustSnapshot {
    /// Format tag (must equal [`TRUST_SNAPSHOT_DOMAIN`]).
    pub format: String,
    /// Stable identifier of this trust snapshot.
    pub snapshot_id: String,
    /// Inclusive lower bound of the trust snapshot validity horizon (`YYYY-MM-DDTHH:MM:SSZ`).
    pub valid_from: String,
    /// Exclusive upper bound of the trust snapshot validity horizon (`YYYY-MM-DDTHH:MM:SSZ`).
    pub valid_until: String,
    /// Offline vs live-revocation freshness policy.
    pub freshness_policy: FreshnessPolicy,
    /// When `true`, witnesses must pin `authorityRef.trustSnapshotDigest` matching this snapshot.
    pub require_pinned_snapshot_digest: bool,
    /// When `true`, witnesses must declare an explicit `authorityRef.validUntil` expiry horizon.
    pub require_witness_expiry: bool,
    /// Canonical named set of trusted authorities (sorted by UTF-8 `issuerId`).
    pub authorities: Vec<TrustedAuthority>,
    /// Canonical set of explicitly revoked issuer identifiers (sorted by UTF-8 bytes).
    #[serde(default)]
    pub revoked_issuers: Vec<String>,
    /// Canonical set of explicitly revoked signing key identifiers (sorted by UTF-8 bytes).
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    /// Optional self-digest (excluded from canonical digest; verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_digest: Option<String>,
}

impl TrustSnapshot {
    /// Parses and returns this snapshot's half-open validity horizon `[valid_from, valid_until)`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if either bound is malformed or `valid_from >= valid_until`.
    pub fn validity_window(&self) -> Result<ValidityWindow, TrustError> {
        let from = UtcTimestamp::parse_in_context(&self.valid_from, "$.validFrom")?;
        let until = UtcTimestamp::parse_in_context(&self.valid_until, "$.validUntil")?;
        ValidityWindow::new(from, until, "$")
    }

    /// Looks up a configured authority by `issuer_id`.
    #[must_use]
    pub fn authority(&self, issuer_id: &str) -> Option<&TrustedAuthority> {
        self.authorities.iter().find(|a| a.issuer_id == issuer_id)
    }

    /// Returns `true` if `issuer_id` is explicitly revoked globally or on its authority record.
    #[must_use]
    pub fn is_issuer_revoked(&self, issuer_id: &str) -> bool {
        self.revoked_issuers.iter().any(|id| id == issuer_id)
            || self.authority(issuer_id).is_some_and(|a| a.revoked)
    }

    /// Returns `true` if `key_id` is explicitly revoked globally or on any authority record.
    #[must_use]
    pub fn is_key_revoked(&self, key_id: &str) -> bool {
        self.revoked_key_ids.iter().any(|id| id == key_id)
            || self.authorities.iter().any(|a| {
                a.pinned_keys
                    .iter()
                    .any(|k| k.key_id == key_id && k.status == KeyStatus::Revoked)
            })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalTrustSnapshotPayload<'a> {
    format: &'a str,
    snapshot_id: &'a str,
    valid_from: &'a str,
    valid_until: &'a str,
    freshness_policy: FreshnessPolicy,
    require_pinned_snapshot_digest: bool,
    require_witness_expiry: bool,
    authorities: &'a [TrustedAuthority],
    revoked_issuers: &'a [String],
    revoked_key_ids: &'a [String],
}

/// Validated binding to a pinned `wesley-data-catalog/v2` base digest and its
/// `ken.evidence-catalog/v1` companion digest (`ADR 0002`, `M01`, `EF04`).
///
/// Fields are private so an unchecked catalog pair cannot be constructed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PinnedCatalogPair {
    base_catalog_digest: String,
    evidence_catalog_digest: String,
}

impl PinnedCatalogPair {
    /// Constructs a validated pinned catalog pair from lowercase 64-hex SHA-256 digests.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidDigestHex`] if either digest is not lowercase 64-hex.
    pub fn new(
        base_catalog_digest: impl Into<String>,
        evidence_catalog_digest: impl Into<String>,
    ) -> Result<Self, TrustError> {
        let base_catalog_digest = base_catalog_digest.into();
        let evidence_catalog_digest = evidence_catalog_digest.into();
        validate_digest(&base_catalog_digest, "catalogPair.baseCatalogDigest")?;
        validate_digest(
            &evidence_catalog_digest,
            "catalogPair.evidenceCatalogDigest",
        )?;
        Ok(Self {
            base_catalog_digest,
            evidence_catalog_digest,
        })
    }

    /// Returns the pinned `wesley-data-catalog/v2` canonical digest.
    #[must_use]
    pub fn base_catalog_digest(&self) -> &str {
        &self.base_catalog_digest
    }

    /// Returns the pinned `ken.evidence-catalog/v1` companion canonical digest.
    #[must_use]
    pub fn evidence_catalog_digest(&self) -> &str {
        &self.evidence_catalog_digest
    }
}

/// Canonical `(audience, populationScope)` binding producing a domain-separated
/// lowercase 64-hex `scopeDigest` under [`EVIDENCE_SCOPE_DOMAIN`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScopeBinding {
    audience: String,
    population_scope: String,
    scope_digest: String,
}

impl ScopeBinding {
    /// Constructs a validated [`ScopeBinding`] and computes its canonical `scopeDigest`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if `audience` or `population_scope` is empty or contains NUL.
    pub fn new(
        audience: impl Into<String>,
        population_scope: impl Into<String>,
    ) -> Result<Self, TrustError> {
        let audience = audience.into();
        let population_scope = population_scope.into();
        validate_id(&audience, "scopeBinding.audience", &EvidenceLimits::DEFAULT)?;
        validate_id(
            &population_scope,
            "scopeBinding.populationScope",
            &EvidenceLimits::DEFAULT,
        )?;
        let payload = json!({
            "audience": audience,
            "populationScope": population_scope,
        });
        let scope_digest = domain_digest_hex(EVIDENCE_SCOPE_DOMAIN, &payload)?;
        Ok(Self {
            audience,
            population_scope,
            scope_digest,
        })
    }

    /// Bound audience identifier.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Bound population scope expression or label.
    #[must_use]
    pub fn population_scope(&self) -> &str {
        &self.population_scope
    }

    /// Canonical lowercase 64-hex SHA-256 scope digest.
    #[must_use]
    pub fn scope_digest(&self) -> &str {
        &self.scope_digest
    }
}

/// Strictly decodes and validates a `ken.trust-snapshot/v1` JSON document using default limits.
///
/// # Errors
///
/// Returns [`TrustError`] on any lexical, structural, limit, timestamp, or digest violation.
pub fn decode_trust_snapshot_json(input: &str) -> Result<TrustSnapshot, TrustError> {
    decode_trust_snapshot_json_with_limits(input, &EvidenceLimits::DEFAULT)
}

/// Strictly decodes and validates a `ken.trust-snapshot/v1` JSON document under `limits`.
///
/// # Errors
///
/// Returns [`TrustError`] on any lexical, structural, limit, timestamp, or digest violation.
pub fn decode_trust_snapshot_json_with_limits(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<TrustSnapshot, TrustError> {
    precheck_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    let snapshot: TrustSnapshot =
        serde_json::from_value(value).map_err(|err| TrustError::InvalidShape(err.to_string()))?;
    validate_trust_snapshot(&snapshot, limits)
}

/// Validates and canonicalizes a [`TrustSnapshot`] under `limits`.
///
/// # Errors
///
/// Returns [`TrustError`] on any format, timestamp, scope, duplicate, limit, or self-digest error.
pub fn validate_trust_snapshot(
    snapshot: &TrustSnapshot,
    limits: &EvidenceLimits,
) -> Result<TrustSnapshot, TrustError> {
    if snapshot.format != TRUST_SNAPSHOT_DOMAIN {
        return Err(TrustError::UnsupportedFormat {
            found: snapshot.format.clone(),
            expected: TRUST_SNAPSHOT_DOMAIN,
        });
    }
    let mut budget = SortWorkBudget::new(limits.max_sort_work);
    validate_id(&snapshot.snapshot_id, "$.snapshotId", limits)?;
    let _ = snapshot.validity_window()?;

    let authorities = canonicalize_authorities(&snapshot.authorities, limits, &mut budget)?;
    let revoked_issuers = canonicalize_string_set(
        &snapshot.revoked_issuers,
        "revokedIssuer",
        "$.revokedIssuers",
        false,
        limits,
        &mut budget,
    )?;
    let revoked_key_ids = canonicalize_string_set(
        &snapshot.revoked_key_ids,
        "revokedKeyId",
        "$.revokedKeyIds",
        false,
        limits,
        &mut budget,
    )?;

    let normalized = TrustSnapshot {
        format: snapshot.format.clone(),
        snapshot_id: snapshot.snapshot_id.clone(),
        valid_from: snapshot.valid_from.clone(),
        valid_until: snapshot.valid_until.clone(),
        freshness_policy: snapshot.freshness_policy,
        require_pinned_snapshot_digest: snapshot.require_pinned_snapshot_digest,
        require_witness_expiry: snapshot.require_witness_expiry,
        authorities,
        revoked_issuers,
        revoked_key_ids,
        snapshot_digest: snapshot.snapshot_digest.clone(),
    };

    let value = snapshot_payload_json_value(&normalized)?;
    let expected = domain_digest_hex(TRUST_SNAPSHOT_DOMAIN, &value)?;
    if let Some(claimed) = snapshot.snapshot_digest.as_deref() {
        validate_digest(claimed, "$.snapshotDigest")?;
        if claimed != expected {
            return Err(TrustError::SelfDigestMismatch {
                context: "$.snapshotDigest".to_owned(),
                claimed: claimed.to_owned(),
                expected,
            });
        }
    }
    Ok(normalized)
}

/// Returns the canonical RFC 8785 JCS JSON string of `snapshot` excluding `snapshotDigest`.
///
/// # Errors
///
/// Returns [`TrustError`] if validation or JCS serialization fails.
pub fn canonical_trust_snapshot_json(snapshot: &TrustSnapshot) -> Result<String, TrustError> {
    let normalized = validate_trust_snapshot(snapshot, &EvidenceLimits::DEFAULT)?;
    let value = snapshot_payload_json_value(&normalized)?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|err| TrustError::InvalidShape(err.to_string()))
}

/// Computes the canonical `ken.trust-snapshot/v1` SHA-256 hex digest of `snapshot`.
///
/// # Errors
///
/// Returns [`TrustError`] if validation or canonical JCS framing fails.
pub fn trust_snapshot_digest_hex(snapshot: &TrustSnapshot) -> Result<String, TrustError> {
    let normalized = validate_trust_snapshot(snapshot, &EvidenceLimits::DEFAULT)?;
    let value = snapshot_payload_json_value(&normalized)?;
    Ok(domain_digest_hex(TRUST_SNAPSHOT_DOMAIN, &value)?)
}

fn canonicalize_authorities(
    authorities: &[TrustedAuthority],
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<TrustedAuthority>, TrustError> {
    check_limit(
        "maxSegments",
        "$.authorities",
        authorities.len(),
        limits.max_segments,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(authorities.len());
    for (idx, auth) in authorities.iter().enumerate() {
        let path = format!("$.authorities[{idx}]");
        validate_id(&auth.issuer_id, &format!("{path}.issuerId"), limits)?;
        if !seen.insert(auth.issuer_id.as_str()) {
            return Err(TrustError::DuplicateId {
                kind: "issuerId",
                id: auth.issuer_id.clone(),
                context: "$.authorities".to_owned(),
            });
        }
        let scope = canonicalize_scope(&auth.scope, &format!("{path}.scope"), limits, budget)?;
        let pinned_keys = canonicalize_keys(
            &auth.pinned_keys,
            &format!("{path}.pinnedKeys"),
            limits,
            budget,
        )?;
        if scope
            .allowed_authority_kinds
            .contains(&AuthorityKind::Attested)
            && pinned_keys.is_empty()
            && !auth.revoked
        {
            return Err(TrustError::MissingPinnedKeys {
                issuer_id: auth.issuer_id.clone(),
            });
        }
        validate_optional_window(
            auth.valid_from.as_deref(),
            auth.valid_until.as_deref(),
            &path,
        )?;
        out.push(TrustedAuthority {
            issuer_id: auth.issuer_id.clone(),
            scope,
            pinned_keys,
            valid_from: auth.valid_from.clone(),
            valid_until: auth.valid_until.clone(),
            revoked: auth.revoked,
        });
    }
    sort_named_set(&mut out, |a| a.issuer_id.as_str(), "$.authorities", budget)?;
    Ok(out)
}

fn canonicalize_scope(
    scope: &AuthorityScope,
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<AuthorityScope, TrustError> {
    let allowed_authority_kinds = canonicalize_enum_set(
        &scope.allowed_authority_kinds,
        authority_kind_wire,
        "authorityKind",
        &format!("{context}.allowedAuthorityKinds"),
    )?;
    let allowed_verifier_profiles = canonicalize_string_set(
        &scope.allowed_verifier_profiles,
        "verifierProfileId",
        &format!("{context}.allowedVerifierProfiles"),
        true,
        limits,
        budget,
    )?;
    let allowed_providers = canonicalize_string_set(
        &scope.allowed_providers,
        "providerKind",
        &format!("{context}.allowedProviders"),
        true,
        limits,
        budget,
    )?;
    let allowed_namespaces = canonicalize_string_set(
        &scope.allowed_namespaces,
        "namespace",
        &format!("{context}.allowedNamespaces"),
        true,
        limits,
        budget,
    )?;
    let allowed_audiences = canonicalize_string_set(
        &scope.allowed_audiences,
        "audience",
        &format!("{context}.allowedAudiences"),
        true,
        limits,
        budget,
    )?;
    let allowed_layers = canonicalize_enum_set(
        &scope.allowed_layers,
        layer_wire,
        "layer",
        &format!("{context}.allowedLayers"),
    )?;
    let allowed_relations = canonicalize_string_set(
        &scope.allowed_relations,
        "relation",
        &format!("{context}.allowedRelations"),
        true,
        limits,
        budget,
    )?;
    let allowed_claim_kinds = canonicalize_enum_set(
        &scope.allowed_claim_kinds,
        completeness_kind_wire,
        "claimKind",
        &format!("{context}.allowedClaimKinds"),
    )?;
    let allowed_scope_digests = canonicalize_digest_vec(
        &scope.allowed_scope_digests,
        &format!("{context}.allowedScopeDigests"),
        limits,
        budget,
    )?;

    Ok(AuthorityScope {
        allowed_authority_kinds,
        allowed_verifier_profiles,
        allowed_providers,
        allowed_namespaces,
        allowed_audiences,
        allowed_layers,
        allowed_relations,
        allowed_claim_kinds,
        allowed_scope_digests,
    })
}

fn canonicalize_keys(
    keys: &[TrustedKey],
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<TrustedKey>, TrustError> {
    check_limit(
        "maxFieldsPerRecord",
        context,
        keys.len(),
        limits.max_fields_per_record,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(keys.len());
    for (idx, key) in keys.iter().enumerate() {
        let path = format!("{context}[{idx}]");
        validate_id(&key.key_id, &format!("{path}.keyId"), limits)?;
        validate_id(&key.algorithm, &format!("{path}.algorithm"), limits)?;
        validate_digest(&key.key_digest, &format!("{path}.keyDigest"))?;
        if !seen.insert(key.key_id.as_str()) {
            return Err(TrustError::DuplicateId {
                kind: "keyId",
                id: key.key_id.clone(),
                context: context.to_owned(),
            });
        }
        out.push(key.clone());
    }
    sort_named_set(&mut out, |k| k.key_id.as_str(), context, budget)?;
    Ok(out)
}

fn canonicalize_string_set(
    items: &[String],
    kind: &'static str,
    context: &str,
    require_non_empty: bool,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<String>, TrustError> {
    if require_non_empty && items.is_empty() {
        return Err(TrustError::EmptyScopeSet {
            context: context.to_owned(),
        });
    }
    check_limit(
        "maxFieldsPerRecord",
        context,
        items.len(),
        limits.max_fields_per_record,
    )?;
    budget.charge(items.len(), context)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        validate_id(item, &format!("{context}[{idx}]"), limits)?;
        if !seen.insert(item.as_str()) {
            return Err(TrustError::DuplicateId {
                kind,
                id: item.clone(),
                context: context.to_owned(),
            });
        }
        out.push(item.clone());
    }
    out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(out)
}

fn canonicalize_digest_vec(
    digests: &[String],
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<String>, TrustError> {
    check_limit(
        "maxFieldsPerRecord",
        context,
        digests.len(),
        limits.max_fields_per_record,
    )?;
    budget.charge(digests.len(), context)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(digests.len());
    for (idx, digest) in digests.iter().enumerate() {
        validate_digest(digest, &format!("{context}[{idx}]"))?;
        if !seen.insert(digest.as_str()) {
            return Err(TrustError::DuplicateId {
                kind: "scopeDigest",
                id: digest.clone(),
                context: context.to_owned(),
            });
        }
        out.push(digest.clone());
    }
    out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(out)
}

fn canonicalize_enum_set<T: Copy>(
    items: &[T],
    wire_of: fn(T) -> &'static str,
    kind: &'static str,
    context: &str,
) -> Result<Vec<T>, TrustError> {
    if items.is_empty() {
        return Err(TrustError::EmptyScopeSet {
            context: context.to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for &item in items {
        let key = wire_of(item);
        if !seen.insert(key) {
            return Err(TrustError::DuplicateId {
                kind,
                id: key.to_owned(),
                context: context.to_owned(),
            });
        }
        out.push(item);
    }
    out.sort_by(|a, b| wire_of(*a).as_bytes().cmp(wire_of(*b).as_bytes()));
    Ok(out)
}

fn validate_optional_window(
    valid_from: Option<&str>,
    valid_until: Option<&str>,
    context: &str,
) -> Result<(), TrustError> {
    let from = valid_from
        .map(|s| UtcTimestamp::parse_in_context(s, &format!("{context}.validFrom")))
        .transpose()?;
    let until = valid_until
        .map(|s| UtcTimestamp::parse_in_context(s, &format!("{context}.validUntil")))
        .transpose()?;
    if let (Some(f), Some(u)) = (from, until) {
        let _ = ValidityWindow::new(f, u, context)?;
    }
    Ok(())
}

fn snapshot_payload_json_value(snapshot: &TrustSnapshot) -> Result<Value, TrustError> {
    let payload = CanonicalTrustSnapshotPayload {
        format: &snapshot.format,
        snapshot_id: &snapshot.snapshot_id,
        valid_from: &snapshot.valid_from,
        valid_until: &snapshot.valid_until,
        freshness_policy: snapshot.freshness_policy,
        require_pinned_snapshot_digest: snapshot.require_pinned_snapshot_digest,
        require_witness_expiry: snapshot.require_witness_expiry,
        authorities: &snapshot.authorities,
        revoked_issuers: &snapshot.revoked_issuers,
        revoked_key_ids: &snapshot.revoked_key_ids,
    };
    serde_json::to_value(&payload).map_err(|err| TrustError::InvalidShape(err.to_string()))
}

fn validate_id(value: &str, context: &str, limits: &EvidenceLimits) -> Result<(), TrustError> {
    validate_identifier(value, context, limits).map_err(|err| match err {
        crate::evidence::EvidenceError::EmptyIdentifier { context } => {
            TrustError::EmptyIdentifier { context }
        }
        crate::evidence::EvidenceError::LimitExceeded {
            limit,
            context,
            observed,
            max,
        } => TrustError::LimitExceeded {
            limit,
            context,
            observed,
            max,
        },
        other => TrustError::Evidence(other),
    })
}

fn validate_digest(value: &str, context: &str) -> Result<(), TrustError> {
    validate_digest_hex(value, context).map_err(|_| TrustError::InvalidDigestHex {
        context: context.to_owned(),
        value: value.to_owned(),
    })
}

fn check_limit(
    limit: &'static str,
    context: &str,
    observed: usize,
    max: usize,
) -> Result<(), TrustError> {
    if observed > max {
        return Err(TrustError::LimitExceeded {
            limit,
            context: context.to_owned(),
            observed,
            max,
        });
    }
    Ok(())
}

const fn authority_kind_wire(kind: AuthorityKind) -> &'static str {
    match kind {
        AuthorityKind::Reconstructed => "reconstructed",
        AuthorityKind::Attested => "attested",
    }
}

const fn layer_wire(layer: Layer) -> &'static str {
    match layer {
        Layer::Bronze => "bronze",
        Layer::Silver => "silver",
        Layer::Gold => "gold",
    }
}

const fn completeness_kind_wire(kind: CompletenessKind) -> &'static str {
    match kind {
        CompletenessKind::CompleteRange => "CompleteRange",
        CompletenessKind::CompleteRelation => "CompleteRelation",
        CompletenessKind::CompleteKeySet => "CompleteKeySet",
        CompletenessKind::SufficientStatistics => "SufficientStatistics",
        CompletenessKind::ResolutionHistory => "ResolutionHistory",
        CompletenessKind::EmptyCompleteRange => "EmptyCompleteRange",
    }
}
