//! This module owns publisher protected-unit resolution, certified per-unit
//! preaggregation, and checked exact contribution maps for frozen integer sums
//! (`RFC 12` §4, `DC04`, `U03`).
//!
//! **Safe intermediate state:** Resolved [`CheckedCellContributions`] maps stay
//! inside the trusted publisher. They do not implement `Serialize`, never leak
//! raw unit identifiers into unprivileged responses, and cannot authorize a
//! release on their own (joint residual membership analysis belongs to `U04`).
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_bundle::publisher::{
//!     AnalysisLimits, CellResolutionRequest, ContributionRecord, ExactContributionBounds,
//!     PreaggregationCertificate, PreaggregationMode, ProtectionUnitSpec, ReleaseVerdict,
//!     SourceFanout, UnitKeyValue, UnitMapping, UnitResolutionOutcome,
//!     resolve_cell_contributions,
//! };
//!
//! let unit_spec = ProtectionUnitSpec::new("domain.buyer", vec!["buyer_id".to_owned()])?;
//! let cut = "a".repeat(64);
//! let cert = PreaggregationCertificate::new(
//!     "cert-1",
//!     "ken.verifier/v1",
//!     unit_spec.clone(),
//!     "order_total",
//!     cut.clone(),
//! )?;
//! let records: Vec<ContributionRecord> = (1..=5)
//!     .map(|idx| ContributionRecord {
//!         grain_id: format!("order-{idx}"),
//!         mapping: UnitMapping::Resolved(BTreeMap::from([(
//!             "buyer_id".to_owned(),
//!             Some(UnitKeyValue::String("buyer-1".to_owned())),
//!         )])),
//!         contribution_minor_units: 5,
//!         source_fanout: SourceFanout::None,
//!     })
//!     .collect();
//! let req = CellResolutionRequest {
//!     cell_id: "cell-1".to_owned(),
//!     cut_digest: cut,
//!     measure_name: "order_total".to_owned(),
//!     time_basis: "EVENT_TIME".to_owned(),
//!     unit_spec,
//!     min_distinct_units: 5,
//!     bounds: ExactContributionBounds::new(0, 50)?,
//!     preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert),
//!     limits: AnalysisLimits {
//!         max_units: 1_000,
//!         max_cells: 64,
//!         max_bytes: 1_048_576,
//!         max_work_steps: 10_000,
//!     },
//!     records,
//! };
//! let outcome = resolve_cell_contributions(&req)?;
//! assert!(matches!(
//!     outcome,
//!     UnitResolutionOutcome::Blocked { verdict: ReleaseVerdict::Deny, .. }
//! ));
//! # Ok::<(), ken_bundle::publisher::UnitResolutionError>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, ExactInt, domain_digest_hex, encode_exact_int};
use ken_catalog::CheckedCatalogPair;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use super::authority::{PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseVerdict};
use super::policy::{AnalysisLimits, ContributionBounds, ReleasePolicy};

/// Domain separator for canonical trusted-publisher contribution map digests.
pub const CONTRIBUTION_MAP_DOMAIN: &str = "ken.publisher-contribution-map/v1";

/// Errors produced when a cell resolution configuration itself is structurally malformed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UnitResolutionError {
    /// Required identifier was empty, whitespace-only, or contained NUL.
    #[error("invalid unit-resolution identifier {field}: {detail}")]
    InvalidIdentifier {
        /// Field name that failed validation.
        field: &'static str,
        /// Explanation of the failure.
        detail: String,
    },
    /// Protection unit specification was empty or repeated a key field.
    #[error("invalid protection unit spec: {detail}")]
    InvalidUnitSpec {
        /// Explanation of the unit specification failure.
        detail: String,
    },
    /// Contribution bounds violated `min_minor_units < max_minor_units`.
    #[error(
        "invalid contribution bounds [{min_minor_units}, {max_minor_units}]: require min < max"
    )]
    InvalidBounds {
        /// Supplied inclusive minimum.
        min_minor_units: i128,
        /// Supplied inclusive maximum.
        max_minor_units: i128,
    },
    /// Minimum distinct unit threshold violated `k >= 2`.
    #[error("invalid minimum distinct units {found}: RFC 12 requires k >= 2")]
    InvalidThreshold {
        /// Supplied threshold value.
        found: u64,
    },
    /// Policy did not configure approved restricted aggregate rules or unit of protection.
    #[error("release policy does not approve restricted exact-sum unit resolution: {detail}")]
    RestrictedAggregateNotConfigured {
        /// Explanation of what is missing on the policy.
        detail: &'static str,
    },
    /// Canonical commitment hashing failed.
    #[error("canonical contribution map commitment failed: {0}")]
    Canon(#[from] CanonError),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawProtectionUnitSpec {
    domain: String,
    key_fields: Vec<String>,
}

/// Ordered protection-unit specification matching `ken.evidence-catalog/v1` `privacyUnit`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawProtectionUnitSpec", rename_all = "camelCase")]
pub struct ProtectionUnitSpec {
    domain: String,
    key_fields: Vec<String>,
}

impl TryFrom<RawProtectionUnitSpec> for ProtectionUnitSpec {
    type Error = UnitResolutionError;

    fn try_from(raw: RawProtectionUnitSpec) -> Result<Self, Self::Error> {
        Self::new(raw.domain, raw.key_fields)
    }
}

impl ProtectionUnitSpec {
    /// Extracts the declared ordered protection-unit tuple (`privacyUnit`) for `relation`
    /// from a verified [`CheckedCatalogPair`].
    ///
    /// # Errors
    ///
    /// Returns [`UnitResolutionError::InvalidUnitSpec`] if `relation` is absent from the
    /// companion catalog or its declared `privacyUnit` is invalid.
    pub fn from_catalog_relation(
        catalog_pair: &CheckedCatalogPair,
        relation: &str,
    ) -> Result<Self, UnitResolutionError> {
        let Some(rel_ev) = catalog_pair.relation_evidence(relation) else {
            return Err(UnitResolutionError::InvalidUnitSpec {
                detail: format!("relation {relation:?} not found in checked catalog pair"),
            });
        };
        let Some(privacy_unit) = &rel_ev.privacy_unit else {
            return Err(UnitResolutionError::InvalidUnitSpec {
                detail: format!("relation {relation:?} does not declare a privacyUnit"),
            });
        };
        Self::new(privacy_unit.domain.clone(), privacy_unit.key.clone())
    }

    /// Constructs a validated ordered protection-unit specification.
    ///
    /// Preserves the declared order of `key_fields`, rejecting empty domains,
    /// empty key tuples, empty field IDs, NUL bytes, and duplicate key components.
    ///
    /// # Errors
    ///
    /// Returns [`UnitResolutionError::InvalidUnitSpec`] on any violation.
    pub fn new(
        domain: impl Into<String>,
        key_fields: Vec<String>,
    ) -> Result<Self, UnitResolutionError> {
        let domain = domain.into();
        if domain.trim().is_empty() || domain.as_bytes().contains(&0) {
            return Err(UnitResolutionError::InvalidUnitSpec {
                detail: "unit domain must be non-empty without NUL bytes".to_owned(),
            });
        }
        if key_fields.is_empty() {
            return Err(UnitResolutionError::InvalidUnitSpec {
                detail: "unit key_fields must not be empty".to_owned(),
            });
        }
        let mut seen = BTreeSet::new();
        for field in &key_fields {
            if field.trim().is_empty() || field.as_bytes().contains(&0) {
                return Err(UnitResolutionError::InvalidUnitSpec {
                    detail: "unit key field ID must be non-empty without NUL bytes".to_owned(),
                });
            }
            if !seen.insert(field.as_str()) {
                return Err(UnitResolutionError::InvalidUnitSpec {
                    detail: format!("duplicate key component {field:?}"),
                });
            }
        }
        Ok(Self { domain, key_fields })
    }

    /// Scoped identity domain for this protection unit.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Ordered unique key field IDs forming the unit tuple.
    #[must_use]
    pub fn key_fields(&self) -> &[String] {
        &self.key_fields
    }
}

/// Exact scalar component inside a [`ProtectedUnitKey`].
///
/// Floats and `NULL` are excluded so unit key equality and ordering are exact.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnitKeyValue {
    /// UTF-8 string identifier (no NUL bytes).
    String(String),
    /// Exact signed 128-bit integer identifier.
    ExactInt(i128),
    /// Boolean component.
    Bool(bool),
}

impl UnitKeyValue {
    fn to_canonical_json(&self) -> Result<Value, UnitResolutionError> {
        match self {
            Self::String(s) => {
                if s.as_bytes().contains(&0) {
                    return Err(UnitResolutionError::InvalidIdentifier {
                        field: "unitKeyValue",
                        detail: "string key component must not contain NUL".to_owned(),
                    });
                }
                Ok(json!({ "kind": "string", "value": s }))
            }
            Self::ExactInt(i) => {
                let exact = ExactInt::parse(&i.to_string())?;
                Ok(json!({ "kind": "exact_int", "value": encode_exact_int(&exact) }))
            }
            Self::Bool(b) => Ok(json!({ "kind": "bool", "value": b })),
        }
    }
}

/// Canonical ordered identity of one distinct protected unit inside the trusted publisher.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtectedUnitKey {
    domain: String,
    components: Vec<UnitKeyValue>,
}

impl ProtectedUnitKey {
    /// Constructs a validated ordered protected-unit key.
    ///
    /// # Errors
    ///
    /// Returns [`UnitResolutionError::InvalidUnitSpec`] if `domain` is empty/invalid,
    /// `components` is empty, or any string component contains NUL.
    pub fn new(
        domain: impl Into<String>,
        components: Vec<UnitKeyValue>,
    ) -> Result<Self, UnitResolutionError> {
        let domain = domain.into();
        if domain.trim().is_empty() || domain.as_bytes().contains(&0) {
            return Err(UnitResolutionError::InvalidUnitSpec {
                detail: "protected unit key domain must be non-empty without NUL".to_owned(),
            });
        }
        if components.is_empty() {
            return Err(UnitResolutionError::InvalidUnitSpec {
                detail: "protected unit key components must not be empty".to_owned(),
            });
        }
        for comp in &components {
            if let UnitKeyValue::String(s) = comp
                && s.as_bytes().contains(&0)
            {
                return Err(UnitResolutionError::InvalidUnitSpec {
                    detail: "protected unit key component must not contain NUL".to_owned(),
                });
            }
        }
        Ok(Self { domain, components })
    }

    /// Scoped identity domain for this key.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Ordered key components.
    #[must_use]
    pub fn components(&self) -> &[UnitKeyValue] {
        &self.components
    }
}

/// Exact inclusive integer minor-unit contribution interval `[min_minor_units, max_minor_units]`
/// supporting negative bounds and integers above the IEEE-754 safe JavaScript range (`2^53 - 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactContributionBounds {
    min_minor_units: i128,
    max_minor_units: i128,
}

impl ExactContributionBounds {
    /// Constructs validated exact bounds requiring `min_minor_units < max_minor_units`.
    ///
    /// # Errors
    ///
    /// Returns [`UnitResolutionError::InvalidBounds`] when `min_minor_units >= max_minor_units`.
    pub const fn new(
        min_minor_units: i128,
        max_minor_units: i128,
    ) -> Result<Self, UnitResolutionError> {
        if min_minor_units >= max_minor_units {
            return Err(UnitResolutionError::InvalidBounds {
                min_minor_units,
                max_minor_units,
            });
        }
        Ok(Self {
            min_minor_units,
            max_minor_units,
        })
    }

    /// Inclusive minimum contribution in integer minor units.
    #[must_use]
    pub const fn min_minor_units(&self) -> i128 {
        self.min_minor_units
    }

    /// Inclusive maximum contribution in integer minor units.
    #[must_use]
    pub const fn max_minor_units(&self) -> i128 {
        self.max_minor_units
    }

    /// Returns `true` iff `value` lies within `[min_minor_units, max_minor_units]`.
    #[must_use]
    pub const fn contains(&self, value: i128) -> bool {
        value >= self.min_minor_units && value <= self.max_minor_units
    }
}

impl From<ContributionBounds> for ExactContributionBounds {
    fn from(bounds: ContributionBounds) -> Self {
        Self {
            min_minor_units: i128::from(bounds.min_minor_units()),
            max_minor_units: i128::from(bounds.max_minor_units()),
        }
    }
}

/// Certificate authorizing exact per-unit summation across distinct input grains
/// before checking unit bounds and counting distinct units (`RFC 12` §4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreaggregationCertificate {
    certificate_id: String,
    verifier: String,
    unit_spec: ProtectionUnitSpec,
    measure_name: String,
    cut_digest: String,
}

impl PreaggregationCertificate {
    /// Constructs a validated per-unit preaggregation certificate.
    ///
    /// # Errors
    ///
    /// Returns [`UnitResolutionError::InvalidIdentifier`] if any string binding is empty or contains NUL.
    pub fn new(
        certificate_id: impl Into<String>,
        verifier: impl Into<String>,
        unit_spec: ProtectionUnitSpec,
        measure_name: impl Into<String>,
        cut_digest: impl Into<String>,
    ) -> Result<Self, UnitResolutionError> {
        let certificate_id = certificate_id.into();
        let verifier = verifier.into();
        let measure_name = measure_name.into();
        let cut_digest = cut_digest.into();
        validate_non_empty("certificateId", &certificate_id)?;
        validate_non_empty("verifier", &verifier)?;
        validate_non_empty("measureName", &measure_name)?;
        validate_non_empty("cutDigest", &cut_digest)?;
        Ok(Self {
            certificate_id,
            verifier,
            unit_spec,
            measure_name,
            cut_digest,
        })
    }

    /// Certificate identifier.
    #[must_use]
    pub fn certificate_id(&self) -> &str {
        &self.certificate_id
    }

    /// Verifier that attested this preaggregation step.
    #[must_use]
    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    /// Ordered protection-unit specification bound to this certificate.
    #[must_use]
    pub const fn unit_spec(&self) -> &ProtectionUnitSpec {
        &self.unit_spec
    }

    /// Exact measure name bound to this certificate.
    #[must_use]
    pub fn measure_name(&self) -> &str {
        &self.measure_name
    }

    /// Exact cut digest bound to this certificate.
    #[must_use]
    pub fn cut_digest(&self) -> &str {
        &self.cut_digest
    }
}

/// Whether multiple source grains for one protected unit may be summed before bound checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreaggregationMode {
    /// Strict one-record-per-unit mode; any repeated unit violates the rule (`Deny`).
    OneRecordPerUnit,
    /// Certified per-unit summation across distinct input grains (`RFC 12` §4.2).
    /// Duplicate input grains for the same unit are still rejected as fan-out (`Deny`).
    CertifiedPerUnitSum(PreaggregationCertificate),
}

/// Unit-mapping state carried by one input record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitMapping {
    /// Record supplies field values for the ordered protection unit key (`None` = SQL `NULL`).
    Resolved(BTreeMap<String, Option<UnitKeyValue>>),
    /// Mapping from input grain to protection unit is unknown or unestablished (`Review`).
    Unresolved {
        /// Diagnostic detail for trusted publisher audit logs.
        detail: String,
    },
}

/// Known join or source fan-out state reported on an input record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFanout {
    /// No known source or join fan-out.
    None,
    /// Known row inflation from a join or uncertified fan-out (`Deny`).
    KnownFanout {
        /// Diagnostic detail for trusted publisher audit logs.
        detail: String,
    },
}

/// One private input record inside a candidate restricted-sum cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContributionRecord {
    /// Source grain identifier (e.g. order ID) used to detect duplicate row fan-out.
    pub grain_id: String,
    /// Mapping from this source record to the declared protection unit.
    pub mapping: UnitMapping,
    /// Exact integer minor-unit contribution of this record.
    pub contribution_minor_units: i128,
    /// Known source/join fan-out annotation.
    pub source_fanout: SourceFanout,
}

/// Inputs for resolving one candidate restricted exact-sum cell into a checked unit map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellResolutionRequest {
    /// Candidate cell identifier.
    pub cell_id: String,
    /// Exact committed cut digest pinning the frozen population.
    pub cut_digest: String,
    /// Exact additive integer measure name.
    pub measure_name: String,
    /// Single declared time basis (e.g. `"EVENT_TIME"`).
    pub time_basis: String,
    /// Ordered protection-unit specification.
    pub unit_spec: ProtectionUnitSpec,
    /// Policy minimum distinct protected units (`k >= 2`).
    pub min_distinct_units: u64,
    /// Common inclusive exact contribution interval `[l, u]` with `l < u`.
    pub bounds: ExactContributionBounds,
    /// Whether certified per-unit preaggregation is authorized.
    pub preaggregation: PreaggregationMode,
    /// Bounded analysis limits (checked before allocation and during resolution).
    pub limits: AnalysisLimits,
    /// Private input records belonging to this candidate cell.
    pub records: Vec<ContributionRecord>,
}

impl CellResolutionRequest {
    /// Builds a [`CellResolutionRequest`] inheriting `min_distinct_units`, `bounds`, and
    /// `limits` from a validated `ken.release-policy/v1` [`ReleasePolicy`] for single-field
    /// `unitOfProtection` declarations.
    ///
    /// For composite protection-unit tuples (`key_fields.len() > 1`) or domain-named
    /// `unitOfProtection` bindings, use [`Self::from_policy_and_catalog`], which binds the
    /// complete `(domain, ordered key)` tuple to the catalog's declared `privacyUnit`.
    ///
    /// # Errors
    ///
    /// Returns [`UnitResolutionError::RestrictedAggregateNotConfigured`] if `policy` does not
    /// configure `restrictedAggregate` or `unitOfProtection`, or if `unit_spec` disagrees with
    /// the policy's declared `unitOfProtection` or `identityDomains`.
    #[expect(
        clippy::too_many_arguments,
        reason = "binds all explicit cell coordinates and records to a validated ReleasePolicy"
    )]
    pub fn from_policy(
        policy: &ReleasePolicy,
        cell_id: impl Into<String>,
        cut_digest: impl Into<String>,
        measure_name: impl Into<String>,
        time_basis: impl Into<String>,
        unit_spec: ProtectionUnitSpec,
        preaggregation: PreaggregationMode,
        records: Vec<ContributionRecord>,
    ) -> Result<Self, UnitResolutionError> {
        let Some(rules) = policy.restricted_aggregate() else {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "policy does not declare restrictedAggregate rules",
            });
        };
        let Some(unit_name) = policy.unit_of_protection() else {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "policy does not declare unitOfProtection",
            });
        };
        if !policy.spec().identity_domains.is_empty()
            && !policy.spec().identity_domains.contains(unit_spec.domain())
        {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "unit_spec domain is not in policy identityDomains",
            });
        }
        let matches_single_field =
            unit_spec.key_fields().len() == 1 && unit_spec.key_fields()[0] == unit_name;
        if !matches_single_field {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "unit_spec key tuple must match policy unitOfProtection exactly (use from_policy_and_catalog for composite privacyUnit tuples)",
            });
        }
        Ok(Self {
            cell_id: cell_id.into(),
            cut_digest: cut_digest.into(),
            measure_name: measure_name.into(),
            time_basis: time_basis.into(),
            unit_spec,
            min_distinct_units: rules.min_distinct_units(),
            bounds: ExactContributionBounds::from(rules.contribution_bounds()),
            preaggregation,
            limits: policy.analysis_limits(),
            records,
        })
    }

    /// Builds a [`CellResolutionRequest`] bound to both a validated [`ReleasePolicy`] and a
    /// [`CheckedCatalogPair`], validating the complete `(domain, ordered key_fields)` tuple
    /// against `relation`'s declared `privacyUnit` (`RFC 12` §4).
    ///
    /// # Errors
    ///
    /// Returns [`UnitResolutionError::RestrictedAggregateNotConfigured`] if `policy` does not
    /// approve restricted aggregates, `catalog_pair` digests disagree with `policy`, or
    /// `unit_spec` does not exactly match the catalog relation's declared `privacyUnit`.
    #[expect(
        clippy::too_many_arguments,
        reason = "binds cell coordinates, policy, catalog pair, and records explicitly"
    )]
    pub fn from_policy_and_catalog(
        policy: &ReleasePolicy,
        catalog_pair: &CheckedCatalogPair,
        relation: &str,
        cell_id: impl Into<String>,
        cut_digest: impl Into<String>,
        measure_name: impl Into<String>,
        time_basis: impl Into<String>,
        unit_spec: ProtectionUnitSpec,
        preaggregation: PreaggregationMode,
        records: Vec<ContributionRecord>,
    ) -> Result<Self, UnitResolutionError> {
        let Some(rules) = policy.restricted_aggregate() else {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "policy does not declare restrictedAggregate rules",
            });
        };
        let Some(unit_name) = policy.unit_of_protection() else {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "policy does not declare unitOfProtection",
            });
        };
        if catalog_pair.base_digest() != policy.catalog_pair().base_catalog_digest()
            || catalog_pair.companion_digest() != policy.catalog_pair().sidecar_digest()
        {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "catalog_pair digests disagree with policy catalogPair",
            });
        }
        let declared = ProtectionUnitSpec::from_catalog_relation(catalog_pair, relation)?;
        if unit_spec != declared {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "unit_spec disagrees with catalog relation privacyUnit domain or ordered key tuple",
            });
        }
        if !policy.spec().identity_domains.is_empty()
            && !policy.spec().identity_domains.contains(unit_spec.domain())
        {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "catalog privacyUnit domain is not in policy identityDomains",
            });
        }
        let policy_matches_declared = unit_spec.domain() == unit_name
            || (unit_spec.key_fields().len() == 1 && unit_spec.key_fields()[0] == unit_name)
            || unit_spec.key_fields().join(",") == unit_name;
        if !policy_matches_declared {
            return Err(UnitResolutionError::RestrictedAggregateNotConfigured {
                detail: "catalog privacyUnit does not bind policy unitOfProtection",
            });
        }
        Ok(Self {
            cell_id: cell_id.into(),
            cut_digest: cut_digest.into(),
            measure_name: measure_name.into(),
            time_basis: time_basis.into(),
            unit_spec,
            min_distinct_units: rules.min_distinct_units(),
            bounds: ExactContributionBounds::from(rules.contribution_bounds()),
            preaggregation,
            limits: policy.analysis_limits(),
            records,
        })
    }
}

/// Internal trusted-publisher audit reason explaining why cell resolution blocked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnitResolutionReason {
    /// Record lacked one or more required key fields or supplied `NULL` (`Review`).
    MissingUnitKey {
        /// Key field ID that was absent or `NULL`.
        field_id: String,
    },
    /// Record explicitly had an unestablished grain-to-unit mapping (`Review`).
    UnresolvedUnitMapping {
        /// Diagnostic detail.
        detail: String,
    },
    /// Record carried a known source or join fan-out (`Deny`).
    KnownFanout {
        /// Diagnostic detail.
        detail: String,
    },
    /// Same input grain appeared more than once for a protected unit (`Deny`).
    DuplicateGrainFanout {
        /// Count of duplicate grain occurrences detected.
        duplicate_count: usize,
    },
    /// Protected unit contributed more than once without certified preaggregation (`Deny`).
    DuplicateUnitContribution {
        /// Count of duplicate unit records detected.
        duplicate_count: usize,
    },
    /// Preaggregation certificate did not bind the exact unit spec, measure, and cut (`Deny`).
    InvalidPreaggregationCertificate {
        /// Reason the certificate binding failed.
        detail: String,
    },
    /// A unit's exact contribution fell outside the inclusive policy interval `[l, u]` (`Deny`).
    ContributionOutOfRange {
        /// Inclusive policy minimum.
        min_minor_units: i128,
        /// Inclusive policy maximum.
        max_minor_units: i128,
        /// Count of units violating the bounds.
        violating_unit_count: usize,
    },
    /// Distinct resolved unit count fell below policy minimum `k` (`Deny`).
    InsufficientDistinctUnits {
        /// Distinct resolved units counted.
        observed_distinct_units: usize,
        /// Policy minimum distinct units required.
        min_required_units: u64,
    },
    /// Analysis exceeded configured `max_units` or `max_work_steps` without truncating (`Review`).
    WorkBudgetExceeded {
        /// Limit name (`"maxUnits"` or `"maxWorkSteps"`).
        limit: &'static str,
        /// Observed count or work steps.
        observed: u64,
        /// Configured limit.
        max: u64,
    },
    /// Exact `i128` summation overflowed (`Review`).
    ArithmeticOverflow {
        /// Context where overflow occurred (`"per_unit_sum"` or `"cell_total"`).
        context: &'static str,
    },
}

impl UnitResolutionReason {
    /// Returns `true` if this reason is a known rule prohibition (`Deny`), or `false` for `Review`.
    #[must_use]
    pub const fn is_deny(&self) -> bool {
        matches!(
            self,
            Self::KnownFanout { .. }
                | Self::DuplicateGrainFanout { .. }
                | Self::DuplicateUnitContribution { .. }
                | Self::InvalidPreaggregationCertificate { .. }
                | Self::ContributionOutOfRange { .. }
                | Self::InsufficientDistinctUnits { .. }
        )
    }
}

/// Private trusted-publisher contribution map for one checked candidate cell (`U03`).
///
/// Deliberately omits `Serialize` and keeps its internal unit map private so raw
/// protected unit identities cannot leak across the release boundary. Passing U03
/// feeds `U04` residual membership analysis and never authorizes publication alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCellContributions {
    cell_id: String,
    cut_digest: String,
    measure_name: String,
    time_basis: String,
    unit_spec: ProtectionUnitSpec,
    min_distinct_units: u64,
    bounds: ExactContributionBounds,
    contributions: BTreeMap<ProtectedUnitKey, i128>,
    cell_total_minor_units: i128,
    input_record_count: usize,
    preaggregated_unit_count: usize,
    map_digest: String,
}

impl CheckedCellContributions {
    /// Candidate cell identifier.
    #[must_use]
    pub fn cell_id(&self) -> &str {
        &self.cell_id
    }

    /// Exact committed cut digest pinning this cell's population.
    #[must_use]
    pub fn cut_digest(&self) -> &str {
        &self.cut_digest
    }

    /// Exact additive measure name.
    #[must_use]
    pub fn measure_name(&self) -> &str {
        &self.measure_name
    }

    /// Single declared time basis.
    #[must_use]
    pub fn time_basis(&self) -> &str {
        &self.time_basis
    }

    /// Ordered protection-unit specification.
    #[must_use]
    pub const fn unit_spec(&self) -> &ProtectionUnitSpec {
        &self.unit_spec
    }

    /// Policy minimum distinct units (`k >= 2`).
    #[must_use]
    pub const fn min_distinct_units(&self) -> u64 {
        self.min_distinct_units
    }

    /// Checked inclusive exact contribution interval.
    #[must_use]
    pub const fn bounds(&self) -> ExactContributionBounds {
        self.bounds
    }

    /// Number of distinct resolved protected units in this cell.
    #[must_use]
    pub fn distinct_unit_count(&self) -> usize {
        self.contributions.len()
    }

    /// Exact integer minor-unit sum across all distinct units in this cell.
    #[must_use]
    pub const fn cell_total_minor_units(&self) -> i128 {
        self.cell_total_minor_units
    }

    /// Total source records resolved into this cell.
    #[must_use]
    pub const fn input_record_count(&self) -> usize {
        self.input_record_count
    }

    /// Number of units whose contribution combined multiple certified source grains.
    #[must_use]
    pub const fn preaggregated_unit_count(&self) -> usize {
        self.preaggregated_unit_count
    }

    /// Canonical SHA-256 hex digest of this checked contribution map (shuffle-invariant).
    #[must_use]
    pub fn map_digest(&self) -> &str {
        &self.map_digest
    }

    /// Trusted-publisher lookup of one unit's checked contribution.
    #[must_use]
    pub fn contribution_of(&self, unit: &ProtectedUnitKey) -> Option<i128> {
        self.contributions.get(unit).copied()
    }

    /// Trusted-publisher read-only view of the checked per-unit contribution map
    /// for downstream residual membership class analysis (`U04`).
    #[must_use]
    pub const fn unit_contributions(&self) -> &BTreeMap<ProtectedUnitKey, i128> {
        &self.contributions
    }

    /// Clones this checked contribution map under a deterministic scoped modeling ID
    /// (and optional attested equivalent cut digest) for joint release evaluation (`U08`),
    /// leaving unit contributions, bounds, measure, and map digest untouched.
    #[must_use]
    pub(crate) fn for_release_modeling(
        &self,
        scoped_cell_id: String,
        normalized_cut_digest: Option<String>,
    ) -> Self {
        let mut cloned = self.clone();
        cloned.cell_id = scoped_cell_id;
        if let Some(cut) = normalized_cut_digest {
            cloned.cut_digest = cut;
        }
        cloned
    }

    /// Reconstructs and cryptographically verifies a [`CheckedCellContributions`] loaded
    /// from protected publisher storage (`U09`), recomputing its exact total and canonical
    /// `ken.publisher-contribution-map/v1` digest and validating every unit bound and `k` rule.
    #[expect(
        clippy::too_many_arguments,
        reason = "reconstructs and verifies all immutable fields of CheckedCellContributions from private storage"
    )]
    pub(crate) fn reconstruct_verified(
        cell_id: String,
        cut_digest: String,
        measure_name: String,
        time_basis: String,
        unit_spec: &ProtectionUnitSpec,
        min_distinct_units: u64,
        bounds: ExactContributionBounds,
        contributions: BTreeMap<ProtectedUnitKey, i128>,
        input_record_count: usize,
        preaggregated_unit_count: usize,
        expected_map_digest: &str,
    ) -> Result<Self, UnitResolutionError> {
        validate_non_empty("cellId", &cell_id)?;
        validate_non_empty("cutDigest", &cut_digest)?;
        validate_non_empty("measureName", &measure_name)?;
        validate_non_empty("timeBasis", &time_basis)?;
        let validated_spec =
            ProtectionUnitSpec::new(unit_spec.domain(), unit_spec.key_fields().to_vec())?;
        let validated_bounds =
            ExactContributionBounds::new(bounds.min_minor_units(), bounds.max_minor_units())?;
        if min_distinct_units < 2 {
            return Err(UnitResolutionError::InvalidThreshold {
                found: min_distinct_units,
            });
        }
        let distinct_units = u64::try_from(contributions.len()).unwrap_or(u64::MAX);
        if distinct_units < min_distinct_units {
            return Err(UnitResolutionError::InvalidIdentifier {
                field: "contributions",
                detail: format!(
                    "stored distinct unit count {distinct_units} was below min_distinct_units {min_distinct_units}"
                ),
            });
        }
        let mut cell_total_minor_units: i128 = 0;
        for (unit, amount) in &contributions {
            if unit.domain() != validated_spec.domain()
                || unit.components().len() != validated_spec.key_fields().len()
            {
                return Err(UnitResolutionError::InvalidUnitSpec {
                    detail: "stored unit key disagreed with protection unit spec".to_owned(),
                });
            }
            if !validated_bounds.contains(*amount) {
                return Err(UnitResolutionError::InvalidBounds {
                    min_minor_units: validated_bounds.min_minor_units(),
                    max_minor_units: validated_bounds.max_minor_units(),
                });
            }
            cell_total_minor_units =
                cell_total_minor_units.checked_add(*amount).ok_or_else(|| {
                    UnitResolutionError::InvalidIdentifier {
                        field: "cellTotal",
                        detail: "stored cell total overflowed i128".to_owned(),
                    }
                })?;
        }
        let map_digest = compute_contribution_map_digest_from_fields(
            &cell_id,
            &cut_digest,
            &measure_name,
            &time_basis,
            &validated_spec,
            min_distinct_units,
            validated_bounds,
            &contributions,
            cell_total_minor_units,
        )?;
        if map_digest != expected_map_digest {
            return Err(UnitResolutionError::InvalidIdentifier {
                field: "mapDigest",
                detail: format!(
                    "recomputed map digest {map_digest} disagreed with stored digest {expected_map_digest}"
                ),
            });
        }
        Ok(Self {
            cell_id,
            cut_digest,
            measure_name,
            time_basis,
            unit_spec: validated_spec,
            min_distinct_units,
            bounds: validated_bounds,
            contributions,
            cell_total_minor_units,
            input_record_count,
            preaggregated_unit_count,
            map_digest,
        })
    }
}

/// Outcome of `U03` per-cell protected-unit resolution.
///
/// Neither variant authorizes release on its own: [`Self::Checked`] supplies a
/// verified private map to `U04` joint analysis, while [`Self::Blocked`] halts
/// with `Deny` (winning over `Review`) or `Review`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum UnitResolutionOutcome {
    /// Cell resolved cleanly to distinct units within bounds and `k` threshold.
    Checked(Box<CheckedCellContributions>),
    /// Cell failed unit resolution, preaggregation, bounds, fan-out, or budget checks.
    Blocked {
        /// Trusted publisher verdict (`Deny` prevails over `Review`).
        verdict: ReleaseVerdict,
        /// Ordered, deduplicated internal audit reasons (never exposed to unprivileged callers).
        reasons: Vec<UnitResolutionReason>,
        /// Uniform unprivileged status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
    },
}

/// Resolves input records for one candidate exact-sum cell to distinct protected units,
/// verifying ordered unit keys, certified preaggregation, fan-out absence, exact bounds,
/// minimum distinct units `k >= 2`, and bounded analysis work (`RFC 12` §4, `DC04`, `U03`).
///
/// # Errors
///
/// Returns [`UnitResolutionError`] if the request configuration itself is structurally
/// malformed (empty identifiers, `k < 2`, or `min >= max`).
pub fn resolve_cell_contributions(
    request: &CellResolutionRequest,
) -> Result<UnitResolutionOutcome, UnitResolutionError> {
    validate_request_config(request)?;

    let mut acc = ResolutionAccumulator::new(request);
    acc.check_certificate(request);
    acc.ingest_records(request)?;
    let cell_total = acc.check_bounds_threshold_and_total(request);

    if !acc.reasons.is_empty() {
        return Ok(acc.into_blocked());
    }

    let checked = acc.into_checked(request, cell_total)?;
    Ok(UnitResolutionOutcome::Checked(Box::new(checked)))
}

fn validate_request_config(request: &CellResolutionRequest) -> Result<(), UnitResolutionError> {
    validate_non_empty("cellId", &request.cell_id)?;
    validate_non_empty("cutDigest", &request.cut_digest)?;
    validate_non_empty("measureName", &request.measure_name)?;
    validate_non_empty("timeBasis", &request.time_basis)?;
    if request.min_distinct_units < 2 {
        return Err(UnitResolutionError::InvalidThreshold {
            found: request.min_distinct_units,
        });
    }
    let _ = ProtectionUnitSpec::new(
        request.unit_spec.domain(),
        request.unit_spec.key_fields().to_vec(),
    )?;
    let _ = ExactContributionBounds::new(
        request.bounds.min_minor_units(),
        request.bounds.max_minor_units(),
    )?;
    for record in &request.records {
        validate_non_empty("record.grainId", &record.grain_id)?;
    }
    Ok(())
}

fn validate_non_empty(field: &'static str, value: &str) -> Result<(), UnitResolutionError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(UnitResolutionError::InvalidIdentifier {
            field,
            detail: "must be non-empty without NUL bytes".to_owned(),
        });
    }
    Ok(())
}

struct UnitAccumulator {
    total_minor_units: i128,
    record_count: usize,
    overflowed: bool,
}

struct ResolutionAccumulator {
    units: BTreeMap<ProtectedUnitKey, UnitAccumulator>,
    seen_grains: BTreeMap<String, Option<ProtectedUnitKey>>,
    reasons: BTreeSet<UnitResolutionReason>,
    unresolved_count: usize,
    duplicate_unit_count: usize,
    duplicate_grain_count: usize,
    work_steps: u64,
    bytes_used: usize,
    max_units: usize,
    max_bytes: usize,
    max_work_steps: u64,
    preagg_allowed: bool,
}

impl ResolutionAccumulator {
    fn new(request: &CellResolutionRequest) -> Self {
        let preagg_allowed = matches!(
            request.preaggregation,
            PreaggregationMode::CertifiedPerUnitSum(_)
        );
        Self {
            units: BTreeMap::new(),
            seen_grains: BTreeMap::new(),
            reasons: BTreeSet::new(),
            unresolved_count: 0,
            duplicate_unit_count: 0,
            duplicate_grain_count: 0,
            work_steps: 0,
            bytes_used: 0,
            max_units: request.limits.max_units,
            max_bytes: request.limits.max_bytes,
            max_work_steps: request.limits.max_work_steps,
            preagg_allowed,
        }
    }

    fn charge_work(&mut self, steps: u64) -> bool {
        let next = self.work_steps.saturating_add(steps);
        if next > self.max_work_steps {
            self.reasons
                .insert(UnitResolutionReason::WorkBudgetExceeded {
                    limit: "maxWorkSteps",
                    observed: next,
                    max: self.max_work_steps,
                });
            return false;
        }
        self.work_steps = next;
        true
    }

    fn charge_bytes(&mut self, bytes: usize) -> bool {
        let next = self.bytes_used.saturating_add(bytes);
        if next > self.max_bytes {
            self.reasons
                .insert(UnitResolutionReason::WorkBudgetExceeded {
                    limit: "maxBytes",
                    observed: u64::try_from(next).unwrap_or(u64::MAX),
                    max: u64::try_from(self.max_bytes).unwrap_or(u64::MAX),
                });
            return false;
        }
        self.bytes_used = next;
        true
    }

    fn check_certificate(&mut self, request: &CellResolutionRequest) {
        let PreaggregationMode::CertifiedPerUnitSum(cert) = &request.preaggregation else {
            return;
        };
        if cert.unit_spec() != &request.unit_spec {
            self.preagg_allowed = false;
            self.reasons
                .insert(UnitResolutionReason::InvalidPreaggregationCertificate {
                    detail: "certificate unit_spec does not match cell unit_spec".to_owned(),
                });
        }
        if cert.measure_name() != request.measure_name {
            self.preagg_allowed = false;
            self.reasons
                .insert(UnitResolutionReason::InvalidPreaggregationCertificate {
                    detail: "certificate measure_name does not match cell measure_name".to_owned(),
                });
        }
        if cert.cut_digest() != request.cut_digest {
            self.preagg_allowed = false;
            self.reasons
                .insert(UnitResolutionReason::InvalidPreaggregationCertificate {
                    detail: "certificate cut_digest does not match cell cut_digest".to_owned(),
                });
        }
    }

    fn ingest_records(
        &mut self,
        request: &CellResolutionRequest,
    ) -> Result<(), UnitResolutionError> {
        let total_records_u64 = u64::try_from(request.records.len()).unwrap_or(u64::MAX);
        if total_records_u64 > self.max_work_steps {
            self.reasons
                .insert(UnitResolutionReason::WorkBudgetExceeded {
                    limit: "maxWorkSteps",
                    observed: total_records_u64,
                    max: self.max_work_steps,
                });
            return Ok(());
        }

        let header_bytes = request
            .cell_id
            .len()
            .saturating_add(request.cut_digest.len())
            .saturating_add(request.measure_name.len())
            .saturating_add(request.time_basis.len())
            .saturating_add(request.unit_spec.domain().len());
        if !self.charge_bytes(header_bytes) {
            return Ok(());
        }

        for record in &request.records {
            if !self.charge_work(1) {
                break;
            }
            if !self.charge_bytes(estimate_record_bytes(record, &request.unit_spec)) {
                break;
            }
            if let SourceFanout::KnownFanout { detail } = &record.source_fanout {
                self.reasons.insert(UnitResolutionReason::KnownFanout {
                    detail: detail.clone(),
                });
            }
            if let Some(prev_unit) = self.seen_grains.get(&record.grain_id).cloned() {
                self.duplicate_grain_count = self.duplicate_grain_count.saturating_add(1);
                if let Some(prev_key) = prev_unit
                    && !self.preagg_allowed
                    && let Some(curr_key) = self.extract_unit_key(record, &request.unit_spec)?
                    && curr_key == prev_key
                {
                    self.duplicate_unit_count = self.duplicate_unit_count.saturating_add(1);
                }
                continue;
            }
            let Some(unit_key) = self.extract_unit_key(record, &request.unit_spec)? else {
                self.seen_grains.insert(record.grain_id.clone(), None);
                self.unresolved_count = self.unresolved_count.saturating_add(1);
                continue;
            };
            if !self.units.contains_key(&unit_key) && self.units.len() >= self.max_units {
                let observed =
                    u64::try_from(self.units.len().saturating_add(1)).unwrap_or(u64::MAX);
                let max = u64::try_from(self.max_units).unwrap_or(u64::MAX);
                self.reasons
                    .insert(UnitResolutionReason::WorkBudgetExceeded {
                        limit: "maxUnits",
                        observed,
                        max,
                    });
                break;
            }
            self.record_unit_contribution(unit_key, record);
        }

        if self.duplicate_unit_count > 0 {
            self.reasons
                .insert(UnitResolutionReason::DuplicateUnitContribution {
                    duplicate_count: self.duplicate_unit_count,
                });
        }
        if self.duplicate_grain_count > 0 {
            self.reasons
                .insert(UnitResolutionReason::DuplicateGrainFanout {
                    duplicate_count: self.duplicate_grain_count,
                });
        }
        Ok(())
    }

    fn extract_unit_key(
        &mut self,
        record: &ContributionRecord,
        spec: &ProtectionUnitSpec,
    ) -> Result<Option<ProtectedUnitKey>, UnitResolutionError> {
        let fields_map = match &record.mapping {
            UnitMapping::Resolved(map) => map,
            UnitMapping::Unresolved { detail } => {
                self.reasons
                    .insert(UnitResolutionReason::UnresolvedUnitMapping {
                        detail: detail.clone(),
                    });
                return Ok(None);
            }
        };

        let mut components = Vec::with_capacity(spec.key_fields().len());
        let mut missing = false;
        for field_id in spec.key_fields() {
            if let Some(val) = fields_map.get(field_id).and_then(Option::as_ref) {
                components.push(val.clone());
            } else {
                self.reasons.insert(UnitResolutionReason::MissingUnitKey {
                    field_id: field_id.clone(),
                });
                missing = true;
            }
        }
        if missing {
            return Ok(None);
        }
        Ok(Some(ProtectedUnitKey::new(spec.domain(), components)?))
    }

    fn record_unit_contribution(
        &mut self,
        unit_key: ProtectedUnitKey,
        record: &ContributionRecord,
    ) {
        self.seen_grains
            .insert(record.grain_id.clone(), Some(unit_key.clone()));
        if let Some(entry) = self.units.get_mut(&unit_key) {
            if !self.preagg_allowed {
                self.duplicate_unit_count = self.duplicate_unit_count.saturating_add(1);
                return;
            }
            if let Some(sum) = entry
                .total_minor_units
                .checked_add(record.contribution_minor_units)
            {
                entry.total_minor_units = sum;
                entry.record_count = entry.record_count.saturating_add(1);
            } else {
                entry.overflowed = true;
                self.reasons
                    .insert(UnitResolutionReason::ArithmeticOverflow {
                        context: "per_unit_sum",
                    });
            }
        } else {
            self.units.insert(
                unit_key,
                UnitAccumulator {
                    total_minor_units: record.contribution_minor_units,
                    record_count: 1,
                    overflowed: false,
                },
            );
        }
    }

    fn check_bounds_threshold_and_total(&mut self, request: &CellResolutionRequest) -> i128 {
        let hit_budget = self
            .reasons
            .iter()
            .any(|r| matches!(r, UnitResolutionReason::WorkBudgetExceeded { .. }));
        // In CertifiedPerUnitSum mode, unresolved records or budget stops leave per-unit
        // sums incomplete (an unresolved record could change a unit's final sum), so only
        // assert bounds violations when sums are complete and non-overflowed.
        let totals_complete = !self.preagg_allowed || (self.unresolved_count == 0 && !hit_budget);

        let mut out_of_range = 0usize;
        let mut cell_total = 0i128;
        let mut total_overflowed = false;
        for entry in self.units.values() {
            if totals_complete
                && !entry.overflowed
                && !request.bounds.contains(entry.total_minor_units)
            {
                out_of_range = out_of_range.saturating_add(1);
            }
            if !total_overflowed {
                if let Some(sum) = cell_total.checked_add(entry.total_minor_units) {
                    cell_total = sum;
                } else {
                    total_overflowed = true;
                    self.reasons
                        .insert(UnitResolutionReason::ArithmeticOverflow {
                            context: "cell_total",
                        });
                }
            }
        }
        if out_of_range > 0 {
            self.reasons
                .insert(UnitResolutionReason::ContributionOutOfRange {
                    min_minor_units: request.bounds.min_minor_units(),
                    max_minor_units: request.bounds.max_minor_units(),
                    violating_unit_count: out_of_range,
                });
        }

        let distinct = self.units.len();
        let distinct_u64 = u64::try_from(distinct).unwrap_or(u64::MAX);
        let max_possible_u64 =
            u64::try_from(distinct.saturating_add(self.unresolved_count)).unwrap_or(u64::MAX);

        // Emit Deny(InsufficientDistinctUnits) whenever the threshold is provably impossible
        // (either all records resolved and distinct < k, or even counting every unresolved
        // record as a brand-new unit still stays below k).
        if !hit_budget
            && (max_possible_u64 < request.min_distinct_units
                || (self.unresolved_count == 0 && distinct_u64 < request.min_distinct_units))
        {
            self.reasons
                .insert(UnitResolutionReason::InsufficientDistinctUnits {
                    observed_distinct_units: distinct,
                    min_required_units: request.min_distinct_units,
                });
        }
        cell_total
    }

    fn into_blocked(self) -> UnitResolutionOutcome {
        let has_deny = self.reasons.iter().any(UnitResolutionReason::is_deny);
        let verdict = if has_deny {
            ReleaseVerdict::Deny
        } else {
            ReleaseVerdict::Review
        };
        UnitResolutionOutcome::Blocked {
            verdict,
            reasons: self.reasons.into_iter().collect(),
            public_status: PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
        }
    }

    fn into_checked(
        self,
        request: &CellResolutionRequest,
        cell_total: i128,
    ) -> Result<CheckedCellContributions, UnitResolutionError> {
        let mut contributions = BTreeMap::new();
        let mut preaggregated_unit_count = 0usize;

        for (key, entry) in self.units {
            if entry.record_count > 1 {
                preaggregated_unit_count = preaggregated_unit_count.saturating_add(1);
            }
            contributions.insert(key, entry.total_minor_units);
        }

        let map_digest = compute_contribution_map_digest(request, &contributions, cell_total)?;
        Ok(CheckedCellContributions {
            cell_id: request.cell_id.clone(),
            cut_digest: request.cut_digest.clone(),
            measure_name: request.measure_name.clone(),
            time_basis: request.time_basis.clone(),
            unit_spec: request.unit_spec.clone(),
            min_distinct_units: request.min_distinct_units,
            bounds: request.bounds,
            contributions,
            cell_total_minor_units: cell_total,
            input_record_count: request.records.len(),
            preaggregated_unit_count,
            map_digest,
        })
    }
}

fn estimate_record_bytes(record: &ContributionRecord, spec: &ProtectionUnitSpec) -> usize {
    let mut bytes = record
        .grain_id
        .len()
        .saturating_add(size_of::<i128>())
        .saturating_add(spec.domain().len());
    match &record.mapping {
        UnitMapping::Resolved(map) => {
            for (k, v) in map {
                bytes = bytes.saturating_add(k.len());
                match v {
                    Some(UnitKeyValue::String(s)) => bytes = bytes.saturating_add(s.len()),
                    Some(UnitKeyValue::ExactInt(_)) => {
                        bytes = bytes.saturating_add(size_of::<i128>());
                    }
                    Some(UnitKeyValue::Bool(_)) | None => bytes = bytes.saturating_add(1),
                }
            }
        }
        UnitMapping::Unresolved { detail } => {
            bytes = bytes.saturating_add(detail.len());
        }
    }
    if let SourceFanout::KnownFanout { detail } = &record.source_fanout {
        bytes = bytes.saturating_add(detail.len());
    }
    bytes
}

fn compute_contribution_map_digest(
    request: &CellResolutionRequest,
    contributions: &BTreeMap<ProtectedUnitKey, i128>,
    cell_total: i128,
) -> Result<String, UnitResolutionError> {
    compute_contribution_map_digest_from_fields(
        &request.cell_id,
        &request.cut_digest,
        &request.measure_name,
        &request.time_basis,
        &request.unit_spec,
        request.min_distinct_units,
        request.bounds,
        contributions,
        cell_total,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "computes canonical ken.publisher-contribution-map/v1 digest across all bound cell fields"
)]
fn compute_contribution_map_digest_from_fields(
    cell_id: &str,
    cut_digest: &str,
    measure_name: &str,
    time_basis: &str,
    unit_spec: &ProtectionUnitSpec,
    min_distinct_units: u64,
    bounds: ExactContributionBounds,
    contributions: &BTreeMap<ProtectedUnitKey, i128>,
    cell_total: i128,
) -> Result<String, UnitResolutionError> {
    let min_int = ExactInt::parse(&bounds.min_minor_units().to_string())?;
    let max_int = ExactInt::parse(&bounds.max_minor_units().to_string())?;
    let total_int = ExactInt::parse(&cell_total.to_string())?;

    let mut entries = Vec::with_capacity(contributions.len());
    for (unit_key, amount) in contributions {
        let mut comps = Vec::with_capacity(unit_key.components().len());
        for c in unit_key.components() {
            comps.push(c.to_canonical_json()?);
        }
        let amt_int = ExactInt::parse(&amount.to_string())?;
        entries.push(json!({
            "domain": unit_key.domain(),
            "components": comps,
            "contribution": encode_exact_int(&amt_int),
        }));
    }

    let payload = json!({
        "format": CONTRIBUTION_MAP_DOMAIN,
        "cellId": cell_id,
        "cutDigest": cut_digest,
        "measureName": measure_name,
        "timeBasis": time_basis,
        "unitSpec": {
            "domain": unit_spec.domain(),
            "keyFields": unit_spec.key_fields(),
        },
        "minDistinctUnits": min_distinct_units,
        "bounds": {
            "minMinorUnits": encode_exact_int(&min_int),
            "maxMinorUnits": encode_exact_int(&max_int),
        },
        "cellTotal": encode_exact_int(&total_int),
        "entries": entries,
    });
    Ok(domain_digest_hex(CONTRIBUTION_MAP_DOMAIN, &payload)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_request_config_revalidates_unit_spec_invariants() {
        let bounds_res = ExactContributionBounds::new(0, 50);
        assert!(bounds_res.is_ok());
        if let Ok(bounds) = bounds_res {
            let bad_request = CellResolutionRequest {
                cell_id: "cell.f7.unit".to_owned(),
                cut_digest: "a".repeat(64),
                measure_name: "amount".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: ProtectionUnitSpec {
                    domain: "domain.buyer".to_owned(),
                    key_fields: vec!["buyer_id".to_owned(), "buyer_id".to_owned()],
                },
                min_distinct_units: 2,
                bounds,
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: AnalysisLimits {
                    max_units: 100,
                    max_cells: 16,
                    max_bytes: 65_536,
                    max_work_steps: 1_000,
                },
                records: Vec::new(),
            };
            assert!(matches!(
                resolve_cell_contributions(&bad_request),
                Err(UnitResolutionError::InvalidUnitSpec { .. })
            ));
        }
    }

    #[test]
    fn reconstruct_verified_rejects_stored_cell_below_min_distinct_units_with_matching_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        let unit_spec = ProtectionUnitSpec::new("domain.employee", vec!["employee_id".to_owned()])?;
        let bounds = ExactContributionBounds::new(0, 50)?;
        let unit = ProtectedUnitKey::new(
            "domain.employee",
            vec![UnitKeyValue::String("u01".to_owned())],
        )?;
        let contributions = BTreeMap::from([(unit, 10_i128)]);
        let min_distinct_units = 5_u64;
        let cut_digest = "a".repeat(64);
        let matching_digest = compute_contribution_map_digest_from_fields(
            "cell.undersized",
            &cut_digest,
            "bonus_minor_units",
            "EVENT_TIME",
            &unit_spec,
            min_distinct_units,
            bounds,
            &contributions,
            10_i128,
        )?;

        let res = CheckedCellContributions::reconstruct_verified(
            "cell.undersized".to_owned(),
            cut_digest,
            "bonus_minor_units".to_owned(),
            "EVENT_TIME".to_owned(),
            &unit_spec,
            min_distinct_units,
            bounds,
            contributions,
            1,
            0,
            &matching_digest,
        );
        assert!(
            matches!(
                res,
                Err(UnitResolutionError::InvalidIdentifier {
                    field: "contributions",
                    ..
                })
            ),
            "expected InvalidIdentifier on contributions when distinct_units < min_distinct_units, got: {res:?}"
        );
        Ok(())
    }
}
