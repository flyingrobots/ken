//! Canonical wire records, budgets, key-tuple ordering, and domain-separated
//! SHA-256 commitments for `V03` aligned join match coverage (`RFC-11` §J04).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use ken_canon::{ExactInt, canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::containment::canonical_segment_rows_digest_hex;
use crate::domain::compare_canonical_values;
use crate::evidence::limits::EvidenceLimits;
use crate::evidence::subject::{
    validate_digest_hex, validate_identifier, validate_metadata, validate_numeric_profile_id,
    validate_optional_digest_hex, validate_safe_u64,
};
use crate::evidence::{AuthorityRef, CanonicalValue, OperationalMetadata, WitnessCheckResult};
use crate::ir::{Expr, Layer, LiteralValue};
use crate::ir_v2::{JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinKind};
use crate::join_coverage::error::JoinCoverageError;
use crate::join_typecheck::{JoinInputSubject, ResolvedJoinKeyPair};
use crate::trust::{UtcTimestamp, ValidityWindow};

/// Canonical digest domain for demanded distinct non-null join key sets (`K`).
pub const JOIN_KEY_DEMAND_DOMAIN: &str = "ken.join-key-demand/v1";

/// Format tag and canonical digest domain for aligned join match witnesses.
pub const JOIN_MATCH_WITNESS_DOMAIN: &str = "ken.join-match-witness/v1";

/// Canonical digest domain for private checked join execution contexts.
pub const JOIN_CHECKED_CONTEXT_DOMAIN: &str = "ken.join-checked-context/v1";

/// Canonical digest domain for normalized local operand predicate bindings.
pub const JOIN_PREDICATE_BINDING_DOMAIN: &str = "ken.join-predicate-binding/v1";

/// Canonical digest domain for v2 join coverage admission decisions.
pub const JOIN_DECISION_DOMAIN: &str = "ken.join-coverage-decision/v1";

/// Default maximum distinct non-null join keys `|K|` permitted in one join admission.
pub const DEFAULT_MAX_DISTINCT_KEYS: usize = 1_024;

/// Default maximum canonical JCS UTF-8 byte length of a single [`JoinMatchWitness`] (1 MiB).
pub const DEFAULT_MAX_WITNESS_BYTES: usize = 1_048_576;

/// Default maximum rows scanned per join operand during evidence production or verification.
pub const DEFAULT_MAX_JOIN_SCAN_ROWS: usize = 10_000;

/// Explicit resource bounds enforced during join key reconstruction, witness decoding,
/// witness validation, and authorized evidence production (`RFC-11` §J04, §J08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinCoverageBudget {
    /// Maximum distinct non-null join key tuples `|K|` allowed before refusing.
    pub max_distinct_keys: usize,
    /// Maximum canonical UTF-8 byte length of a [`JoinMatchWitness`] record.
    pub max_witness_bytes: usize,
    /// Maximum left operand rows processed.
    pub max_left_rows: usize,
    /// Maximum right operand rows processed.
    pub max_right_rows: usize,
    /// Underlying RFC 10 evidence record validation bounds.
    pub evidence_limits: EvidenceLimits,
}

impl JoinCoverageBudget {
    /// Frozen default join coverage resource budget.
    pub const DEFAULT: Self = Self {
        max_distinct_keys: DEFAULT_MAX_DISTINCT_KEYS,
        max_witness_bytes: DEFAULT_MAX_WITNESS_BYTES,
        max_left_rows: DEFAULT_MAX_JOIN_SCAN_ROWS,
        max_right_rows: DEFAULT_MAX_JOIN_SCAN_ROWS,
        evidence_limits: EvidenceLimits::DEFAULT,
    };
}

impl Default for JoinCoverageBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Exact non-null scalar permitted in a `data-query-ir/v2` join equality key (`RFC-11` §J03).
///
/// The initial join profile compares strings by exact UTF-8 bytes and exact integers by value.
/// NULL, floating-point values, booleans, and rationals are forbidden inside key tuples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum JoinKeyScalar {
    /// Exact UTF-8 string value (no NUL bytes).
    String(String),
    /// Arbitrary-precision canonical exact integer.
    ExactInt(String),
}

impl JoinKeyScalar {
    /// Constructs a validated string key scalar.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError::InvalidKeyScalar`] if `value` contains a NUL byte.
    pub fn string(value: impl Into<String>) -> Result<Self, JoinCoverageError> {
        let value = value.into();
        if value.as_bytes().contains(&0) {
            return Err(JoinCoverageError::InvalidKeyScalar {
                context: "keyScalar.string".to_owned(),
                reason: "string key scalar must not contain NUL bytes".to_owned(),
            });
        }
        Ok(Self::String(value))
    }

    /// Constructs a validated exact integer key scalar.
    #[must_use]
    pub fn exact_int(value: &ExactInt) -> Self {
        Self::ExactInt(value.as_str().to_owned())
    }

    /// Converts this key scalar to its canonical [`CanonicalValue`].
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError::InvalidKeyScalar`] if a string contains NUL or an
    /// integer string is not canonical.
    pub fn to_canonical_value(&self) -> Result<CanonicalValue, JoinCoverageError> {
        match self {
            Self::String(s) => {
                if s.as_bytes().contains(&0) {
                    return Err(JoinCoverageError::InvalidKeyScalar {
                        context: "keyScalar.string".to_owned(),
                        reason: "string key scalar must not contain NUL bytes".to_owned(),
                    });
                }
                Ok(CanonicalValue::String(s.clone()))
            }
            Self::ExactInt(raw) => {
                let parsed =
                    ExactInt::parse(raw).map_err(|err| JoinCoverageError::InvalidKeyScalar {
                        context: "keyScalar.exactInt".to_owned(),
                        reason: err.to_string(),
                    })?;
                if parsed.as_str() != raw {
                    return Err(JoinCoverageError::InvalidKeyScalar {
                        context: "keyScalar.exactInt".to_owned(),
                        reason: format!("non-canonical exact integer representation {raw:?}"),
                    });
                }
                Ok(CanonicalValue::ExactInt(parsed))
            }
        }
    }

    /// Converts a non-null [`CanonicalValue`] into a [`JoinKeyScalar`].
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError::InvalidKeyScalar`] for `Null`, `Bool`, `ExactRational`,
    /// `Binary64Finite`, or strings containing NUL.
    pub fn from_canonical_value(
        value: &CanonicalValue,
        context: &str,
    ) -> Result<Self, JoinCoverageError> {
        match value {
            CanonicalValue::String(s) => {
                if s.as_bytes().contains(&0) {
                    return Err(JoinCoverageError::InvalidKeyScalar {
                        context: context.to_owned(),
                        reason: "string key contains NUL byte".to_owned(),
                    });
                }
                Ok(Self::String(s.clone()))
            }
            CanonicalValue::ExactInt(i) => Ok(Self::ExactInt(i.as_str().to_owned())),
            other => Err(JoinCoverageError::InvalidKeyScalar {
                context: context.to_owned(),
                reason: format!("unsupported join key scalar value {other:?}"),
            }),
        }
    }

    fn canonical_sort_rank(&self) -> u8 {
        match self {
            Self::ExactInt(_) => 0,
            Self::String(_) => 1,
        }
    }
}

impl Ord for JoinKeyScalar {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::String(a), Self::String(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Self::ExactInt(a), Self::ExactInt(b)) => {
                if let (Ok(ca), Ok(cb)) = (ExactInt::parse(a), ExactInt::parse(b))
                    && let Some(ord) = compare_canonical_values(
                        &CanonicalValue::ExactInt(ca),
                        &CanonicalValue::ExactInt(cb),
                    )
                {
                    return ord;
                }
                a.as_bytes().cmp(b.as_bytes())
            }
            (a, b) => a.canonical_sort_rank().cmp(&b.canonical_sort_rank()),
        }
    }
}

impl PartialOrd for JoinKeyScalar {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for JoinKeyScalar {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical_sort_rank().hash(state);
        match self {
            Self::String(s) | Self::ExactInt(s) => s.hash(state),
        }
    }
}

/// Ordered non-null join key tuple (`k in K`) preserving composite key component order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinKeyTuple {
    /// Ordered non-empty key components matching the relationship key tuple order.
    pub components: Vec<JoinKeyScalar>,
}

impl JoinKeyTuple {
    /// Constructs a validated non-empty [`JoinKeyTuple`].
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError::InvalidKeyScalar`] if `components` is empty or any
    /// component fails validation.
    pub fn new(components: Vec<JoinKeyScalar>) -> Result<Self, JoinCoverageError> {
        if components.is_empty() {
            return Err(JoinCoverageError::InvalidKeyScalar {
                context: "joinKeyTuple.components".to_owned(),
                reason: "join key tuple must not be empty".to_owned(),
            });
        }
        for (idx, comp) in components.iter().enumerate() {
            let _ = comp
                .to_canonical_value()
                .map_err(|_| JoinCoverageError::InvalidKeyScalar {
                    context: format!("joinKeyTuple.components[{idx}]"),
                    reason: "invalid join key scalar component".to_owned(),
                })?;
        }
        Ok(Self { components })
    }

    /// Serializes this tuple to its canonical JCS wire JSON array.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError`] if any scalar component fails canonicalization.
    pub fn to_wire_json(&self, context: &str) -> Result<Value, JoinCoverageError> {
        let mut out = Vec::with_capacity(self.components.len());
        for (idx, comp) in self.components.iter().enumerate() {
            let cv = comp.to_canonical_value()?;
            let wire = cv.to_wire_json(&format!("{context}[{idx}]"))?;
            out.push(wire);
        }
        Ok(Value::Array(out))
    }
}

/// Exact observed right-side multiplicity and content commitment for one key `k in K`.
///
/// Zero-match keys (`right_match_count == 0`) MUST be represented explicitly with the
/// canonical empty-bag `ken.segment-rows/v1` digest so absence is positively witnessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinKeyMultiplicity {
    /// Non-null ordered join key tuple.
    pub key: JoinKeyTuple,
    /// Exact count of qualifying right rows matching `key` (`0` for established absence).
    pub right_match_count: u64,
    /// Canonical `ken.segment-rows/v1` SHA-256 digest of the qualifying right bag at `key`.
    pub right_bag_digest: String,
}

/// Complete ordered subject binding for one join operand (`left` or `right`), binding
/// relation, layer, provider, namespace, native cut digest, cut timestamp, resolver, and branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinSubjectBinding {
    /// Silver relation name on this side.
    pub relation: String,
    /// Analytical layer (must be [`Layer::Silver`]).
    pub layer: Layer,
    /// History provider kind (e.g. `"parley-vous"`).
    pub provider_kind: String,
    /// Provider namespace / tenant isolation scope.
    pub namespace: String,
    /// Lowercase 64-hex SHA-256 digest of the committed native cut.
    pub native_cut_digest: String,
    /// Canonical UTC timestamp associated with the cut (never sufficient for alignment alone).
    pub cut_timestamp: UtcTimestamp,
    /// Historical resolution rule version identifier.
    pub resolver_version: String,
    /// Explicit branch identifier (e.g. `"branch:main"` or rehearsal branch ID).
    pub branch_id: String,
}

impl JoinSubjectBinding {
    /// Projects this subject binding to a `V02` [`JoinInputSubject`].
    #[must_use]
    pub fn to_join_input_subject(&self) -> JoinInputSubject {
        JoinInputSubject {
            provider_kind: self.provider_kind.clone(),
            namespace: self.namespace.clone(),
            native_cut_digest: self.native_cut_digest.clone(),
            resolver_version: self.resolver_version.clone(),
        }
    }
}

/// Bound ordered key-field, physical-type, and scoped identity-domain descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinKeyDomainBinding {
    /// Field ID on the left join operand.
    pub left_field: String,
    /// Field ID on the right join operand.
    pub right_field: String,
    /// Exact physical storage type shared by both sides.
    pub physical_type: String,
    /// Shared non-null scoped identity domain.
    pub identity_domain: String,
}

impl From<&ResolvedJoinKeyPair> for JoinKeyDomainBinding {
    fn from(pair: &ResolvedJoinKeyPair) -> Self {
        Self {
            left_field: pair.left_field.clone(),
            right_field: pair.right_field.clone(),
            physical_type: pair.physical_type.clone(),
            identity_domain: pair.identity_domain.clone(),
        }
    }
}

/// Coverage mode establishing the right-side match population (`RFC-11` §J04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinMatchCoverageMode {
    /// Complete coverage of the entire right Silver relation at the aligned cut.
    FullRightRelation,
    /// Trusted key-scoped witness covering every demanded key `k in K` including zeros.
    KeyScopedMultiplicities,
    /// Proven empty complete left input `L` requiring zero right-side scans.
    EmptyLeftNoScan,
}

/// Canonical `ken.join-match-witness/v1` record binding aligned match coverage for a
/// `data-query-ir/v2` bounded Silver equijoin (`RFC-11` §J04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinMatchWitness {
    /// Format tag (must equal [`JOIN_MATCH_WITNESS_DOMAIN`]).
    pub format: String,
    /// Stable witness identifier.
    pub witness_id: String,
    /// Exact `AlignedMatchCoverage` obligation identifier from the typed v2 plan.
    pub obligation_id: String,
    /// Canonical `data-query-ir/v2` SHA-256 hex digest.
    pub query_ir_digest: String,
    /// Declared relationship name in `ken.evidence-catalog/v1`.
    pub relationship: String,
    /// Join semantics (`inner`, `left`, or `anti`).
    pub join_kind: JoinKind,
    /// Traversal direction (`forward` or `reverse`).
    pub direction: JoinDirection,
    /// Ordered `[left, right]` subject bindings (relation, provider, namespace, cut, timestamp, resolver, branch).
    pub ordered_subjects: [JoinSubjectBinding; 2],
    /// Lowercase 64-hex digest of the pinned `wesley-data-catalog/v2` base catalog.
    pub base_catalog_digest: String,
    /// Lowercase 64-hex digest of the pinned `ken.evidence-catalog/v1` companion catalog.
    pub evidence_catalog_digest: String,
    /// Ratified numeric profile identifier.
    pub numeric_profile_id: String,
    /// Lowercase 64-hex SHA-256 digest of the numeric profile semantics.
    pub numeric_profile_digest: String,
    /// Execution profile identifier (must equal [`JOIN_EXECUTION_PROFILE_V2`]).
    pub execution_profile: String,
    /// Target audience identifier bound by authority scope and proof.
    pub audience: String,
    /// Lowercase 64-hex canonical `ken.evidence-scope/v1` digest.
    pub scope_digest: String,
    /// Inclusive lower bound of the effective validity window.
    pub effective_valid_from: UtcTimestamp,
    /// Exclusive upper bound of the effective validity window.
    pub effective_valid_until: UtcTimestamp,
    /// Canonical `ken.join-predicate-binding/v1` digest for left local operand filters.
    pub left_predicates_digest: String,
    /// Canonical `ken.join-predicate-binding/v1` digest for right local operand filters.
    pub right_predicates_digest: String,
    /// Ordered key-field and scoped identity-domain bindings.
    pub key_domains: Vec<JoinKeyDomainBinding>,
    /// Canonical `ken.segment-rows/v1` digest of the verified complete left input bag.
    pub left_input_content_digest: String,
    /// Exact row count of the filtered complete left population `L`.
    pub left_filtered_row_count: u64,
    /// Canonical `ken.join-key-demand/v1` digest over the witnessed demanded key set `K`.
    pub demanded_keys_digest: String,
    /// Coverage establishment mode (`full_right_relation`, `key_scoped_multiplicities`, or `empty_left_no_scan`).
    pub coverage_mode: JoinMatchCoverageMode,
    /// Canonical `ken.segment-rows/v1` digest of the complete right relation (required iff `FullRightRelation`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_full_content_digest: Option<String>,
    /// Total row count of the complete right relation (required iff `FullRightRelation`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_total_row_count: Option<u64>,
    /// Canonical sorted per-key observed multiplicities (including `0` for absent keys).
    pub key_multiplicities: Vec<JoinKeyMultiplicity>,
    /// Coverage check outcome (`verified`, `failed`, or `indeterminate`).
    pub check_result: WitnessCheckResult,
    /// Version identifier of the check logic that produced this witness.
    pub check_version: String,
    /// Issuer authority and trust-horizon reference.
    pub authority_ref: AuthorityRef,
    /// Optional self-digest (excluded from canonical payload; verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_digest: Option<String>,
    /// Optional non-semantic operational metadata (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationalMetadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalJoinMatchWitnessPayload<'a> {
    format: &'a str,
    witness_id: &'a str,
    obligation_id: &'a str,
    query_ir_digest: &'a str,
    relationship: &'a str,
    join_kind: JoinKind,
    direction: JoinDirection,
    ordered_subjects: &'a [JoinSubjectBinding; 2],
    base_catalog_digest: &'a str,
    evidence_catalog_digest: &'a str,
    numeric_profile_id: &'a str,
    numeric_profile_digest: &'a str,
    execution_profile: &'a str,
    audience: &'a str,
    scope_digest: &'a str,
    effective_valid_from: UtcTimestamp,
    effective_valid_until: UtcTimestamp,
    left_predicates_digest: &'a str,
    right_predicates_digest: &'a str,
    key_domains: &'a [JoinKeyDomainBinding],
    left_input_content_digest: &'a str,
    left_filtered_row_count: u64,
    demanded_keys_digest: &'a str,
    coverage_mode: JoinMatchCoverageMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    right_full_content_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    right_total_row_count: Option<u64>,
    key_multiplicities: &'a [JoinKeyMultiplicity],
    check_result: WitnessCheckResult,
    check_version: &'a str,
    authority_ref: &'a AuthorityRef,
}

/// Computes the canonical `ken.join-predicate-binding/v1` SHA-256 hex digest for one
/// join operand's local filter chain and bound query parameters.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] if `relation` is empty or canonical serialization fails.
pub fn compute_local_predicates_digest(
    relation: &str,
    filters: &[&Expr],
    parameters: &BTreeMap<String, LiteralValue>,
) -> Result<String, JoinCoverageError> {
    validate_identifier(
        relation,
        "predicateBinding.relation",
        &EvidenceLimits::DEFAULT,
    )?;
    let filter_values: Vec<Value> = filters
        .iter()
        .map(|expr| {
            serde_json::to_value(expr)
                .map_err(|err| JoinCoverageError::InvalidShape(err.to_string()))
        })
        .collect::<Result<_, _>>()?;
    let param_value = serde_json::to_value(parameters)
        .map_err(|err| JoinCoverageError::InvalidShape(err.to_string()))?;
    let payload = json!({
        "relation": relation,
        "localFilters": filter_values,
        "parameters": param_value,
    });
    Ok(domain_digest_hex(JOIN_PREDICATE_BINDING_DOMAIN, &payload)?)
}

/// Computes the canonical `ken.join-key-demand/v1` SHA-256 hex digest over a canonical
/// sorted set of distinct non-null demanded join key tuples `K`.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] if any identifier/digest is invalid, keys contain
/// duplicates, or canonical framing fails.
pub fn compute_demanded_keys_digest(
    left_relation: &str,
    right_relation: &str,
    key_domains: &[JoinKeyDomainBinding],
    left_predicates_digest: &str,
    keys: &[JoinKeyTuple],
) -> Result<String, JoinCoverageError> {
    let limits = &EvidenceLimits::DEFAULT;
    validate_identifier(left_relation, "keyDemand.leftRelation", limits)?;
    validate_identifier(right_relation, "keyDemand.rightRelation", limits)?;
    validate_digest_hex(left_predicates_digest, "keyDemand.leftPredicatesDigest")?;
    if key_domains.is_empty() {
        return Err(JoinCoverageError::EmptyIdentifier {
            context: "keyDemand.keyDomains".to_owned(),
        });
    }

    let mut unique: BTreeSet<&JoinKeyTuple> = BTreeSet::new();
    for (idx, k) in keys.iter().enumerate() {
        if k.components.len() != key_domains.len() {
            return Err(JoinCoverageError::InvalidKeyScalar {
                context: format!("keyDemand.keys[{idx}]"),
                reason: format!(
                    "expected {} key component(s), found {}",
                    key_domains.len(),
                    k.components.len()
                ),
            });
        }
        if !unique.insert(k) {
            return Err(JoinCoverageError::DuplicateKey {
                context: "keyDemand.keys".to_owned(),
                key: format!("{k:?}"),
            });
        }
    }

    let wire_keys: Vec<Value> = unique
        .into_iter()
        .enumerate()
        .map(|(idx, k)| k.to_wire_json(&format!("keyDemand.keys[{idx}]")))
        .collect::<Result<_, _>>()?;
    let domains_val = serde_json::to_value(key_domains)
        .map_err(|err| JoinCoverageError::InvalidShape(err.to_string()))?;

    let payload = json!({
        "leftRelation": left_relation,
        "rightRelation": right_relation,
        "keyDomains": domains_val,
        "leftPredicatesDigest": left_predicates_digest,
        "demandedKeys": wire_keys,
    });
    Ok(domain_digest_hex(JOIN_KEY_DEMAND_DOMAIN, &payload)?)
}

/// Strictly decodes and validates a `ken.join-match-witness/v1` JSON document under `budget`.
///
/// Checks `budget.max_witness_bytes` and JSON container depth **before** decoding.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] on any byte/depth/key budget exceedance, strict JSON
/// failure, structural violation, or self-digest mismatch.
pub fn decode_join_match_witness_json(
    input: &str,
    budget: &JoinCoverageBudget,
) -> Result<JoinMatchWitness, JoinCoverageError> {
    precheck_witness_json_bounds(input, budget)?;
    let value = decode_strict_json(input.as_bytes())?;
    let witness: JoinMatchWitness = serde_json::from_value(value)
        .map_err(|err| JoinCoverageError::InvalidShape(err.to_string()))?;
    validate_join_match_witness(&witness, budget)
}

/// Validates and canonicalizes a [`JoinMatchWitness`] under `budget`.
///
/// Enforces `budget.max_distinct_keys` and `budget.max_witness_bytes` on the canonical
/// wire representation, verifies internal self-consistency of zero-match bag digests,
/// coverage mode fields, effective validity window, and optional `witnessDigest`.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] on any limit, format, binding, or consistency violation.
pub fn validate_join_match_witness(
    witness: &JoinMatchWitness,
    budget: &JoinCoverageBudget,
) -> Result<JoinMatchWitness, JoinCoverageError> {
    let limits = &budget.evidence_limits;
    if witness.format != JOIN_MATCH_WITNESS_DOMAIN {
        return Err(JoinCoverageError::UnsupportedFormat {
            found: witness.format.clone(),
            expected: JOIN_MATCH_WITNESS_DOMAIN,
        });
    }
    if witness.execution_profile != JOIN_EXECUTION_PROFILE_V2 {
        return Err(JoinCoverageError::InvalidShape(format!(
            "unsupported join witness executionProfile {:?}; expected {:?}",
            witness.execution_profile, JOIN_EXECUTION_PROFILE_V2
        )));
    }

    validate_witness_identifiers_and_digests(witness, limits)?;
    let _ = ValidityWindow::new(
        witness.effective_valid_from,
        witness.effective_valid_until,
        "$.effectiveWindow",
    )?;
    validate_authority_ref_fields(&witness.authority_ref, limits)?;
    validate_metadata(witness.metadata.as_ref(), "$.metadata", limits)?;

    if witness.key_multiplicities.len() > budget.max_distinct_keys {
        return Err(JoinCoverageError::LimitExceeded {
            limit: "maxDistinctKeys",
            context: "$.keyMultiplicities".to_owned(),
            observed: witness.key_multiplicities.len(),
            max: budget.max_distinct_keys,
        });
    }

    let key_multiplicities = canonicalize_multiplicities(witness)?;
    validate_coverage_mode_consistency(witness, &key_multiplicities)?;

    let normalized = JoinMatchWitness {
        key_multiplicities,
        ..witness.clone()
    };

    let canonical_bytes = serialize_canonical_witness_bytes(&normalized)?;
    if canonical_bytes.len() > budget.max_witness_bytes {
        return Err(JoinCoverageError::LimitExceeded {
            limit: "maxWitnessBytes",
            context: "$".to_owned(),
            observed: canonical_bytes.len(),
            max: budget.max_witness_bytes,
        });
    }

    let payload_val = witness_payload_json_value(&normalized)?;
    let expected_digest = domain_digest_hex(JOIN_MATCH_WITNESS_DOMAIN, &payload_val)?;
    if let Some(claimed) = witness.witness_digest.as_deref() {
        validate_digest_hex(claimed, "$.witnessDigest")?;
        if claimed != expected_digest {
            return Err(JoinCoverageError::SelfDigestMismatch {
                context: "$.witnessDigest".to_owned(),
                claimed: claimed.to_owned(),
                expected: expected_digest,
            });
        }
    }

    Ok(normalized)
}

/// Returns the canonical RFC 8785 JCS UTF-8 bytes of `witness` (excluding `witnessDigest`
/// and `metadata`) after validating against `budget`.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] if validation or `max_witness_bytes` fails.
pub fn canonical_join_match_witness_bytes(
    witness: &JoinMatchWitness,
    budget: &JoinCoverageBudget,
) -> Result<Vec<u8>, JoinCoverageError> {
    let normalized = validate_join_match_witness(witness, budget)?;
    serialize_canonical_witness_bytes(&normalized)
}

/// Computes the canonical `ken.join-match-witness/v1` SHA-256 hex digest of `witness`
/// after validating against `budget`.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] if validation or `max_witness_bytes` fails.
pub fn join_match_witness_digest_hex(
    witness: &JoinMatchWitness,
    budget: &JoinCoverageBudget,
) -> Result<String, JoinCoverageError> {
    let normalized = validate_join_match_witness(witness, budget)?;
    let payload_val = witness_payload_json_value(&normalized)?;
    Ok(domain_digest_hex(JOIN_MATCH_WITNESS_DOMAIN, &payload_val)?)
}

fn precheck_witness_json_bounds(
    input: &str,
    budget: &JoinCoverageBudget,
) -> Result<(), JoinCoverageError> {
    let bytes = input.as_bytes();
    if bytes.len() > budget.max_witness_bytes {
        return Err(JoinCoverageError::LimitExceeded {
            limit: "maxWitnessBytes",
            context: "$".to_owned(),
            observed: bytes.len(),
            max: budget.max_witness_bytes,
        });
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > budget.evidence_limits.max_json_depth {
                    return Err(JoinCoverageError::LimitExceeded {
                        limit: "maxJsonDepth",
                        context: "$".to_owned(),
                        observed: depth,
                        max: budget.evidence_limits.max_json_depth,
                    });
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_witness_identifiers_and_digests(
    witness: &JoinMatchWitness,
    limits: &EvidenceLimits,
) -> Result<(), JoinCoverageError> {
    validate_identifier(&witness.witness_id, "$.witnessId", limits)?;
    validate_identifier(&witness.obligation_id, "$.obligationId", limits)?;
    validate_digest_hex(&witness.query_ir_digest, "$.queryIrDigest")?;
    validate_identifier(&witness.relationship, "$.relationship", limits)?;
    validate_subject_binding(&witness.ordered_subjects[0], "$.orderedSubjects[0]", limits)?;
    validate_subject_binding(&witness.ordered_subjects[1], "$.orderedSubjects[1]", limits)?;
    validate_digest_hex(&witness.base_catalog_digest, "$.baseCatalogDigest")?;
    validate_digest_hex(&witness.evidence_catalog_digest, "$.evidenceCatalogDigest")?;
    validate_numeric_profile_id(&witness.numeric_profile_id, "$.numericProfileId")?;
    validate_digest_hex(&witness.numeric_profile_digest, "$.numericProfileDigest")?;
    validate_identifier(&witness.audience, "$.audience", limits)?;
    validate_digest_hex(&witness.scope_digest, "$.scopeDigest")?;
    validate_digest_hex(&witness.left_predicates_digest, "$.leftPredicatesDigest")?;
    validate_digest_hex(&witness.right_predicates_digest, "$.rightPredicatesDigest")?;
    validate_digest_hex(
        &witness.left_input_content_digest,
        "$.leftInputContentDigest",
    )?;
    validate_safe_u64(witness.left_filtered_row_count, "$.leftFilteredRowCount")?;
    validate_digest_hex(&witness.demanded_keys_digest, "$.demandedKeysDigest")?;
    validate_identifier(&witness.check_version, "$.checkVersion", limits)?;

    if witness.key_domains.is_empty() {
        return Err(JoinCoverageError::EmptyIdentifier {
            context: "$.keyDomains".to_owned(),
        });
    }
    for (idx, kd) in witness.key_domains.iter().enumerate() {
        let base = format!("$.keyDomains[{idx}]");
        validate_identifier(&kd.left_field, &format!("{base}.leftField"), limits)?;
        validate_identifier(&kd.right_field, &format!("{base}.rightField"), limits)?;
        validate_identifier(&kd.physical_type, &format!("{base}.physicalType"), limits)?;
        validate_identifier(
            &kd.identity_domain,
            &format!("{base}.identityDomain"),
            limits,
        )?;
    }

    validate_optional_digest_hex(
        witness.right_full_content_digest.as_deref(),
        "$.rightFullContentDigest",
    )?;
    if let Some(count) = witness.right_total_row_count {
        validate_safe_u64(count, "$.rightTotalRowCount")?;
    }
    Ok(())
}

pub(crate) fn validate_subject_binding(
    subject: &JoinSubjectBinding,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), JoinCoverageError> {
    validate_identifier(&subject.relation, &format!("{context}.relation"), limits)?;
    if subject.layer != Layer::Silver {
        return Err(JoinCoverageError::InvalidShape(format!(
            "{context}.layer must be silver, found {:?}",
            subject.layer
        )));
    }
    validate_identifier(
        &subject.provider_kind,
        &format!("{context}.providerKind"),
        limits,
    )?;
    validate_identifier(&subject.namespace, &format!("{context}.namespace"), limits)?;
    validate_digest_hex(
        &subject.native_cut_digest,
        &format!("{context}.nativeCutDigest"),
    )?;
    validate_identifier(
        &subject.resolver_version,
        &format!("{context}.resolverVersion"),
        limits,
    )?;
    validate_identifier(&subject.branch_id, &format!("{context}.branchId"), limits)?;
    Ok(())
}

fn validate_authority_ref_fields(
    authority: &AuthorityRef,
    limits: &EvidenceLimits,
) -> Result<(), JoinCoverageError> {
    validate_identifier(&authority.issuer_id, "$.authorityRef.issuerId", limits)?;
    validate_identifier(
        &authority.verifier_profile_id,
        "$.authorityRef.verifierProfileId",
        limits,
    )?;
    validate_optional_digest_hex(
        authority.trust_snapshot_digest.as_deref(),
        "$.authorityRef.trustSnapshotDigest",
    )?;
    let from = authority
        .valid_from
        .as_deref()
        .map(|s| UtcTimestamp::parse_in_context(s, "$.authorityRef.validFrom"))
        .transpose()?;
    let until = authority
        .valid_until
        .as_deref()
        .map(|s| UtcTimestamp::parse_in_context(s, "$.authorityRef.validUntil"))
        .transpose()?;
    if let (Some(f), Some(u)) = (from, until) {
        let _ = ValidityWindow::new(f, u, "$.authorityRef")?;
    }
    Ok(())
}

fn canonicalize_multiplicities(
    witness: &JoinMatchWitness,
) -> Result<Vec<JoinKeyMultiplicity>, JoinCoverageError> {
    let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[])?;
    let expected_arity = witness.key_domains.len();
    let mut seen: BTreeSet<JoinKeyTuple> = BTreeSet::new();
    let mut out = Vec::with_capacity(witness.key_multiplicities.len());

    for (idx, entry) in witness.key_multiplicities.iter().enumerate() {
        let path = format!("$.keyMultiplicities[{idx}]");
        if entry.key.components.len() != expected_arity {
            return Err(JoinCoverageError::InvalidKeyScalar {
                context: format!("{path}.key"),
                reason: format!(
                    "expected {} key components, found {}",
                    expected_arity,
                    entry.key.components.len()
                ),
            });
        }
        let _ = JoinKeyTuple::new(entry.key.components.clone())?;
        validate_safe_u64(entry.right_match_count, &format!("{path}.rightMatchCount"))?;
        validate_digest_hex(&entry.right_bag_digest, &format!("{path}.rightBagDigest"))?;
        if entry.right_match_count == 0 && entry.right_bag_digest != empty_bag_digest {
            return Err(JoinCoverageError::InvalidShape(format!(
                "{path}.rightBagDigest must equal canonical empty-bag digest when rightMatchCount == 0"
            )));
        }
        if entry.right_match_count > 0 && entry.right_bag_digest == empty_bag_digest {
            return Err(JoinCoverageError::InvalidShape(format!(
                "{path}.rightBagDigest cannot be empty-bag digest when rightMatchCount > 0"
            )));
        }
        if !seen.insert(entry.key.clone()) {
            return Err(JoinCoverageError::DuplicateKey {
                context: "$.keyMultiplicities".to_owned(),
                key: format!("{:?}", entry.key),
            });
        }
        out.push(entry.clone());
    }

    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

fn validate_coverage_mode_consistency(
    witness: &JoinMatchWitness,
    multiplicities: &[JoinKeyMultiplicity],
) -> Result<(), JoinCoverageError> {
    let witnessed_keys: Vec<JoinKeyTuple> = multiplicities.iter().map(|m| m.key.clone()).collect();
    let expected_own_keys_digest = compute_demanded_keys_digest(
        &witness.ordered_subjects[0].relation,
        &witness.ordered_subjects[1].relation,
        &witness.key_domains,
        &witness.left_predicates_digest,
        &witnessed_keys,
    )?;
    if witness.demanded_keys_digest != expected_own_keys_digest {
        return Err(JoinCoverageError::InvalidShape(
            "witness demandedKeysDigest disagrees with its own keyMultiplicities key set"
                .to_owned(),
        ));
    }

    match witness.coverage_mode {
        JoinMatchCoverageMode::FullRightRelation => {
            if witness.right_full_content_digest.is_none()
                || witness.right_total_row_count.is_none()
            {
                return Err(JoinCoverageError::InvalidShape(
                    "full_right_relation witness must declare rightFullContentDigest and rightTotalRowCount"
                        .to_owned(),
                ));
            }
        }
        JoinMatchCoverageMode::KeyScopedMultiplicities => {
            if witness.right_full_content_digest.is_some()
                || witness.right_total_row_count.is_some()
            {
                return Err(JoinCoverageError::InvalidShape(
                    "key_scoped_multiplicities witness must not declare full-relation digest or row count"
                        .to_owned(),
                ));
            }
        }
        JoinMatchCoverageMode::EmptyLeftNoScan => {
            if witness.left_filtered_row_count != 0
                || !multiplicities.is_empty()
                || witness.right_full_content_digest.is_some()
                || witness.right_total_row_count.is_some()
            {
                return Err(JoinCoverageError::InvalidShape(
                    "empty_left_no_scan witness must have zero left rows, empty multiplicities, and no right scan metadata"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn serialize_canonical_witness_bytes(
    witness: &JoinMatchWitness,
) -> Result<Vec<u8>, JoinCoverageError> {
    let val = witness_payload_json_value(witness)?;
    Ok(canonicalize_value_jcs(&val)?)
}

fn witness_payload_json_value(witness: &JoinMatchWitness) -> Result<Value, JoinCoverageError> {
    let payload = CanonicalJoinMatchWitnessPayload {
        format: &witness.format,
        witness_id: &witness.witness_id,
        obligation_id: &witness.obligation_id,
        query_ir_digest: &witness.query_ir_digest,
        relationship: &witness.relationship,
        join_kind: witness.join_kind,
        direction: witness.direction,
        ordered_subjects: &witness.ordered_subjects,
        base_catalog_digest: &witness.base_catalog_digest,
        evidence_catalog_digest: &witness.evidence_catalog_digest,
        numeric_profile_id: &witness.numeric_profile_id,
        numeric_profile_digest: &witness.numeric_profile_digest,
        execution_profile: &witness.execution_profile,
        audience: &witness.audience,
        scope_digest: &witness.scope_digest,
        effective_valid_from: witness.effective_valid_from,
        effective_valid_until: witness.effective_valid_until,
        left_predicates_digest: &witness.left_predicates_digest,
        right_predicates_digest: &witness.right_predicates_digest,
        key_domains: &witness.key_domains,
        left_input_content_digest: &witness.left_input_content_digest,
        left_filtered_row_count: witness.left_filtered_row_count,
        demanded_keys_digest: &witness.demanded_keys_digest,
        coverage_mode: witness.coverage_mode,
        right_full_content_digest: witness.right_full_content_digest.as_deref(),
        right_total_row_count: witness.right_total_row_count,
        key_multiplicities: &witness.key_multiplicities,
        check_result: witness.check_result,
        check_version: &witness.check_version,
        authority_ref: &witness.authority_ref,
    };
    serde_json::to_value(&payload).map_err(|err| JoinCoverageError::InvalidShape(err.to_string()))
}
