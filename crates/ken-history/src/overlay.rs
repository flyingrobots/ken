//! Typed source-assertion retraction overlays (`ken.assertion-overlay/v1`, `RFC 13`, `PR01`–`PR02`).
//!
//! This module owns the canonical wire representation and validation of hypothetical
//! source-level retractions (**Retract source assertion**), explicitly distinguished from
//! the v1 result-row filter (**Filter result rows**, `ken.rehearsal-receipt/v1`).
//!
//! Every [`AssertionOverlay`] binds a nonempty scenario to one pinned provider,
//! namespace, relation, scope digest, and baseline cut digest, together with a
//! nonempty set of simultaneous `(factId, run, seq)` source retraction targets.
//! Targets are deduplicated by native Parley-vous assertion ID `(run, seq)` and
//! canonically ordered by UTF-8 `factId`, UTF-8 `run`, and numeric `u64` `seq`
//! before RFC 8785 JCS framing under [`ASSERTION_OVERLAY_DOMAIN`].
//!
//! # Examples
//!
//! ```
//! use ken_history::{
//!     AssertionOverlay, AssertionOverlayTarget, OverlayBinding,
//!     compute_assertion_overlay_digest, serialize_assertion_overlay_jcs,
//! };
//!
//! let binding = OverlayBinding {
//!     base_cut_digest: "cut-digest".to_owned(),
//!     provider: "parley-vous".to_owned(),
//!     namespace: "pr01".to_owned(),
//!     relation: "items".to_owned(),
//!     scope_digest: "scope-digest".to_owned(),
//! };
//! let a = AssertionOverlay::new(
//!     "retract-r1",
//!     binding.clone(),
//!     vec![
//!         AssertionOverlayTarget::new("r1", "run-a", 10)?,
//!         AssertionOverlayTarget::new("r1", "run-a", 2)?,
//!     ],
//! )?;
//! let b = AssertionOverlay::new(
//!     "retract-r1",
//!     binding,
//!     vec![
//!         AssertionOverlayTarget::new("r1", "run-a", 2)?,
//!         AssertionOverlayTarget::new("r1", "run-a", 10)?,
//!     ],
//! )?;
//! assert_eq!(serialize_assertion_overlay_jcs(&a)?, serialize_assertion_overlay_jcs(&b)?);
//! assert_eq!(compute_assertion_overlay_digest(&a)?, compute_assertion_overlay_digest(&b)?);
//! # Ok::<(), ken_history::OverlayError>(())
//! ```

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::resolve::AssertionId;

/// Wire version tag for canonical source-assertion overlays.
pub const ASSERTION_OVERLAY_VERSION: &str = "ken.assertion-overlay/v1";

/// Domain separator for `ken.assertion-overlay/v1` digests.
pub const ASSERTION_OVERLAY_DOMAIN: &str = "ken.assertion-overlay/v1";

/// Human-facing operation label for v1 result-row filtering (`ken.rehearsal-receipt/v1`).
pub const FILTER_RESULT_ROWS_LABEL: &str = "Filter result rows";

/// Human-facing operation label for source-assertion retraction (`ken.assertion-overlay/v1`).
pub const RETRACT_SOURCE_ASSERTION_LABEL: &str = "Retract source assertion";

const ALLOWED_ROOT_FIELDS: [&str; 8] = [
    "baseCutDigest",
    "namespace",
    "provider",
    "relation",
    "scenarioId",
    "scopeDigest",
    "targets",
    "version",
];

const ALLOWED_TARGET_FIELDS: [&str; 3] = ["factId", "run", "seq"];

/// Explicit operation kind distinguishing result-row filtering from source-assertion
/// retraction (`RFC 13`, `PR01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum OverlayOperationKind {
    /// Filters supplied baseline output rows without re-running historical resolution
    /// (`ken.rehearsal-receipt/v1`).
    FilterResultRows,
    /// Retracts source Bronze assertions in a hypothetical history and requires
    /// historical resolution replay (`ken.assertion-overlay/v1`).
    RetractSourceAssertion,
}

impl OverlayOperationKind {
    /// Returns the canonical human-readable operation label (`RFC 13`, `PR01`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::FilterResultRows => FILTER_RESULT_ROWS_LABEL,
            Self::RetractSourceAssertion => RETRACT_SOURCE_ASSERTION_LABEL,
        }
    }
}

impl fmt::Display for OverlayOperationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Pinned single-relation source scope bound to an [`AssertionOverlay`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OverlayBinding {
    /// Pinned baseline provider cut digest.
    pub base_cut_digest: String,
    /// Provider kind (for example [`crate::PARLEY_PROVIDER_KIND`]).
    pub provider: String,
    /// Logical namespace within the provider.
    pub namespace: String,
    /// Single relation targeted by all retractions in the overlay.
    pub relation: String,
    /// Canonical scope digest authorizing this overlay.
    pub scope_digest: String,
}

/// One Bronze assertion targeted for hypothetical retraction (`RFC 13`, `PR02`).
///
/// Ordered canonically by UTF-8 `fact_id`, UTF-8 `run`, and numeric `u64` `seq`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AssertionOverlayTarget {
    fact_id: String,
    run: String,
    seq: u64,
}

impl AssertionOverlayTarget {
    /// Constructs a validated retraction target.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::InvalidTextField`] if `fact_id` or `run` is empty,
    /// whitespace-only, or contains a NUL byte.
    pub fn new(
        fact_id: impl Into<String>,
        run: impl Into<String>,
        seq: u64,
    ) -> Result<Self, OverlayError> {
        let fact_id = fact_id.into();
        let run = run.into();
        validate_text_field(&fact_id, "factId")?;
        validate_text_field(&run, "run")?;
        Ok(Self { fact_id, run, seq })
    }

    /// Logical fact identifier targeted by this retraction.
    #[must_use]
    pub fn fact_id(&self) -> &str {
        &self.fact_id
    }

    /// Native Parley-vous run identifier of the targeted assertion.
    #[must_use]
    pub fn run(&self) -> &str {
        &self.run
    }

    /// Native Parley-vous unsigned 64-bit sequence number of the targeted assertion.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    /// Canonical decimal text encoding of `seq` without leading zeros except `"0"`.
    #[must_use]
    pub fn canonical_seq(&self) -> String {
        self.seq.to_string()
    }

    /// Native Parley-vous assertion identity `(run, seq)`.
    #[must_use]
    pub fn assertion_id(&self) -> AssertionId {
        AssertionId::new(self.run.clone(), self.seq)
    }

    fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("factId".to_owned(), Value::String(self.fact_id.clone()));
        map.insert("run".to_owned(), Value::String(self.run.clone()));
        map.insert("seq".to_owned(), Value::String(self.canonical_seq()));
        Value::Object(map)
    }
}

impl Ord for AssertionOverlayTarget {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.fact_id.as_str(), self.run.as_str(), self.seq).cmp(&(
            other.fact_id.as_str(),
            other.run.as_str(),
            other.seq,
        ))
    }
}

impl PartialOrd for AssertionOverlayTarget {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Validated, canonically ordered `ken.assertion-overlay/v1` payload (`RFC 13`, `PR01`–`PR02`).
///
/// Names a nonempty simultaneous set of hypothetical source retractions bound to
/// one pinned provider, namespace, relation, scope, and baseline cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionOverlay {
    scenario_id: String,
    binding: OverlayBinding,
    targets: Vec<AssertionOverlayTarget>,
}

impl AssertionOverlay {
    /// Constructs a validated, canonically ordered [`AssertionOverlay`].
    ///
    /// Targets may arrive in any order; duplicate native `(run, seq)` identities
    /// are rejected and the retained target list is sorted by UTF-8 `factId`,
    /// UTF-8 `run`, and numeric `seq`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError`] if any required text field is empty/whitespace/NUL,
    /// `targets` is empty, or two targets share the same native `(run, seq)` ID.
    pub fn new(
        scenario_id: impl Into<String>,
        binding: OverlayBinding,
        mut targets: Vec<AssertionOverlayTarget>,
    ) -> Result<Self, OverlayError> {
        let scenario_id = scenario_id.into();
        validate_text_field(&scenario_id, "scenarioId")?;
        validate_text_field(&binding.base_cut_digest, "baseCutDigest")?;
        validate_text_field(&binding.provider, "provider")?;
        validate_text_field(&binding.namespace, "namespace")?;
        validate_text_field(&binding.relation, "relation")?;
        validate_text_field(&binding.scope_digest, "scopeDigest")?;

        if targets.is_empty() {
            return Err(OverlayError::EmptyTargets);
        }

        let mut seen_native_ids: BTreeSet<AssertionId> = BTreeSet::new();
        for target in &targets {
            let native_id = target.assertion_id();
            if !seen_native_ids.insert(native_id.clone()) {
                return Err(OverlayError::DuplicateNativeTarget { id: native_id });
            }
        }

        targets.sort();

        Ok(Self {
            scenario_id,
            binding,
            targets,
        })
    }

    /// Canonical wire version tag (`ken.assertion-overlay/v1`).
    #[must_use]
    pub const fn version(&self) -> &'static str {
        ASSERTION_OVERLAY_VERSION
    }

    /// Explicit operation kind (`RetractSourceAssertion`).
    #[must_use]
    pub const fn operation_kind(&self) -> OverlayOperationKind {
        OverlayOperationKind::RetractSourceAssertion
    }

    /// Explicit human-readable operation label (`"Retract source assertion"`).
    #[must_use]
    pub const fn operation_label(&self) -> &'static str {
        RETRACT_SOURCE_ASSERTION_LABEL
    }

    /// Scenario identifier for this hypothetical source retraction.
    #[must_use]
    pub fn scenario_id(&self) -> &str {
        &self.scenario_id
    }

    /// Pinned single-relation source binding.
    #[must_use]
    pub const fn binding(&self) -> &OverlayBinding {
        &self.binding
    }

    /// Pinned baseline provider cut digest.
    #[must_use]
    pub fn base_cut_digest(&self) -> &str {
        &self.binding.base_cut_digest
    }

    /// Provider kind bound to this overlay.
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.binding.provider
    }

    /// Logical namespace bound to this overlay.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.binding.namespace
    }

    /// Single relation bound to this overlay.
    #[must_use]
    pub fn relation(&self) -> &str {
        &self.binding.relation
    }

    /// Canonical scope digest bound to this overlay.
    #[must_use]
    pub fn scope_digest(&self) -> &str {
        &self.binding.scope_digest
    }

    /// Canonically ordered source retraction targets.
    #[must_use]
    pub fn targets(&self) -> &[AssertionOverlayTarget] {
        &self.targets
    }

    /// Builds the canonical wire JSON value (excluding any self-digest).
    #[must_use]
    pub fn canonical_value(&self) -> Value {
        let targets = self
            .targets
            .iter()
            .map(AssertionOverlayTarget::to_json_value)
            .collect();
        let mut map = Map::new();
        map.insert(
            "baseCutDigest".to_owned(),
            Value::String(self.binding.base_cut_digest.clone()),
        );
        map.insert(
            "namespace".to_owned(),
            Value::String(self.binding.namespace.clone()),
        );
        map.insert(
            "provider".to_owned(),
            Value::String(self.binding.provider.clone()),
        );
        map.insert(
            "relation".to_owned(),
            Value::String(self.binding.relation.clone()),
        );
        map.insert(
            "scenarioId".to_owned(),
            Value::String(self.scenario_id.clone()),
        );
        map.insert(
            "scopeDigest".to_owned(),
            Value::String(self.binding.scope_digest.clone()),
        );
        map.insert("targets".to_owned(), Value::Array(targets));
        map.insert(
            "version".to_owned(),
            Value::String(ASSERTION_OVERLAY_VERSION.to_owned()),
        );
        Value::Object(map)
    }

    /// Serializes this overlay to canonical RFC 8785 JCS JSON.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError`] if JCS framing or UTF-8 conversion fails.
    pub fn to_canonical_jcs(&self) -> Result<String, OverlayError> {
        serialize_assertion_overlay_jcs(self)
    }

    /// Computes the domain-separated SHA-256 hex digest under [`ASSERTION_OVERLAY_DOMAIN`].
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError`] if JCS framing fails.
    pub fn digest_hex(&self) -> Result<String, OverlayError> {
        compute_assertion_overlay_digest(self)
    }
}

/// Typed errors emitted while constructing, decoding, or canonicalizing a
/// `ken.assertion-overlay/v1` payload.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum OverlayError {
    /// The overlay wire version was not [`ASSERTION_OVERLAY_VERSION`].
    #[error(
        "unsupported assertion overlay version `{found}` (expected `{ASSERTION_OVERLAY_VERSION}`)"
    )]
    UnsupportedVersion {
        /// Observed version string.
        found: String,
    },

    /// A required top-level or target field was missing.
    #[error("missing required field `{field}` at `{path}`")]
    MissingField {
        /// JSON path of the enclosing object.
        path: String,
        /// Missing field name.
        field: String,
    },

    /// An unrecognized field was present in the payload or a target object.
    #[error("unknown field `{field}` at `{path}`")]
    UnknownField {
        /// JSON path of the enclosing object.
        path: String,
        /// Unexpected field name.
        field: String,
    },

    /// A field had an unexpected JSON value type.
    #[error("invalid type for field `{path}`: expected {expected}")]
    InvalidFieldType {
        /// JSON path of the invalid field.
        path: String,
        /// Expected JSON type description.
        expected: &'static str,
    },

    /// A required text field was empty, whitespace-only, or contained a NUL byte.
    #[error("invalid empty or NUL-bearing field `{field}`")]
    InvalidTextField {
        /// Name of the invalid field.
        field: String,
    },

    /// The `targets` array was empty.
    #[error("assertion overlay targets must be non-empty")]
    EmptyTargets,

    /// A target `seq` string was not canonical base-10 text in `0..=u64::MAX`.
    #[error("invalid canonical u64 sequence `{raw}`: {reason}")]
    InvalidSequence {
        /// Raw observed sequence string.
        raw: String,
        /// Specific validation failure reason.
        reason: String,
    },

    /// Two targets referenced the same native Parley-vous assertion ID `(run, seq)`.
    #[error("duplicate native assertion target ({}, {})", id.run, id.seq)]
    DuplicateNativeTarget {
        /// The duplicated native assertion ID.
        id: AssertionId,
    },

    /// Strict canonical JSON decoding or JCS framing failed.
    #[error(transparent)]
    Canonical(#[from] ken_canon::CanonError),

    /// UTF-8 conversion of canonicalized bytes failed.
    #[error("overlay serialization failed: {reason}")]
    Serialize {
        /// Failure explanation.
        reason: String,
    },
}

/// Parses a canonical decimal unsigned 64-bit sequence string (`RFC 13`, `PR02`).
///
/// Accepts `"0"` or an ASCII base-10 integer without leading zeros, signs, or
/// whitespace in `0..=u64::MAX`.
///
/// # Errors
///
/// Returns [`OverlayError::InvalidSequence`] if `raw` is empty, contains
/// non-ASCII-digit bytes, has leading zeros, or exceeds `u64::MAX`.
pub fn parse_canonical_seq(raw: &str) -> Result<u64, OverlayError> {
    if raw.is_empty() {
        return Err(OverlayError::InvalidSequence {
            raw: raw.to_owned(),
            reason: "sequence must not be empty".to_owned(),
        });
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OverlayError::InvalidSequence {
            raw: raw.to_owned(),
            reason: "sequence must contain only ASCII decimal digits".to_owned(),
        });
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(OverlayError::InvalidSequence {
            raw: raw.to_owned(),
            reason: "sequence must not have leading zeros".to_owned(),
        });
    }
    raw.parse::<u64>()
        .map_err(|_| OverlayError::InvalidSequence {
            raw: raw.to_owned(),
            reason: "sequence exceeds u64::MAX".to_owned(),
        })
}

/// Strictly decodes a `ken.assertion-overlay/v1` JSON payload and canonically orders
/// its target set.
///
/// Uses [`ken_canon::decode_strict_json`] so duplicate JSON keys, NUL bytes,
/// unpaired surrogates, invalid UTF-8, and trailing garbage are rejected before
/// schema validation.
///
/// # Errors
///
/// Returns [`OverlayError`] if strict JSON decoding fails, the version is
/// unsupported, unknown or missing fields are encountered, any `seq` is not
/// canonical decimal `u64` text, `targets` is empty, or a native `(run, seq)` ID
/// appears more than once.
pub fn parse_assertion_overlay_json(json: &str) -> Result<AssertionOverlay, OverlayError> {
    let value = decode_strict_json(json.as_bytes())?;
    decode_overlay_value(&value)
}

/// Serializes a validated [`AssertionOverlay`] to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`OverlayError`] if JCS framing or UTF-8 conversion fails.
pub fn serialize_assertion_overlay_jcs(overlay: &AssertionOverlay) -> Result<String, OverlayError> {
    let value = overlay.canonical_value();
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|e| OverlayError::Serialize {
        reason: e.to_string(),
    })
}

/// Computes lowercase hex `SHA256("ken.assertion-overlay/v1" || 0x00 || JCS(overlay))`.
///
/// # Errors
///
/// Returns [`OverlayError`] if JCS framing fails.
pub fn compute_assertion_overlay_digest(
    overlay: &AssertionOverlay,
) -> Result<String, OverlayError> {
    let value = overlay.canonical_value();
    Ok(domain_digest_hex(ASSERTION_OVERLAY_DOMAIN, &value)?)
}

impl Serialize for AssertionOverlayTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let raw = WireOverlayTarget {
            fact_id: self.fact_id.clone(),
            run: self.run.clone(),
            seq: self.canonical_seq(),
        };
        raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AssertionOverlayTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = WireOverlayTarget::deserialize(deserializer)?;
        let seq = parse_canonical_seq(&raw.seq).map_err(serde::de::Error::custom)?;
        Self::new(raw.fact_id, raw.run, seq).map_err(serde::de::Error::custom)
    }
}

impl Serialize for AssertionOverlay {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let raw = WireAssertionOverlay {
            version: ASSERTION_OVERLAY_VERSION.to_owned(),
            scenario_id: self.scenario_id.clone(),
            base_cut_digest: self.binding.base_cut_digest.clone(),
            provider: self.binding.provider.clone(),
            namespace: self.binding.namespace.clone(),
            relation: self.binding.relation.clone(),
            scope_digest: self.binding.scope_digest.clone(),
            targets: self.targets.clone(),
        };
        raw.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AssertionOverlay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = WireAssertionOverlay::deserialize(deserializer)?;
        if raw.version != ASSERTION_OVERLAY_VERSION {
            return Err(serde::de::Error::custom(OverlayError::UnsupportedVersion {
                found: raw.version,
            }));
        }
        let binding = OverlayBinding {
            base_cut_digest: raw.base_cut_digest,
            provider: raw.provider,
            namespace: raw.namespace,
            relation: raw.relation,
            scope_digest: raw.scope_digest,
        };
        Self::new(raw.scenario_id, binding, raw.targets).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireOverlayTarget {
    fact_id: String,
    run: String,
    seq: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireAssertionOverlay {
    version: String,
    scenario_id: String,
    base_cut_digest: String,
    provider: String,
    namespace: String,
    relation: String,
    scope_digest: String,
    targets: Vec<AssertionOverlayTarget>,
}

fn decode_overlay_value(value: &Value) -> Result<AssertionOverlay, OverlayError> {
    let obj = value
        .as_object()
        .ok_or_else(|| OverlayError::InvalidFieldType {
            path: "$".to_owned(),
            expected: "JSON object",
        })?;
    reject_unknown_fields(obj, "$", &ALLOWED_ROOT_FIELDS)?;

    let version = req_string(obj, "$", "version")?;
    if version != ASSERTION_OVERLAY_VERSION {
        return Err(OverlayError::UnsupportedVersion {
            found: version.to_owned(),
        });
    }

    let scenario_id = req_string(obj, "$", "scenarioId")?.to_owned();
    let binding = OverlayBinding {
        base_cut_digest: req_string(obj, "$", "baseCutDigest")?.to_owned(),
        provider: req_string(obj, "$", "provider")?.to_owned(),
        namespace: req_string(obj, "$", "namespace")?.to_owned(),
        relation: req_string(obj, "$", "relation")?.to_owned(),
        scope_digest: req_string(obj, "$", "scopeDigest")?.to_owned(),
    };

    let targets_val = obj
        .get("targets")
        .ok_or_else(|| OverlayError::MissingField {
            path: "$".to_owned(),
            field: "targets".to_owned(),
        })?;
    let targets_arr = targets_val
        .as_array()
        .ok_or_else(|| OverlayError::InvalidFieldType {
            path: "$.targets".to_owned(),
            expected: "JSON array",
        })?;

    let mut targets = Vec::with_capacity(targets_arr.len());
    for (idx, item) in targets_arr.iter().enumerate() {
        let item_path = format!("$.targets[{idx}]");
        targets.push(decode_target_value(item, &item_path)?);
    }

    AssertionOverlay::new(scenario_id, binding, targets)
}

fn decode_target_value(value: &Value, path: &str) -> Result<AssertionOverlayTarget, OverlayError> {
    let obj = value
        .as_object()
        .ok_or_else(|| OverlayError::InvalidFieldType {
            path: path.to_owned(),
            expected: "JSON object",
        })?;
    reject_unknown_fields(obj, path, &ALLOWED_TARGET_FIELDS)?;

    let fact_id = req_string(obj, path, "factId")?;
    let run = req_string(obj, path, "run")?;
    let seq_val = obj.get("seq").ok_or_else(|| OverlayError::MissingField {
        path: path.to_owned(),
        field: "seq".to_owned(),
    })?;
    let seq_str = seq_val
        .as_str()
        .ok_or_else(|| OverlayError::InvalidFieldType {
            path: format!("{path}.seq"),
            expected: "canonical decimal string",
        })?;
    let seq = parse_canonical_seq(seq_str)?;
    AssertionOverlayTarget::new(fact_id, run, seq)
}

fn reject_unknown_fields(
    obj: &Map<String, Value>,
    path: &str,
    allowed: &[&str],
) -> Result<(), OverlayError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(OverlayError::UnknownField {
                path: path.to_owned(),
                field: key.clone(),
            });
        }
    }
    Ok(())
}

fn req_string<'a>(
    obj: &'a Map<String, Value>,
    path: &str,
    field: &str,
) -> Result<&'a str, OverlayError> {
    let val = obj.get(field).ok_or_else(|| OverlayError::MissingField {
        path: path.to_owned(),
        field: field.to_owned(),
    })?;
    val.as_str().ok_or_else(|| OverlayError::InvalidFieldType {
        path: format!("{path}.{field}"),
        expected: "JSON string",
    })
}

fn validate_text_field(value: &str, field: &str) -> Result<(), OverlayError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(OverlayError::InvalidTextField {
            field: field.to_owned(),
        });
    }
    Ok(())
}
