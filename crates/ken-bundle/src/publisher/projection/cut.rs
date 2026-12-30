//! Fresh projected aggregate cut materialization and canonical cell identity
//! (`RFC 12` §3, `ADR 0003`, `DC02`, `U06`).
//!
//! A [`ProjectedAggregateCut`] (`ken.projected-aggregate-cut/v1`) is constructed
//! starting from an empty output using **only** permitted aggregate cells,
//! approved public labels, and canonical content-addressed public cell IDs
//! (`pubcell:<sha256>`). No private cut digest, private catalog digest, private
//! record identifier, or private lineage reference enters this representation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ken_canon::{
    CanonError, EXACT_INT_TAG, EXACT_RATIONAL_TAG, ExactInt, domain_digest_hex, encode_exact_int,
};
use ken_compiler::SemanticType;
use ken_exec::Value as ExecValue;
use ken_numeric::{ExactBigInt, ExactBigRational, ExactBudget, ExactError, ExactTracker};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value as JsonValue, json};
use thiserror::Error;

/// Wire format version tag for fresh projected aggregate cuts (`U06`).
pub const PROJECTED_CUT_VERSION: &str = "ken.projected-aggregate-cut/v1";

/// Canonical domain separator for [`ProjectedAggregateCut`] SHA-256 digests.
pub const PROJECTED_CUT_DOMAIN: &str = "ken.projected-aggregate-cut/v1";

/// Canonical domain separator for individual content-addressed [`ProjectedCell`] IDs.
pub const PROJECTED_CELL_DOMAIN: &str = "ken.projected-cell/v1";

/// Canonical domain separator for fresh public projected catalog digests.
pub const PROJECTED_CATALOG_DOMAIN: &str = "ken.projected-catalog/v1";

/// Canonical prefix for freshly generated public cell lineage references.
pub const PUBLIC_CELL_REF_PREFIX: &str = "pubcell:";

/// Structural validation or conversion error for projected cuts and claims (`U06`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProjectionError {
    /// A required identifier or label was empty, whitespace-only, or contained NUL.
    #[error("invalid projection identifier {field}: {detail}")]
    InvalidIdentifier {
        /// Field name that failed validation.
        field: &'static str,
        /// Explanation of the validation failure.
        detail: String,
    },
    /// Projection specification was structurally invalid (e.g., duplicate labels, empty schema).
    #[error("invalid projection specification: {detail}")]
    InvalidSpec {
        /// Explanation of the specification error.
        detail: String,
    },
    /// Scalar value could not be represented canonically or violated semantic typing.
    #[error("invalid projected scalar value: {detail}")]
    InvalidScalar {
        /// Explanation of the scalar failure.
        detail: String,
    },
    /// Public replay query IR failed structural validation or referenced unauthorized relations/fields.
    #[error("invalid public replay query: {detail}")]
    InvalidPublicQuery {
        /// Explanation of the query error.
        detail: String,
    },
    /// Projected cut or claim failed canonical integrity or independent replay verification.
    #[error("projected claim verification failed: {detail}")]
    VerificationFailed {
        /// Explanation of the verification failure.
        detail: String,
    },
    /// Projected payload exceeded bounded inspection limits during independent replay.
    #[error("projected payload exceeded {limit_kind} limit: limit {limit}, actual {actual}")]
    ReplayLimitExceeded {
        /// Bounded limit kind (`bytes` or `cells`).
        limit_kind: &'static str,
        /// Configured limit.
        limit: usize,
        /// Observed size or count.
        actual: usize,
    },
    /// Canonical JCS framing or decoding failed.
    #[error("canonical projection encoding error: {0}")]
    Canon(#[from] CanonError),
    /// Exact numeric conversion or budget failed.
    #[error("exact numeric error during projection: {0}")]
    Exact(#[from] ExactError),
    /// Underlying reference executor failure during fresh-cut replay.
    #[error("fresh-cut execution failed: {0}")]
    Exec(#[from] ken_exec::ExecError),
}

/// Role of a public column inside a [`ProjectedAggregateCut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicColumnRole {
    /// Approved public label / grouping coordinate column.
    ApprovedLabel,
    /// Approved aggregate measure column.
    ApprovedMeasure,
}

/// Schema descriptor for one column in a [`ProjectedAggregateCut`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicColumnSchema {
    /// Approved public column name.
    pub public_label: String,
    /// Semantic type of values stored in this column.
    pub semantic_type: SemanticType,
    /// Whether this column is an approved public label or approved aggregate measure.
    pub role: PublicColumnRole,
}

impl Ord for PublicColumnSchema {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.public_label
            .cmp(&other.public_label)
            .then_with(|| self.role.cmp(&other.role))
            .then_with(|| {
                semantic_type_rank(self.semantic_type).cmp(&semantic_type_rank(other.semantic_type))
            })
    }
}

impl PartialOrd for PublicColumnSchema {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

const fn semantic_type_rank(ty: SemanticType) -> u8 {
    match ty {
        SemanticType::Bool => 0,
        SemanticType::String => 1,
        SemanticType::ExactInt => 2,
        SemanticType::ExactRational => 3,
        SemanticType::Binary64Finite => 4,
        SemanticType::Timestamp => 5,
        SemanticType::Null => 6,
    }
}

/// Publication mode encoded inside a [`ProjectedAggregateCut`] and [`super::ProjectedClaim`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectedPublicationKind {
    /// Standard restricted aggregate report replaying only its freshly published cells.
    RestrictedAggregateReport,
    /// Independently assessed summary carrying zero private parent digest (`RFC 12` §3).
    IndependentSummary,
    /// Fully replayable branch carrying an explicitly authorized public parent reference.
    ReplayableBranch,
}

/// Explicitly authorized public parent reference permitted **only** on
/// [`ProjectedPublicationKind::ReplayableBranch`] (`RFC 12` §3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizedPublicParentRef {
    /// Canonical SHA-256 hex digest of the authorized public parent projected cut.
    pub parent_projected_cut_digest: String,
    /// Canonical SHA-256 hex digest of the authorized public parent claim.
    pub parent_claim_digest: String,
    /// Approved public branch label (never a private scenario ID or note).
    pub public_branch_label: String,
    /// Policy relationship label that explicitly authorized this parent linkage.
    pub authorized_relationship: String,
}

impl AuthorizedPublicParentRef {
    /// Validates all fields on this authorized public parent reference.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::InvalidIdentifier`] if any field is empty, contains NUL,
    /// or has a non-hex digest where a 64-character lowercase SHA-256 hex digest is required.
    pub fn validate(&self) -> Result<(), ProjectionError> {
        validate_hex_digest(
            "authorizedParent.parentProjectedCutDigest",
            &self.parent_projected_cut_digest,
        )?;
        validate_hex_digest(
            "authorizedParent.parentClaimDigest",
            &self.parent_claim_digest,
        )?;
        validate_non_empty(
            "authorizedParent.publicBranchLabel",
            &self.public_branch_label,
        )?;
        validate_non_empty(
            "authorizedParent.authorizedRelationship",
            &self.authorized_relationship,
        )?;
        Ok(())
    }
}

/// Canonical, totally ordered public scalar value stored in a [`ProjectedCell`] or
/// [`super::ProjectedRow`].
///
/// Deserializes strictly: every variant rejects unknown keys (including rejecting any
/// `"value"` or extra key on `{"kind":"null"}`, any extra outer key on tagged variants,
/// and any extra inner key inside `exact_rational`'s value object).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ProjectedScalar {
    /// SQL `NULL`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// UTF-8 string without NUL bytes.
    String(String),
    /// Canonical arbitrary-precision signed integer string (e.g. `"100000"`).
    ExactInt(String),
    /// Canonical reduced rational (`num`, `den` with `den > 0`).
    ExactRational {
        /// Canonical decimal numerator string.
        num: String,
        /// Canonical positive decimal denominator string.
        den: String,
    },
    /// Finite IEEE-754 binary64 value stored as a 16-character lowercase hex string of
    /// normalized canonical IEEE-754 bits (`-0.0` normalized to `+0.0`). Serialized as hex
    /// so every JSON token remains strictly within RFC 8785 / IEEE-754 safe integer bounds.
    /// Prohibited on measures in `RestrictedAggregate` mode.
    Binary64Bits(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExactRationalValue {
    num: String,
    den: String,
}

impl<'de> Deserialize<'de> for ProjectedScalar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ProjectedScalarVisitor;

        impl<'de> Visitor<'de> for ProjectedScalarVisitor {
            type Value = ProjectedScalar;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a tagged ProjectedScalar object with only `kind` (and `value` for non-null variants)")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut kind: Option<String> = None;
                let mut value: Option<JsonValue> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value::<String>()?);
                        }
                        "value" => {
                            if value.is_some() {
                                return Err(de::Error::duplicate_field("value"));
                            }
                            value = Some(map.next_value::<JsonValue>()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["kind", "value"]));
                        }
                    }
                }

                let kind = kind.ok_or_else(|| de::Error::missing_field("kind"))?;
                decode_projected_scalar_parts(&kind, value).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_map(ProjectedScalarVisitor)
    }
}

fn decode_projected_scalar_parts(
    kind: &str,
    value: Option<JsonValue>,
) -> Result<ProjectedScalar, String> {
    match kind {
        "null" => {
            if value.is_some() {
                return Err(
                    "unknown field `value` for `null` scalar; expected only `kind`".to_owned(),
                );
            }
            Ok(ProjectedScalar::Null)
        }
        "bool" => match value {
            Some(JsonValue::Bool(b)) => Ok(ProjectedScalar::Bool(b)),
            Some(_) => Err("expected boolean for `bool` scalar `value`".to_owned()),
            None => Err("missing field `value` for `bool` scalar".to_owned()),
        },
        "string" => match value {
            Some(JsonValue::String(s)) => Ok(ProjectedScalar::String(s)),
            Some(_) => Err("expected string for `string` scalar `value`".to_owned()),
            None => Err("missing field `value` for `string` scalar".to_owned()),
        },
        "exact_int" => match value {
            Some(JsonValue::String(s)) => Ok(ProjectedScalar::ExactInt(s)),
            Some(_) => Err("expected string for `exact_int` scalar `value`".to_owned()),
            None => Err("missing field `value` for `exact_int` scalar".to_owned()),
        },
        "exact_rational" => {
            let Some(val) = value else {
                return Err("missing field `value` for `exact_rational` scalar".to_owned());
            };
            let RawExactRationalValue { num, den } = serde_json::from_value(val)
                .map_err(|err| format!("invalid `exact_rational` scalar `value`: {err}"))?;
            Ok(ProjectedScalar::ExactRational { num, den })
        }
        "binary64_bits" => match value {
            Some(JsonValue::String(s)) => Ok(ProjectedScalar::Binary64Bits(s)),
            Some(_) => Err("expected string for `binary64_bits` scalar `value`".to_owned()),
            None => Err("missing field `value` for `binary64_bits` scalar".to_owned()),
        },
        other => Err(format!(
            "unknown projected scalar kind {other:?}; expected one of `null`, `bool`, `string`, `exact_int`, `exact_rational`, `binary64_bits`"
        )),
    }
}

impl ProjectedScalar {
    /// Converts a runtime [`ExecValue`] from `ken-exec` into a validated [`ProjectedScalar`].
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::InvalidScalar`] on NUL-containing strings or nonfinite floats.
    pub fn from_exec_value(value: &ExecValue) -> Result<Self, ProjectionError> {
        match value {
            ExecValue::Null => Ok(Self::Null),
            ExecValue::Bool(b) => Ok(Self::Bool(*b)),
            ExecValue::String(s) => {
                if s.as_bytes().contains(&0) {
                    return Err(ProjectionError::InvalidScalar {
                        detail: "string value must not contain NUL byte".to_owned(),
                    });
                }
                Ok(Self::String(s.clone()))
            }
            ExecValue::ExactInt(i) => {
                let raw = i.to_canonical_string();
                let parsed = ExactInt::parse(&raw)?;
                Ok(Self::ExactInt(parsed.as_str().to_owned()))
            }
            ExecValue::ExactRational(r) => {
                let num = ExactInt::parse(&r.num_string())?;
                let den = ExactInt::parse(&r.den_string())?;
                Ok(Self::ExactRational {
                    num: num.as_str().to_owned(),
                    den: den.as_str().to_owned(),
                })
            }
            ExecValue::Binary64Finite(f) => {
                if !f.is_finite() {
                    return Err(ProjectionError::InvalidScalar {
                        detail: "nonfinite binary64 value is forbidden".to_owned(),
                    });
                }
                let normalized = if *f == 0.0 { 0.0 } else { *f };
                Ok(Self::Binary64Bits(format!("{:016x}", normalized.to_bits())))
            }
        }
    }

    /// Validates this scalar and converts it back into a `ken-exec` [`ExecValue`].
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] if the scalar fails canonical validation or exceeds `budget`.
    pub fn to_exec_value(&self, budget: ExactBudget) -> Result<ExecValue, ProjectionError> {
        self.validate()?;
        let mut tracker = ExactTracker::new(budget);
        match self {
            Self::Null => Ok(ExecValue::Null),
            Self::Bool(b) => Ok(ExecValue::Bool(*b)),
            Self::String(s) => Ok(ExecValue::String(s.clone())),
            Self::ExactInt(raw) => {
                let int = ExactBigInt::parse_str(raw, &mut tracker)?;
                Ok(ExecValue::ExactInt(int))
            }
            Self::ExactRational { num, den } => {
                let num_i = ExactBigInt::parse_str(num, &mut tracker)?;
                let den_i = ExactBigInt::parse_str(den, &mut tracker)?;
                let rat = ExactBigRational::from_ints(&num_i, &den_i, &tracker)?;
                Ok(ExecValue::ExactRational(rat))
            }
            Self::Binary64Bits(hex_bits) => {
                let bits = parse_binary64_hex_bits(hex_bits)?;
                let f = f64::from_bits(bits);
                if !f.is_finite() {
                    return Err(ProjectionError::InvalidScalar {
                        detail: "nonfinite binary64 bit pattern".to_owned(),
                    });
                }
                let normalized = if f == 0.0 { 0.0 } else { f };
                Ok(ExecValue::Binary64Finite(normalized))
            }
        }
    }

    /// Validates canonical representation invariants of this scalar.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::InvalidScalar`] or [`ProjectionError::Canon`] on violation.
    pub fn validate(&self) -> Result<(), ProjectionError> {
        match self {
            Self::Null | Self::Bool(_) => Ok(()),
            Self::String(s) => {
                if s.as_bytes().contains(&0) {
                    return Err(ProjectionError::InvalidScalar {
                        detail: "projected string must not contain NUL byte".to_owned(),
                    });
                }
                Ok(())
            }
            Self::ExactInt(raw) => {
                let parsed = ExactInt::parse(raw)?;
                if parsed.as_str() != raw {
                    return Err(ProjectionError::InvalidScalar {
                        detail: format!("non-canonical exact integer {raw:?}"),
                    });
                }
                Ok(())
            }
            Self::ExactRational { num, den } => {
                let num_parsed = ExactInt::parse(num)?;
                let den_parsed = ExactInt::parse(den)?;
                if num_parsed.as_str() != num
                    || den_parsed.as_str() != den
                    || den == "0"
                    || den.starts_with('-')
                {
                    return Err(ProjectionError::InvalidScalar {
                        detail: format!("non-canonical exact rational {num}/{den}"),
                    });
                }
                let mut tracker = ExactTracker::new(ExactBudget::default());
                let num_i = ExactBigInt::parse_str(num, &mut tracker)?;
                let den_i = ExactBigInt::parse_str(den, &mut tracker)?;
                let reduced = ExactBigRational::from_ints(&num_i, &den_i, &tracker)?;
                if reduced.num_string() != *num || reduced.den_string() != *den {
                    return Err(ProjectionError::InvalidScalar {
                        detail: format!("unreduced exact rational {num}/{den}"),
                    });
                }
                Ok(())
            }
            Self::Binary64Bits(hex_bits) => {
                let bits = parse_binary64_hex_bits(hex_bits)?;
                let f = f64::from_bits(bits);
                if !f.is_finite() {
                    return Err(ProjectionError::InvalidScalar {
                        detail: "nonfinite binary64 bit pattern".to_owned(),
                    });
                }
                if f == 0.0 && f.is_sign_negative() {
                    return Err(ProjectionError::InvalidScalar {
                        detail: "negative zero must be normalized to +0.0".to_owned(),
                    });
                }
                Ok(())
            }
        }
    }

    /// Checks whether this scalar matches the declared [`SemanticType`].
    #[must_use]
    pub const fn matches_semantic_type(&self, ty: SemanticType) -> bool {
        matches!(
            (self, ty),
            (Self::Null, _)
                | (Self::Bool(_), SemanticType::Bool)
                | (
                    Self::String(_),
                    SemanticType::String | SemanticType::Timestamp
                )
                | (Self::ExactInt(_), SemanticType::ExactInt)
                | (Self::ExactRational { .. }, SemanticType::ExactRational)
                | (Self::Binary64Bits(_), SemanticType::Binary64Finite)
        )
    }

    /// Encodes this scalar into canonical JCS-safe JSON (`$type` tags for exact numbers).
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] if validation or canonical encoding fails.
    pub fn to_canonical_json(&self) -> Result<JsonValue, ProjectionError> {
        self.validate()?;
        match self {
            Self::Null => Ok(JsonValue::Null),
            Self::Bool(b) => Ok(JsonValue::Bool(*b)),
            Self::String(s) => Ok(JsonValue::String(s.clone())),
            Self::ExactInt(raw) => {
                let parsed = ExactInt::parse(raw)?;
                Ok(encode_exact_int(&parsed))
            }
            Self::ExactRational { num, den } => {
                let mut map = Map::new();
                map.insert(
                    "$type".to_owned(),
                    JsonValue::String(EXACT_RATIONAL_TAG.to_owned()),
                );
                map.insert("den".to_owned(), JsonValue::String(den.clone()));
                map.insert("num".to_owned(), JsonValue::String(num.clone()));
                Ok(JsonValue::Object(map))
            }
            Self::Binary64Bits(hex_bits) => {
                let bits = parse_binary64_hex_bits(hex_bits)?;
                let f = f64::from_bits(bits);
                let num = serde_json::Number::from_f64(f).ok_or_else(|| {
                    ProjectionError::InvalidScalar {
                        detail: "nonfinite binary64 value".to_owned(),
                    }
                })?;
                Ok(JsonValue::Number(num))
            }
        }
    }

    /// Extracts an exact `i128` if this scalar is a canonical [`ProjectedScalar::ExactInt`]
    /// fitting in `i128`.
    #[must_use]
    pub fn as_exact_i128(&self) -> Option<i128> {
        match self {
            Self::ExactInt(raw) => raw.parse::<i128>().ok(),
            _ => None,
        }
    }

    /// Returns `true` if this scalar is a tagged exact integer or rational.
    #[must_use]
    pub const fn is_exact_numeric(&self) -> bool {
        matches!(self, Self::ExactInt(_) | Self::ExactRational { .. })
    }
}

/// One permitted aggregate cell materialized inside a [`ProjectedAggregateCut`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedCell {
    /// Deterministic content-addressed public cell identifier (`pubcell:<sha256>`).
    pub cell_ref: String,
    /// Approved public label coordinates for this cell.
    pub public_labels: BTreeMap<String, ProjectedScalar>,
    /// Approved aggregate measure values for this cell.
    pub aggregate_values: BTreeMap<String, ProjectedScalar>,
}

impl ProjectedCell {
    /// Materializes a [`ProjectedCell`] with its canonical content-addressed `pubcell:<sha256>`
    /// reference computed strictly from `public_labels` and `aggregate_values`.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] if any label name or scalar is invalid or hashing fails.
    pub fn new(
        public_labels: BTreeMap<String, ProjectedScalar>,
        aggregate_values: BTreeMap<String, ProjectedScalar>,
    ) -> Result<Self, ProjectionError> {
        let cell_ref = compute_public_cell_ref(&public_labels, &aggregate_values)?;
        Ok(Self {
            cell_ref,
            public_labels,
            aggregate_values,
        })
    }
}

/// Fresh materialized public cut of permitted aggregate cells (`ken.projected-aggregate-cut/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedAggregateCut {
    /// Wire format version (`ken.projected-aggregate-cut/v1`).
    pub version: String,
    /// Canonical domain-separated SHA-256 hex digest over all cut fields.
    pub projected_cut_digest: String,
    /// Canonical SHA-256 hex digest of the fresh public projected schema (never private catalog).
    pub public_catalog_digest: String,
    /// Approved public relation name for independent replay.
    pub public_relation: String,
    /// Publication kind (`restricted_aggregate_report`, `independent_summary`, `replayable_branch`).
    pub publication_kind: ProjectedPublicationKind,
    /// Canonically sorted public column schema.
    pub columns: Vec<PublicColumnSchema>,
    /// Canonically sorted permitted aggregate cells.
    pub cells: Vec<ProjectedCell>,
    /// Optional explicitly authorized public parent reference (ONLY for `ReplayableBranch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_parent: Option<AuthorizedPublicParentRef>,
}

impl ProjectedAggregateCut {
    /// Materializes a new [`ProjectedAggregateCut`] from an empty output, sorting columns and
    /// cells canonically and computing fresh public catalog and cut digests.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] on invalid identifiers, duplicate columns/cells, violated
    /// parent-reference invariants, or canonical hashing failure.
    pub fn materialize(
        public_relation: String,
        publication_kind: ProjectedPublicationKind,
        mut columns: Vec<PublicColumnSchema>,
        mut cells: Vec<ProjectedCell>,
        authorized_parent: Option<AuthorizedPublicParentRef>,
    ) -> Result<Self, ProjectionError> {
        validate_non_empty("publicRelation", &public_relation)?;
        validate_parent_invariant(publication_kind, authorized_parent.as_ref())?;
        columns.sort();
        validate_columns(&columns)?;
        cells.sort();

        let public_catalog_digest = compute_public_catalog_digest(&public_relation, &columns)?;
        let projected_cut_digest = compute_projected_cut_digest(
            &public_catalog_digest,
            &public_relation,
            publication_kind,
            &columns,
            &cells,
            authorized_parent.as_ref(),
        )?;

        let cut = Self {
            version: PROJECTED_CUT_VERSION.to_owned(),
            projected_cut_digest,
            public_catalog_digest,
            public_relation,
            publication_kind,
            columns,
            cells,
            authorized_parent,
        };
        cut.verify()?;
        Ok(cut)
    }

    /// Independently verifies every structural and cryptographic invariant of this cut.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError::VerificationFailed`] on any version, schema, sort-order,
    /// parent-link, cell-ref, or digest mismatch.
    pub fn verify(&self) -> Result<(), ProjectionError> {
        if self.version != PROJECTED_CUT_VERSION {
            return Err(ProjectionError::VerificationFailed {
                detail: format!(
                    "unsupported projected cut version {:?}; expected {:?}",
                    self.version, PROJECTED_CUT_VERSION
                ),
            });
        }
        validate_non_empty("publicRelation", &self.public_relation)?;
        validate_parent_invariant(self.publication_kind, self.authorized_parent.as_ref())?;
        validate_columns(&self.columns)?;

        if !self.columns.windows(2).all(|w| w[0] < w[1]) {
            return Err(ProjectionError::VerificationFailed {
                detail: "projected cut columns are not strictly canonically sorted".to_owned(),
            });
        }

        let label_cols: BTreeMap<&str, SemanticType> = self
            .columns
            .iter()
            .filter(|c| c.role == PublicColumnRole::ApprovedLabel)
            .map(|c| (c.public_label.as_str(), c.semantic_type))
            .collect();
        let measure_cols: BTreeMap<&str, SemanticType> = self
            .columns
            .iter()
            .filter(|c| c.role == PublicColumnRole::ApprovedMeasure)
            .map(|c| (c.public_label.as_str(), c.semantic_type))
            .collect();

        let mut seen_label_keys = BTreeSet::new();
        let mut seen_cell_refs = BTreeSet::new();
        for cell in &self.cells {
            verify_cell_against_schema(cell, &label_cols, &measure_cols)?;
            if !seen_label_keys.insert(&cell.public_labels) {
                return Err(ProjectionError::VerificationFailed {
                    detail: "duplicate public label tuple in projected cut".to_owned(),
                });
            }
            if !seen_cell_refs.insert(cell.cell_ref.as_str()) {
                return Err(ProjectionError::VerificationFailed {
                    detail: format!("duplicate cell_ref {:?} in projected cut", cell.cell_ref),
                });
            }
        }
        if !self.cells.windows(2).all(|w| w[0] < w[1]) {
            return Err(ProjectionError::VerificationFailed {
                detail: "projected cut cells are not strictly canonically sorted".to_owned(),
            });
        }

        let expected_catalog_digest =
            compute_public_catalog_digest(&self.public_relation, &self.columns)?;
        if self.public_catalog_digest != expected_catalog_digest {
            return Err(ProjectionError::VerificationFailed {
                detail: "publicCatalogDigest mismatch".to_owned(),
            });
        }
        let expected_cut_digest = compute_projected_cut_digest(
            &self.public_catalog_digest,
            &self.public_relation,
            self.publication_kind,
            &self.columns,
            &self.cells,
            self.authorized_parent.as_ref(),
        )?;
        if self.projected_cut_digest != expected_cut_digest {
            return Err(ProjectionError::VerificationFailed {
                detail: "projectedCutDigest mismatch".to_owned(),
            });
        }
        Ok(())
    }

    /// Returns the set of all valid public cell references (`pubcell:...`) in this cut.
    #[must_use]
    pub fn cell_ref_set(&self) -> BTreeSet<&str> {
        self.cells.iter().map(|c| c.cell_ref.as_str()).collect()
    }
}

pub(crate) fn compute_public_cell_ref(
    public_labels: &BTreeMap<String, ProjectedScalar>,
    aggregate_values: &BTreeMap<String, ProjectedScalar>,
) -> Result<String, ProjectionError> {
    let mut labels_obj = Map::new();
    for (k, v) in public_labels {
        validate_non_empty("publicLabel", k)?;
        labels_obj.insert(k.clone(), v.to_canonical_json()?);
    }
    let mut measures_obj = Map::new();
    for (k, v) in aggregate_values {
        validate_non_empty("aggregateMeasure", k)?;
        measures_obj.insert(k.clone(), v.to_canonical_json()?);
    }
    let payload = json!({
        "aggregateValues": JsonValue::Object(measures_obj),
        "publicLabels": JsonValue::Object(labels_obj),
    });
    let digest = domain_digest_hex(PROJECTED_CELL_DOMAIN, &payload)?;
    Ok(format!("{PUBLIC_CELL_REF_PREFIX}{digest}"))
}

pub(crate) fn compute_public_catalog_digest(
    public_relation: &str,
    columns: &[PublicColumnSchema],
) -> Result<String, ProjectionError> {
    let payload = json!({
        "columns": columns,
        "publicRelation": public_relation,
        "version": PROJECTED_CATALOG_DOMAIN,
    });
    Ok(domain_digest_hex(PROJECTED_CATALOG_DOMAIN, &payload)?)
}

pub(crate) fn compute_projected_cut_digest(
    public_catalog_digest: &str,
    public_relation: &str,
    publication_kind: ProjectedPublicationKind,
    columns: &[PublicColumnSchema],
    cells: &[ProjectedCell],
    authorized_parent: Option<&AuthorizedPublicParentRef>,
) -> Result<String, ProjectionError> {
    let mut obj = Map::new();
    obj.insert(
        "cells".to_owned(),
        serde_json::to_value(cells).map_err(|e| canon_ser_err(&e))?,
    );
    obj.insert(
        "columns".to_owned(),
        serde_json::to_value(columns).map_err(|e| canon_ser_err(&e))?,
    );
    obj.insert(
        "publicCatalogDigest".to_owned(),
        JsonValue::String(public_catalog_digest.to_owned()),
    );
    obj.insert(
        "publicRelation".to_owned(),
        JsonValue::String(public_relation.to_owned()),
    );
    obj.insert(
        "publicationKind".to_owned(),
        serde_json::to_value(publication_kind).map_err(|e| canon_ser_err(&e))?,
    );
    obj.insert(
        "version".to_owned(),
        JsonValue::String(PROJECTED_CUT_VERSION.to_owned()),
    );
    if let Some(parent) = authorized_parent {
        obj.insert(
            "authorizedParent".to_owned(),
            serde_json::to_value(parent).map_err(|e| canon_ser_err(&e))?,
        );
    }
    Ok(domain_digest_hex(
        PROJECTED_CUT_DOMAIN,
        &JsonValue::Object(obj),
    )?)
}

fn validate_parent_invariant(
    kind: ProjectedPublicationKind,
    authorized_parent: Option<&AuthorizedPublicParentRef>,
) -> Result<(), ProjectionError> {
    match (kind, authorized_parent) {
        (ProjectedPublicationKind::ReplayableBranch, Some(parent)) => parent.validate(),
        (ProjectedPublicationKind::ReplayableBranch, None) => {
            Err(ProjectionError::VerificationFailed {
                detail: "replayable_branch cut requires an authorizedParent reference".to_owned(),
            })
        }
        (
            ProjectedPublicationKind::RestrictedAggregateReport
            | ProjectedPublicationKind::IndependentSummary,
            None,
        ) => Ok(()),
        (
            ProjectedPublicationKind::RestrictedAggregateReport
            | ProjectedPublicationKind::IndependentSummary,
            Some(_),
        ) => Err(ProjectionError::VerificationFailed {
            detail: "restricted_aggregate_report and independent_summary must carry zero parent reference"
                .to_owned(),
        }),
    }
}

fn validate_columns(columns: &[PublicColumnSchema]) -> Result<(), ProjectionError> {
    if columns.is_empty() {
        return Err(ProjectionError::InvalidSpec {
            detail: "projected cut must declare at least one public column".to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut has_measure = false;
    for col in columns {
        validate_non_empty("column.publicLabel", &col.public_label)?;
        if !seen.insert(col.public_label.as_str()) {
            return Err(ProjectionError::InvalidSpec {
                detail: format!("duplicate public column label {:?}", col.public_label),
            });
        }
        if col.role == PublicColumnRole::ApprovedMeasure {
            has_measure = true;
        }
    }
    if !has_measure {
        return Err(ProjectionError::InvalidSpec {
            detail: "projected cut must declare at least one approved measure column".to_owned(),
        });
    }
    Ok(())
}

fn verify_cell_against_schema(
    cell: &ProjectedCell,
    label_cols: &BTreeMap<&str, SemanticType>,
    measure_cols: &BTreeMap<&str, SemanticType>,
) -> Result<(), ProjectionError> {
    if !cell.cell_ref.starts_with(PUBLIC_CELL_REF_PREFIX) {
        return Err(ProjectionError::VerificationFailed {
            detail: format!(
                "cell_ref {:?} must start with {PUBLIC_CELL_REF_PREFIX:?}",
                cell.cell_ref
            ),
        });
    }
    if cell.public_labels.len() != label_cols.len() {
        return Err(ProjectionError::VerificationFailed {
            detail: "cell publicLabels keys do not match declared label schema".to_owned(),
        });
    }
    for (name, val) in &cell.public_labels {
        let Some(&expected_ty) = label_cols.get(name.as_str()) else {
            return Err(ProjectionError::VerificationFailed {
                detail: format!("undeclared public label {name:?} in projected cell"),
            });
        };
        val.validate()?;
        if !val.matches_semantic_type(expected_ty) {
            return Err(ProjectionError::VerificationFailed {
                detail: format!("label {name:?} value disagrees with declared semantic type"),
            });
        }
    }
    if cell.aggregate_values.len() != measure_cols.len() {
        return Err(ProjectionError::VerificationFailed {
            detail: "cell aggregateValues keys do not match declared measure schema".to_owned(),
        });
    }
    for (name, val) in &cell.aggregate_values {
        let Some(&expected_ty) = measure_cols.get(name.as_str()) else {
            return Err(ProjectionError::VerificationFailed {
                detail: format!("undeclared aggregate measure {name:?} in projected cell"),
            });
        };
        val.validate()?;
        if !val.matches_semantic_type(expected_ty) {
            return Err(ProjectionError::VerificationFailed {
                detail: format!("measure {name:?} value disagrees with declared semantic type"),
            });
        }
    }
    let expected_ref = compute_public_cell_ref(&cell.public_labels, &cell.aggregate_values)?;
    if cell.cell_ref != expected_ref {
        return Err(ProjectionError::VerificationFailed {
            detail: format!(
                "cell_ref mismatch: expected {expected_ref:?}, found {:?}",
                cell.cell_ref
            ),
        });
    }
    Ok(())
}

pub(crate) fn validate_non_empty(field: &'static str, value: &str) -> Result<(), ProjectionError> {
    if value.trim().is_empty() {
        return Err(ProjectionError::InvalidIdentifier {
            field,
            detail: "must not be empty or whitespace".to_owned(),
        });
    }
    if value.as_bytes().contains(&0) {
        return Err(ProjectionError::InvalidIdentifier {
            field,
            detail: "must not contain NUL byte".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_hex_digest(field: &'static str, value: &str) -> Result<(), ProjectionError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ProjectionError::InvalidIdentifier {
            field,
            detail: "must be a 64-character lowercase hexadecimal SHA-256 digest".to_owned(),
        });
    }
    Ok(())
}

fn parse_binary64_hex_bits(hex_bits: &str) -> Result<u64, ProjectionError> {
    if hex_bits.len() != 16
        || !hex_bits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ProjectionError::InvalidScalar {
            detail: "binary64 bits must be 16 lowercase hexadecimal characters".to_owned(),
        });
    }
    u64::from_str_radix(hex_bits, 16).map_err(|_| ProjectionError::InvalidScalar {
        detail: "invalid binary64 hex bit pattern".to_owned(),
    })
}

pub(crate) fn canon_ser_err(err: &serde_json::Error) -> ProjectionError {
    ProjectionError::VerificationFailed {
        detail: format!("JSON serialization failed: {err}"),
    }
}

#[allow(dead_code)]
const _EXACT_TAGS_USED: (&str, &str) = (EXACT_INT_TAG, EXACT_RATIONAL_TAG);
