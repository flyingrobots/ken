//! Typed absence reasons, preserved left grains, bounded budgets, direction-by-multiplicity
//! semantics, and canonical result digesting for v2 anti-joins (`RFC-11` §J06; `V05`).

use std::collections::BTreeMap;

use ken_canon::{EXACT_RATIONAL_TAG, ExactInt, domain_digest_hex, encode_exact_int};
use ken_compiler::{
    DEFAULT_MAX_DISTINCT_KEYS, DEFAULT_MAX_JOIN_SCAN_ROWS, DEFAULT_MAX_WITNESS_BYTES,
    JoinCoverageBudget, JoinDirection, JoinKeyTuple, JoinMatchCoverageMode,
};
use ken_numeric::ExactBudget;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue, json};

use crate::anti_join::error::AntiJoinError;
use crate::exec::{ExecError, Row, Value};

/// Canonical digest domain for deterministic anti-join row + absence-basis comparison.
///
/// Full join receipt serialization (`ken.join-receipt/v1`) belongs to `V06` (`#125`).
pub const ANTI_JOIN_RESULT_DOMAIN: &str = "ken.anti-join-result/v1";

/// Default maximum key comparison operations charged during anti-join evaluation.
pub const DEFAULT_MAX_ANTI_JOIN_COMPARISONS: usize = 100_000;

/// Default maximum output rows emitted by one bounded anti-join execution.
pub const DEFAULT_MAX_ANTI_JOIN_EMITTED_ROWS: usize = 10_000;

/// Default maximum estimated working memory in bytes retained during anti-join execution (64 MiB).
pub const DEFAULT_MAX_ANTI_JOIN_WORKING_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Explicit resource bounds enforced during bounded v2 anti-join execution (`RFC-11` §J08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AntiJoinBudget {
    /// Maximum raw rows permitted from the left Silver scan.
    pub max_left_scan_rows: usize,
    /// Maximum raw rows permitted from the right Silver scan.
    pub max_right_scan_rows: usize,
    /// Maximum distinct non-null join keys `|K|` permitted.
    pub max_distinct_keys: usize,
    /// Maximum canonical UTF-8 byte length of the bound [`ken_compiler::JoinMatchWitness`].
    pub max_witness_bytes: usize,
    /// Maximum key comparison steps permitted during right-index construction, lookup, and post-join ops.
    pub max_comparisons: usize,
    /// Maximum qualifying rows permitted to be emitted.
    pub max_emitted_rows: usize,
    /// Maximum estimated working memory in bytes retained across scans, bags, and post-join rows.
    pub max_working_memory_bytes: usize,
    /// Exact arithmetic and memory budget for post-join expressions and aggregations.
    pub exact_budget: ExactBudget,
}

impl AntiJoinBudget {
    /// Frozen default resource bounds for bounded v2 anti-join execution.
    pub const DEFAULT: Self = Self {
        max_left_scan_rows: DEFAULT_MAX_JOIN_SCAN_ROWS,
        max_right_scan_rows: DEFAULT_MAX_JOIN_SCAN_ROWS,
        max_distinct_keys: DEFAULT_MAX_DISTINCT_KEYS,
        max_witness_bytes: DEFAULT_MAX_WITNESS_BYTES,
        max_comparisons: DEFAULT_MAX_ANTI_JOIN_COMPARISONS,
        max_emitted_rows: DEFAULT_MAX_ANTI_JOIN_EMITTED_ROWS,
        max_working_memory_bytes: DEFAULT_MAX_ANTI_JOIN_WORKING_MEMORY_BYTES,
        exact_budget: ExactBudget {
            max_int_bits: 4_096,
            max_rational_bits: 4_096,
            max_ops: 1_000_000,
            max_retained_values: 100_000,
        },
    };

    /// Projects this execution budget to a `V03` [`JoinCoverageBudget`] for witness verification.
    #[must_use]
    pub fn to_coverage_budget(&self) -> JoinCoverageBudget {
        JoinCoverageBudget {
            max_distinct_keys: self.max_distinct_keys,
            max_witness_bytes: self.max_witness_bytes,
            max_left_rows: self.max_left_scan_rows,
            max_right_rows: self.max_right_scan_rows,
            evidence_limits: JoinCoverageBudget::DEFAULT.evidence_limits,
        }
    }
}

impl Default for AntiJoinBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Verified zero-match absence evidence proving a non-null left key had zero qualifying
/// right rows under the aligned cut without exposing any right-side payloads (`RFC-11` §J06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WitnessedAbsence {
    /// Non-null ordered left key tuple whose right-side absence is established.
    pub key: JoinKeyTuple,
    /// Stable witness identifier from the verified `ken.join-match-witness/v1`.
    pub witness_id: String,
    /// Lowercase 64-hex SHA-256 digest of the verified `ken.join-match-witness/v1`.
    pub match_witness_digest: String,
    /// Canonical `ken.segment-rows/v1` empty-bag SHA-256 digest verified for this key.
    pub empty_right_bag_digest: String,
    /// Coverage mode that established zero matches (`FullRightRelation` or `KeyScopedMultiplicities`).
    pub coverage_mode: JoinMatchCoverageMode,
    /// Declared relationship name from `ken.evidence-catalog/v1`.
    pub relationship: String,
    /// Verified traversal direction (`Forward` or `Reverse`).
    pub direction: JoinDirection,
    /// Discharged `AlignedMatchCoverage` obligation identifier.
    pub obligation_id: String,
}

/// Genuine SQL `NULL`-key absence justification for a left row whose key columns were all
/// present and at least one evaluated explicitly to SQL `NULL` (`RFC-11` §J05–§J06).
///
/// Withheld/redacted key columns are rejected before emission and NEVER produce `NullKeyAbsence`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NullKeyAbsence {
    /// Ordered non-empty list of left key field IDs that evaluated explicitly to SQL `NULL`.
    pub null_key_fields: Vec<String>,
    /// Declared relationship name from `ken.evidence-catalog/v1`.
    pub relationship: String,
    /// Verified traversal direction (`Forward` or `Reverse`).
    pub direction: JoinDirection,
}

/// Typed absence justification required on every emitted anti-join left grain (`RFC-11` §J06).
///
/// Every anti-join emission MUST carry either a verified zero-match witness or a genuine
/// SQL `NULL`-key basis; missing or unverified evidence never produces an output row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AbsenceBasis {
    /// Non-null key proven absent by a verified zero-match entry in `ken.join-match-witness/v1`.
    WitnessedZeroMatch(WitnessedAbsence),
    /// Explicit SQL `NULL` key component made key equality unknown (all key fields present).
    NullKey(NullKeyAbsence),
}

impl AbsenceBasis {
    /// Returns `true` iff this basis is [`Self::WitnessedZeroMatch`].
    #[must_use]
    pub const fn is_witnessed_zero_match(&self) -> bool {
        matches!(self, Self::WitnessedZeroMatch(_))
    }

    /// Returns `true` iff this basis is [`Self::NullKey`].
    #[must_use]
    pub const fn is_null_key(&self) -> bool {
        matches!(self, Self::NullKey(_))
    }

    /// Borrows the [`WitnessedAbsence`] payload if this is [`Self::WitnessedZeroMatch`].
    #[must_use]
    pub const fn as_witnessed_zero_match(&self) -> Option<&WitnessedAbsence> {
        match self {
            Self::WitnessedZeroMatch(w) => Some(w),
            Self::NullKey(_) => None,
        }
    }

    /// Borrows the [`NullKeyAbsence`] payload if this is [`Self::NullKey`].
    #[must_use]
    pub const fn as_null_key(&self) -> Option<&NullKeyAbsence> {
        match self {
            Self::NullKey(n) => Some(n),
            Self::WitnessedZeroMatch(_) => None,
        }
    }
}

/// One preserved component of a left Silver relation's non-null grain tuple.
#[derive(Debug, Clone, PartialEq)]
pub struct AntiJoinGrainField {
    /// Left Silver grain field identifier.
    pub field_id: String,
    /// Exact non-null grain value.
    pub value: Value,
}

/// Absence lineage attached to one [`AntiJoinOutputRow`].
///
/// Row-preserving stages (`Join`, `Filter`, `Project`, `Sort`, `Limit`) always emit
/// [`Self::Row`], binding each qualifying left grain to its exact [`AbsenceBasis`] even
/// when projections hide the grain columns. Grouping stages emit [`Self::Grouped`],
/// retaining every contributing grain and absence basis in canonical order.
#[derive(Debug, Clone, PartialEq)]
pub enum AntiJoinRowBasis {
    /// Single qualifying left grain preserved through row-level post-join stages.
    Row {
        /// Ordered non-null left grain tuple preserved across projections.
        left_grain: Vec<AntiJoinGrainField>,
        /// Typed absence basis justifying emission of this left grain.
        basis: AbsenceBasis,
    },
    /// Grouped aggregate row over zero or more qualifying left grains.
    Grouped {
        /// Contributing qualifying left grains in deterministic canonical order.
        contributing_grains: Vec<Vec<AntiJoinGrainField>>,
        /// Contributing typed absence bases in deterministic canonical order.
        bases: Vec<AbsenceBasis>,
    },
}

/// One deterministic output row emitted by [`crate::execute_anti_join`].
///
/// Carries strictly left-side or post-join fields, strictly left-side native lineage
/// references, and its typed absence basis — exposing zero right-side payloads.
#[derive(Debug, Clone, PartialEq)]
pub struct AntiJoinOutputRow {
    /// Output field values keyed by field ID or unique projection/aggregate alias.
    pub fields: BTreeMap<String, Value>,
    /// Sorted, deduplicated left-side native evidence references (never right-side refs).
    pub evidence_refs: Vec<String>,
    /// Preserved left grain(s) and typed absence basis proving qualification.
    pub absence: AntiJoinRowBasis,
}

impl AntiJoinOutputRow {
    /// Returns the single [`AbsenceBasis`] if this is a non-grouped row.
    #[must_use]
    pub const fn absence_basis(&self) -> Option<&AbsenceBasis> {
        match &self.absence {
            AntiJoinRowBasis::Row { basis, .. } => Some(basis),
            AntiJoinRowBasis::Grouped { .. } => None,
        }
    }

    /// Returns the preserved ordered left grain if this is a non-grouped row.
    #[must_use]
    pub fn left_grain(&self) -> Option<&[AntiJoinGrainField]> {
        match &self.absence {
            AntiJoinRowBasis::Row { left_grain, .. } => Some(left_grain),
            AntiJoinRowBasis::Grouped { .. } => None,
        }
    }

    /// Returns all [`AbsenceBasis`] justifications backing this output row.
    #[must_use]
    pub fn all_absence_bases(&self) -> Vec<&AbsenceBasis> {
        match &self.absence {
            AntiJoinRowBasis::Row { basis, .. } => vec![basis],
            AntiJoinRowBasis::Grouped { bases, .. } => bases.iter().collect(),
        }
    }

    /// Projects this output row to a plain [`Row`] carrying fields and left lineage.
    #[must_use]
    pub fn to_plain_row(&self) -> Row {
        Row::with_evidence(self.fields.clone(), self.evidence_refs.clone())
    }
}

/// Deterministic execution statistics and provider scan counts for an anti-join run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AntiJoinExecutionStats {
    /// Number of left Silver provider scans executed (always `1` on success).
    pub left_scan_count: usize,
    /// Number of right Silver provider scans executed (`0` when `L` or `K` is empty in no-scan/key-scoped mode; `1` otherwise).
    pub right_scan_count: usize,
    /// Total raw rows scanned from the left Silver relation.
    pub left_rows_scanned: usize,
    /// Left rows surviving local left filters (`|L|`).
    pub left_rows_filtered: usize,
    /// Total raw rows scanned from the right Silver relation.
    pub right_rows_scanned: usize,
    /// Distinct non-null demanded keys verified (`|K|`).
    pub distinct_keys_checked: usize,
    /// Total key comparison steps charged against `max_comparisons`.
    pub comparisons_used: usize,
    /// Left rows qualifying via [`AbsenceBasis::WitnessedZeroMatch`] before post-join stages.
    pub witnessed_absence_rows: usize,
    /// Left rows qualifying via [`AbsenceBasis::NullKey`] before post-join stages.
    pub null_key_rows: usize,
    /// Left rows dropped because at least one verified right match existed.
    pub matched_rows_dropped: usize,
}

/// Verified complete outcome returned exclusively when bounded anti-join execution succeeds.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct AntiJoinOutcome {
    /// Canonically ordered output rows carrying left lineage and typed absence bases.
    pub rows: Vec<AntiJoinOutputRow>,
    /// Canonical `data-query-ir/v2` digest bound by admission.
    pub query_ir_digest: String,
    /// Canonical `ken.join-checked-context/v1` binding digest from admission.
    pub context_binding_digest: String,
    /// Canonical `ken.join-match-witness/v1` digest verified against runtime bags.
    pub match_witness_digest: String,
    /// Declared relationship identifier.
    pub relationship: String,
    /// Verified traversal direction (`Forward` or `Reverse`).
    pub direction: JoinDirection,
    /// Verified execution statistics and scan counts.
    pub stats: AntiJoinExecutionStats,
}

/// Right-side multiplicity or key-availability bucket in the anti-join decision table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiJoinMultiplicityBucket {
    /// Left row has an explicit SQL `NULL` in at least one key component (all key fields present).
    NullKey,
    /// Non-null key has verified zero right matches (`right_match_count == 0`).
    ZeroWitnessed,
    /// Non-null key has exactly one verified right match (`right_match_count == 1`).
    OneMatch,
    /// Non-null key has two or more verified right matches (`right_match_count >= 2`).
    MultipleMatches,
    /// Right coverage or zero-match witness is missing, stale, tampered, or drifted.
    UnknownOrUnwitnessed,
    /// A join key column is withheld/redacted (absent from the row map).
    WithheldKey,
}

/// Observable action required by RFC 11 §J05–§J06 for each `(direction, bucket)` cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiJoinMultiplicityAction {
    /// Emit the qualifying left grain once with [`AbsenceBasis::NullKey`].
    EmitOnceWithNullKeyBasis,
    /// Emit the qualifying left grain once with [`AbsenceBasis::WitnessedZeroMatch`].
    EmitOnceWithWitnessedAbsence,
    /// Drop the left row (a right match exists).
    DropLeftRow,
    /// Reject the entire anti-join execution with zero output (`ForwardMultiplicityViolation`).
    RejectMultiplicityViolation,
    /// Block/refuse execution with zero output (missing/unverified/withheld evidence).
    BlockNoNegativeClaim,
}

/// One row of the `RFC-11` §J05–§J06 direction-by-multiplicity decision table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiJoinMultiplicityRule {
    /// Declared anti-join traversal direction.
    pub direction: JoinDirection,
    /// Key-availability or right-side multiplicity bucket.
    pub bucket: AntiJoinMultiplicityBucket,
    /// Mandatory fail-closed outcome.
    pub action: AntiJoinMultiplicityAction,
}

/// Canonical `RFC-11` §J05–§J06 direction-by-multiplicity table for bounded `MANY_TO_ONE`
/// anti-joins (`flyingrobots/ken#124`).
pub const ANTI_JOIN_DIRECTION_MULTIPLICITY_TABLE: &[AntiJoinMultiplicityRule] = &[
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Forward,
        bucket: AntiJoinMultiplicityBucket::NullKey,
        action: AntiJoinMultiplicityAction::EmitOnceWithNullKeyBasis,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Forward,
        bucket: AntiJoinMultiplicityBucket::ZeroWitnessed,
        action: AntiJoinMultiplicityAction::EmitOnceWithWitnessedAbsence,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Forward,
        bucket: AntiJoinMultiplicityBucket::OneMatch,
        action: AntiJoinMultiplicityAction::DropLeftRow,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Forward,
        bucket: AntiJoinMultiplicityBucket::MultipleMatches,
        action: AntiJoinMultiplicityAction::RejectMultiplicityViolation,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Forward,
        bucket: AntiJoinMultiplicityBucket::UnknownOrUnwitnessed,
        action: AntiJoinMultiplicityAction::BlockNoNegativeClaim,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Forward,
        bucket: AntiJoinMultiplicityBucket::WithheldKey,
        action: AntiJoinMultiplicityAction::BlockNoNegativeClaim,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Reverse,
        bucket: AntiJoinMultiplicityBucket::NullKey,
        action: AntiJoinMultiplicityAction::EmitOnceWithNullKeyBasis,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Reverse,
        bucket: AntiJoinMultiplicityBucket::ZeroWitnessed,
        action: AntiJoinMultiplicityAction::EmitOnceWithWitnessedAbsence,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Reverse,
        bucket: AntiJoinMultiplicityBucket::OneMatch,
        action: AntiJoinMultiplicityAction::DropLeftRow,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Reverse,
        bucket: AntiJoinMultiplicityBucket::MultipleMatches,
        action: AntiJoinMultiplicityAction::DropLeftRow,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Reverse,
        bucket: AntiJoinMultiplicityBucket::UnknownOrUnwitnessed,
        action: AntiJoinMultiplicityAction::BlockNoNegativeClaim,
    },
    AntiJoinMultiplicityRule {
        direction: JoinDirection::Reverse,
        bucket: AntiJoinMultiplicityBucket::WithheldKey,
        action: AntiJoinMultiplicityAction::BlockNoNegativeClaim,
    },
];

/// Computes a deterministic canonical SHA-256 hex digest over `rows`, committing to row
/// fields, left `evidence_refs`, preserved left grain(s), and typed [`AbsenceBasis`] values.
///
/// # Errors
///
/// Returns [`AntiJoinError::Exec`] if any value is non-finite or canonical JCS encoding fails.
pub fn canonical_anti_join_rows_digest_hex(
    rows: &[AntiJoinOutputRow],
) -> Result<String, AntiJoinError> {
    let mut encoded_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = Map::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), encode_exec_value_wire(v)?);
        }
        let absence_json = encode_row_basis_wire(&row.absence)?;
        encoded_rows.push(json!({
            "absence": absence_json,
            "evidenceRefs": row.evidence_refs,
            "fields": JsonValue::Object(fields),
        }));
    }
    let payload = json!({ "rows": encoded_rows });
    Ok(domain_digest_hex(ANTI_JOIN_RESULT_DOMAIN, &payload).map_err(ExecError::from)?)
}

fn encode_row_basis_wire(basis: &AntiJoinRowBasis) -> Result<JsonValue, AntiJoinError> {
    match basis {
        AntiJoinRowBasis::Row { left_grain, basis } => {
            let grain = encode_grain_wire(left_grain)?;
            let basis_val = serde_json::to_value(basis).map_err(|err| ExecError::TypeMismatch {
                detail: format!("failed to serialize absence basis: {err}"),
            })?;
            Ok(json!({
                "kind": "row",
                "leftGrain": grain,
                "basis": basis_val,
            }))
        }
        AntiJoinRowBasis::Grouped {
            contributing_grains,
            bases,
        } => {
            let mut grains = Vec::with_capacity(contributing_grains.len());
            for g in contributing_grains {
                grains.push(encode_grain_wire(g)?);
            }
            let bases_val = serde_json::to_value(bases).map_err(|err| ExecError::TypeMismatch {
                detail: format!("failed to serialize grouped absence bases: {err}"),
            })?;
            Ok(json!({
                "kind": "grouped",
                "contributingGrains": grains,
                "bases": bases_val,
            }))
        }
    }
}

fn encode_grain_wire(grain: &[AntiJoinGrainField]) -> Result<JsonValue, AntiJoinError> {
    let mut out = Vec::with_capacity(grain.len());
    for component in grain {
        out.push(json!({
            "fieldId": component.field_id,
            "value": encode_exec_value_wire(&component.value)?,
        }));
    }
    Ok(JsonValue::Array(out))
}

fn encode_exec_value_wire(value: &Value) -> Result<JsonValue, ExecError> {
    match value {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::String(s) => Ok(JsonValue::String(s.clone())),
        Value::ExactInt(i) => {
            let parsed = ExactInt::parse(&i.to_canonical_string())?;
            Ok(encode_exact_int(&parsed))
        }
        Value::ExactRational(r) => {
            let mut map = Map::new();
            map.insert(
                "$type".to_owned(),
                JsonValue::String(EXACT_RATIONAL_TAG.to_owned()),
            );
            map.insert("num".to_owned(), JsonValue::String(r.num_string()));
            map.insert("den".to_owned(), JsonValue::String(r.den_string()));
            Ok(JsonValue::Object(map))
        }
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(ExecError::NonFinite);
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            let num = serde_json::Number::from_f64(normalized).ok_or(ExecError::NonFinite)?;
            Ok(JsonValue::Number(num))
        }
    }
}
