//! Standalone nested-loop reference oracle for `data-query-ir/v2` joins (`RFC-11` §J05–§J08; `V09`).
//!
//! Deliberately shares **zero** join indexing, hash-table lookup, demand reconstruction,
//! or witness-derivation helpers with `ken-exec` or `ken-compiler::join_coverage::demand`.
//! Every join is evaluated by an explicit `O(|L| * |R|)` linear scan over filtered inputs,
//! preserving left multiplicity, hidden left grains, match states, and lineage independently.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ken_canon::ExactInt;
use ken_compiler::containment::SegmentRow;
use ken_compiler::evidence::CanonicalValue;
use ken_compiler::join_coverage::JoinKeyScalar;
use ken_compiler::{
    AggregateOp, BooleanOp, CompareOp, Expr, ExprV2, JoinDirection, JoinKind, JoinOperand,
    JoinSide, LiteralValue, NullsOrder, QueryIrV2, QueryNodeV2, SortDirection,
};
use ken_exec::{
    AbsenceBasis, AntiJoinOutcome, ForwardJoinResult, GrainKey, GrainScalar, JoinMatchState,
    JoinReceipt, JoinReceiptEvidenceState, JoinUnmatchedReason, Row, Value,
};
use ken_numeric::{ExactBigInt, ExactBudget, ExactTracker};
use serde::{Deserialize, Serialize};

/// Independent nested-loop oracle version identifier recorded in every conformance exam ledger.
pub const JOIN_ORACLE_VERSION: &str = "ken-fuzz-j08-nested-loop-oracle/v1";

/// Standalone typed scalar evaluated by the nested-loop reference oracle.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum JoinOracleScalar {
    /// Explicit SQL `NULL` (distinct from an absent/withheld column).
    Null,
    /// Boolean scalar.
    Bool(bool),
    /// Exact UTF-8 string scalar (compared by exact UTF-8 byte order).
    String(String),
    /// Exact signed 128-bit integer (compared by mathematical value).
    Int(i128),
}

impl JoinOracleScalar {
    const fn rank(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Bool(_) => 1,
            Self::Int(_) => 2,
            Self::String(_) => 3,
        }
    }

    /// Converts a `ken_exec::Value` into a [`JoinOracleScalar`].
    #[must_use]
    pub fn from_exec_value(val: &Value) -> Option<Self> {
        match val {
            Value::Null => Some(Self::Null),
            Value::Bool(b) => Some(Self::Bool(*b)),
            Value::String(s) => Some(Self::String(s.clone())),
            Value::ExactInt(i) => i.to_canonical_string().parse::<i128>().ok().map(Self::Int),
            Value::ExactRational(_) | Value::Binary64Finite(_) => None,
        }
    }

    /// Converts a `ken_compiler::evidence::CanonicalValue` into a [`JoinOracleScalar`].
    #[must_use]
    pub fn from_canonical_value(val: &CanonicalValue) -> Option<Self> {
        match val {
            CanonicalValue::Null => Some(Self::Null),
            CanonicalValue::Bool(b) => Some(Self::Bool(*b)),
            CanonicalValue::String(s) => Some(Self::String(s.clone())),
            CanonicalValue::ExactInt(i) => i.as_str().parse::<i128>().ok().map(Self::Int),
            CanonicalValue::ExactRational(_) | CanonicalValue::Binary64Finite(_) => None,
        }
    }

    /// Converts a `ken_exec::GrainScalar` into a [`JoinOracleScalar`].
    #[must_use]
    pub fn from_grain_scalar(val: &GrainScalar) -> Option<Self> {
        match val {
            GrainScalar::ExactInt(s) => s.parse::<i128>().ok().map(Self::Int),
            GrainScalar::String(s) => Some(Self::String(s.clone())),
            GrainScalar::Bool(b) => Some(Self::Bool(*b)),
            GrainScalar::ExactRational { .. } | GrainScalar::Binary64Finite(_) => None,
        }
    }

    /// Converts a `ken_compiler::JoinKeyScalar` into a [`JoinOracleScalar`].
    #[must_use]
    pub fn from_join_key_scalar(val: &JoinKeyScalar) -> Option<Self> {
        match val {
            JoinKeyScalar::String(s) => Some(Self::String(s.clone())),
            JoinKeyScalar::ExactInt(s) => s.parse::<i128>().ok().map(Self::Int),
        }
    }

    /// Converts this oracle scalar into a `ken_exec::Value` for provider fixture setup.
    ///
    /// # Errors
    ///
    /// Returns an error string if exact integer construction fails.
    pub fn to_exec_value(&self) -> Result<Value, String> {
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(*b)),
            Self::String(s) => Ok(Value::String(s.clone())),
            Self::Int(i) => {
                let tracker = ExactTracker::new(ExactBudget::default());
                let big = ExactBigInt::from_i128(*i, &tracker).map_err(|err| err.to_string())?;
                Ok(Value::ExactInt(big))
            }
        }
    }

    /// Converts this oracle scalar into a `CanonicalValue` for segment fixture setup.
    ///
    /// # Errors
    ///
    /// Returns an error string if exact integer parsing fails.
    pub fn to_canonical_value(&self) -> Result<CanonicalValue, String> {
        match self {
            Self::Null => Ok(CanonicalValue::Null),
            Self::Bool(b) => Ok(CanonicalValue::Bool(*b)),
            Self::String(s) => Ok(CanonicalValue::String(s.clone())),
            Self::Int(i) => {
                let parsed = ExactInt::parse(&i.to_string()).map_err(|err| err.to_string())?;
                Ok(CanonicalValue::ExactInt(parsed))
            }
        }
    }
}

impl Ord for JoinOracleScalar {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::String(a), Self::String(b)) => a.as_bytes().cmp(b.as_bytes()),
            (a, b) => a.rank().cmp(&b.rank()),
        }
    }
}

impl PartialOrd for JoinOracleScalar {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Standalone input Silver row fed into the nested-loop reference oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinOracleRow {
    /// Column map; absent keys model withheld/redacted columns (never SQL `NULL`).
    pub fields: BTreeMap<String, JoinOracleScalar>,
    /// Native evidence references backing this row.
    pub evidence_refs: Vec<String>,
}

/// Converts [`JoinOracleRow`] slices into `ken_exec::Row` values for candidate execution.
///
/// # Errors
///
/// Returns an error string if any scalar fails conversion.
pub fn oracle_rows_to_exec_rows(rows: &[JoinOracleRow]) -> Result<Vec<Row>, String> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = BTreeMap::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), v.to_exec_value()?);
        }
        out.push(Row::with_evidence(fields, row.evidence_refs.clone()));
    }
    Ok(out)
}

/// Converts `ken_exec::Row` slices into [`JoinOracleRow`] values for oracle checking.
///
/// # Errors
///
/// Returns an error string if any field value is unsupported by the join oracle.
pub fn exec_rows_to_oracle_rows(rows: &[Row]) -> Result<Vec<JoinOracleRow>, String> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = BTreeMap::new();
        for (k, v) in &row.fields {
            let scalar = JoinOracleScalar::from_exec_value(v)
                .ok_or_else(|| format!("unsupported exec value on column {k:?}: {v:?}"))?;
            fields.insert(k.clone(), scalar);
        }
        out.push(JoinOracleRow {
            fields,
            evidence_refs: row.evidence_refs.clone(),
        });
    }
    Ok(out)
}

/// Converts [`JoinOracleRow`] slices into `SegmentRow` values for coverage witness generation.
///
/// # Errors
///
/// Returns an error string if any scalar fails conversion.
pub fn oracle_rows_to_segment_rows(rows: &[JoinOracleRow]) -> Result<Vec<SegmentRow>, String> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = BTreeMap::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), v.to_canonical_value()?);
        }
        out.push(SegmentRow { values: fields });
    }
    Ok(out)
}

/// Canonical ordered grain key tracked independently by the nested-loop oracle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinOracleGrain {
    /// Ordered relation grain field names.
    pub fields: Vec<String>,
    /// Ordered non-null grain values.
    pub values: Vec<JoinOracleScalar>,
}

impl JoinOracleGrain {
    /// Converts a production [`GrainKey`] into a [`JoinOracleGrain`].
    #[must_use]
    pub fn from_grain_key(key: &GrainKey) -> Option<Self> {
        let mut values = Vec::with_capacity(key.values.len());
        for v in &key.values {
            values.push(JoinOracleScalar::from_grain_scalar(v)?);
        }
        Some(Self {
            fields: key.fields.clone(),
            values,
        })
    }
}

/// Independent match / absence state computed by the nested-loop oracle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JoinOracleMatchState {
    /// Left row matched exactly one qualifying right row.
    Matched {
        /// Canonical grain of the matched right row.
        right_grain: JoinOracleGrain,
    },
    /// Forward `LEFT` join left row had a non-null key with zero qualifying right rows.
    VerifiedAbsence {
        /// Non-null demanded key values in equality-pair order.
        demanded_key: Vec<JoinOracleScalar>,
    },
    /// Forward `LEFT` join left row had at least one explicit SQL `NULL` key component.
    NullJoinKey {
        /// Ordered left join key fields carrying SQL `NULL`.
        null_key_fields: Vec<String>,
    },
    /// `ANTI` join left row had a non-null key with zero qualifying right rows.
    WitnessedAbsence {
        /// Non-null demanded key values in equality-pair order.
        demanded_key: Vec<JoinOracleScalar>,
    },
    /// `ANTI` join left row had at least one explicit SQL `NULL` key component.
    NullKeyAbsence {
        /// Ordered left join key fields carrying SQL `NULL`.
        null_key_fields: Vec<String>,
    },
}

/// Canonical output row produced by [`evaluate_nested_loop_join`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinOracleOutputRow {
    /// Output fields (projected aliases, grouped fields, or raw join columns).
    pub fields: BTreeMap<String, JoinOracleScalar>,
    /// Preserved surviving hidden left grains in canonical order.
    pub preserved_left_grains: Vec<JoinOracleGrain>,
    /// Explicit match/absence state for ungrouped rows (`None` for grouped rows).
    pub match_state: Option<JoinOracleMatchState>,
    /// Per-contributor `(left_grain, match_state)` pairs in canonical order.
    pub contributor_states: Vec<(JoinOracleGrain, JoinOracleMatchState)>,
    /// Sorted, deduplicated left-side evidence references.
    pub left_evidence_refs: Vec<String>,
    /// Sorted, deduplicated right-side evidence references (always empty on anti/unmatched).
    pub right_evidence_refs: Vec<String>,
    /// Sorted, deduplicated flat merged evidence references.
    pub evidence_refs: Vec<String>,
}

/// Typed refusal classification predicted by the independent nested-loop oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum JoinOracleRefusal {
    /// A join key column was absent/withheld from an input row (never treated as SQL `NULL`).
    WithheldKeyField {
        /// Side carrying the missing key column.
        side: JoinSide,
        /// Missing field identifier.
        field_id: String,
    },
    /// Forward `MANY_TO_ONE` join encountered more than one qualifying right row for a key.
    DuplicateRightTarget {
        /// Duplicated right target key values.
        key: Vec<JoinOracleScalar>,
    },
    /// Required grain column was missing, `NULL`, or duplicated on an input relation.
    InvalidGrain {
        /// Side carrying the invalid grain.
        side: JoinSide,
        /// Grain field identifier.
        field_id: String,
    },
    /// Plan used an unsupported join kind/direction combination.
    UnsupportedMode {
        /// Join kind.
        kind: JoinKind,
        /// Join direction.
        direction: JoinDirection,
    },
    /// Unsupported or malformed expression encountered in the oracle.
    InvalidExpression {
        /// Human-readable diagnostic.
        detail: String,
    },
}

/// Result of running the independent nested-loop reference oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", content = "value", rename_all = "snake_case")]
pub enum JoinOracleOutcome {
    /// Execution succeeded and produced canonical ordered rows with match states and lineage.
    Rows(Vec<JoinOracleOutputRow>),
    /// Execution must refuse for the stated semantic reason.
    Refused(JoinOracleRefusal),
}

/// Structured disagreement detected between the independent nested-loop oracle and a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinDisagreement {
    /// Human-readable description of the first semantic difference found.
    pub first_difference: String,
}

#[derive(Debug, Clone)]
struct NestedLoopRow {
    left_fields: BTreeMap<String, JoinOracleScalar>,
    right_fields: BTreeMap<String, JoinOracleScalar>,
    alias_fields: BTreeMap<String, JoinOracleScalar>,
    raw_join_in_scope: bool,
    is_anti: bool,
    preserved_left_grains: Vec<JoinOracleGrain>,
    match_state: Option<JoinOracleMatchState>,
    contributor_states: Vec<(JoinOracleGrain, JoinOracleMatchState)>,
    left_evidence_refs: Vec<String>,
    right_evidence_refs: Vec<String>,
}

/// Evaluates `ir` over `left_rows` and `right_rows` using a pure standalone nested-loop
/// algorithm (`O(|L| * |R|)`), sharing zero indexing or witness helpers with `ken-exec`.
#[must_use]
pub fn evaluate_nested_loop_join(
    ir: &QueryIrV2,
    left_rows: &[JoinOracleRow],
    right_rows: &[JoinOracleRow],
    left_grain_fields: &[String],
    right_grain_fields: &[String],
    right_schema_fields: &[String],
) -> JoinOracleOutcome {
    let join = ir.root.join_node();
    if join.direction == JoinDirection::Reverse && join.kind != JoinKind::Anti {
        return JoinOracleOutcome::Refused(JoinOracleRefusal::UnsupportedMode {
            kind: join.kind,
            direction: join.direction,
        });
    }

    let filtered_left = match apply_operand_filters(left_rows, &join.left) {
        Ok(rows) => rows,
        Err(refusal) => return JoinOracleOutcome::Refused(refusal),
    };
    let filtered_right = match apply_operand_filters(right_rows, &join.right) {
        Ok(rows) => rows,
        Err(refusal) => return JoinOracleOutcome::Refused(refusal),
    };

    let left_key_fields: Vec<String> = join
        .equality_pairs
        .iter()
        .map(|p| p.left_field.clone())
        .collect();
    let right_key_fields: Vec<String> = join
        .equality_pairs
        .iter()
        .map(|p| p.right_field.clone())
        .collect();

    if let Err(refusal) = validate_key_columns_present(
        &filtered_left,
        &left_key_fields,
        JoinSide::Left,
        left_grain_fields,
    ) {
        return JoinOracleOutcome::Refused(refusal);
    }
    if let Err(refusal) = validate_right_rows_nested_loop(
        &filtered_right,
        &right_key_fields,
        right_grain_fields,
        join.direction,
    ) {
        return JoinOracleOutcome::Refused(refusal);
    }

    let base_rows = match run_nested_loop_core(
        join.kind,
        join.direction,
        &filtered_left,
        &filtered_right,
        &left_key_fields,
        &right_key_fields,
        left_grain_fields,
        right_grain_fields,
        right_schema_fields,
    ) {
        Ok(rows) => rows,
        Err(refusal) => return JoinOracleOutcome::Refused(refusal),
    };

    let post_rows = match eval_post_join_v2(&ir.root, base_rows) {
        Ok(rows) => rows,
        Err(refusal) => return JoinOracleOutcome::Refused(refusal),
    };

    let output = post_rows.into_iter().map(materialize_output_row).collect();
    JoinOracleOutcome::Rows(output)
}

fn apply_operand_filters(
    rows: &[JoinOracleRow],
    operand: &JoinOperand,
) -> Result<Vec<JoinOracleRow>, JoinOracleRefusal> {
    let filters = operand.local_filters();
    let mut kept = Vec::new();
    for row in rows {
        let mut keep = true;
        for pred in &filters {
            let val = eval_v1_expr(pred, &row.fields)?;
            if val != JoinOracleScalar::Bool(true) {
                keep = false;
                break;
            }
        }
        if keep {
            kept.push(row.clone());
        }
    }
    Ok(kept)
}

fn validate_key_columns_present(
    rows: &[JoinOracleRow],
    key_fields: &[String],
    side: JoinSide,
    grain_fields: &[String],
) -> Result<(), JoinOracleRefusal> {
    let mut seen_grains: Vec<JoinOracleGrain> = Vec::new();
    for row in rows {
        for key_field in key_fields {
            if !row.fields.contains_key(key_field) {
                return Err(JoinOracleRefusal::WithheldKeyField {
                    side,
                    field_id: key_field.clone(),
                });
            }
        }
        let grain = extract_grain(row, grain_fields, side)?;
        // Linear duplicate-grain check (no hash/tree index).
        if seen_grains.iter().any(|existing| existing == &grain) {
            return Err(JoinOracleRefusal::InvalidGrain {
                side,
                field_id: grain_fields.join(","),
            });
        }
        seen_grains.push(grain);
    }
    Ok(())
}

fn validate_right_rows_nested_loop(
    right_rows: &[JoinOracleRow],
    right_key_fields: &[String],
    right_grain_fields: &[String],
    direction: JoinDirection,
) -> Result<(), JoinOracleRefusal> {
    let mut right_keys: Vec<Vec<JoinOracleScalar>> = Vec::with_capacity(right_rows.len());
    for row in right_rows {
        let mut key_vals = Vec::with_capacity(right_key_fields.len());
        for kf in right_key_fields {
            let Some(val) = row.fields.get(kf) else {
                return Err(JoinOracleRefusal::WithheldKeyField {
                    side: JoinSide::Right,
                    field_id: kf.clone(),
                });
            };
            key_vals.push(val.clone());
        }
        if direction == JoinDirection::Forward {
            let _ = extract_grain(row, right_grain_fields, JoinSide::Right)?;
            if key_vals.contains(&JoinOracleScalar::Null) {
                return Err(JoinOracleRefusal::InvalidGrain {
                    side: JoinSide::Right,
                    field_id: right_key_fields.join(","),
                });
            }
            // Pure nested-loop duplicate check on forward MANY_TO_ONE right target keys.
            if right_keys.iter().any(|prev| prev == &key_vals) {
                return Err(JoinOracleRefusal::DuplicateRightTarget { key: key_vals });
            }
        }
        right_keys.push(key_vals);
    }
    Ok(())
}

fn extract_grain(
    row: &JoinOracleRow,
    grain_fields: &[String],
    side: JoinSide,
) -> Result<JoinOracleGrain, JoinOracleRefusal> {
    let mut values = Vec::with_capacity(grain_fields.len());
    for field in grain_fields {
        let Some(val) = row.fields.get(field) else {
            return Err(JoinOracleRefusal::InvalidGrain {
                side,
                field_id: field.clone(),
            });
        };
        if *val == JoinOracleScalar::Null {
            return Err(JoinOracleRefusal::InvalidGrain {
                side,
                field_id: field.clone(),
            });
        }
        values.push(val.clone());
    }
    Ok(JoinOracleGrain {
        fields: grain_fields.to_vec(),
        values,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "standalone nested-loop join core takes explicit left/right schemas and rows"
)]
fn run_nested_loop_core(
    kind: JoinKind,
    direction: JoinDirection,
    left_rows: &[JoinOracleRow],
    right_rows: &[JoinOracleRow],
    left_key_fields: &[String],
    right_key_fields: &[String],
    left_grain_fields: &[String],
    right_grain_fields: &[String],
    right_schema_fields: &[String],
) -> Result<Vec<NestedLoopRow>, JoinOracleRefusal> {
    let mut out = Vec::new();
    let is_anti = kind == JoinKind::Anti;

    for left in left_rows {
        let left_grain = extract_grain(left, left_grain_fields, JoinSide::Left)?;
        let left_ev = canonical_refs(&left.evidence_refs);
        let (left_key_vals, null_fields) = extract_left_key_vals(left, left_key_fields)?;

        if !null_fields.is_empty() {
            if let Some(row) = build_null_key_output_row(
                kind,
                left,
                left_grain,
                left_ev,
                null_fields,
                right_schema_fields,
            ) {
                out.push(row);
            }
            continue;
        }

        let matches = find_matching_right_rows(right_rows, right_key_fields, &left_key_vals)?;

        match (kind, direction, matches.len()) {
            (JoinKind::Inner | JoinKind::Left, JoinDirection::Forward, 1) => {
                if let Some(matched) = matches.first() {
                    let right_grain = extract_grain(matched, right_grain_fields, JoinSide::Right)?;
                    let right_ev = canonical_refs(&matched.evidence_refs);
                    let state = JoinOracleMatchState::Matched { right_grain };
                    out.push(NestedLoopRow {
                        left_fields: left.fields.clone(),
                        right_fields: matched.fields.clone(),
                        alias_fields: BTreeMap::new(),
                        raw_join_in_scope: true,
                        is_anti: false,
                        preserved_left_grains: vec![left_grain.clone()],
                        match_state: Some(state.clone()),
                        contributor_states: vec![(left_grain, state)],
                        left_evidence_refs: left_ev,
                        right_evidence_refs: right_ev,
                    });
                }
            }
            (JoinKind::Left, JoinDirection::Forward, 0) => {
                let state = JoinOracleMatchState::VerifiedAbsence {
                    demanded_key: left_key_vals,
                };
                out.push(NestedLoopRow {
                    left_fields: left.fields.clone(),
                    right_fields: null_right_fields(right_schema_fields),
                    alias_fields: BTreeMap::new(),
                    raw_join_in_scope: true,
                    is_anti: false,
                    preserved_left_grains: vec![left_grain.clone()],
                    match_state: Some(state.clone()),
                    contributor_states: vec![(left_grain, state)],
                    left_evidence_refs: left_ev,
                    right_evidence_refs: Vec::new(),
                });
            }
            (JoinKind::Anti, _, 0) => {
                let state = JoinOracleMatchState::WitnessedAbsence {
                    demanded_key: left_key_vals,
                };
                out.push(NestedLoopRow {
                    left_fields: left.fields.clone(),
                    right_fields: BTreeMap::new(),
                    alias_fields: BTreeMap::new(),
                    raw_join_in_scope: true,
                    is_anti,
                    preserved_left_grains: vec![left_grain.clone()],
                    match_state: Some(state.clone()),
                    contributor_states: vec![(left_grain, state)],
                    left_evidence_refs: left_ev,
                    right_evidence_refs: Vec::new(),
                });
            }
            (JoinKind::Inner, JoinDirection::Forward, 0)
            | (JoinKind::Anti, JoinDirection::Forward, 1)
            | (JoinKind::Anti, JoinDirection::Reverse, _) => {}
            (_, JoinDirection::Forward, _) => {
                return Err(JoinOracleRefusal::DuplicateRightTarget { key: left_key_vals });
            }
            (_, JoinDirection::Reverse, _) => {
                return Err(JoinOracleRefusal::UnsupportedMode { kind, direction });
            }
        }
    }

    // Deterministic canonical tie-break by (left_grain, match_state).
    out.sort_by(|a, b| {
        a.preserved_left_grains
            .cmp(&b.preserved_left_grains)
            .then_with(|| a.match_state.cmp(&b.match_state))
    });
    Ok(out)
}

fn extract_left_key_vals(
    left: &JoinOracleRow,
    left_key_fields: &[String],
) -> Result<(Vec<JoinOracleScalar>, Vec<String>), JoinOracleRefusal> {
    let mut null_fields = Vec::new();
    let mut left_key_vals = Vec::with_capacity(left_key_fields.len());
    for lf in left_key_fields {
        let Some(v) = left.fields.get(lf) else {
            return Err(JoinOracleRefusal::WithheldKeyField {
                side: JoinSide::Left,
                field_id: lf.clone(),
            });
        };
        if *v == JoinOracleScalar::Null {
            null_fields.push(lf.clone());
        }
        left_key_vals.push(v.clone());
    }
    Ok((left_key_vals, null_fields))
}

fn build_null_key_output_row(
    kind: JoinKind,
    left: &JoinOracleRow,
    left_grain: JoinOracleGrain,
    left_ev: Vec<String>,
    null_fields: Vec<String>,
    right_schema_fields: &[String],
) -> Option<NestedLoopRow> {
    match kind {
        JoinKind::Inner => None,
        JoinKind::Left => {
            let state = JoinOracleMatchState::NullJoinKey {
                null_key_fields: null_fields,
            };
            Some(NestedLoopRow {
                left_fields: left.fields.clone(),
                right_fields: null_right_fields(right_schema_fields),
                alias_fields: BTreeMap::new(),
                raw_join_in_scope: true,
                is_anti: false,
                preserved_left_grains: vec![left_grain.clone()],
                match_state: Some(state.clone()),
                contributor_states: vec![(left_grain, state)],
                left_evidence_refs: left_ev,
                right_evidence_refs: Vec::new(),
            })
        }
        JoinKind::Anti => {
            let state = JoinOracleMatchState::NullKeyAbsence {
                null_key_fields: null_fields,
            };
            Some(NestedLoopRow {
                left_fields: left.fields.clone(),
                right_fields: BTreeMap::new(),
                alias_fields: BTreeMap::new(),
                raw_join_in_scope: true,
                is_anti: true,
                preserved_left_grains: vec![left_grain.clone()],
                match_state: Some(state.clone()),
                contributor_states: vec![(left_grain, state)],
                left_evidence_refs: left_ev,
                right_evidence_refs: Vec::new(),
            })
        }
    }
}

/// Pure `O(|R|)` linear scan over every filtered right row matching `left_key_vals`.
fn find_matching_right_rows<'a>(
    right_rows: &'a [JoinOracleRow],
    right_key_fields: &[String],
    left_key_vals: &[JoinOracleScalar],
) -> Result<Vec<&'a JoinOracleRow>, JoinOracleRefusal> {
    let mut matches = Vec::new();
    for right in right_rows {
        let mut all_equal = true;
        for (idx, rf) in right_key_fields.iter().enumerate() {
            let Some(rv) = right.fields.get(rf) else {
                return Err(JoinOracleRefusal::WithheldKeyField {
                    side: JoinSide::Right,
                    field_id: rf.clone(),
                });
            };
            if *rv == JoinOracleScalar::Null || left_key_vals.get(idx) != Some(rv) {
                all_equal = false;
                break;
            }
        }
        if all_equal {
            matches.push(right);
        }
    }
    Ok(matches)
}

fn eval_post_join_v2(
    node: &QueryNodeV2,
    base_rows: Vec<NestedLoopRow>,
) -> Result<Vec<NestedLoopRow>, JoinOracleRefusal> {
    match node {
        QueryNodeV2::Join(_) => Ok(base_rows),
        QueryNodeV2::Filter { input, predicate } => {
            let rows = eval_post_join_v2(input, base_rows)?;
            let mut kept = Vec::new();
            for row in rows {
                if eval_v2_expr(predicate, &row)? == JoinOracleScalar::Bool(true) {
                    kept.push(row);
                }
            }
            Ok(kept)
        }
        QueryNodeV2::Project { input, fields } => {
            let rows = eval_post_join_v2(input, base_rows)?;
            eval_project_v2(rows, fields)
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            let rows = eval_post_join_v2(input, base_rows)?;
            eval_group_v2(rows, keys, measures)
        }
        QueryNodeV2::Sort { input, keys } => {
            let rows = eval_post_join_v2(input, base_rows)?;
            eval_sort_v2(rows, keys)
        }
        QueryNodeV2::Limit { input, count } => {
            let rows = eval_post_join_v2(input, base_rows)?;
            let cap = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok(rows.into_iter().take(cap).collect())
        }
    }
}

fn eval_project_v2(
    rows: Vec<NestedLoopRow>,
    fields: &[ken_compiler::ProjectedFieldV2],
) -> Result<Vec<NestedLoopRow>, JoinOracleRefusal> {
    let mut projected = Vec::with_capacity(rows.len());
    for row in rows {
        let mut alias_fields = BTreeMap::new();
        for pf in fields {
            let val = eval_v2_expr(&pf.expr, &row)?;
            alias_fields.insert(pf.alias.clone(), val);
        }
        projected.push(NestedLoopRow {
            left_fields: BTreeMap::new(),
            right_fields: BTreeMap::new(),
            alias_fields,
            raw_join_in_scope: false,
            is_anti: row.is_anti,
            preserved_left_grains: row.preserved_left_grains,
            match_state: row.match_state,
            contributor_states: row.contributor_states,
            left_evidence_refs: row.left_evidence_refs,
            right_evidence_refs: row.right_evidence_refs,
        });
    }
    Ok(projected)
}

fn eval_group_v2(
    rows: Vec<NestedLoopRow>,
    keys: &[ken_compiler::GroupKeyV2],
    measures: &[ken_compiler::MeasureV2],
) -> Result<Vec<NestedLoopRow>, JoinOracleRefusal> {
    if rows.is_empty() {
        if !keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut alias_fields = BTreeMap::new();
        for m in measures {
            let agg_val = eval_aggregate(m.op, m.expr.as_ref(), &[])?;
            alias_fields.insert(m.alias.clone(), agg_val);
        }
        return Ok(vec![NestedLoopRow {
            left_fields: BTreeMap::new(),
            right_fields: BTreeMap::new(),
            alias_fields,
            raw_join_in_scope: false,
            is_anti: false,
            preserved_left_grains: Vec::new(),
            match_state: None,
            contributor_states: Vec::new(),
            left_evidence_refs: Vec::new(),
            right_evidence_refs: Vec::new(),
        }]);
    }
    let mut buckets: BTreeMap<Vec<JoinOracleScalar>, Vec<NestedLoopRow>> = BTreeMap::new();
    for row in rows {
        let mut group_key = Vec::with_capacity(keys.len());
        for k in keys {
            group_key.push(eval_v2_expr(&k.expr, &row)?);
        }
        buckets.entry(group_key).or_default().push(row);
    }
    let mut grouped = Vec::with_capacity(buckets.len());
    for (group_key, mut group_rows) in buckets {
        group_rows.sort_by(|a, b| {
            a.preserved_left_grains
                .cmp(&b.preserved_left_grains)
                .then_with(|| a.match_state.cmp(&b.match_state))
        });
        let mut alias_fields = BTreeMap::new();
        for (k, val) in keys.iter().zip(group_key) {
            alias_fields.insert(k.alias.clone(), val);
        }
        for m in measures {
            let agg_val = eval_aggregate(m.op, m.expr.as_ref(), &group_rows)?;
            alias_fields.insert(m.alias.clone(), agg_val);
        }
        let mut preserved_left_grains = Vec::new();
        let mut contributor_states = Vec::new();
        let mut left_set = BTreeSet::new();
        let mut right_set = BTreeSet::new();
        let mut is_anti = false;
        for r in group_rows {
            is_anti = r.is_anti;
            preserved_left_grains.extend(r.preserved_left_grains);
            contributor_states.extend(r.contributor_states);
            left_set.extend(r.left_evidence_refs);
            right_set.extend(r.right_evidence_refs);
        }
        grouped.push(NestedLoopRow {
            left_fields: BTreeMap::new(),
            right_fields: BTreeMap::new(),
            alias_fields,
            raw_join_in_scope: false,
            is_anti,
            preserved_left_grains,
            match_state: None,
            contributor_states,
            left_evidence_refs: left_set.into_iter().collect(),
            right_evidence_refs: right_set.into_iter().collect(),
        });
    }
    Ok(grouped)
}

fn eval_sort_v2(
    mut rows: Vec<NestedLoopRow>,
    keys: &[ken_compiler::SortKeyV2],
) -> Result<Vec<NestedLoopRow>, JoinOracleRefusal> {
    let mut keyed: Vec<(Vec<JoinOracleScalar>, NestedLoopRow)> = Vec::with_capacity(rows.len());
    for row in rows.drain(..) {
        let mut sort_vals = Vec::with_capacity(keys.len());
        for sk in keys {
            sort_vals.push(eval_v2_expr(&sk.expr, &row)?);
        }
        keyed.push((sort_vals, row));
    }
    keyed.sort_by(|(ka, ra), (kb, rb)| {
        for (idx, sk) in keys.iter().enumerate() {
            if let (Some(va), Some(vb)) = (ka.get(idx), kb.get(idx)) {
                let ord = cmp_sort_scalar(va, vb, sk.direction, sk.nulls);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
        ra.preserved_left_grains
            .cmp(&rb.preserved_left_grains)
            .then_with(|| ra.match_state.cmp(&rb.match_state))
    });
    Ok(keyed.into_iter().map(|(_, r)| r).collect())
}

fn eval_aggregate(
    op: AggregateOp,
    expr: Option<&ExprV2>,
    rows: &[NestedLoopRow],
) -> Result<JoinOracleScalar, JoinOracleRefusal> {
    match op {
        AggregateOp::Count => {
            let mut count: i128 = 0;
            for r in rows {
                let include = match expr {
                    None => true,
                    Some(e) => eval_v2_expr(e, r)? != JoinOracleScalar::Null,
                };
                if include {
                    count = count.checked_add(1).ok_or_else(|| {
                        JoinOracleRefusal::InvalidExpression {
                            detail: "count overflow".to_owned(),
                        }
                    })?;
                }
            }
            Ok(JoinOracleScalar::Int(count))
        }
        AggregateOp::Sum => {
            let Some(e) = expr else {
                return Err(JoinOracleRefusal::InvalidExpression {
                    detail: "SUM requires input expression".to_owned(),
                });
            };
            let mut sum: i128 = 0;
            let mut saw_non_null = false;
            for r in rows {
                match eval_v2_expr(e, r)? {
                    JoinOracleScalar::Null => {}
                    JoinOracleScalar::Int(v) => {
                        saw_non_null = true;
                        sum = sum.checked_add(v).ok_or_else(|| {
                            JoinOracleRefusal::InvalidExpression {
                                detail: "sum overflow".to_owned(),
                            }
                        })?;
                    }
                    other => {
                        return Err(JoinOracleRefusal::InvalidExpression {
                            detail: format!("non-integer SUM input: {other:?}"),
                        });
                    }
                }
            }
            if saw_non_null {
                Ok(JoinOracleScalar::Int(sum))
            } else {
                Ok(JoinOracleScalar::Null)
            }
        }
        other => Err(JoinOracleRefusal::InvalidExpression {
            detail: format!("unsupported oracle aggregate {other:?}"),
        }),
    }
}

fn cmp_sort_scalar(
    a: &JoinOracleScalar,
    b: &JoinOracleScalar,
    dir: SortDirection,
    nulls: NullsOrder,
) -> Ordering {
    match (a, b) {
        (JoinOracleScalar::Null, JoinOracleScalar::Null) => Ordering::Equal,
        (JoinOracleScalar::Null, _) => match nulls {
            NullsOrder::First => Ordering::Less,
            NullsOrder::Last => Ordering::Greater,
        },
        (_, JoinOracleScalar::Null) => match nulls {
            NullsOrder::First => Ordering::Greater,
            NullsOrder::Last => Ordering::Less,
        },
        (x, y) => match dir {
            SortDirection::Asc => x.cmp(y),
            SortDirection::Desc => y.cmp(x),
        },
    }
}

fn eval_v1_expr(
    expr: &Expr,
    fields: &BTreeMap<String, JoinOracleScalar>,
) -> Result<JoinOracleScalar, JoinOracleRefusal> {
    match expr {
        Expr::Field { field_id, .. } => {
            fields
                .get(field_id)
                .cloned()
                .ok_or_else(|| JoinOracleRefusal::InvalidExpression {
                    detail: format!("missing local filter field {field_id:?}"),
                })
        }
        Expr::Literal { value } => eval_literal(value),
        Expr::Compare { cmp, left, right } => {
            let l = eval_v1_expr(left, fields)?;
            let r = eval_v1_expr(right, fields)?;
            Ok(eval_compare(*cmp, &l, &r))
        }
        Expr::Boolean { bool_op, args } => {
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(eval_v1_expr(a, fields)?);
            }
            eval_boolean(*bool_op, &vals)
        }
        Expr::IsNull { input, negated } => {
            let v = eval_v1_expr(input, fields)?;
            let is_null = v == JoinOracleScalar::Null;
            Ok(JoinOracleScalar::Bool(if *negated {
                !is_null
            } else {
                is_null
            }))
        }
        other => Err(JoinOracleRefusal::InvalidExpression {
            detail: format!("unsupported local filter expr {other:?}"),
        }),
    }
}

fn eval_v2_expr(expr: &ExprV2, row: &NestedLoopRow) -> Result<JoinOracleScalar, JoinOracleRefusal> {
    match expr {
        ExprV2::JoinField { side, field_id, .. } => {
            let map = match side {
                JoinSide::Left => &row.left_fields,
                JoinSide::Right => &row.right_fields,
            };
            map.get(field_id)
                .cloned()
                .ok_or_else(|| JoinOracleRefusal::InvalidExpression {
                    detail: format!("missing {side:?}.{field_id}"),
                })
        }
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            row.alias_fields.get(alias).cloned().ok_or_else(|| {
                JoinOracleRefusal::InvalidExpression {
                    detail: format!("missing alias {alias:?}"),
                }
            })
        }
        ExprV2::Literal { value } => eval_literal(value),
        ExprV2::Compare { cmp, left, right } => {
            let l = eval_v2_expr(left, row)?;
            let r = eval_v2_expr(right, row)?;
            Ok(eval_compare(*cmp, &l, &r))
        }
        ExprV2::Boolean { bool_op, args } => {
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(eval_v2_expr(a, row)?);
            }
            eval_boolean(*bool_op, &vals)
        }
        ExprV2::IsNull { input, negated } => {
            let v = eval_v2_expr(input, row)?;
            let is_null = v == JoinOracleScalar::Null;
            Ok(JoinOracleScalar::Bool(if *negated {
                !is_null
            } else {
                is_null
            }))
        }
        other => Err(JoinOracleRefusal::InvalidExpression {
            detail: format!("unsupported post-join expr {other:?}"),
        }),
    }
}

fn eval_literal(lit: &LiteralValue) -> Result<JoinOracleScalar, JoinOracleRefusal> {
    match lit {
        LiteralValue::Null => Ok(JoinOracleScalar::Null),
        LiteralValue::Bool(b) => Ok(JoinOracleScalar::Bool(*b)),
        LiteralValue::String(s) => Ok(JoinOracleScalar::String(s.clone())),
        LiteralValue::ExactInt(s) => s.parse::<i128>().map(JoinOracleScalar::Int).map_err(|err| {
            JoinOracleRefusal::InvalidExpression {
                detail: format!("invalid exact int literal {s:?}: {err}"),
            }
        }),
        other => Err(JoinOracleRefusal::InvalidExpression {
            detail: format!("unsupported literal {other:?}"),
        }),
    }
}

fn eval_compare(cmp: CompareOp, l: &JoinOracleScalar, r: &JoinOracleScalar) -> JoinOracleScalar {
    if *l == JoinOracleScalar::Null || *r == JoinOracleScalar::Null {
        return JoinOracleScalar::Null;
    }
    let ord = l.cmp(r);
    let res = match cmp {
        CompareOp::Eq => ord == Ordering::Equal,
        CompareOp::Ne => ord != Ordering::Equal,
        CompareOp::Lt => ord == Ordering::Less,
        CompareOp::Lte => ord != Ordering::Greater,
        CompareOp::Gt => ord == Ordering::Greater,
        CompareOp::Gte => ord != Ordering::Less,
    };
    JoinOracleScalar::Bool(res)
}

fn eval_boolean(
    op: BooleanOp,
    args: &[JoinOracleScalar],
) -> Result<JoinOracleScalar, JoinOracleRefusal> {
    match op {
        BooleanOp::Not => {
            let Some(v) = args.first() else {
                return Err(JoinOracleRefusal::InvalidExpression {
                    detail: "NOT requires one argument".to_owned(),
                });
            };
            match v {
                JoinOracleScalar::Null => Ok(JoinOracleScalar::Null),
                JoinOracleScalar::Bool(b) => Ok(JoinOracleScalar::Bool(!b)),
                other => Err(JoinOracleRefusal::InvalidExpression {
                    detail: format!("non-boolean NOT operand {other:?}"),
                }),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for v in args {
                match v {
                    JoinOracleScalar::Bool(false) => return Ok(JoinOracleScalar::Bool(false)),
                    JoinOracleScalar::Bool(true) => {}
                    JoinOracleScalar::Null => saw_null = true,
                    other => {
                        return Err(JoinOracleRefusal::InvalidExpression {
                            detail: format!("non-boolean AND operand {other:?}"),
                        });
                    }
                }
            }
            if saw_null {
                Ok(JoinOracleScalar::Null)
            } else {
                Ok(JoinOracleScalar::Bool(true))
            }
        }
        BooleanOp::Or => {
            let mut saw_null = false;
            for v in args {
                match v {
                    JoinOracleScalar::Bool(true) => return Ok(JoinOracleScalar::Bool(true)),
                    JoinOracleScalar::Bool(false) => {}
                    JoinOracleScalar::Null => saw_null = true,
                    other => {
                        return Err(JoinOracleRefusal::InvalidExpression {
                            detail: format!("non-boolean OR operand {other:?}"),
                        });
                    }
                }
            }
            if saw_null {
                Ok(JoinOracleScalar::Null)
            } else {
                Ok(JoinOracleScalar::Bool(false))
            }
        }
    }
}

fn materialize_output_row(row: NestedLoopRow) -> JoinOracleOutputRow {
    let fields = if row.raw_join_in_scope {
        if row.is_anti {
            row.left_fields
        } else {
            let mut merged = BTreeMap::new();
            for (k, v) in row.left_fields {
                merged.insert(format!("left.{k}"), v);
            }
            for (k, v) in row.right_fields {
                merged.insert(format!("right.{k}"), v);
            }
            merged
        }
    } else {
        row.alias_fields
    };

    let mut flat_refs = BTreeSet::new();
    for r in &row.left_evidence_refs {
        flat_refs.insert(r.clone());
    }
    for r in &row.right_evidence_refs {
        flat_refs.insert(r.clone());
    }

    JoinOracleOutputRow {
        fields,
        preserved_left_grains: row.preserved_left_grains,
        match_state: row.match_state,
        contributor_states: row.contributor_states,
        left_evidence_refs: row.left_evidence_refs,
        right_evidence_refs: row.right_evidence_refs,
        evidence_refs: flat_refs.into_iter().collect(),
    }
}

fn null_right_fields(right_schema_fields: &[String]) -> BTreeMap<String, JoinOracleScalar> {
    let mut map = BTreeMap::new();
    for field in right_schema_fields {
        map.insert(field.clone(), JoinOracleScalar::Null);
    }
    map
}

fn canonical_refs(refs: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = refs.iter().cloned().collect();
    set.into_iter().collect()
}

/// Compares a production [`ForwardJoinResult`] against [`JoinOracleOutcome`] across
/// complete bags, left order, preserved hidden grains, match states, and evidence.
///
/// # Errors
///
/// Returns [`JoinDisagreement`] describing the first mismatch found.
pub fn compare_forward_result_with_oracle(
    oracle: &JoinOracleOutcome,
    candidate: &ForwardJoinResult,
) -> Result<(), JoinDisagreement> {
    let expected_rows = match oracle {
        JoinOracleOutcome::Rows(rows) => rows,
        JoinOracleOutcome::Refused(refusal) => {
            return Err(JoinDisagreement {
                first_difference: format!(
                    "oracle expected refusal {refusal:?}, but candidate succeeded with {} rows",
                    candidate.rows.len()
                ),
            });
        }
    };

    if expected_rows.len() != candidate.rows.len() {
        return Err(JoinDisagreement {
            first_difference: format!(
                "row count mismatch: oracle={}, candidate={}",
                expected_rows.len(),
                candidate.rows.len()
            ),
        });
    }

    for (idx, (exp, act)) in expected_rows.iter().zip(candidate.rows.iter()).enumerate() {
        compare_forward_row(idx, exp, act)?;
    }

    Ok(())
}

fn compare_forward_row(
    idx: usize,
    exp: &JoinOracleOutputRow,
    act: &ken_exec::ForwardJoinOutputRow,
) -> Result<(), JoinDisagreement> {
    let act_fields = convert_exec_field_map(idx, &act.fields)?;
    if exp.fields != act_fields {
        return Err(JoinDisagreement {
            first_difference: format!(
                "row[{idx}] field values mismatch: oracle={:?}, candidate={:?}",
                exp.fields, act_fields
            ),
        });
    }
    let act_grains: Option<Vec<JoinOracleGrain>> = act
        .preserved_left_grains
        .iter()
        .map(JoinOracleGrain::from_grain_key)
        .collect();
    if act_grains.as_deref() != Some(exp.preserved_left_grains.as_slice()) {
        return Err(JoinDisagreement {
            first_difference: format!(
                "row[{idx}] preserved left grains mismatch: oracle={:?}, candidate={:?}",
                exp.preserved_left_grains, act_grains
            ),
        });
    }
    let act_match_state = act
        .match_state
        .as_ref()
        .map(convert_forward_match_state)
        .transpose()?;
    if exp.match_state != act_match_state {
        return Err(JoinDisagreement {
            first_difference: format!(
                "row[{idx}] match_state mismatch: oracle={:?}, candidate={:?}",
                exp.match_state, act_match_state
            ),
        });
    }
    compare_forward_lineage(idx, exp, act)
}

fn compare_forward_lineage(
    idx: usize,
    exp: &JoinOracleOutputRow,
    act: &ken_exec::ForwardJoinOutputRow,
) -> Result<(), JoinDisagreement> {
    let mut act_left_ev = BTreeSet::new();
    let mut act_right_ev = BTreeSet::new();
    let mut act_contrib = Vec::with_capacity(act.lineage.len());
    for entry in &act.lineage {
        let Some(lg) = JoinOracleGrain::from_grain_key(&entry.left_grain) else {
            return Err(JoinDisagreement {
                first_difference: format!("row[{idx}] invalid lineage left grain"),
            });
        };
        let st = convert_forward_match_state(&entry.match_state)?;
        act_contrib.push((lg, st));
        act_left_ev.extend(entry.left_evidence_refs.iter().cloned());
        act_right_ev.extend(entry.right_evidence_refs.iter().cloned());
    }
    if exp.contributor_states != act_contrib {
        return Err(JoinDisagreement {
            first_difference: format!(
                "row[{idx}] contributor lineage states mismatch: oracle={:?}, candidate={:?}",
                exp.contributor_states, act_contrib
            ),
        });
    }
    let act_left_vec: Vec<String> = act_left_ev.into_iter().collect();
    let act_right_vec: Vec<String> = act_right_ev.into_iter().collect();
    if exp.left_evidence_refs != act_left_vec || exp.right_evidence_refs != act_right_vec {
        return Err(JoinDisagreement {
            first_difference: format!(
                "row[{idx}] left/right evidence_refs mismatch: oracle=({:?}, {:?}), candidate=({:?}, {:?})",
                exp.left_evidence_refs, exp.right_evidence_refs, act_left_vec, act_right_vec
            ),
        });
    }
    if exp.evidence_refs != act.evidence_refs {
        return Err(JoinDisagreement {
            first_difference: format!(
                "row[{idx}] flat evidence_refs mismatch: oracle={:?}, candidate={:?}",
                exp.evidence_refs, act.evidence_refs
            ),
        });
    }
    Ok(())
}

fn convert_exec_field_map(
    idx: usize,
    fields: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, JoinOracleScalar>, JoinDisagreement> {
    let mut act_fields = BTreeMap::new();
    for (k, v) in fields {
        let Some(scalar) = JoinOracleScalar::from_exec_value(v) else {
            return Err(JoinDisagreement {
                first_difference: format!("row[{idx}] field {k:?} has unsupported value {v:?}"),
            });
        };
        act_fields.insert(k.clone(), scalar);
    }
    Ok(act_fields)
}

/// Compares a production [`AntiJoinOutcome`] against [`JoinOracleOutcome`] across
/// complete bags, left order, preserved grains, absence states, and zero right-evidence leakage.
///
/// # Errors
///
/// Returns [`JoinDisagreement`] describing the first mismatch found.
pub fn compare_anti_outcome_with_oracle(
    oracle: &JoinOracleOutcome,
    candidate: &AntiJoinOutcome,
) -> Result<(), JoinDisagreement> {
    let expected_rows = match oracle {
        JoinOracleOutcome::Rows(rows) => rows,
        JoinOracleOutcome::Refused(refusal) => {
            return Err(JoinDisagreement {
                first_difference: format!(
                    "oracle expected refusal {refusal:?}, but anti-join candidate succeeded with {} rows",
                    candidate.rows.len()
                ),
            });
        }
    };

    if expected_rows.len() != candidate.rows.len() {
        return Err(JoinDisagreement {
            first_difference: format!(
                "anti-join row count mismatch: oracle={}, candidate={}",
                expected_rows.len(),
                candidate.rows.len()
            ),
        });
    }

    for (idx, (exp, act)) in expected_rows.iter().zip(candidate.rows.iter()).enumerate() {
        compare_anti_row(idx, exp, act)?;
    }
    Ok(())
}

fn compare_anti_row(
    idx: usize,
    exp: &JoinOracleOutputRow,
    act: &ken_exec::AntiJoinOutputRow,
) -> Result<(), JoinDisagreement> {
    let act_fields = convert_exec_field_map(idx, &act.fields)?;
    if exp.fields != act_fields {
        return Err(JoinDisagreement {
            first_difference: format!(
                "anti row[{idx}] field values mismatch: oracle={:?}, candidate={:?}",
                exp.fields, act_fields
            ),
        });
    }

    let pairs: Vec<(&[ken_exec::AntiJoinGrainField], &AbsenceBasis)> = match &act.absence {
        ken_exec::AntiJoinRowBasis::Row { left_grain, basis } => {
            vec![(left_grain.as_slice(), basis)]
        }
        ken_exec::AntiJoinRowBasis::Grouped {
            contributing_grains,
            bases,
        } => contributing_grains
            .iter()
            .zip(bases.iter())
            .map(|(g, b)| (g.as_slice(), b))
            .collect(),
    };
    let mut act_grains = Vec::with_capacity(pairs.len());
    let mut act_contrib = Vec::with_capacity(pairs.len());
    for (grain_slice, basis) in pairs {
        let (grain, state) = convert_anti_basis_pair(idx, grain_slice, basis)?;
        act_grains.push(grain.clone());
        act_contrib.push((grain, state));
    }

    if exp.preserved_left_grains != act_grains {
        return Err(JoinDisagreement {
            first_difference: format!(
                "anti row[{idx}] preserved left grains mismatch: oracle={:?}, candidate={:?}",
                exp.preserved_left_grains, act_grains
            ),
        });
    }
    if exp.contributor_states != act_contrib {
        return Err(JoinDisagreement {
            first_difference: format!(
                "anti row[{idx}] absence states mismatch: oracle={:?}, candidate={:?}",
                exp.contributor_states, act_contrib
            ),
        });
    }
    if exp.left_evidence_refs != act.evidence_refs {
        return Err(JoinDisagreement {
            first_difference: format!(
                "anti row[{idx}] evidence_refs mismatch (must equal left_evidence_refs with zero right leakage): oracle={:?}, candidate={:?}",
                exp.left_evidence_refs, act.evidence_refs
            ),
        });
    }
    Ok(())
}

fn convert_anti_basis_pair(
    idx: usize,
    grain_slice: &[ken_exec::AntiJoinGrainField],
    basis: &AbsenceBasis,
) -> Result<(JoinOracleGrain, JoinOracleMatchState), JoinDisagreement> {
    let mut g_fields = Vec::with_capacity(grain_slice.len());
    let mut g_vals = Vec::with_capacity(grain_slice.len());
    for gf in grain_slice {
        g_fields.push(gf.field_id.clone());
        let Some(sv) = JoinOracleScalar::from_exec_value(&gf.value) else {
            return Err(JoinDisagreement {
                first_difference: format!("anti row[{idx}] invalid grain value"),
            });
        };
        g_vals.push(sv);
    }
    let grain = JoinOracleGrain {
        fields: g_fields,
        values: g_vals,
    };
    let state = match basis {
        AbsenceBasis::WitnessedZeroMatch(w) => {
            let mut key = Vec::with_capacity(w.key.components.len());
            for comp in &w.key.components {
                let Some(sv) = JoinOracleScalar::from_join_key_scalar(comp) else {
                    return Err(JoinDisagreement {
                        first_difference: format!(
                            "anti row[{idx}] unsupported demanded_key scalar"
                        ),
                    });
                };
                key.push(sv);
            }
            JoinOracleMatchState::WitnessedAbsence { demanded_key: key }
        }
        AbsenceBasis::NullKey(n) => JoinOracleMatchState::NullKeyAbsence {
            null_key_fields: n.null_key_fields.clone(),
        },
    };
    Ok((grain, state))
}

/// Compares a verified `ken.join-receipt/v1` [`JoinReceipt`] against [`JoinOracleOutcome`]
/// across output rows, contributor states, and left/right evidence references.
///
/// # Errors
///
/// Returns [`JoinDisagreement`] describing the first mismatch found.
pub fn compare_join_receipt_with_oracle(
    oracle: &JoinOracleOutcome,
    receipt: &JoinReceipt,
) -> Result<(), JoinDisagreement> {
    let expected_rows = match oracle {
        JoinOracleOutcome::Rows(rows) => rows,
        JoinOracleOutcome::Refused(refusal) => {
            return Err(JoinDisagreement {
                first_difference: format!(
                    "oracle expected refusal {refusal:?}, but receipt {} was emitted",
                    receipt.receipt_digest
                ),
            });
        }
    };

    if expected_rows.len() != receipt.rows.len()
        || expected_rows.len() != receipt.row_lineages.len()
    {
        return Err(JoinDisagreement {
            first_difference: format!(
                "receipt row count mismatch: oracle={}, receipt.rows={}, receipt.row_lineages={}",
                expected_rows.len(),
                receipt.rows.len(),
                receipt.row_lineages.len()
            ),
        });
    }

    for (idx, ((exp, r_row), r_lin)) in expected_rows
        .iter()
        .zip(receipt.rows.iter())
        .zip(receipt.row_lineages.iter())
        .enumerate()
    {
        compare_receipt_row(idx, receipt.join_kind, exp, r_row, r_lin)?;
    }

    Ok(())
}

fn compare_receipt_row(
    idx: usize,
    join_kind: JoinKind,
    exp: &JoinOracleOutputRow,
    r_row: &ken_exec::JoinReceiptOutputRow,
    r_lin: &ken_exec::JoinReceiptRowLineage,
) -> Result<(), JoinDisagreement> {
    let mut act_fields = BTreeMap::new();
    for (k, v) in &r_row.fields {
        let Some(scalar) = JoinOracleScalar::from_canonical_value(v) else {
            return Err(JoinDisagreement {
                first_difference: format!(
                    "receipt row[{idx}] unsupported canonical field {k:?}: {v:?}"
                ),
            });
        };
        act_fields.insert(k.clone(), scalar);
    }
    if exp.fields != act_fields {
        return Err(JoinDisagreement {
            first_difference: format!(
                "receipt row[{idx}] values mismatch: oracle={:?}, receipt={:?}",
                exp.fields, act_fields
            ),
        });
    }

    compare_receipt_row_lineage(idx, join_kind, exp, r_lin)
}

fn compare_receipt_row_lineage(
    idx: usize,
    join_kind: JoinKind,
    exp: &JoinOracleOutputRow,
    r_lin: &ken_exec::JoinReceiptRowLineage,
) -> Result<(), JoinDisagreement> {
    let exp_grouped = exp.match_state.is_none();
    if r_lin.grouped != exp_grouped {
        return Err(JoinDisagreement {
            first_difference: format!(
                "receipt row[{idx}] grouped flag mismatch: oracle={exp_grouped}, receipt={}",
                r_lin.grouped
            ),
        });
    }

    let mut act_left_ev = BTreeSet::new();
    let mut act_right_ev = BTreeSet::new();
    let mut act_grains = Vec::with_capacity(r_lin.contributors.len());
    let mut act_contrib = Vec::with_capacity(r_lin.contributors.len());
    for c in &r_lin.contributors {
        let Some(lg) = JoinOracleGrain::from_grain_key(&c.left_grain) else {
            return Err(JoinDisagreement {
                first_difference: format!("receipt row[{idx}] invalid contributor left_grain"),
            });
        };
        let st = convert_receipt_evidence_state(join_kind, &c.evidence)?;
        act_grains.push(lg.clone());
        act_contrib.push((lg, st));
        act_left_ev.extend(c.left_evidence_refs.iter().cloned());
        act_right_ev.extend(c.right_evidence_refs.iter().cloned());
        if join_kind == JoinKind::Anti && !c.right_evidence_refs.is_empty() {
            return Err(JoinDisagreement {
                first_difference: format!(
                    "receipt row[{idx}] leaked right_evidence_refs on Anti join: {:?}",
                    c.right_evidence_refs
                ),
            });
        }
        if matches!(
            c.evidence,
            JoinReceiptEvidenceState::VerifiedAbsence { .. }
                | JoinReceiptEvidenceState::NullJoinKey { .. }
        ) && !c.right_evidence_refs.is_empty()
        {
            return Err(JoinDisagreement {
                first_difference: format!(
                    "receipt row[{idx}] carried right_evidence_refs on unmatched contributor"
                ),
            });
        }
    }
    if exp.preserved_left_grains != act_grains {
        return Err(JoinDisagreement {
            first_difference: format!(
                "receipt row[{idx}] preserved grains mismatch: oracle={:?}, receipt={:?}",
                exp.preserved_left_grains, act_grains
            ),
        });
    }
    if exp.contributor_states != act_contrib {
        return Err(JoinDisagreement {
            first_difference: format!(
                "receipt row[{idx}] contributor evidence states mismatch: oracle={:?}, receipt={:?}",
                exp.contributor_states, act_contrib
            ),
        });
    }
    let act_left_vec: Vec<String> = act_left_ev.into_iter().collect();
    let act_right_vec: Vec<String> = act_right_ev.into_iter().collect();
    if exp.left_evidence_refs != act_left_vec || exp.right_evidence_refs != act_right_vec {
        return Err(JoinDisagreement {
            first_difference: format!(
                "receipt row[{idx}] lineage refs mismatch: oracle=({:?}, {:?}), receipt=({:?}, {:?})",
                exp.left_evidence_refs, exp.right_evidence_refs, act_left_vec, act_right_vec
            ),
        });
    }
    if exp.evidence_refs != r_lin.evidence_refs {
        return Err(JoinDisagreement {
            first_difference: format!(
                "receipt row[{idx}] flat evidence_refs mismatch: oracle={:?}, receipt={:?}",
                exp.evidence_refs, r_lin.evidence_refs
            ),
        });
    }
    Ok(())
}

fn convert_receipt_evidence_state(
    join_kind: JoinKind,
    state: &JoinReceiptEvidenceState,
) -> Result<JoinOracleMatchState, JoinDisagreement> {
    match state {
        JoinReceiptEvidenceState::Matched { right_grain } => {
            if join_kind == JoinKind::Anti {
                return Err(JoinDisagreement {
                    first_difference: "receipt carried Matched evidence state on Anti join"
                        .to_owned(),
                });
            }
            let Some(rg) = JoinOracleGrain::from_grain_key(right_grain) else {
                return Err(JoinDisagreement {
                    first_difference: "invalid right_grain scalar in receipt Matched state"
                        .to_owned(),
                });
            };
            Ok(JoinOracleMatchState::Matched { right_grain: rg })
        }
        JoinReceiptEvidenceState::VerifiedAbsence { demanded_key, .. } => {
            let mut key = Vec::with_capacity(demanded_key.components.len());
            for comp in &demanded_key.components {
                let Some(sv) = JoinOracleScalar::from_join_key_scalar(comp) else {
                    return Err(JoinDisagreement {
                        first_difference:
                            "unsupported demanded_key scalar in receipt VerifiedAbsence".to_owned(),
                    });
                };
                key.push(sv);
            }
            match join_kind {
                JoinKind::Left => Ok(JoinOracleMatchState::VerifiedAbsence { demanded_key: key }),
                JoinKind::Anti => Ok(JoinOracleMatchState::WitnessedAbsence { demanded_key: key }),
                JoinKind::Inner => Err(JoinDisagreement {
                    first_difference:
                        "receipt carried VerifiedAbsence evidence state on Inner join".to_owned(),
                }),
            }
        }
        JoinReceiptEvidenceState::NullJoinKey { null_key_fields } => match join_kind {
            JoinKind::Left => Ok(JoinOracleMatchState::NullJoinKey {
                null_key_fields: null_key_fields.clone(),
            }),
            JoinKind::Anti => Ok(JoinOracleMatchState::NullKeyAbsence {
                null_key_fields: null_key_fields.clone(),
            }),
            JoinKind::Inner => Err(JoinDisagreement {
                first_difference: "receipt carried NullJoinKey evidence state on Inner join"
                    .to_owned(),
            }),
        },
    }
}

fn convert_forward_match_state(
    state: &JoinMatchState,
) -> Result<JoinOracleMatchState, JoinDisagreement> {
    match state {
        JoinMatchState::Matched { right_grain } => {
            let Some(rg) = JoinOracleGrain::from_grain_key(right_grain) else {
                return Err(JoinDisagreement {
                    first_difference: "invalid right_grain scalar in Matched state".to_owned(),
                });
            };
            Ok(JoinOracleMatchState::Matched { right_grain: rg })
        }
        JoinMatchState::Unmatched {
            reason: JoinUnmatchedReason::NullJoinKey { null_fields },
        } => Ok(JoinOracleMatchState::NullJoinKey {
            null_key_fields: null_fields.clone(),
        }),
        JoinMatchState::Unmatched {
            reason: JoinUnmatchedReason::VerifiedAbsence { demanded_key, .. },
        } => {
            let mut key = Vec::with_capacity(demanded_key.components.len());
            for comp in &demanded_key.components {
                let Some(sv) = JoinOracleScalar::from_join_key_scalar(comp) else {
                    return Err(JoinDisagreement {
                        first_difference: "unsupported demanded_key scalar in VerifiedAbsence"
                            .to_owned(),
                    });
                };
                key.push(sv);
            }
            Ok(JoinOracleMatchState::VerifiedAbsence { demanded_key: key })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::join_conformance::harness::{
        admit_customer_order_fixture, build_dispatch_contracts, build_purchase_join_ir,
        default_metadata, load_rfc11_catalog_pair, make_customer_row, make_order_row, parse_ts,
    };
    use ken_compiler::{
        DATA_QUERY_IR_V2_VERSION, GroupKeyV2, JOIN_EXECUTION_PROFILE_V2, JoinEqualityPair,
        JoinNode, Layer, MeasureV2, ProjectedFieldV2, RelationRef, SemanticType,
    };
    use ken_exec::{
        AntiJoinDispatchRequest, ForwardJoinBudget, ForwardJoinDispatchRequest,
        emit_anti_join_receipt, emit_forward_join_receipt, execute_anti_join, execute_forward_join,
        verify_join_receipt,
    };
    use ken_numeric::EXACT_PROFILE_ID;

    const TEST_CUT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const TEST_DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";

    fn run_forward_with_receipt(
        ir: &QueryIrV2,
        customers: &[JoinOracleRow],
        orders: &[JoinOracleRow],
    ) -> (JoinOracleOutcome, ForwardJoinResult, JoinReceipt) {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let oracle = evaluate_nested_loop_join(
            ir,
            orders,
            customers,
            &["id".to_owned()],
            &["id".to_owned()],
            &["id".to_owned(), "region".to_owned()],
        );
        let fixture =
            admit_customer_order_fixture(&pair, ir, customers, orders, TEST_CUT, TEST_CUT, true)
                .expect("admit harness")
                .expect("admitted fixture");
        let dispatch_time = parse_ts(TEST_DISPATCH_TIME).expect("dispatch ts");
        let contracts = build_dispatch_contracts(&fixture, dispatch_time);
        let result = execute_forward_join(
            &ForwardJoinDispatchRequest {
                checked: &fixture.checked,
                match_witness: &fixture.produced.match_witness,
                catalog_pair: &pair,
                ir,
                contracts: &contracts,
                exec_ctx: &fixture.exec_ctx,
                budget: ForwardJoinBudget::DEFAULT,
            },
            &fixture.provider,
        )
        .expect("execute_forward_join");
        let receipt = emit_forward_join_receipt(
            &fixture.checked,
            &fixture.produced.match_witness,
            ir,
            &fixture.exec_ctx,
            &result,
            default_metadata("oracle-test-fwd"),
        )
        .expect("emit_forward_join_receipt");
        verify_join_receipt(&receipt).expect("verify_join_receipt");
        (oracle, result, receipt)
    }

    fn run_anti_with_receipt(
        ir: &QueryIrV2,
        customers: &[JoinOracleRow],
        orders: &[JoinOracleRow],
    ) -> (JoinOracleOutcome, AntiJoinOutcome, JoinReceipt) {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let oracle = evaluate_nested_loop_join(
            ir,
            orders,
            customers,
            &["id".to_owned()],
            &["id".to_owned()],
            &["id".to_owned(), "region".to_owned()],
        );
        let fixture =
            admit_customer_order_fixture(&pair, ir, customers, orders, TEST_CUT, TEST_CUT, true)
                .expect("admit harness")
                .expect("admitted fixture");
        let dispatch_time = parse_ts(TEST_DISPATCH_TIME).expect("dispatch ts");
        let contracts = build_dispatch_contracts(&fixture, dispatch_time);
        let outcome = execute_anti_join(
            &AntiJoinDispatchRequest::with_default_budget(
                &fixture.checked,
                &fixture.produced.match_witness,
                ir,
                &contracts,
                &fixture.exec_ctx,
            ),
            &fixture.provider,
        )
        .expect("execute_anti_join");
        let receipt = emit_anti_join_receipt(
            &fixture.checked,
            &fixture.produced.match_witness,
            ir,
            &fixture.exec_ctx,
            &outcome,
            default_metadata("oracle-test-anti"),
        )
        .expect("emit_anti_join_receipt");
        verify_join_receipt(&receipt).expect("verify_join_receipt");
        (oracle, outcome, receipt)
    }

    fn build_purchase_group_ir(
        kind: JoinKind,
        keys: Vec<GroupKeyV2>,
        measures: Vec<MeasureV2>,
    ) -> QueryIrV2 {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let join_node = JoinNode {
            kind,
            relationship: "purchase".to_owned(),
            direction: JoinDirection::Forward,
            left: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Order".to_owned(),
                    schema_digest: None,
                },
            },
            right: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Customer".to_owned(),
                    schema_digest: None,
                },
            },
            equality_pairs: vec![JoinEqualityPair {
                left_field: "buyer".to_owned(),
                right_field: "id".to_owned(),
            }],
        };
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: pair.companion_digest().to_owned(),
            root: QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Join(join_node)),
                keys,
                measures,
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
        }
    }

    #[test]
    fn receipt_comparison_rejects_left_contributor_mutated_from_verified_absence_to_null_join_key()
    {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let ir = build_purchase_join_ir(&pair, JoinKind::Left, JoinDirection::Forward, false);
        let customers = vec![make_customer_row("A", Some("us-east"), "ev:customer:A")];
        let orders = vec![make_order_row("1", Some("Z"), 100, "ev:order:1")];

        let (oracle, _result, mut receipt) = run_forward_with_receipt(&ir, &customers, &orders);
        compare_join_receipt_with_oracle(&oracle, &receipt).expect("unmutated left receipt passes");

        assert!(matches!(
            receipt.row_lineages[0].contributors[0].evidence,
            JoinReceiptEvidenceState::VerifiedAbsence { .. }
        ));
        receipt.row_lineages[0].contributors[0].evidence = JoinReceiptEvidenceState::NullJoinKey {
            null_key_fields: vec!["buyer".to_owned()],
        };

        let err = compare_join_receipt_with_oracle(&oracle, &receipt)
            .expect_err("mutating VerifiedAbsence to NullJoinKey on Left receipt must disagree");
        assert!(
            err.first_difference.contains("contributor")
                || err.first_difference.contains("evidence")
                || err.first_difference.contains("state"),
            "unexpected disagreement message: {}",
            err.first_difference
        );
    }

    #[test]
    fn receipt_comparison_rejects_anti_contributor_mutated_from_verified_absence_to_null_join_key()
    {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let ir = build_purchase_join_ir(&pair, JoinKind::Anti, JoinDirection::Forward, false);
        let customers = vec![make_customer_row("A", Some("us-east"), "ev:customer:A")];
        let orders = vec![make_order_row("1", Some("Z"), 100, "ev:order:1")];

        let (oracle, _outcome, mut receipt) = run_anti_with_receipt(&ir, &customers, &orders);
        compare_join_receipt_with_oracle(&oracle, &receipt).expect("unmutated anti receipt passes");

        assert!(matches!(
            receipt.row_lineages[0].contributors[0].evidence,
            JoinReceiptEvidenceState::VerifiedAbsence { .. }
        ));
        receipt.row_lineages[0].contributors[0].evidence = JoinReceiptEvidenceState::NullJoinKey {
            null_key_fields: vec!["buyer".to_owned()],
        };

        let err = compare_join_receipt_with_oracle(&oracle, &receipt)
            .expect_err("mutating VerifiedAbsence to NullJoinKey on Anti receipt must disagree");
        assert!(
            err.first_difference.contains("contributor")
                || err.first_difference.contains("evidence")
                || err.first_difference.contains("state"),
            "unexpected disagreement message: {}",
            err.first_difference
        );
    }

    #[test]
    fn receipt_comparison_rejects_matched_contributor_with_wrong_right_grain() {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let ir = build_purchase_join_ir(&pair, JoinKind::Inner, JoinDirection::Forward, false);
        let customers = vec![
            make_customer_row("A", Some("us-east"), "ev:customer:A"),
            make_customer_row("B", Some("us-west"), "ev:customer:B"),
        ];
        let orders = vec![make_order_row("1", Some("A"), 100, "ev:order:1")];

        let (oracle, _result, mut receipt) = run_forward_with_receipt(&ir, &customers, &orders);
        compare_join_receipt_with_oracle(&oracle, &receipt)
            .expect("unmutated inner receipt passes");

        receipt.row_lineages[0].contributors[0].evidence = JoinReceiptEvidenceState::Matched {
            right_grain: GrainKey {
                fields: vec!["id".to_owned()],
                values: vec![GrainScalar::String("B".to_owned())],
            },
        };

        let err = compare_join_receipt_with_oracle(&oracle, &receipt)
            .expect_err("mutating Matched right_grain to wrong grain must disagree");
        assert!(
            err.first_difference.contains("contributor")
                || err.first_difference.contains("evidence")
                || err.first_difference.contains("state"),
            "unexpected disagreement message: {}",
            err.first_difference
        );
    }

    #[test]
    fn receipt_comparison_rejects_flipped_grouped_flag() {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let customers = vec![make_customer_row("A", Some("us-east"), "ev:customer:A")];
        let orders = vec![make_order_row("1", Some("A"), 100, "ev:order:1")];

        // Ungrouped receipt flipped to grouped = true
        let ir_ungrouped =
            build_purchase_join_ir(&pair, JoinKind::Inner, JoinDirection::Forward, false);
        let (oracle_u, _res_u, mut receipt_u) =
            run_forward_with_receipt(&ir_ungrouped, &customers, &orders);
        assert!(!receipt_u.row_lineages[0].grouped);
        receipt_u.row_lineages[0].grouped = true;
        let err_u = compare_join_receipt_with_oracle(&oracle_u, &receipt_u)
            .expect_err("flipping ungrouped receipt grouped=true must disagree");
        assert!(
            err_u.first_difference.contains("grouped"),
            "unexpected disagreement message: {}",
            err_u.first_difference
        );

        // Grouped receipt flipped to grouped = false
        let ir_grouped =
            build_purchase_join_ir(&pair, JoinKind::Left, JoinDirection::Forward, true);
        let (oracle_g, _res_g, mut receipt_g) =
            run_forward_with_receipt(&ir_grouped, &customers, &orders);
        assert!(receipt_g.row_lineages[0].grouped);
        receipt_g.row_lineages[0].grouped = false;
        let err_g = compare_join_receipt_with_oracle(&oracle_g, &receipt_g)
            .expect_err("flipping grouped receipt grouped=false must disagree");
        assert!(
            err_g.first_difference.contains("grouped"),
            "unexpected disagreement message: {}",
            err_g.first_difference
        );
    }

    #[test]
    fn oracle_empty_input_ungrouped_group_over_inner_join_matches_forward_exec() {
        let ir = build_purchase_group_ir(
            JoinKind::Inner,
            Vec::new(),
            vec![
                MeasureV2 {
                    alias: "row_count".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
                MeasureV2 {
                    alias: "total_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        );
        let customers = vec![make_customer_row("A", Some("us-east"), "ev:customer:A")];
        let orders = vec![make_order_row("1", Some("Z"), 100, "ev:order:1")];

        let (oracle, result, receipt) = run_forward_with_receipt(&ir, &customers, &orders);

        let JoinOracleOutcome::Rows(rows) = &oracle else {
            panic!("expected Rows from oracle, got {oracle:?}");
        };
        assert_eq!(rows.len(), 1, "empty-input ungrouped Group must emit 1 row");
        assert_eq!(
            rows[0].fields.get("row_count"),
            Some(&JoinOracleScalar::Int(0))
        );
        assert_eq!(
            rows[0].fields.get("total_cents"),
            Some(&JoinOracleScalar::Null)
        );
        assert_eq!(rows[0].preserved_left_grains, Vec::new());
        assert_eq!(rows[0].match_state, None);
        assert_eq!(rows[0].contributor_states, Vec::new());
        assert_eq!(rows[0].evidence_refs, Vec::<String>::new());

        compare_forward_result_with_oracle(&oracle, &result)
            .expect("oracle must agree with execute_forward_join on empty ungrouped Group");
        compare_join_receipt_with_oracle(&oracle, &receipt)
            .expect("oracle must agree with forward JoinReceipt on empty ungrouped Group");
    }

    #[test]
    fn oracle_empty_input_ungrouped_group_over_anti_join_matches_anti_exec() {
        let ir = build_purchase_group_ir(
            JoinKind::Anti,
            Vec::new(),
            vec![
                MeasureV2 {
                    alias: "row_count".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
                MeasureV2 {
                    alias: "total_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        );
        let customers = vec![make_customer_row("A", Some("us-east"), "ev:customer:A")];
        // Order matches customer A, so Anti join emits 0 rows into Group.
        let orders = vec![make_order_row("1", Some("A"), 100, "ev:order:1")];

        let (oracle, outcome, receipt) = run_anti_with_receipt(&ir, &customers, &orders);

        let JoinOracleOutcome::Rows(rows) = &oracle else {
            panic!("expected Rows from oracle, got {oracle:?}");
        };
        assert_eq!(rows.len(), 1, "empty-input ungrouped Group must emit 1 row");
        assert_eq!(
            rows[0].fields.get("row_count"),
            Some(&JoinOracleScalar::Int(0))
        );
        assert_eq!(
            rows[0].fields.get("total_cents"),
            Some(&JoinOracleScalar::Null)
        );
        assert_eq!(rows[0].preserved_left_grains, Vec::new());
        assert_eq!(rows[0].match_state, None);
        assert_eq!(rows[0].contributor_states, Vec::new());
        assert_eq!(rows[0].evidence_refs, Vec::<String>::new());

        compare_anti_outcome_with_oracle(&oracle, &outcome)
            .expect("oracle must agree with execute_anti_join on empty ungrouped Group");
        compare_join_receipt_with_oracle(&oracle, &receipt)
            .expect("oracle must agree with anti JoinReceipt on empty ungrouped Group");
    }

    #[test]
    fn oracle_empty_input_keyed_group_emits_zero_rows_matching_forward_exec() {
        let ir = build_purchase_group_ir(
            JoinKind::Inner,
            vec![GroupKeyV2 {
                alias: "buyer".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "buyer".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            vec![MeasureV2 {
                alias: "row_count".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        );
        let customers = vec![make_customer_row("A", Some("us-east"), "ev:customer:A")];
        let orders = vec![make_order_row("1", Some("Z"), 100, "ev:order:1")];

        let (oracle, result, receipt) = run_forward_with_receipt(&ir, &customers, &orders);
        let JoinOracleOutcome::Rows(rows) = &oracle else {
            panic!("expected Rows from oracle, got {oracle:?}");
        };
        assert!(rows.is_empty(), "empty-input keyed Group must emit 0 rows");
        compare_forward_result_with_oracle(&oracle, &result)
            .expect("oracle must agree with execute_forward_join on empty keyed Group");
        compare_join_receipt_with_oracle(&oracle, &receipt)
            .expect("oracle must agree with JoinReceipt on empty keyed Group");
    }

    #[test]
    fn oracle_project_clears_raw_join_fields_from_post_project_scope() {
        let pair = load_rfc11_catalog_pair().expect("catalog pair");
        let base_ir = build_purchase_join_ir(&pair, JoinKind::Inner, JoinDirection::Forward, false);
        let projected = QueryNodeV2::Project {
            input: Box::new(base_ir.root),
            fields: vec![ProjectedFieldV2 {
                alias: "order_id".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "id".to_owned(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            }],
        };
        let outer_using_raw_join_field = QueryNodeV2::Project {
            input: Box::new(projected),
            fields: vec![ProjectedFieldV2 {
                alias: "leaked_cents".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let ir = QueryIrV2 {
            root: outer_using_raw_join_field,
            ..base_ir
        };
        let customers = vec![make_customer_row("A", Some("us-east"), "ev:customer:A")];
        let orders = vec![make_order_row("1", Some("A"), 100, "ev:order:1")];

        let outcome = evaluate_nested_loop_join(
            &ir,
            &orders,
            &customers,
            &["id".to_owned()],
            &["id".to_owned()],
            &["id".to_owned(), "region".to_owned()],
        );
        assert!(
            matches!(
                outcome,
                JoinOracleOutcome::Refused(JoinOracleRefusal::InvalidExpression { .. })
            ),
            "post-Project access to raw JoinField must be refused, got {outcome:?}"
        );
    }

    #[test]
    fn convert_receipt_evidence_state_enforces_join_kind_invariants() {
        let matched = JoinReceiptEvidenceState::Matched {
            right_grain: GrainKey {
                fields: vec!["id".to_owned()],
                values: vec![GrainScalar::String("A".to_owned())],
            },
        };
        let verified_absence = JoinReceiptEvidenceState::VerifiedAbsence {
            demanded_key: ken_compiler::join_coverage::JoinKeyTuple {
                components: vec![JoinKeyScalar::String("Z".to_owned())],
            },
            match_witness_digest: "0".repeat(64),
            empty_right_bag_digest: "1".repeat(64),
        };
        let null_key = JoinReceiptEvidenceState::NullJoinKey {
            null_key_fields: vec!["buyer".to_owned()],
        };

        assert!(convert_receipt_evidence_state(JoinKind::Inner, &matched).is_ok());
        assert!(convert_receipt_evidence_state(JoinKind::Left, &matched).is_ok());
        assert!(
            convert_receipt_evidence_state(JoinKind::Anti, &matched).is_err(),
            "Anti join cannot carry Matched evidence state"
        );

        assert_eq!(
            convert_receipt_evidence_state(JoinKind::Left, &verified_absence),
            Ok(JoinOracleMatchState::VerifiedAbsence {
                demanded_key: vec![JoinOracleScalar::String("Z".to_owned())],
            })
        );
        assert_eq!(
            convert_receipt_evidence_state(JoinKind::Anti, &verified_absence),
            Ok(JoinOracleMatchState::WitnessedAbsence {
                demanded_key: vec![JoinOracleScalar::String("Z".to_owned())],
            })
        );
        assert!(
            convert_receipt_evidence_state(JoinKind::Inner, &verified_absence).is_err(),
            "Inner join cannot carry VerifiedAbsence evidence state"
        );

        assert_eq!(
            convert_receipt_evidence_state(JoinKind::Left, &null_key),
            Ok(JoinOracleMatchState::NullJoinKey {
                null_key_fields: vec!["buyer".to_owned()],
            })
        );
        assert_eq!(
            convert_receipt_evidence_state(JoinKind::Anti, &null_key),
            Ok(JoinOracleMatchState::NullKeyAbsence {
                null_key_fields: vec!["buyer".to_owned()],
            })
        );
        assert!(
            convert_receipt_evidence_state(JoinKind::Inner, &null_key).is_err(),
            "Inner join cannot carry NullJoinKey evidence state"
        );
    }
}
