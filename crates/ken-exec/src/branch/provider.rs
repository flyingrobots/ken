//! Branch-local in-memory [`CutProvider`] and typed [`SilverRow`] decoder (`RFC 13`, `PR03`).
//!
//! Serves complete resolved baseline or re-resolved counterfactual Silver rows to
//! [`crate::execute_with_budget`] without mutating source storage or minting a new
//! observed provider cut identity.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_canon::{MAX_SAFE_INT, MIN_SAFE_INT, decode_exact_int, decode_exact_rational};
use ken_compiler::evidence::TypedFieldRef;
use ken_compiler::{Layer, RelationRef, SemanticType};
use ken_history::SilverRow;
use ken_numeric::{ExactBigInt, ExactBigRational, ExactTracker};
use serde_json::{Map, Value as JsonValue};

use crate::branch::types::BranchExecError;
use crate::exec::{CutProvider, ExecContext, ExecError, Row, Value};

/// Typed field schema describing how resolved Parley-vous [`SilverRow`] payloads decode
/// into [`Row`] values for query execution (`RFC 13`, `PR03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchRelationSchema {
    /// Relation name matching the query `Scan` node and scenario overlay relation.
    pub relation: String,
    /// Optional field name populated from [`SilverRow::fact_id`] when absent from the
    /// payload JSON object (or validated to equal `SilverRow::fact_id` when present).
    pub fact_id_field: Option<String>,
    /// Declared typed fields decoded from each [`SilverRow::payload`] JSON object.
    pub fields: Vec<TypedFieldRef>,
}

impl BranchRelationSchema {
    /// Validates structural invariants of the relation schema before row decoding.
    ///
    /// # Errors
    ///
    /// Returns [`BranchExecError::InvalidSchema`] if the relation name is blank or contains
    /// NUL, no fields are declared, duplicate field IDs exist, or `fact_id_field` is not
    /// declared as [`SemanticType::String`].
    pub fn validate(&self) -> Result<(), BranchExecError> {
        if self.relation.trim().is_empty() || self.relation.as_bytes().contains(&0) {
            return Err(BranchExecError::InvalidSchema {
                detail: "relation name must be non-empty and NUL-free".to_owned(),
            });
        }
        if self.fields.is_empty() {
            return Err(BranchExecError::InvalidSchema {
                detail: "relation schema must declare at least one field".to_owned(),
            });
        }
        let mut seen = BTreeSet::new();
        for field in &self.fields {
            if field.field_id.trim().is_empty() || field.field_id.as_bytes().contains(&0) {
                return Err(BranchExecError::InvalidSchema {
                    detail: "field_id must be non-empty and NUL-free".to_owned(),
                });
            }
            if !seen.insert(field.field_id.as_str()) {
                return Err(BranchExecError::InvalidSchema {
                    detail: format!("duplicate field_id `{}` in branch schema", field.field_id),
                });
            }
        }
        if let Some(fid_col) = self.fact_id_field.as_deref() {
            let Some(declared) = self.fields.iter().find(|f| f.field_id == fid_col) else {
                return Err(BranchExecError::InvalidSchema {
                    detail: format!("fact_id_field `{fid_col}` must be declared in schema fields"),
                });
            };
            if declared.semantic_type != SemanticType::String {
                return Err(BranchExecError::InvalidSchema {
                    detail: format!(
                        "fact_id_field `{fid_col}` must have semantic_type String, found {:?}",
                        declared.semantic_type
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Formats the canonical native evidence reference for a resolved Parley-vous [`SilverRow`].
///
/// Binds `fact_id`, `(winner.run, winner.seq)`, and `evidence_sha256` so two winning
/// assertions with identical values still carry distinct native lineage (`E19`, `PR03`).
#[must_use]
pub fn format_silver_evidence_ref(row: &SilverRow) -> String {
    format!(
        "parley:{}:{}:{}@{}",
        row.fact_id, row.winner.run, row.winner.seq, row.evidence_sha256
    )
}

/// Decodes resolved Parley-vous [`SilverRow`]s into typed [`Row`]s carrying canonical
/// native evidence references (`RFC 13`, `PR03`).
///
/// Checks cooperative cancellation per row and enforces exact bit-length bounds via
/// `tracker`.
///
/// # Errors
///
/// Returns [`BranchExecError::Cancelled`] on cancellation, [`BranchExecError::InvalidSchema`]
/// on malformed schema, [`BranchExecError::RowDecode`] on missing fields or type/finiteness
/// mismatches, or [`BranchExecError::Exec`] on exact bit-budget exhaustion.
pub fn decode_silver_rows(
    silver_rows: &[SilverRow],
    schema: &BranchRelationSchema,
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
) -> Result<Vec<Row>, BranchExecError> {
    schema.validate()?;
    let mut out = Vec::with_capacity(silver_rows.len());
    for silver in silver_rows {
        if ctx.is_cancelled() {
            return Err(BranchExecError::Cancelled);
        }
        out.push(decode_single_silver_row(silver, schema, tracker)?);
    }
    Ok(out)
}

fn decode_single_silver_row(
    silver: &SilverRow,
    schema: &BranchRelationSchema,
    tracker: &mut ExactTracker,
) -> Result<Row, BranchExecError> {
    let Some(obj) = silver.payload.as_object() else {
        return Err(BranchExecError::RowDecode {
            fact_id: silver.fact_id.clone(),
            field_id: "<payload>".to_owned(),
            detail: "SilverRow payload must be a JSON object".to_owned(),
        });
    };

    let mut fields = BTreeMap::new();
    for field in &schema.fields {
        let val = decode_row_field(silver, obj, field, schema.fact_id_field.as_deref(), tracker)?;
        fields.insert(field.field_id.clone(), val);
    }
    Ok(Row::with_evidence(
        fields,
        vec![format_silver_evidence_ref(silver)],
    ))
}

fn decode_row_field(
    silver: &SilverRow,
    obj: &Map<String, JsonValue>,
    field: &TypedFieldRef,
    fact_id_field: Option<&str>,
    tracker: &mut ExactTracker,
) -> Result<Value, BranchExecError> {
    if fact_id_field == Some(field.field_id.as_str()) {
        return decode_fact_id_field(silver, obj, &field.field_id);
    }

    let Some(raw) = obj.get(&field.field_id) else {
        return Err(BranchExecError::RowDecode {
            fact_id: silver.fact_id.clone(),
            field_id: field.field_id.clone(),
            detail: "required field missing from SilverRow payload".to_owned(),
        });
    };
    decode_typed_json_value(
        &silver.fact_id,
        &field.field_id,
        field.semantic_type,
        raw,
        tracker,
    )
}

fn decode_fact_id_field(
    silver: &SilverRow,
    obj: &Map<String, JsonValue>,
    field_id: &str,
) -> Result<Value, BranchExecError> {
    if silver.fact_id.as_bytes().contains(&0) {
        return Err(BranchExecError::RowDecode {
            fact_id: silver.fact_id.clone(),
            field_id: field_id.to_owned(),
            detail: "fact_id must not contain NUL".to_owned(),
        });
    }
    if let Some(raw) = obj.get(field_id) {
        let Some(s) = raw.as_str() else {
            return Err(BranchExecError::RowDecode {
                fact_id: silver.fact_id.clone(),
                field_id: field_id.to_owned(),
                detail: "fact_id field in payload must be a string".to_owned(),
            });
        };
        if s != silver.fact_id {
            return Err(BranchExecError::RowDecode {
                fact_id: silver.fact_id.clone(),
                field_id: field_id.to_owned(),
                detail: format!(
                    "payload fact_id `{s}` disagreed with SilverRow fact_id `{}`",
                    silver.fact_id
                ),
            });
        }
    }
    Ok(Value::String(silver.fact_id.clone()))
}

fn decode_typed_json_value(
    fact_id: &str,
    field_id: &str,
    semantic_type: SemanticType,
    raw: &JsonValue,
    tracker: &mut ExactTracker,
) -> Result<Value, BranchExecError> {
    if raw.is_null() {
        return Ok(Value::Null);
    }
    let bad = |detail: String| BranchExecError::RowDecode {
        fact_id: fact_id.to_owned(),
        field_id: field_id.to_owned(),
        detail,
    };

    match semantic_type {
        SemanticType::Bool => raw
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| bad("expected boolean".to_owned())),
        SemanticType::String | SemanticType::Timestamp => {
            let s = raw
                .as_str()
                .ok_or_else(|| bad("expected UTF-8 string".to_owned()))?;
            if s.as_bytes().contains(&0) {
                return Err(bad("string value must not contain NUL".to_owned()));
            }
            Ok(Value::String(s.to_owned()))
        }
        SemanticType::ExactInt => decode_exact_int_value(raw, tracker, &bad),
        SemanticType::ExactRational => decode_exact_rational_value(raw, tracker, &bad),
        SemanticType::Binary64Finite => decode_binary64_value(raw, &bad),
        SemanticType::Null => Err(bad("expected NULL".to_owned())),
    }
}

fn decode_exact_int_value(
    raw: &JsonValue,
    tracker: &mut ExactTracker,
    bad: &impl Fn(String) -> BranchExecError,
) -> Result<Value, BranchExecError> {
    let canonical = if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(bad(
                "untagged integer outside IEEE-754 safe range".to_owned()
            ));
        }
        i.to_string()
    } else if raw.is_object() {
        let decoded = decode_exact_int(raw).map_err(|e| bad(e.to_string()))?;
        decoded.as_str().to_owned()
    } else {
        return Err(bad("expected safe integer or tagged ken.int/v1".to_owned()));
    };

    let parsed = ExactBigInt::parse_str(&canonical, tracker).map_err(ExecError::from)?;
    Ok(Value::ExactInt(parsed))
}

fn decode_exact_rational_value(
    raw: &JsonValue,
    tracker: &mut ExactTracker,
    bad: &impl Fn(String) -> BranchExecError,
) -> Result<Value, BranchExecError> {
    let (num_str, den_str) = if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(bad(
                "untagged integer outside IEEE-754 safe range".to_owned()
            ));
        }
        (i.to_string(), "1".to_owned())
    } else if raw.is_object() {
        let decoded = decode_exact_rational(raw).map_err(|e| bad(e.to_string()))?;
        (decoded.num().to_owned(), decoded.den().to_owned())
    } else {
        return Err(bad(
            "expected safe integer or tagged ken.rational/v1".to_owned()
        ));
    };

    let num = ExactBigInt::parse_str(&num_str, tracker).map_err(ExecError::from)?;
    let den = ExactBigInt::parse_str(&den_str, tracker).map_err(ExecError::from)?;
    let rat = ExactBigRational::from_ints(&num, &den, tracker).map_err(ExecError::from)?;
    Ok(Value::ExactRational(rat))
}

fn decode_binary64_value(
    raw: &JsonValue,
    bad: &impl Fn(String) -> BranchExecError,
) -> Result<Value, BranchExecError> {
    if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(bad(
                "untagged integer outside IEEE-754 safe range".to_owned()
            ));
        }
    } else if raw.as_u64().is_some() {
        return Err(bad(
            "untagged integer outside IEEE-754 safe range".to_owned()
        ));
    }
    let f = raw
        .as_f64()
        .ok_or_else(|| bad("expected finite binary64 number".to_owned()))?;
    if !f.is_finite() {
        return Err(BranchExecError::Exec(ExecError::NonFinite));
    }
    let normalized = if f == 0.0 { 0.0 } else { f };
    Ok(Value::Binary64Finite(normalized))
}

/// Branch-local in-memory [`CutProvider`] bound to a single relation and immutable
/// `base_cut_id` (`RFC 13`, `PR03`).
///
/// Counterfactual instances retain `scenario_id` and `overlay_digest` explicitly and
/// never mint a new observed provider cut identity.
#[derive(Debug)]
pub struct BranchCutProvider {
    base_cut_id: String,
    relation: String,
    counterfactual_binding: Option<(String, String)>,
    rows: Vec<Row>,
    scans: AtomicUsize,
}

impl BranchCutProvider {
    /// Constructs a baseline-local in-memory provider over verified observed Silver rows.
    #[must_use]
    pub fn for_baseline(
        base_cut_id: impl Into<String>,
        relation: impl Into<String>,
        rows: Vec<Row>,
    ) -> Self {
        Self {
            base_cut_id: base_cut_id.into(),
            relation: relation.into(),
            counterfactual_binding: None,
            rows,
            scans: AtomicUsize::new(0),
        }
    }

    /// Constructs a counterfactual branch-local in-memory provider over complete
    /// re-resolved Silver rows without minting a new observed provider cut.
    #[must_use]
    pub fn for_counterfactual_branch(
        base_cut_id: impl Into<String>,
        scenario_id: impl Into<String>,
        overlay_digest: impl Into<String>,
        relation: impl Into<String>,
        rows: Vec<Row>,
    ) -> Self {
        Self {
            base_cut_id: base_cut_id.into(),
            relation: relation.into(),
            counterfactual_binding: Some((scenario_id.into(), overlay_digest.into())),
            rows,
            scans: AtomicUsize::new(0),
        }
    }

    /// Returns `true` iff this provider serves hypothetical branch rows rather than
    /// observed baseline rows.
    #[must_use]
    pub const fn is_counterfactual(&self) -> bool {
        self.counterfactual_binding.is_some()
    }

    /// Returns the immutable observed baseline cut identity bound to this provider.
    #[must_use]
    pub fn base_cut_id(&self) -> &str {
        &self.base_cut_id
    }

    /// Returns the bound scenario identifier when [`Self::is_counterfactual`] is `true`.
    #[must_use]
    pub fn scenario_id(&self) -> Option<&str> {
        self.counterfactual_binding
            .as_ref()
            .map(|(sid, _)| sid.as_str())
    }

    /// Returns the bound canonical overlay digest when [`Self::is_counterfactual`] is `true`.
    #[must_use]
    pub fn overlay_digest(&self) -> Option<&str> {
        self.counterfactual_binding
            .as_ref()
            .map(|(_, od)| od.as_str())
    }

    /// Returns the scoped relation name served by this provider.
    #[must_use]
    pub fn relation(&self) -> &str {
        &self.relation
    }

    /// Returns the number of complete resolved Silver rows held by this provider.
    #[must_use]
    pub const fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Returns the total number of [`CutProvider::scan`] invocations observed.
    #[must_use]
    pub fn scan_count(&self) -> usize {
        self.scans.load(Ordering::SeqCst)
    }
}

impl CutProvider for BranchCutProvider {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        ctx.check_cancelled()?;
        ctx.require_scope(&relation.name)?;
        if cut_digest != self.base_cut_id
            || relation.name != self.relation
            || relation.layer != Layer::Silver
        {
            return Err(ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            });
        }
        if self
            .scans
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            });
        }
        Ok(self.rows.clone())
    }
}
