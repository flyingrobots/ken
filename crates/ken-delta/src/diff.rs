//! `EXPLAIN DELTA` contract validation and per-grain Silver diff (`X1`: `X01`, `X02`, `E19`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, domain_digest_hex};
use ken_exec::{DerivationReceipt, Row, Value};
use ken_numeric::ExactError;
use serde_json::json;
use thiserror::Error;

/// Version tag for `EXPLAIN DELTA` reports.
pub const EXPLAIN_DELTA_VERSION: &str = "ken.explain-delta/v1";

/// Domain separator for canonical `EXPLAIN DELTA` digests.
pub const EXPLAIN_DELTA_DOMAIN: &str = "ken.explain-delta/v1";

/// Errors returned when validating an `EXPLAIN DELTA` contract or diffing Silver rows.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DeltaError {
    /// Query IR digests differ between the two derivations.
    #[error("incompatible query IR digests: from={from:?}, to={to:?}")]
    IncompatibleQuery {
        /// Digest on the `from` side.
        from: String,
        /// Digest on the `to` side.
        to: String,
    },
    /// Catalog digests differ between the two derivations.
    #[error("incompatible catalog digests: from={from:?}, to={to:?}")]
    IncompatibleCatalog {
        /// Digest on the `from` side.
        from: String,
        /// Digest on the `to` side.
        to: String,
    },
    /// Numeric profile ID or digest differs between the two derivations.
    #[error("incompatible numeric profiles: from={from:?}, to={to:?}")]
    IncompatibleNumericProfile {
        /// Profile ID/digest on the `from` side.
        from: String,
        /// Profile ID/digest on the `to` side.
        to: String,
    },
    /// Execution semantic profile differs between the two derivations.
    #[error("incompatible execution profiles: from={from:?}, to={to:?}")]
    IncompatibleExecutionProfile {
        /// Execution profile on the `from` side.
        from: String,
        /// Execution profile on the `to` side.
        to: String,
    },
    /// Authorized scope differs between the two derivations.
    #[error("incompatible authorized scopes: from={from:?}, to={to:?}")]
    IncompatibleScope {
        /// Scope list on the `from` side.
        from: Vec<String>,
        /// Scope list on the `to` side.
        to: Vec<String>,
    },
    /// A row was missing one of the declared Silver grain fields.
    #[error("missing grain field {field_id:?} on {side} side")]
    MissingGrainField {
        /// Side where the field was missing (`"from"` or `"to"`).
        side: &'static str,
        /// Missing grain field identifier.
        field_id: String,
    },
    /// Duplicate Silver grain key appeared on one side (violates uniqueness invariant).
    #[error("duplicate Silver grain {grain_key:?} on {side} side")]
    DuplicateGrain {
        /// Side where the duplicate appeared (`"from"` or `"to"`).
        side: &'static str,
        /// Canonical grain key string.
        grain_key: String,
    },
    /// Exact arithmetic or budget error during reconciliation.
    #[error("exact arithmetic error: {0}")]
    Exact(#[from] ExactError),
    /// A required group or measure field was absent from a row.
    #[error("missing field {field_id:?} on {side} side")]
    MissingField {
        /// Side where the field was missing.
        side: &'static str,
        /// Missing field identifier.
        field_id: String,
    },
    /// Unexpected runtime type encountered during additive reconciliation.
    #[error("additive reconciliation type mismatch: {detail}")]
    TypeMismatch {
        /// Diagnostic detail.
        detail: String,
    },
    /// Sum of signed contributions failed to equal `after - before`.
    #[error("reconciliation mismatch for group {group_key:?}")]
    ReconciliationFailed {
        /// Group whose contributions failed to reconcile.
        group_key: String,
    },
    /// Canonical JCS digesting failed.
    #[error("canonical delta encoding failed: {0}")]
    Canon(#[from] CanonError),
}

/// Classification of a per-grain Silver transition between two cuts (`X02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionKind {
    /// Grain absent on `from` cut, present on `to` cut (new arrival or restoration).
    AbsentToPresent,
    /// Grain present on `from` cut, absent on `to` cut (tombstone or retraction).
    PresentToAbsent,
    /// Grain present on both cuts with changed winning fields/values.
    ChangedValue,
    /// Grain present on both cuts with identical values but changed evidence (`E19`).
    ChangedEvidenceOnly,
}

impl TransitionKind {
    const fn tag(self) -> &'static str {
        match self {
            Self::AbsentToPresent => "absent_to_present",
            Self::PresentToAbsent => "present_to_absent",
            Self::ChangedValue => "changed_value",
            Self::ChangedEvidenceOnly => "changed_evidence_only",
        }
    }
}

/// Per-grain transition record emitted by [`explain_silver_delta`].
#[derive(Debug, Clone, PartialEq)]
pub struct GrainTransition {
    /// Canonical grain key string.
    pub grain_key: String,
    /// Transition classification.
    pub kind: TransitionKind,
    /// Field values on the `from` cut (`None` for [`TransitionKind::AbsentToPresent`]).
    pub before_fields: Option<BTreeMap<String, Value>>,
    /// Field values on the `to` cut (`None` for [`TransitionKind::PresentToAbsent`]).
    pub after_fields: Option<BTreeMap<String, Value>>,
    /// Sorted, deduplicated winning/resolution evidence references on the `from` cut.
    pub before_evidence: Vec<String>,
    /// Sorted, deduplicated winning/resolution evidence references on the `to` cut.
    pub after_evidence: Vec<String>,
}

/// Canonical `EXPLAIN DELTA` report comparing two compatible derivations (`X01`, `X02`).
#[derive(Debug, Clone, PartialEq)]
pub struct DeltaReport {
    /// Algorithm/wire version (`ken.explain-delta/v1`).
    pub version: String,
    /// Canonical SHA-256 hex digest binding both derivations and transitions.
    pub delta_digest: String,
    /// Cut digest of the `from` derivation.
    pub from_cut_digest: String,
    /// Cut digest of the `to` derivation.
    pub to_cut_digest: String,
    /// Derivation digest of the `from` side.
    pub from_derivation_digest: String,
    /// Derivation digest of the `to` side.
    pub to_derivation_digest: String,
    /// True when zero transitions exist between the two cuts.
    pub is_zero_delta: bool,
    /// Per-grain transitions sorted canonically by `grain_key`.
    pub transitions: Vec<GrainTransition>,
}

/// Validates that two derivations satisfy the `EXPLAIN DELTA` v1 compatibility contract (`X01`).
///
/// Refuses mismatched query IR, catalog, numeric profile (ID or digest),
/// execution semantic profile, or authorized scope.
///
/// # Errors
///
/// Returns [`DeltaError`] on the first incompatibility found.
pub fn validate_delta_contract(
    from: &DerivationReceipt,
    to: &DerivationReceipt,
) -> Result<(), DeltaError> {
    if from.query_ir_digest != to.query_ir_digest {
        return Err(DeltaError::IncompatibleQuery {
            from: from.query_ir_digest.clone(),
            to: to.query_ir_digest.clone(),
        });
    }
    if from.catalog_digest != to.catalog_digest {
        return Err(DeltaError::IncompatibleCatalog {
            from: from.catalog_digest.clone(),
            to: to.catalog_digest.clone(),
        });
    }
    if from.numeric_profile_id != to.numeric_profile_id
        || from.numeric_profile_digest != to.numeric_profile_digest
    {
        return Err(DeltaError::IncompatibleNumericProfile {
            from: format!(
                "{}:{}",
                from.numeric_profile_id, from.numeric_profile_digest
            ),
            to: format!("{}:{}", to.numeric_profile_id, to.numeric_profile_digest),
        });
    }
    if from.execution_profile != to.execution_profile {
        return Err(DeltaError::IncompatibleExecutionProfile {
            from: from.execution_profile.clone(),
            to: to.execution_profile.clone(),
        });
    }
    if from.authorized_scope != to.authorized_scope {
        return Err(DeltaError::IncompatibleScope {
            from: from.authorized_scope.clone(),
            to: to.authorized_scope.clone(),
        });
    }
    Ok(())
}

/// Computes a per-grain Silver delta report between two compatible derivations (`X01`, `X02`).
///
/// # Errors
///
/// Returns [`DeltaError`] if the contract fails, any row lacks a declared grain field,
/// a duplicate grain appears on either side, or canonical digesting fails.
pub fn explain_silver_delta(
    from: &DerivationReceipt,
    from_rows: &[Row],
    to: &DerivationReceipt,
    to_rows: &[Row],
    grain_fields: &[&str],
) -> Result<DeltaReport, DeltaError> {
    validate_delta_contract(from, to)?;

    let transitions = diff_silver_rows(from_rows, to_rows, grain_fields)?;

    let is_zero_delta = transitions.is_empty();
    let digest_transitions: Vec<_> = transitions
        .iter()
        .map(|t| {
            json!({
                "afterEvidence": t.after_evidence,
                "beforeEvidence": t.before_evidence,
                "grainKey": t.grain_key,
                "kind": t.kind.tag(),
            })
        })
        .collect();
    let payload = json!({
        "fromDerivationDigest": from.derivation_digest,
        "toDerivationDigest": to.derivation_digest,
        "transitions": digest_transitions,
        "version": EXPLAIN_DELTA_VERSION,
    });
    let delta_digest = domain_digest_hex(EXPLAIN_DELTA_DOMAIN, &payload)?;

    Ok(DeltaReport {
        version: EXPLAIN_DELTA_VERSION.to_owned(),
        delta_digest,
        from_cut_digest: from.cut_digest.clone(),
        to_cut_digest: to.cut_digest.clone(),
        from_derivation_digest: from.derivation_digest.clone(),
        to_derivation_digest: to.derivation_digest.clone(),
        is_zero_delta,
        transitions,
    })
}

/// Computes canonical per-grain Silver transitions between two resolved row slices
/// without requiring observed [`DerivationReceipt`] headers (shared with counterfactual
/// branch attribution, `RFC 13 §3`).
pub(crate) fn diff_silver_rows(
    from_rows: &[Row],
    to_rows: &[Row],
    grain_fields: &[&str],
) -> Result<Vec<GrainTransition>, DeltaError> {
    let before_map = index_by_grain("from", from_rows, grain_fields)?;
    let after_map = index_by_grain("to", to_rows, grain_fields)?;

    let all_keys: BTreeSet<&str> = before_map
        .keys()
        .chain(after_map.keys())
        .map(String::as_str)
        .collect();

    let mut transitions = Vec::new();
    for key in all_keys {
        match (before_map.get(key), after_map.get(key)) {
            (None, Some((after_row, after_ev))) => {
                transitions.push(GrainTransition {
                    grain_key: key.to_owned(),
                    kind: TransitionKind::AbsentToPresent,
                    before_fields: None,
                    after_fields: Some(after_row.fields.clone()),
                    before_evidence: Vec::new(),
                    after_evidence: after_ev.clone(),
                });
            }
            (Some((before_row, before_ev)), None) => {
                transitions.push(GrainTransition {
                    grain_key: key.to_owned(),
                    kind: TransitionKind::PresentToAbsent,
                    before_fields: Some(before_row.fields.clone()),
                    after_fields: None,
                    before_evidence: before_ev.clone(),
                    after_evidence: Vec::new(),
                });
            }
            (Some((before_row, before_ev)), Some((after_row, after_ev))) => {
                if before_row.fields != after_row.fields {
                    transitions.push(GrainTransition {
                        grain_key: key.to_owned(),
                        kind: TransitionKind::ChangedValue,
                        before_fields: Some(before_row.fields.clone()),
                        after_fields: Some(after_row.fields.clone()),
                        before_evidence: before_ev.clone(),
                        after_evidence: after_ev.clone(),
                    });
                } else if before_ev != after_ev {
                    transitions.push(GrainTransition {
                        grain_key: key.to_owned(),
                        kind: TransitionKind::ChangedEvidenceOnly,
                        before_fields: Some(before_row.fields.clone()),
                        after_fields: Some(after_row.fields.clone()),
                        before_evidence: before_ev.clone(),
                        after_evidence: after_ev.clone(),
                    });
                }
            }
            (None, None) => {}
        }
    }
    Ok(transitions)
}

pub(crate) fn index_by_grain<'a>(
    side: &'static str,
    rows: &'a [Row],
    grain_fields: &[&str],
) -> Result<BTreeMap<String, (&'a Row, Vec<String>)>, DeltaError> {
    let mut map = BTreeMap::new();
    for row in rows {
        let mut parts = Vec::with_capacity(grain_fields.len());
        for &col in grain_fields {
            let val = row
                .fields
                .get(col)
                .ok_or_else(|| DeltaError::MissingGrainField {
                    side,
                    field_id: col.to_owned(),
                })?;
            parts.push(format!("{col}={}", format_grain_value(val)));
        }
        let key = parts.join("|");
        let evidence: Vec<String> = row
            .evidence_refs
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if map.insert(key.clone(), (row, evidence)).is_some() {
            return Err(DeltaError::DuplicateGrain {
                side,
                grain_key: key,
            });
        }
    }
    Ok(map)
}

pub(crate) fn format_grain_value(val: &Value) -> String {
    match val {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        Value::ExactInt(i) => i.to_canonical_string(),
        Value::ExactRational(r) => format!("{}/{}", r.num_string(), r.den_string()),
        Value::Binary64Finite(f) => {
            if *f == 0.0 {
                "0".to_owned()
            } else {
                f.to_string()
            }
        }
    }
}
