//! Counterfactual result-row filtering and non-mutating policy branching (`RFC 09`, `B02`; `RFC 13`, `PR01`).
//!
//! This module implements the **Filter result rows** operation over supplied baseline
//! rows and a verified [`DerivationReceipt`]. It drops whole baseline rows whose
//! `evidence_refs` intersect `retract_evidence_refs` or match policy exclusion rules
//! without mutating the baseline cut manifest, receipt, or Bronze testimony, and emits
//! a canonical [`RehearsalReceipt`] (`ken.rehearsal-receipt/v1`).
//!
//! **Distinction from source-assertion retraction (`RFC 13`, `PR01`):**
//! Filtering supplied result rows removes any grouped row referencing a retracted item
//! without re-running Bronze-to-Silver winner selection. Hypothetical source-level
//! retractions (**Retract source assertion**) use `ken.assertion-overlay/v1` in
//! `ken-history` and require full historical resolution replay.
//!
//! Guarantees:
//! - Baseline receipt is verified before branching (fail-closed on mismatch).
//! - Counterfactual overlays are never presented as actual testimony
//!   ([`RehearsalReceipt::is_counterfactual`] is always `true`).
//! - `overlay_digest` is domain-separated under [`COUNTERFACTUAL_OVERLAY_DOMAIN`]
//!   and kept distinct from the baseline `cut_digest`.
//! - Non-semantic [`ExecutionMetadata`] is excluded from `rehearsal_digest`.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use crate::exec::{ExecError, Row, Value};
use crate::receipt::{
    DerivationReceipt, ExecutionMetadata, canonical_result_digest_hex, verify_derivation_receipt,
};

/// Wire version tag for canonical counterfactual rehearsal receipts.
pub const REHEARSAL_RECEIPT_VERSION: &str = "ken.rehearsal-receipt/v1";

/// Domain separator for counterfactual overlay digests.
pub const COUNTERFACTUAL_OVERLAY_DOMAIN: &str = "ken.counterfactual-overlay/v1";

/// Domain separator for canonical rehearsal receipt digests.
pub const REHEARSAL_RECEIPT_DOMAIN: &str = "ken.rehearsal-receipt/v1";

/// Explicit human-readable operation label for v1 result-row filtering (`RFC 13`, `PR01`).
///
/// Kept separate from the wire payload so `ken.rehearsal-receipt/v1` retains its exact
/// v1 wire format while callers and CLI help distinguish **Filter result rows** from
/// **Retract source assertion** (`ken.assertion-overlay/v1`).
pub const RESULT_FILTER_OPERATION_LABEL: &str = "Filter result rows";

/// Non-mutating counterfactual overlay applied on top of a pinned baseline cut.
///
/// Explicitly carries a `scenario_id` so counterfactual branches are never
/// confused with actual testimony (`RFC 09`, `B02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CounterfactualOverlay {
    /// Explicit scenario identifier for this counterfactual branch.
    pub scenario_id: String,
    /// Native evidence references retracted in this counterfactual branch.
    ///
    /// Any baseline row whose `evidence_refs` intersects this set is excluded
    /// from the rehearsed output without mutating the underlying testimony.
    #[serde(default)]
    pub retract_evidence_refs: BTreeSet<String>,
    /// Alternative policy key-value parameters declared for this branch.
    #[serde(default)]
    pub policy_overrides: BTreeMap<String, String>,
    /// Optional declarative policy rule excluding rows whose named field
    /// equals the given canonical string representation.
    #[serde(default)]
    pub exclude_field_equals: BTreeMap<String, String>,
    /// Optional human-readable rationale describing the counterfactual hypothesis.
    #[serde(default)]
    pub note: Option<String>,
}

impl CounterfactualOverlay {
    /// Creates an empty counterfactual overlay with the given scenario identifier.
    #[must_use]
    pub fn new(scenario_id: impl Into<String>) -> Self {
        Self {
            scenario_id: scenario_id.into(),
            retract_evidence_refs: BTreeSet::new(),
            policy_overrides: BTreeMap::new(),
            exclude_field_equals: BTreeMap::new(),
            note: None,
        }
    }

    /// Adds an evidence reference to retract in this counterfactual branch.
    #[must_use]
    pub fn with_retraction(mut self, evidence_ref: impl Into<String>) -> Self {
        self.retract_evidence_refs.insert(evidence_ref.into());
        self
    }

    /// Adds a policy override key-value pair to this counterfactual branch.
    #[must_use]
    pub fn with_policy_override(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.policy_overrides.insert(key.into(), value.into());
        self
    }

    /// Adds a declarative field-equality exclusion rule to this branch.
    #[must_use]
    pub fn with_exclude_field_equals(
        mut self,
        field: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.exclude_field_equals.insert(field.into(), value.into());
        self
    }

    /// Attaches an optional human-readable note to this counterfactual branch.
    #[must_use]
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// Returns the explicit operation label (`"Filter result rows"`, `RFC 13`, `PR01`).
    #[must_use]
    pub const fn operation_label(&self) -> &'static str {
        RESULT_FILTER_OPERATION_LABEL
    }
}

/// Canonical receipt emitted for a counterfactual rehearsal branch.
///
/// Records `overlay_digest` explicitly and separately from the baseline
/// `cut_digest` and `baseline_derivation_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RehearsalReceipt {
    /// Receipt wire version (`ken.rehearsal-receipt/v1`).
    pub version: String,
    /// Always `true`: marks this output as counterfactual, never actual testimony.
    pub is_counterfactual: bool,
    /// Explicit scenario identifier from the applied overlay.
    pub scenario_id: String,
    /// Canonical SHA-256 hex digest binding baseline cut, overlay, and rehearsed result.
    pub rehearsal_digest: String,
    /// Baseline pinned provider cut digest (preserved unchanged from baseline).
    pub cut_digest: String,
    /// Separate canonical SHA-256 hex digest of the counterfactual overlay.
    pub overlay_digest: String,
    /// Baseline derivation receipt digest before applying the overlay.
    pub baseline_derivation_digest: String,
    /// Baseline result digest before applying the overlay.
    pub baseline_result_digest: String,
    /// Result digest after applying the counterfactual overlay.
    pub rehearsed_result_digest: String,
    /// Row count of the baseline cut.
    pub baseline_row_count: usize,
    /// Row count retained in the counterfactual branch.
    pub rehearsed_row_count: usize,
    /// Number of rows excluded by retractions or policy rules.
    pub retracted_row_count: usize,
    /// Sorted, deduplicated retracted evidence references from the overlay.
    pub retracted_evidence_refs: Vec<String>,
    /// Alternative policy overrides declared by the overlay.
    pub policy_overrides: BTreeMap<String, String>,
    /// Declarative field-equality exclusions declared by the overlay.
    pub exclude_field_equals: BTreeMap<String, String>,
    /// Sorted, deduplicated native evidence references backing retained rows.
    pub lineage_refs: Vec<String>,
    /// Whether the rehearsed result digest differs from the baseline result digest.
    pub results_changed: bool,
    /// Optional human-readable rationale from the overlay.
    pub note: Option<String>,
    /// Non-semantic invocation metadata (excluded from `rehearsal_digest`).
    pub metadata: ExecutionMetadata,
}

impl RehearsalReceipt {
    /// Returns the explicit operation label (`"Filter result rows"`, `RFC 13`, `PR01`).
    #[must_use]
    pub const fn operation_label(&self) -> &'static str {
        RESULT_FILTER_OPERATION_LABEL
    }
}

/// Output of a counterfactual rehearsal run, pairing the receipt with retained rows.
#[derive(Debug, Clone, PartialEq)]
pub struct RehearsalOutcome {
    /// Canonical counterfactual rehearsal receipt.
    pub receipt: RehearsalReceipt,
    /// Non-mutated clones of the rows retained in the counterfactual branch.
    pub rehearsed_rows: Vec<Row>,
}

/// Computes the canonical SHA-256 hex digest of a [`CounterfactualOverlay`]
/// under [`COUNTERFACTUAL_OVERLAY_DOMAIN`].
///
/// # Errors
///
/// Returns [`ExecError::ReceiptMismatch`] if `scenario_id` is empty or
/// [`ExecError::Canon`] if JCS framing fails.
pub fn compute_overlay_digest(overlay: &CounterfactualOverlay) -> Result<String, ExecError> {
    if overlay.scenario_id.trim().is_empty() {
        return Err(ExecError::ReceiptMismatch {
            reason: "counterfactual overlay scenario_id must not be empty".to_owned(),
        });
    }
    let retracted: Vec<&str> = overlay
        .retract_evidence_refs
        .iter()
        .map(String::as_str)
        .collect();
    let payload = json!({
        "excludeFieldEquals": overlay.exclude_field_equals,
        "note": overlay.note,
        "policyOverrides": overlay.policy_overrides,
        "retractEvidenceRefs": retracted,
        "scenarioId": overlay.scenario_id,
    });
    Ok(domain_digest_hex(COUNTERFACTUAL_OVERLAY_DOMAIN, &payload)?)
}

/// Runs a non-mutating counterfactual rehearsal over a verified baseline cut.
///
/// Applies `overlay.retract_evidence_refs` and `overlay.exclude_field_equals`
/// without modifying `baseline_receipt` or `baseline_rows`.
///
/// # Errors
///
/// Returns [`ExecError`] if the baseline receipt fails verification,
/// `overlay.scenario_id` is empty, a value is nonfinite, or JCS framing fails.
pub fn rehearse_counterfactual(
    baseline_receipt: &DerivationReceipt,
    baseline_rows: &[Row],
    overlay: &CounterfactualOverlay,
    metadata: ExecutionMetadata,
) -> Result<RehearsalOutcome, ExecError> {
    rehearse_with_policy_filter(baseline_receipt, baseline_rows, overlay, |_| true, metadata)
}

/// Runs a non-mutating counterfactual rehearsal with an additional caller-supplied
/// policy predicate.
///
/// A row is retained only when it is not retracted by `overlay.retract_evidence_refs`,
/// not excluded by `overlay.exclude_field_equals`, and satisfies `policy_keep(row)`.
///
/// # Errors
///
/// Returns [`ExecError`] if the baseline receipt fails verification,
/// `overlay.scenario_id` is empty, a value is nonfinite, or JCS framing fails.
pub fn rehearse_with_policy_filter<F>(
    baseline_receipt: &DerivationReceipt,
    baseline_rows: &[Row],
    overlay: &CounterfactualOverlay,
    policy_keep: F,
    metadata: ExecutionMetadata,
) -> Result<RehearsalOutcome, ExecError>
where
    F: Fn(&Row) -> bool,
{
    verify_derivation_receipt(baseline_receipt, baseline_rows)?;
    let overlay_digest = compute_overlay_digest(overlay)?;

    let mut rehearsed_rows = Vec::with_capacity(baseline_rows.len());
    for row in baseline_rows {
        let retracted = row
            .evidence_refs
            .iter()
            .any(|ev| overlay.retract_evidence_refs.contains(ev));
        let excluded_by_rule = row_excluded_by_field_rules(row, &overlay.exclude_field_equals);
        if !retracted && !excluded_by_rule && policy_keep(row) {
            rehearsed_rows.push(row.clone());
        }
    }

    let rehearsed_result_digest = canonical_result_digest_hex(&rehearsed_rows)?;
    let lineage_refs: Vec<String> = rehearsed_rows
        .iter()
        .flat_map(|row| row.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let retracted_evidence_refs: Vec<String> =
        overlay.retract_evidence_refs.iter().cloned().collect();
    let baseline_row_count = baseline_rows.len();
    let rehearsed_row_count = rehearsed_rows.len();
    let retracted_row_count = baseline_row_count.saturating_sub(rehearsed_row_count);
    let results_changed = baseline_receipt.result_digest != rehearsed_result_digest;

    let rehearsal_digest = compute_rehearsal_digest(
        &overlay.scenario_id,
        &baseline_receipt.cut_digest,
        &overlay_digest,
        &baseline_receipt.derivation_digest,
        &baseline_receipt.result_digest,
        &rehearsed_result_digest,
        baseline_row_count,
        rehearsed_row_count,
        retracted_row_count,
        &retracted_evidence_refs,
        &overlay.policy_overrides,
        &overlay.exclude_field_equals,
        &lineage_refs,
        overlay.note.as_deref(),
    )?;

    let receipt = RehearsalReceipt {
        version: REHEARSAL_RECEIPT_VERSION.to_owned(),
        is_counterfactual: true,
        scenario_id: overlay.scenario_id.clone(),
        rehearsal_digest,
        cut_digest: baseline_receipt.cut_digest.clone(),
        overlay_digest,
        baseline_derivation_digest: baseline_receipt.derivation_digest.clone(),
        baseline_result_digest: baseline_receipt.result_digest.clone(),
        rehearsed_result_digest,
        baseline_row_count,
        rehearsed_row_count,
        retracted_row_count,
        retracted_evidence_refs,
        policy_overrides: overlay.policy_overrides.clone(),
        exclude_field_equals: overlay.exclude_field_equals.clone(),
        lineage_refs,
        results_changed,
        note: overlay.note.clone(),
        metadata,
    };

    Ok(RehearsalOutcome {
        receipt,
        rehearsed_rows,
    })
}

/// Verifies a [`RehearsalReceipt`] against `rehearsed_rows`, recomputing both
/// `overlay_digest` and `rehearsal_digest` independently of non-semantic metadata.
///
/// # Errors
///
/// Returns [`ExecError::ReceiptMismatch`] if the receipt version, counterfactual
/// flag, row counts, lineage, overlay digest, result digest, or rehearsal digest
/// do not match.
pub fn verify_rehearsal_receipt(
    receipt: &RehearsalReceipt,
    rehearsed_rows: &[Row],
) -> Result<(), ExecError> {
    if receipt.version != REHEARSAL_RECEIPT_VERSION {
        return Err(ExecError::ReceiptMismatch {
            reason: format!(
                "unsupported rehearsal receipt version {:?}; expected {:?}",
                receipt.version, REHEARSAL_RECEIPT_VERSION
            ),
        });
    }
    if !receipt.is_counterfactual {
        return Err(ExecError::ReceiptMismatch {
            reason: "rehearsal receipt must have is_counterfactual = true".to_owned(),
        });
    }
    if receipt.rehearsed_row_count != rehearsed_rows.len() {
        return Err(ExecError::ReceiptMismatch {
            reason: format!(
                "rehearsed row count mismatch: receipt has {}, actual has {}",
                receipt.rehearsed_row_count,
                rehearsed_rows.len()
            ),
        });
    }
    let expected_result_digest = canonical_result_digest_hex(rehearsed_rows)?;
    if receipt.rehearsed_result_digest != expected_result_digest {
        return Err(ExecError::ReceiptMismatch {
            reason: "rehearsed result digest does not match rows".to_owned(),
        });
    }
    let expected_lineage: Vec<String> = rehearsed_rows
        .iter()
        .flat_map(|row| row.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if receipt.lineage_refs != expected_lineage {
        return Err(ExecError::ReceiptMismatch {
            reason: "rehearsal lineage references do not match rows".to_owned(),
        });
    }
    let overlay = CounterfactualOverlay {
        scenario_id: receipt.scenario_id.clone(),
        retract_evidence_refs: receipt.retracted_evidence_refs.iter().cloned().collect(),
        policy_overrides: receipt.policy_overrides.clone(),
        exclude_field_equals: receipt.exclude_field_equals.clone(),
        note: receipt.note.clone(),
    };
    let expected_overlay_digest = compute_overlay_digest(&overlay)?;
    if receipt.overlay_digest != expected_overlay_digest {
        return Err(ExecError::ReceiptMismatch {
            reason: "overlay digest does not match overlay fields".to_owned(),
        });
    }
    let expected_rehearsal_digest = compute_rehearsal_digest(
        &receipt.scenario_id,
        &receipt.cut_digest,
        &receipt.overlay_digest,
        &receipt.baseline_derivation_digest,
        &receipt.baseline_result_digest,
        &receipt.rehearsed_result_digest,
        receipt.baseline_row_count,
        receipt.rehearsed_row_count,
        receipt.retracted_row_count,
        &receipt.retracted_evidence_refs,
        &receipt.policy_overrides,
        &receipt.exclude_field_equals,
        &receipt.lineage_refs,
        receipt.note.as_deref(),
    )?;
    if receipt.rehearsal_digest != expected_rehearsal_digest {
        return Err(ExecError::ReceiptMismatch {
            reason: "rehearsal digest does not match semantic inputs".to_owned(),
        });
    }
    let expected_changed = receipt.baseline_result_digest != receipt.rehearsed_result_digest;
    if receipt.results_changed != expected_changed {
        return Err(ExecError::ReceiptMismatch {
            reason: "results_changed flag does not match baseline vs rehearsed digests".to_owned(),
        });
    }
    Ok(())
}

fn row_excluded_by_field_rules(row: &Row, rules: &BTreeMap<String, String>) -> bool {
    rules.iter().any(|(field, expected)| {
        row.fields
            .get(field)
            .is_some_and(|val| format_value_for_match(val) == *expected)
    })
}

fn format_value_for_match(val: &Value) -> String {
    match val {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        Value::ExactInt(i) => i.to_canonical_string(),
        Value::ExactRational(r) => format!("{}/{}", r.num_string(), r.den_string()),
        Value::Binary64Finite(f) => {
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            normalized.to_string()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_rehearsal_digest(
    scenario_id: &str,
    cut_digest: &str,
    overlay_digest: &str,
    baseline_derivation_digest: &str,
    baseline_result_digest: &str,
    rehearsed_result_digest: &str,
    baseline_row_count: usize,
    rehearsed_row_count: usize,
    retracted_row_count: usize,
    retracted_evidence_refs: &[String],
    policy_overrides: &BTreeMap<String, String>,
    exclude_field_equals: &BTreeMap<String, String>,
    lineage_refs: &[String],
    note: Option<&str>,
) -> Result<String, ExecError> {
    let payload: JsonValue = json!({
        "baselineDerivationDigest": baseline_derivation_digest,
        "baselineResultDigest": baseline_result_digest,
        "baselineRowCount": baseline_row_count,
        "cutDigest": cut_digest,
        "excludeFieldEquals": exclude_field_equals,
        "isCounterfactual": true,
        "lineageRefs": lineage_refs,
        "note": note,
        "overlayDigest": overlay_digest,
        "policyOverrides": policy_overrides,
        "rehearsedResultDigest": rehearsed_result_digest,
        "rehearsedRowCount": rehearsed_row_count,
        "retractedEvidenceRefs": retracted_evidence_refs,
        "retractedRowCount": retracted_row_count,
        "scenarioId": scenario_id,
        "version": REHEARSAL_RECEIPT_VERSION,
    });
    Ok(domain_digest_hex(REHEARSAL_RECEIPT_DOMAIN, &payload)?)
}
