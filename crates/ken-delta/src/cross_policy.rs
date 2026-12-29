//! Opt-in cross-contract and cross-numeric-policy `EXPLAIN DELTA` attribution.
//!
//! By default, [`crate::validate_delta_contract`] and [`crate::explain_silver_delta`]
//! fail closed when two [`ken_exec::DerivationReceipt`] values differ in query IR,
//! catalog digest, numeric profile, execution profile, or authorized scope.
//!
//! When a caller explicitly opts in via [`CrossPolicyOptions`],
//! [`explain_cross_policy_delta`] produces a deterministic JCS-canonical
//! [`CrossPolicyDeltaReport`] that attributes differences across:
//!
//! - **Observation deltas** (cut digest changes, row additions/removals, evidence-only changes)
//! - **Definition changes** (query IR digest or catalog digest changes)
//! - **Numeric profile changes** (numeric profile ID or digest changes, e.g.
//!   `bunny.exact/v1` vs `ken.binary64.finite/v1`)
//! - **Execution profile changes** (execution semantic profile changes)
//! - **Scope changes** (authorized scope changes)
//!
//! # Safety invariant
//!
//! [`CrossPolicyOptions::default`] (equivalently [`CrossPolicyOptions::strict`])
//! rejects every contract/policy mismatch with the same [`DeltaError`] variants as
//! [`crate::validate_delta_contract`].

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
use ken_exec::{DerivationReceipt, Row, Value};
use serde_json::{Value as JsonValue, json};

use crate::diff::{DeltaError, TransitionKind, index_by_grain};

/// Version tag for opt-in cross-policy `EXPLAIN DELTA` reports.
pub const CROSS_POLICY_DELTA_VERSION: &str = "ken.cross-policy-delta/v1";

/// Domain separator for canonical cross-policy `EXPLAIN DELTA` digests.
pub const CROSS_POLICY_DELTA_DOMAIN: &str = "ken.cross-policy-delta/v1";

/// Explicit opt-in policy flags governing which contract differences are allowed
/// during [`explain_cross_policy_delta`].
///
/// The default is strict (all flags `false`), preserving fail-closed refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct CrossPolicyOptions {
    /// Permit comparing derivations with different `query_ir_digest` values.
    pub allow_query_ir_change: bool,
    /// Permit comparing derivations with different `catalog_digest` values.
    pub allow_catalog_change: bool,
    /// Permit comparing derivations with different numeric profile IDs or digests.
    pub allow_numeric_profile_change: bool,
    /// Permit comparing derivations with different `execution_profile` values.
    pub allow_execution_profile_change: bool,
    /// Permit comparing derivations with different `authorized_scope` values.
    pub allow_scope_change: bool,
}

impl CrossPolicyOptions {
    /// Returns strict options that reject every contract/policy mismatch.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            allow_query_ir_change: false,
            allow_catalog_change: false,
            allow_numeric_profile_change: false,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        }
    }

    /// Returns options that explicitly permit all cross-contract and cross-policy comparisons.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            allow_query_ir_change: true,
            allow_catalog_change: true,
            allow_numeric_profile_change: true,
            allow_execution_profile_change: true,
            allow_scope_change: true,
        }
    }

    /// Returns options permitting only catalog definition changes.
    #[must_use]
    pub const fn catalog_only() -> Self {
        Self {
            allow_catalog_change: true,
            ..Self::strict()
        }
    }

    /// Returns options permitting only numeric profile changes.
    #[must_use]
    pub const fn numeric_profile_only() -> Self {
        Self {
            allow_numeric_profile_change: true,
            ..Self::strict()
        }
    }

    /// Returns `true` when no cross-policy relaxations are enabled.
    #[must_use]
    pub const fn is_strict(&self) -> bool {
        !self.allow_query_ir_change
            && !self.allow_catalog_change
            && !self.allow_numeric_profile_change
            && !self.allow_execution_profile_change
            && !self.allow_scope_change
    }
}

/// High-level causal category explaining a difference between two derivations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttributionCategory {
    /// Underlying observed cut or evidence changed between `from` and `to`.
    ObservationDelta,
    /// Query IR or catalog metric/entity definition changed.
    DefinitionChange,
    /// Numeric profile ID or digest changed (e.g. exact vs `binary64`).
    NumericProfileChange,
    /// Execution semantic profile changed.
    ExecutionProfileChange,
    /// Authorized scope changed.
    ScopeChange,
}

impl AttributionCategory {
    /// Canonical lowercase snake-case tag for JSON/JCS serialization.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::ObservationDelta => "observation_delta",
            Self::DefinitionChange => "definition_change",
            Self::NumericProfileChange => "numeric_profile_change",
            Self::ExecutionProfileChange => "execution_profile_change",
            Self::ScopeChange => "scope_change",
        }
    }
}

/// Specific contract field that differed between two [`DerivationReceipt`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContractDimension {
    /// `query_ir_digest` differed.
    QueryIr,
    /// `catalog_digest` differed.
    Catalog,
    /// `numeric_profile_id` differed.
    NumericProfileId,
    /// `numeric_profile_digest` differed.
    NumericProfileDigest,
    /// `execution_profile` differed.
    ExecutionProfile,
    /// `authorized_scope` differed.
    AuthorizedScope,
}

impl ContractDimension {
    /// Canonical camelCase field name matching receipt JSON schema.
    #[must_use]
    pub const fn field_name(self) -> &'static str {
        match self {
            Self::QueryIr => "queryIrDigest",
            Self::Catalog => "catalogDigest",
            Self::NumericProfileId => "numericProfileId",
            Self::NumericProfileDigest => "numericProfileDigest",
            Self::ExecutionProfile => "executionProfile",
            Self::AuthorizedScope => "authorizedScope",
        }
    }

    /// High-level [`AttributionCategory`] associated with this dimension.
    #[must_use]
    pub const fn category(self) -> AttributionCategory {
        match self {
            Self::QueryIr | Self::Catalog => AttributionCategory::DefinitionChange,
            Self::NumericProfileId | Self::NumericProfileDigest => {
                AttributionCategory::NumericProfileChange
            }
            Self::ExecutionProfile => AttributionCategory::ExecutionProfileChange,
            Self::AuthorizedScope => AttributionCategory::ScopeChange,
        }
    }
}

/// Structured record of a single differing contract field between `from` and `to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDifference {
    /// Differing receipt contract dimension.
    pub dimension: ContractDimension,
    /// Attribution category for this difference.
    pub category: AttributionCategory,
    /// Serialized value on the `from` receipt.
    pub from: String,
    /// Serialized value on the `to` receipt.
    pub to: String,
}

/// Per-grain Silver transition annotated with cross-policy causal attributions.
#[derive(Debug, Clone, PartialEq)]
pub struct CrossPolicyTransition {
    /// Canonical grain key string.
    pub grain_key: String,
    /// Transition classification.
    pub kind: TransitionKind,
    /// Sorted list of field names whose values changed between `from` and `to`.
    pub changed_fields: Vec<String>,
    /// Sorted, deduplicated causal categories attributable to this transition.
    pub attributions: Vec<AttributionCategory>,
    /// Field values on the `from` cut (`None` for [`TransitionKind::AbsentToPresent`]).
    pub before_fields: Option<BTreeMap<String, Value>>,
    /// Field values on the `to` cut (`None` for [`TransitionKind::PresentToAbsent`]).
    pub after_fields: Option<BTreeMap<String, Value>>,
    /// Sorted, deduplicated winning/resolution evidence references on the `from` cut.
    pub before_evidence: Vec<String>,
    /// Sorted, deduplicated winning/resolution evidence references on the `to` cut.
    pub after_evidence: Vec<String>,
}

/// Deterministic cross-contract / cross-numeric-policy `EXPLAIN DELTA` report.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CrossPolicyDeltaReport {
    /// Algorithm/wire version (`ken.cross-policy-delta/v1`).
    pub version: String,
    /// Canonical SHA-256 hex digest binding both derivations, policy diffs, and transitions.
    pub delta_digest: String,
    /// Cut digest of the `from` derivation.
    pub from_cut_digest: String,
    /// Cut digest of the `to` derivation.
    pub to_cut_digest: String,
    /// Derivation digest of the `from` side.
    pub from_derivation_digest: String,
    /// Derivation digest of the `to` side.
    pub to_derivation_digest: String,
    /// True when both receipts satisfied the strict contract (no policy differences).
    pub is_contract_compatible: bool,
    /// True when zero policy differences, zero cut differences, and zero row transitions exist.
    pub is_zero_delta: bool,
    /// True when the cut digest changed or at least one observation-attributed transition exists.
    pub has_observation_delta: bool,
    /// True when query IR or catalog digest changed.
    pub has_definition_change: bool,
    /// True when numeric profile ID or digest changed.
    pub has_numeric_profile_change: bool,
    /// True when execution profile changed.
    pub has_execution_profile_change: bool,
    /// True when authorized scope changed.
    pub has_scope_change: bool,
    /// Sorted, deduplicated set of active attribution categories across the report.
    pub attributions: Vec<AttributionCategory>,
    /// Ordered list of differing contract/policy fields.
    pub policy_changes: Vec<ContractDifference>,
    /// Count of [`TransitionKind::AbsentToPresent`] transitions.
    pub absent_to_present_count: usize,
    /// Count of [`TransitionKind::PresentToAbsent`] transitions.
    pub present_to_absent_count: usize,
    /// Count of [`TransitionKind::ChangedValue`] transitions.
    pub changed_value_count: usize,
    /// Count of [`TransitionKind::ChangedEvidenceOnly`] transitions.
    pub changed_evidence_only_count: usize,
    /// Per-grain transitions sorted canonically by `grain_key`.
    pub transitions: Vec<CrossPolicyTransition>,
}

impl CrossPolicyDeltaReport {
    /// Encodes the report as a deterministic JSON value ready for RFC 8785 JCS serialization.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let policy_changes: Vec<JsonValue> = self
            .policy_changes
            .iter()
            .map(|c| {
                json!({
                    "dimension": c.dimension.field_name(),
                    "category": c.category.tag(),
                    "from": c.from,
                    "to": c.to,
                })
            })
            .collect();
        let transitions: Vec<JsonValue> = self
            .transitions
            .iter()
            .map(|t| {
                json!({
                    "grainKey": t.grain_key,
                    "kind": transition_kind_tag(t.kind),
                    "changedFields": t.changed_fields,
                    "attributions": t.attributions.iter().map(|a| a.tag()).collect::<Vec<_>>(),
                    "beforeEvidence": t.before_evidence,
                    "afterEvidence": t.after_evidence,
                })
            })
            .collect();
        json!({
            "version": self.version,
            "deltaDigest": self.delta_digest,
            "fromCutDigest": self.from_cut_digest,
            "toCutDigest": self.to_cut_digest,
            "fromDerivationDigest": self.from_derivation_digest,
            "toDerivationDigest": self.to_derivation_digest,
            "isContractCompatible": self.is_contract_compatible,
            "isZeroDelta": self.is_zero_delta,
            "hasObservationDelta": self.has_observation_delta,
            "hasDefinitionChange": self.has_definition_change,
            "hasNumericProfileChange": self.has_numeric_profile_change,
            "hasExecutionProfileChange": self.has_execution_profile_change,
            "hasScopeChange": self.has_scope_change,
            "attributions": self.attributions.iter().map(|a| a.tag()).collect::<Vec<_>>(),
            "policyChanges": policy_changes,
            "summary": {
                "transitionCount": self.transitions.len(),
                "absentToPresentCount": self.absent_to_present_count,
                "presentToAbsentCount": self.present_to_absent_count,
                "changedValueCount": self.changed_value_count,
                "changedEvidenceOnlyCount": self.changed_evidence_only_count,
            },
            "transitions": transitions,
        })
    }

    /// Serializes the report as canonical RFC 8785 JCS UTF-8 JSON.
    ///
    /// # Errors
    ///
    /// Returns [`DeltaError::Canon`] if JCS serialization fails.
    pub fn to_canonical_jcs(&self) -> Result<String, DeltaError> {
        let bytes = canonicalize_value_jcs(&self.to_json_value())?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Computes an opt-in cross-contract / cross-numeric-policy Silver delta report.
///
/// Any differing contract dimension that is not explicitly permitted by `options`
/// fails closed with the corresponding [`DeltaError`].
///
/// # Errors
///
/// Returns [`DeltaError`] if an unpermitted contract mismatch exists, any row lacks a
/// declared grain field, a duplicate grain appears on either side, or canonical
/// digesting fails.
#[allow(clippy::too_many_lines)]
pub fn explain_cross_policy_delta(
    from: &DerivationReceipt,
    from_rows: &[Row],
    to: &DerivationReceipt,
    to_rows: &[Row],
    grain_fields: &[&str],
    options: CrossPolicyOptions,
) -> Result<CrossPolicyDeltaReport, DeltaError> {
    let policy_changes = collect_policy_changes(from, to, options)?;

    let has_definition_change = policy_changes
        .iter()
        .any(|c| c.category == AttributionCategory::DefinitionChange);
    let has_numeric_profile_change = policy_changes
        .iter()
        .any(|c| c.category == AttributionCategory::NumericProfileChange);
    let has_execution_profile_change = policy_changes
        .iter()
        .any(|c| c.category == AttributionCategory::ExecutionProfileChange);
    let has_scope_change = policy_changes
        .iter()
        .any(|c| c.category == AttributionCategory::ScopeChange);

    let cut_changed = from.cut_digest != to.cut_digest;
    let is_contract_compatible = policy_changes.is_empty();

    let before_map = index_by_grain("from", from_rows, grain_fields)?;
    let after_map = index_by_grain("to", to_rows, grain_fields)?;

    let all_keys: BTreeSet<&str> = before_map
        .keys()
        .chain(after_map.keys())
        .map(String::as_str)
        .collect();

    let mut policy_categories = BTreeSet::new();
    if has_definition_change {
        policy_categories.insert(AttributionCategory::DefinitionChange);
    }
    if has_numeric_profile_change {
        policy_categories.insert(AttributionCategory::NumericProfileChange);
    }
    if has_execution_profile_change {
        policy_categories.insert(AttributionCategory::ExecutionProfileChange);
    }
    if has_scope_change {
        policy_categories.insert(AttributionCategory::ScopeChange);
    }

    let mut transitions = Vec::new();
    let mut absent_to_present_count = 0usize;
    let mut present_to_absent_count = 0usize;
    let mut changed_value_count = 0usize;
    let mut changed_evidence_only_count = 0usize;
    let mut saw_observation_transition = false;

    for key in all_keys {
        match (before_map.get(key), after_map.get(key)) {
            (None, Some((after_row, after_ev))) => {
                absent_to_present_count += 1;
                let changed_fields: Vec<String> = after_row.fields.keys().cloned().collect();
                let attributions = transition_attributions(
                    TransitionKind::AbsentToPresent,
                    cut_changed,
                    is_contract_compatible,
                    &policy_categories,
                );
                if attributions.contains(&AttributionCategory::ObservationDelta) {
                    saw_observation_transition = true;
                }
                transitions.push(CrossPolicyTransition {
                    grain_key: key.to_owned(),
                    kind: TransitionKind::AbsentToPresent,
                    changed_fields,
                    attributions,
                    before_fields: None,
                    after_fields: Some(after_row.fields.clone()),
                    before_evidence: Vec::new(),
                    after_evidence: after_ev.clone(),
                });
            }
            (Some((before_row, before_ev)), None) => {
                present_to_absent_count += 1;
                let changed_fields: Vec<String> = before_row.fields.keys().cloned().collect();
                let attributions = transition_attributions(
                    TransitionKind::PresentToAbsent,
                    cut_changed,
                    is_contract_compatible,
                    &policy_categories,
                );
                if attributions.contains(&AttributionCategory::ObservationDelta) {
                    saw_observation_transition = true;
                }
                transitions.push(CrossPolicyTransition {
                    grain_key: key.to_owned(),
                    kind: TransitionKind::PresentToAbsent,
                    changed_fields,
                    attributions,
                    before_fields: Some(before_row.fields.clone()),
                    after_fields: None,
                    before_evidence: before_ev.clone(),
                    after_evidence: Vec::new(),
                });
            }
            (Some((before_row, before_ev)), Some((after_row, after_ev))) => {
                if before_row.fields != after_row.fields {
                    changed_value_count += 1;
                    let changed_fields = diff_field_names(&before_row.fields, &after_row.fields);
                    let attributions = transition_attributions(
                        TransitionKind::ChangedValue,
                        cut_changed,
                        is_contract_compatible,
                        &policy_categories,
                    );
                    if attributions.contains(&AttributionCategory::ObservationDelta) {
                        saw_observation_transition = true;
                    }
                    transitions.push(CrossPolicyTransition {
                        grain_key: key.to_owned(),
                        kind: TransitionKind::ChangedValue,
                        changed_fields,
                        attributions,
                        before_fields: Some(before_row.fields.clone()),
                        after_fields: Some(after_row.fields.clone()),
                        before_evidence: before_ev.clone(),
                        after_evidence: after_ev.clone(),
                    });
                } else if before_ev != after_ev {
                    changed_evidence_only_count += 1;
                    saw_observation_transition = true;
                    transitions.push(CrossPolicyTransition {
                        grain_key: key.to_owned(),
                        kind: TransitionKind::ChangedEvidenceOnly,
                        changed_fields: Vec::new(),
                        attributions: vec![AttributionCategory::ObservationDelta],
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

    let has_observation_delta = cut_changed || saw_observation_transition;
    let is_zero_delta = is_contract_compatible && !cut_changed && transitions.is_empty();

    let mut active_categories = policy_categories;
    if has_observation_delta {
        active_categories.insert(AttributionCategory::ObservationDelta);
    }
    let attributions: Vec<AttributionCategory> = active_categories.into_iter().collect();

    let digest_policy_changes: Vec<JsonValue> = policy_changes
        .iter()
        .map(|c| {
            json!({
                "category": c.category.tag(),
                "dimension": c.dimension.field_name(),
                "from": c.from,
                "to": c.to,
            })
        })
        .collect();
    let digest_transitions: Vec<JsonValue> = transitions
        .iter()
        .map(|t| {
            json!({
                "afterEvidence": t.after_evidence,
                "attributions": t.attributions.iter().map(|a| a.tag()).collect::<Vec<_>>(),
                "beforeEvidence": t.before_evidence,
                "changedFields": t.changed_fields,
                "grainKey": t.grain_key,
                "kind": transition_kind_tag(t.kind),
            })
        })
        .collect();
    let payload = json!({
        "attributions": attributions.iter().map(|a| a.tag()).collect::<Vec<_>>(),
        "fromCutDigest": from.cut_digest,
        "fromDerivationDigest": from.derivation_digest,
        "policyChanges": digest_policy_changes,
        "toCutDigest": to.cut_digest,
        "toDerivationDigest": to.derivation_digest,
        "transitions": digest_transitions,
        "version": CROSS_POLICY_DELTA_VERSION,
    });
    let delta_digest = domain_digest_hex(CROSS_POLICY_DELTA_DOMAIN, &payload)?;

    Ok(CrossPolicyDeltaReport {
        version: CROSS_POLICY_DELTA_VERSION.to_owned(),
        delta_digest,
        from_cut_digest: from.cut_digest.clone(),
        to_cut_digest: to.cut_digest.clone(),
        from_derivation_digest: from.derivation_digest.clone(),
        to_derivation_digest: to.derivation_digest.clone(),
        is_contract_compatible,
        is_zero_delta,
        has_observation_delta,
        has_definition_change,
        has_numeric_profile_change,
        has_execution_profile_change,
        has_scope_change,
        attributions,
        policy_changes,
        absent_to_present_count,
        present_to_absent_count,
        changed_value_count,
        changed_evidence_only_count,
        transitions,
    })
}

fn collect_policy_changes(
    from: &DerivationReceipt,
    to: &DerivationReceipt,
    options: CrossPolicyOptions,
) -> Result<Vec<ContractDifference>, DeltaError> {
    let mut changes = Vec::new();

    if from.query_ir_digest != to.query_ir_digest {
        if !options.allow_query_ir_change {
            return Err(DeltaError::IncompatibleQuery {
                from: from.query_ir_digest.clone(),
                to: to.query_ir_digest.clone(),
            });
        }
        changes.push(ContractDifference {
            dimension: ContractDimension::QueryIr,
            category: AttributionCategory::DefinitionChange,
            from: from.query_ir_digest.clone(),
            to: to.query_ir_digest.clone(),
        });
    }

    if from.catalog_digest != to.catalog_digest {
        if !options.allow_catalog_change {
            return Err(DeltaError::IncompatibleCatalog {
                from: from.catalog_digest.clone(),
                to: to.catalog_digest.clone(),
            });
        }
        changes.push(ContractDifference {
            dimension: ContractDimension::Catalog,
            category: AttributionCategory::DefinitionChange,
            from: from.catalog_digest.clone(),
            to: to.catalog_digest.clone(),
        });
    }

    if from.numeric_profile_id != to.numeric_profile_id
        || from.numeric_profile_digest != to.numeric_profile_digest
    {
        if !options.allow_numeric_profile_change {
            return Err(DeltaError::IncompatibleNumericProfile {
                from: format!(
                    "{}:{}",
                    from.numeric_profile_id, from.numeric_profile_digest
                ),
                to: format!("{}:{}", to.numeric_profile_id, to.numeric_profile_digest),
            });
        }
        if from.numeric_profile_id != to.numeric_profile_id {
            changes.push(ContractDifference {
                dimension: ContractDimension::NumericProfileId,
                category: AttributionCategory::NumericProfileChange,
                from: from.numeric_profile_id.clone(),
                to: to.numeric_profile_id.clone(),
            });
        }
        if from.numeric_profile_digest != to.numeric_profile_digest {
            changes.push(ContractDifference {
                dimension: ContractDimension::NumericProfileDigest,
                category: AttributionCategory::NumericProfileChange,
                from: from.numeric_profile_digest.clone(),
                to: to.numeric_profile_digest.clone(),
            });
        }
    }

    if from.execution_profile != to.execution_profile {
        if !options.allow_execution_profile_change {
            return Err(DeltaError::IncompatibleExecutionProfile {
                from: from.execution_profile.clone(),
                to: to.execution_profile.clone(),
            });
        }
        changes.push(ContractDifference {
            dimension: ContractDimension::ExecutionProfile,
            category: AttributionCategory::ExecutionProfileChange,
            from: from.execution_profile.clone(),
            to: to.execution_profile.clone(),
        });
    }

    if from.authorized_scope != to.authorized_scope {
        if !options.allow_scope_change {
            return Err(DeltaError::IncompatibleScope {
                from: from.authorized_scope.clone(),
                to: to.authorized_scope.clone(),
            });
        }
        changes.push(ContractDifference {
            dimension: ContractDimension::AuthorizedScope,
            category: AttributionCategory::ScopeChange,
            from: from.authorized_scope.join(","),
            to: to.authorized_scope.join(","),
        });
    }

    Ok(changes)
}

fn diff_field_names(
    before: &BTreeMap<String, Value>,
    after: &BTreeMap<String, Value>,
) -> Vec<String> {
    let keys: BTreeSet<&str> = before
        .keys()
        .chain(after.keys())
        .map(String::as_str)
        .collect();
    let mut changed = Vec::new();
    for key in keys {
        if before.get(key) != after.get(key) {
            changed.push(key.to_owned());
        }
    }
    changed
}

fn transition_attributions(
    kind: TransitionKind,
    cut_changed: bool,
    is_contract_compatible: bool,
    policy_categories: &BTreeSet<AttributionCategory>,
) -> Vec<AttributionCategory> {
    if kind == TransitionKind::ChangedEvidenceOnly {
        return vec![AttributionCategory::ObservationDelta];
    }
    let mut cats = policy_categories.clone();
    if cut_changed || is_contract_compatible {
        cats.insert(AttributionCategory::ObservationDelta);
    }
    cats.into_iter().collect()
}

const fn transition_kind_tag(kind: TransitionKind) -> &'static str {
    match kind {
        TransitionKind::AbsentToPresent => "absent_to_present",
        TransitionKind::PresentToAbsent => "present_to_absent",
        TransitionKind::ChangedValue => "changed_value",
        TransitionKind::ChangedEvidenceOnly => "changed_evidence_only",
    }
}
