//! Footprint operation variants, selectors, source retraction targets, explanation versions,
//! source-history role inventories, and canonical footprint derivation (`F08`: `EF07`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::domain::{DomainBudget, DomainError, solve_query_demand};
use crate::evidence::subject::{validate_digest_hex, validate_identifier};
use crate::evidence::{
    CanonicalValue, CompletenessKind, DEFAULT_EVIDENCE_RULESET_VERSION, EVIDENCE_FOOTPRINT_DOMAIN,
    EVIDENCE_REQUIREMENT_DOMAIN, EvidenceError, EvidenceFootprint, EvidenceLimits,
    EvidenceRequirement, EvidenceSubject, ObservationKind, OperationKind, PlanAlternative,
    PlanStrategy, PopulationDomain, derive_requirement_id, footprint_digest_hex,
    validate_evidence_footprint,
};
use crate::footprint::{FootprintError, FootprintLimits, FootprintRequest};
use crate::ir::{Layer, QueryIr, SemanticType};
use crate::typecheck::RelationMeta;

/// Canonical digest domain for `WHY` selector bindings.
pub const WHY_SELECTOR_DOMAIN: &str = "ken.why-selector/v1";

/// Canonical digest domain for ordered `EXPLAIN DELTA` comparison specifications.
pub const DELTA_COMPARISON_SPEC_DOMAIN: &str = "ken.delta-comparison-spec/v1";

/// Canonical digest domain for counterfactual source rehearsal specifications.
pub const SOURCE_REHEARSAL_SPEC_DOMAIN: &str = "ken.source-rehearsal-spec/v1";

/// Canonical digest domain binding an operation discriminant, footprint, and spec metadata.
pub const OPERATION_BINDING_DOMAIN: &str = "ken.operation-binding/v1";

/// Canonical digest domain for verified Bronze source-history role inventories.
pub const SOURCE_HISTORY_INVENTORY_DOMAIN: &str = "ken.source-history-inventory/v1";

/// Default explanation version tag for `WHY` provenance explanations.
pub const DEFAULT_WHY_EXPLANATION_VERSION: &str = "ken.why/v1";

/// Default explanation version tag for `EXPLAIN DELTA` per-grain comparisons.
pub const DEFAULT_DELTA_EXPLANATION_VERSION: &str = "ken.explain-delta/v1";

/// Default version tag for counterfactual source rehearsal coverage bindings.
pub const DEFAULT_SOURCE_REHEARSAL_VERSION: &str = "ken.source-rehearsal/v1";

/// Maximum number of fact IDs allowed in a single [`WhySelector`].
pub const MAX_SELECTOR_FACT_IDS: usize = 1_024;

/// Maximum number of grain key predicates allowed in a single [`WhySelector`].
pub const MAX_SELECTOR_KEYS: usize = 64;

/// Maximum number of simultaneous retraction targets allowed in a [`SourceRehearsalSpec`].
pub const MAX_RETRACTION_TARGETS: usize = 1_024;

/// Maximum number of declared competing fact IDs allowed in a [`SourceRehearsalSpec`].
pub const MAX_COMPETING_FACTS: usize = 4_096;

/// Maximum number of role entries allowed in a [`SourceHistoryInventory`].
pub const MAX_SOURCE_ROLES_ENTRIES: usize = 16_384;

/// Ordered subject slot for two-subject `EXPLAIN DELTA` comparisons (`EF07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeltaSubjectSlot {
    /// Earlier / baseline subject (`subjects[0]`).
    Before,
    /// Later / comparison subject (`subjects[1]`).
    After,
}

/// Resolution testimony role required for complete `WHY` and source-replay proofs (`RFC 10 §3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceHistoryRole {
    /// Winning assertion(s) that produced active Silver value(s).
    Winning,
    /// All eligible competing assertions considered in resolution precedence order.
    Considered,
    /// Losing / excluded competing assertions.
    Excluded,
    /// Active retraction assertions and retraction edges.
    Retracted,
    /// Tombstone assertions suppressing active rows.
    Tombstoned,
}

impl SourceHistoryRole {
    /// All five resolution testimony roles in canonical deterministic order.
    pub const ALL: [Self; 5] = [
        Self::Winning,
        Self::Considered,
        Self::Excluded,
        Self::Retracted,
        Self::Tombstoned,
    ];

    /// Returns the canonical wire string for this role.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Winning => "winning",
            Self::Considered => "considered",
            Self::Excluded => "excluded",
            Self::Retracted => "retracted",
            Self::Tombstoned => "tombstoned",
        }
    }
}

/// Availability classification of one `(fact_id, role)` slot in a source-history inventory.
///
/// [`Self::Redacted`] is explicitly distinct from [`Self::Complete`] with empty assertions:
/// redacted evidence never silently becomes absent (`RFC 10` EF07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceRoleCoverageState {
    /// Complete verified testimony is present for this role (empty only when proven closed-empty).
    Complete,
    /// Testimony for this role was omitted from the available history artifact.
    Missing,
    /// Testimony for this role is withheld by disclosure policy (never treated as absent).
    Redacted,
}

impl SourceRoleCoverageState {
    const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Missing => "missing",
            Self::Redacted => "redacted",
        }
    }
}

/// Native Parley-vous Bronze assertion identity `(run, seq)` encoded canonically.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeAssertionRef {
    /// Native Parley-vous run identifier.
    pub run: String,
    /// Native unsigned 64-bit sequence number within `run`.
    pub seq: u64,
}

impl Ord for NativeAssertionRef {
    fn cmp(&self, other: &Self) -> Ordering {
        self.run
            .as_bytes()
            .cmp(other.run.as_bytes())
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for NativeAssertionRef {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// One `(fact_id, role)` coverage record inside a [`SourceHistoryInventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceRoleEntry {
    /// Logical fact identifier covered by this role entry.
    pub fact_id: String,
    /// Resolution testimony role (`winning`, `considered`, `excluded`, `retracted`, `tombstoned`).
    pub role: SourceHistoryRole,
    /// Availability state (`complete`, `missing`, or `redacted`).
    pub state: SourceRoleCoverageState,
    /// Native assertion IDs present in this role (canonically sorted by `(run, seq)`).
    pub assertion_ids: Vec<NativeAssertionRef>,
}

/// Verified Bronze resolution-role inventory bound to one relation and native cut (`EF07`).
///
/// Permuting `entries` or `assertion_ids` preserves the exact canonical digest and
/// admission decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceHistoryInventory {
    /// Catalog relation name covered by this Bronze inventory.
    pub relation: String,
    /// Lowercase 64-hex SHA-256 native provider cut digest.
    pub cut_digest: String,
    /// Unordered or canonically ordered per-`(fact_id, role)` testimony records.
    pub entries: Vec<SourceRoleEntry>,
}

impl SourceHistoryInventory {
    /// Validates and canonicalizes this inventory (sorting entries and assertion IDs and
    /// rejecting duplicate `(fact_id, role)` pairs or bound overruns).
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] on invalid identifiers, duplicate role entries, or limit overruns.
    pub fn canonicalize(&self) -> Result<Self, OperationError> {
        validate_identifier(
            &self.relation,
            "sourceHistory.relation",
            &EvidenceLimits::DEFAULT,
        )?;
        validate_digest_hex(&self.cut_digest, "sourceHistory.cutDigest")?;
        if self.entries.len() > MAX_SOURCE_ROLES_ENTRIES {
            return Err(OperationError::LimitExceeded {
                limit: "maxSourceRolesEntries",
                observed: self.entries.len(),
                max: MAX_SOURCE_ROLES_ENTRIES,
            });
        }

        let mut seen_pairs = BTreeSet::new();
        let mut normalized = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            validate_identifier(
                &entry.fact_id,
                "sourceHistory.entry.factId",
                &EvidenceLimits::DEFAULT,
            )?;
            let pair_key = (entry.fact_id.clone(), entry.role);
            if !seen_pairs.insert(pair_key) {
                return Err(OperationError::DuplicateEntry {
                    kind: "sourceRoleEntry",
                    id: format!("{}:{}", entry.fact_id, entry.role.as_wire_str()),
                });
            }
            let mut ids = BTreeSet::new();
            for aid in &entry.assertion_ids {
                validate_identifier(
                    &aid.run,
                    "sourceHistory.entry.assertionId.run",
                    &EvidenceLimits::DEFAULT,
                )?;
                ids.insert(aid.clone());
            }
            normalized.push(SourceRoleEntry {
                fact_id: entry.fact_id.clone(),
                role: entry.role,
                state: entry.state,
                assertion_ids: ids.into_iter().collect(),
            });
        }

        normalized.sort_by(|a, b| {
            a.fact_id
                .as_bytes()
                .cmp(b.fact_id.as_bytes())
                .then_with(|| {
                    a.role
                        .as_wire_str()
                        .as_bytes()
                        .cmp(b.role.as_wire_str().as_bytes())
                })
        });

        Ok(Self {
            relation: self.relation.clone(),
            cut_digest: self.cut_digest.clone(),
            entries: normalized,
        })
    }

    /// Computes the canonical SHA-256 hex digest of this inventory under
    /// [`SOURCE_HISTORY_INVENTORY_DOMAIN`], invariant to entry or assertion-ID permutations.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] if validation or canonical JCS framing fails.
    pub fn canonical_digest_hex(&self) -> Result<String, OperationError> {
        let canonical = self.canonicalize()?;
        let entries: Vec<Value> = canonical
            .entries
            .iter()
            .map(|e| {
                let ids: Vec<Value> = e
                    .assertion_ids
                    .iter()
                    .map(|a| json!({ "run": a.run, "seq": a.seq.to_string() }))
                    .collect();
                json!({
                    "assertionIds": ids,
                    "factId": e.fact_id,
                    "role": e.role.as_wire_str(),
                    "state": e.state.as_wire_str(),
                })
            })
            .collect();
        let payload = json!({
            "cutDigest": canonical.cut_digest,
            "entries": entries,
            "format": SOURCE_HISTORY_INVENTORY_DOMAIN,
            "relation": canonical.relation,
        });
        Ok(domain_digest_hex(
            SOURCE_HISTORY_INVENTORY_DOMAIN,
            &payload,
        )?)
    }

    /// Looks up the availability state of `(fact_id, role)` in this inventory.
    #[must_use]
    pub fn role_entry(&self, fact_id: &str, role: SourceHistoryRole) -> Option<&SourceRoleEntry> {
        self.entries
            .iter()
            .find(|e| e.fact_id == fact_id && e.role == role)
    }

    /// Returns `true` iff `(fact_id, run, seq)` appears in at least one non-retracted
    /// `Complete` testimony role for `fact_id` (`Winning`, `Considered`, `Excluded`, or `Tombstoned`).
    #[must_use]
    pub fn contains_complete_assertion(&self, fact_id: &str, run: &str, seq: u64) -> bool {
        self.entries.iter().any(|e| {
            e.fact_id == fact_id
                && e.role != SourceHistoryRole::Retracted
                && e.state == SourceRoleCoverageState::Complete
                && e.assertion_ids.iter().any(|a| a.run == run && a.seq == seq)
        })
    }
}

/// Bound target selector and explanation version for a `WHY` operation (`RFC 10 §3`, `EF07`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WhySelector {
    /// Target catalog relation name.
    pub relation: String,
    /// Target fact identifiers (canonicalized UTF-8 sorted, unique).
    pub fact_ids: Vec<String>,
    /// Exact grain selector key-value predicates (sorted by UTF-8 field ID).
    pub grain_keys: BTreeMap<String, CanonicalValue>,
    /// Explanation contract version (e.g. `"ken.why/v1"`).
    pub explanation_version: String,
}

impl WhySelector {
    /// Validates and canonicalizes this selector.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] if identifiers are empty, both `fact_ids` and `grain_keys`
    /// are empty, duplicate `fact_ids` appear, or limits are exceeded.
    pub fn canonicalize(&self) -> Result<Self, OperationError> {
        validate_identifier(
            &self.relation,
            "whySelector.relation",
            &EvidenceLimits::DEFAULT,
        )?;
        validate_identifier(
            &self.explanation_version,
            "whySelector.explanationVersion",
            &EvidenceLimits::DEFAULT,
        )?;
        if self.fact_ids.is_empty() && self.grain_keys.is_empty() {
            return Err(OperationError::InvalidSpec {
                detail: "WHY selector must specify at least one factId or grainKey".to_owned(),
            });
        }
        if self.fact_ids.len() > MAX_SELECTOR_FACT_IDS {
            return Err(OperationError::LimitExceeded {
                limit: "maxSelectorFactIds",
                observed: self.fact_ids.len(),
                max: MAX_SELECTOR_FACT_IDS,
            });
        }
        if self.grain_keys.len() > MAX_SELECTOR_KEYS {
            return Err(OperationError::LimitExceeded {
                limit: "maxSelectorKeys",
                observed: self.grain_keys.len(),
                max: MAX_SELECTOR_KEYS,
            });
        }

        let mut seen = BTreeSet::new();
        let mut fact_ids = Vec::with_capacity(self.fact_ids.len());
        for fid in &self.fact_ids {
            validate_identifier(fid, "whySelector.factId", &EvidenceLimits::DEFAULT)?;
            if !seen.insert(fid.as_str()) {
                return Err(OperationError::DuplicateEntry {
                    kind: "factId",
                    id: fid.clone(),
                });
            }
            fact_ids.push(fid.clone());
        }
        fact_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

        for k in self.grain_keys.keys() {
            validate_identifier(k, "whySelector.grainKey", &EvidenceLimits::DEFAULT)?;
        }

        Ok(Self {
            relation: self.relation.clone(),
            fact_ids,
            grain_keys: self.grain_keys.clone(),
            explanation_version: self.explanation_version.clone(),
        })
    }

    /// Computes the canonical SHA-256 hex digest of this selector under [`WHY_SELECTOR_DOMAIN`].
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] on validation or canonical JCS framing failure.
    pub fn canonical_digest_hex(&self) -> Result<String, OperationError> {
        let canonical = self.canonicalize()?;
        let mut keys_obj = Map::new();
        for (k, v) in &canonical.grain_keys {
            keys_obj.insert(
                k.clone(),
                serde_json::to_value(v).map_err(|e| OperationError::InvalidSpec {
                    detail: e.to_string(),
                })?,
            );
        }
        let payload = json!({
            "explanationVersion": canonical.explanation_version,
            "factIds": canonical.fact_ids,
            "format": WHY_SELECTOR_DOMAIN,
            "grainKeys": Value::Object(keys_obj),
            "relation": canonical.relation,
        });
        Ok(domain_digest_hex(WHY_SELECTOR_DOMAIN, &payload)?)
    }
}

/// One Bronze assertion targeted for hypothetical retraction inside a [`SourceRehearsalSpec`].
///
/// Ordered canonically by UTF-8 `fact_id`, UTF-8 `run`, and numeric `seq` (`RFC 13 §2`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceRetractionTarget {
    /// Logical fact identifier targeted by this retraction.
    pub fact_id: String,
    /// Native Parley-vous run identifier of the targeted assertion.
    pub run: String,
    /// Native Parley-vous unsigned 64-bit sequence number.
    pub seq: u64,
}

impl Ord for SourceRetractionTarget {
    fn cmp(&self, other: &Self) -> Ordering {
        self.fact_id
            .as_bytes()
            .cmp(other.fact_id.as_bytes())
            .then_with(|| self.run.as_bytes().cmp(other.run.as_bytes()))
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for SourceRetractionTarget {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Ordered two-subject comparison specification for `EXPLAIN DELTA` (`EF07`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeltaComparisonSpec {
    /// Ordered earlier / baseline subject (`subjects[0]`).
    pub before_subject: EvidenceSubject,
    /// Ordered later / target subject (`subjects[1]`).
    pub after_subject: EvidenceSubject,
    /// Explanation version identifier (e.g. `"ken.explain-delta/v1"`).
    pub explanation_version: String,
    /// Ordered grain dimensions compared per grain (non-empty, unique).
    pub grain_fields: Vec<String>,
    /// Optional targeted selector restricting the delta explanation scope.
    pub selector: Option<WhySelector>,
    /// Whether lineage evidence is required on both sides (default `true` for per-grain attribution).
    pub require_lineage: bool,
}

impl DeltaComparisonSpec {
    /// Validates ordered subjects, contract compatibility, explanation version, grain fields,
    /// and optional selector.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] on invalid fields or incompatible delta contracts.
    pub fn validate(&self) -> Result<(), OperationError> {
        validate_identifier(
            &self.explanation_version,
            "deltaSpec.explanationVersion",
            &EvidenceLimits::DEFAULT,
        )?;
        if self.grain_fields.is_empty() {
            return Err(OperationError::InvalidSpec {
                detail: "delta comparison spec must declare at least one grain field".to_owned(),
            });
        }
        let mut seen_grain = BTreeSet::new();
        for g in &self.grain_fields {
            validate_identifier(g, "deltaSpec.grainField", &EvidenceLimits::DEFAULT)?;
            if !seen_grain.insert(g.as_str()) {
                return Err(OperationError::DuplicateEntry {
                    kind: "grainField",
                    id: g.clone(),
                });
            }
        }
        if let Some(sel) = &self.selector {
            let _ = sel.canonicalize()?;
        }
        check_delta_subject_compatibility(&self.before_subject, &self.after_subject)?;
        Ok(())
    }

    /// Computes the canonical SHA-256 hex digest binding ordered `[before, after]`,
    /// `explanation_version`, `grain_fields`, `selector`, and `require_lineage`.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] if validation or canonical JCS framing fails.
    pub fn canonical_digest_hex(&self) -> Result<String, OperationError> {
        self.validate()?;
        let selector_digest = match &self.selector {
            Some(sel) => Some(sel.canonical_digest_hex()?),
            None => None,
        };
        let payload = json!({
            "afterSubject": self.after_subject,
            "beforeSubject": self.before_subject,
            "explanationVersion": self.explanation_version,
            "format": DELTA_COMPARISON_SPEC_DOMAIN,
            "grainFields": self.grain_fields,
            "requireLineage": self.require_lineage,
            "selectorDigest": selector_digest,
        });
        Ok(domain_digest_hex(DELTA_COMPARISON_SPEC_DOMAIN, &payload)?)
    }
}

/// Counterfactual source-retraction rehearsal specification binding scenario, targets,
/// and competing facts (`RFC 10 §3`, `RFC 13 §2`, `EF07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceRehearsalSpec {
    /// Immutable observed baseline subject from which the branch forks.
    pub baseline_subject: EvidenceSubject,
    /// Non-empty counterfactual scenario identifier.
    pub scenario_id: String,
    /// Lowercase 64-hex SHA-256 digest of the bound `ken.assertion-overlay/v1` scenario.
    pub scenario_digest: String,
    /// Source-rehearsal coverage/explanation contract version.
    pub explanation_version: String,
    /// Non-empty simultaneous source retraction targets (sorted canonically, no duplicate `(run, seq)`).
    pub targets: Vec<SourceRetractionTarget>,
    /// Competing facts that can affect group membership, tie-breaking, or ranking (sorted unique).
    pub competing_fact_ids: Vec<String>,
}

impl SourceRehearsalSpec {
    /// Validates and canonicalizes targets and competing facts.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] on empty targets, duplicate native assertion IDs,
    /// invalid digests/identifiers, or limit overruns.
    pub fn canonicalize(&self) -> Result<Self, OperationError> {
        validate_identifier(
            &self.scenario_id,
            "sourceRehearsal.scenarioId",
            &EvidenceLimits::DEFAULT,
        )?;
        validate_digest_hex(&self.scenario_digest, "sourceRehearsal.scenarioDigest")?;
        validate_identifier(
            &self.explanation_version,
            "sourceRehearsal.explanationVersion",
            &EvidenceLimits::DEFAULT,
        )?;
        if self.targets.is_empty() {
            return Err(OperationError::InvalidSpec {
                detail: "source rehearsal must specify at least one retraction target".to_owned(),
            });
        }
        if self.targets.len() > MAX_RETRACTION_TARGETS {
            return Err(OperationError::LimitExceeded {
                limit: "maxRetractionTargets",
                observed: self.targets.len(),
                max: MAX_RETRACTION_TARGETS,
            });
        }
        if self.competing_fact_ids.len() > MAX_COMPETING_FACTS {
            return Err(OperationError::LimitExceeded {
                limit: "maxCompetingFacts",
                observed: self.competing_fact_ids.len(),
                max: MAX_COMPETING_FACTS,
            });
        }

        let mut seen_native = BTreeSet::new();
        let mut targets = Vec::with_capacity(self.targets.len());
        for t in &self.targets {
            validate_identifier(
                &t.fact_id,
                "sourceRehearsal.target.factId",
                &EvidenceLimits::DEFAULT,
            )?;
            validate_identifier(
                &t.run,
                "sourceRehearsal.target.run",
                &EvidenceLimits::DEFAULT,
            )?;
            if !seen_native.insert((t.run.clone(), t.seq)) {
                return Err(OperationError::DuplicateEntry {
                    kind: "retractionTarget",
                    id: format!("{}:{}", t.run, t.seq),
                });
            }
            targets.push(t.clone());
        }
        targets.sort();

        let mut competing_set = BTreeSet::new();
        for fid in &self.competing_fact_ids {
            validate_identifier(
                fid,
                "sourceRehearsal.competingFactId",
                &EvidenceLimits::DEFAULT,
            )?;
            competing_set.insert(fid.clone());
        }

        Ok(Self {
            baseline_subject: self.baseline_subject.clone(),
            scenario_id: self.scenario_id.clone(),
            scenario_digest: self.scenario_digest.clone(),
            explanation_version: self.explanation_version.clone(),
            targets,
            competing_fact_ids: competing_set.into_iter().collect(),
        })
    }

    /// Returns the canonical sorted union of all fact IDs whose complete resolution history
    /// is required for this source rehearsal (retraction target facts plus competing facts).
    #[must_use]
    pub fn all_required_fact_ids(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for t in &self.targets {
            set.insert(t.fact_id.clone());
        }
        for fid in &self.competing_fact_ids {
            set.insert(fid.clone());
        }
        set.into_iter().collect()
    }

    /// Computes the canonical SHA-256 hex digest of this rehearsal specification under
    /// [`SOURCE_REHEARSAL_SPEC_DOMAIN`].
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] if validation or canonical JCS framing fails.
    pub fn canonical_digest_hex(&self) -> Result<String, OperationError> {
        let canonical = self.canonicalize()?;
        let targets: Vec<Value> = canonical
            .targets
            .iter()
            .map(|t| {
                json!({
                    "factId": t.fact_id,
                    "run": t.run,
                    "seq": t.seq.to_string(),
                })
            })
            .collect();
        let payload = json!({
            "baselineSubject": canonical.baseline_subject,
            "competingFactIds": canonical.competing_fact_ids,
            "explanationVersion": canonical.explanation_version,
            "format": SOURCE_REHEARSAL_SPEC_DOMAIN,
            "scenarioDigest": canonical.scenario_digest,
            "scenarioId": canonical.scenario_id,
            "targets": targets,
        });
        Ok(domain_digest_hex(SOURCE_REHEARSAL_SPEC_DOMAIN, &payload)?)
    }
}

/// Typed operation footprint variants separating value, lineage/`WHY`, per-grain delta,
/// and counterfactual branch rehearsal requirements (`F08`: `EF07`).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum OperationFootprintVariant {
    /// Ordinary logical query (value-only or value + order/multiplicity/lineage; never resolution history).
    ValueQuery {
        /// Single observed semantic subject.
        subject: EvidenceSubject,
        /// Non-empty set of requested query observations (must exclude `ResolutionHistory` / `PerGrainExplanation`).
        requested_observations: Vec<ObservationKind>,
    },
    /// Provenance & resolution explanation (`WHY`) binding a selector and explanation version.
    Why {
        /// Single observed semantic subject.
        subject: EvidenceSubject,
        /// Bound selector naming target facts / grain keys and explanation version.
        selector: WhySelector,
        /// Whether resolved output values are also requested alongside lineage & resolution history.
        include_values: bool,
    },
    /// Per-grain comparison (`EXPLAIN DELTA`) across ordered `[before, after]` subjects.
    ExplainDelta {
        /// Ordered two-subject comparison specification.
        spec: Box<DeltaComparisonSpec>,
    },
    /// Counterfactual source assertion retraction (`SourceRehearsal`) binding scenario, targets,
    /// and competing facts.
    SourceRehearsal {
        /// Source rehearsal specification.
        spec: SourceRehearsalSpec,
    },
}

impl OperationFootprintVariant {
    /// Returns the RFC 10 [`OperationKind`] discriminant for this variant.
    #[must_use]
    pub const fn operation_kind(&self) -> OperationKind {
        match self {
            Self::ValueQuery { .. } => OperationKind::Query,
            Self::Why { .. } => OperationKind::Why,
            Self::ExplainDelta { .. } => OperationKind::ExplainDelta,
            Self::SourceRehearsal { .. } => OperationKind::SourceRehearsal,
        }
    }

    /// Returns the explanation version bound by this variant, if applicable.
    #[must_use]
    pub fn explanation_version(&self) -> Option<&str> {
        match self {
            Self::ValueQuery { .. } => None,
            Self::Why { selector, .. } => Some(selector.explanation_version.as_str()),
            Self::ExplainDelta { spec } => Some(spec.explanation_version.as_str()),
            Self::SourceRehearsal { spec } => Some(spec.explanation_version.as_str()),
        }
    }

    /// Returns the ordered subjects bound by this variant (`[subject]` or `[before, after]`).
    #[must_use]
    pub fn ordered_subjects(&self) -> Vec<&EvidenceSubject> {
        match self {
            Self::ValueQuery { subject, .. } | Self::Why { subject, .. } => vec![subject],
            Self::ExplainDelta { spec } => vec![&spec.before_subject, &spec.after_subject],
            Self::SourceRehearsal { spec } => vec![&spec.baseline_subject],
        }
    }
}

/// Complete static footprint analysis emitted by [`derive_operation_footprint`].
#[derive(Debug, Clone, PartialEq)]
pub struct OperationFootprintAnalysis {
    /// Analytical operation discriminant.
    pub operation: OperationKind,
    /// Canonical `ken.evidence-footprint/v1` record for this exact operation.
    pub footprint: EvidenceFootprint,
    /// Lowercase 64-hex SHA-256 digest of `footprint`.
    pub footprint_digest: String,
    /// Canonical SHA-256 binding digest pinning operation, footprint, selector, explanation version,
    /// scenario digest, and ordered subjects.
    pub operation_binding_digest: String,
    /// Canonical `ken.why-selector/v1` digest when a selector is bound.
    pub selector_digest: Option<String>,
    /// Explanation version bound by `WHY`, `EXPLAIN DELTA`, or `SourceRehearsal`.
    pub explanation_version: Option<String>,
    /// Bound scenario digest when `operation == OperationKind::SourceRehearsal`.
    pub scenario_digest: Option<String>,
    /// Source-history roles required by this operation (all 5 for `WHY` and `SourceRehearsal`; empty otherwise).
    pub required_source_roles: Vec<SourceHistoryRole>,
    /// Sorted unique fact IDs whose complete source history is required (`WHY` / `SourceRehearsal`).
    pub required_fact_ids: Vec<String>,
    /// Single-subject sub-footprint for `DeltaSubjectSlot::Before` (`ExplainDelta` only).
    pub before_footprint: Option<EvidenceFootprint>,
    /// Single-subject sub-footprint for `DeltaSubjectSlot::After` (`ExplainDelta` only).
    pub after_footprint: Option<EvidenceFootprint>,
}

/// Typed errors returned during operation footprint validation or derivation (`F08`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OperationError {
    /// Underlying F02 static footprint derivation failed.
    #[error("footprint derivation failed: {0}")]
    Footprint(#[from] FootprintError),
    /// Underlying F03 demand normalization failed.
    #[error("domain normalization failed: {0}")]
    Domain(#[from] DomainError),
    /// Underlying RFC 10 evidence record validation failed.
    #[error("evidence validation failed: {0}")]
    Evidence(#[from] EvidenceError),
    /// Canonical JCS framing failed.
    #[error("canonical encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Operation specification failed semantic validation.
    #[error("invalid operation specification: {detail}")]
    InvalidSpec {
        /// Actionable diagnostic detail.
        detail: String,
    },
    /// Duplicate entry encountered inside a canonical set.
    #[error("duplicate {kind} {id:?}")]
    DuplicateEntry {
        /// Kind of duplicated item.
        kind: &'static str,
        /// Duplicated identifier.
        id: String,
    },
    /// Configured operation bound was exceeded.
    #[error("operation limit {limit} exceeded: observed {observed}, max {max}")]
    LimitExceeded {
        /// Limit name.
        limit: &'static str,
        /// Observed count.
        observed: usize,
        /// Maximum allowed count.
        max: usize,
    },
    /// Two ordered subjects in an `EXPLAIN DELTA` specification had incompatible contracts.
    #[error("incompatible delta contract on {field}: {detail}")]
    IncompatibleDeltaContract {
        /// Exact contract field that disagreed.
        field: &'static str,
        /// Diagnostic detail.
        detail: String,
    },
}

/// Verifies that two ordered subjects satisfy the `EXPLAIN DELTA` v1 contract compatibility
/// rules (identical provider, namespace, resolver, catalog pair, numeric/execution profiles,
/// and scope; native cut digest may differ).
///
/// # Errors
///
/// Returns [`OperationError::IncompatibleDeltaContract`] naming the first mismatched field.
pub fn check_delta_subject_compatibility(
    before: &EvidenceSubject,
    after: &EvidenceSubject,
) -> Result<(), OperationError> {
    let checks: [(&'static str, bool, String); 9] = [
        (
            "providerKind",
            before.provider_kind == after.provider_kind,
            format!(
                "before={:?}, after={:?}",
                before.provider_kind, after.provider_kind
            ),
        ),
        (
            "namespace",
            before.namespace == after.namespace,
            format!("before={:?}, after={:?}", before.namespace, after.namespace),
        ),
        (
            "resolverVersion",
            before.resolver_version == after.resolver_version,
            format!(
                "before={:?}, after={:?}",
                before.resolver_version, after.resolver_version
            ),
        ),
        (
            "catalogDigest",
            before.catalog_digest == after.catalog_digest,
            format!(
                "before={:?}, after={:?}",
                before.catalog_digest, after.catalog_digest
            ),
        ),
        (
            "evidenceCatalogDigest",
            before.evidence_catalog_digest == after.evidence_catalog_digest,
            format!(
                "before={:?}, after={:?}",
                before.evidence_catalog_digest, after.evidence_catalog_digest
            ),
        ),
        (
            "numericProfileId",
            before.numeric_profile_id == after.numeric_profile_id,
            format!(
                "before={:?}, after={:?}",
                before.numeric_profile_id, after.numeric_profile_id
            ),
        ),
        (
            "numericProfileDigest",
            before.numeric_profile_digest == after.numeric_profile_digest,
            format!(
                "before={:?}, after={:?}",
                before.numeric_profile_digest, after.numeric_profile_digest
            ),
        ),
        (
            "executionProfile",
            before.execution_profile == after.execution_profile,
            format!(
                "before={:?}, after={:?}",
                before.execution_profile, after.execution_profile
            ),
        ),
        (
            "scopeDigest",
            before.scope_digest == after.scope_digest,
            format!(
                "before={:?}, after={:?}",
                before.scope_digest, after.scope_digest
            ),
        ),
    ];
    for (field, matches, detail) in checks {
        if !matches {
            return Err(OperationError::IncompatibleDeltaContract { field, detail });
        }
    }
    Ok(())
}

/// Derives a canonical operation-specific [`OperationFootprintAnalysis`] for `ir` and `variant`
/// without invoking any history provider (`F08`: `EF07`).
///
/// # Errors
///
/// Returns [`OperationError`] on invalid operation specs, incompatible delta contracts,
/// static IR/typecheck failures, or RFC 10 record validation failures.
pub fn derive_operation_footprint(
    ir: &QueryIr,
    variant: &OperationFootprintVariant,
    catalog: &BTreeMap<String, RelationMeta>,
    field_types: &BTreeMap<(String, String), SemanticType>,
    footprint_limits: FootprintLimits,
    domain_budget: DomainBudget,
) -> Result<OperationFootprintAnalysis, OperationError> {
    match variant {
        OperationFootprintVariant::ValueQuery {
            subject,
            requested_observations,
        } => derive_value_query_footprint(
            ir,
            subject,
            requested_observations,
            catalog,
            field_types,
            footprint_limits,
            domain_budget,
        ),
        OperationFootprintVariant::Why {
            subject,
            selector,
            include_values,
        } => derive_why_footprint(
            ir,
            subject,
            selector,
            *include_values,
            catalog,
            field_types,
            footprint_limits,
            domain_budget,
        ),
        OperationFootprintVariant::ExplainDelta { spec } => derive_delta_footprint(
            ir,
            spec,
            catalog,
            field_types,
            footprint_limits,
            domain_budget,
        ),
        OperationFootprintVariant::SourceRehearsal { spec } => derive_source_rehearsal_footprint(
            ir,
            spec,
            catalog,
            field_types,
            footprint_limits,
            domain_budget,
        ),
    }
}

fn derive_value_query_footprint(
    ir: &QueryIr,
    subject: &EvidenceSubject,
    requested_observations: &[ObservationKind],
    catalog: &BTreeMap<String, RelationMeta>,
    field_types: &BTreeMap<(String, String), SemanticType>,
    footprint_limits: FootprintLimits,
    domain_budget: DomainBudget,
) -> Result<OperationFootprintAnalysis, OperationError> {
    if requested_observations.is_empty() {
        return Err(OperationError::InvalidSpec {
            detail: "ValueQuery must request at least one observation".to_owned(),
        });
    }
    for obs in requested_observations {
        if matches!(
            obs,
            ObservationKind::ResolutionHistory | ObservationKind::PerGrainExplanation
        ) {
            return Err(OperationError::InvalidSpec {
                detail: format!(
                    "observation {obs:?} requires an explicit Why, ExplainDelta, or SourceRehearsal operation"
                ),
            });
        }
    }

    let mut req = FootprintRequest::query(subject, catalog, requested_observations.to_vec());
    req.field_types.clone_from(field_types);
    req.limits = footprint_limits;
    let norm = solve_query_demand(ir, &req, &domain_budget)?;

    let operation_binding_digest = compute_operation_binding_digest(
        OperationKind::Query,
        &norm.footprint_digest,
        None,
        None,
        None,
        None,
    )?;

    Ok(OperationFootprintAnalysis {
        operation: OperationKind::Query,
        footprint: norm.footprint,
        footprint_digest: norm.footprint_digest,
        operation_binding_digest,
        selector_digest: None,
        explanation_version: None,
        scenario_digest: None,
        required_source_roles: Vec::new(),
        required_fact_ids: Vec::new(),
        before_footprint: None,
        after_footprint: None,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "private WHY footprint builder propagating immutable analysis inputs"
)]
fn derive_why_footprint(
    ir: &QueryIr,
    subject: &EvidenceSubject,
    selector: &WhySelector,
    include_values: bool,
    catalog: &BTreeMap<String, RelationMeta>,
    field_types: &BTreeMap<(String, String), SemanticType>,
    footprint_limits: FootprintLimits,
    domain_budget: DomainBudget,
) -> Result<OperationFootprintAnalysis, OperationError> {
    let canonical_selector = selector.canonicalize()?;
    let selector_digest = canonical_selector.canonical_digest_hex()?;

    let mut base_obs = vec![ObservationKind::Lineage, ObservationKind::ResolutionHistory];
    if include_values {
        base_obs.push(ObservationKind::Values);
    }
    let mut base_req = FootprintRequest::query(subject, catalog, base_obs.clone());
    base_req.field_types.clone_from(field_types);
    base_req.limits = footprint_limits;
    let norm = solve_query_demand(ir, &base_req, &domain_budget)?;

    if norm.scan_demand.relation != canonical_selector.relation {
        return Err(OperationError::InvalidSpec {
            detail: format!(
                "WHY selector relation {:?} disagreed with scanned relation {:?}",
                canonical_selector.relation, norm.scan_demand.relation
            ),
        });
    }
    if let Some(rel_meta) = catalog.get(&norm.scan_demand.relation) {
        for key in canonical_selector.grain_keys.keys() {
            if !rel_meta.fields.contains_key(key) {
                return Err(OperationError::InvalidSpec {
                    detail: format!(
                        "WHY selector grain key {key:?} does not exist on relation {:?}",
                        rel_meta.name
                    ),
                });
            }
        }
    }

    let mut qualifiers = norm.scan_demand.qualifiers.clone();
    qualifiers.requires_lineage = true;
    qualifiers.requires_resolution_history = true;

    let ir_path = format!(
        "{}.why[{}][{}]",
        norm.scan_demand.scan_ir_path,
        canonical_selector.explanation_version,
        &selector_digest[..16]
    );
    let mut hist_req = EvidenceRequirement {
        format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
        id: String::new(),
        ir_path,
        kind: CompletenessKind::ResolutionHistory,
        relation: norm.scan_demand.relation.clone(),
        layer: Layer::Bronze,
        grain: norm.scan_demand.grain.clone(),
        fields: norm.scan_demand.fields.clone(),
        domain: unrestricted_population_domain(),
        qualifiers,
        signatures: Vec::new(),
        metadata: None,
    };
    hist_req.id = derive_requirement_id(&hist_req)?;
    let req_id = hist_req.id.clone();

    let mut footprint = EvidenceFootprint {
        format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
        operation: OperationKind::Why,
        requested_observations: canonical_sorted_observations(&base_obs),
        subjects: vec![subject.clone()],
        query_ir_digest: norm.footprint.query_ir_digest,
        rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
        scenario_digest: None,
        requirements: vec![hist_req],
        alternatives: vec![PlanAlternative {
            alternative_id: "alt-why-resolution-history".to_owned(),
            strategy: PlanStrategy::SourceReplay,
            requirement_ids: vec![req_id],
        }],
        footprint_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let footprint_digest = footprint_digest_hex(&footprint)?;
    footprint.footprint_digest = Some(footprint_digest.clone());
    validate_evidence_footprint(&footprint, &footprint_limits.evidence)?;

    let operation_binding_digest = compute_operation_binding_digest(
        OperationKind::Why,
        &footprint_digest,
        Some(&selector_digest),
        Some(&canonical_selector.explanation_version),
        None,
        None,
    )?;

    Ok(OperationFootprintAnalysis {
        operation: OperationKind::Why,
        footprint,
        footprint_digest,
        operation_binding_digest,
        selector_digest: Some(selector_digest),
        explanation_version: Some(canonical_selector.explanation_version),
        scenario_digest: None,
        required_source_roles: SourceHistoryRole::ALL.to_vec(),
        required_fact_ids: canonical_selector.fact_ids,
        before_footprint: None,
        after_footprint: None,
    })
}

fn derive_delta_footprint(
    ir: &QueryIr,
    spec: &DeltaComparisonSpec,
    catalog: &BTreeMap<String, RelationMeta>,
    field_types: &BTreeMap<(String, String), SemanticType>,
    footprint_limits: FootprintLimits,
    domain_budget: DomainBudget,
) -> Result<OperationFootprintAnalysis, OperationError> {
    spec.validate()?;
    let spec_digest = spec.canonical_digest_hex()?;
    let selector_digest = match &spec.selector {
        Some(sel) => Some(sel.canonical_digest_hex()?),
        None => None,
    };

    let mut per_side_obs = vec![ObservationKind::Values, ObservationKind::RowMultiplicity];
    if spec.require_lineage {
        per_side_obs.push(ObservationKind::Lineage);
    }

    let mut before_req =
        FootprintRequest::query(&spec.before_subject, catalog, per_side_obs.clone());
    before_req.field_types.clone_from(field_types);
    before_req.limits = footprint_limits;
    let before_norm = solve_query_demand(ir, &before_req, &domain_budget)?;

    validate_delta_relation_fields(catalog, &before_norm.scan_demand.relation, spec)?;

    let mut after_req = FootprintRequest::query(&spec.after_subject, catalog, per_side_obs);
    after_req.field_types.clone_from(field_types);
    after_req.limits = footprint_limits;
    let after_norm = solve_query_demand(ir, &after_req, &domain_budget)?;

    let (combined_reqs, alternatives) = build_delta_requirements_and_alternatives(
        &before_norm.footprint.requirements,
        &after_norm.footprint.requirements,
        spec,
        &spec_digest,
    )?;

    let mut delta_obs = vec![
        ObservationKind::Values,
        ObservationKind::PerGrainExplanation,
    ];
    if spec.require_lineage {
        delta_obs.push(ObservationKind::Lineage);
    }

    let mut footprint = EvidenceFootprint {
        format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
        operation: OperationKind::ExplainDelta,
        requested_observations: canonical_sorted_observations(&delta_obs),
        subjects: vec![spec.before_subject.clone(), spec.after_subject.clone()],
        query_ir_digest: before_norm.footprint.query_ir_digest.clone(),
        rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
        scenario_digest: None,
        requirements: combined_reqs,
        alternatives,
        footprint_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let footprint_digest = footprint_digest_hex(&footprint)?;
    footprint.footprint_digest = Some(footprint_digest.clone());
    validate_evidence_footprint(&footprint, &footprint_limits.evidence)?;

    let operation_binding_digest = compute_operation_binding_digest(
        OperationKind::ExplainDelta,
        &footprint_digest,
        selector_digest.as_deref(),
        Some(&spec.explanation_version),
        None,
        Some(&spec_digest),
    )?;

    Ok(OperationFootprintAnalysis {
        operation: OperationKind::ExplainDelta,
        footprint,
        footprint_digest,
        operation_binding_digest,
        selector_digest,
        explanation_version: Some(spec.explanation_version.clone()),
        scenario_digest: None,
        required_source_roles: Vec::new(),
        required_fact_ids: Vec::new(),
        before_footprint: Some(before_norm.footprint),
        after_footprint: Some(after_norm.footprint),
    })
}

fn validate_delta_relation_fields(
    catalog: &BTreeMap<String, RelationMeta>,
    relation_name: &str,
    spec: &DeltaComparisonSpec,
) -> Result<(), OperationError> {
    let Some(rel_meta) = catalog.get(relation_name) else {
        return Err(OperationError::InvalidSpec {
            detail: format!("unknown relation {relation_name:?}"),
        });
    };
    for g in &spec.grain_fields {
        if !rel_meta.fields.contains_key(g) {
            return Err(OperationError::InvalidSpec {
                detail: format!(
                    "delta grain field {g:?} does not exist on relation {:?}",
                    rel_meta.name
                ),
            });
        }
    }
    if let Some(sel) = &spec.selector {
        if sel.relation != rel_meta.name {
            return Err(OperationError::InvalidSpec {
                detail: format!(
                    "delta selector relation {:?} disagreed with scanned relation {:?}",
                    sel.relation, rel_meta.name
                ),
            });
        }
        for key in sel.grain_keys.keys() {
            if !rel_meta.fields.contains_key(key) {
                return Err(OperationError::InvalidSpec {
                    detail: format!(
                        "delta selector grain key {key:?} does not exist on relation {:?}",
                        rel_meta.name
                    ),
                });
            }
        }
    }
    Ok(())
}

fn build_delta_requirements_and_alternatives(
    before_reqs: &[EvidenceRequirement],
    after_reqs: &[EvidenceRequirement],
    spec: &DeltaComparisonSpec,
    spec_digest: &str,
) -> Result<(Vec<EvidenceRequirement>, Vec<PlanAlternative>), OperationError> {
    let mut combined_reqs = Vec::new();
    let mut before_tagged_ids = Vec::new();
    let mut after_tagged_ids = Vec::new();
    let mut before_full_id = String::new();
    let mut after_full_id = String::new();

    for req in before_reqs {
        let tagged = tag_delta_requirement(
            req,
            DeltaSubjectSlot::Before,
            &spec.explanation_version,
            spec_digest,
            spec.require_lineage,
        )?;
        if req.domain.unrestricted {
            before_full_id.clone_from(&tagged.id);
        } else {
            before_tagged_ids.push(tagged.id.clone());
        }
        combined_reqs.push(tagged);
    }
    for req in after_reqs {
        let tagged = tag_delta_requirement(
            req,
            DeltaSubjectSlot::After,
            &spec.explanation_version,
            spec_digest,
            spec.require_lineage,
        )?;
        if req.domain.unrestricted {
            after_full_id.clone_from(&tagged.id);
        } else {
            after_tagged_ids.push(tagged.id.clone());
        }
        combined_reqs.push(tagged);
    }

    let mut alternatives = Vec::new();
    if !before_tagged_ids.is_empty() && !after_tagged_ids.is_empty() {
        let mut part_ids = before_tagged_ids;
        part_ids.extend(after_tagged_ids);
        part_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        alternatives.push(PlanAlternative {
            alternative_id: "alt-delta-partitioned-coverage".to_owned(),
            strategy: PlanStrategy::PartitionedCoverage,
            requirement_ids: part_ids,
        });
    }
    let mut full_ids = Vec::new();
    if !before_full_id.is_empty() {
        full_ids.push(before_full_id);
    }
    if !after_full_id.is_empty() {
        full_ids.push(after_full_id);
    }
    full_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    alternatives.push(PlanAlternative {
        alternative_id: "alt-delta-full-scan".to_owned(),
        strategy: PlanStrategy::FullScan,
        requirement_ids: full_ids,
    });
    Ok((combined_reqs, alternatives))
}

fn derive_source_rehearsal_footprint(
    ir: &QueryIr,
    spec: &SourceRehearsalSpec,
    catalog: &BTreeMap<String, RelationMeta>,
    field_types: &BTreeMap<(String, String), SemanticType>,
    footprint_limits: FootprintLimits,
    domain_budget: DomainBudget,
) -> Result<OperationFootprintAnalysis, OperationError> {
    let canonical = spec.canonicalize()?;
    let spec_digest = canonical.canonical_digest_hex()?;

    let base_obs = vec![
        ObservationKind::Values,
        ObservationKind::RowMultiplicity,
        ObservationKind::Lineage,
        ObservationKind::ResolutionHistory,
    ];
    let mut base_req =
        FootprintRequest::query(&canonical.baseline_subject, catalog, base_obs.clone());
    base_req.field_types.clone_from(field_types);
    base_req.limits = footprint_limits;
    let norm = solve_query_demand(ir, &base_req, &domain_budget)?;

    let mut qualifiers = norm.scan_demand.qualifiers.clone();
    qualifiers.requires_multiplicity = true;
    qualifiers.requires_nullability = true;
    qualifiers.requires_lineage = true;
    qualifiers.requires_resolution_history = true;

    let ir_path = format!(
        "{}.sourceRehearsal[{}][{}]",
        norm.scan_demand.scan_ir_path,
        canonical.explanation_version,
        &spec_digest[..16]
    );
    let mut replay_req = EvidenceRequirement {
        format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
        id: String::new(),
        ir_path,
        kind: CompletenessKind::ResolutionHistory,
        relation: norm.scan_demand.relation.clone(),
        layer: Layer::Bronze,
        grain: norm.scan_demand.grain.clone(),
        fields: norm.scan_demand.fields.clone(),
        domain: unrestricted_population_domain(),
        qualifiers,
        signatures: Vec::new(),
        metadata: None,
    };
    replay_req.id = derive_requirement_id(&replay_req)?;
    let req_id = replay_req.id.clone();

    let mut footprint = EvidenceFootprint {
        format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
        operation: OperationKind::SourceRehearsal,
        requested_observations: canonical_sorted_observations(&base_obs),
        subjects: vec![canonical.baseline_subject.clone()],
        query_ir_digest: norm.footprint.query_ir_digest,
        rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
        scenario_digest: Some(canonical.scenario_digest.clone()),
        requirements: vec![replay_req],
        alternatives: vec![PlanAlternative {
            alternative_id: "alt-source-rehearsal-replay".to_owned(),
            strategy: PlanStrategy::SourceReplay,
            requirement_ids: vec![req_id],
        }],
        footprint_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let footprint_digest = footprint_digest_hex(&footprint)?;
    footprint.footprint_digest = Some(footprint_digest.clone());
    validate_evidence_footprint(&footprint, &footprint_limits.evidence)?;

    let operation_binding_digest = compute_operation_binding_digest(
        OperationKind::SourceRehearsal,
        &footprint_digest,
        None,
        Some(&canonical.explanation_version),
        Some(&canonical.scenario_digest),
        Some(&spec_digest),
    )?;

    Ok(OperationFootprintAnalysis {
        operation: OperationKind::SourceRehearsal,
        footprint,
        footprint_digest,
        operation_binding_digest,
        selector_digest: None,
        explanation_version: Some(canonical.explanation_version.clone()),
        scenario_digest: Some(canonical.scenario_digest.clone()),
        required_source_roles: SourceHistoryRole::ALL.to_vec(),
        required_fact_ids: canonical.all_required_fact_ids(),
        before_footprint: None,
        after_footprint: None,
    })
}

fn tag_delta_requirement(
    req: &EvidenceRequirement,
    slot: DeltaSubjectSlot,
    explanation_version: &str,
    spec_digest: &str,
    require_lineage: bool,
) -> Result<EvidenceRequirement, OperationError> {
    let slot_tag = match slot {
        DeltaSubjectSlot::Before => "subject[0].before",
        DeltaSubjectSlot::After => "subject[1].after",
    };
    let mut tagged = req.clone();
    tagged.ir_path = format!(
        "{}.{slot_tag}[{explanation_version}][{}]",
        req.ir_path,
        &spec_digest[..16]
    );
    tagged.qualifiers.requires_lineage |= require_lineage;
    tagged.id = derive_requirement_id(&tagged)?;
    Ok(tagged)
}

fn canonical_sorted_observations(obs: &[ObservationKind]) -> Vec<ObservationKind> {
    let mut out: Vec<ObservationKind> = obs.to_vec();
    out.sort_by(|a, b| a.as_wire_str().as_bytes().cmp(b.as_wire_str().as_bytes()));
    out.dedup();
    out
}

const fn unrestricted_population_domain() -> PopulationDomain {
    PopulationDomain {
        equalities: Vec::new(),
        key_sets: Vec::new(),
        intervals: Vec::new(),
        null_constraints: Vec::new(),
        temporal_role: None,
        unrestricted: true,
    }
}

fn compute_operation_binding_digest(
    operation: OperationKind,
    footprint_digest: &str,
    selector_digest: Option<&str>,
    explanation_version: Option<&str>,
    scenario_digest: Option<&str>,
    spec_digest: Option<&str>,
) -> Result<String, OperationError> {
    let payload = json!({
        "explanationVersion": explanation_version,
        "footprintDigest": footprint_digest,
        "format": OPERATION_BINDING_DOMAIN,
        "operation": operation,
        "scenarioDigest": scenario_digest,
        "selectorDigest": selector_digest,
        "specDigest": spec_digest,
    });
    Ok(domain_digest_hex(OPERATION_BINDING_DOMAIN, &payload)?)
}
