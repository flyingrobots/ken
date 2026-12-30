//! Joint restricted-aggregate composition across prior audience exposures,
//! baseline cells, counterfactual overlays, both sides of comparisons,
//! independent delta cells, and value-basis checks (`RFC 12` §4, `DC05`, `U08`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::super::authority::{ReleaseAuthorizer, ReleaseVerdict};
use super::super::history::{
    ExposureKind, PriorExposureRecord, ProtectedHistorySnapshot, WitnessAvailability,
};
use super::super::policy::ReleasePolicy;
use super::super::residual_classes::{
    KnownUnitDisclosure, ModeledCell, ResidualClassOutcome, ResidualClassReason,
    ResidualClassReport, ResidualClassRequest, evaluate_residual_classes,
};
use super::super::unit_resolution::{
    CheckedCellContributions, ExactContributionBounds, ProtectionUnitSpec, UnitKeyValue,
    UnitResolutionOutcome, UnitResolutionReason,
};
use super::record::{DecisionReason, ReleaseEvaluationError, validate_decision_id};

/// Domain separator for canonical protected exposure witness digests (`U08`).
pub const EXPOSURE_WITNESS_DOMAIN: &str = "ken.publisher-exposure-witness/v1";

/// Semantic role of one exact-sum cell contributed by a candidate publication (`RFC 12` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateCellRole {
    /// Primary observed baseline aggregate cell.
    Baseline,
    /// Counterfactual assertion-overlay branch cell (`RFC 13`).
    CounterfactualOverlay,
    /// Left-hand side of a comparison included in the release.
    ComparisonLeft,
    /// Right-hand side of a comparison included in the release.
    ComparisonRight,
    /// Independently reported delta or difference cell.
    IndependentDelta,
    /// Modeled auxiliary total known alongside the candidate.
    AuxiliaryTotal,
}

impl CandidateCellRole {
    /// Canonical lowercase role label used for deterministic cell scoping.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::CounterfactualOverlay => "counterfactual_overlay",
            Self::ComparisonLeft => "comparison_left",
            Self::ComparisonRight => "comparison_right",
            Self::IndependentDelta => "independent_delta",
            Self::AuxiliaryTotal => "auxiliary_total",
        }
    }
}

/// Verified attestation proving that two cuts share the exact same frozen population
/// and per-unit contributions for the considered exact-sum measure (`RFC 12` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCutEquivalenceProof {
    /// Unique proof identifier.
    pub proof_id: String,
    /// Trusted authority attesting frozen-population equivalence.
    pub attested_by: String,
    /// Canonical reference cut digest of the candidate release.
    pub canonical_cut_digest: String,
    /// Equivalent cut digest compared against `canonical_cut_digest`.
    pub equivalent_cut_digest: String,
    /// Exact additive measure name covered by the proof.
    pub measure_name: String,
    /// Declared time basis covered by the proof.
    pub time_basis: String,
    /// Protection-unit specification covered by the proof.
    pub unit_spec: ProtectionUnitSpec,
}

/// Value-basis provenance of one candidate branch or comparison cell (`RFC 12` §4, `DC05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchValueBasis {
    /// All participating units retain their frozen baseline contributions on the same cut.
    FrozenContributions,
    /// A counterfactual overlay restored an earlier assertion winner, changing the value
    /// basis outside the frozen-contribution exact-sum model (`Review`).
    RestoredEarlierWinner {
        /// Counterfactual scenario identifier.
        scenario_id: String,
        /// Privileged audit explanation of the restored winner.
        detail: String,
    },
    /// Cell originates from a different cut; requires `Review` unless a valid
    /// [`CrossCutEquivalenceProof`] proves identical frozen population and contributions.
    CrossCutComparison {
        /// Cut digest of the compared cell.
        source_cut_digest: String,
        /// Optional verified equivalence proof.
        equivalence_proof: Option<CrossCutEquivalenceProof>,
    },
}

/// Checked or blocked `U03` unit-resolution payload for one candidate cell component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateCellPayload {
    /// Cell passed `U03` protected-unit resolution.
    Checked(Box<CheckedCellContributions>),
    /// Cell was blocked during `U03` protected-unit resolution (e.g. 1-person independent delta).
    BlockedResolution {
        /// Candidate cell identifier.
        cell_id: String,
        /// Blocking verdict returned by `U03` (`Deny` or `Review`).
        verdict: ReleaseVerdict,
        /// Detailed `U03` audit reasons.
        reasons: Vec<UnitResolutionReason>,
    },
}

/// One exact-sum cell component inside a candidate publication (`RFC 12` §4, `DC05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateCellComponent {
    /// Deterministic component identifier (unique per `(role, cell_id)` within a candidate).
    pub component_id: String,
    /// Semantic role (baseline, counterfactual overlay, comparison side, delta, or auxiliary).
    pub role: CandidateCellRole,
    /// Value-basis provenance for restored-winner and cross-cut checks.
    pub value_basis: BranchValueBasis,
    /// Checked `U03` contribution map or recorded `U03` refusal.
    pub payload: CandidateCellPayload,
}

impl CandidateCellComponent {
    /// Constructs a component wrapping a `U03`-verified [`CheckedCellContributions`].
    #[must_use]
    pub fn from_checked(
        component_id: impl Into<String>,
        role: CandidateCellRole,
        value_basis: BranchValueBasis,
        cell: CheckedCellContributions,
    ) -> Self {
        Self {
            component_id: component_id.into(),
            role,
            value_basis,
            payload: CandidateCellPayload::Checked(Box::new(cell)),
        }
    }

    /// Constructs a component directly from a `U03` [`UnitResolutionOutcome`], preserving
    /// any `Deny` or `Review` refusal (such as a 1-person independent delta) for `U08`.
    #[must_use]
    pub fn from_resolution_outcome(
        component_id: impl Into<String>,
        cell_id: impl Into<String>,
        role: CandidateCellRole,
        value_basis: BranchValueBasis,
        outcome: UnitResolutionOutcome,
    ) -> Self {
        let payload = match outcome {
            UnitResolutionOutcome::Checked(cell) => CandidateCellPayload::Checked(cell),
            UnitResolutionOutcome::Blocked {
                verdict, reasons, ..
            } => CandidateCellPayload::BlockedResolution {
                cell_id: cell_id.into(),
                verdict,
                reasons,
            },
        };
        Self {
            component_id: component_id.into(),
            role,
            value_basis,
            payload,
        }
    }
}

/// Protected modeling of a previously committed exposure for joint `RestrictedAggregate`
/// composition (`RFC 12` §2, §4–§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriorExposureModeling {
    /// Prior `RestrictedAggregate` exposure carrying checked per-unit cells and optional known units.
    RestrictedCells {
        /// Checked exact-sum cells disclosed by the prior release.
        cells: Vec<CheckedCellContributions>,
        /// Any unit contributions disclosed as known alongside the prior release.
        known_units: Vec<KnownUnitDisclosure>,
    },
    /// Prior `PublicDisclosure`, `FullDisclosure`, or approved `ExternalImport` exposure
    /// disclosing known unit contributions and/or aggregate totals relevant to the measure.
    DisclosedKnownUnits {
        /// Units whose contributions became known to the audience via this exposure.
        known_units: Vec<KnownUnitDisclosure>,
        /// Optional aggregate totals disclosed by this exposure.
        auxiliary_cells: Vec<CheckedCellContributions>,
    },
    /// Prior `PublicDisclosure`, `FullDisclosure`, or `ExternalImport` explicitly attested as
    /// disjoint from the assessed restricted measure, protection unit, time basis, and
    /// frozen-population basis.
    UnrelatedToMeasure {
        /// Attestation identifier.
        attestation_id: String,
        /// Trusted authority attesting non-overlap with the restricted measure.
        attested_by: String,
        /// Exact additive measure name bound to this non-overlap attestation.
        measure_name: String,
        /// Protection-unit specification bound to this non-overlap attestation.
        unit_spec: ProtectionUnitSpec,
        /// Declared time basis bound to this non-overlap attestation.
        time_basis: String,
        /// Frozen-population cut digest (population basis) bound to this attestation.
        cut_digest: String,
    },
}

/// Protected membership witness binding a prior exposure's private cells or known disclosures
/// to the `witness_digest` stored in [`PriorExposureRecord`] (`RFC 12` §5).
///
/// Intentionally omits `serde::Serialize` so private unit memberships stay inside protected storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorExposureWitness {
    witness_id: String,
    exposure_id: String,
    witness_digest: String,
    modeling: PriorExposureModeling,
}

impl PriorExposureWitness {
    /// Builds a validated [`PriorExposureWitness`] and computes its canonical SHA-256 hex
    /// digest under [`EXPOSURE_WITNESS_DOMAIN`].
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseEvaluationError`] if identifiers are empty/NUL, `cells` or
    /// `auxiliary_cells` contain duplicate `cell_id`s, or canonical encoding fails.
    pub fn new(
        witness_id: impl Into<String>,
        exposure_id: impl Into<String>,
        modeling: PriorExposureModeling,
    ) -> Result<Self, ReleaseEvaluationError> {
        let witness_id = witness_id.into();
        let exposure_id = exposure_id.into();
        validate_decision_id("witnessId", &witness_id)?;
        validate_decision_id("exposureId", &exposure_id)?;

        let witness_digest = compute_witness_digest(&witness_id, &exposure_id, &modeling)?;
        Ok(Self {
            witness_id,
            exposure_id,
            witness_digest,
            modeling,
        })
    }

    /// Unique witness identifier (matches `ExposureKind::RestrictedAggregate::membership_witness_id`).
    #[must_use]
    pub fn witness_id(&self) -> &str {
        &self.witness_id
    }

    /// Identifier of the committed [`PriorExposureRecord`] bound to this witness.
    #[must_use]
    pub fn exposure_id(&self) -> &str {
        &self.exposure_id
    }

    /// Canonical SHA-256 hex digest bound in [`WitnessAvailability::Present`].
    #[must_use]
    pub fn witness_digest(&self) -> &str {
        &self.witness_digest
    }

    /// Protected modeling payload for this prior exposure.
    #[must_use]
    pub const fn modeling(&self) -> &PriorExposureModeling {
        &self.modeling
    }
}

/// Protected in-memory lookup store of [`PriorExposureWitness`] records keyed by `exposure_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedWitnessStore {
    witnesses: BTreeMap<String, PriorExposureWitness>,
}

impl ProtectedWitnessStore {
    /// Creates an empty protected witness store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `witness` keyed by `witness.exposure_id()`.
    ///
    /// Re-inserting an identical witness digest is idempotent; inserting a conflicting
    /// witness for the same `exposure_id` returns [`ReleaseEvaluationError::ConflictingExposureWitness`].
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseEvaluationError::ConflictingExposureWitness`] on conflict.
    pub fn insert(&mut self, witness: PriorExposureWitness) -> Result<(), ReleaseEvaluationError> {
        if let Some(existing) = self.witnesses.get(&witness.exposure_id) {
            if existing.witness_digest == witness.witness_digest {
                return Ok(());
            }
            return Err(ReleaseEvaluationError::ConflictingExposureWitness {
                exposure_id: witness.exposure_id,
            });
        }
        self.witnesses.insert(witness.exposure_id.clone(), witness);
        Ok(())
    }

    /// Looks up the protected witness for `exposure_id`.
    #[must_use]
    pub fn get(&self, exposure_id: &str) -> Option<&PriorExposureWitness> {
        self.witnesses.get(exposure_id)
    }

    /// Returns all stored protected witnesses in canonical `exposure_id` order.
    #[must_use]
    pub const fn witnesses(&self) -> &BTreeMap<String, PriorExposureWitness> {
        &self.witnesses
    }
}

/// Complete restricted exact-sum composition input for a candidate publication (`RFC 12` §4, `U08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictedCompositionInput {
    /// Canonical frozen-population cut digest for this exact-sum measure.
    pub cut_digest: String,
    /// Exact additive integer measure name.
    pub measure_name: String,
    /// Single declared time basis.
    pub time_basis: String,
    /// Ordered protection-unit specification.
    pub unit_spec: ProtectionUnitSpec,
    /// All candidate exact-sum cells (baseline, overlays, comparison sides, independent deltas, auxiliary).
    pub candidate_cells: Vec<CandidateCellComponent>,
    /// Additional explicitly modeled known unit disclosures for this evaluation.
    pub additional_known_units: Vec<KnownUnitDisclosure>,
}

/// Cross-policy comparison metadata supplied when a candidate compares outputs produced under
/// a different policy (`RFC 12` §4).
///
/// Cross-policy comparison permission never grants release permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossPolicyComparisonContext {
    /// Identifier of the compared policy.
    pub compared_policy_id: String,
    /// Revision of the compared policy.
    pub compared_policy_revision: u64,
    /// Comparison-only permission token (confers zero release authority).
    pub comparison_permission_id: String,
}

pub(crate) struct CompositionEvalOutput {
    pub report: Option<Box<ResidualClassReport>>,
    pub deny_reasons: BTreeSet<DecisionReason>,
    pub review_reasons: BTreeSet<DecisionReason>,
}

pub(crate) fn evaluate_restricted_composition(
    policy: &ReleasePolicy,
    authorizer: &ReleaseAuthorizer,
    snapshot: Option<&ProtectedHistorySnapshot>,
    witness_store: &ProtectedWitnessStore,
    input: &RestrictedCompositionInput,
) -> Result<CompositionEvalOutput, ReleaseEvaluationError> {
    let mut deny_reasons = BTreeSet::new();
    let mut review_reasons = BTreeSet::new();

    let Some(rules) = policy.restricted_aggregate() else {
        deny_reasons.insert(DecisionReason::ResidualPolicyMismatch {
            detail: "policy does not declare restrictedAggregate rules".to_owned(),
        });
        return Ok(CompositionEvalOutput {
            report: None,
            deny_reasons,
            review_reasons,
        });
    };
    validate_policy_unit_binding(policy, &input.unit_spec, &mut deny_reasons);

    if input.candidate_cells.is_empty() {
        review_reasons.insert(DecisionReason::RestrictedCompositionMissing);
        return Ok(CompositionEvalOutput {
            report: None,
            deny_reasons,
            review_reasons,
        });
    }

    let mut modeled_cells = Vec::new();
    let mut known_units = input.additional_known_units.clone();
    let mut seen_scoped_ids = BTreeSet::new();

    if let Some(snap) = snapshot {
        ingest_prior_exposure_witnesses(
            snap,
            input,
            authorizer,
            witness_store,
            &mut modeled_cells,
            &mut known_units,
            &mut seen_scoped_ids,
            &mut review_reasons,
        )?;
    }

    ingest_candidate_components(
        input,
        authorizer,
        &mut modeled_cells,
        &mut seen_scoped_ids,
        &mut deny_reasons,
        &mut review_reasons,
    )?;

    if modeled_cells.is_empty() {
        return Ok(CompositionEvalOutput {
            report: None,
            deny_reasons,
            review_reasons,
        });
    }

    let req = ResidualClassRequest {
        cut_digest: input.cut_digest.clone(),
        measure_name: input.measure_name.clone(),
        time_basis: input.time_basis.clone(),
        unit_spec: input.unit_spec.clone(),
        min_distinct_units: rules.min_distinct_units(),
        bounds: ExactContributionBounds::from(rules.contribution_bounds()),
        limits: policy.analysis_limits(),
        cells: modeled_cells,
        known_units,
    };

    let report = match evaluate_residual_classes(&req)? {
        ResidualClassOutcome::Passed(rep) => Some(rep),
        ResidualClassOutcome::Blocked { reasons, .. } => {
            for reason in reasons {
                let is_deny = reason.is_deny();
                let mapped = map_residual_reason(reason);
                if is_deny {
                    deny_reasons.insert(mapped);
                } else {
                    review_reasons.insert(mapped);
                }
            }
            None
        }
    };

    Ok(CompositionEvalOutput {
        report,
        deny_reasons,
        review_reasons,
    })
}

fn validate_policy_unit_binding(
    policy: &ReleasePolicy,
    unit_spec: &ProtectionUnitSpec,
    deny_reasons: &mut BTreeSet<DecisionReason>,
) {
    let Some(unit_name) = policy.unit_of_protection() else {
        deny_reasons.insert(DecisionReason::ResidualPolicyMismatch {
            detail: "policy does not declare unitOfProtection".to_owned(),
        });
        return;
    };
    if !policy.spec().identity_domains.is_empty()
        && !policy.spec().identity_domains.contains(unit_spec.domain())
    {
        deny_reasons.insert(DecisionReason::ResidualPolicyMismatch {
            detail: format!(
                "unit_spec domain {:?} is outside policy identityDomains",
                unit_spec.domain()
            ),
        });
    }
    let matches_unit = unit_spec.domain() == unit_name
        || matches!(unit_spec.key_fields(), [field] if field == unit_name)
        || unit_spec.key_fields().join(",") == unit_name;
    if !matches_unit {
        deny_reasons.insert(DecisionReason::ResidualPolicyMismatch {
            detail: format!(
                "unit_spec {:?} does not bind policy unitOfProtection {:?}",
                unit_spec.key_fields(),
                unit_name
            ),
        });
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "ingests prior exposure witnesses into composition accumulators against the assessed input"
)]
fn ingest_prior_exposure_witnesses(
    snapshot: &ProtectedHistorySnapshot,
    input: &RestrictedCompositionInput,
    authorizer: &ReleaseAuthorizer,
    witness_store: &ProtectedWitnessStore,
    modeled_cells: &mut Vec<ModeledCell>,
    known_units: &mut Vec<KnownUnitDisclosure>,
    seen_scoped_ids: &mut BTreeSet<String>,
    review_reasons: &mut BTreeSet<DecisionReason>,
) -> Result<(), ReleaseEvaluationError> {
    for exposure in snapshot.exposures() {
        let Some(witness) = witness_store.get(&exposure.exposure_id) else {
            review_reasons.insert(DecisionReason::MissingExposureWitness {
                exposure_id: exposure.exposure_id.clone(),
            });
            continue;
        };
        if !verify_witness_binding(exposure, witness, review_reasons) {
            continue;
        }
        match witness.modeling() {
            PriorExposureModeling::RestrictedCells {
                cells,
                known_units: prior_known,
            } => {
                if cells.is_empty() {
                    review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
                        exposure_id: exposure.exposure_id.clone(),
                        detail: "restricted exposure witness contained zero cells".to_owned(),
                    });
                    continue;
                }
                for cell in cells {
                    let scoped = format!("prior:{}:{}", exposure.exposure_id, cell.cell_id());
                    if !seen_scoped_ids.insert(scoped.clone()) {
                        return Err(ReleaseEvaluationError::DuplicateCandidateCell {
                            scoped_id: scoped,
                        });
                    }
                    modeled_cells.push(ModeledCell::prior_release(
                        cell.for_release_modeling(scoped, None),
                    ));
                }
                known_units.extend(prior_known.iter().cloned());
            }
            PriorExposureModeling::DisclosedKnownUnits {
                known_units: prior_known,
                auxiliary_cells,
            } => {
                if matches!(exposure.kind, ExposureKind::RestrictedAggregate { .. }) {
                    review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
                        exposure_id: exposure.exposure_id.clone(),
                        detail:
                            "restricted aggregate exposure cannot be modeled as DisclosedKnownUnits"
                                .to_owned(),
                    });
                    continue;
                }
                if prior_known.is_empty() && auxiliary_cells.is_empty() {
                    review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
                        exposure_id: exposure.exposure_id.clone(),
                        detail:
                            "DisclosedKnownUnits exposure witness contained zero known_units and zero auxiliary_cells"
                                .to_owned(),
                    });
                    continue;
                }
                known_units.extend(prior_known.iter().cloned());
                for cell in auxiliary_cells {
                    let scoped = format!("prior_aux:{}:{}", exposure.exposure_id, cell.cell_id());
                    if !seen_scoped_ids.insert(scoped.clone()) {
                        return Err(ReleaseEvaluationError::DuplicateCandidateCell {
                            scoped_id: scoped,
                        });
                    }
                    modeled_cells.push(ModeledCell::auxiliary_total(
                        cell.for_release_modeling(scoped, None),
                    ));
                }
            }
            PriorExposureModeling::UnrelatedToMeasure {
                attestation_id,
                attested_by,
                measure_name,
                unit_spec,
                time_basis,
                cut_digest,
            } => verify_unrelated_to_measure_attestation(
                exposure,
                input,
                authorizer,
                attestation_id,
                attested_by,
                measure_name,
                unit_spec,
                time_basis,
                cut_digest,
                review_reasons,
            ),
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "checks all UnrelatedToMeasure attestation scope bindings against the assessed composition input"
)]
fn verify_unrelated_to_measure_attestation(
    exposure: &PriorExposureRecord,
    input: &RestrictedCompositionInput,
    authorizer: &ReleaseAuthorizer,
    attestation_id: &str,
    attested_by: &str,
    measure_name: &str,
    unit_spec: &ProtectionUnitSpec,
    time_basis: &str,
    cut_digest: &str,
    review_reasons: &mut BTreeSet<DecisionReason>,
) {
    if matches!(exposure.kind, ExposureKind::RestrictedAggregate { .. }) {
        review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
            exposure_id: exposure.exposure_id.clone(),
            detail: "restricted aggregate exposure cannot be marked UnrelatedToMeasure".to_owned(),
        });
    }
    if attestation_id.trim().is_empty() || !authorizer.registry().is_trusted_issuer(attested_by) {
        review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
            exposure_id: exposure.exposure_id.clone(),
            detail: format!(
                "UnrelatedToMeasure attestation {attestation_id:?} was not issued by a trusted policy issuer ({attested_by:?})"
            ),
        });
    }
    if measure_name != input.measure_name
        || unit_spec != &input.unit_spec
        || time_basis != input.time_basis
        || cut_digest != input.cut_digest
    {
        review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
            exposure_id: exposure.exposure_id.clone(),
            detail: format!(
                "UnrelatedToMeasure attestation {attestation_id:?} scope (measure={measure_name:?}, unit={:?}/{:?}, time_basis={time_basis:?}, cut={cut_digest:?}) did not match assessed composition input",
                unit_spec.domain(),
                unit_spec.key_fields(),
            ),
        });
    }
}

fn verify_witness_binding(
    exposure: &PriorExposureRecord,
    witness: &PriorExposureWitness,
    review_reasons: &mut BTreeSet<DecisionReason>,
) -> bool {
    if witness.exposure_id() != exposure.exposure_id {
        review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
            exposure_id: exposure.exposure_id.clone(),
            detail: "witness exposure_id disagreed with ledger exposure".to_owned(),
        });
        return false;
    }
    if let ExposureKind::RestrictedAggregate {
        membership_witness_id,
    } = &exposure.kind
        && witness.witness_id() != membership_witness_id
    {
        review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
            exposure_id: exposure.exposure_id.clone(),
            detail: format!(
                "witness_id {:?} disagreed with ledger membership_witness_id {:?}",
                witness.witness_id(),
                membership_witness_id
            ),
        });
        return false;
    }
    match &exposure.witness {
        WitnessAvailability::Present { witness_digest } => {
            if witness.witness_digest() != witness_digest {
                review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
                    exposure_id: exposure.exposure_id.clone(),
                    detail: "witness digest disagreed with committed ledger witness digest"
                        .to_owned(),
                });
                return false;
            }
        }
        WitnessAvailability::Missing { detail } => {
            review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
                exposure_id: exposure.exposure_id.clone(),
                detail: format!("ledger recorded missing witness: {detail}"),
            });
            return false;
        }
        WitnessAvailability::NotRequired => {
            if matches!(exposure.kind, ExposureKind::RestrictedAggregate { .. }) {
                review_reasons.insert(DecisionReason::ExposureWitnessMismatch {
                    exposure_id: exposure.exposure_id.clone(),
                    detail: "restricted aggregate exposure lacked required witness digest"
                        .to_owned(),
                });
                return false;
            }
        }
    }
    true
}

fn ingest_candidate_components(
    input: &RestrictedCompositionInput,
    authorizer: &ReleaseAuthorizer,
    modeled_cells: &mut Vec<ModeledCell>,
    seen_scoped_ids: &mut BTreeSet<String>,
    deny_reasons: &mut BTreeSet<DecisionReason>,
    review_reasons: &mut BTreeSet<DecisionReason>,
) -> Result<(), ReleaseEvaluationError> {
    for component in &input.candidate_cells {
        validate_decision_id("componentId", &component.component_id)?;
        let normalized_cut =
            check_component_value_basis(component, input, authorizer, review_reasons);

        match &component.payload {
            CandidateCellPayload::BlockedResolution {
                cell_id,
                verdict,
                reasons,
            } => {
                validate_decision_id("cellId", cell_id)?;
                let reason = DecisionReason::CandidateCellResolutionBlocked {
                    component_id: component.component_id.clone(),
                    cell_id: cell_id.clone(),
                    verdict: *verdict,
                    detail: format_unit_resolution_reasons(reasons),
                };
                if *verdict == ReleaseVerdict::Deny {
                    deny_reasons.insert(reason);
                } else {
                    review_reasons.insert(reason);
                }
            }
            CandidateCellPayload::Checked(cell) => {
                let scoped = format!(
                    "candidate:{}:{}:{}",
                    component.role.as_str(),
                    component.component_id,
                    cell.cell_id()
                );
                if !seen_scoped_ids.insert(scoped.clone()) {
                    return Err(ReleaseEvaluationError::DuplicateCandidateCell {
                        scoped_id: scoped,
                    });
                }
                let effective_cut = match normalized_cut {
                    Some(cut) if cut == cell.cut_digest() => Some(input.cut_digest.clone()),
                    _ => None,
                };
                let modeled_cell = cell.for_release_modeling(scoped, effective_cut);
                if component.role == CandidateCellRole::AuxiliaryTotal {
                    modeled_cells.push(ModeledCell::auxiliary_total(modeled_cell));
                } else {
                    modeled_cells.push(ModeledCell::candidate(modeled_cell));
                }
            }
        }
    }
    Ok(())
}

fn check_component_value_basis(
    component: &CandidateCellComponent,
    input: &RestrictedCompositionInput,
    authorizer: &ReleaseAuthorizer,
    review_reasons: &mut BTreeSet<DecisionReason>,
) -> Option<String> {
    match &component.value_basis {
        BranchValueBasis::FrozenContributions => None,
        BranchValueBasis::RestoredEarlierWinner {
            scenario_id,
            detail,
        } => {
            review_reasons.insert(DecisionReason::RestoredWinnerChangedValueBasis {
                component_id: component.component_id.clone(),
                detail: format!("scenario {scenario_id}: {detail}"),
            });
            None
        }
        BranchValueBasis::CrossCutComparison {
            source_cut_digest,
            equivalence_proof,
        } => {
            if source_cut_digest == &input.cut_digest {
                return None;
            }
            let proof_valid = equivalence_proof.as_ref().is_some_and(|proof| {
                !proof.proof_id.trim().is_empty()
                    && authorizer.registry().is_trusted_issuer(&proof.attested_by)
                    && proof.canonical_cut_digest == input.cut_digest
                    && proof.equivalent_cut_digest == *source_cut_digest
                    && proof.measure_name == input.measure_name
                    && proof.time_basis == input.time_basis
                    && proof.unit_spec == input.unit_spec
            });
            if proof_valid {
                Some(source_cut_digest.clone())
            } else {
                review_reasons.insert(DecisionReason::CrossCutComparisonRequiresReview {
                    component_id: component.component_id.clone(),
                    cut_digest: source_cut_digest.clone(),
                    reference_cut_digest: input.cut_digest.clone(),
                });
                None
            }
        }
    }
}

fn format_unit_resolution_reasons(reasons: &[UnitResolutionReason]) -> String {
    if reasons.is_empty() {
        return "unit resolution blocked".to_owned();
    }
    reasons
        .iter()
        .map(|r| format!("{r:?}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn map_residual_reason(reason: ResidualClassReason) -> DecisionReason {
    match reason {
        ResidualClassReason::UndersizedOutputCell {
            cell_id,
            residual_unit_count,
            min_required_units,
        } => DecisionReason::ResidualClassUndersizedCell {
            cell_id,
            residual_unit_count,
            min_required_units,
        },
        ResidualClassReason::ClassBelowMinimumUnits {
            cell_ids,
            observed_units,
            min_required_units,
        } => DecisionReason::ResidualClassBelowMinimum {
            cell_ids,
            observed_units,
            min_required_units,
        },
        ResidualClassReason::ClassAtLowerBound {
            cell_ids,
            unit_count,
            class_total_minor_units,
            lower_bound_minor_units,
        } => DecisionReason::ResidualClassAtLowerBound {
            cell_ids,
            unit_count,
            class_total_minor_units: class_total_minor_units.to_string(),
            lower_bound_minor_units: lower_bound_minor_units.to_string(),
        },
        ResidualClassReason::ClassAtUpperBound {
            cell_ids,
            unit_count,
            class_total_minor_units,
            upper_bound_minor_units,
        } => DecisionReason::ResidualClassAtUpperBound {
            cell_ids,
            unit_count,
            class_total_minor_units: class_total_minor_units.to_string(),
            upper_bound_minor_units: upper_bound_minor_units.to_string(),
        },
        ResidualClassReason::ContributionOutOfRange {
            min_minor_units,
            max_minor_units,
            violating_unit_count,
        } => DecisionReason::ResidualContributionOutOfRange {
            min_minor_units: min_minor_units.to_string(),
            max_minor_units: max_minor_units.to_string(),
            violating_unit_count,
        },
        ResidualClassReason::IncompatibleCellBasis { cell_id, field } => {
            DecisionReason::ResidualIncompatibleBasis {
                cell_id,
                field: field.to_owned(),
            }
        }
        ResidualClassReason::HeterogeneousBounds { cell_id } => {
            DecisionReason::ResidualHeterogeneousBounds { cell_id }
        }
        ResidualClassReason::InconsistentUnitContribution {
            cell_id,
            conflicting_unit_count,
        } => DecisionReason::ResidualInconsistentUnitContribution {
            cell_id,
            conflicting_unit_count,
        },
        ResidualClassReason::WorkBudgetExceeded {
            limit,
            observed,
            max,
        } => DecisionReason::ResidualWorkBudgetExceeded {
            limit: limit.to_owned(),
            observed,
            max,
        },
        ResidualClassReason::ArithmeticOverflow { context } => {
            DecisionReason::ResidualArithmeticOverflow {
                context: context.to_owned(),
            }
        }
    }
}

fn collect_unique_cell_digests<'a>(
    prefix: &str,
    exposure_id: &str,
    cells: &'a [CheckedCellContributions],
) -> Result<BTreeMap<&'a str, &'a str>, ReleaseEvaluationError> {
    let mut cell_digests = BTreeMap::new();
    for cell in cells {
        if cell_digests
            .insert(cell.cell_id(), cell.map_digest())
            .is_some()
        {
            return Err(ReleaseEvaluationError::DuplicateCandidateCell {
                scoped_id: format!("{prefix}:{exposure_id}:{}", cell.cell_id()),
            });
        }
    }
    Ok(cell_digests)
}

fn compute_witness_digest(
    witness_id: &str,
    exposure_id: &str,
    modeling: &PriorExposureModeling,
) -> Result<String, ReleaseEvaluationError> {
    let modeling_json = match modeling {
        PriorExposureModeling::RestrictedCells { cells, known_units } => {
            let cell_digests = collect_unique_cell_digests("prior", exposure_id, cells)?;
            json!({
                "kind": "restricted_cells",
                "cellMapDigests": cell_digests,
                "knownUnits": encode_known_units(known_units),
            })
        }
        PriorExposureModeling::DisclosedKnownUnits {
            known_units,
            auxiliary_cells,
        } => {
            let cell_digests =
                collect_unique_cell_digests("prior_aux", exposure_id, auxiliary_cells)?;
            json!({
                "kind": "disclosed_known_units",
                "knownUnits": encode_known_units(known_units),
                "auxiliaryCellDigests": cell_digests,
            })
        }
        PriorExposureModeling::UnrelatedToMeasure {
            attestation_id,
            attested_by,
            measure_name,
            unit_spec,
            time_basis,
            cut_digest,
        } => {
            validate_decision_id("attestationId", attestation_id)?;
            validate_decision_id("attestedBy", attested_by)?;
            validate_decision_id("measureName", measure_name)?;
            validate_decision_id("timeBasis", time_basis)?;
            validate_decision_id("cutDigest", cut_digest)?;
            json!({
                "kind": "unrelated_to_measure",
                "attestationId": attestation_id,
                "attestedBy": attested_by,
                "cutDigest": cut_digest,
                "measureName": measure_name,
                "timeBasis": time_basis,
                "unitSpec": {
                    "domain": unit_spec.domain(),
                    "keyFields": unit_spec.key_fields(),
                },
            })
        }
    };
    let payload = json!({
        "exposureId": exposure_id,
        "modeling": modeling_json,
        "version": EXPOSURE_WITNESS_DOMAIN,
        "witnessId": witness_id,
    });
    Ok(domain_digest_hex(EXPOSURE_WITNESS_DOMAIN, &payload)?)
}

fn encode_known_units(known_units: &[KnownUnitDisclosure]) -> Vec<serde_json::Value> {
    let mut entries: Vec<serde_json::Value> = known_units
        .iter()
        .map(|ku| {
            let comps: Vec<serde_json::Value> = ku
                .unit
                .components()
                .iter()
                .map(|c| match c {
                    UnitKeyValue::String(s) => json!({ "kind": "string", "value": s }),
                    UnitKeyValue::ExactInt(i) => {
                        json!({ "kind": "exact_int", "value": i.to_string() })
                    }
                    UnitKeyValue::Bool(b) => json!({ "kind": "bool", "value": b }),
                })
                .collect();
            json!({
                "domain": ku.unit.domain(),
                "components": comps,
                "knownContributionMinorUnits": ku.known_contribution_minor_units.map(|v| v.to_string()),
            })
        })
        .collect();
    entries.sort_by_key(std::string::ToString::to_string);
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publisher::authority::TrustedPolicyRegistry;
    use crate::publisher::history::{
        AudienceRecord, HistoryQueryRequest, HistoryResolutionOutcome, HistoryWatermarkCheck,
        LedgerPartition, OverlapIndex, OverlapIndexSpec, ProtectedHistoryLedger,
        SeparationEvidence, resolve_history_snapshot,
    };
    use crate::publisher::policy::{AnalysisLimits, ReleaseMode};

    fn unit_test_composition_input()
    -> Result<RestrictedCompositionInput, Box<dyn std::error::Error>> {
        Ok(RestrictedCompositionInput {
            cut_digest: "a".repeat(64),
            measure_name: "bonus_minor_units".to_owned(),
            time_basis: "EVENT_TIME".to_owned(),
            unit_spec: ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )?,
            candidate_cells: Vec::new(),
            additional_known_units: Vec::new(),
        })
    }

    #[test]
    fn ingest_prior_exposure_witnesses_rejects_blank_attestation_id_even_for_trusted_issuer()
    -> Result<(), Box<dyn std::error::Error>> {
        const TRUSTED_ISSUER: &str = "ken.policy-owner.synthetic/v1";
        const DOMAIN: &str = "comp.unit.test";
        const AUDIENCE: &str = "audience.unit.test";

        let authorizer = ReleaseAuthorizer::new(TrustedPolicyRegistry::new([TRUSTED_ISSUER]));
        let index = OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::new(),
            audiences: vec![AudienceRecord {
                audience_id: AUDIENCE.to_owned(),
                aliases: BTreeSet::new(),
                composition_domains: BTreeSet::from([DOMAIN.to_owned()]),
                collusion_groups: BTreeSet::new(),
                policy_namespaces: BTreeSet::from(["ns.unit".to_owned()]),
                separation: SeparationEvidence::VerifiedDisjoint {
                    attestation_id: "att.sep.1".to_owned(),
                    attested_by: TRUSTED_ISSUER.to_owned(),
                },
            }],
            edges: Vec::new(),
        })?;

        let comp_input = unit_test_composition_input()?;
        let blank_digest = "e".repeat(64);
        let witness = PriorExposureWitness {
            witness_id: "wit.blank.att".to_owned(),
            exposure_id: "exp.blank.att".to_owned(),
            witness_digest: blank_digest.clone(),
            modeling: PriorExposureModeling::UnrelatedToMeasure {
                attestation_id: "   ".to_owned(),
                attested_by: TRUSTED_ISSUER.to_owned(),
                measure_name: comp_input.measure_name.clone(),
                unit_spec: comp_input.unit_spec.clone(),
                time_basis: comp_input.time_basis.clone(),
                cut_digest: comp_input.cut_digest.clone(),
            },
        };

        let mut ledger = ProtectedHistoryLedger::new();
        let mut partition = LedgerPartition::empty(DOMAIN)?;
        partition.append(PriorExposureRecord {
            exposure_id: "exp.blank.att".to_owned(),
            domain_id: DOMAIN.to_owned(),
            sequence: 1,
            decision_id: "dec.blank.att".to_owned(),
            audience_id: AUDIENCE.to_owned(),
            policy_id: "policy.unit".to_owned(),
            policy_revision: 1,
            mode: ReleaseMode::FullDisclosure,
            kind: ExposureKind::FullDisclosure,
            artifact_name: "prior-blank-att.ken".to_owned(),
            byte_digest: "f".repeat(64),
            witness: WitnessAvailability::Present {
                witness_digest: blank_digest,
            },
            release_summary: None,
        })?;
        ledger.insert_partition(partition)?;

        let mut witness_store = ProtectedWitnessStore::new();
        witness_store.insert(witness)?;

        let hreq = HistoryQueryRequest {
            target_audience: AUDIENCE.to_owned(),
            policy_id: "policy.unit".to_owned(),
            policy_revision: 1,
            candidate_composition_domain: DOMAIN.to_owned(),
            candidate_artifact_name: "cand.ken".to_owned(),
            limits: AnalysisLimits {
                max_units: 1000,
                max_cells: 64,
                max_bytes: 1024 * 1024,
                max_work_steps: 10_000,
            },
            watermark_check: HistoryWatermarkCheck::LedgerOnly,
        };
        let HistoryResolutionOutcome::Resolved(snapshot) =
            resolve_history_snapshot(&index, &ledger, &hreq)?
        else {
            return Err("expected resolved history snapshot".into());
        };

        let mut modeled_cells = Vec::new();
        let mut known_units = Vec::new();
        let mut seen_scoped_ids = BTreeSet::new();
        let mut review_reasons = BTreeSet::new();
        ingest_prior_exposure_witnesses(
            &snapshot,
            &comp_input,
            &authorizer,
            &witness_store,
            &mut modeled_cells,
            &mut known_units,
            &mut seen_scoped_ids,
            &mut review_reasons,
        )?;

        assert!(
            review_reasons.iter().any(|r| matches!(
                r,
                DecisionReason::ExposureWitnessMismatch { exposure_id, .. }
                    if exposure_id == "exp.blank.att"
            )),
            "expected ExposureWitnessMismatch for blank attestation_id, got {review_reasons:?}"
        );
        Ok(())
    }
}
