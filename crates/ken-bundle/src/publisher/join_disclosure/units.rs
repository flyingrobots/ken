//! Protected-unit accounting for joined restricted outputs (`RFC 11` §J01, `RFC 12` §4, `V08`).
//!
//! Accounts for repeated buyers or entities strictly by distinct [`ProtectionUnitSpec`]
//! (never by joined row count), and fails closed with [`ReleaseVerdict::Review`] whenever
//! a relation lacks a declared `privacyUnit` or any contributing row carries a `NULL` or
//! unresolved unit mapping.

use ken_catalog::{CheckedCatalogPair, EvidenceRole};
use ken_exec::JoinMatchState;

use super::super::authority::{PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseVerdict};
use super::super::inventory::SourceFieldRef;
use super::super::linkage::classify_source_field;
use super::super::policy::{FieldClassification, ReleasePolicy};
use super::super::unit_resolution::{
    CellResolutionRequest, ContributionRecord, PreaggregationMode, ProtectionUnitSpec,
    SourceFanout, UnitMapping, UnitResolutionError, UnitResolutionOutcome, UnitResolutionReason,
    resolve_cell_contributions,
};

/// One private contributing row in a candidate joined restricted-sum cell (`V08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedUnitRow {
    /// Left Silver relation grain identifier (e.g. order ID) preserved across the join.
    pub left_grain_id: String,
    /// Mapping from this joined row to the declared protection unit (`NULL` or `Unresolved` -> `Review`).
    pub mapping: UnitMapping,
    /// Exact integer minor-unit contribution of this row.
    pub contribution_minor_units: i128,
    /// Known source or join fan-out annotation (`KnownFanout` -> `Deny`).
    pub source_fanout: SourceFanout,
    /// Optional explicit match state from `V04`/`V06` execution (`Matched` vs `Unmatched`).
    pub match_state: Option<JoinMatchState>,
}

/// Private specification for resolving one joined candidate cell into distinct protected units (`V08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedCellResolutionSpec {
    /// Candidate cell identifier.
    pub cell_id: String,
    /// Exact committed cut digest pinning the frozen population.
    pub cut_digest: String,
    /// Exact additive integer measure name (e.g. `"cents"`).
    pub measure_name: String,
    /// Single declared time basis (e.g. `"EVENT_TIME"`).
    pub time_basis: String,
    /// Left Silver relation participating in the join.
    pub left_relation: String,
    /// Right Silver relation participating in the join.
    pub right_relation: String,
    /// Optional explicit protection-unit spec; when `None`, derived from `left_relation`'s
    /// `privacyUnit` in `ken.evidence-catalog/v1` (missing `privacyUnit` -> `Review`).
    pub unit_spec: Option<ProtectionUnitSpec>,
    /// Whether certified per-unit summation across distinct input grains is authorized.
    pub preaggregation: PreaggregationMode,
    /// Private joined rows contributing to this candidate cell.
    pub rows: Vec<JoinedUnitRow>,
}

/// Resolves a joined candidate exact-sum cell to distinct protected units (`RFC 11` §J01,
/// `RFC 12` §4, `V08`).
///
/// Guarantees:
/// - Repeated buyers/entities (e.g. two orders for buyer `A`) count as **1** distinct
///   protected unit, never 2 rows, and cannot satisfy `min_distinct_units = 2`.
/// - Missing catalog `privacyUnit`, `NULL` unit key components, or `UnitMapping::Unresolved`
///   yield [`ReleaseVerdict::Review`] (fail-closed, zero delivered bytes).
/// - Known fan-out, uncertified duplicate unit contributions, out-of-range contributions,
///   or insufficient distinct protected units yield [`ReleaseVerdict::Deny`].
///
/// # Errors
///
/// Returns [`UnitResolutionError`] only when structural configuration parameters (such as
/// empty identifiers or invalid policy configuration) are malformed.
pub fn resolve_joined_cell_units(
    policy: &ReleasePolicy,
    catalog_pair: &CheckedCatalogPair,
    spec: &JoinedCellResolutionSpec,
) -> Result<UnitResolutionOutcome, UnitResolutionError> {
    let Some(left_ev) = catalog_pair.relation_evidence(&spec.left_relation) else {
        return Ok(blocked_review(
            UnitResolutionReason::UnresolvedUnitMapping {
                detail: format!(
                    "left join relation {:?} not found in bound evidence catalog",
                    spec.left_relation
                ),
            },
        ));
    };
    let Some(right_ev) = catalog_pair.relation_evidence(&spec.right_relation) else {
        return Ok(blocked_review(
            UnitResolutionReason::UnresolvedUnitMapping {
                detail: format!(
                    "right join relation {:?} not found in bound evidence catalog",
                    spec.right_relation
                ),
            },
        ));
    };

    let right_has_non_public_fields = right_ev.fields.is_empty()
        || right_ev.fields.iter().any(|(field_id, f)| {
            if f.roles.is_empty() || f.roles.iter().any(|r| *r != EvidenceRole::Public) {
                return true;
            }
            let src = SourceFieldRef::new(&spec.right_relation, field_id);
            let (_roles, _domain, effective_class) =
                classify_source_field(catalog_pair, Some(policy), &src);
            effective_class != FieldClassification::Public
        });
    if right_ev.privacy_unit.is_none() && right_has_non_public_fields {
        return Ok(blocked_review(
            UnitResolutionReason::UnresolvedUnitMapping {
                detail: format!(
                    "non-public right join relation {:?} declares privacyUnit = null; unknown unit mapping requires Review",
                    spec.right_relation
                ),
            },
        ));
    }

    let Some(declared_privacy_unit) = &left_ev.privacy_unit else {
        return Ok(blocked_review(
            UnitResolutionReason::UnresolvedUnitMapping {
                detail: format!(
                    "left join relation {:?} declares privacyUnit = null; unknown unit mapping requires Review",
                    spec.left_relation
                ),
            },
        ));
    };
    let declared_spec = ProtectionUnitSpec::new(
        declared_privacy_unit.domain.clone(),
        declared_privacy_unit.key.clone(),
    )?;

    let resolved_unit_spec = match &spec.unit_spec {
        Some(provided) if *provided != declared_spec => {
            return Ok(blocked_review(
                UnitResolutionReason::UnresolvedUnitMapping {
                    detail: format!(
                        "supplied unit_spec ({:?}, {:?}) disagreed with catalog privacyUnit ({:?}, {:?}) on {:?}",
                        provided.domain(),
                        provided.key_fields(),
                        declared_spec.domain(),
                        declared_spec.key_fields(),
                        spec.left_relation
                    ),
                },
            ));
        }
        Some(provided) => provided.clone(),
        None => declared_spec,
    };

    let records: Vec<ContributionRecord> = spec
        .rows
        .iter()
        .map(|row| ContributionRecord {
            grain_id: row.left_grain_id.clone(),
            mapping: row.mapping.clone(),
            contribution_minor_units: row.contribution_minor_units,
            source_fanout: row.source_fanout.clone(),
        })
        .collect();

    let req = CellResolutionRequest::from_policy_and_catalog(
        policy,
        catalog_pair,
        &spec.left_relation,
        spec.cell_id.clone(),
        spec.cut_digest.clone(),
        spec.measure_name.clone(),
        spec.time_basis.clone(),
        resolved_unit_spec,
        spec.preaggregation.clone(),
        records,
    )?;

    resolve_cell_contributions(&req)
}

fn blocked_review(reason: UnitResolutionReason) -> UnitResolutionOutcome {
    UnitResolutionOutcome::Blocked {
        verdict: ReleaseVerdict::Review,
        reasons: vec![reason],
        public_status: PublicReleaseStatus::Blocked {
            code: RELEASE_BLOCKED_CODE,
        },
    }
}
