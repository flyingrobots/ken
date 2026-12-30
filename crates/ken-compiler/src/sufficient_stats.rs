//! Values-only exact sufficient-statistics rewrite, cohort schema, and plan specification (`F09`: `EF05`).
//!
//! This module owns:
//! - Static eligibility analysis and named rewrite ([`analyze_sufficient_stats_rewrite`])
//!   promoting exact `AVG`/`SUM`/`COUNT` queries under `bunny.exact/v1` and values-only
//!   observations (`Values`, `RowMultiplicity`, `RowOrder`) to a preferred
//!   [`PlanStrategy::SufficientStatistics`] alternative while always preserving the
//!   complete-scan fallback (`PartitionedCoverage` / `FullScan`).
//! - Strict fail-closed refusal of non-exact (`ken.binary64.finite/v1`) reductions,
//!   lineage/explanation/resolution-history observations, finalized rates/means
//!   (`MeasureLaw::Ratio`), non-additive measures, order statistics (`MEDIAN`),
//!   `MIN`/`MAX`, widened pre-group predicates, and unsupported plan shapes.
//! - Content-addressed cohort summary records ([`SufficientStatsCohort`],
//!   [`canonical_sufficient_stats_cohort_digest_hex`]) that carry exact partial sums,
//!   exact non-null counts, total row counts (preserving empty vs all-`NULL` groups),
//!   units/currencies, and explicit disjointness provenance.
//! - Canonical output schema derivation ([`derive_query_output_schema`]) for
//!   `ken.observed-values/v1` typed observation comparison.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{
    CanonError, ExactInt, ExactRational, canonicalize_value_jcs, decode_exact_int,
    decode_exact_rational, domain_digest_hex, encode_exact_int, encode_exact_rational,
};
use ken_numeric::EXACT_PROFILE_ID;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::domain::{
    DomainBudget, DomainError, DomainNormalization, DomainSatisfiability, solve_query_demand,
};
use crate::evidence::limits::{EvidenceLimits, check_count_limit};
use crate::evidence::subject::{validate_identifier, validate_optional_currency};
use crate::evidence::{
    CanonicalValue, CompletenessKind, DEFAULT_EVIDENCE_RULESET_VERSION, EVIDENCE_FOOTPRINT_DOMAIN,
    EVIDENCE_REQUIREMENT_DOMAIN, EvidenceError, EvidenceFootprint, EvidenceRequirement,
    ObservationKind, ObservedColumn, OperationKind, OrderSemantics, PlanAlternative, PlanStrategy,
    PopulationDomain, RequirementQualifiers, derive_requirement_id, footprint_digest_hex,
    validate_evidence_footprint,
};
use crate::footprint::{FootprintRequest, OperatorKind};
use crate::ir::{AggregateOp, Expr, Layer, QueryIr, QueryNode, SemanticType};
use crate::typecheck::{FieldMeta, MeasureLaw, RelationMeta, TemporalRole, ZeroDenominatorPolicy};

/// Named compiler rewrite rule identifier for exact values-only sufficient statistics (`EF05`).
pub const SUFFICIENT_STATS_REWRITE_RULE_ID: &str = "ken.rewrite.sufficient-statistics-exact/v1";

/// Format tag and canonical digest domain for content-addressed sufficient-statistics cohorts.
pub const SUFFICIENT_STATS_COHORT_DOMAIN: &str = "ken.sufficient-stats-cohort/v1";

/// Canonical `PlanAlternative::alternative_id` emitted by the F09 rewrite.
pub const SUFFICIENT_STATS_ALT_ID: &str = "alt-sufficient-statistics";

/// Default maximum disjoint cohort payloads accepted by one sufficient-statistics evaluation.
pub const DEFAULT_MAX_COHORTS: usize = 256;

/// Default maximum distinct groups retained across cohorts during sufficient-statistics evaluation.
pub const DEFAULT_MAX_COHORT_GROUPS: usize = 4_096;

/// Explicit policy controlling whether the named sufficient-statistics rewrite is enabled (`F09`).
///
/// Disabling the rewrite preserves full-scan and partitioned-coverage fallbacks without
/// altering v1 query semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SufficientStatsRewritePolicy {
    /// Disable the rewrite; consider only complete-row fallback alternatives.
    #[default]
    Disabled,
    /// Attempt the named values-only exact sufficient-statistics rewrite ahead of fallbacks.
    Enabled,
}

/// Errors produced during sufficient-statistics rewrite analysis or cohort validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SufficientStatsError {
    /// Underlying F02/F03 demand normalization failed.
    #[error("demand normalization failed during sufficient-statistics analysis: {0}")]
    Domain(#[from] DomainError),
    /// Underlying RFC 10 evidence record validation failed.
    #[error("evidence validation failed during sufficient-statistics analysis: {0}")]
    Evidence(#[from] EvidenceError),
    /// Canonical JSON / JCS digesting failed.
    #[error("canonical encoding failed for sufficient-statistics record: {0}")]
    Canon(#[from] CanonError),
    /// Query references an unknown relation or field in the catalog.
    #[error("unknown catalog item {name:?} ({context})")]
    UnknownCatalogItem {
        /// Context describing the lookup.
        context: &'static str,
        /// Missing relation or field identifier.
        name: String,
    },
    /// Cohort payload violated structural, numeric, unit, or disjointness invariants.
    #[error("invalid sufficient-statistics cohort {segment_id:?}: {reason}")]
    InvalidCohort {
        /// Offending segment identifier.
        segment_id: String,
        /// Actionable diagnostic reason.
        reason: String,
    },
}

/// Typed reason a query is ineligible for the values-only exact sufficient-statistics rewrite.
///
/// Ineligible queries remain eligible for complete-scan / partitioned-coverage admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum SufficientStatsRefusal {
    /// Sufficient-statistics rewrite was explicitly disabled by policy.
    RewriteDisabled,
    /// Analytical operation is not a plain [`OperationKind::Query`].
    UnsupportedOperation {
        /// Rejected operation kind.
        operation: OperationKind,
    },
    /// Numeric profile is not `bunny.exact/v1` (e.g. `ken.binary64.finite/v1` cannot be regrouped).
    NonExactNumericProfile {
        /// Observed non-exact numeric profile identifier.
        profile_id: String,
    },
    /// Requested observations include lineage, explanation, or resolution history.
    NonValuesOnlyObservation {
        /// First non-values-only observation encountered.
        observation: ObservationKind,
    },
    /// Plan contains no `Group` aggregation operator.
    NoGroupOperator,
    /// Plan contains nested `Group` operators outside conservative v1 rewrite scope.
    NestedGroupNotSupported,
    /// Plan places an unsupported operator (such as `Sort` or `Limit`) below `Group`.
    UnsupportedPreGroupOperator {
        /// Operator kind found below `Group`.
        operator: OperatorKind,
    },
    /// A pre-group `Filter` predicate was widened and cannot be discharged by cohort domains alone.
    WidenedPreGroupPredicate {
        /// IR path of the widened filter predicate.
        ir_path: String,
    },
    /// A `Group` key expression is not a direct base column reference.
    NonFieldGroupKey {
        /// Group key alias.
        alias: String,
    },
    /// A `Group` measure uses an aggregate operator unsupported by exact sum/count statistics.
    UnsupportedAggregateOp {
        /// Measure alias.
        alias: String,
        /// Unsupported aggregate operator (e.g. `Median`, `Min`, `Max`).
        op: AggregateOp,
    },
    /// A `Group` measure aggregates a finalized rate/mean column (`MeasureLaw::Ratio`).
    FinalizedRateOrMeanMeasure {
        /// Measure alias.
        alias: String,
        /// Catalog field identifier with `MeasureLaw::Ratio`.
        field_id: String,
    },
    /// A `Group` measure sums or averages a field that is not additive across collapsed dimensions.
    NonAdditiveMeasure {
        /// Measure alias.
        alias: String,
        /// Catalog field identifier.
        field_id: String,
        /// Collapsed grain dimensions missing from `additive_across`.
        collapsed: Vec<String>,
    },
    /// A `Group` measure operand is not a direct base column reference.
    UnsupportedMeasureExpr {
        /// Measure alias.
        alias: String,
    },
    /// A `Group` measure operand has a non-exact semantic type (e.g. `Binary64Finite`).
    UnsupportedMeasureType {
        /// Measure alias.
        alias: String,
        /// Observed semantic type.
        semantic_type: SemanticType,
    },
    /// Plan contains an unordered `Limit` above `Group`.
    UnorderedLimit,
    /// Scan demand is statically unsatisfiable (handled directly by fallback).
    UnsatisfiableDemand,
}

/// Exact sufficient-statistics aggregation rule for one measure in a [`SufficientStatsRewritePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum SufficientStatsMeasureKind {
    /// `COUNT(*)` — sum cohort group `row_count` values (`0` on empty ungrouped input).
    CountStar,
    /// `COUNT(field)` — sum cohort group `non_null_count` values for `field_id`.
    #[serde(rename_all = "camelCase")]
    CountField {
        /// Base scanned field identifier.
        field_id: String,
    },
    /// `SUM(field)` — sum exact `partial_sum` values; emit `NULL` if total `non_null_count == 0`.
    #[serde(rename_all = "camelCase")]
    SumExact {
        /// Base scanned field identifier.
        field_id: String,
        /// Expected exact input semantic type (`ExactInt` or `ExactRational`).
        input_semantic_type: SemanticType,
        /// Expected physical or logical unit.
        unit: String,
        /// Optional expected ISO-4217 currency code.
        currency: Option<String>,
    },
    /// `AVG(field)` — divide summed exact `partial_sum` by summed `non_null_count`
    /// (`NULL` under [`ZeroDenominatorPolicy::Null`] when total `non_null_count == 0`).
    #[serde(rename_all = "camelCase")]
    AvgExact {
        /// Base scanned field identifier.
        field_id: String,
        /// Expected exact input semantic type (`ExactInt` or `ExactRational`).
        input_semantic_type: SemanticType,
        /// Expected physical or logical unit.
        unit: String,
        /// Optional expected ISO-4217 currency code.
        currency: Option<String>,
        /// Policy applied when combined `non_null_count == 0`.
        zero_denominator: ZeroDenominatorPolicyWire,
    },
}

/// Serializable mirror of [`ZeroDenominatorPolicy`] for canonical rewrite commitments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ZeroDenominatorPolicyWire {
    /// Emit SQL `NULL` when total denominator is zero.
    Null,
}

impl From<ZeroDenominatorPolicy> for ZeroDenominatorPolicyWire {
    fn from(policy: ZeroDenominatorPolicy) -> Self {
        match policy {
            ZeroDenominatorPolicy::Null => Self::Null,
        }
    }
}

/// Rewritten measure descriptor bound inside [`SufficientStatsRewritePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SufficientStatsMeasureSpec {
    /// Output alias produced by the `Group` node.
    pub alias: String,
    /// Exact sufficient-statistics combination rule.
    pub kind: SufficientStatsMeasureKind,
    /// Declared semantic output type of this measure.
    pub output_semantic_type: SemanticType,
}

/// Grouping key descriptor bound inside [`SufficientStatsRewritePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SufficientStatsGroupKeySpec {
    /// Output alias produced by the `Group` node.
    pub alias: String,
    /// Base scanned column name.
    pub base_field_id: String,
    /// Declared semantic value type.
    pub semantic_type: SemanticType,
    /// Optional physical or logical unit.
    pub unit: Option<String>,
    /// Optional ISO-4217 currency code.
    pub currency: Option<String>,
    /// Optional temporal role.
    pub temporal_role: Option<TemporalRole>,
}

/// Approved values-only exact sufficient-statistics rewrite specification bound into
/// `CheckedExecutionContext` when `PlanStrategy::SufficientStatistics` is selected (`F09`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SufficientStatsRewritePlan {
    /// Named rewrite rule identifier (`ken.rewrite.sufficient-statistics-exact/v1`).
    pub rule_id: String,
    /// Canonical lowercase 64-hex SHA-256 commitment over all semantic rewrite fields.
    pub rewrite_digest: String,
    /// Canonical lowercase 64-hex `data-query-ir/v1` digest of the rewritten query.
    pub query_ir_digest: String,
    /// Scanned catalog relation name.
    pub relation: String,
    /// Scanned analytical layer.
    pub layer: Layer,
    /// Ordered grain dimensions of `relation`.
    pub grain: Vec<String>,
    /// Ordered grouping keys of the rewritten `Group` node (empty for global aggregate).
    pub group_keys: Vec<SufficientStatsGroupKeySpec>,
    /// Ordered rewritten measures of the `Group` node.
    pub measures: Vec<SufficientStatsMeasureSpec>,
    /// Canonical sorted base field IDs requiring `(partial_sum, non_null_count)` cohort stats.
    pub required_stat_fields: Vec<String>,
    /// IR path of the rewritten `Group` operator.
    pub group_ir_path: String,
    /// Normalized population domain covered by disjoint cohorts.
    pub demand_domain: PopulationDomain,
    /// Exact typed output schema for `ken.observed-values/v1`.
    pub output_schema: Vec<ObservedColumn>,
    /// Declared output ordering semantics for `ken.observed-values/v1`.
    pub order_semantics: OrderSemantics,
}

/// Outcome of attempting the named values-only sufficient-statistics rewrite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[must_use]
pub enum SufficientStatsRewriteOutcome {
    /// Query is eligible; [`PlanStrategy::SufficientStatistics`] alternative was emitted.
    Eligible(Box<SufficientStatsRewritePlan>),
    /// Query is ineligible for the shortcut; complete-scan fallbacks remain intact.
    Refused(SufficientStatsRefusal),
}

impl SufficientStatsRewriteOutcome {
    /// Borrows the approved [`SufficientStatsRewritePlan`] iff eligible.
    #[must_use]
    pub fn as_eligible(&self) -> Option<&SufficientStatsRewritePlan> {
        match self {
            Self::Eligible(plan) => Some(plan.as_ref()),
            Self::Refused(_) => None,
        }
    }
}

/// Complete F09 rewrite analysis pairing F03 demand normalization with the rewritten
/// (or fallback-preserved) canonical `ken.evidence-footprint/v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SufficientStatsRewriteAnalysis {
    /// Underlying F02/F03 demand normalization.
    pub normalization: DomainNormalization,
    /// Rewrite eligibility verdict and plan specification.
    pub rewrite: SufficientStatsRewriteOutcome,
    /// Canonical `ken.evidence-footprint/v1` (with `alt-sufficient-statistics` prepended
    /// when eligible, and fallback alternatives always retained).
    pub footprint: EvidenceFootprint,
    /// Lowercase 64-hex SHA-256 canonical digest of `footprint`.
    pub footprint_digest: String,
}

/// Exact partial sum value carried inside a [`CohortMeasureStat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum ExactPartialSum {
    /// Arbitrary-precision exact signed integer partial sum.
    ExactInt {
        /// Canonical exact integer.
        #[serde(with = "serde_exact_int")]
        value: ExactInt,
    },
    /// Arbitrary-precision reduced exact rational partial sum.
    ExactRational {
        /// Canonical reduced exact rational.
        #[serde(with = "serde_exact_rational")]
        value: ExactRational,
    },
}

mod serde_exact_int {
    use super::{
        Deserialize, Deserializer, ExactInt, Serialize, Serializer, Value, decode_exact_int,
        encode_exact_int,
    };

    pub(super) fn serialize<S: Serializer>(val: &ExactInt, ser: S) -> Result<S::Ok, S::Error> {
        encode_exact_int(val).serialize(ser)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<ExactInt, D::Error> {
        let v = Value::deserialize(de)?;
        decode_exact_int(&v).map_err(serde::de::Error::custom)
    }
}

mod serde_opt_exact_int {
    use super::{
        Deserialize, Deserializer, ExactInt, Serialize, Serializer, Value, decode_exact_int,
        encode_exact_int,
    };

    #[expect(
        clippy::ref_option,
        reason = "serde `with` serialize signature requires `&FieldType`"
    )]
    pub(super) fn serialize<S: Serializer>(
        val: &Option<ExactInt>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(i) => encode_exact_int(i).serialize(ser),
            None => ser.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<ExactInt>, D::Error> {
        let opt = Option::<Value>::deserialize(de)?;
        opt.map(|v| decode_exact_int(&v).map_err(serde::de::Error::custom))
            .transpose()
    }
}

mod serde_exact_rational {
    use super::{
        Deserialize, Deserializer, ExactRational, Serialize, Serializer, Value,
        decode_exact_rational, encode_exact_rational,
    };

    pub(super) fn serialize<S: Serializer>(val: &ExactRational, ser: S) -> Result<S::Ok, S::Error> {
        encode_exact_rational(val).serialize(ser)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<ExactRational, D::Error> {
        let v = Value::deserialize(de)?;
        decode_exact_rational(&v).map_err(serde::de::Error::custom)
    }
}

impl ExactPartialSum {
    fn to_wire_json(&self) -> Value {
        match self {
            Self::ExactInt { value } => json!({
                "kind": "exactInt",
                "value": encode_exact_int(value),
            }),
            Self::ExactRational { value } => json!({
                "kind": "exactRational",
                "value": encode_exact_rational(value),
            }),
        }
    }

    /// Returns `true` when this partial sum equals exact zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        match self {
            Self::ExactInt { value } => value.as_str() == "0",
            Self::ExactRational { value } => value.num() == "0",
        }
    }
}

/// Representation of one summarized measure inside a cohort group (`EF05`).
///
/// Explicitly separates lawful exact sufficient statistics (`ExactSumAndCount`) from
/// forbidden finalized rates/means (`FinalizedMeanOnly`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum CohortMeasureStat {
    /// Lawful exact partial sum and exact non-null count.
    #[serde(rename_all = "camelCase")]
    ExactSumAndCount {
        /// Exact partial sum (`None` iff `non_null_count == 0`, `Some` iff `non_null_count > 0`).
        partial_sum: Option<ExactPartialSum>,
        /// Exact non-negative non-null count (`None` triggers fail-closed missing-denominator refusal).
        #[serde(default, with = "serde_opt_exact_int")]
        non_null_count: Option<ExactInt>,
        /// Physical or logical unit of the summarized column.
        unit: String,
        /// Optional 3-letter uppercase ISO-4217 currency code.
        currency: Option<String>,
    },
    /// Unlawful finalized mean/rate without sufficient statistics (always refused by F09).
    #[serde(rename_all = "camelCase")]
    FinalizedMeanOnly {
        /// Precomputed finalized mean value.
        mean: CanonicalValue,
        /// Physical or logical unit.
        unit: String,
        /// Optional ISO-4217 currency code.
        currency: Option<String>,
    },
}

/// Per-group exact sufficient statistics inside one [`SufficientStatsCohort`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CohortGroupStats {
    /// Group key values keyed by base field/alias name (empty map for ungrouped global totals).
    pub group_keys: BTreeMap<String, CanonicalValue>,
    /// Exact total row count in this group within this cohort (`>= 0`).
    /// Preserves the distinction between an empty group (`row_count == 0`) and an all-NULL group
    /// (`row_count > 0`, `non_null_count == 0`).
    #[serde(with = "serde_exact_int")]
    pub row_count: ExactInt,
    /// Per-base-field sufficient statistics keyed by base `field_id`.
    pub field_stats: BTreeMap<String, CohortMeasureStat>,
}

/// Explicit disjointness provenance carried by a [`SufficientStatsCohort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CohortDisjointness {
    /// Cohort population is explicitly declared and proven disjoint via its verified domain.
    ProvenDisjointDomain,
    /// Overlap with other cohorts is unknown or unverified (fail-closed refusal).
    UnknownOverlap,
}

/// Content-addressed sufficient-statistics cohort payload bound to one manifest segment (`EF05`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SufficientStatsCohort {
    /// Format tag (must equal [`SUFFICIENT_STATS_COHORT_DOMAIN`]).
    pub format: String,
    /// Segment identifier matching the manifest [`crate::evidence::SegmentDescriptor::segment_id`].
    pub segment_id: String,
    /// Catalog relation name summarized by this cohort.
    pub relation: String,
    /// Analytical layer summarized by this cohort.
    pub layer: Layer,
    /// Exact population domain covered by this cohort.
    pub domain: PopulationDomain,
    /// Disjointness provenance (must be [`CohortDisjointness::ProvenDisjointDomain`]).
    pub disjointness: CohortDisjointness,
    /// Per-group exact sufficient statistics within this cohort.
    pub groups: Vec<CohortGroupStats>,
    /// Optional cohort-level evidence reference identifiers (distinct from raw source lineage).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cohort_evidence_refs: Vec<String>,
}

/// Runs F02/F03 demand normalization and evaluates the named values-only exact
/// sufficient-statistics rewrite under `policy` (`F09`: `EF05`).
///
/// When `policy == SufficientStatsRewritePolicy::Enabled` and every precondition holds,
/// emits a canonical `ken.evidence-footprint/v1` with [`SUFFICIENT_STATS_ALT_ID`]
/// (`PlanStrategy::SufficientStatistics`) preferred ahead of `PartitionedCoverage` /
/// `FullScan` fallbacks. Otherwise preserves the F03 fallback footprint unchanged.
///
/// # Errors
///
/// Returns [`SufficientStatsError`] if F02/F03 validation, schema derivation, or RFC 10
/// footprint validation fails.
pub fn analyze_sufficient_stats_rewrite(
    ir: &QueryIr,
    request: &FootprintRequest<'_>,
    budget: &DomainBudget,
    policy: SufficientStatsRewritePolicy,
) -> Result<SufficientStatsRewriteAnalysis, SufficientStatsError> {
    let normalization = solve_query_demand(ir, request, budget)?;
    let rewrite = evaluate_rewrite_eligibility(ir, request, &normalization, policy)?;

    let (footprint, footprint_digest) = match &rewrite {
        SufficientStatsRewriteOutcome::Eligible(plan) => {
            build_augmented_footprint(&normalization, plan, request)?
        }
        SufficientStatsRewriteOutcome::Refused(_) => (
            normalization.footprint.clone(),
            normalization.footprint_digest.clone(),
        ),
    };

    Ok(SufficientStatsRewriteAnalysis {
        normalization,
        rewrite,
        footprint,
        footprint_digest,
    })
}

/// Derives the canonical ordered [`ObservedColumn`] output schema of a typed `data-query-ir/v1`
/// query against `catalog` and optional `field_types` overrides (`ken.observed-values/v1`).
///
/// # Errors
///
/// Returns [`SufficientStatsError`] if a referenced relation or field is absent from `catalog`.
pub fn derive_query_output_schema(
    ir: &QueryIr,
    catalog: &BTreeMap<String, RelationMeta>,
    field_types: &BTreeMap<(String, String), SemanticType>,
) -> Result<Vec<ObservedColumn>, SufficientStatsError> {
    let observed_types = collect_ir_field_types(&ir.root, catalog)?;
    derive_node_output_schema(&ir.root, catalog, &observed_types, field_types)
}

/// Validates structural invariants of a [`SufficientStatsCohort`] payload under `limits`.
///
/// Note: allows `FinalizedMeanOnly`, `UnknownOverlap`, or `non_null_count: None` to be
/// digest-addressed so manifests and stores can bind candidate payloads while execution
/// refuses them fail-closed with specific runtime diagnostics. Structural corruption
/// (empty identifiers, bad format, negative counts, NUL bytes, limit overrun) is rejected here.
///
/// # Errors
///
/// Returns [`SufficientStatsError`] on structural or limit violations.
pub fn validate_sufficient_stats_cohort(
    cohort: &SufficientStatsCohort,
    limits: &EvidenceLimits,
) -> Result<(), SufficientStatsError> {
    if cohort.format != SUFFICIENT_STATS_COHORT_DOMAIN {
        return Err(SufficientStatsError::InvalidCohort {
            segment_id: cohort.segment_id.clone(),
            reason: format!(
                "unsupported cohort format {:?}; expected {:?}",
                cohort.format, SUFFICIENT_STATS_COHORT_DOMAIN
            ),
        });
    }
    validate_identifier(&cohort.segment_id, "cohort.segmentId", limits)?;
    validate_identifier(&cohort.relation, "cohort.relation", limits)?;
    check_count_limit(
        "maxObservedRows",
        "cohort.groups",
        cohort.groups.len(),
        limits.max_observed_rows,
    )?;

    for (idx, group) in cohort.groups.iter().enumerate() {
        if group.row_count.as_str().starts_with('-') {
            return Err(SufficientStatsError::InvalidCohort {
                segment_id: cohort.segment_id.clone(),
                reason: format!("group[{idx}] rowCount must not be negative"),
            });
        }
        for (k, v) in &group.group_keys {
            validate_identifier(k, "cohort.groupKey", limits)?;
            let _ = v.to_wire_json("cohort.groupKeyValue")?;
        }
        for (field_id, stat) in &group.field_stats {
            validate_identifier(field_id, "cohort.fieldId", limits)?;
            match stat {
                CohortMeasureStat::ExactSumAndCount { unit, currency, .. } => {
                    validate_identifier(unit, "cohort.unit", limits)?;
                    validate_optional_currency(currency.as_deref(), "cohort.currency")?;
                }
                CohortMeasureStat::FinalizedMeanOnly {
                    mean,
                    unit,
                    currency,
                } => {
                    let _ = mean.to_wire_json("cohort.mean")?;
                    validate_identifier(unit, "cohort.unit", limits)?;
                    validate_optional_currency(currency.as_deref(), "cohort.currency")?;
                }
            }
        }
    }
    for ev in &cohort.cohort_evidence_refs {
        validate_identifier(ev, "cohort.cohortEvidenceRef", limits)?;
    }
    Ok(())
}

/// Computes the canonical `ken.sufficient-stats-cohort/v1` SHA-256 hex digest and JCS byte
/// length of `cohort` (order-independent over `groups` and `cohort_evidence_refs`).
///
/// # Errors
///
/// Returns [`SufficientStatsError`] if validation or canonical JCS serialization fails.
pub fn canonical_sufficient_stats_cohort_digest_hex(
    cohort: &SufficientStatsCohort,
) -> Result<(String, u64), SufficientStatsError> {
    validate_sufficient_stats_cohort(cohort, &EvidenceLimits::DEFAULT)?;

    let mut group_entries: Vec<(Vec<u8>, Value)> = Vec::with_capacity(cohort.groups.len());
    for group in &cohort.groups {
        let mut keys_obj = Map::new();
        for (k, v) in &group.group_keys {
            keys_obj.insert(k.clone(), v.to_wire_json(k)?);
        }
        let mut stats_obj = Map::new();
        for (field_id, stat) in &group.field_stats {
            let stat_val = match stat {
                CohortMeasureStat::ExactSumAndCount {
                    partial_sum,
                    non_null_count,
                    unit,
                    currency,
                } => json!({
                    "currency": currency,
                    "kind": "exactSumAndCount",
                    "nonNullCount": non_null_count.as_ref().map(encode_exact_int),
                    "partialSum": partial_sum.as_ref().map(ExactPartialSum::to_wire_json),
                    "unit": unit,
                }),
                CohortMeasureStat::FinalizedMeanOnly {
                    mean,
                    unit,
                    currency,
                } => json!({
                    "currency": currency,
                    "kind": "finalizedMeanOnly",
                    "mean": mean.to_wire_json("mean")?,
                    "unit": unit,
                }),
            };
            stats_obj.insert(field_id.clone(), stat_val);
        }
        let group_val = json!({
            "fieldStats": Value::Object(stats_obj),
            "groupKeys": Value::Object(keys_obj),
            "rowCount": encode_exact_int(&group.row_count),
        });
        let bytes = canonicalize_value_jcs(&group_val)?;
        group_entries.push((bytes, group_val));
    }
    group_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let ev_refs: BTreeSet<&str> = cohort
        .cohort_evidence_refs
        .iter()
        .map(String::as_str)
        .collect();
    let payload = json!({
        "cohortEvidenceRefs": ev_refs.into_iter().collect::<Vec<_>>(),
        "disjointness": cohort.disjointness,
        "domain": cohort.domain,
        "format": cohort.format,
        "groups": group_entries.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
        "layer": cohort.layer,
        "relation": cohort.relation,
        "segmentId": cohort.segment_id,
    });
    let payload_bytes = canonicalize_value_jcs(&payload)?;
    let digest = domain_digest_hex(SUFFICIENT_STATS_COHORT_DOMAIN, &payload)?;
    let byte_len =
        u64::try_from(payload_bytes.len()).map_err(|_| SufficientStatsError::InvalidCohort {
            segment_id: cohort.segment_id.clone(),
            reason: "cohort payload byte length exceeded u64".to_owned(),
        })?;
    Ok((digest, byte_len))
}

// ---------------------------------------------------------------------------
// Internal eligibility checks & footprint augmentation
// ---------------------------------------------------------------------------

struct ExtractedGroupPlan<'a> {
    group_ir_path: String,
    keys: &'a [crate::ir::GroupKey],
    measures: &'a [crate::ir::Measure],
    has_post_group_sort: bool,
    has_post_group_limit: bool,
}

fn check_rewrite_preconditions(
    ir: &QueryIr,
    request: &FootprintRequest<'_>,
    norm: &DomainNormalization,
    policy: SufficientStatsRewritePolicy,
) -> Option<SufficientStatsRefusal> {
    if policy == SufficientStatsRewritePolicy::Disabled {
        return Some(SufficientStatsRefusal::RewriteDisabled);
    }
    if request.operation != OperationKind::Query {
        return Some(SufficientStatsRefusal::UnsupportedOperation {
            operation: request.operation,
        });
    }
    if ir.numeric_profile != EXACT_PROFILE_ID {
        return Some(SufficientStatsRefusal::NonExactNumericProfile {
            profile_id: ir.numeric_profile.clone(),
        });
    }
    for &obs in &request.requested_observations {
        if !is_values_only_observation(obs) {
            return Some(SufficientStatsRefusal::NonValuesOnlyObservation { observation: obs });
        }
    }
    if norm.analysis.has_unordered_limit {
        return Some(SufficientStatsRefusal::UnorderedLimit);
    }
    if !matches!(
        norm.scan_demand.satisfiability,
        DomainSatisfiability::Satisfiable
    ) {
        return Some(SufficientStatsRefusal::UnsatisfiableDemand);
    }
    for res in &norm.scan_demand.residual_predicates {
        if !res.post_group && res.widened {
            return Some(SufficientStatsRefusal::WidenedPreGroupPredicate {
                ir_path: res.ir_path.clone(),
            });
        }
    }
    None
}

fn evaluate_rewrite_eligibility(
    ir: &QueryIr,
    request: &FootprintRequest<'_>,
    norm: &DomainNormalization,
    policy: SufficientStatsRewritePolicy,
) -> Result<SufficientStatsRewriteOutcome, SufficientStatsError> {
    if let Some(refusal) = check_rewrite_preconditions(ir, request, norm, policy) {
        return Ok(SufficientStatsRewriteOutcome::Refused(refusal));
    }

    let extracted = match extract_single_group_plan(&ir.root, "$.root") {
        Ok(g) => g,
        Err(refusal) => return Ok(SufficientStatsRewriteOutcome::Refused(refusal)),
    };

    let rel_meta = request
        .catalog
        .get(&norm.scan_demand.relation)
        .ok_or_else(|| SufficientStatsError::UnknownCatalogItem {
            context: "relation",
            name: norm.scan_demand.relation.clone(),
        })?;

    let (group_keys, grouped_base_fields) =
        match build_group_key_specs(extracted.keys, rel_meta, &request.field_types) {
            Ok(v) => v,
            Err(refusal) => return Ok(SufficientStatsRewriteOutcome::Refused(refusal)),
        };

    let collapsed: Vec<String> = rel_meta
        .grain
        .iter()
        .filter(|dim| !grouped_base_fields.contains(*dim))
        .cloned()
        .collect();

    let (measures, required_stat_fields) = match build_measure_specs(
        extracted.measures,
        rel_meta,
        &collapsed,
        &request.field_types,
    ) {
        Ok(v) => v,
        Err(refusal) => return Ok(SufficientStatsRewriteOutcome::Refused(refusal)),
    };

    let output_schema = derive_query_output_schema(ir, request.catalog, &request.field_types)?;
    let order_semantics = if extracted.has_post_group_sort
        || extracted.has_post_group_limit
        || request
            .requested_observations
            .contains(&ObservationKind::RowOrder)
    {
        OrderSemantics::Ordered
    } else {
        OrderSemantics::UnorderedBag
    };

    let mut plan = SufficientStatsRewritePlan {
        rule_id: SUFFICIENT_STATS_REWRITE_RULE_ID.to_owned(),
        rewrite_digest: String::new(),
        query_ir_digest: norm.footprint.query_ir_digest.clone(),
        relation: norm.scan_demand.relation.clone(),
        layer: norm.scan_demand.layer,
        grain: norm.scan_demand.grain.clone(),
        group_keys,
        measures,
        required_stat_fields,
        group_ir_path: extracted.group_ir_path,
        demand_domain: norm.scan_demand.domain.clone(),
        output_schema,
        order_semantics,
    };
    plan.rewrite_digest = compute_rewrite_plan_digest(&plan)?;

    Ok(SufficientStatsRewriteOutcome::Eligible(Box::new(plan)))
}

/// Returns `true` iff `obs` is satisfiable by a values-only sufficient-statistics plan.
#[must_use]
pub const fn is_values_only_observation(obs: ObservationKind) -> bool {
    matches!(
        obs,
        ObservationKind::Values | ObservationKind::RowMultiplicity | ObservationKind::RowOrder
    )
}

fn extract_single_group_plan<'a>(
    node: &'a QueryNode,
    ir_path: &str,
) -> Result<ExtractedGroupPlan<'a>, SufficientStatsRefusal> {
    let mut current = node;
    let mut path = ir_path.to_owned();
    let mut has_post_group_sort = false;
    let mut has_post_group_limit = false;

    loop {
        match current {
            QueryNode::Filter { input, .. } | QueryNode::Project { input, .. } => {
                current = input;
                path.push_str(".input");
            }
            QueryNode::Sort { input, .. } => {
                has_post_group_sort = true;
                current = input;
                path.push_str(".input");
            }
            QueryNode::Limit { input, .. } => {
                has_post_group_limit = true;
                current = input;
                path.push_str(".input");
            }
            QueryNode::Group {
                input,
                keys,
                measures,
            } => {
                validate_pre_group_subtree(input)?;
                return Ok(ExtractedGroupPlan {
                    group_ir_path: path,
                    keys,
                    measures,
                    has_post_group_sort,
                    has_post_group_limit,
                });
            }
            QueryNode::Scan { .. } => return Err(SufficientStatsRefusal::NoGroupOperator),
        }
    }
}

fn validate_pre_group_subtree(node: &QueryNode) -> Result<(), SufficientStatsRefusal> {
    match node {
        QueryNode::Scan { .. } => Ok(()),
        QueryNode::Filter { input, .. } => validate_pre_group_subtree(input),
        QueryNode::Project { input, fields } => {
            // Allow only pure 1-to-1 field pass-through / renames below Group.
            for field in fields {
                if !matches!(&field.expr, Expr::Field { field_id, .. } if field_id == &field.alias)
                {
                    return Err(SufficientStatsRefusal::UnsupportedPreGroupOperator {
                        operator: OperatorKind::Project,
                    });
                }
            }
            validate_pre_group_subtree(input)
        }
        QueryNode::Group { .. } => Err(SufficientStatsRefusal::NestedGroupNotSupported),
        QueryNode::Sort { .. } => Err(SufficientStatsRefusal::UnsupportedPreGroupOperator {
            operator: OperatorKind::Sort,
        }),
        QueryNode::Limit { .. } => Err(SufficientStatsRefusal::UnsupportedPreGroupOperator {
            operator: OperatorKind::Limit,
        }),
    }
}

fn build_group_key_specs(
    keys: &[crate::ir::GroupKey],
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<(String, String), SemanticType>,
) -> Result<(Vec<SufficientStatsGroupKeySpec>, BTreeSet<String>), SufficientStatsRefusal> {
    let mut specs = Vec::with_capacity(keys.len());
    let mut base_fields = BTreeSet::new();

    for key in keys {
        let Expr::Field {
            field_id,
            semantic_type: expr_ty,
        } = &key.expr
        else {
            return Err(SufficientStatsRefusal::NonFieldGroupKey {
                alias: key.alias.clone(),
            });
        };
        let Some(meta) = rel_meta.fields.get(field_id) else {
            return Err(SufficientStatsRefusal::NonFieldGroupKey {
                alias: key.alias.clone(),
            });
        };
        let ty = resolve_field_semantic_type(&rel_meta.name, meta, Some(*expr_ty), field_types);
        base_fields.insert(field_id.clone());
        specs.push(SufficientStatsGroupKeySpec {
            alias: key.alias.clone(),
            base_field_id: field_id.clone(),
            semantic_type: ty,
            unit: Some(meta.unit.clone()),
            currency: meta.currency.clone(),
            temporal_role: meta.temporal_role,
        });
    }

    Ok((specs, base_fields))
}

fn build_measure_specs(
    measures: &[crate::ir::Measure],
    rel_meta: &RelationMeta,
    collapsed: &[String],
    field_types: &BTreeMap<(String, String), SemanticType>,
) -> Result<(Vec<SufficientStatsMeasureSpec>, Vec<String>), SufficientStatsRefusal> {
    let mut specs = Vec::with_capacity(measures.len());
    let mut stat_fields = BTreeSet::new();

    for measure in measures {
        let spec =
            build_single_measure_spec(measure, rel_meta, collapsed, field_types, &mut stat_fields)?;
        specs.push(spec);
    }

    Ok((specs, stat_fields.into_iter().collect()))
}

fn build_single_measure_spec(
    measure: &crate::ir::Measure,
    rel_meta: &RelationMeta,
    collapsed: &[String],
    field_types: &BTreeMap<(String, String), SemanticType>,
    stat_fields: &mut BTreeSet<String>,
) -> Result<SufficientStatsMeasureSpec, SufficientStatsRefusal> {
    match measure.op {
        AggregateOp::Count => match &measure.expr {
            None => Ok(SufficientStatsMeasureSpec {
                alias: measure.alias.clone(),
                kind: SufficientStatsMeasureKind::CountStar,
                output_semantic_type: SemanticType::ExactInt,
            }),
            Some(Expr::Field { field_id, .. }) => {
                stat_fields.insert(field_id.clone());
                Ok(SufficientStatsMeasureSpec {
                    alias: measure.alias.clone(),
                    kind: SufficientStatsMeasureKind::CountField {
                        field_id: field_id.clone(),
                    },
                    output_semantic_type: SemanticType::ExactInt,
                })
            }
            Some(_) => Err(SufficientStatsRefusal::UnsupportedMeasureExpr {
                alias: measure.alias.clone(),
            }),
        },
        AggregateOp::Sum | AggregateOp::Avg => {
            build_exact_sum_or_avg_spec(measure, rel_meta, collapsed, field_types, stat_fields)
        }
        other => Err(SufficientStatsRefusal::UnsupportedAggregateOp {
            alias: measure.alias.clone(),
            op: other,
        }),
    }
}

fn build_exact_sum_or_avg_spec(
    measure: &crate::ir::Measure,
    rel_meta: &RelationMeta,
    collapsed: &[String],
    field_types: &BTreeMap<(String, String), SemanticType>,
    stat_fields: &mut BTreeSet<String>,
) -> Result<SufficientStatsMeasureSpec, SufficientStatsRefusal> {
    let Some(Expr::Field {
        field_id,
        semantic_type: expr_ty,
    }) = &measure.expr
    else {
        return Err(SufficientStatsRefusal::UnsupportedMeasureExpr {
            alias: measure.alias.clone(),
        });
    };
    let Some(meta) = rel_meta.fields.get(field_id) else {
        return Err(SufficientStatsRefusal::UnsupportedMeasureExpr {
            alias: measure.alias.clone(),
        });
    };
    if meta.law == MeasureLaw::Ratio {
        return Err(SufficientStatsRefusal::FinalizedRateOrMeanMeasure {
            alias: measure.alias.clone(),
            field_id: field_id.clone(),
        });
    }
    if meta.law != MeasureLaw::Sum {
        return Err(SufficientStatsRefusal::NonAdditiveMeasure {
            alias: measure.alias.clone(),
            field_id: field_id.clone(),
            collapsed: collapsed.to_vec(),
        });
    }
    let disallowed: Vec<String> = collapsed
        .iter()
        .filter(|dim| !meta.additive_across.contains(*dim))
        .cloned()
        .collect();
    if !disallowed.is_empty() {
        return Err(SufficientStatsRefusal::NonAdditiveMeasure {
            alias: measure.alias.clone(),
            field_id: field_id.clone(),
            collapsed: disallowed,
        });
    }
    let input_ty = resolve_field_semantic_type(&rel_meta.name, meta, Some(*expr_ty), field_types);
    if !matches!(
        input_ty,
        SemanticType::ExactInt | SemanticType::ExactRational
    ) {
        return Err(SufficientStatsRefusal::UnsupportedMeasureType {
            alias: measure.alias.clone(),
            semantic_type: input_ty,
        });
    }

    stat_fields.insert(field_id.clone());
    let (kind, output_semantic_type) = if measure.op == AggregateOp::Sum {
        (
            SufficientStatsMeasureKind::SumExact {
                field_id: field_id.clone(),
                input_semantic_type: input_ty,
                unit: meta.unit.clone(),
                currency: meta.currency.clone(),
            },
            input_ty,
        )
    } else {
        (
            SufficientStatsMeasureKind::AvgExact {
                field_id: field_id.clone(),
                input_semantic_type: input_ty,
                unit: meta.unit.clone(),
                currency: meta.currency.clone(),
                zero_denominator: ZeroDenominatorPolicy::Null.into(),
            },
            SemanticType::ExactRational,
        )
    };
    Ok(SufficientStatsMeasureSpec {
        alias: measure.alias.clone(),
        kind,
        output_semantic_type,
    })
}

fn build_augmented_footprint(
    norm: &DomainNormalization,
    plan: &SufficientStatsRewritePlan,
    request: &FootprintRequest<'_>,
) -> Result<(EvidenceFootprint, String), SufficientStatsError> {
    let mut ss_req = EvidenceRequirement {
        format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
        id: String::new(),
        ir_path: plan.group_ir_path.clone(),
        kind: CompletenessKind::SufficientStatistics,
        relation: norm.scan_demand.relation.clone(),
        layer: norm.scan_demand.layer,
        grain: norm.scan_demand.grain.clone(),
        fields: norm.scan_demand.fields.clone(),
        domain: norm.scan_demand.domain.clone(),
        qualifiers: RequirementQualifiers {
            requires_multiplicity: true,
            requires_nullability: true,
            requires_lineage: false,
            requires_resolution_history: false,
            tie_fields: norm.scan_demand.qualifiers.tie_fields.clone(),
        },
        signatures: Vec::new(),
        metadata: None,
    };
    ss_req.id = derive_requirement_id(&ss_req)?;

    let mut req_map: BTreeMap<String, EvidenceRequirement> = BTreeMap::new();
    for req in &norm.footprint.requirements {
        req_map.insert(req.id.clone(), req.clone());
    }
    let ss_req_id = ss_req.id.clone();
    req_map.insert(ss_req_id.clone(), ss_req);

    let mut alternatives = Vec::with_capacity(norm.footprint.alternatives.len().saturating_add(1));
    alternatives.push(PlanAlternative {
        alternative_id: SUFFICIENT_STATS_ALT_ID.to_owned(),
        strategy: PlanStrategy::SufficientStatistics,
        requirement_ids: vec![ss_req_id],
    });
    alternatives.extend(norm.footprint.alternatives.iter().cloned());

    let mut footprint = EvidenceFootprint {
        format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
        operation: norm.footprint.operation,
        requested_observations: norm.footprint.requested_observations.clone(),
        subjects: norm.footprint.subjects.clone(),
        query_ir_digest: norm.footprint.query_ir_digest.clone(),
        rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
        scenario_digest: norm.footprint.scenario_digest.clone(),
        requirements: req_map.into_values().collect(),
        alternatives,
        footprint_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let digest = footprint_digest_hex(&footprint)?;
    footprint.footprint_digest = Some(digest.clone());
    validate_evidence_footprint(&footprint, &request.limits.evidence)?;
    Ok((footprint, digest))
}

fn compute_rewrite_plan_digest(
    plan: &SufficientStatsRewritePlan,
) -> Result<String, SufficientStatsError> {
    let payload = json!({
        "demandDomain": plan.demand_domain,
        "grain": plan.grain,
        "groupIrPath": plan.group_ir_path,
        "groupKeys": plan.group_keys,
        "layer": plan.layer,
        "measures": plan.measures,
        "orderSemantics": plan.order_semantics,
        "outputSchema": plan.output_schema,
        "queryIrDigest": plan.query_ir_digest,
        "relation": plan.relation,
        "requiredStatFields": plan.required_stat_fields,
        "ruleId": plan.rule_id,
    });
    Ok(domain_digest_hex(
        SUFFICIENT_STATS_REWRITE_RULE_ID,
        &payload,
    )?)
}

// ---------------------------------------------------------------------------
// Output schema derivation for ken.observed-values/v1
// ---------------------------------------------------------------------------

struct FieldTypeScope {
    direct_base_fields: BTreeMap<String, String>,
    post_group: bool,
}

fn collect_ir_field_types(
    node: &QueryNode,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<BTreeMap<String, SemanticType>, SufficientStatsError> {
    let mut observed = BTreeMap::new();
    let _ = collect_node_field_types(node, catalog, &mut observed)?;
    Ok(observed)
}

fn collect_node_field_types(
    node: &QueryNode,
    catalog: &BTreeMap<String, RelationMeta>,
    observed: &mut BTreeMap<String, SemanticType>,
) -> Result<FieldTypeScope, SufficientStatsError> {
    match node {
        QueryNode::Scan { relation } => {
            let rel = catalog.get(&relation.name).ok_or_else(|| {
                SufficientStatsError::UnknownCatalogItem {
                    context: "relation",
                    name: relation.name.clone(),
                }
            })?;
            let direct_base_fields = rel
                .fields
                .keys()
                .map(|field_id| (field_id.clone(), field_id.clone()))
                .collect();
            Ok(FieldTypeScope {
                direct_base_fields,
                post_group: false,
            })
        }
        QueryNode::Filter { input, predicate } => {
            let scope = collect_node_field_types(input, catalog, observed)?;
            if !scope.post_group {
                collect_expr_field_types(predicate, &scope.direct_base_fields, observed);
            }
            Ok(scope)
        }
        QueryNode::Sort { input, keys } => {
            let scope = collect_node_field_types(input, catalog, observed)?;
            if !scope.post_group {
                for key in keys {
                    collect_expr_field_types(&key.expr, &scope.direct_base_fields, observed);
                }
            }
            Ok(scope)
        }
        QueryNode::Limit { input, .. } => collect_node_field_types(input, catalog, observed),
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let scope = collect_node_field_types(input, catalog, observed)?;
            if !scope.post_group {
                for key in keys {
                    collect_expr_field_types(&key.expr, &scope.direct_base_fields, observed);
                }
                for expr in measures.iter().filter_map(|m| m.expr.as_ref()) {
                    collect_expr_field_types(expr, &scope.direct_base_fields, observed);
                }
            }
            Ok(FieldTypeScope {
                direct_base_fields: BTreeMap::new(),
                post_group: true,
            })
        }
        QueryNode::Project { input, fields } => {
            let scope = collect_node_field_types(input, catalog, observed)?;
            let mut next_direct = BTreeMap::new();
            if !scope.post_group {
                for field in fields {
                    collect_expr_field_types(&field.expr, &scope.direct_base_fields, observed);
                    if let Expr::Field { field_id, .. } = &field.expr
                        && let Some(base_field) = scope.direct_base_fields.get(field_id)
                    {
                        next_direct.insert(field.alias.clone(), base_field.clone());
                    }
                }
            }
            Ok(FieldTypeScope {
                direct_base_fields: next_direct,
                post_group: scope.post_group,
            })
        }
    }
}

fn collect_expr_field_types(
    expr: &Expr,
    direct_base_fields: &BTreeMap<String, String>,
    observed: &mut BTreeMap<String, SemanticType>,
) {
    match expr {
        Expr::Field {
            field_id,
            semantic_type,
        } => {
            if *semantic_type != SemanticType::Null
                && let Some(base_field) = direct_base_fields.get(field_id)
            {
                // Prefer non-String explicit types when SQL frontend uses String as placeholder.
                observed
                    .entry(base_field.clone())
                    .and_modify(|existing| {
                        if *existing == SemanticType::String
                            && *semantic_type != SemanticType::String
                        {
                            *existing = *semantic_type;
                        }
                    })
                    .or_insert(*semantic_type);
            }
        }
        Expr::Literal { .. } | Expr::AggregateRef { .. } => {}
        Expr::Compare { left, right, .. } => {
            collect_expr_field_types(left, direct_base_fields, observed);
            collect_expr_field_types(right, direct_base_fields, observed);
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                collect_expr_field_types(arg, direct_base_fields, observed);
            }
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            collect_expr_field_types(input, direct_base_fields, observed);
        }
        Expr::In { input, values, .. } => {
            collect_expr_field_types(input, direct_base_fields, observed);
            for value in values {
                collect_expr_field_types(value, direct_base_fields, observed);
            }
        }
    }
}

fn derive_node_output_schema(
    node: &QueryNode,
    catalog: &BTreeMap<String, RelationMeta>,
    observed_types: &BTreeMap<String, SemanticType>,
    field_types: &BTreeMap<(String, String), SemanticType>,
) -> Result<Vec<ObservedColumn>, SufficientStatsError> {
    match node {
        QueryNode::Scan { relation } => {
            let rel = catalog.get(&relation.name).ok_or_else(|| {
                SufficientStatsError::UnknownCatalogItem {
                    context: "relation",
                    name: relation.name.clone(),
                }
            })?;
            let mut cols = Vec::with_capacity(rel.fields.len());
            for meta in rel.fields.values() {
                cols.push(ObservedColumn {
                    name: meta.field_id.clone(),
                    semantic_type: resolve_field_semantic_type(
                        &rel.name,
                        meta,
                        observed_types.get(&meta.field_id).copied(),
                        field_types,
                    ),
                    nullable: true,
                    unit: Some(meta.unit.clone()),
                    currency: meta.currency.clone(),
                    temporal_role: meta.temporal_role,
                });
            }
            Ok(cols)
        }
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => {
            derive_node_output_schema(input, catalog, observed_types, field_types)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let child_cols =
                derive_node_output_schema(input, catalog, observed_types, field_types)?;
            let child_map: BTreeMap<&str, &ObservedColumn> =
                child_cols.iter().map(|c| (c.name.as_str(), c)).collect();

            let mut out = Vec::with_capacity(keys.len().saturating_add(measures.len()));
            for key in keys {
                let col = observed_col_for_expr(&key.alias, &key.expr, None, &child_map);
                out.push(col);
            }
            for measure in measures {
                let col = observed_col_for_measure(measure, &child_map);
                out.push(col);
            }
            Ok(out)
        }
        QueryNode::Project { input, fields } => {
            let child_cols =
                derive_node_output_schema(input, catalog, observed_types, field_types)?;
            let child_map: BTreeMap<&str, &ObservedColumn> =
                child_cols.iter().map(|c| (c.name.as_str(), c)).collect();

            let mut out = Vec::with_capacity(fields.len());
            for field in fields {
                out.push(observed_col_for_expr(
                    &field.alias,
                    &field.expr,
                    Some(field.semantic_type),
                    &child_map,
                ));
            }
            Ok(out)
        }
    }
}

fn observed_col_for_measure(
    measure: &crate::ir::Measure,
    child_map: &BTreeMap<&str, &ObservedColumn>,
) -> ObservedColumn {
    let base = match &measure.expr {
        Some(Expr::Field { field_id, .. }) => child_map.get(field_id.as_str()).copied(),
        _ => None,
    };
    match measure.op {
        AggregateOp::Count => ObservedColumn {
            name: measure.alias.clone(),
            semantic_type: SemanticType::ExactInt,
            nullable: false,
            unit: Some("count".to_owned()),
            currency: None,
            temporal_role: None,
        },
        AggregateOp::Avg | AggregateOp::Median => ObservedColumn {
            name: measure.alias.clone(),
            semantic_type: if measure.semantic_type == SemanticType::Binary64Finite {
                SemanticType::Binary64Finite
            } else {
                SemanticType::ExactRational
            },
            nullable: true,
            unit: base.and_then(|c| c.unit.clone()),
            currency: base.and_then(|c| c.currency.clone()),
            temporal_role: None,
        },
        _ => ObservedColumn {
            name: measure.alias.clone(),
            semantic_type: base.map_or(measure.semantic_type, |c| c.semantic_type),
            nullable: true,
            unit: base.and_then(|c| c.unit.clone()),
            currency: base.and_then(|c| c.currency.clone()),
            temporal_role: base.and_then(|c| c.temporal_role),
        },
    }
}

fn observed_col_for_expr(
    alias: &str,
    expr: &Expr,
    explicit_ty: Option<SemanticType>,
    child_map: &BTreeMap<&str, &ObservedColumn>,
) -> ObservedColumn {
    match expr {
        Expr::Field {
            field_id,
            semantic_type,
        } => {
            if let Some(base) = child_map.get(field_id.as_str()) {
                ObservedColumn {
                    name: alias.to_owned(),
                    semantic_type: base.semantic_type,
                    nullable: base.nullable,
                    unit: base.unit.clone(),
                    currency: base.currency.clone(),
                    temporal_role: base.temporal_role,
                }
            } else {
                ObservedColumn {
                    name: alias.to_owned(),
                    semantic_type: explicit_ty.unwrap_or(*semantic_type),
                    nullable: true,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                }
            }
        }
        Expr::AggregateRef {
            alias: ref_alias,
            semantic_type,
            ..
        } => {
            if let Some(base) = child_map.get(ref_alias.as_str()) {
                ObservedColumn {
                    name: alias.to_owned(),
                    semantic_type: base.semantic_type,
                    nullable: base.nullable,
                    unit: base.unit.clone(),
                    currency: base.currency.clone(),
                    temporal_role: base.temporal_role,
                }
            } else {
                ObservedColumn {
                    name: alias.to_owned(),
                    semantic_type: explicit_ty.unwrap_or(*semantic_type),
                    nullable: true,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                }
            }
        }
        _ => ObservedColumn {
            name: alias.to_owned(),
            semantic_type: explicit_ty.unwrap_or(SemanticType::String),
            nullable: true,
            unit: None,
            currency: None,
            temporal_role: None,
        },
    }
}

fn resolve_field_semantic_type(
    relation: &str,
    meta: &FieldMeta,
    observed: Option<SemanticType>,
    overrides: &BTreeMap<(String, String), SemanticType>,
) -> SemanticType {
    if let Some(&explicit) = overrides.get(&(relation.to_owned(), meta.field_id.clone())) {
        return explicit;
    }
    if meta.law == MeasureLaw::Ratio {
        return SemanticType::ExactRational;
    }
    if meta.unit == "timestamp" {
        return SemanticType::Timestamp;
    }
    if meta.law == MeasureLaw::Sum || meta.unit == "count" {
        return match observed {
            Some(SemanticType::Binary64Finite) => SemanticType::Binary64Finite,
            Some(SemanticType::ExactRational) => SemanticType::ExactRational,
            _ => SemanticType::ExactInt,
        };
    }
    observed.unwrap_or(SemanticType::String)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::EvidenceSubject;
    use crate::ir::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, GroupKey, Measure, NullsOrder,
        RelationRef, SortDirection, SortKey,
    };

    fn test_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn ledger_catalog() -> BTreeMap<String, RelationMeta> {
        let fields = BTreeMap::from([
            (
                "cohort".to_owned(),
                FieldMeta {
                    field_id: "cohort".to_owned(),
                    quantity_kind: "CohortId".to_owned(),
                    unit: "id".to_owned(),
                    currency: None,
                    temporal_role: None,
                    law: MeasureLaw::NonAdditive,
                    additive_across: BTreeSet::new(),
                },
            ),
            (
                "bucket".to_owned(),
                FieldMeta {
                    field_id: "bucket".to_owned(),
                    quantity_kind: "BucketId".to_owned(),
                    unit: "id".to_owned(),
                    currency: None,
                    temporal_role: None,
                    law: MeasureLaw::NonAdditive,
                    additive_across: BTreeSet::new(),
                },
            ),
            (
                "amount".to_owned(),
                FieldMeta {
                    field_id: "amount".to_owned(),
                    quantity_kind: "LedgerAmount".to_owned(),
                    unit: "USD".to_owned(),
                    currency: Some("USD".to_owned()),
                    temporal_role: None,
                    law: MeasureLaw::Sum,
                    additive_across: BTreeSet::from(["cohort".to_owned(), "bucket".to_owned()]),
                },
            ),
        ]);
        BTreeMap::from([(
            "ledger".to_owned(),
            RelationMeta {
                name: "ledger".to_owned(),
                grain: vec!["cohort".to_owned(), "bucket".to_owned()],
                fields,
            },
        )])
    }

    fn test_subject() -> EvidenceSubject {
        EvidenceSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: "test".to_owned(),
            native_cut_digest: test_digest(0x11),
            resolver_version: "resolver/v1".to_owned(),
            catalog_digest: test_digest(0x22),
            evidence_catalog_digest: None,
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: test_digest(0x33),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: test_digest(0x44),
        }
    }

    fn exact_ir(root: QueryNode) -> QueryIr {
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root,
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    fn scan_ledger() -> QueryNode {
        QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: "ledger".to_owned(),
                schema_digest: None,
            },
        }
    }

    #[test]
    fn sum_exact_rational_without_field_type_overrides_derives_exact_rational_schema()
    -> Result<(), SufficientStatsError> {
        // Oracle: CR-15 — typed SUM(amount) over additive ExactRational field with empty
        // `field_types` must preserve SemanticType::ExactRational in output_schema so
        // observed-values validation matches the rewritten measure spec (e.g. 1/2 + 1/3 = 5/6).
        let catalog = ledger_catalog();
        let ir = exact_ir(QueryNode::Group {
            input: Box::new(scan_ledger()),
            keys: Vec::new(),
            measures: vec![Measure {
                alias: "total_amount".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "amount".to_owned(),
                    semantic_type: SemanticType::ExactRational,
                }),
                semantic_type: SemanticType::ExactRational,
            }],
        });

        let empty_overrides = BTreeMap::new();
        let schema = derive_query_output_schema(&ir, &catalog, &empty_overrides)?;
        assert_eq!(schema.len(), 1);
        assert_eq!(schema[0].name, "total_amount");
        assert_eq!(schema[0].semantic_type, SemanticType::ExactRational);
        assert_eq!(schema[0].unit.as_deref(), Some("USD"));
        assert_eq!(schema[0].currency.as_deref(), Some("USD"));

        let subject = test_subject();
        let request = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
        let analysis = analyze_sufficient_stats_rewrite(
            &ir,
            &request,
            &DomainBudget::DEFAULT,
            SufficientStatsRewritePolicy::Enabled,
        )?;
        let Some(plan) = analysis.rewrite.as_eligible() else {
            return Err(SufficientStatsError::InvalidCohort {
                segment_id: "test".to_owned(),
                reason: "expected eligible rewrite plan".to_owned(),
            });
        };
        assert_eq!(plan.measures.len(), 1);
        assert_eq!(
            plan.measures[0].output_semantic_type,
            SemanticType::ExactRational
        );
        assert_eq!(plan.output_schema.len(), 1);
        assert_eq!(
            plan.output_schema[0].semantic_type,
            SemanticType::ExactRational
        );
        Ok(())
    }

    #[test]
    fn explicit_field_types_override_takes_precedence_over_ir_field_type()
    -> Result<(), SufficientStatsError> {
        // Oracle: explicit `field_types` overrides remain authoritative over IR-inferred types
        // in both directions (ExactRational -> ExactInt and ExactInt -> ExactRational).
        let catalog = ledger_catalog();
        let rational_ir = exact_ir(QueryNode::Group {
            input: Box::new(scan_ledger()),
            keys: Vec::new(),
            measures: vec![Measure {
                alias: "total_amount".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "amount".to_owned(),
                    semantic_type: SemanticType::ExactRational,
                }),
                semantic_type: SemanticType::ExactRational,
            }],
        });
        let int_override = BTreeMap::from([(
            ("ledger".to_owned(), "amount".to_owned()),
            SemanticType::ExactInt,
        )]);
        let schema_int = derive_query_output_schema(&rational_ir, &catalog, &int_override)?;
        assert_eq!(schema_int.len(), 1);
        assert_eq!(schema_int[0].semantic_type, SemanticType::ExactInt);

        let int_ir = exact_ir(QueryNode::Group {
            input: Box::new(scan_ledger()),
            keys: Vec::new(),
            measures: vec![Measure {
                alias: "total_amount".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "amount".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        });
        let rational_override = BTreeMap::from([(
            ("ledger".to_owned(), "amount".to_owned()),
            SemanticType::ExactRational,
        )]);
        let schema_rat = derive_query_output_schema(&int_ir, &catalog, &rational_override)?;
        assert_eq!(schema_rat.len(), 1);
        assert_eq!(schema_rat[0].semantic_type, SemanticType::ExactRational);
        Ok(())
    }

    #[test]
    fn non_string_group_key_and_filter_placeholder_preserve_ir_types_without_overrides()
    -> Result<(), SufficientStatsError> {
        // Oracle: pre-group Filter String placeholders are refined by typed Group expressions,
        // and non-String group keys preserve their IR semantic type without overrides.
        let catalog = ledger_catalog();
        let ir = exact_ir(QueryNode::Group {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_ledger()),
                predicate: Expr::IsNull {
                    input: Box::new(Expr::Field {
                        field_id: "amount".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    negated: true,
                },
            }),
            keys: vec![GroupKey {
                alias: "bucket".to_owned(),
                expr: Expr::Field {
                    field_id: "bucket".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
            }],
            measures: vec![Measure {
                alias: "total_amount".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "amount".to_owned(),
                    semantic_type: SemanticType::ExactRational,
                }),
                semantic_type: SemanticType::ExactRational,
            }],
        });

        let schema = derive_query_output_schema(&ir, &catalog, &BTreeMap::new())?;
        assert_eq!(schema.len(), 2);
        assert_eq!(schema[0].name, "bucket");
        assert_eq!(schema[0].semantic_type, SemanticType::ExactInt);
        assert_eq!(schema[1].name, "total_amount");
        assert_eq!(schema[1].semantic_type, SemanticType::ExactRational);
        Ok(())
    }

    #[test]
    fn post_group_alias_shadowing_base_field_does_not_clobber_base_type()
    -> Result<(), SufficientStatsError> {
        // Oracle: post-group operators (e.g. Sort) reference group output aliases, never base
        // Scan columns, so an alias reusing `"amount"` for COUNT(*) must not overwrite base
        // `"amount"`'s ExactRational type.
        let catalog = ledger_catalog();
        let ir = exact_ir(QueryNode::Sort {
            input: Box::new(QueryNode::Group {
                input: Box::new(scan_ledger()),
                keys: Vec::new(),
                measures: vec![
                    Measure {
                        alias: "amount".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    },
                    Measure {
                        alias: "total_amount".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(Expr::Field {
                            field_id: "amount".to_owned(),
                            semantic_type: SemanticType::ExactRational,
                        }),
                        semantic_type: SemanticType::ExactRational,
                    },
                ],
            }),
            keys: vec![SortKey {
                expr: Expr::Field {
                    field_id: "amount".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        });

        let schema = derive_query_output_schema(&ir, &catalog, &BTreeMap::new())?;
        assert_eq!(schema.len(), 2);
        assert_eq!(schema[0].name, "amount");
        assert_eq!(schema[0].semantic_type, SemanticType::ExactInt);
        assert_eq!(schema[1].name, "total_amount");
        assert_eq!(schema[1].semantic_type, SemanticType::ExactRational);
        Ok(())
    }
}
