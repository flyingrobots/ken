//! Semantic type checker for additivity, units, temporal roles, and ratios (`G3b`: `S02`–`S04`).
//!
//! Static checks run before history I/O:
//! - `S02` / `E042`: `SUM` over a non-additive measure or across a collapsed
//!   dimension not listed in `additive_across` is rejected with code `E042`.
//! - `S03`: comparisons and aggregations reject mismatched nominal quantity
//!   kinds, units, currency codes, or temporal bases/roles with no implicit conversion.
//! - `S04`: ratios and averages carry sufficient statistics (`numerator`,
//!   `denominator`, `zero_denominator` policy) and roll up by merging numerator
//!   and denominator separately before dividing (e.g. `1/2` + `9/10` => `10/12` = `5/6`,
//!   never `(0.5 + 0.9) / 2 = 0.7`).

use std::collections::{BTreeMap, BTreeSet};

use ken_numeric::{ExactBigInt, ExactBigRational, ExactError, ExactTracker};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ir::{AggregateOp, Expr, GroupKey, Measure, QueryIr, QueryNode};

/// Diagnostic code emitted when a query sums a non-additive measure or collapses
/// a dimension outside the measure's `additive_across` set.
pub const ERR_NON_ADDITIVE_SUM: &str = "E042";

/// Measure aggregation law declared in the semantic catalog (`S01`, `S02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeasureLaw {
    /// Additive under `SUM` across declared `additive_across` dimensions.
    Sum,
    /// Not additive under `SUM` (e.g. unique visitors, precomputed rates).
    NonAdditive,
    /// Derived ratio defined by numerator/denominator sufficient statistics.
    Ratio,
}

/// Temporal role declared on a time-valued field (`S01`, `S03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemporalRole {
    /// Time the underlying domain event occurred.
    EventTime,
    /// Time the observation/receipt was recorded.
    ObservationTime,
}

/// Rich semantic metadata for a single field in a catalog relation (`S01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldMeta {
    /// Stable catalog field identifier.
    pub field_id: String,
    /// Nominal quantity kind (e.g. `"PageViewCount"`, `"UniqueVisitorCount"`).
    pub quantity_kind: String,
    /// Physical or logical unit (e.g. `"count"`, `"bytes"`, `"ms"`).
    pub unit: String,
    /// Optional ISO-4217 currency code (e.g. `"USD"`, `"EUR"`).
    pub currency: Option<String>,
    /// Optional temporal role (`EventTime` vs `ObservationTime`).
    pub temporal_role: Option<TemporalRole>,
    /// Aggregation law governing `SUM` and rollup.
    pub law: MeasureLaw,
    /// Dimensions across which `SUM` is permitted.
    pub additive_across: BTreeSet<String>,
}

/// Semantic contract for a relation used by the static type checker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationMeta {
    /// Relation name matching [`crate::ir::RelationRef::name`].
    pub name: String,
    /// Ordered non-null grain dimension field IDs for Silver relations.
    pub grain: Vec<String>,
    /// Field metadata keyed by `field_id`.
    pub fields: BTreeMap<String, FieldMeta>,
}

/// Zero-denominator policy for sufficient-statistic ratio rollups (`S04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZeroDenominatorPolicy {
    /// Return `NULL` (`None`) when the rolled-up denominator is zero.
    Null,
}

/// Sufficient statistics for a ratio cohort (`numerator / denominator`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatioCohort {
    /// Exact integer numerator (e.g. successes, hits, views).
    pub numerator: ExactBigInt,
    /// Exact integer denominator (e.g. trials, impressions, requests).
    pub denominator: ExactBigInt,
}

/// Errors returned by semantic type checking and ratio rollup.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TypeCheckError {
    /// Unknown relation not present in the semantic catalog.
    #[error("unknown relation {relation:?}")]
    UnknownRelation {
        /// Missing relation name.
        relation: String,
    },
    /// Unknown field referenced by an expression or projection.
    #[error("unknown field {field_id:?} in relation {relation:?}")]
    UnknownField {
        /// Relation name being checked.
        relation: String,
        /// Missing field ID.
        field_id: String,
    },
    /// Unlawful `SUM` across a non-additive measure or disallowed dimension (`E042`).
    #[error(
        "{ERR_NON_ADDITIVE_SUM}: cannot SUM {field_id:?} (law={law:?}); disallowed collapsed dimensions: {collapsed:?}"
    )]
    NonAdditiveSum {
        /// Offending field ID.
        field_id: String,
        /// Declared measure law.
        law: MeasureLaw,
        /// Collapsed dimensions missing from `additive_across`.
        collapsed: Vec<String>,
    },
    /// Incompatible nominal quantity kind in comparison.
    #[error("quantity kind mismatch: cannot compare {left:?} with {right:?}")]
    QuantityKindMismatch {
        /// Left operand quantity kind.
        left: String,
        /// Right operand quantity kind.
        right: String,
    },
    /// Incompatible unit in comparison (e.g. `bytes` vs `ms`).
    #[error("unit mismatch: cannot compare {left:?} with {right:?}")]
    UnitMismatch {
        /// Left operand unit.
        left: String,
        /// Right operand unit.
        right: String,
    },
    /// Incompatible currency in comparison (e.g. `USD` vs `EUR`).
    #[error("currency mismatch: cannot compare {left:?} with {right:?}")]
    CurrencyMismatch {
        /// Left operand currency.
        left: Option<String>,
        /// Right operand currency.
        right: Option<String>,
    },
    /// Incompatible temporal role in comparison (e.g. `EventTime` vs `ObservationTime`).
    #[error("temporal role mismatch: cannot compare {left:?} with {right:?}")]
    TemporalRoleMismatch {
        /// Left operand temporal role.
        left: Option<TemporalRole>,
        /// Right operand temporal role.
        right: Option<TemporalRole>,
    },
    /// Exact arithmetic failure during ratio rollup.
    #[error("ratio rollup numeric error: {0}")]
    Numeric(#[from] ExactError),
    /// Negative denominator is forbidden for cohort ratios.
    #[error("ratio cohort denominator must not be negative")]
    NegativeDenominator,
    /// `Group` over a relation cannot determine which grain field is collapsed.
    #[error("group measure {alias:?} using SUM requires a direct field expression")]
    UnsupportedSumExpr {
        /// Measure alias.
        alias: String,
    },
}

/// Statically type-checks a [`QueryIr`] against a catalog of [`RelationMeta`] entries.
///
/// # Errors
///
/// Returns [`TypeCheckError`] on unknown relations/fields, unlawful `SUM`
/// aggregations (`E042`), or unit/currency/quantity-kind/temporal mismatches.
pub fn typecheck_query_ir(
    ir: &QueryIr,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<(), TypeCheckError> {
    let _ = check_node(&ir.root, catalog)?;
    Ok(())
}

/// Rolls up ratio cohorts using sufficient statistics (`sum(num) / sum(den)`).
///
/// Never averages finalized rates. Under [`ZeroDenominatorPolicy::Null`], a
/// zero total denominator returns `Ok(None)`.
///
/// # Errors
///
/// Returns [`TypeCheckError::NegativeDenominator`] if any cohort has a negative
/// denominator, or [`TypeCheckError::Numeric`] on rational construction failure.
pub fn rollup_ratio_cohorts(
    cohorts: &[RatioCohort],
    policy: ZeroDenominatorPolicy,
    tracker: &mut ExactTracker,
) -> Result<Option<ExactBigRational>, TypeCheckError> {
    let zero = ExactBigInt::zero();
    let mut total_num = ExactBigInt::zero();
    let mut total_den = ExactBigInt::zero();
    for cohort in cohorts {
        if cohort.denominator.to_canonical_string().starts_with('-') {
            return Err(TypeCheckError::NegativeDenominator);
        }
        total_num = total_num.add(&cohort.numerator, tracker)?;
        total_den = total_den.add(&cohort.denominator, tracker)?;
    }
    if total_den == zero {
        return match policy {
            ZeroDenominatorPolicy::Null => Ok(None),
        };
    }
    Ok(Some(ExactBigRational::from_ints(
        &total_num, &total_den, tracker,
    )?))
}

#[derive(Debug, Clone)]
struct RelationEnv {
    name: String,
    grain: Vec<String>,
    fields: BTreeMap<String, FieldMeta>,
}

fn check_node(
    node: &QueryNode,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<RelationEnv, TypeCheckError> {
    match node {
        QueryNode::Scan { relation } => {
            let Some(meta) = catalog.get(&relation.name) else {
                return Err(TypeCheckError::UnknownRelation {
                    relation: relation.name.clone(),
                });
            };
            Ok(RelationEnv {
                name: meta.name.clone(),
                grain: meta.grain.clone(),
                fields: meta.fields.clone(),
            })
        }
        QueryNode::Filter { input, predicate } => {
            let env = check_node(input, catalog)?;
            let _ = check_expr(predicate, &env)?;
            Ok(env)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let env = check_node(input, catalog)?;
            check_group(&env, keys, measures)
        }
        QueryNode::Project { input, fields } => {
            let env = check_node(input, catalog)?;
            let mut out_fields = BTreeMap::new();
            for field in fields {
                if let Some(meta) = check_expr(&field.expr, &env)? {
                    out_fields.insert(
                        field.alias.clone(),
                        FieldMeta {
                            field_id: field.alias.clone(),
                            ..meta
                        },
                    );
                }
            }
            Ok(RelationEnv {
                name: env.name,
                grain: env.grain,
                fields: out_fields,
            })
        }
        QueryNode::Sort { input, keys } => {
            let env = check_node(input, catalog)?;
            for key in keys {
                let _ = check_expr(&key.expr, &env)?;
            }
            Ok(env)
        }
        QueryNode::Limit { input, .. } => check_node(input, catalog),
    }
}

fn check_group(
    env: &RelationEnv,
    keys: &[GroupKey],
    measures: &[Measure],
) -> Result<RelationEnv, TypeCheckError> {
    let mut grouped_fields = BTreeSet::new();
    let mut out_fields = BTreeMap::new();
    let mut out_grain = Vec::new();
    for key in keys {
        if let Some(meta) = check_expr(&key.expr, env)? {
            grouped_fields.insert(meta.field_id.clone());
            out_fields.insert(
                key.alias.clone(),
                FieldMeta {
                    field_id: key.alias.clone(),
                    ..meta
                },
            );
        }
        out_grain.push(key.alias.clone());
    }
    let collapsed: Vec<String> = env
        .grain
        .iter()
        .filter(|dim| !grouped_fields.contains(*dim))
        .cloned()
        .collect();

    for measure in measures {
        match measure.op {
            AggregateOp::Sum => {
                let Some(Expr::Field { field_id, .. }) = &measure.expr else {
                    return Err(TypeCheckError::UnsupportedSumExpr {
                        alias: measure.alias.clone(),
                    });
                };
                let meta = lookup_field(env, field_id)?;
                if meta.law != MeasureLaw::Sum {
                    return Err(TypeCheckError::NonAdditiveSum {
                        field_id: meta.field_id.clone(),
                        law: meta.law,
                        collapsed,
                    });
                }
                let disallowed: Vec<String> = collapsed
                    .iter()
                    .filter(|dim| !meta.additive_across.contains(*dim))
                    .cloned()
                    .collect();
                if !disallowed.is_empty() {
                    return Err(TypeCheckError::NonAdditiveSum {
                        field_id: meta.field_id.clone(),
                        law: meta.law,
                        collapsed: disallowed,
                    });
                }
                out_fields.insert(
                    measure.alias.clone(),
                    FieldMeta {
                        field_id: measure.alias.clone(),
                        ..meta.clone()
                    },
                );
            }
            _ => {
                if let Some(expr) = &measure.expr
                    && let Some(meta) = check_expr(expr, env)?
                {
                    out_fields.insert(
                        measure.alias.clone(),
                        FieldMeta {
                            field_id: measure.alias.clone(),
                            ..meta
                        },
                    );
                }
            }
        }
    }

    Ok(RelationEnv {
        name: env.name.clone(),
        grain: out_grain,
        fields: out_fields,
    })
}

fn lookup_field<'a>(env: &'a RelationEnv, field_id: &str) -> Result<&'a FieldMeta, TypeCheckError> {
    env.fields
        .get(field_id)
        .ok_or_else(|| TypeCheckError::UnknownField {
            relation: env.name.clone(),
            field_id: field_id.to_owned(),
        })
}

fn check_expr(expr: &Expr, env: &RelationEnv) -> Result<Option<FieldMeta>, TypeCheckError> {
    match expr {
        Expr::Field { field_id, .. } => Ok(Some(lookup_field(env, field_id)?.clone())),
        Expr::Literal { .. } => Ok(None),
        Expr::Compare { left, right, .. } => {
            let left_meta = check_expr(left, env)?;
            let right_meta = check_expr(right, env)?;
            if let (Some(l), Some(r)) = (left_meta, right_meta) {
                check_compatible(&l, &r)?;
                return Ok(Some(l));
            }
            Ok(None)
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                let _ = check_expr(arg, env)?;
            }
            Ok(None)
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            let _ = check_expr(input, env)?;
            Ok(None)
        }
        Expr::In { input, values, .. } => {
            let base = check_expr(input, env)?;
            for v in values {
                let vm = check_expr(v, env)?;
                if let (Some(l), Some(r)) = (&base, &vm) {
                    check_compatible(l, r)?;
                }
            }
            Ok(None)
        }
        Expr::AggregateRef { alias, .. } => Ok(env.fields.get(alias).cloned()),
    }
}

fn check_compatible(left: &FieldMeta, right: &FieldMeta) -> Result<(), TypeCheckError> {
    if left.temporal_role != right.temporal_role {
        return Err(TypeCheckError::TemporalRoleMismatch {
            left: left.temporal_role,
            right: right.temporal_role,
        });
    }
    if left.unit != right.unit {
        return Err(TypeCheckError::UnitMismatch {
            left: left.unit.clone(),
            right: right.unit.clone(),
        });
    }
    if left.currency != right.currency {
        return Err(TypeCheckError::CurrencyMismatch {
            left: left.currency.clone(),
            right: right.currency.clone(),
        });
    }
    if left.quantity_kind != right.quantity_kind {
        return Err(TypeCheckError::QuantityKindMismatch {
            left: left.quantity_kind.clone(),
            right: right.quantity_kind.clone(),
        });
    }
    Ok(())
}
