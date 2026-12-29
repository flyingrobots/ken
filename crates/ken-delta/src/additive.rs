//! Exact signed debit/credit reconciliation for additive `SUM`/`COUNT` (`X2`: `X02`, `E17`–`E19`).
//!
//! Evaluates the `WHERE` predicate independently on both resolved sides, matches
//! rows by canonical Silver grain, emits signed contributions for:
//! - new arrivals and removals
//! - `WHERE` boundary crossings (`WhereEntered` / `WhereExited`, `E17`)
//! - group moves (`GroupMoveDebit` from old group, `GroupMoveCredit` to new group, `E18`)
//! - value corrections (`ValueCorrectedDebit` + `ValueCorrectedCredit`)
//! - unchanged value with changed winning evidence (`EvidenceOnly` with delta `0`, `E19`)
//!
//! Verifies that for every affected group, the exact sum of signed contributions
//! equals `after_total - before_total`, keeping empty/`NULL` (`None`) distinct from `0`.

use std::collections::{BTreeMap, BTreeSet};

use ken_exec::{Row, Value};
use ken_numeric::{ExactBigInt, ExactTracker};

use crate::diff::{DeltaError, format_grain_value, index_by_grain};

/// Signed direction of a reconciliation contribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContributionKind {
    /// Positive contribution added to a group.
    Credit,
    /// Negative contribution removed from a group.
    Debit,
    /// Zero numeric delta with changed winning evidence (`E19`).
    EvidenceOnly,
}

/// Semantic reason explaining why a contribution was emitted (`X02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContributionReason {
    /// Grain absent on `from` cut, eligible on `to` cut.
    NewArrival,
    /// Grain eligible on `from` cut, absent on `to` cut.
    Removed,
    /// Grain present on both cuts; failed `WHERE` on `from`, passed on `to` (`E17`).
    WhereEntered,
    /// Grain present on both cuts; passed `WHERE` on `from`, failed on `to` (`E17`).
    WhereExited,
    /// Debit removed from old group during a group move (`E18`).
    GroupMoveDebit,
    /// Credit added to new group during a group move (`E18`).
    GroupMoveCredit,
    /// Debit of prior value during an in-group correction.
    ValueCorrectedDebit,
    /// Credit of updated value during an in-group correction.
    ValueCorrectedCredit,
    /// Value and group unchanged, winning evidence changed (`E19`).
    EvidenceChanged,
}

/// Individual signed contribution backing an additive group delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contribution {
    /// Canonical grain key string.
    pub grain_key: String,
    /// Group key receiving this contribution.
    pub group_key: String,
    /// Direction (`Credit`, `Debit`, or `EvidenceOnly`).
    pub kind: ContributionKind,
    /// Semantic cause of the contribution.
    pub reason: ContributionReason,
    /// Exact signed delta (`0` for [`ContributionKind::EvidenceOnly`]).
    pub delta: ExactBigInt,
    /// Sorted, deduplicated evidence references.
    pub evidence_refs: Vec<String>,
}

/// Exact reconciliation record for a single group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupReconciliation {
    /// Canonical group key string.
    pub group_key: String,
    /// Group aggregate before the cut (`None` means empty/`NULL`, distinct from `0`).
    pub before_total: Option<ExactBigInt>,
    /// Group aggregate after the cut (`None` means empty/`NULL`, distinct from `0`).
    pub after_total: Option<ExactBigInt>,
    /// Exact `after - before` (treating `None` as `0`).
    pub expected_delta: ExactBigInt,
    /// Exact sum of emitted [`Contribution::delta`] values for this group.
    pub sum_of_contributions: ExactBigInt,
    /// True iff `sum_of_contributions == expected_delta`.
    pub reconciled: bool,
}

/// Complete exact debit/credit reconciliation report for an additive measure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdditiveDeltaReport {
    /// Ordered list of signed contributions across all transitions.
    pub contributions: Vec<Contribution>,
    /// Per-group exact reconciliations sorted by `group_key`.
    pub group_reconciliations: Vec<GroupReconciliation>,
    /// True iff every group satisfied `sum_of_contributions == expected_delta`.
    pub all_reconciled: bool,
}

/// Reconciles an additive exact-integer `SUM` across two Silver cuts (`X02`, `E17`–`E19`).
///
/// # Errors
///
/// Returns [`DeltaError`] on duplicate/missing grain keys, missing group/measure
/// fields, non-integer measure values, budget exhaustion, or reconciliation failure.
pub fn reconcile_additive_sum(
    from_rows: &[Row],
    to_rows: &[Row],
    grain_fields: &[&str],
    group_field: &str,
    measure_field: &str,
    predicate: impl Fn(&Row) -> bool,
    tracker: &mut ExactTracker,
) -> Result<AdditiveDeltaReport, DeltaError> {
    reconcile_additive(
        from_rows,
        to_rows,
        grain_fields,
        group_field,
        Some(measure_field),
        predicate,
        tracker,
    )
}

/// Reconciles an additive `COUNT(*)` across two Silver cuts (`X02`, `E17`–`E19`).
///
/// # Errors
///
/// Returns [`DeltaError`] on duplicate/missing grain keys, missing group fields,
/// budget exhaustion, or reconciliation failure.
pub fn reconcile_additive_count(
    from_rows: &[Row],
    to_rows: &[Row],
    grain_fields: &[&str],
    group_field: &str,
    predicate: impl Fn(&Row) -> bool,
    tracker: &mut ExactTracker,
) -> Result<AdditiveDeltaReport, DeltaError> {
    reconcile_additive(
        from_rows,
        to_rows,
        grain_fields,
        group_field,
        None,
        predicate,
        tracker,
    )
}

#[allow(clippy::too_many_lines)]
fn reconcile_additive(
    from_rows: &[Row],
    to_rows: &[Row],
    grain_fields: &[&str],
    group_field: &str,
    measure_field: Option<&str>,
    predicate: impl Fn(&Row) -> bool,
    tracker: &mut ExactTracker,
) -> Result<AdditiveDeltaReport, DeltaError> {
    let before_map = index_by_grain("from", from_rows, grain_fields)?;
    let after_map = index_by_grain("to", to_rows, grain_fields)?;

    let all_keys: BTreeSet<&str> = before_map
        .keys()
        .chain(after_map.keys())
        .map(String::as_str)
        .collect();

    let zero = ExactBigInt::zero();
    let mut contributions = Vec::new();
    let mut before_totals: BTreeMap<String, ExactBigInt> = BTreeMap::new();
    let mut after_totals: BTreeMap<String, ExactBigInt> = BTreeMap::new();
    let mut contrib_sums: BTreeMap<String, ExactBigInt> = BTreeMap::new();

    for key in all_keys {
        let before_entry = match before_map.get(key) {
            Some((row, ev)) if predicate(row) => {
                let grp = extract_group("from", row, group_field)?;
                let val = extract_measure("from", row, measure_field, tracker)?;
                Some((grp, val, ev.clone()))
            }
            _ => None,
        };
        let after_entry = match after_map.get(key) {
            Some((row, ev)) if predicate(row) => {
                let grp = extract_group("to", row, group_field)?;
                let val = extract_measure("to", row, measure_field, tracker)?;
                Some((grp, val, ev.clone()))
            }
            _ => None,
        };

        if let Some((ref grp, Some(ref val), _)) = before_entry {
            let entry = before_totals
                .entry(grp.clone())
                .or_insert_with(ExactBigInt::zero);
            *entry = entry.add(val, tracker)?;
        }
        if let Some((ref grp, Some(ref val), _)) = after_entry {
            let entry = after_totals
                .entry(grp.clone())
                .or_insert_with(ExactBigInt::zero);
            *entry = entry.add(val, tracker)?;
        }

        let before_present = before_map.contains_key(key);
        let after_present = after_map.contains_key(key);

        match (before_entry, after_entry) {
            (None, Some((grp, Some(val), ev))) => {
                let reason = if before_present {
                    ContributionReason::WhereEntered
                } else {
                    ContributionReason::NewArrival
                };
                push_contrib(
                    &mut contributions,
                    &mut contrib_sums,
                    key,
                    grp,
                    ContributionKind::Credit,
                    reason,
                    val,
                    ev,
                    tracker,
                )?;
            }
            (Some((grp, Some(val), ev)), None) => {
                let reason = if after_present {
                    ContributionReason::WhereExited
                } else {
                    ContributionReason::Removed
                };
                let neg = zero.sub(&val, tracker)?;
                push_contrib(
                    &mut contributions,
                    &mut contrib_sums,
                    key,
                    grp,
                    ContributionKind::Debit,
                    reason,
                    neg,
                    ev,
                    tracker,
                )?;
            }
            (Some((bg, bv, bev)), Some((ag, av, aev))) => {
                if bg != ag {
                    if let Some(val) = bv {
                        let neg = zero.sub(&val, tracker)?;
                        push_contrib(
                            &mut contributions,
                            &mut contrib_sums,
                            key,
                            bg,
                            ContributionKind::Debit,
                            ContributionReason::GroupMoveDebit,
                            neg,
                            bev,
                            tracker,
                        )?;
                    }
                    if let Some(val) = av {
                        push_contrib(
                            &mut contributions,
                            &mut contrib_sums,
                            key,
                            ag,
                            ContributionKind::Credit,
                            ContributionReason::GroupMoveCredit,
                            val,
                            aev,
                            tracker,
                        )?;
                    }
                } else if bv != av {
                    if let Some(val) = bv {
                        let neg = zero.sub(&val, tracker)?;
                        push_contrib(
                            &mut contributions,
                            &mut contrib_sums,
                            key,
                            bg,
                            ContributionKind::Debit,
                            ContributionReason::ValueCorrectedDebit,
                            neg,
                            bev,
                            tracker,
                        )?;
                    }
                    if let Some(val) = av {
                        push_contrib(
                            &mut contributions,
                            &mut contrib_sums,
                            key,
                            ag,
                            ContributionKind::Credit,
                            ContributionReason::ValueCorrectedCredit,
                            val,
                            aev,
                            tracker,
                        )?;
                    }
                } else if bev != aev {
                    push_contrib(
                        &mut contributions,
                        &mut contrib_sums,
                        key,
                        ag,
                        ContributionKind::EvidenceOnly,
                        ContributionReason::EvidenceChanged,
                        ExactBigInt::zero(),
                        aev,
                        tracker,
                    )?;
                }
            }
            (None | Some((_, None, _)), None) | (None, Some((_, None, _))) => {}
        }
    }

    let groups: BTreeSet<String> = before_totals
        .keys()
        .chain(after_totals.keys())
        .chain(contrib_sums.keys())
        .cloned()
        .collect();

    let mut group_reconciliations = Vec::with_capacity(groups.len());
    for group_key in groups {
        let before_total = before_totals.get(&group_key).cloned();
        let after_total = after_totals.get(&group_key).cloned();
        let b_num = before_total.as_ref().unwrap_or(&zero);
        let a_num = after_total.as_ref().unwrap_or(&zero);
        let expected_delta = a_num.sub(b_num, tracker)?;
        let sum_of_contributions = contrib_sums
            .get(&group_key)
            .cloned()
            .unwrap_or_else(ExactBigInt::zero);
        if sum_of_contributions != expected_delta {
            return Err(DeltaError::ReconciliationFailed { group_key });
        }
        group_reconciliations.push(GroupReconciliation {
            group_key,
            before_total,
            after_total,
            expected_delta,
            sum_of_contributions,
            reconciled: true,
        });
    }

    Ok(AdditiveDeltaReport {
        contributions,
        group_reconciliations,
        all_reconciled: true,
    })
}

#[allow(clippy::too_many_arguments)]
fn push_contrib(
    contributions: &mut Vec<Contribution>,
    contrib_sums: &mut BTreeMap<String, ExactBigInt>,
    grain_key: &str,
    group_key: String,
    kind: ContributionKind,
    reason: ContributionReason,
    delta: ExactBigInt,
    evidence_refs: Vec<String>,
    tracker: &mut ExactTracker,
) -> Result<(), DeltaError> {
    let entry = contrib_sums
        .entry(group_key.clone())
        .or_insert_with(ExactBigInt::zero);
    *entry = entry.add(&delta, tracker)?;
    contributions.push(Contribution {
        grain_key: grain_key.to_owned(),
        group_key,
        kind,
        reason,
        delta,
        evidence_refs,
    });
    Ok(())
}

fn extract_group(side: &'static str, row: &Row, group_field: &str) -> Result<String, DeltaError> {
    let val = row
        .fields
        .get(group_field)
        .ok_or_else(|| DeltaError::MissingField {
            side,
            field_id: group_field.to_owned(),
        })?;
    Ok(format_grain_value(val))
}

fn extract_measure(
    side: &'static str,
    row: &Row,
    measure_field: Option<&str>,
    tracker: &ExactTracker,
) -> Result<Option<ExactBigInt>, DeltaError> {
    let Some(col) = measure_field else {
        return Ok(Some(ExactBigInt::from_i128(1, tracker)?));
    };
    let val = row
        .fields
        .get(col)
        .ok_or_else(|| DeltaError::MissingField {
            side,
            field_id: col.to_owned(),
        })?;
    match val {
        Value::Null => Ok(None),
        Value::ExactInt(i) => Ok(Some(i.clone())),
        other => Err(DeltaError::TypeMismatch {
            detail: format!("expected ExactInt for additive SUM field {col:?}, found {other:?}"),
        }),
    }
}
