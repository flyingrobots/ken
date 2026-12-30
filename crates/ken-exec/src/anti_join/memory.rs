//! Working-memory byte accounting for bounded v2 anti-join execution (`RFC-11` §J08).

use std::collections::BTreeMap;

use ken_compiler::{JoinKeyScalar, JoinKeyTuple};

use crate::anti_join::basis::{
    AbsenceBasis, AntiJoinGrainField, AntiJoinOutputRow, AntiJoinRowBasis,
};
use crate::anti_join::error::AntiJoinError;
use crate::exec::{Row, Value};

/// Mutable working-memory byte tracker enforcing [`crate::AntiJoinBudget::max_working_memory_bytes`].
#[derive(Debug, Clone)]
pub(crate) struct WorkingMemoryTracker {
    limit: usize,
    current: usize,
    peak: usize,
}

impl WorkingMemoryTracker {
    /// Creates a new working-memory tracker bounded by `max_bytes`.
    pub(crate) const fn new(max_bytes: usize) -> Self {
        Self {
            limit: max_bytes,
            current: 0,
            peak: 0,
        }
    }

    /// Charges `bytes` of newly retained working memory before allocation/copying.
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), AntiJoinError> {
        let next = self.current.saturating_add(bytes);
        if next > self.limit {
            return Err(AntiJoinError::BudgetExceeded {
                limit: "maxWorkingMemoryBytes",
                observed: next,
                max: self.limit,
            });
        }
        self.current = next;
        if next > self.peak {
            self.peak = next;
        }
        Ok(())
    }

    /// Releases `bytes` after temporary or discarded working-memory buffers are dropped.
    pub(crate) const fn release(&mut self, bytes: usize) {
        self.current = self.current.saturating_sub(bytes);
    }
}

/// Estimates retained heap + inline bytes for a single execution [`Value`].
pub(crate) fn estimate_value_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Binary64Finite(_) => 16,
        Value::String(s) => 24usize.saturating_add(s.len()),
        Value::ExactInt(i) => {
            let byte_len = usize::try_from(i.bits() / 8).unwrap_or(usize::MAX);
            24usize.saturating_add(byte_len)
        }
        Value::ExactRational(r) => 32usize
            .saturating_add(r.num_string().len())
            .saturating_add(r.den_string().len()),
    }
}

/// Estimates retained bytes for a field map (also used to estimate its `SegmentRow` copy).
pub(crate) fn estimate_fields_bytes(fields: &BTreeMap<String, Value>) -> usize {
    fields.iter().fold(32usize, |acc, (k, v)| {
        acc.saturating_add(24)
            .saturating_add(k.len())
            .saturating_add(estimate_value_bytes(v))
    })
}

/// Estimates retained bytes for a list of evidence references.
pub(crate) fn estimate_evidence_refs_bytes(refs: &[String]) -> usize {
    refs.iter().fold(24usize, |acc, r| {
        acc.saturating_add(24).saturating_add(r.len())
    })
}

/// Estimates retained bytes for a scanned [`Row`].
pub(crate) fn estimate_row_bytes(row: &Row) -> usize {
    estimate_fields_bytes(&row.fields)
        .saturating_add(estimate_evidence_refs_bytes(&row.evidence_refs))
}

/// Estimates retained bytes for a [`JoinKeyTuple`].
pub(crate) fn estimate_join_key_bytes(key: &JoinKeyTuple) -> usize {
    key.components.iter().fold(24usize, |acc, comp| {
        let comp_bytes = match comp {
            JoinKeyScalar::String(s) | JoinKeyScalar::ExactInt(s) => {
                24usize.saturating_add(s.len())
            }
        };
        acc.saturating_add(comp_bytes)
    })
}

/// Estimates retained bytes for a preserved left grain tuple.
pub(crate) fn estimate_grain_bytes(grain: &[AntiJoinGrainField]) -> usize {
    grain.iter().fold(24usize, |acc, g| {
        acc.saturating_add(24)
            .saturating_add(g.field_id.len())
            .saturating_add(estimate_value_bytes(&g.value))
    })
}

/// Estimates retained bytes for one [`AbsenceBasis`].
pub(crate) fn estimate_absence_basis_bytes(basis: &AbsenceBasis) -> usize {
    match basis {
        AbsenceBasis::WitnessedZeroMatch(w) => 192usize
            .saturating_add(estimate_join_key_bytes(&w.key))
            .saturating_add(w.witness_id.len())
            .saturating_add(w.match_witness_digest.len())
            .saturating_add(w.empty_right_bag_digest.len())
            .saturating_add(w.relationship.len())
            .saturating_add(w.obligation_id.len()),
        AbsenceBasis::NullKey(n) => {
            let fields_bytes = n.null_key_fields.iter().fold(24usize, |acc, f| {
                acc.saturating_add(24).saturating_add(f.len())
            });
            64usize
                .saturating_add(n.relationship.len())
                .saturating_add(fields_bytes)
        }
    }
}

/// Estimates retained bytes for an [`AntiJoinRowBasis`].
pub(crate) fn estimate_row_basis_bytes(basis: &AntiJoinRowBasis) -> usize {
    match basis {
        AntiJoinRowBasis::Row { left_grain, basis } => {
            estimate_grain_bytes(left_grain).saturating_add(estimate_absence_basis_bytes(basis))
        }
        AntiJoinRowBasis::Grouped {
            contributing_grains,
            bases,
        } => {
            let grains_bytes = contributing_grains.iter().fold(24usize, |acc, g| {
                acc.saturating_add(estimate_grain_bytes(g))
            });
            let bases_bytes = bases.iter().fold(24usize, |acc, b| {
                acc.saturating_add(estimate_absence_basis_bytes(b))
            });
            grains_bytes.saturating_add(bases_bytes)
        }
    }
}

/// Estimates retained bytes for one [`AntiJoinOutputRow`].
pub(crate) fn estimate_output_row_bytes(row: &AntiJoinOutputRow) -> usize {
    estimate_fields_bytes(&row.fields)
        .saturating_add(estimate_evidence_refs_bytes(&row.evidence_refs))
        .saturating_add(estimate_row_basis_bytes(&row.absence))
}
