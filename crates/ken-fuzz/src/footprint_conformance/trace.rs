//! Test-only runtime dependency tracing and independent footprint-containment verification (`F10`: `EF09`).
//!
//! Captures every logical dependency touched during checked row scans and
//! sufficient-statistics cohort fetches, and verifies containment against the
//! admitted `ken.evidence-footprint/v1` requirements **without** sharing
//! `ken-compiler`'s domain normalization or evaluation helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_compiler::evidence::{
    CanonicalValue, EvidenceFootprint, EvidenceRequirement, EvidenceSubject, NullConstraintKind,
    PopulationDomain,
};
use ken_compiler::{Layer, RelationRef};
use ken_exec::{
    CohortFetchResult, CutProvider, ExecContext, ExecError, Row, SufficientStatsProvider, Value,
};
use serde::{Deserialize, Serialize};

/// Category of logical runtime dependency recorded by test-only trace instrumentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LogicalDependencyKind {
    /// Logical row read at the provider scan boundary.
    RowRead,
    /// Content-addressed sufficient-statistics cohort fetched by the alternate F09 executor.
    CohortRead,
    /// Source-level Bronze assertion record consulted during resolution replay.
    ResolutionRecord,
}

/// One structured logical runtime dependency captured during a conformance run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogicalDependency {
    /// Dependency kind.
    pub kind: LogicalDependencyKind,
    /// Catalog relation name accessed.
    pub relation: String,
    /// Analytical layer accessed.
    pub layer: Layer,
    /// Optional segment/cohort identifier if fetched from a cohort store.
    pub segment_id: Option<String>,
    /// Canonical string rendering of row or cohort key fields.
    pub key_summary: String,
    /// Sorted base field IDs present on the touched row or cohort.
    pub fields: Vec<String>,
    /// Evidence references carried by the touched row or cohort.
    pub evidence_refs: Vec<String>,
}

/// Test-only trace event recorded when a provider boundary is crossed (`EF09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceEvent {
    /// 1-based monotonic event sequence number.
    pub sequence: usize,
    /// Kind of dependency observed.
    pub kind: LogicalDependencyKind,
    /// Cut digest presented at the boundary.
    pub cut_digest: String,
    /// Relation name requested.
    pub relation: String,
    /// Analytical layer requested.
    pub layer: Layer,
    /// Optional segment identifier for cohort fetches.
    pub segment_id: Option<String>,
    /// Number of rows or cohort groups returned.
    pub item_count: usize,
    /// Observed base field identifiers exposed at the boundary.
    pub observed_fields: Vec<String>,
}

/// Serializable snapshot of all test-only trace events and logical dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeTraceLog {
    /// Ordered trace events captured during execution.
    pub events: Vec<TraceEvent>,
    /// Observed logical dependencies captured during execution.
    pub dependencies: Vec<LogicalDependency>,
}

/// Result of checking runtime trace dependencies against an admitted footprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyContainmentReport {
    /// `true` iff every traced relation, layer, field, and row/cohort dependency lies inside the footprint.
    pub contained: bool,
    /// Total logical dependencies verified.
    pub dependencies_checked: usize,
    /// First dependency that escaped the admitted footprint, if any.
    pub first_differing_dependency: Option<String>,
}

/// Tracing wrapper around any [`CutProvider`] recording test-only scan events and logical rows.
#[derive(Debug)]
pub struct TracingCutProvider<P> {
    inner: P,
    seq: AtomicUsize,
    events: Mutex<Vec<TraceEvent>>,
    dependencies: Mutex<Vec<LogicalDependency>>,
    rows_snapshot: Mutex<Vec<(RelationRef, Vec<Row>)>>,
}

impl<P> TracingCutProvider<P> {
    /// Wraps `inner` with an empty test-only trace log.
    #[must_use]
    pub const fn new(inner: P) -> Self {
        Self {
            inner,
            seq: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
            dependencies: Mutex::new(Vec::new()),
            rows_snapshot: Mutex::new(Vec::new()),
        }
    }

    /// Returns total scan calls observed.
    #[must_use]
    pub fn scan_count(&self) -> usize {
        self.seq.load(Ordering::SeqCst)
    }

    /// Returns a cloned [`RuntimeTraceLog`] snapshot.
    #[must_use]
    pub fn trace_log(&self) -> RuntimeTraceLog {
        let events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let dependencies = self
            .dependencies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        RuntimeTraceLog {
            events,
            dependencies,
        }
    }

    /// Returns cloned scanned `(relation, rows)` snapshots observed at the boundary.
    #[must_use]
    pub fn scanned_batches(&self) -> Vec<(RelationRef, Vec<Row>)> {
        self.rows_snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl<P: CutProvider> CutProvider for TracingCutProvider<P> {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        let sequence = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let rows = self.inner.scan(relation, cut_digest, ctx)?;

        let mut field_union = BTreeSet::new();
        let mut deps = Vec::with_capacity(rows.len());
        for row in &rows {
            let fields: Vec<String> = row.fields.keys().cloned().collect();
            for f in &fields {
                field_union.insert(f.clone());
            }
            deps.push(LogicalDependency {
                kind: LogicalDependencyKind::RowRead,
                relation: relation.name.clone(),
                layer: relation.layer,
                segment_id: None,
                key_summary: summarize_exec_row(row),
                fields,
                evidence_refs: row.evidence_refs.clone(),
            });
        }

        let event = TraceEvent {
            sequence,
            kind: LogicalDependencyKind::RowRead,
            cut_digest: cut_digest.to_owned(),
            relation: relation.name.clone(),
            layer: relation.layer,
            segment_id: None,
            item_count: rows.len(),
            observed_fields: field_union.into_iter().collect(),
        };

        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
        self.dependencies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(deps);
        self.rows_snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((relation.clone(), rows.clone()));

        Ok(rows)
    }
}

/// Projection-restricting [`CutProvider`] exposing **only** `allowed_fields` on every scanned row.
///
/// Used by the F10 dependency containment checker: if an admitted plan actually reads
/// a field missing from its footprint, executing against this provider fails closed with
/// `ExecError::MissingField` (proving a field dependency escaped the footprint).
#[derive(Debug)]
pub struct FieldRestrictedCutProvider<'a, P> {
    inner: &'a P,
    allowed_fields: BTreeSet<String>,
}

impl<'a, P> FieldRestrictedCutProvider<'a, P> {
    /// Wraps `inner`, stripping any row column not in `allowed_fields`.
    #[must_use]
    pub const fn new(inner: &'a P, allowed_fields: BTreeSet<String>) -> Self {
        Self {
            inner,
            allowed_fields,
        }
    }
}

impl<P: CutProvider> CutProvider for FieldRestrictedCutProvider<'_, P> {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        let rows = self.inner.scan(relation, cut_digest, ctx)?;
        let projected = rows
            .into_iter()
            .map(|row| {
                let kept = row
                    .fields
                    .into_iter()
                    .filter(|(k, _)| self.allowed_fields.contains(k))
                    .collect();
                Row::with_evidence(kept, row.evidence_refs)
            })
            .collect();
        Ok(projected)
    }
}

/// Traced cohort metadata recorded by [`TracingSufficientStatsProvider`].
pub type TracedCohortRecord = (String, Layer, String, PopulationDomain, Vec<String>);

/// Tracing wrapper around any [`SufficientStatsProvider`] recording cohort fetches (`F09`, `EF09`).
#[derive(Debug)]
pub struct TracingSufficientStatsProvider<'a, P: SufficientStatsProvider> {
    inner: &'a P,
    seq: AtomicUsize,
    events: Mutex<Vec<TraceEvent>>,
    dependencies: Mutex<Vec<LogicalDependency>>,
    fetched_domains: Mutex<Vec<TracedCohortRecord>>,
}

impl<'a, P: SufficientStatsProvider> TracingSufficientStatsProvider<'a, P> {
    /// Wraps `inner` with an empty test-only cohort trace log.
    #[must_use]
    pub const fn new(inner: &'a P) -> Self {
        Self {
            inner,
            seq: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
            dependencies: Mutex::new(Vec::new()),
            fetched_domains: Mutex::new(Vec::new()),
        }
    }

    /// Returns total cohort fetch calls observed.
    #[must_use]
    pub fn fetch_count(&self) -> usize {
        self.seq.load(Ordering::SeqCst)
    }

    /// Returns a cloned [`RuntimeTraceLog`] snapshot.
    #[must_use]
    pub fn trace_log(&self) -> RuntimeTraceLog {
        let events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let dependencies = self
            .dependencies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        RuntimeTraceLog {
            events,
            dependencies,
        }
    }

    /// Returns fetched `(segment_id, layer, relation, domain, stat_fields)` tuples.
    #[must_use]
    pub fn fetched_cohorts(&self) -> Vec<TracedCohortRecord> {
        self.fetched_domains
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl<P: SufficientStatsProvider> SufficientStatsProvider for TracingSufficientStatsProvider<'_, P> {
    fn fetch_cohort(
        &self,
        subject: &EvidenceSubject,
        segment_id: &str,
        expected_content_digest: &str,
        ctx: &ExecContext,
    ) -> Result<CohortFetchResult, ExecError> {
        let sequence = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let result = self
            .inner
            .fetch_cohort(subject, segment_id, expected_content_digest, ctx)?;

        if let CohortFetchResult::Cohort(cohort) = &result {
            let mut field_set = BTreeSet::new();
            for group in &cohort.groups {
                for k in group.group_keys.keys() {
                    field_set.insert(k.clone());
                }
                for f in group.field_stats.keys() {
                    field_set.insert(f.clone());
                }
            }
            let observed_fields: Vec<String> = field_set.into_iter().collect();
            let event = TraceEvent {
                sequence,
                kind: LogicalDependencyKind::CohortRead,
                cut_digest: subject.native_cut_digest.clone(),
                relation: cohort.relation.clone(),
                layer: cohort.layer,
                segment_id: Some(cohort.segment_id.clone()),
                item_count: cohort.groups.len(),
                observed_fields: observed_fields.clone(),
            };
            let dep = LogicalDependency {
                kind: LogicalDependencyKind::CohortRead,
                relation: cohort.relation.clone(),
                layer: cohort.layer,
                segment_id: Some(cohort.segment_id.clone()),
                key_summary: format!(
                    "cohort={} groups={}",
                    cohort.segment_id,
                    cohort.groups.len()
                ),
                fields: observed_fields.clone(),
                evidence_refs: cohort.cohort_evidence_refs.clone(),
            };
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(event);
            self.dependencies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(dep);
            self.fetched_domains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((
                    cohort.segment_id.clone(),
                    cohort.layer,
                    cohort.relation.clone(),
                    cohort.domain.clone(),
                    observed_fields,
                ));
        }
        Ok(result)
    }
}

/// Checks that every traced scan relation, layer, accessed field, and relevant row dependency
/// lies within the requirements of `selected_alternative_id` in `footprint`.
///
/// Evaluates domain membership independently (without reusing `ken_compiler::domain`).
#[must_use]
pub fn check_row_trace_contained_in_footprint(
    footprint: &EvidenceFootprint,
    selected_alternative_id: &str,
    traced_batches: &[(RelationRef, Vec<Row>)],
    required_runtime_fields: &BTreeSet<String>,
    relevant_rows: &[Row],
) -> DependencyContainmentReport {
    let reqs = requirements_for_alternative(footprint, selected_alternative_id);
    if reqs.is_empty() {
        return DependencyContainmentReport {
            contained: false,
            dependencies_checked: 0,
            first_differing_dependency: Some(format!(
                "selected alternative {selected_alternative_id:?} binds zero footprint requirements"
            )),
        };
    }

    let mut checked = 0usize;

    // 1. Relation & layer containment for every physical scan event.
    for (rel, _) in traced_batches {
        checked = checked.saturating_add(1);
        let matches_any = reqs
            .iter()
            .any(|req| req.relation == rel.name && req.layer == rel.layer);
        if !matches_any {
            return DependencyContainmentReport {
                contained: false,
                dependencies_checked: checked,
                first_differing_dependency: Some(format!(
                    "scanned relation {:?} at layer {:?} is outside admitted footprint",
                    rel.name, rel.layer
                )),
            };
        }
    }

    // 2. Field containment: every field required at runtime must appear in the admitted requirements.
    let footprint_fields: BTreeSet<&str> = reqs
        .iter()
        .flat_map(|req| req.fields.iter().map(|f| f.field_id.as_str()))
        .collect();
    for field in required_runtime_fields {
        checked = checked.saturating_add(1);
        if !footprint_fields.contains(field.as_str()) {
            return DependencyContainmentReport {
                contained: false,
                dependencies_checked: checked,
                first_differing_dependency: Some(format!(
                    "runtime field dependency {field:?} is missing from admitted footprint fields"
                )),
            };
        }
    }

    // 3. Row domain containment: every logical row that contributed to the query must satisfy
    //    at least one admitted requirement's PopulationDomain (evaluated independently).
    for row in relevant_rows {
        checked = checked.saturating_add(1);
        let covered = reqs
            .iter()
            .any(|req| independent_exec_row_matches_domain(row, &req.domain));
        if !covered {
            return DependencyContainmentReport {
                contained: false,
                dependencies_checked: checked,
                first_differing_dependency: Some(format!(
                    "row dependency {{{}}} falls outside admitted footprint domain",
                    summarize_exec_row(row)
                )),
            };
        }
    }

    DependencyContainmentReport {
        contained: true,
        dependencies_checked: checked,
        first_differing_dependency: None,
    }
}

/// Checks that every fetched sufficient-statistics cohort lies inside the admitted footprint's
/// `selected_alternative_id` requirements and fields.
#[must_use]
pub fn check_cohort_trace_contained_in_footprint(
    footprint: &EvidenceFootprint,
    selected_alternative_id: &str,
    fetched_cohorts: &[TracedCohortRecord],
    required_stat_fields: &BTreeSet<String>,
) -> DependencyContainmentReport {
    let reqs = requirements_for_alternative(footprint, selected_alternative_id);
    if reqs.is_empty() {
        return DependencyContainmentReport {
            contained: false,
            dependencies_checked: 0,
            first_differing_dependency: Some(format!(
                "selected sufficient-statistics alternative {selected_alternative_id:?} binds zero requirements"
            )),
        };
    }

    let footprint_fields: BTreeSet<&str> = reqs
        .iter()
        .flat_map(|req| req.fields.iter().map(|f| f.field_id.as_str()))
        .collect();
    let mut checked = 0usize;

    for field in required_stat_fields {
        checked = checked.saturating_add(1);
        if !footprint_fields.contains(field.as_str()) {
            return DependencyContainmentReport {
                contained: false,
                dependencies_checked: checked,
                first_differing_dependency: Some(format!(
                    "sufficient-statistics field dependency {field:?} missing from admitted footprint"
                )),
            };
        }
    }

    for (seg_id, layer, relation, cohort_domain, fields) in fetched_cohorts {
        checked = checked.saturating_add(1);
        let rel_ok = reqs
            .iter()
            .any(|req| req.relation == *relation && req.layer == *layer);
        if !rel_ok {
            return DependencyContainmentReport {
                contained: false,
                dependencies_checked: checked,
                first_differing_dependency: Some(format!(
                    "fetched cohort {seg_id:?} ({relation:?} at {layer:?}) outside footprint"
                )),
            };
        }
        let domain_ok = reqs.iter().any(|req| {
            req.relation == *relation
                && req.layer == *layer
                && independent_domain_contained_in(cohort_domain, &req.domain)
        });
        if !domain_ok {
            return DependencyContainmentReport {
                contained: false,
                dependencies_checked: checked,
                first_differing_dependency: Some(format!(
                    "fetched cohort {seg_id:?} domain falls outside admitted footprint"
                )),
            };
        }
        for f in fields {
            if required_stat_fields.contains(f) && !footprint_fields.contains(f.as_str()) {
                return DependencyContainmentReport {
                    contained: false,
                    dependencies_checked: checked,
                    first_differing_dependency: Some(format!(
                        "cohort {seg_id:?} accessed field {f:?} outside admitted footprint"
                    )),
                };
            }
        }
    }

    DependencyContainmentReport {
        contained: true,
        dependencies_checked: checked,
        first_differing_dependency: None,
    }
}

/// Independently tests whether an execution [`Row`] falls inside an RFC 10 [`PopulationDomain`].
///
/// Deliberately implemented from scratch without calling `ken_compiler::domain`.
#[must_use]
pub fn independent_exec_row_matches_domain(row: &Row, domain: &PopulationDomain) -> bool {
    if domain.unrestricted {
        return true;
    }

    for eq in &domain.equalities {
        let Some(val) = row.fields.get(&eq.field_id) else {
            return false;
        };
        if !exec_value_equals_canonical(val, &eq.value) {
            return false;
        }
    }

    for ks in &domain.key_sets {
        let Some(val) = row.fields.get(&ks.field_id) else {
            return false;
        };
        if !ks
            .values
            .iter()
            .any(|cv| exec_value_equals_canonical(val, cv))
        {
            return false;
        }
    }

    for iv in &domain.intervals {
        let Some(val) = row.fields.get(&iv.field_id) else {
            return false;
        };
        if matches!(val, Value::Null) {
            return false;
        }
        if let Some(lo) = &iv.lower_inclusive {
            let Some(ord) = compare_exec_to_canonical(val, lo) else {
                return false;
            };
            if ord == std::cmp::Ordering::Less {
                return false;
            }
        }
        if let Some(hi) = &iv.upper_exclusive {
            let Some(ord) = compare_exec_to_canonical(val, hi) else {
                return false;
            };
            if ord != std::cmp::Ordering::Less {
                return false;
            }
        }
    }

    for nc in &domain.null_constraints {
        let val = row.fields.get(&nc.field_id).unwrap_or(&Value::Null);
        let is_null = matches!(val, Value::Null);
        match nc.constraint {
            NullConstraintKind::IsNull if !is_null => return false,
            NullConstraintKind::IsNotNull if is_null => return false,
            NullConstraintKind::IsNull | NullConstraintKind::IsNotNull => {}
        }
    }

    true
}

fn requirements_for_alternative<'a>(
    footprint: &'a EvidenceFootprint,
    selected_alternative_id: &str,
) -> Vec<&'a EvidenceRequirement> {
    let Some(alt) = footprint
        .alternatives
        .iter()
        .find(|a| a.alternative_id == selected_alternative_id)
    else {
        return Vec::new();
    };
    let req_map: BTreeMap<&str, &EvidenceRequirement> = footprint
        .requirements
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    alt.requirement_ids
        .iter()
        .filter_map(|id| req_map.get(id.as_str()).copied())
        .collect()
}

fn exec_value_equals_canonical(val: &Value, canonical: &CanonicalValue) -> bool {
    match (val, canonical) {
        (Value::Null, CanonicalValue::Null) => true,
        (Value::Bool(a), CanonicalValue::Bool(b)) => a == b,
        (Value::String(a), CanonicalValue::String(b)) => a == b,
        (Value::ExactInt(a), CanonicalValue::ExactInt(b)) => a.to_canonical_string() == b.as_str(),
        (Value::ExactRational(a), CanonicalValue::ExactRational(b)) => {
            a.num_string() == b.num() && a.den_string() == b.den()
        }
        (Value::Binary64Finite(a), CanonicalValue::Binary64Finite(b)) => {
            let na = if *a == 0.0 { 0.0 } else { *a };
            let nb = if *b == 0.0 { 0.0 } else { *b };
            na.to_bits() == nb.to_bits()
        }
        _ => false,
    }
}

fn compare_exec_to_canonical(
    val: &Value,
    canonical: &CanonicalValue,
) -> Option<std::cmp::Ordering> {
    match (val, canonical) {
        (Value::Bool(a), CanonicalValue::Bool(b)) => Some(a.cmp(b)),
        (Value::String(a), CanonicalValue::String(b)) => Some(a.as_bytes().cmp(b.as_bytes())),
        (Value::ExactInt(a), CanonicalValue::ExactInt(b)) => {
            let ai = a.to_canonical_string().parse::<i128>().ok()?;
            let bi = b.as_str().parse::<i128>().ok()?;
            Some(ai.cmp(&bi))
        }
        (Value::Binary64Finite(a), CanonicalValue::Binary64Finite(b)) => a.partial_cmp(b),
        _ => None,
    }
}

/// Independently tests whether `inner` [`PopulationDomain`] is contained within `outer`
/// (`inner ⊆ outer`), without sharing `ken_compiler::domain` normalization or solver logic.
#[must_use]
pub fn independent_domain_contained_in(inner: &PopulationDomain, outer: &PopulationDomain) -> bool {
    if outer.unrestricted {
        return true;
    }
    if let Some(outer_role) = outer.temporal_role
        && inner.temporal_role != Some(outer_role)
    {
        return false;
    }

    outer
        .equalities
        .iter()
        .all(|eq| domain_satisfies_equality(inner, &eq.field_id, &eq.value))
        && outer
            .key_sets
            .iter()
            .all(|ks| domain_satisfies_key_set(inner, &ks.field_id, &ks.values))
        && outer.intervals.iter().all(|iv| {
            domain_satisfies_interval(
                inner,
                &iv.field_id,
                iv.lower_inclusive.as_ref(),
                iv.upper_exclusive.as_ref(),
            )
        })
        && outer
            .null_constraints
            .iter()
            .all(|nc| domain_satisfies_null_constraint(inner, &nc.field_id, nc.constraint))
}

fn domain_satisfies_equality(
    inner: &PopulationDomain,
    field_id: &str,
    expected: &CanonicalValue,
) -> bool {
    let eq_matches = inner
        .equalities
        .iter()
        .any(|c_eq| c_eq.field_id == field_id && canonical_values_equal(&c_eq.value, expected));
    let ks_matches = inner.key_sets.iter().any(|c_ks| {
        c_ks.field_id == field_id
            && !c_ks.values.is_empty()
            && c_ks
                .values
                .iter()
                .all(|cv| canonical_values_equal(cv, expected))
    });
    eq_matches || ks_matches
}

fn domain_satisfies_key_set(
    inner: &PopulationDomain,
    field_id: &str,
    allowed: &[CanonicalValue],
) -> bool {
    let eq_matches = inner.equalities.iter().any(|c_eq| {
        c_eq.field_id == field_id
            && allowed
                .iter()
                .any(|ov| canonical_values_equal(&c_eq.value, ov))
    });
    let ks_matches = inner.key_sets.iter().any(|c_ks| {
        c_ks.field_id == field_id
            && !c_ks.values.is_empty()
            && c_ks
                .values
                .iter()
                .all(|cv| allowed.iter().any(|ov| canonical_values_equal(cv, ov)))
    });
    eq_matches || ks_matches
}

fn domain_satisfies_interval(
    inner: &PopulationDomain,
    field_id: &str,
    lo: Option<&CanonicalValue>,
    hi: Option<&CanonicalValue>,
) -> bool {
    let eq_matches = inner
        .equalities
        .iter()
        .any(|c_eq| c_eq.field_id == field_id && canonical_value_in_interval(&c_eq.value, lo, hi));
    let ks_matches = inner.key_sets.iter().any(|c_ks| {
        c_ks.field_id == field_id
            && !c_ks.values.is_empty()
            && c_ks
                .values
                .iter()
                .all(|cv| canonical_value_in_interval(cv, lo, hi))
    });
    let iv_matches = inner.intervals.iter().any(|c_iv| {
        c_iv.field_id == field_id
            && interval_contained_in(
                c_iv.lower_inclusive.as_ref(),
                c_iv.upper_exclusive.as_ref(),
                lo,
                hi,
            )
    });
    eq_matches || ks_matches || iv_matches
}

fn domain_satisfies_null_constraint(
    inner: &PopulationDomain,
    field_id: &str,
    constraint: NullConstraintKind,
) -> bool {
    match constraint {
        NullConstraintKind::IsNull => {
            inner.null_constraints.iter().any(|c_nc| {
                c_nc.field_id == field_id && c_nc.constraint == NullConstraintKind::IsNull
            }) || inner
                .equalities
                .iter()
                .any(|c_eq| c_eq.field_id == field_id && matches!(c_eq.value, CanonicalValue::Null))
        }
        NullConstraintKind::IsNotNull => {
            inner.null_constraints.iter().any(|c_nc| {
                c_nc.field_id == field_id && c_nc.constraint == NullConstraintKind::IsNotNull
            }) || inner.equalities.iter().any(|c_eq| {
                c_eq.field_id == field_id && !matches!(c_eq.value, CanonicalValue::Null)
            }) || inner.key_sets.iter().any(|c_ks| {
                c_ks.field_id == field_id
                    && !c_ks.values.is_empty()
                    && c_ks
                        .values
                        .iter()
                        .all(|cv| !matches!(cv, CanonicalValue::Null))
            }) || inner.intervals.iter().any(|c_iv| c_iv.field_id == field_id)
        }
    }
}

fn canonical_values_equal(a: &CanonicalValue, b: &CanonicalValue) -> bool {
    match (a, b) {
        (CanonicalValue::Null, CanonicalValue::Null) => true,
        (CanonicalValue::Bool(x), CanonicalValue::Bool(y)) => x == y,
        (CanonicalValue::String(x), CanonicalValue::String(y)) => x == y,
        (CanonicalValue::ExactInt(x), CanonicalValue::ExactInt(y)) => x.as_str() == y.as_str(),
        (CanonicalValue::ExactRational(x), CanonicalValue::ExactRational(y)) => {
            x.num() == y.num() && x.den() == y.den()
        }
        (CanonicalValue::Binary64Finite(x), CanonicalValue::Binary64Finite(y)) => {
            let nx = if *x == 0.0 { 0.0 } else { *x };
            let ny = if *y == 0.0 { 0.0 } else { *y };
            nx.to_bits() == ny.to_bits()
        }
        _ => false,
    }
}

fn compare_canonical_values(a: &CanonicalValue, b: &CanonicalValue) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (CanonicalValue::Bool(x), CanonicalValue::Bool(y)) => Some(x.cmp(y)),
        (CanonicalValue::String(x), CanonicalValue::String(y)) => {
            Some(x.as_bytes().cmp(y.as_bytes()))
        }
        (CanonicalValue::ExactInt(x), CanonicalValue::ExactInt(y)) => {
            let xi = x.as_str().parse::<i128>().ok()?;
            let yi = y.as_str().parse::<i128>().ok()?;
            Some(xi.cmp(&yi))
        }
        (CanonicalValue::Binary64Finite(x), CanonicalValue::Binary64Finite(y)) => x.partial_cmp(y),
        _ => None,
    }
}

fn canonical_value_in_interval(
    val: &CanonicalValue,
    lo: Option<&CanonicalValue>,
    hi: Option<&CanonicalValue>,
) -> bool {
    if matches!(val, CanonicalValue::Null) {
        return false;
    }
    if let Some(lower) = lo {
        let Some(ord) = compare_canonical_values(val, lower) else {
            return false;
        };
        if ord == std::cmp::Ordering::Less {
            return false;
        }
    }
    if let Some(upper) = hi {
        let Some(ord) = compare_canonical_values(val, upper) else {
            return false;
        };
        if ord != std::cmp::Ordering::Less {
            return false;
        }
    }
    true
}

fn interval_contained_in(
    inner_lo: Option<&CanonicalValue>,
    inner_hi: Option<&CanonicalValue>,
    outer_lo: Option<&CanonicalValue>,
    outer_hi: Option<&CanonicalValue>,
) -> bool {
    if let Some(o_lo) = outer_lo {
        let Some(i_lo) = inner_lo else {
            return false;
        };
        let Some(ord) = compare_canonical_values(i_lo, o_lo) else {
            return false;
        };
        if ord == std::cmp::Ordering::Less {
            return false;
        }
    }
    if let Some(o_hi) = outer_hi {
        let Some(i_hi) = inner_hi else {
            return false;
        };
        let Some(ord) = compare_canonical_values(i_hi, o_hi) else {
            return false;
        };
        if ord == std::cmp::Ordering::Greater {
            return false;
        }
    }
    true
}

/// Renders a deterministic concise summary of an execution [`Row`].
#[must_use]
pub fn summarize_exec_row(row: &Row) -> String {
    let mut parts = Vec::with_capacity(row.fields.len());
    for (k, v) in &row.fields {
        let rendered = match v {
            Value::Null => "NULL".to_owned(),
            Value::Bool(b) => b.to_string(),
            Value::String(s) => format!("{s:?}"),
            Value::ExactInt(i) => i.to_canonical_string(),
            Value::ExactRational(r) => format!("{}/{}", r.num_string(), r.den_string()),
            Value::Binary64Finite(f) => format!("{f}"),
        };
        parts.push(format!("{k}={rendered}"));
    }
    if !row.evidence_refs.is_empty() {
        parts.push(format!("ev={:?}", row.evidence_refs));
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{ObservationKind, PlanStrategy};
    use ken_compiler::footprint::FootprintRequest;
    use ken_compiler::parse_sql_to_ir;
    use ken_compiler::sufficient_stats::{
        SufficientStatsRewritePolicy, analyze_sufficient_stats_rewrite,
    };
    use ken_numeric::NumericProfile;

    use crate::footprint_conformance::corpus::{CUT_BASE, F10WorldEnv, cohort_domain};

    #[test]
    fn cohort_trace_containment_rejects_cohort_outside_footprint_domain() -> Result<(), String> {
        // Oracle: RFC 10 EF09 & G-19 — a cohort trace carrying cohort `c2` must be rejected
        // by check_cohort_trace_contained_in_footprint when the admitted footprint only covers `c1`.
        let env = F10WorldEnv::new()?;
        let subject = env.subject(CUT_BASE, NumericProfile::ExactV1)?;
        let c1_ir = parse_sql_to_ir(
            "SELECT AVG(success) AS avg_success, SUM(success) AS total_success \
             FROM ab_trials WHERE cohort = 'c1'",
        )
        .map_err(|e| e.to_string())?;
        let mut req =
            FootprintRequest::query(&subject, &env.catalog, vec![ObservationKind::Values]);
        req.field_types.clone_from(&env.field_types);
        let rewrite = analyze_sufficient_stats_rewrite(
            &c1_ir,
            &req,
            &DomainBudget::DEFAULT,
            SufficientStatsRewritePolicy::Enabled,
        )
        .map_err(|e| e.to_string())?;
        let alt_id = rewrite
            .footprint
            .alternatives
            .iter()
            .find(|a| a.strategy == PlanStrategy::SufficientStatistics)
            .map(|a| a.alternative_id.clone())
            .ok_or_else(|| "missing SufficientStatistics alternative".to_owned())?;

        let required_fields = BTreeSet::from(["cohort".to_owned(), "success".to_owned()]);
        let traced_c1_only = vec![(
            "seg-cohort-1".to_owned(),
            Layer::Silver,
            "ab_trials".to_owned(),
            cohort_domain("c1"),
            vec!["success".to_owned()],
        )];
        let ok_report = check_cohort_trace_contained_in_footprint(
            &rewrite.footprint,
            &alt_id,
            &traced_c1_only,
            &required_fields,
        );
        assert!(
            ok_report.contained,
            "cohort c1 must be contained in c1 footprint, got: {:?}",
            ok_report.first_differing_dependency
        );

        let traced_with_c2 = vec![
            traced_c1_only[0].clone(),
            (
                "seg-cohort-2".to_owned(),
                Layer::Silver,
                "ab_trials".to_owned(),
                cohort_domain("c2"),
                vec!["success".to_owned()],
            ),
        ];
        let bad_report = check_cohort_trace_contained_in_footprint(
            &rewrite.footprint,
            &alt_id,
            &traced_with_c2,
            &required_fields,
        );
        assert!(
            !bad_report.contained,
            "cohort c2 MUST be rejected by check_cohort_trace_contained_in_footprint against c1-only footprint"
        );
        Ok(())
    }
}
