//! Independent small-world reference oracle for RFC 10 footprints (`F10`: `EF06`, `EF09`).
//!
//! Deliberately implements its own Bronze-to-Silver resolution engine, relational
//! query evaluator (`Scan`, `Filter`, `Group`, `Project`, `Sort`, `Limit`), exact
//! rational arithmetic (`i128` + Euclid GCD), completion determinacy checker
//! (`RFC 10 §1`), and observation comparator — sharing **zero** normalizers,
//! domain solvers, or execution helpers with `ken-compiler`, `ken-exec`, or
//! `ken-history`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::evidence::{CanonicalValue, ObservationKind, PopulationDomain};
use ken_compiler::{
    AggregateOp, BooleanOp, CompareOp, Expr, LiteralValue, NullsOrder, QueryIr, QueryNode,
    SortDirection, SortKey,
};
use ken_exec::{Row, Value};
use serde::{Deserialize, Serialize};

/// Independent typed scalar value evaluated by the F10 reference oracle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum OracleValue {
    /// SQL `NULL`.
    Null,
    /// Boolean scalar.
    Bool {
        /// Boolean value.
        value: bool,
    },
    /// UTF-8 string scalar (also used for ISO calendar days and timestamps).
    String {
        /// UTF-8 text.
        value: String,
    },
    /// Exact signed 128-bit integer (rendered as decimal string for JCS safety).
    Int {
        /// Exact integer value.
        value: i128,
    },
    /// Exact reduced rational `num / den` with `den > 0` and `gcd(|num|, den) == 1`.
    Rational {
        /// Reduced signed numerator.
        num: i128,
        /// Positive reduced denominator.
        den: i128,
    },
    /// Finite IEEE-754 binary64 stored by canonical normalized bits (`-0.0 -> +0.0`).
    Binary64Bits {
        /// Canonical IEEE-754 bit pattern.
        bits: u64,
    },
}

impl OracleValue {
    /// Constructs a canonical reduced exact rational (`den > 0`).
    #[must_use]
    pub fn rational(num: i128, den: i128) -> Option<Self> {
        if den == 0 {
            return None;
        }
        let (mut n, mut d) = if den < 0 {
            (num.checked_neg()?, den.checked_neg()?)
        } else {
            (num, den)
        };
        if n == 0 {
            return Some(Self::Rational { num: 0, den: 1 });
        }
        let g = gcd_u128(n.unsigned_abs(), d.unsigned_abs());
        let g_i128 = i128::try_from(g).ok()?;
        n /= g_i128;
        d /= g_i128;
        Some(Self::Rational { num: n, den: d })
    }

    /// Constructs a finite binary64 value, normalizing `-0.0` to `0.0`.
    #[must_use]
    pub fn binary64(v: f64) -> Option<Self> {
        if !v.is_finite() {
            return None;
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Some(Self::Binary64Bits {
            bits: normalized.to_bits(),
        })
    }

    /// Converts a `ken_exec::Value` into an [`OracleValue`] for comparison.
    #[must_use]
    pub fn from_exec_value(val: &Value) -> Option<Self> {
        match val {
            Value::Null => Some(Self::Null),
            Value::Bool(b) => Some(Self::Bool { value: *b }),
            Value::String(s) => Some(Self::String { value: s.clone() }),
            Value::ExactInt(i) => i
                .to_canonical_string()
                .parse::<i128>()
                .ok()
                .map(|value| Self::Int { value }),
            Value::ExactRational(r) => {
                let n = r.num_string().parse::<i128>().ok()?;
                let d = r.den_string().parse::<i128>().ok()?;
                Self::rational(n, d)
            }
            Value::Binary64Finite(f) => Self::binary64(*f),
        }
    }

    /// Renders a deterministic string for canonical tie-breaking and diagnostics.
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Bool { value } => format!("bool:{value}"),
            Self::String { value } => format!("str:{value}"),
            Self::Int { value } => format!("int:{value}"),
            Self::Rational { num, den } => format!("rat:{num}/{den}"),
            Self::Binary64Bits { bits } => {
                let f = f64::from_bits(*bits);
                format!("f64:{f}")
            }
        }
    }
}

/// One row evaluated by the independent F10 reference oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleRow {
    /// Column values keyed by field/alias name.
    pub fields: BTreeMap<String, OracleValue>,
    /// Native evidence references backing this row.
    pub evidence_refs: Vec<String>,
}

impl OracleRow {
    /// Converts a `ken_exec::Row` into an [`OracleRow`].
    #[must_use]
    pub fn from_exec_row(row: &Row) -> Option<Self> {
        let mut fields = BTreeMap::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), OracleValue::from_exec_value(v)?);
        }
        Some(Self {
            fields,
            evidence_refs: row.evidence_refs.clone(),
        })
    }

    /// Converts this [`OracleRow`] into a `ken_exec::Row` using exact numeric values.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic string if an exact numeric conversion fails.
    pub fn to_exec_row(&self) -> Result<Row, String> {
        let tracker = ken_numeric::ExactTracker::new(ken_numeric::ExactBudget::default());
        let mut fields = BTreeMap::new();
        for (k, v) in &self.fields {
            let ev = match v {
                OracleValue::Null => Value::Null,
                OracleValue::Bool { value } => Value::Bool(*value),
                OracleValue::String { value } => Value::String(value.clone()),
                OracleValue::Int { value } => Value::ExactInt(
                    ken_numeric::ExactBigInt::from_i128(*value, &tracker)
                        .map_err(|e| e.to_string())?,
                ),
                OracleValue::Rational { num, den } => {
                    let n = ken_numeric::ExactBigInt::from_i128(*num, &tracker)
                        .map_err(|e| e.to_string())?;
                    let d = ken_numeric::ExactBigInt::from_i128(*den, &tracker)
                        .map_err(|e| e.to_string())?;
                    Value::ExactRational(
                        ken_numeric::ExactBigRational::from_ints(&n, &d, &tracker)
                            .map_err(|e| e.to_string())?,
                    )
                }
                OracleValue::Binary64Bits { bits } => Value::Binary64Finite(f64::from_bits(*bits)),
            };
            fields.insert(k.clone(), ev);
        }
        Ok(Row::with_evidence(fields, self.evidence_refs.clone()))
    }

    fn canonical_fields_key(&self) -> String {
        let mut parts = Vec::with_capacity(self.fields.len());
        for (k, v) in &self.fields {
            parts.push(format!("{k}={}", v.render()));
        }
        parts.join("\0")
    }

    fn sorted_evidence_set(&self) -> Vec<String> {
        self.evidence_refs
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Independent Bronze-to-Silver resolution & retraction oracle
// ---------------------------------------------------------------------------

/// Kind of Bronze testimony event in the independent oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum OracleAssertionKind {
    /// Asserts an active row payload for `fact_id`.
    Assert {
        /// Asserted field values.
        fields: BTreeMap<String, OracleValue>,
    },
    /// Logically deletes `fact_id` if this assertion wins precedence.
    Tombstone,
    /// Retracts a prior assertion `(target_run, target_seq)` for the same `fact_id`.
    Retract {
        /// Target run identifier.
        target_run: String,
        /// Target sequence number.
        target_seq: u64,
    },
}

/// One Bronze assertion record in the independent oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleAssertion {
    /// Run identifier.
    pub run: String,
    /// Sequence number within `run`.
    pub seq: u64,
    /// Logical fact identifier.
    pub fact_id: String,
    /// Effective/event logical timestamp.
    pub effective_at: i64,
    /// Observation logical timestamp (primary precedence key).
    pub observed_at: i64,
    /// Assertion kind (`Assert`, `Tombstone`, or `Retract`).
    pub kind: OracleAssertionKind,
    /// Native evidence reference for this assertion.
    pub evidence_ref: String,
}

/// Independent resolution outcome for one `fact_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleFactResolution {
    /// Logical fact identifier.
    pub fact_id: String,
    /// Winning `(run, seq)` if any non-retracted assertion or tombstone survived.
    pub winner: Option<(String, u64)>,
    /// Winning active row if the winner was `Assert` (absent on `Tombstone` or empty).
    pub active_row: Option<OracleRow>,
    /// All non-retracted `(run, seq)` IDs considered, ordered lowest to highest precedence.
    pub considered: Vec<(String, u64)>,
    /// All retracted `(run, seq)` IDs in sorted order.
    pub retracted: Vec<(String, u64)>,
    /// `true` iff the winning assertion is a `Tombstone`.
    pub tombstoned: bool,
}

/// Complete resolved Silver state produced by [`resolve_oracle_history`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleResolvedHistory {
    /// Active resolved Silver rows ordered deterministically by `fact_id`.
    pub silver_rows: Vec<OracleRow>,
    /// Per-fact resolution testimony keyed by `fact_id`.
    pub facts: BTreeMap<String, OracleFactResolution>,
}

/// Independently resolves Bronze assertions into active Silver rows and full resolution
/// testimony, without calling `ken-history`.
///
/// Precedence among non-retracted assertions for one `fact_id` is
/// `(observed_at, effective_at, run, seq)` — highest wins.
///
/// # Errors
///
/// Returns a diagnostic string on duplicate conflicting `(run, seq)`, self-retraction,
/// missing retraction target, or cross-fact retraction.
pub fn resolve_oracle_history(
    assertions: &[OracleAssertion],
) -> Result<OracleResolvedHistory, String> {
    let mut by_id: BTreeMap<(String, u64), &OracleAssertion> = BTreeMap::new();
    for a in assertions {
        let key = (a.run.clone(), a.seq);
        if let Some(prev) = by_id.insert(key.clone(), a)
            && prev != a
        {
            return Err(format!("conflicting assertion identity {key:?}"));
        }
    }

    let mut retracted_ids: BTreeSet<(String, u64)> = BTreeSet::new();
    for a in by_id.values() {
        if let OracleAssertionKind::Retract {
            target_run,
            target_seq,
        } = &a.kind
        {
            let self_key = (a.run.clone(), a.seq);
            let target_key = (target_run.clone(), *target_seq);
            if self_key == target_key {
                return Err(format!("self-retraction on {self_key:?}"));
            }
            let Some(target) = by_id.get(&target_key) else {
                return Err(format!(
                    "retraction {self_key:?} references unknown target {target_key:?}"
                ));
            };
            if target.fact_id != a.fact_id {
                return Err(format!(
                    "retraction {self_key:?} for fact {:?} targets fact {:?}",
                    a.fact_id, target.fact_id
                ));
            }
            retracted_ids.insert(target_key);
        }
    }

    let mut per_fact: BTreeMap<String, Vec<&OracleAssertion>> = BTreeMap::new();
    for a in by_id.values() {
        per_fact.entry(a.fact_id.clone()).or_default().push(*a);
    }

    let mut silver_rows = Vec::new();
    let mut facts = BTreeMap::new();

    for (fact_id, list) in per_fact {
        let mut eligible: Vec<&OracleAssertion> = Vec::new();
        let mut retracted: Vec<(String, u64)> = Vec::new();
        for a in list {
            let id = (a.run.clone(), a.seq);
            if matches!(a.kind, OracleAssertionKind::Retract { .. }) {
                continue;
            }
            if retracted_ids.contains(&id) {
                retracted.push(id);
            } else {
                eligible.push(a);
            }
        }
        retracted.sort();
        eligible.sort_by(|x, y| {
            (x.observed_at, x.effective_at, &x.run, x.seq).cmp(&(
                y.observed_at,
                y.effective_at,
                &y.run,
                y.seq,
            ))
        });

        let considered: Vec<(String, u64)> =
            eligible.iter().map(|a| (a.run.clone(), a.seq)).collect();
        let winner_assertion = eligible.last().copied();
        let winner = winner_assertion.map(|a| (a.run.clone(), a.seq));
        let mut tombstoned = false;
        let active_row = match winner_assertion {
            Some(w) => match &w.kind {
                OracleAssertionKind::Assert { fields } => Some(OracleRow {
                    fields: fields.clone(),
                    evidence_refs: vec![w.evidence_ref.clone()],
                }),
                OracleAssertionKind::Tombstone => {
                    tombstoned = true;
                    None
                }
                OracleAssertionKind::Retract { .. } => None,
            },
            None => None,
        };

        if let Some(row) = &active_row {
            silver_rows.push(row.clone());
        }
        facts.insert(
            fact_id.clone(),
            OracleFactResolution {
                fact_id,
                winner,
                active_row,
                considered,
                retracted,
                tombstoned,
            },
        );
    }

    Ok(OracleResolvedHistory { silver_rows, facts })
}

// ---------------------------------------------------------------------------
// Independent relational query evaluator (zero shared ken-exec / ken-compiler)
// ---------------------------------------------------------------------------

/// Evaluation verdict emitted by the independent relational oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleEvalOutcome {
    /// Query has deterministic output rows under the requested observations.
    Deterministic(Vec<OracleRow>),
    /// Query contains an unordered `LIMIT` without a deterministic `Sort` or `Group` below it.
    UnorderedLimit,
    /// Query encountered tied rows with identical sort & visible tie keys but distinct lineage.
    AmbiguousLineageTie {
        /// Canonical string of the tied field values.
        tied_fields: String,
        /// Sorted evidence set of the first tied row.
        left_evidence: Vec<String>,
        /// Sorted evidence set of the second tied row.
        right_evidence: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OracleNumericMode {
    Exact,
    Binary64Finite,
}

#[derive(Debug, Clone, Copy)]
struct OracleEvalFlags {
    numeric_mode: OracleNumericMode,
    checks_lineage: bool,
    checks_order: bool,
    under_limit: bool,
}

impl OracleEvalFlags {
    const fn with_under_limit(self, under_limit: bool) -> Self {
        Self {
            under_limit,
            ..self
        }
    }

    const fn is_binary64(self) -> bool {
        matches!(self.numeric_mode, OracleNumericMode::Binary64Finite)
    }
}

/// Independently evaluates `ir` over complete input `rows` under `requested_observations`.
///
/// Shares **zero** evaluation or normalization functions with `ken-compiler` or `ken-exec`.
///
/// # Errors
///
/// Returns a diagnostic string on unsupported expression or arithmetic failure.
pub fn evaluate_oracle_query(
    ir: &QueryIr,
    rows: &[OracleRow],
    requested_observations: &[ObservationKind],
) -> Result<OracleEvalOutcome, String> {
    let numeric_mode = if ir.numeric_profile == ken_numeric::KEN_BINARY64_PROFILE_ID {
        OracleNumericMode::Binary64Finite
    } else {
        OracleNumericMode::Exact
    };
    let flags = OracleEvalFlags {
        numeric_mode,
        checks_lineage: requested_observations.iter().any(|o| {
            matches!(
                o,
                ObservationKind::Lineage | ObservationKind::PerGrainExplanation
            )
        }),
        checks_order: requested_observations.contains(&ObservationKind::RowOrder),
        under_limit: false,
    };
    let eval = eval_oracle_node(&ir.root, rows, flags)?;
    Ok(eval.outcome)
}

struct NodeEval {
    outcome: OracleEvalOutcome,
    has_deterministic_order: bool,
}

fn eval_oracle_node(
    node: &QueryNode,
    rows: &[OracleRow],
    flags: OracleEvalFlags,
) -> Result<NodeEval, String> {
    match node {
        QueryNode::Scan { .. } => Ok(NodeEval {
            outcome: OracleEvalOutcome::Deterministic(rows.to_vec()),
            has_deterministic_order: false,
        }),
        QueryNode::Filter { input, predicate } => eval_oracle_filter(input, predicate, rows, flags),
        QueryNode::Project { input, fields } => eval_oracle_project(input, fields, rows, flags),
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let child = eval_oracle_node(input, rows, flags.with_under_limit(false))?;
            let OracleEvalOutcome::Deterministic(in_rows) = child.outcome else {
                return Ok(child);
            };
            let grouped = eval_oracle_group(&in_rows, keys, measures, flags.is_binary64())?;
            Ok(NodeEval {
                outcome: OracleEvalOutcome::Deterministic(grouped),
                has_deterministic_order: true,
            })
        }
        QueryNode::Sort { input, keys } => eval_oracle_sort(input, keys, rows, flags),
        QueryNode::Limit { input, count } => {
            let child = eval_oracle_node(input, rows, flags.with_under_limit(true))?;
            let OracleEvalOutcome::Deterministic(in_rows) = child.outcome else {
                return Ok(child);
            };
            if !child.has_deterministic_order {
                return Ok(NodeEval {
                    outcome: OracleEvalOutcome::UnorderedLimit,
                    has_deterministic_order: false,
                });
            }
            let take_n = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok(NodeEval {
                outcome: OracleEvalOutcome::Deterministic(
                    in_rows.into_iter().take(take_n).collect(),
                ),
                has_deterministic_order: true,
            })
        }
    }
}

fn eval_oracle_filter(
    input: &QueryNode,
    predicate: &Expr,
    rows: &[OracleRow],
    flags: OracleEvalFlags,
) -> Result<NodeEval, String> {
    let child = eval_oracle_node(input, rows, flags)?;
    let OracleEvalOutcome::Deterministic(in_rows) = child.outcome else {
        return Ok(child);
    };
    let mut out = Vec::new();
    for row in in_rows {
        if eval_oracle_predicate(predicate, &row)? {
            out.push(row);
        }
    }
    Ok(NodeEval {
        outcome: OracleEvalOutcome::Deterministic(out),
        has_deterministic_order: child.has_deterministic_order,
    })
}

fn eval_oracle_project(
    input: &QueryNode,
    fields: &[ken_compiler::ProjectedField],
    rows: &[OracleRow],
    flags: OracleEvalFlags,
) -> Result<NodeEval, String> {
    let child = eval_oracle_node(input, rows, flags)?;
    let OracleEvalOutcome::Deterministic(in_rows) = child.outcome else {
        return Ok(child);
    };
    let mut out = Vec::with_capacity(in_rows.len());
    for row in in_rows {
        let mut proj = BTreeMap::new();
        for f in fields {
            let v = eval_oracle_expr(&f.expr, &row)?;
            proj.insert(f.alias.clone(), v);
        }
        out.push(OracleRow {
            fields: proj,
            evidence_refs: row.evidence_refs,
        });
    }
    Ok(NodeEval {
        outcome: OracleEvalOutcome::Deterministic(out),
        has_deterministic_order: child.has_deterministic_order,
    })
}

fn eval_oracle_sort(
    input: &QueryNode,
    keys: &[SortKey],
    rows: &[OracleRow],
    flags: OracleEvalFlags,
) -> Result<NodeEval, String> {
    let child = eval_oracle_node(input, rows, flags.with_under_limit(false))?;
    let OracleEvalOutcome::Deterministic(in_rows) = child.outcome else {
        return Ok(child);
    };
    let mut keyed: Vec<(Vec<OracleValue>, String, OracleRow)> = Vec::with_capacity(in_rows.len());
    for row in in_rows {
        let mut sort_vals = Vec::with_capacity(keys.len());
        for k in keys {
            sort_vals.push(eval_oracle_expr(&k.expr, &row)?);
        }
        let tie = row.canonical_fields_key();
        keyed.push((sort_vals, tie, row));
    }
    keyed.sort_by(|(av, at, _), (bv, bt, _)| {
        compare_oracle_sort_tuples(av, bv, keys).then_with(|| at.cmp(bt))
    });

    if flags.checks_lineage && (flags.checks_order || flags.under_limit || !keys.is_empty()) {
        for pair in keyed.windows(2) {
            let (av, at, ar) = &pair[0];
            let (bv, bt, br) = &pair[1];
            if compare_oracle_sort_tuples(av, bv, keys) == Ordering::Equal && at == bt {
                let ev_a = ar.sorted_evidence_set();
                let ev_b = br.sorted_evidence_set();
                if ev_a != ev_b {
                    return Ok(NodeEval {
                        outcome: OracleEvalOutcome::AmbiguousLineageTie {
                            tied_fields: at.clone(),
                            left_evidence: ev_a,
                            right_evidence: ev_b,
                        },
                        has_deterministic_order: false,
                    });
                }
            }
        }
    }

    Ok(NodeEval {
        outcome: OracleEvalOutcome::Deterministic(keyed.into_iter().map(|(_, _, r)| r).collect()),
        has_deterministic_order: true,
    })
}

type GroupBucket<'a> = (Vec<(String, OracleValue)>, Vec<&'a OracleRow>);

fn eval_oracle_group(
    rows: &[OracleRow],
    keys: &[ken_compiler::GroupKey],
    measures: &[ken_compiler::Measure],
    is_binary64: bool,
) -> Result<Vec<OracleRow>, String> {
    if keys.is_empty() && rows.is_empty() {
        let mut fields = BTreeMap::new();
        for m in measures {
            let val = match m.op {
                AggregateOp::Count => OracleValue::Int { value: 0 },
                _ => OracleValue::Null,
            };
            fields.insert(m.alias.clone(), val);
        }
        return Ok(vec![OracleRow {
            fields,
            evidence_refs: Vec::new(),
        }]);
    }

    let mut buckets: BTreeMap<String, GroupBucket<'_>> = BTreeMap::new();
    for row in rows {
        let mut key_pairs = Vec::with_capacity(keys.len());
        let mut key_sig_parts = Vec::with_capacity(keys.len());
        for k in keys {
            let v = eval_oracle_expr(&k.expr, row)?;
            key_sig_parts.push(format!("{}={}", k.alias, v.render()));
            key_pairs.push((k.alias.clone(), v));
        }
        let sig = key_sig_parts.join("\0");
        buckets
            .entry(sig)
            .or_insert_with(|| (key_pairs, Vec::new()))
            .1
            .push(row);
    }

    let mut out = Vec::with_capacity(buckets.len());
    for (_, (key_pairs, group_rows)) in buckets {
        let mut fields = BTreeMap::new();
        for (alias, val) in key_pairs {
            fields.insert(alias, val);
        }
        let mut ev_set = BTreeSet::new();
        for r in &group_rows {
            for ev in &r.evidence_refs {
                ev_set.insert(ev.clone());
            }
        }
        for m in measures {
            let val = eval_oracle_measure(m, &group_rows, is_binary64)?;
            fields.insert(m.alias.clone(), val);
        }
        out.push(OracleRow {
            fields,
            evidence_refs: ev_set.into_iter().collect(),
        });
    }
    Ok(out)
}

fn eval_oracle_measure(
    measure: &ken_compiler::Measure,
    group_rows: &[&OracleRow],
    is_binary64: bool,
) -> Result<OracleValue, String> {
    match measure.op {
        AggregateOp::Count => {
            if let Some(expr) = &measure.expr {
                let mut count: i128 = 0;
                for r in group_rows {
                    if !matches!(eval_oracle_expr(expr, r)?, OracleValue::Null) {
                        count = count.checked_add(1).ok_or("count overflow")?;
                    }
                }
                Ok(OracleValue::Int { value: count })
            } else {
                let count = i128::try_from(group_rows.len()).map_err(|_| "count overflow")?;
                Ok(OracleValue::Int { value: count })
            }
        }
        AggregateOp::Sum => eval_oracle_sum(measure, group_rows, is_binary64),
        AggregateOp::Avg => eval_oracle_avg(measure, group_rows, is_binary64),
        AggregateOp::Min | AggregateOp::Max => eval_oracle_extremum(measure, group_rows),
        other => Err(format!("oracle unsupported aggregate {other:?}")),
    }
}

fn eval_oracle_sum(
    measure: &ken_compiler::Measure,
    group_rows: &[&OracleRow],
    is_binary64: bool,
) -> Result<OracleValue, String> {
    let Some(expr) = &measure.expr else {
        return Err("SUM requires operand".to_owned());
    };
    let mut vals = Vec::new();
    for r in group_rows {
        let v = eval_oracle_expr(expr, r)?;
        if !matches!(v, OracleValue::Null) {
            vals.push(v);
        }
    }
    if vals.is_empty() {
        return Ok(OracleValue::Null);
    }
    if is_binary64 {
        let mut acc = 0.0_f64;
        for v in vals {
            let f = oracle_as_f64(&v)?;
            acc += f;
            if !acc.is_finite() {
                return Err("non-finite binary64 sum".to_owned());
            }
        }
        return OracleValue::binary64(acc).ok_or_else(|| "non-finite binary64 sum".to_owned());
    }
    let mut sum: i128 = 0;
    for v in vals {
        match v {
            OracleValue::Int { value } => {
                sum = sum.checked_add(value).ok_or("i128 sum overflow")?;
            }
            other => return Err(format!("exact SUM unsupported value {other:?}")),
        }
    }
    Ok(OracleValue::Int { value: sum })
}

fn eval_oracle_avg(
    measure: &ken_compiler::Measure,
    group_rows: &[&OracleRow],
    is_binary64: bool,
) -> Result<OracleValue, String> {
    let Some(expr) = &measure.expr else {
        return Err("AVG requires operand".to_owned());
    };
    let mut vals = Vec::new();
    for r in group_rows {
        let v = eval_oracle_expr(expr, r)?;
        if !matches!(v, OracleValue::Null) {
            vals.push(v);
        }
    }
    if vals.is_empty() {
        return Ok(OracleValue::Null);
    }
    if is_binary64 {
        let mut acc = 0.0_f64;
        for v in &vals {
            acc += oracle_as_f64(v)?;
            if !acc.is_finite() {
                return Err("non-finite binary64 avg".to_owned());
            }
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "small-world oracle count < 1000"
        )]
        let mean = acc / (vals.len() as f64);
        return OracleValue::binary64(mean).ok_or_else(|| "non-finite binary64 avg".to_owned());
    }
    let mut sum: i128 = 0;
    for v in &vals {
        match v {
            OracleValue::Int { value } => {
                sum = sum.checked_add(*value).ok_or("i128 avg sum overflow")?;
            }
            other => return Err(format!("exact AVG unsupported value {other:?}")),
        }
    }
    let den = i128::try_from(vals.len()).map_err(|_| "count overflow")?;
    OracleValue::rational(sum, den).ok_or_else(|| "zero denominator in AVG".to_owned())
}

fn eval_oracle_extremum(
    measure: &ken_compiler::Measure,
    group_rows: &[&OracleRow],
) -> Result<OracleValue, String> {
    let Some(expr) = &measure.expr else {
        return Err("MIN/MAX requires operand".to_owned());
    };
    let mut best: Option<OracleValue> = None;
    for r in group_rows {
        let v = eval_oracle_expr(expr, r)?;
        if matches!(v, OracleValue::Null) {
            continue;
        }
        best = match best {
            None => Some(v),
            Some(cur) => {
                let ord = cmp_oracle_non_null(&v, &cur)?;
                let take = match measure.op {
                    AggregateOp::Min => ord == Ordering::Less,
                    AggregateOp::Max => ord == Ordering::Greater,
                    _ => false,
                };
                if take { Some(v) } else { Some(cur) }
            }
        };
    }
    Ok(best.unwrap_or(OracleValue::Null))
}

fn eval_oracle_predicate(expr: &Expr, row: &OracleRow) -> Result<bool, String> {
    match eval_oracle_expr(expr, row)? {
        OracleValue::Bool { value } => Ok(value),
        OracleValue::Null => Ok(false),
        other => Err(format!("non-boolean predicate result {other:?}")),
    }
}

fn eval_oracle_expr(expr: &Expr, row: &OracleRow) -> Result<OracleValue, String> {
    match expr {
        Expr::Field { field_id, .. } => row
            .fields
            .get(field_id)
            .cloned()
            .ok_or_else(|| format!("missing field {field_id:?}")),
        Expr::AggregateRef { alias, .. } => row
            .fields
            .get(alias)
            .cloned()
            .ok_or_else(|| format!("missing aggregate alias {alias:?}")),
        Expr::Literal { value } => eval_oracle_literal(value),
        Expr::Compare { cmp, left, right } => {
            let l = eval_oracle_expr(left, row)?;
            let r = eval_oracle_expr(right, row)?;
            if matches!(l, OracleValue::Null) || matches!(r, OracleValue::Null) {
                return Ok(OracleValue::Null);
            }
            let ord = cmp_oracle_non_null(&l, &r)?;
            let matched = match cmp {
                CompareOp::Eq => ord == Ordering::Equal,
                CompareOp::Ne => ord != Ordering::Equal,
                CompareOp::Lt => ord == Ordering::Less,
                CompareOp::Lte => ord != Ordering::Greater,
                CompareOp::Gt => ord == Ordering::Greater,
                CompareOp::Gte => ord != Ordering::Less,
            };
            Ok(OracleValue::Bool { value: matched })
        }
        Expr::Boolean { bool_op, args } => eval_oracle_boolean(*bool_op, args, row),
        Expr::IsNull { input, negated } => {
            let is_null = matches!(eval_oracle_expr(input, row)?, OracleValue::Null);
            Ok(OracleValue::Bool {
                value: if *negated { !is_null } else { is_null },
            })
        }
        Expr::In {
            input,
            values,
            negated,
        } => {
            let candidate = eval_oracle_expr(input, row)?;
            if matches!(candidate, OracleValue::Null) {
                return Ok(OracleValue::Null);
            }
            let mut found = false;
            let mut saw_null = false;
            for item_expr in values {
                let item = eval_oracle_expr(item_expr, row)?;
                if matches!(item, OracleValue::Null) {
                    saw_null = true;
                    continue;
                }
                if cmp_oracle_non_null(&candidate, &item)? == Ordering::Equal {
                    found = true;
                    break;
                }
            }
            if !found && saw_null {
                return Ok(OracleValue::Null);
            }
            Ok(OracleValue::Bool {
                value: if *negated { !found } else { found },
            })
        }
        Expr::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => {
            let v = eval_oracle_expr(input, row)?;
            let OracleValue::String { value: text } = v else {
                return if matches!(v, OracleValue::Null) {
                    Ok(OracleValue::Null)
                } else {
                    Err("LIKE requires string".to_owned())
                };
            };
            let matched = oracle_like(&text, pattern, *case_insensitive);
            Ok(OracleValue::Bool {
                value: if *negated { !matched } else { matched },
            })
        }
    }
}

fn eval_oracle_literal(lit: &LiteralValue) -> Result<OracleValue, String> {
    match lit {
        LiteralValue::Null => Ok(OracleValue::Null),
        LiteralValue::Bool(value) => Ok(OracleValue::Bool { value: *value }),
        LiteralValue::String(value) => Ok(OracleValue::String {
            value: value.clone(),
        }),
        LiteralValue::ExactInt(s) => s
            .parse::<i128>()
            .map(|value| OracleValue::Int { value })
            .map_err(|e| format!("invalid int literal {s:?}: {e}")),
        LiteralValue::ExactRational(s) => {
            let (ns, ds) = s
                .split_once('/')
                .ok_or_else(|| format!("invalid rational literal {s:?}"))?;
            let n = ns.parse::<i128>().map_err(|e| e.to_string())?;
            let d = ds.parse::<i128>().map_err(|e| e.to_string())?;
            OracleValue::rational(n, d).ok_or_else(|| "zero denominator literal".to_owned())
        }
        LiteralValue::Binary64Finite(f) => {
            OracleValue::binary64(*f).ok_or_else(|| "non-finite binary64 literal".to_owned())
        }
    }
}

fn eval_oracle_boolean(
    op: BooleanOp,
    args: &[Expr],
    row: &OracleRow,
) -> Result<OracleValue, String> {
    match op {
        BooleanOp::Not => {
            let Some(first) = args.first() else {
                return Err("NOT requires argument".to_owned());
            };
            match eval_oracle_expr(first, row)? {
                OracleValue::Bool { value } => Ok(OracleValue::Bool { value: !value }),
                OracleValue::Null => Ok(OracleValue::Null),
                other => Err(format!("NOT expected bool, got {other:?}")),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for a in args {
                match eval_oracle_expr(a, row)? {
                    OracleValue::Bool { value: false } => {
                        return Ok(OracleValue::Bool { value: false });
                    }
                    OracleValue::Bool { value: true } => {}
                    OracleValue::Null => saw_null = true,
                    other => return Err(format!("AND expected bool, got {other:?}")),
                }
            }
            Ok(if saw_null {
                OracleValue::Null
            } else {
                OracleValue::Bool { value: true }
            })
        }
        BooleanOp::Or => {
            let mut saw_null = false;
            for a in args {
                match eval_oracle_expr(a, row)? {
                    OracleValue::Bool { value: true } => {
                        return Ok(OracleValue::Bool { value: true });
                    }
                    OracleValue::Bool { value: false } => {}
                    OracleValue::Null => saw_null = true,
                    other => return Err(format!("OR expected bool, got {other:?}")),
                }
            }
            Ok(if saw_null {
                OracleValue::Null
            } else {
                OracleValue::Bool { value: false }
            })
        }
    }
}

fn compare_oracle_sort_tuples(a: &[OracleValue], b: &[OracleValue], keys: &[SortKey]) -> Ordering {
    for ((av, bv), key) in a.iter().zip(b.iter()).zip(keys.iter()) {
        let ord = match (av, bv) {
            (OracleValue::Null, OracleValue::Null) => Ordering::Equal,
            (OracleValue::Null, _) => match key.nulls {
                NullsOrder::First => Ordering::Less,
                NullsOrder::Last => Ordering::Greater,
            },
            (_, OracleValue::Null) => match key.nulls {
                NullsOrder::First => Ordering::Greater,
                NullsOrder::Last => Ordering::Less,
            },
            _ => {
                let raw =
                    cmp_oracle_non_null(av, bv).unwrap_or_else(|_| av.render().cmp(&bv.render()));
                match key.direction {
                    SortDirection::Asc => raw,
                    SortDirection::Desc => raw.reverse(),
                }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn cmp_oracle_non_null(a: &OracleValue, b: &OracleValue) -> Result<Ordering, String> {
    match (a, b) {
        (OracleValue::Bool { value: x }, OracleValue::Bool { value: y }) => Ok(x.cmp(y)),
        (OracleValue::String { value: x }, OracleValue::String { value: y }) => Ok(x.cmp(y)),
        (OracleValue::Int { value: x }, OracleValue::Int { value: y }) => Ok(x.cmp(y)),
        (
            OracleValue::Rational { num: n1, den: d1 },
            OracleValue::Rational { num: n2, den: d2 },
        ) => {
            let lhs = n1.checked_mul(*d2).ok_or("rational cmp overflow")?;
            let rhs = n2.checked_mul(*d1).ok_or("rational cmp overflow")?;
            Ok(lhs.cmp(&rhs))
        }
        (OracleValue::Binary64Bits { bits: x }, OracleValue::Binary64Bits { bits: y }) => {
            let fx = f64::from_bits(*x);
            let fy = f64::from_bits(*y);
            Ok(fx.partial_cmp(&fy).unwrap_or(Ordering::Equal))
        }
        _ => Err(format!("incomparable oracle values {a:?} vs {b:?}")),
    }
}

fn oracle_as_f64(v: &OracleValue) -> Result<f64, String> {
    match v {
        OracleValue::Binary64Bits { bits } => Ok(f64::from_bits(*bits)),
        #[expect(
            clippy::cast_precision_loss,
            reason = "small-world oracle values fit in f64"
        )]
        OracleValue::Int { value } => Ok(*value as f64),
        other => Err(format!(
            "expected numeric value for binary64, got {other:?}"
        )),
    }
}

fn oracle_like(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = if case_insensitive {
        text.to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    };
    let p: Vec<char> = if case_insensitive {
        pattern.to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star, mut m) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star = Some(pi);
            m = ti;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            m += 1;
            ti = m;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

// ---------------------------------------------------------------------------
// Independent observation snapshot & RFC 10 §1 completion determinacy oracle
// ---------------------------------------------------------------------------

/// Independent projection of all declared observations for one evaluated result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleObservationProjection {
    /// Values projection (ordered if `RowOrder` requested, canonical sorted bag otherwise).
    pub value_tuples: Vec<BTreeMap<String, OracleValue>>,
    /// Exact bag multiplicities when `RowMultiplicity` is requested.
    pub multiplicities: Option<BTreeMap<String, usize>>,
    /// Exact per-row evidence sets (ordered or sorted-by-fields) when `Lineage` is requested.
    pub per_row_lineage: Option<Vec<(String, Vec<String>)>>,
    /// Merged sorted evidence references when `Lineage` is requested.
    pub merged_lineage: Option<Vec<String>>,
}

/// Projects `rows` into an [`OracleObservationProjection`] for `requested_observations`.
#[must_use]
pub fn project_oracle_observations(
    rows: &[OracleRow],
    requested_observations: &[ObservationKind],
) -> OracleObservationProjection {
    let ordered = requested_observations.contains(&ObservationKind::RowOrder);
    let with_mult = requested_observations.contains(&ObservationKind::RowMultiplicity);
    let with_lineage = requested_observations.iter().any(|o| {
        matches!(
            o,
            ObservationKind::Lineage | ObservationKind::PerGrainExplanation
        )
    });

    let mut value_tuples: Vec<BTreeMap<String, OracleValue>> =
        rows.iter().map(|r| r.fields.clone()).collect();
    if !ordered {
        value_tuples.sort_by_key(fields_canonical_key);
    }

    let multiplicities = if with_mult {
        let mut counts = BTreeMap::new();
        for r in rows {
            *counts.entry(r.canonical_fields_key()).or_insert(0usize) += 1;
        }
        Some(counts)
    } else {
        None
    };

    let (per_row_lineage, merged_lineage) = if with_lineage {
        let mut per_row: Vec<(String, Vec<String>)> = rows
            .iter()
            .map(|r| (r.canonical_fields_key(), r.sorted_evidence_set()))
            .collect();
        if !ordered {
            per_row.sort();
        }
        let merged: Vec<String> = rows
            .iter()
            .flat_map(|r| r.evidence_refs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        (Some(per_row), Some(merged))
    } else {
        (None, None)
    };

    OracleObservationProjection {
        value_tuples,
        multiplicities,
        per_row_lineage,
        merged_lineage,
    }
}

/// Compares executed `ken_exec::Row`s against the independent oracle's [`OracleRow`]s
/// across every requested observation, returning the exact first difference on mismatch.
///
/// # Errors
///
/// Returns a human-readable description of the first semantic mismatch.
pub fn compare_exec_rows_with_oracle(
    exec_rows: &[Row],
    oracle_rows: &[OracleRow],
    requested_observations: &[ObservationKind],
) -> Result<(), String> {
    let mut converted = Vec::with_capacity(exec_rows.len());
    for (idx, r) in exec_rows.iter().enumerate() {
        let orow = OracleRow::from_exec_row(r)
            .ok_or_else(|| format!("exec row {idx} contained unconvertible value"))?;
        converted.push(orow);
    }

    let actual = project_oracle_observations(&converted, requested_observations);
    let expected = project_oracle_observations(oracle_rows, requested_observations);
    diff_observation_projections(&expected, &actual)
}

/// Compares two [`OracleObservationProjection`]s and describes the first difference.
///
/// # Errors
///
/// Returns a concise description of the first difference.
pub fn diff_observation_projections(
    expected: &OracleObservationProjection,
    actual: &OracleObservationProjection,
) -> Result<(), String> {
    if expected.value_tuples.len() != actual.value_tuples.len() {
        return Err(format!(
            "value row count differs: expected {}, actual {}",
            expected.value_tuples.len(),
            actual.value_tuples.len()
        ));
    }
    for (idx, (e, a)) in expected
        .value_tuples
        .iter()
        .zip(actual.value_tuples.iter())
        .enumerate()
    {
        if e != a {
            return Err(format!(
                "row {idx} values differ: expected {:?}, actual {:?}",
                fields_canonical_key(e),
                fields_canonical_key(a)
            ));
        }
    }
    if expected.multiplicities != actual.multiplicities {
        return Err(format!(
            "row multiplicities differ: expected {:?}, actual {:?}",
            expected.multiplicities, actual.multiplicities
        ));
    }
    if expected.per_row_lineage != actual.per_row_lineage {
        return Err(format!(
            "per-row lineage differs: expected {:?}, actual {:?}",
            expected.per_row_lineage, actual.per_row_lineage
        ));
    }
    if expected.merged_lineage != actual.merged_lineage {
        return Err(format!(
            "merged lineage differs: expected {:?}, actual {:?}",
            expected.merged_lineage, actual.merged_lineage
        ));
    }
    Ok(())
}

/// Verdict of the independent RFC 10 §1 completion determinacy oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionDeterminacyVerdict {
    /// All enumerated admissible completions agreed on the requested observations.
    Complete,
    /// Two admissible completions agreeing on visible evidence disagreed on `O(H)`.
    Incomplete {
        /// Label of the completion that diverged from the baseline completion.
        diverging_completion: String,
        /// Exact first difference between `O(H1)` and `O(H2)`.
        first_difference: String,
    },
    /// Query itself lacks a deterministic winner (unordered LIMIT or ambiguous lineage tie).
    NonDeterministic {
        /// Reason why no deterministic answer exists.
        reason: String,
    },
}

/// Independently tests RFC 10 §1 determinacy across admissible completions `completions`
/// (each labelled `(label, complete_rows)` and agreeing on the visible covered slice `v`).
///
/// # Errors
///
/// Returns an error if the independent oracle fails to evaluate `ir`.
pub fn check_completion_determinacy(
    ir: &QueryIr,
    requested_observations: &[ObservationKind],
    completions: &[(&str, Vec<OracleRow>)],
) -> Result<CompletionDeterminacyVerdict, String> {
    let Some((first_label, first_rows)) = completions.first() else {
        return Ok(CompletionDeterminacyVerdict::Complete);
    };
    let base_eval = evaluate_oracle_query(ir, first_rows, requested_observations)?;
    let base_rows = match base_eval {
        OracleEvalOutcome::Deterministic(r) => r,
        OracleEvalOutcome::UnorderedLimit => {
            return Ok(CompletionDeterminacyVerdict::NonDeterministic {
                reason: format!(
                    "completion {first_label:?}: unordered LIMIT has no deterministic subset"
                ),
            });
        }
        OracleEvalOutcome::AmbiguousLineageTie {
            tied_fields,
            left_evidence,
            right_evidence,
        } => {
            return Ok(CompletionDeterminacyVerdict::NonDeterministic {
                reason: format!(
                    "completion {first_label:?}: ambiguous lineage tie on {{{tied_fields}}} between {left_evidence:?} and {right_evidence:?}"
                ),
            });
        }
    };
    let base_proj = project_oracle_observations(&base_rows, requested_observations);

    for (label, rows) in completions.iter().skip(1) {
        let eval = evaluate_oracle_query(ir, rows, requested_observations)?;
        match eval {
            OracleEvalOutcome::Deterministic(got_rows) => {
                let got_proj = project_oracle_observations(&got_rows, requested_observations);
                if let Err(diff) = diff_observation_projections(&base_proj, &got_proj) {
                    return Ok(CompletionDeterminacyVerdict::Incomplete {
                        diverging_completion: (*label).to_owned(),
                        first_difference: diff,
                    });
                }
            }
            OracleEvalOutcome::UnorderedLimit => {
                return Ok(CompletionDeterminacyVerdict::NonDeterministic {
                    reason: format!(
                        "completion {label:?}: unordered LIMIT has no deterministic subset"
                    ),
                });
            }
            OracleEvalOutcome::AmbiguousLineageTie {
                tied_fields,
                left_evidence,
                right_evidence,
            } => {
                return Ok(CompletionDeterminacyVerdict::NonDeterministic {
                    reason: format!(
                        "completion {label:?}: ambiguous lineage tie on {{{tied_fields}}} between {left_evidence:?} and {right_evidence:?}"
                    ),
                });
            }
        }
    }

    Ok(CompletionDeterminacyVerdict::Complete)
}

/// Independently tests whether an [`OracleRow`] lies inside an RFC 10 [`PopulationDomain`].
#[must_use]
pub fn independent_oracle_row_matches_domain(row: &OracleRow, domain: &PopulationDomain) -> bool {
    if domain.unrestricted {
        return true;
    }
    for eq in &domain.equalities {
        let Some(val) = row.fields.get(&eq.field_id) else {
            return false;
        };
        if !oracle_value_equals_canonical(val, &eq.value) {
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
            .any(|cv| oracle_value_equals_canonical(val, cv))
        {
            return false;
        }
    }
    for iv in &domain.intervals {
        let Some(val) = row.fields.get(&iv.field_id) else {
            return false;
        };
        if matches!(val, OracleValue::Null) {
            return false;
        }
        if let Some(lo) = &iv.lower_inclusive {
            let Some(ord) = compare_oracle_to_canonical(val, lo) else {
                return false;
            };
            if ord == Ordering::Less {
                return false;
            }
        }
        if let Some(hi) = &iv.upper_exclusive {
            let Some(ord) = compare_oracle_to_canonical(val, hi) else {
                return false;
            };
            if ord != Ordering::Less {
                return false;
            }
        }
    }
    for nc in &domain.null_constraints {
        let val = row.fields.get(&nc.field_id).unwrap_or(&OracleValue::Null);
        let is_null = matches!(val, OracleValue::Null);
        match nc.constraint {
            ken_compiler::evidence::NullConstraintKind::IsNull if !is_null => return false,
            ken_compiler::evidence::NullConstraintKind::IsNotNull if is_null => return false,
            ken_compiler::evidence::NullConstraintKind::IsNull
            | ken_compiler::evidence::NullConstraintKind::IsNotNull => {}
        }
    }
    true
}

fn oracle_value_equals_canonical(val: &OracleValue, canonical: &CanonicalValue) -> bool {
    match (val, canonical) {
        (OracleValue::Null, CanonicalValue::Null) => true,
        (OracleValue::Bool { value: a }, CanonicalValue::Bool(b)) => a == b,
        (OracleValue::String { value: a }, CanonicalValue::String(b)) => a == b,
        (OracleValue::Int { value: a }, CanonicalValue::ExactInt(b)) => a.to_string() == b.as_str(),
        (OracleValue::Rational { num, den }, CanonicalValue::ExactRational(b)) => {
            num.to_string() == b.num() && den.to_string() == b.den()
        }
        (OracleValue::Binary64Bits { bits }, CanonicalValue::Binary64Finite(b)) => {
            let nb = if *b == 0.0 { 0.0 } else { *b };
            *bits == nb.to_bits()
        }
        _ => false,
    }
}

fn compare_oracle_to_canonical(val: &OracleValue, canonical: &CanonicalValue) -> Option<Ordering> {
    match (val, canonical) {
        (OracleValue::Bool { value: a }, CanonicalValue::Bool(b)) => Some(a.cmp(b)),
        (OracleValue::String { value: a }, CanonicalValue::String(b)) => {
            Some(a.as_bytes().cmp(b.as_bytes()))
        }
        (OracleValue::Int { value: a }, CanonicalValue::ExactInt(b)) => {
            let bi = b.as_str().parse::<i128>().ok()?;
            Some(a.cmp(&bi))
        }
        (OracleValue::Binary64Bits { bits }, CanonicalValue::Binary64Finite(b)) => {
            f64::from_bits(*bits).partial_cmp(b)
        }
        _ => None,
    }
}

fn fields_canonical_key(fields: &BTreeMap<String, OracleValue>) -> String {
    let mut parts = Vec::with_capacity(fields.len());
    for (k, v) in fields {
        parts.push(format!("{k}={}", v.render()));
    }
    parts.join("\0")
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use ken_compiler::SemanticType;

    fn row_with_x(val: OracleValue) -> OracleRow {
        OracleRow {
            fields: BTreeMap::from([("x".to_owned(), val)]),
            evidence_refs: vec!["ev-x".to_owned()],
        }
    }

    fn in_expr(items: Vec<LiteralValue>, negated: bool) -> Expr {
        Expr::In {
            input: Box::new(Expr::Field {
                field_id: "x".to_owned(),
                semantic_type: SemanticType::String,
            }),
            values: items
                .into_iter()
                .map(|value| Expr::Literal { value })
                .collect(),
            negated,
        }
    }

    #[test]
    fn oracle_in_and_not_in_follow_sql_three_valued_logic_with_null_in_list() -> Result<(), String>
    {
        // Oracle: SQL 3VL (ISO/IEC 9075) & G-18 — x IN ('a', NULL) and x NOT IN ('a', NULL).
        let row_b = row_with_x(OracleValue::String {
            value: "b".to_owned(),
        });
        let row_a = row_with_x(OracleValue::String {
            value: "a".to_owned(),
        });
        let row_null = row_with_x(OracleValue::Null);

        let list_a_null = vec![LiteralValue::String("a".to_owned()), LiteralValue::Null];
        let list_null_a = vec![LiteralValue::Null, LiteralValue::String("a".to_owned())];
        let list_a_only = vec![LiteralValue::String("a".to_owned())];

        // 'b' IN ('a', NULL) -> NULL
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_null.clone(), false), &row_b)?,
            OracleValue::Null
        );
        // 'b' NOT IN ('a', NULL) -> NULL
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_null.clone(), true), &row_b)?,
            OracleValue::Null
        );
        // 'a' IN ('a', NULL) -> TRUE
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_null.clone(), false), &row_a)?,
            OracleValue::Bool { value: true }
        );
        // 'a' NOT IN ('a', NULL) -> FALSE
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_null, true), &row_a)?,
            OracleValue::Bool { value: false }
        );
        // Order independence: NULL before matching element
        assert_eq!(
            eval_oracle_expr(&in_expr(list_null_a.clone(), false), &row_a)?,
            OracleValue::Bool { value: true }
        );
        assert_eq!(
            eval_oracle_expr(&in_expr(list_null_a, true), &row_a)?,
            OracleValue::Bool { value: false }
        );
        // Control without NULL: 'b' NOT IN ('a') -> TRUE, 'b' IN ('a') -> FALSE
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_only.clone(), true), &row_b)?,
            OracleValue::Bool { value: true }
        );
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_only.clone(), false), &row_b)?,
            OracleValue::Bool { value: false }
        );
        // NULL candidate -> NULL for both IN and NOT IN
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_only.clone(), false), &row_null)?,
            OracleValue::Null
        );
        assert_eq!(
            eval_oracle_expr(&in_expr(list_a_only, true), &row_null)?,
            OracleValue::Null
        );
        Ok(())
    }
}
