//! Seeded faulty executor mutations and deterministic failure shrinking (`F2b`: `F02`, `F03`).
//!
//! Covers the four required mutation classes from `docs/adr/rfc-05-conformance-fuzz.md`:
//! - [`ExecutorMutation::WrongWinner`]: selects the wrong winning row (`MIN` instead of `MAX`).
//! - [`ExecutorMutation::DroppedOffset`]: drops the final row from scan input.
//! - [`ExecutorMutation::NullCount`]: counts `NULL` values inside `COUNT(col)`.
//! - [`ExecutorMutation::UnsafeSum`]: sums exact integers through IEEE-754 `f64`,
//!   corrupting precision past `2^53 - 1`.
//!
//! Counterexamples are minimized via bounded ddmin-style chunk removal while
//! preserving the failure predicate, and returned as reproducible [`ShrinkEvidence`]
//! records binding seed, minimized rows, expected/actual digests, first difference,
//! candidate digest, and tool version.

use std::collections::BTreeMap;

use ken_compiler::{
    AdmittedPlan, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer,
    Measure, QueryIr, QueryNode, RelationRef, SemanticType,
};
use ken_exec::{
    ExecContext, ExecError, InMemoryCutProvider, Row, Value, canonical_result_digest_hex,
    execute_query,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactError, ExactTracker};
use thiserror::Error;

/// Tool version recorded in every [`ShrinkEvidence`] artifact.
pub const SHRINK_TOOL_VERSION: &str = "ken-fuzz-shrink/v1";

/// Seeded faulty executor mutation classes verified by the `F2b` harness (`F02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecutorMutation {
    /// Picks the wrong winning record (`MIN` instead of `MAX`).
    WrongWinner,
    /// Drops the final record/offset from the scan input.
    DroppedOffset,
    /// Counts `NULL` values in `COUNT(val)` instead of ignoring them.
    NullCount,
    /// Sums exact integers via IEEE-754 `f64` instead of exact arithmetic.
    UnsafeSum,
}

impl ExecutorMutation {
    /// Returns all four required mutation classes in deterministic order.
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [
            Self::WrongWinner,
            Self::DroppedOffset,
            Self::NullCount,
            Self::UnsafeSum,
        ]
    }
}

/// Errors produced by mutation detection and shrinking.
#[derive(Debug, Error)]
pub enum ShrinkError {
    /// Executor returned an error.
    #[error("executor error: {0}")]
    Exec(#[from] ExecError),
    /// Exact integer helper failed.
    #[error("exact arithmetic error: {0}")]
    Exact(#[from] ExactError),
    /// Seeded fixture unexpectedly failed to trigger its target mutation.
    #[error("seeded fixture for mutation {mutation:?} did not trigger a divergence")]
    UncaughtFixture {
        /// Mutation whose seeded fixture did not diverge.
        mutation: ExecutorMutation,
    },
}

/// Outcome of comparing the reference executor against a seeded faulty mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationDetectionReport {
    /// Mutation tested.
    pub mutation: ExecutorMutation,
    /// True if the harness detected a divergence between reference and mutant.
    pub caught: bool,
    /// Canonical result digest of the reference executor output.
    pub expected_digest: String,
    /// Canonical result digest of the mutated executor output.
    pub actual_digest: String,
    /// Human-readable first difference (empty when `caught == false`).
    pub first_difference: String,
}

/// Minimized counterexample and evidence bundle produced by [`shrink_counterexample`] (`F03`).
#[derive(Debug, Clone, PartialEq)]
pub struct ShrinkEvidence {
    /// Deterministic seed used to generate the original fixture.
    pub seed: u64,
    /// Mutation class that triggered the failure.
    pub mutation: ExecutorMutation,
    /// Row count of the original failing fixture.
    pub original_len: usize,
    /// Row count of the minimized failing fixture.
    pub minimized_len: usize,
    /// Original failing fixture rows.
    pub original_rows: Vec<Row>,
    /// Minimized failing fixture rows.
    pub minimized_rows: Vec<Row>,
    /// Number of predicate evaluations consumed during shrinking.
    pub iterations_used: usize,
    /// Expected canonical result digest for `minimized_rows`.
    pub expected_digest: String,
    /// Mutated canonical result digest for `minimized_rows`.
    pub actual_digest: String,
    /// Human-readable first difference for `minimized_rows`.
    pub first_difference: String,
    /// Candidate artifact/commit digest bound to this evidence.
    pub candidate_digest: String,
    /// Shrinker tool version.
    pub tool_version: String,
}

/// Evaluates the reference executor and the specified seeded mutant on `rows`,
/// comparing their canonical result digests.
///
/// # Errors
///
/// Returns [`ShrinkError`] if reference or mutant execution fails.
pub fn detect_mutation(
    rows: &[Row],
    mutation: ExecutorMutation,
) -> Result<MutationDetectionReport, ShrinkError> {
    let expected_rows = execute_reference(rows, mutation)?;
    let actual_rows = execute_mutated(rows, mutation)?;

    let expected_digest = canonical_result_digest_hex(&expected_rows)?;
    let actual_digest = canonical_result_digest_hex(&actual_rows)?;
    let caught = expected_digest != actual_digest;
    let first_difference = if caught {
        describe_first_diff(&expected_rows, &actual_rows)
    } else {
        String::new()
    };

    Ok(MutationDetectionReport {
        mutation,
        caught,
        expected_digest,
        actual_digest,
        first_difference,
    })
}

/// Shrinks a failing fixture while preserving the mutation-detection predicate,
/// bounded by `max_iterations`. Returns `Ok(None)` if `rows` do not trigger `mutation`.
///
/// # Errors
///
/// Returns [`ShrinkError`] if execution or digesting fails.
pub fn shrink_counterexample(
    seed: u64,
    rows: &[Row],
    mutation: ExecutorMutation,
    max_iterations: usize,
    candidate_digest: &str,
) -> Result<Option<ShrinkEvidence>, ShrinkError> {
    let initial = detect_mutation(rows, mutation)?;
    if !initial.caught {
        return Ok(None);
    }

    let mut current = rows.to_vec();
    let mut current_report = initial;
    let mut iterations_used = 1usize;

    let mut chunk_size = (current.len() / 2).max(1);
    while current.len() > 1 && iterations_used < max_iterations {
        let mut removed_any = false;
        let mut start = 0usize;
        while start < current.len() && iterations_used < max_iterations {
            let end = (start + chunk_size).min(current.len());
            if start == 0 && end == current.len() {
                break;
            }
            let mut candidate = Vec::with_capacity(current.len() - (end - start));
            candidate.extend_from_slice(&current[..start]);
            candidate.extend_from_slice(&current[end..]);

            let report = detect_mutation(&candidate, mutation)?;
            iterations_used += 1;
            if report.caught {
                current = candidate;
                current_report = report;
                removed_any = true;
            } else {
                start += chunk_size;
            }
        }
        if chunk_size == 1 {
            if !removed_any {
                break;
            }
        } else {
            chunk_size = (chunk_size / 2).max(1);
        }
    }

    Ok(Some(ShrinkEvidence {
        seed,
        mutation,
        original_len: rows.len(),
        minimized_len: current.len(),
        original_rows: rows.to_vec(),
        minimized_rows: current,
        iterations_used,
        expected_digest: current_report.expected_digest,
        actual_digest: current_report.actual_digest,
        first_difference: current_report.first_difference,
        candidate_digest: candidate_digest.to_owned(),
        tool_version: SHRINK_TOOL_VERSION.to_owned(),
    }))
}

/// Independently re-runs `evidence.mutation` on `evidence.minimized_rows` and confirms
/// that the recorded failure reproduces identically (`F03`).
///
/// # Errors
///
/// Returns [`ShrinkError`] if execution or digesting fails.
pub fn reproduce_counterexample(evidence: &ShrinkEvidence) -> Result<bool, ShrinkError> {
    let report = detect_mutation(&evidence.minimized_rows, evidence.mutation)?;
    Ok(report.caught
        && report.expected_digest == evidence.expected_digest
        && report.actual_digest == evidence.actual_digest
        && report.first_difference == evidence.first_difference)
}

/// Generates deterministic fixtures for all four required mutation classes, verifies
/// every mutation is caught, shrinks each counterexample, and returns the evidence bundles.
///
/// # Errors
///
/// Returns [`ShrinkError`] on execution failure or [`ShrinkError::UncaughtFixture`] if a
/// seeded fixture fails to trigger its corresponding mutation.
pub fn run_f2b_mutation_suite(
    seed: u64,
    max_iterations: usize,
    candidate_digest: &str,
) -> Result<Vec<ShrinkEvidence>, ShrinkError> {
    let mut results = Vec::with_capacity(4);
    for mutation in ExecutorMutation::all() {
        let rows = fixture_for_mutation(seed, mutation)?;
        let evidence =
            shrink_counterexample(seed, &rows, mutation, max_iterations, candidate_digest)?
                .ok_or(ShrinkError::UncaughtFixture { mutation })?;
        results.push(evidence);
    }
    Ok(results)
}

fn fixture_for_mutation(seed: u64, mutation: ExecutorMutation) -> Result<Vec<Row>, ShrinkError> {
    let tracker = ExactTracker::new(ExactBudget::default());
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let make_int = |n: i128| ExactBigInt::from_i128(n, &tracker);
    let mut rows = Vec::new();

    match mutation {
        ExecutorMutation::WrongWinner => {
            for i in 0..8_i128 {
                let v = i128::from(splitmix64(&mut state) % 100) + i * 10;
                rows.push(Row::new(BTreeMap::from([(
                    "val".to_owned(),
                    Value::ExactInt(make_int(v)?),
                )])));
            }
        }
        ExecutorMutation::DroppedOffset => {
            for i in 1..=8_i128 {
                let v = i128::from(splitmix64(&mut state) % 50) + i;
                rows.push(Row::with_evidence(
                    BTreeMap::from([("val".to_owned(), Value::ExactInt(make_int(v)?))]),
                    vec![format!("ev-{i}")],
                ));
            }
        }
        ExecutorMutation::NullCount => {
            for i in 0..8_usize {
                let val = if i == 3 || i == 6 {
                    Value::Null
                } else {
                    Value::ExactInt(make_int(i128::from(splitmix64(&mut state) % 20))?)
                };
                rows.push(Row::new(BTreeMap::from([("val".to_owned(), val)])));
            }
        }
        ExecutorMutation::UnsafeSum => {
            rows.push(Row::new(BTreeMap::from([(
                "val".to_owned(),
                Value::ExactInt(make_int(9_007_199_254_740_993)?),
            )])));
            for _ in 0..4 {
                rows.push(Row::new(BTreeMap::from([(
                    "val".to_owned(),
                    Value::ExactInt(make_int(0)?),
                )])));
            }
            rows.push(Row::new(BTreeMap::from([(
                "val".to_owned(),
                Value::ExactInt(make_int(2)?),
            )])));
            for _ in 0..2 {
                rows.push(Row::new(BTreeMap::from([(
                    "val".to_owned(),
                    Value::ExactInt(make_int(i128::from((splitmix64(&mut state) % 5) * 2))?),
                )])));
            }
        }
    }
    Ok(rows)
}

fn query_for_mutation(mutation: ExecutorMutation) -> QueryIr {
    let measure = match mutation {
        ExecutorMutation::WrongWinner => Measure {
            alias: "result".to_owned(),
            op: AggregateOp::Max,
            expr: Some(Expr::Field {
                field_id: "val".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            semantic_type: SemanticType::ExactInt,
        },
        ExecutorMutation::DroppedOffset | ExecutorMutation::UnsafeSum => Measure {
            alias: "result".to_owned(),
            op: AggregateOp::Sum,
            expr: Some(Expr::Field {
                field_id: "val".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            semantic_type: SemanticType::ExactInt,
        },
        ExecutorMutation::NullCount => Measure {
            alias: "result".to_owned(),
            op: AggregateOp::Count,
            expr: Some(Expr::Field {
                field_id: "val".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            semantic_type: SemanticType::ExactInt,
        },
    };
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "items".to_owned(),
                    schema_digest: None,
                },
            }),
            keys: vec![],
            measures: vec![measure],
        },
    }
}

fn execute_reference(rows: &[Row], mutation: ExecutorMutation) -> Result<Vec<Row>, ShrinkError> {
    let ir = query_for_mutation(mutation);
    let plan = AdmittedPlan {
        query_ir_digest: "ir-f2b".to_owned(),
        cut_digest: "cut-f2b".to_owned(),
        catalog_digest: "cat-f2b".to_owned(),
        obligations: Vec::new(),
    };
    let mut provider = InMemoryCutProvider::new();
    provider.insert(&plan.cut_digest, "items", rows.to_vec());
    let ctx = ExecContext::with_scopes(["items"]);
    Ok(execute_query(&plan, &ir, &provider, &ctx)?)
}

fn execute_mutated(rows: &[Row], mutation: ExecutorMutation) -> Result<Vec<Row>, ShrinkError> {
    let tracker = ExactTracker::new(ExactBudget::default());
    match mutation {
        ExecutorMutation::WrongWinner => {
            // Faulty: runs MIN instead of MAX.
            let mut ir = query_for_mutation(mutation);
            if let QueryNode::Group { measures, .. } = &mut ir.root {
                measures[0].op = AggregateOp::Min;
            }
            let plan = AdmittedPlan {
                query_ir_digest: "ir-f2b".to_owned(),
                cut_digest: "cut-f2b".to_owned(),
                catalog_digest: "cat-f2b".to_owned(),
                obligations: Vec::new(),
            };
            let mut provider = InMemoryCutProvider::new();
            provider.insert(&plan.cut_digest, "items", rows.to_vec());
            let ctx = ExecContext::with_scopes(["items"]);
            Ok(execute_query(&plan, &ir, &provider, &ctx)?)
        }
        ExecutorMutation::DroppedOffset => {
            // Faulty: omits the final input row.
            let truncated = if rows.is_empty() {
                rows
            } else {
                &rows[..rows.len() - 1]
            };
            execute_reference(truncated, mutation)
        }
        ExecutorMutation::NullCount => {
            // Faulty: counts NULLs as if they were non-null values.
            let count = i128::try_from(rows.len()).unwrap_or(0);
            Ok(vec![Row::new(BTreeMap::from([(
                "result".to_owned(),
                Value::ExactInt(ExactBigInt::from_i128(count, &tracker)?),
            )]))])
        }
        ExecutorMutation::UnsafeSum => {
            // Faulty: accumulates through IEEE-754 binary64 (JS Number bug).
            let mut saw_any = false;
            let mut acc = 0.0_f64;
            for row in rows {
                if let Some(Value::ExactInt(i)) = row.fields.get("val")
                    && let Ok(parsed) = i.to_canonical_string().parse::<f64>()
                {
                    acc += parsed;
                    saw_any = true;
                }
            }
            let val = if saw_any {
                #[allow(clippy::cast_possible_truncation)]
                let rounded = acc as i128;
                Value::ExactInt(ExactBigInt::from_i128(rounded, &tracker)?)
            } else {
                Value::Null
            };
            Ok(vec![Row::new(BTreeMap::from([("result".to_owned(), val)]))])
        }
    }
}

fn describe_first_diff(expected: &[Row], actual: &[Row]) -> String {
    if expected.len() != actual.len() {
        return format!(
            "row count differs: expected {}, actual {}",
            expected.len(),
            actual.len()
        );
    }
    for (idx, (er, ar)) in expected.iter().zip(actual.iter()).enumerate() {
        if er.fields != ar.fields {
            return format!(
                "row {idx} fields differ: expected {:?}, actual {:?}",
                er.fields, ar.fields
            );
        }
        if er.evidence_refs != ar.evidence_refs {
            return format!(
                "row {idx} evidence_refs differ: expected {:?}, actual {:?}",
                er.evidence_refs, ar.evidence_refs
            );
        }
    }
    "canonical digest differs".to_owned()
}

const fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
