//! Deterministic seeded fuzz/stress generator and bounded counterexample shrinker
//! for `data-query-ir/v2` joins (`RFC-11` §J08; `V09`).
//!
//! Uses a self-contained `SplitMix64` PRNG (no ambient entropy or host clock) to
//! exercise nulls, duplicate targets, skewed keys, stale witnesses, permit changes,
//! and shuffled scans across `Inner`, `Left`, `Forward Anti`, and `Reverse Anti`.
//! Includes synthetic disagreement controls proving the independent nested-loop oracle
//! catches join bugs and the bounded shrinker minimizes failing inputs deterministically.

use std::collections::BTreeMap;

use ken_compiler::{JoinDirection, JoinKind, QueryIrV2};
use ken_exec::{
    AbsenceBasis, AntiJoinDispatchRequest, AntiJoinOutcome, AntiJoinRowBasis, ForwardJoinBudget,
    ForwardJoinDispatchRequest, ForwardJoinError, ForwardJoinResult, JoinMatchState, JoinReceipt,
    JoinUnmatchedReason, NullKeyAbsence, emit_anti_join_receipt, emit_forward_join_receipt,
    execute_anti_join, execute_forward_join,
};
use serde::{Deserialize, Serialize};

use super::harness::{
    admit_customer_order_fixture, build_dispatch_contracts, build_purchase_join_ir,
    default_metadata, execute_and_check_anti, execute_and_check_forward, load_rfc11_catalog_pair,
    make_customer_row, make_order_row, parse_ts, verify_stale_witness_refused,
};
use super::oracle::{
    JoinDisagreement, JoinOracleOutcome, JoinOracleRefusal, JoinOracleRow,
    compare_anti_outcome_with_oracle, compare_forward_result_with_oracle,
    compare_join_receipt_with_oracle, evaluate_nested_loop_join,
};

const FUZZ_CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const FUZZ_DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";

/// Stress category explicitly exercised by [`run_seeded_join_fuzz_suite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinFuzzCategory {
    /// SQL `NULL` join keys and nullable right payload columns.
    NullKeysAndPayloads,
    /// Duplicate right target keys (refused on forward joins; dropped cleanly on reverse anti).
    DuplicateTargets,
    /// Skewed hot keys with heavy left fan-in mixed with unmatched cold keys.
    SkewedKeys,
    /// Stale or tampered match witness refused with zero receipt.
    StaleWitness,
    /// Revoked/denied relationship permit refused before scanning.
    PermitChange,
    /// Randomized shuffled scans across `Inner`, `Left`, `Forward Anti`, and `Reverse Anti`.
    ShuffledMultiOperator,
}

impl JoinFuzzCategory {
    /// All six required stress categories in deterministic round-robin order.
    pub const ALL: [Self; 6] = [
        Self::NullKeysAndPayloads,
        Self::DuplicateTargets,
        Self::SkewedKeys,
        Self::StaleWitness,
        Self::PermitChange,
        Self::ShuffledMultiOperator,
    ];
}

/// Complete deterministic report returned by [`run_seeded_join_fuzz_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeededJoinFuzzReport {
    /// Base 64-bit seed rendered as a decimal string.
    pub base_seed: String,
    /// Total seeded fuzz cases executed.
    pub cases_executed: usize,
    /// Exact ordered per-case seeds executed (decimal strings).
    pub case_seeds: Vec<String>,
    /// Case counts per [`JoinFuzzCategory`].
    pub category_counts: BTreeMap<JoinFuzzCategory, usize>,
    /// Number of cases that executed cleanly and matched the independent nested-loop oracle.
    pub admitted_match_count: usize,
    /// Number of cases that properly refused at query time with zero receipt.
    pub query_refusal_count: usize,
    /// Disagreements observed between production candidate and oracle (empty on pass).
    pub disagreements: Vec<String>,
}

/// Synthetic faulty candidate mutations used to verify the independent oracle and bounded
/// shrinker catch and minimize join bugs (`RFC-11` §J08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyntheticJoinMutation {
    /// Faulty candidate drops a matching row from forward `Inner` output.
    DropMatchingRow,
    /// Faulty candidate reports `NullJoinKey` instead of `VerifiedAbsence` on forward `Left`.
    SwapMatchState,
    /// Faulty candidate silently accepts duplicate right target keys instead of refusing.
    AllowDuplicateRightKey,
    /// Faulty candidate leaks right-side evidence references onto a reverse `Anti` row.
    LeakRightEvidenceOnAnti,
}

impl SyntheticJoinMutation {
    /// All four synthetic disagreement controls.
    pub const ALL: [Self; 4] = [
        Self::DropMatchingRow,
        Self::SwapMatchState,
        Self::AllowDuplicateRightKey,
        Self::LeakRightEvidenceOnAnti,
    ];
}

/// Minimized counterexample evidence produced by [`shrink_join_disagreement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinShrinkEvidence {
    /// Seed that generated the initial failing fixture.
    pub seed: u64,
    /// Mutation or case label.
    pub mutation_label: String,
    /// Original left row count before shrinking.
    pub original_left_len: usize,
    /// Original right row count before shrinking.
    pub original_right_len: usize,
    /// Minimized left row count after shrinking.
    pub minimized_left_len: usize,
    /// Minimized right row count after shrinking.
    pub minimized_right_len: usize,
    /// Minimized left rows.
    pub minimized_left_rows: Vec<JoinOracleRow>,
    /// Minimized right rows.
    pub minimized_right_rows: Vec<JoinOracleRow>,
    /// Number of bounded shrink iterations consumed.
    pub shrink_iterations: usize,
    /// True iff replaying the minimized rows confirmed the disagreement.
    pub reproduced: bool,
    /// First semantic difference recorded on the minimized counterexample.
    pub first_difference: String,
}

/// Result of running one [`SyntheticJoinMutation`] control through the oracle and shrinker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticJoinShrinkOutcome {
    /// Mutation tested.
    pub mutation: SyntheticJoinMutation,
    /// True iff the independent nested-loop oracle caught the injected bug.
    pub caught: bool,
    /// Minimized counterexample evidence (present whenever `caught == true`).
    pub shrink_evidence: Option<JoinShrinkEvidence>,
}

/// Self-contained deterministic `SplitMix64` PRNG (no host entropy).
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        let u = u64::try_from(upper_exclusive).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % u).unwrap_or(0)
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        if items.len() <= 1 {
            return;
        }
        for i in (1..items.len()).rev() {
            let j = self.next_usize(i.saturating_add(1));
            items.swap(i, j);
        }
    }
}

/// Runs a bounded, deterministic seeded fuzz/stress suite covering nulls, duplicate
/// targets, skewed keys, stale witnesses, permit changes, and shuffled multi-operator
/// joins (`RFC-11` §J08).
///
/// # Errors
///
/// Returns an error string on catalog or harness setup failure.
pub fn run_seeded_join_fuzz_suite(
    base_seed: u64,
    case_count: usize,
) -> Result<SeededJoinFuzzReport, String> {
    let pair = load_rfc11_catalog_pair()?;
    let mut master = SplitMix64::new(base_seed);

    let mut case_seeds = Vec::with_capacity(case_count);
    let mut category_counts: BTreeMap<JoinFuzzCategory, usize> = BTreeMap::new();
    let mut counters = FuzzCounters::default();

    for idx in 0..case_count {
        let case_seed = master.next_u64();
        case_seeds.push(case_seed.to_string());
        let category = JoinFuzzCategory::ALL[idx % JoinFuzzCategory::ALL.len()];
        let count_entry = category_counts.entry(category).or_insert(0);
        *count_entry = count_entry.saturating_add(1);
        run_single_fuzz_case(&pair, idx, case_seed, category, &mut counters)?;
    }

    Ok(SeededJoinFuzzReport {
        base_seed: base_seed.to_string(),
        cases_executed: case_count,
        case_seeds,
        category_counts,
        admitted_match_count: counters.admitted_match_count,
        query_refusal_count: counters.query_refusal_count,
        disagreements: counters.disagreements,
    })
}

#[derive(Default)]
struct FuzzCounters {
    admitted_match_count: usize,
    query_refusal_count: usize,
    disagreements: Vec<String>,
}

fn run_single_fuzz_case(
    pair: &ken_catalog::CheckedCatalogPair,
    idx: usize,
    case_seed: u64,
    category: JoinFuzzCategory,
    counters: &mut FuzzCounters,
) -> Result<(), String> {
    let mut rng = SplitMix64::new(case_seed);
    match category {
        JoinFuzzCategory::NullKeysAndPayloads => {
            let (customers, orders) = gen_null_keys_and_payloads(&mut rng);
            let ir = build_purchase_join_ir(pair, JoinKind::Left, JoinDirection::Forward, false);
            record_admitted_check(
                execute_and_check_forward(pair, &ir, &customers, &orders).map(|_| ()),
                &format!("case[{idx}] null_keys seed={case_seed}"),
                counters,
            );
        }
        JoinFuzzCategory::DuplicateTargets => {
            run_duplicate_targets_case(pair, idx, case_seed, &mut rng, counters);
        }
        JoinFuzzCategory::SkewedKeys => {
            let (customers, orders) = gen_skewed_keys(&mut rng);
            let res = run_random_operator(pair, &customers, &orders, rng.next_usize(3));
            record_admitted_check(
                res,
                &format!("case[{idx}] skewed_keys seed={case_seed}"),
                counters,
            );
        }
        JoinFuzzCategory::StaleWitness => {
            let (customers, orders) = gen_skewed_keys(&mut rng);
            let ir = if rng.next_usize(2) == 0 {
                build_purchase_join_ir(pair, JoinKind::Left, JoinDirection::Forward, false)
            } else {
                build_purchase_join_ir(pair, JoinKind::Anti, JoinDirection::Reverse, false)
            };
            match verify_stale_witness_refused(pair, &ir, &customers, &orders) {
                Ok(()) => {
                    counters.query_refusal_count = counters.query_refusal_count.saturating_add(1);
                }
                Err(d) => counters.disagreements.push(format!(
                    "case[{idx}] stale_witness seed={case_seed}: {}",
                    d.first_difference
                )),
            }
        }
        JoinFuzzCategory::PermitChange => {
            let (customers, orders) = gen_skewed_keys(&mut rng);
            let ir = build_purchase_join_ir(pair, JoinKind::Inner, JoinDirection::Forward, false);
            let cut = "1111111111111111111111111111111111111111111111111111111111111111";
            match admit_customer_order_fixture(pair, &ir, &customers, &orders, cut, cut, false)? {
                Err(_) => {
                    counters.query_refusal_count = counters.query_refusal_count.saturating_add(1);
                }
                Ok(_) => counters.disagreements.push(format!(
                    "case[{idx}] permit_change seed={case_seed}: revoked relationship permit unexpectedly admitted"
                )),
            }
        }
        JoinFuzzCategory::ShuffledMultiOperator => {
            let (customers, orders) = gen_null_keys_and_payloads(&mut rng);
            let res = run_random_operator(pair, &customers, &orders, rng.next_usize(4));
            record_admitted_check(
                res,
                &format!("case[{idx}] shuffled_multi_op seed={case_seed}"),
                counters,
            );
        }
    }
    Ok(())
}

fn run_duplicate_targets_case(
    pair: &ken_catalog::CheckedCatalogPair,
    idx: usize,
    case_seed: u64,
    rng: &mut SplitMix64,
    counters: &mut FuzzCounters,
) {
    let (customers, orders) = gen_duplicate_targets(rng);
    let ir_fwd = build_purchase_join_ir(pair, JoinKind::Inner, JoinDirection::Forward, false);
    match verify_duplicate_right_target_refused(pair, &ir_fwd, &customers, &orders) {
        Ok(()) => {
            counters.query_refusal_count = counters.query_refusal_count.saturating_add(1);
        }
        Err(d) => counters.disagreements.push(format!(
            "case[{idx}] duplicate_targets forward seed={case_seed}: {}",
            d.first_difference
        )),
    }

    let (unique_customers, dup_buyer_orders) = gen_skewed_keys(rng);
    let ir_rev = build_purchase_join_ir(pair, JoinKind::Anti, JoinDirection::Reverse, false);
    record_admitted_check(
        execute_and_check_anti(pair, &ir_rev, &unique_customers, &dup_buyer_orders).map(|_| ()),
        &format!("case[{idx}] duplicate_targets reverse_anti seed={case_seed}"),
        counters,
    );
}

fn verify_duplicate_right_target_refused(
    pair: &ken_catalog::CheckedCatalogPair,
    ir_fwd: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
) -> Result<(), JoinDisagreement> {
    let oracle_fwd = evaluate_nested_loop_join(
        ir_fwd,
        orders,
        customers,
        &["id".to_owned()],
        &["id".to_owned()],
        &["id".to_owned(), "region".to_owned()],
    );
    if !matches!(
        oracle_fwd,
        JoinOracleOutcome::Refused(JoinOracleRefusal::DuplicateRightTarget { .. })
    ) {
        return Err(JoinDisagreement {
            first_difference: format!(
                "independent nested-loop oracle did not refuse duplicate right target: {oracle_fwd:?}"
            ),
        });
    }

    let fixture = match admit_customer_order_fixture(
        pair, ir_fwd, customers, orders, FUZZ_CUT_A, FUZZ_CUT_A, true,
    ) {
        Ok(Ok(f)) => f,
        Ok(Err(refusal)) => return classify_duplicate_right_target_admission_refusal(&refusal),
        Err(setup_err) => {
            return Err(JoinDisagreement {
                first_difference: format!("duplicate right target setup error: {setup_err}"),
            });
        }
    };

    let dispatch_time = parse_ts(FUZZ_DISPATCH_TIME).map_err(|detail| JoinDisagreement {
        first_difference: format!("duplicate right target dispatch timestamp failed: {detail}"),
    })?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let outcome = execute_forward_join(
        &ForwardJoinDispatchRequest {
            checked: &fixture.checked,
            match_witness: &fixture.produced.match_witness,
            catalog_pair: pair,
            ir: ir_fwd,
            contracts: &contracts,
            exec_ctx: &fixture.exec_ctx,
            budget: ForwardJoinBudget::DEFAULT,
        },
        &fixture.provider,
    );
    classify_duplicate_right_target_forward_outcome(&outcome)
}

fn classify_duplicate_right_target_admission_refusal(
    refusal: &str,
) -> Result<(), JoinDisagreement> {
    if refusal.starts_with("ADMISSION_REJECTED:") && refusal.contains("ForwardCardinalityViolation")
    {
        Ok(())
    } else {
        Err(JoinDisagreement {
            first_difference: format!(
                "duplicate right target admission refused for unrelated reason: {refusal}"
            ),
        })
    }
}

fn classify_duplicate_right_target_forward_outcome(
    outcome: &Result<ForwardJoinResult, ForwardJoinError>,
) -> Result<(), JoinDisagreement> {
    match outcome {
        Err(ForwardJoinError::DuplicateRightKey { .. }) => Ok(()),
        Ok(result) => Err(JoinDisagreement {
            first_difference: format!(
                "forward join unexpectedly accepted duplicate right target keys and emitted {} rows",
                result.rows.len()
            ),
        }),
        Err(other) => Err(JoinDisagreement {
            first_difference: format!(
                "forward join failed for unrelated reason instead of DuplicateRightKey: {other}"
            ),
        }),
    }
}

fn run_random_operator(
    pair: &ken_catalog::CheckedCatalogPair,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
    pick: usize,
) -> Result<(), String> {
    match pick {
        0 => {
            let ir = build_purchase_join_ir(pair, JoinKind::Inner, JoinDirection::Forward, false);
            execute_and_check_forward(pair, &ir, customers, orders).map(|_| ())
        }
        1 => {
            let ir = build_purchase_join_ir(pair, JoinKind::Left, JoinDirection::Forward, false);
            execute_and_check_forward(pair, &ir, customers, orders).map(|_| ())
        }
        2 => {
            let ir = build_purchase_join_ir(pair, JoinKind::Anti, JoinDirection::Reverse, false);
            execute_and_check_anti(pair, &ir, customers, orders).map(|_| ())
        }
        _ => {
            let ir = build_purchase_join_ir(pair, JoinKind::Anti, JoinDirection::Forward, false);
            execute_and_check_anti(pair, &ir, customers, orders).map(|_| ())
        }
    }
}

fn record_admitted_check(res: Result<(), String>, label: &str, counters: &mut FuzzCounters) {
    match res {
        Ok(()) => counters.admitted_match_count = counters.admitted_match_count.saturating_add(1),
        Err(msg) => counters.disagreements.push(format!("{label}: {msg}")),
    }
}

/// Deterministically shrinks a failing `(left_rows, right_rows)` join case against `check_disagreement`
/// within `max_iterations`, preserving the disagreement and verifying replay reproducibility.
#[must_use]
pub fn shrink_join_disagreement<F>(
    seed: u64,
    mutation_label: impl Into<String>,
    initial_left: &[JoinOracleRow],
    initial_right: &[JoinOracleRow],
    max_iterations: usize,
    mut check_disagreement: F,
) -> Option<JoinShrinkEvidence>
where
    F: FnMut(&[JoinOracleRow], &[JoinOracleRow]) -> Option<JoinDisagreement>,
{
    let initial_diff = check_disagreement(initial_left, initial_right)?;
    let mut best_left = initial_left.to_vec();
    let mut best_right = initial_right.to_vec();
    let mut best_diff = initial_diff.first_difference;
    let mut iterations = 0usize;

    loop {
        let mut improved = false;

        // Try removing one left row at a time.
        let mut idx = 0usize;
        while idx < best_left.len() && iterations < max_iterations {
            if best_left.len() <= 1 {
                break;
            }
            let mut candidate = best_left.clone();
            candidate.remove(idx);
            iterations = iterations.saturating_add(1);
            if let Some(diff) = check_disagreement(&candidate, &best_right) {
                best_left = candidate;
                best_diff = diff.first_difference;
                improved = true;
            } else {
                idx = idx.saturating_add(1);
            }
        }

        // Try removing one right row at a time.
        let mut r_idx = 0usize;
        while r_idx < best_right.len() && iterations < max_iterations {
            let mut candidate = best_right.clone();
            candidate.remove(r_idx);
            iterations = iterations.saturating_add(1);
            if let Some(diff) = check_disagreement(&best_left, &candidate) {
                best_right = candidate;
                best_diff = diff.first_difference;
                improved = true;
            } else {
                r_idx = r_idx.saturating_add(1);
            }
        }

        if !improved || iterations >= max_iterations {
            break;
        }
    }

    let reproduced = check_disagreement(&best_left, &best_right).is_some();
    Some(JoinShrinkEvidence {
        seed,
        mutation_label: mutation_label.into(),
        original_left_len: initial_left.len(),
        original_right_len: initial_right.len(),
        minimized_left_len: best_left.len(),
        minimized_right_len: best_right.len(),
        minimized_left_rows: best_left,
        minimized_right_rows: best_right,
        shrink_iterations: iterations,
        reproduced,
        first_difference: best_diff,
    })
}

/// Runs all four [`SyntheticJoinMutation`] negative controls against the independent
/// nested-loop oracle and production comparators (`compare_forward_result_with_oracle`,
/// `compare_anti_outcome_with_oracle`, `compare_join_receipt_with_oracle`), exercising
/// [`shrink_join_disagreement`] on every caught bug.
///
/// # Errors
///
/// Returns an error string on catalog or baseline artifact setup failure.
pub fn run_synthetic_disagreement_shrink_controls(
    base_seed: u64,
    max_shrink_iterations: usize,
) -> Result<Vec<SyntheticJoinShrinkOutcome>, String> {
    let pair = load_rfc11_catalog_pair()?;
    let dup_key_baseline = build_duplicate_key_synthetic_baseline(&pair)?;
    let mut rng = SplitMix64::new(base_seed.wrapping_add(0x55aa));
    let mut outcomes = Vec::with_capacity(SyntheticJoinMutation::ALL.len());

    for mutation in SyntheticJoinMutation::ALL {
        let seed = rng.next_u64();
        let (ir, init_left, init_right, right_schema) =
            build_synthetic_control_fixture(&pair, mutation);

        let shrink_evidence = shrink_join_disagreement(
            seed,
            format!("{mutation:?}"),
            &init_left,
            &init_right,
            max_shrink_iterations,
            |l, r| {
                check_synthetic_production_disagreement(
                    &pair,
                    mutation,
                    &ir,
                    l,
                    r,
                    &right_schema,
                    &dup_key_baseline,
                )
            },
        );

        let caught = shrink_evidence.is_some();
        outcomes.push(SyntheticJoinShrinkOutcome {
            mutation,
            caught,
            shrink_evidence,
        });
    }

    Ok(outcomes)
}

fn build_duplicate_key_synthetic_baseline(
    pair: &ken_catalog::CheckedCatalogPair,
) -> Result<(ForwardJoinResult, JoinReceipt), String> {
    let ir = build_purchase_join_ir(pair, JoinKind::Inner, JoinDirection::Forward, false);
    let customers = vec![make_customer_row("A", Some("us-east"), "ev:c:A")];
    let orders = vec![make_order_row("1", Some("A"), 100, "ev:o:1")];
    let (mut result, receipt) = execute_forward_artifacts(pair, &ir, &customers, &orders)?;
    result.rows.clear();
    Ok((result, receipt))
}

fn execute_forward_artifacts(
    pair: &ken_catalog::CheckedCatalogPair,
    ir: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
) -> Result<(ForwardJoinResult, JoinReceipt), String> {
    let fixture = match admit_customer_order_fixture(
        pair, ir, customers, orders, FUZZ_CUT_A, FUZZ_CUT_A, true,
    )? {
        Ok(f) => f,
        Err(refusal) => return Err(format!("forward artifact admission refused: {refusal}")),
    };
    let dispatch_time = parse_ts(FUZZ_DISPATCH_TIME)?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let result = execute_forward_join(
        &ForwardJoinDispatchRequest {
            checked: &fixture.checked,
            match_witness: &fixture.produced.match_witness,
            catalog_pair: pair,
            ir,
            contracts: &contracts,
            exec_ctx: &fixture.exec_ctx,
            budget: ForwardJoinBudget::DEFAULT,
        },
        &fixture.provider,
    )
    .map_err(|err| format!("forward artifact execution failed: {err}"))?;
    let receipt = emit_forward_join_receipt(
        &fixture.checked,
        &fixture.produced.match_witness,
        ir,
        &fixture.exec_ctx,
        &result,
        default_metadata("synth-fwd"),
    )
    .map_err(|err| format!("forward artifact receipt failed: {err}"))?;
    Ok((result, receipt))
}

fn execute_anti_artifacts(
    pair: &ken_catalog::CheckedCatalogPair,
    ir: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
) -> Result<(AntiJoinOutcome, JoinReceipt), String> {
    let fixture = match admit_customer_order_fixture(
        pair, ir, customers, orders, FUZZ_CUT_A, FUZZ_CUT_A, true,
    )? {
        Ok(f) => f,
        Err(refusal) => return Err(format!("anti artifact admission refused: {refusal}")),
    };
    let dispatch_time = parse_ts(FUZZ_DISPATCH_TIME)?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let outcome = execute_anti_join(
        &AntiJoinDispatchRequest::with_default_budget(
            &fixture.checked,
            &fixture.produced.match_witness,
            ir,
            &contracts,
            &fixture.exec_ctx,
        ),
        &fixture.provider,
    )
    .map_err(|err| format!("anti artifact execution failed: {err}"))?;
    let receipt = emit_anti_join_receipt(
        &fixture.checked,
        &fixture.produced.match_witness,
        ir,
        &fixture.exec_ctx,
        &outcome,
        default_metadata("synth-anti"),
    )
    .map_err(|err| format!("anti artifact receipt failed: {err}"))?;
    Ok((outcome, receipt))
}

fn check_synthetic_production_disagreement(
    pair: &ken_catalog::CheckedCatalogPair,
    mutation: SyntheticJoinMutation,
    ir: &QueryIrV2,
    left_rows: &[JoinOracleRow],
    right_rows: &[JoinOracleRow],
    right_schema: &[String],
    dup_key_baseline: &(ForwardJoinResult, JoinReceipt),
) -> Option<JoinDisagreement> {
    let expected = evaluate_nested_loop_join(
        ir,
        left_rows,
        right_rows,
        &["id".to_owned()],
        &["id".to_owned()],
        right_schema,
    );
    match mutation {
        SyntheticJoinMutation::DropMatchingRow => {
            check_drop_matching_row_mutant(pair, ir, left_rows, right_rows, &expected)
        }
        SyntheticJoinMutation::SwapMatchState => {
            check_swap_match_state_mutant(pair, ir, left_rows, right_rows, right_schema, &expected)
        }
        SyntheticJoinMutation::AllowDuplicateRightKey => {
            check_allow_duplicate_right_key_mutant(&expected, dup_key_baseline)
        }
        SyntheticJoinMutation::LeakRightEvidenceOnAnti => {
            check_leak_right_evidence_mutant(pair, ir, left_rows, right_rows, &expected)
        }
    }
}

fn check_drop_matching_row_mutant(
    pair: &ken_catalog::CheckedCatalogPair,
    ir: &QueryIrV2,
    orders: &[JoinOracleRow],
    customers: &[JoinOracleRow],
    expected: &JoinOracleOutcome,
) -> Option<JoinDisagreement> {
    let (mut result, mut receipt) = execute_forward_artifacts(pair, ir, customers, orders).ok()?;
    if compare_forward_result_with_oracle(expected, &result).is_err()
        || compare_join_receipt_with_oracle(expected, &receipt).is_err()
    {
        return None;
    }
    if result.rows.is_empty() || receipt.rows.is_empty() {
        return None;
    }
    result.rows.pop();
    receipt.rows.pop();
    receipt.row_lineages.pop();
    receipt.row_count = receipt.rows.len();

    let fwd_diff = compare_forward_result_with_oracle(expected, &result).err()?;
    let receipt_diff = compare_join_receipt_with_oracle(expected, &receipt).err()?;
    Some(JoinDisagreement {
        first_difference: format!(
            "forward_comparator=[{}]; receipt_comparator=[{}]",
            fwd_diff.first_difference, receipt_diff.first_difference
        ),
    })
}

fn check_swap_match_state_mutant(
    pair: &ken_catalog::CheckedCatalogPair,
    ir_left: &QueryIrV2,
    orders: &[JoinOracleRow],
    customers: &[JoinOracleRow],
    right_schema: &[String],
    expected_left: &JoinOracleOutcome,
) -> Option<JoinDisagreement> {
    let (mut fwd_result, _) = execute_forward_artifacts(pair, ir_left, customers, orders).ok()?;
    if compare_forward_result_with_oracle(expected_left, &fwd_result).is_err() {
        return None;
    }
    let swapped_fwd = mutate_forward_verified_absence_to_null_key(&mut fwd_result);
    if !swapped_fwd {
        return None;
    }

    let ir_anti = build_purchase_join_ir(pair, JoinKind::Anti, JoinDirection::Forward, false);
    let expected_anti = evaluate_nested_loop_join(
        &ir_anti,
        orders,
        customers,
        &["id".to_owned()],
        &["id".to_owned()],
        right_schema,
    );
    let (mut anti_outcome, _) = execute_anti_artifacts(pair, &ir_anti, customers, orders).ok()?;
    if compare_anti_outcome_with_oracle(&expected_anti, &anti_outcome).is_err() {
        return None;
    }
    let swapped_anti = mutate_anti_witnessed_absence_to_null_key(&mut anti_outcome);
    if !swapped_anti {
        return None;
    }

    let fwd_diff = compare_forward_result_with_oracle(expected_left, &fwd_result).err()?;
    let anti_diff = compare_anti_outcome_with_oracle(&expected_anti, &anti_outcome).err()?;
    Some(JoinDisagreement {
        first_difference: format!(
            "forward_comparator=[{}]; anti_comparator=[{}]",
            fwd_diff.first_difference, anti_diff.first_difference
        ),
    })
}

fn mutate_forward_verified_absence_to_null_key(result: &mut ForwardJoinResult) -> bool {
    let mut mutated = false;
    let fake_null = JoinMatchState::Unmatched {
        reason: JoinUnmatchedReason::NullJoinKey {
            null_fields: vec!["buyer".to_owned()],
        },
    };
    for row in &mut result.rows {
        if matches!(
            row.match_state,
            Some(JoinMatchState::Unmatched {
                reason: JoinUnmatchedReason::VerifiedAbsence { .. }
            })
        ) {
            row.match_state = Some(fake_null.clone());
            mutated = true;
        }
        for entry in &mut row.lineage {
            if matches!(
                entry.match_state,
                JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::VerifiedAbsence { .. }
                }
            ) {
                entry.match_state = fake_null.clone();
                mutated = true;
            }
        }
    }
    mutated
}

fn mutate_anti_witnessed_absence_to_null_key(outcome: &mut AntiJoinOutcome) -> bool {
    let mut mutated = false;
    let fake_null = AbsenceBasis::NullKey(NullKeyAbsence {
        null_key_fields: vec!["buyer".to_owned()],
        relationship: outcome.relationship.clone(),
        direction: outcome.direction,
    });
    for row in &mut outcome.rows {
        match &mut row.absence {
            AntiJoinRowBasis::Row { basis, .. } => {
                if matches!(basis, AbsenceBasis::WitnessedZeroMatch(_)) {
                    *basis = fake_null.clone();
                    mutated = true;
                }
            }
            AntiJoinRowBasis::Grouped { bases, .. } => {
                for basis in bases {
                    if matches!(basis, AbsenceBasis::WitnessedZeroMatch(_)) {
                        *basis = fake_null.clone();
                        mutated = true;
                    }
                }
            }
        }
    }
    mutated
}

fn check_allow_duplicate_right_key_mutant(
    expected: &JoinOracleOutcome,
    dup_key_baseline: &(ForwardJoinResult, JoinReceipt),
) -> Option<JoinDisagreement> {
    if !matches!(
        expected,
        JoinOracleOutcome::Refused(JoinOracleRefusal::DuplicateRightTarget { .. })
    ) {
        return None;
    }
    let (synthetic_result, synthetic_receipt) = dup_key_baseline;
    let fwd_diff = compare_forward_result_with_oracle(expected, synthetic_result).err()?;
    let receipt_diff = compare_join_receipt_with_oracle(expected, synthetic_receipt).err()?;
    Some(JoinDisagreement {
        first_difference: format!(
            "forward_comparator=[{}]; receipt_comparator=[{}]",
            fwd_diff.first_difference, receipt_diff.first_difference
        ),
    })
}

fn check_leak_right_evidence_mutant(
    pair: &ken_catalog::CheckedCatalogPair,
    ir: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
    expected: &JoinOracleOutcome,
) -> Option<JoinDisagreement> {
    let leaked_ev = orders.first().and_then(|row| row.evidence_refs.first())?;
    let (mut anti_outcome, mut receipt) =
        execute_anti_artifacts(pair, ir, customers, orders).ok()?;
    if compare_anti_outcome_with_oracle(expected, &anti_outcome).is_err()
        || compare_join_receipt_with_oracle(expected, &receipt).is_err()
    {
        return None;
    }
    let first_row = anti_outcome.rows.first_mut()?;
    first_row.evidence_refs.push(leaked_ev.clone());
    let first_lineage = receipt.row_lineages.first_mut()?;
    if let Some(first_contrib) = first_lineage.contributors.first_mut() {
        first_contrib.right_evidence_refs.push(leaked_ev.clone());
    }
    first_lineage.evidence_refs.push(leaked_ev.clone());

    let anti_diff = compare_anti_outcome_with_oracle(expected, &anti_outcome).err()?;
    let receipt_diff = compare_join_receipt_with_oracle(expected, &receipt).err()?;
    Some(JoinDisagreement {
        first_difference: format!(
            "anti_comparator=[{}]; receipt_comparator=[{}]",
            anti_diff.first_difference, receipt_diff.first_difference
        ),
    })
}

fn build_synthetic_control_fixture(
    pair: &ken_catalog::CheckedCatalogPair,
    mutation: SyntheticJoinMutation,
) -> (
    ken_compiler::QueryIrV2,
    Vec<JoinOracleRow>,
    Vec<JoinOracleRow>,
    Vec<String>,
) {
    match mutation {
        SyntheticJoinMutation::DropMatchingRow => (
            build_purchase_join_ir(pair, JoinKind::Inner, JoinDirection::Forward, false),
            vec![
                make_order_row("1", Some("A"), 100, "ev:o:1"),
                make_order_row("2", Some("B"), 200, "ev:o:2"),
                make_order_row("3", None, 300, "ev:o:3"),
                make_order_row("4", Some("Z"), 400, "ev:o:4"),
            ],
            vec![
                make_customer_row("A", Some("us-east"), "ev:c:A"),
                make_customer_row("B", Some("us-west"), "ev:c:B"),
                make_customer_row("C", Some("eu-west"), "ev:c:C"),
                make_customer_row("D", Some("ap-south"), "ev:c:D"),
            ],
            vec!["id".to_owned(), "region".to_owned()],
        ),
        SyntheticJoinMutation::SwapMatchState => (
            build_purchase_join_ir(pair, JoinKind::Left, JoinDirection::Forward, false),
            vec![
                make_order_row("1", Some("A"), 100, "ev:o:1"),
                make_order_row("2", Some("B"), 200, "ev:o:2"),
                make_order_row("3", None, 300, "ev:o:3"),
                make_order_row("4", Some("MISSING"), 400, "ev:o:4"),
            ],
            vec![
                make_customer_row("A", Some("us-east"), "ev:c:A"),
                make_customer_row("B", Some("us-west"), "ev:c:B"),
                make_customer_row("C", Some("eu-west"), "ev:c:C"),
            ],
            vec!["id".to_owned(), "region".to_owned()],
        ),
        SyntheticJoinMutation::AllowDuplicateRightKey => (
            build_purchase_join_ir(pair, JoinKind::Inner, JoinDirection::Forward, false),
            vec![
                make_order_row("1", Some("A"), 100, "ev:o:1"),
                make_order_row("2", Some("B"), 200, "ev:o:2"),
                make_order_row("3", None, 300, "ev:o:3"),
            ],
            vec![
                make_customer_row("A", Some("us-east"), "ev:c:A1"),
                make_customer_row("A", Some("us-west"), "ev:c:A2"),
                make_customer_row("B", Some("eu-west"), "ev:c:B"),
                make_customer_row("C", Some("ap-south"), "ev:c:C"),
            ],
            vec!["id".to_owned(), "region".to_owned()],
        ),
        SyntheticJoinMutation::LeakRightEvidenceOnAnti => (
            build_purchase_join_ir(pair, JoinKind::Anti, JoinDirection::Reverse, false),
            vec![
                make_customer_row("A", Some("us-east"), "ev:c:A"),
                make_customer_row("B", Some("us-west"), "ev:c:B"),
                make_customer_row("C", Some("eu-west"), "ev:c:C"),
                make_customer_row("D", Some("ap-south"), "ev:c:D"),
            ],
            vec![
                make_order_row("1", Some("A"), 100, "ev:o:1"),
                make_order_row("2", Some("A"), 200, "ev:o:2"),
                make_order_row("3", None, 300, "ev:o:3"),
            ],
            vec!["id".to_owned(), "buyer".to_owned(), "cents".to_owned()],
        ),
    }
}

fn gen_null_keys_and_payloads(rng: &mut SplitMix64) -> (Vec<JoinOracleRow>, Vec<JoinOracleRow>) {
    let customer_ids = ["A", "B", "C", "D"];
    let mut customers = Vec::new();
    for (i, id) in customer_ids.iter().enumerate() {
        let region = if rng.next_usize(3) == 0 {
            None
        } else {
            Some(if i % 2 == 0 { "us-east" } else { "eu-west" })
        };
        customers.push(make_customer_row(id, region, &format!("ev:cust:{id}")));
    }

    let order_count = 4usize.saturating_add(rng.next_usize(4));
    let mut orders = Vec::with_capacity(order_count);
    for idx in 1..=order_count {
        let buyer = match rng.next_usize(6) {
            0 => None,
            1 => Some("UNMATCHED_X"),
            pick => customer_ids
                .get(pick.saturating_sub(2) % customer_ids.len())
                .copied(),
        };
        let cents = i128::try_from(idx.saturating_mul(50)).unwrap_or(50);
        orders.push(make_order_row(
            &idx.to_string(),
            buyer,
            cents,
            &format!("ev:ord:{idx}"),
        ));
    }
    rng.shuffle(&mut customers);
    rng.shuffle(&mut orders);
    (customers, orders)
}

fn gen_duplicate_targets(rng: &mut SplitMix64) -> (Vec<JoinOracleRow>, Vec<JoinOracleRow>) {
    let mut customers = vec![
        make_customer_row("A", Some("us-east"), "ev:cust:A:1"),
        make_customer_row("A", Some("us-west"), "ev:cust:A:2"),
        make_customer_row("B", Some("eu-west"), "ev:cust:B"),
        make_customer_row("C", Some("ap-south"), "ev:cust:C"),
    ];
    let mut orders = vec![
        make_order_row("1", Some("A"), 100, "ev:ord:1"),
        make_order_row("2", Some("B"), 200, "ev:ord:2"),
        make_order_row("3", None, 300, "ev:ord:3"),
    ];
    rng.shuffle(&mut customers);
    rng.shuffle(&mut orders);
    (customers, orders)
}

fn gen_skewed_keys(rng: &mut SplitMix64) -> (Vec<JoinOracleRow>, Vec<JoinOracleRow>) {
    let mut customers = vec![
        make_customer_row("HOT", Some("us-east"), "ev:cust:HOT"),
        make_customer_row("COLD1", Some("us-west"), "ev:cust:COLD1"),
        make_customer_row("COLD2", Some("eu-west"), "ev:cust:COLD2"),
        make_customer_row("WARM", Some("ap-south"), "ev:cust:WARM"),
    ];
    let order_count = 5usize.saturating_add(rng.next_usize(4));
    let mut orders = Vec::with_capacity(order_count);
    for idx in 1..=order_count {
        let buyer = match rng.next_usize(10) {
            0..=5 => Some("HOT"),
            6 => Some("WARM"),
            7 => None,
            _ => Some("ABSENT"),
        };
        let cents = i128::try_from(idx.saturating_mul(25)).unwrap_or(25);
        orders.push(make_order_row(
            &idx.to_string(),
            buyer,
            cents,
            &format!("ev:skew-ord:{idx}"),
        ));
    }
    rng.shuffle(&mut customers);
    rng.shuffle(&mut orders);
    (customers, orders)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ken_compiler::join_coverage::{JoinKeyScalar, JoinKeyTuple};
    use ken_exec::ForwardJoinPhase;

    #[test]
    fn duplicate_right_target_synthetic_ok_result_records_disagreement() -> Result<(), String> {
        let pair = load_rfc11_catalog_pair()?;
        let (synthetic_ok, _) = build_duplicate_key_synthetic_baseline(&pair)?;

        // F-2: A faulty candidate returning Ok(ForwardJoinResult) MUST record a disagreement,
        // never count as prod_refused == true.
        let ok_err = classify_duplicate_right_target_forward_outcome(&Ok(synthetic_ok))
            .err()
            .ok_or_else(|| {
                "synthetic Ok(ForwardJoinResult) must record a disagreement".to_owned()
            })?;
        assert!(
            ok_err
                .first_difference
                .contains("unexpectedly accepted duplicate right target"),
            "unexpected disagreement message: {}",
            ok_err.first_difference
        );

        // Unrelated executor errors must also record a disagreement instead of masking bugs.
        let cancelled_err =
            classify_duplicate_right_target_forward_outcome(&Err(ForwardJoinError::Cancelled {
                phase: ForwardJoinPhase::RightIndexBuild,
            }))
            .err()
            .ok_or_else(|| "unrelated ForwardJoinError must record a disagreement".to_owned())?;
        assert!(
            cancelled_err
                .first_difference
                .contains("unrelated reason instead of DuplicateRightKey"),
            "unexpected disagreement message: {}",
            cancelled_err.first_difference
        );

        // Genuine DuplicateRightKey refusal is accepted.
        let dup_err = ForwardJoinError::DuplicateRightKey {
            key: JoinKeyTuple {
                components: vec![JoinKeyScalar::String("A".to_owned())],
            },
            observed_count: 2,
        };
        classify_duplicate_right_target_forward_outcome(&Err(dup_err))
            .map_err(|d| d.first_difference)?;
        Ok(())
    }

    #[test]
    fn duplicate_right_target_admission_refusal_requires_forward_cardinality_violation()
    -> Result<(), String> {
        classify_duplicate_right_target_admission_refusal(
            "ADMISSION_REJECTED:Rejected { reasons: [ForwardCardinalityViolation { key: A, observed_multiplicity: 2 }] }",
        )
        .map_err(|d| d.first_difference)?;

        for unrelated in [
            "ADMISSION_REJECTED:Rejected { reasons: [MisalignedCut { left: A, right: B }] }",
            "PRODUCE_REFUSED:catalog setup failure",
            "REQUIRES_EVIDENCE:RequiresEvidence { reasons: [] }",
        ] {
            let err = classify_duplicate_right_target_admission_refusal(unrelated)
                .err()
                .ok_or_else(|| {
                    format!("unrelated admission refusal {unrelated:?} must record a disagreement")
                })?;
            assert!(
                err.first_difference.contains("unrelated reason"),
                "unexpected disagreement for {unrelated:?}: {}",
                err.first_difference
            );
        }
        Ok(())
    }

    #[test]
    fn verify_duplicate_right_target_refused_covers_admission_executor_and_non_duplicate()
    -> Result<(), String> {
        let pair = load_rfc11_catalog_pair()?;
        let ir_fwd = build_purchase_join_ir(&pair, JoinKind::Inner, JoinDirection::Forward, false);

        let dup_customers = vec![
            make_customer_row("A", Some("us-east"), "ev:c:A1"),
            make_customer_row("A", Some("us-west"), "ev:c:A2"),
            make_customer_row("B", Some("eu-west"), "ev:c:B"),
        ];

        // Path 1: Demanded duplicate key "A" is refused at admission with ForwardCardinalityViolation.
        let demanding_orders = vec![
            make_order_row("1", Some("A"), 100, "ev:o:1"),
            make_order_row("2", Some("B"), 200, "ev:o:2"),
        ];
        let adm_demanding = admit_customer_order_fixture(
            &pair,
            &ir_fwd,
            &dup_customers,
            &demanding_orders,
            FUZZ_CUT_A,
            FUZZ_CUT_A,
            true,
        )?;
        assert!(
            matches!(
                adm_demanding,
                Err(ref r) if r.starts_with("ADMISSION_REJECTED:") && r.contains("ForwardCardinalityViolation")
            ),
            "demanded duplicate key must hit admission ForwardCardinalityViolation"
        );
        verify_duplicate_right_target_refused(&pair, &ir_fwd, &dup_customers, &demanding_orders)
            .map_err(|d| d.first_difference)?;

        // Path 2: Undemanded duplicate key "A" passes admission (K=["B"]) and is refused by
        // execute_forward_join with ForwardJoinError::DuplicateRightKey.
        let non_demanding_orders = vec![make_order_row("2", Some("B"), 200, "ev:o:2")];
        let adm_non_demanding = admit_customer_order_fixture(
            &pair,
            &ir_fwd,
            &dup_customers,
            &non_demanding_orders,
            FUZZ_CUT_A,
            FUZZ_CUT_A,
            true,
        )?;
        assert!(
            adm_non_demanding.is_ok(),
            "undemanded duplicate key must pass admission so execute_forward_join enforces DuplicateRightKey"
        );
        verify_duplicate_right_target_refused(
            &pair,
            &ir_fwd,
            &dup_customers,
            &non_demanding_orders,
        )
        .map_err(|d| d.first_difference)?;

        // Path 3: Unique right keys do not trigger oracle DuplicateRightTarget -> disagreement.
        let unique_customers = vec![
            make_customer_row("A", Some("us-east"), "ev:c:A"),
            make_customer_row("B", Some("eu-west"), "ev:c:B"),
        ];
        let unique_err = verify_duplicate_right_target_refused(
            &pair,
            &ir_fwd,
            &unique_customers,
            &demanding_orders,
        )
        .err()
        .ok_or_else(|| "unique right targets must record a disagreement".to_owned())?;
        assert!(
            unique_err
                .first_difference
                .contains("oracle did not refuse duplicate right target"),
            "unexpected disagreement: {}",
            unique_err.first_difference
        );
        Ok(())
    }

    #[test]
    fn synthetic_disagreement_controls_exercise_real_production_comparators() -> Result<(), String>
    {
        let outcomes = run_synthetic_disagreement_shrink_controls(0x2026_0519, 64)?;
        assert_eq!(outcomes.len(), SyntheticJoinMutation::ALL.len());
        for outcome in &outcomes {
            assert!(outcome.caught, "{:?} must be caught", outcome.mutation);
            let ev = outcome
                .shrink_evidence
                .as_ref()
                .ok_or_else(|| format!("{:?} missing shrink evidence", outcome.mutation))?;
            assert!(ev.reproduced, "{:?} must reproduce", outcome.mutation);
            assert!(
                ev.minimized_left_len + ev.minimized_right_len
                    < ev.original_left_len + ev.original_right_len,
                "{:?} must shrink counterexample size",
                outcome.mutation
            );
            assert!(
                !ev.first_difference
                    .starts_with("oracle vs synthetic mutant mismatch"),
                "{:?} bypassed production comparators: {}",
                outcome.mutation,
                ev.first_difference
            );
            match outcome.mutation {
                SyntheticJoinMutation::DropMatchingRow => {
                    assert!(
                        ev.first_difference.contains("row count mismatch")
                            && ev.first_difference.contains("receipt row count mismatch"),
                        "DropMatchingRow must exercise compare_forward_result_with_oracle and compare_join_receipt_with_oracle, got: {}",
                        ev.first_difference
                    );
                }
                SyntheticJoinMutation::SwapMatchState => {
                    assert!(
                        ev.first_difference.contains("match_state mismatch")
                            && ev.first_difference.contains("absence states mismatch"),
                        "SwapMatchState must exercise compare_forward_result_with_oracle and compare_anti_outcome_with_oracle, got: {}",
                        ev.first_difference
                    );
                }
                SyntheticJoinMutation::AllowDuplicateRightKey => {
                    assert!(
                        ev.first_difference
                            .contains("oracle expected refusal DuplicateRightTarget")
                            && ev.first_difference.contains("receipt"),
                        "AllowDuplicateRightKey must exercise compare_forward_result_with_oracle and compare_join_receipt_with_oracle, got: {}",
                        ev.first_difference
                    );
                }
                SyntheticJoinMutation::LeakRightEvidenceOnAnti => {
                    assert!(
                        ev.first_difference.contains("evidence_refs mismatch")
                            && ev.first_difference.contains("leaked right_evidence_refs"),
                        "LeakRightEvidenceOnAnti must exercise compare_anti_outcome_with_oracle and compare_join_receipt_with_oracle, got: {}",
                        ev.first_difference
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn allow_duplicate_right_key_control_returns_none_without_duplicate_right_target()
    -> Result<(), String> {
        let pair = load_rfc11_catalog_pair()?;
        let dup_baseline = build_duplicate_key_synthetic_baseline(&pair)?;
        let ir = build_purchase_join_ir(&pair, JoinKind::Inner, JoinDirection::Forward, false);
        let unique_customers = vec![make_customer_row("A", Some("us-east"), "ev:c:A")];
        let orders = vec![make_order_row("1", Some("A"), 100, "ev:o:1")];
        let expected = evaluate_nested_loop_join(
            &ir,
            &orders,
            &unique_customers,
            &["id".to_owned()],
            &["id".to_owned()],
            &["id".to_owned(), "region".to_owned()],
        );
        assert!(
            check_allow_duplicate_right_key_mutant(&expected, &dup_baseline).is_none(),
            "unique right target must not trigger AllowDuplicateRightKey disagreement"
        );
        Ok(())
    }
}
