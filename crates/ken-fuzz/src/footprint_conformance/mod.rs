//! End-to-end RFC 10 footprint conformance suite (`F10`: `EF06`, `EF09`).
//!
//! Cross-checks every admitted footprint in a deterministic bounded corpus
//! (hand-enumerated golden histories, Bronze retraction runner-up promotion,
//! F08 operation matrix, F09 sufficient-statistics alternate plans, and seeded
//! small-world cases) against a completely independent reference oracle and
//! test-only runtime dependency tracing.
//!
//! **Promotion gate (`flyingrobots/ken#92`):**
//! - Any false admission, observation mismatch, or runtime dependency escape
//!   withholds promotion (`promote_allowed == false`) without changing G6.
//! - If ANY negative control escapes uncaught, promotion halts even when 100%
//!   of generated cases pass.

pub mod corpus;
pub mod negative_controls;
pub mod oracle;
pub mod trace;

use std::collections::BTreeSet;

use ken_compiler::evidence::PlanStrategy;
use serde::{Deserialize, Serialize};

pub use corpus::{
    CaseRunOutcome, ExpectedAdmission, F10FailureRecord, SmallWorldCase, SmallWorldSegment,
    generate_seeded_small_world_cases, hand_enumerated_cases, minimize_f10_failure,
    run_small_world_case, verify_f08_operation_conformance,
    verify_runner_up_becomes_first_after_retraction,
};
pub use negative_controls::{F10NegativeControlOutcome, run_f10_negative_controls};
pub use oracle::{
    CompletionDeterminacyVerdict, OracleAssertion, OracleAssertionKind, OracleEvalOutcome,
    OracleFactResolution, OracleObservationProjection, OracleResolvedHistory, OracleRow,
    OracleValue, check_completion_determinacy, compare_exec_rows_with_oracle,
    diff_observation_projections, evaluate_oracle_query, independent_oracle_row_matches_domain,
    project_oracle_observations, resolve_oracle_history,
};
pub use trace::{
    DependencyContainmentReport, FieldRestrictedCutProvider, LogicalDependency,
    LogicalDependencyKind, RuntimeTraceLog, TraceEvent, TracedCohortRecord, TracingCutProvider,
    TracingSufficientStatsProvider, check_cohort_trace_contained_in_footprint,
    check_row_trace_contained_in_footprint, independent_exec_row_matches_domain,
    summarize_exec_row,
};

/// Conformance suite version identifier recorded in every seed manifest.
pub const F10_SUITE_VERSION: &str = "ken-fuzz-f10/v1";

/// Bounded deterministic configuration for [`run_f10_conformance_suite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct F10ConformanceConfig {
    /// Deterministic base PRNG seed.
    pub base_seed: u64,
    /// Number of generated small-world cases to run beyond hand-enumerated cases.
    pub generated_cases: usize,
}

impl Default for F10ConformanceConfig {
    fn default() -> Self {
        Self {
            base_seed: 20_260_101,
            generated_cases: 64,
        }
    }
}

/// Deterministic seed manifest attached to conformance evidence (`#92` `DoD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct F10SeedManifest {
    /// Suite tool version.
    pub suite_version: String,
    /// Base 64-bit seed rendered as a decimal string.
    pub base_seed: String,
    /// Exact ordered list of per-case seeds executed in the generated corpus.
    pub generated_seeds: Vec<String>,
}

/// Detailed case counts emitted by [`run_f10_conformance_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct F10CaseCounts {
    /// Hand-enumerated golden & boundary small-world cases executed.
    pub hand_enumerated: usize,
    /// Seeded generated small-world cases executed.
    pub generated: usize,
    /// F08 operation-matrix conformance checks executed.
    pub operation_cases: usize,
    /// Retraction runner-up promotion checks executed.
    pub retraction_cases: usize,
    /// Total cases admitted across all query cases.
    pub admitted_cases: usize,
    /// Total cases refused across all query cases.
    pub refused_cases: usize,
    /// Total admitted cases dispatched through F09 sufficient statistics.
    pub sufficient_stats_admitted: usize,
    /// Total runtime dependencies verified against admitted footprints.
    pub dependencies_checked: usize,
}

/// Coverage summary recording exercised operators, strategies, and negative controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct F10CoverageSummary {
    /// Sorted execution strategies exercised during admitted runs.
    pub strategies_exercised: Vec<String>,
    /// Total negative controls run.
    pub negative_controls_total: usize,
    /// Total negative controls successfully caught.
    pub negative_controls_caught: usize,
    /// False admissions recorded (must be `0` to promote).
    pub false_admissions: usize,
}

/// Complete serializable report returned by [`run_f10_conformance_suite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct F10ConformanceReport {
    /// Deterministic seed manifest.
    pub seed_manifest: F10SeedManifest,
    /// Detailed case counts.
    pub case_counts: F10CaseCounts,
    /// Coverage summary across strategies and controls.
    pub coverage_summary: F10CoverageSummary,
    /// Results of all deliberately incomplete negative controls.
    pub negative_controls: Vec<F10NegativeControlOutcome>,
    /// Minimized failure records (empty when every check passes).
    pub failures: Vec<F10FailureRecord>,
    /// `true` iff zero failures occurred AND every negative control was caught.
    pub promote_allowed: bool,
}

/// Evaluates the `#92` promotion gate over `failures` and `negative_controls`.
///
/// Halts promotion (`false`) if ANY failure exists OR ANY negative control escaped uncaught
/// (or if `negative_controls` is empty).
#[must_use]
pub fn evaluate_promotion_gate(
    failures: &[F10FailureRecord],
    negative_controls: &[F10NegativeControlOutcome],
) -> bool {
    failures.is_empty()
        && !negative_controls.is_empty()
        && negative_controls.iter().all(|c| c.caught)
}

/// Runs the complete `F10` (`EF06` + `EF09`) footprint conformance suite under `config`.
///
/// # Errors
///
/// Returns an error only on internal harness setup failure (test failures are captured
/// deterministically inside [`F10ConformanceReport::failures`] with `promote_allowed = false`).
pub fn run_f10_conformance_suite(
    config: F10ConformanceConfig,
) -> Result<F10ConformanceReport, String> {
    let hand_cases = hand_enumerated_cases()?;
    let generated_cases =
        generate_seeded_small_world_cases(config.base_seed, config.generated_cases);
    let generated_seeds: Vec<String> = generated_cases.iter().map(|c| c.seed.to_string()).collect();

    let mut counts = F10CaseCounts {
        hand_enumerated: hand_cases.len(),
        generated: generated_cases.len(),
        ..F10CaseCounts::default()
    };
    let mut strategies = BTreeSet::new();
    let mut failures = Vec::new();
    let mut false_admissions = 0usize;

    let env = corpus::F10WorldEnv::new()?;
    for case in hand_cases.iter().chain(generated_cases.iter()) {
        let outcome = corpus::run_small_world_case_with_env(&env, case)?;
        record_case_outcome(
            &outcome,
            &mut counts,
            &mut strategies,
            &mut failures,
            &mut false_admissions,
        );
    }

    run_retraction_and_operation_checks(
        config.base_seed,
        &mut counts,
        &mut strategies,
        &mut failures,
    );

    let negative_controls = run_f10_negative_controls(config.base_seed)?;
    let caught_count = negative_controls.iter().filter(|c| c.caught).count();
    let promote_allowed = evaluate_promotion_gate(&failures, &negative_controls);

    Ok(F10ConformanceReport {
        seed_manifest: F10SeedManifest {
            suite_version: F10_SUITE_VERSION.to_owned(),
            base_seed: config.base_seed.to_string(),
            generated_seeds,
        },
        case_counts: counts,
        coverage_summary: F10CoverageSummary {
            strategies_exercised: strategies.into_iter().collect(),
            negative_controls_total: negative_controls.len(),
            negative_controls_caught: caught_count,
            false_admissions,
        },
        negative_controls,
        failures,
        promote_allowed,
    })
}

fn record_case_outcome(
    outcome: &CaseRunOutcome,
    counts: &mut F10CaseCounts,
    strategies: &mut BTreeSet<String>,
    failures: &mut Vec<F10FailureRecord>,
    false_admissions: &mut usize,
) {
    if outcome.admitted {
        counts.admitted_cases = counts.admitted_cases.saturating_add(1);
    } else {
        counts.refused_cases = counts.refused_cases.saturating_add(1);
    }
    if let Some(strat) = outcome.selected_strategy {
        strategies.insert(format!("{strat:?}"));
        if strat == PlanStrategy::SufficientStatistics {
            counts.sufficient_stats_admitted = counts.sufficient_stats_admitted.saturating_add(1);
        }
    }
    counts.dependencies_checked = counts
        .dependencies_checked
        .saturating_add(outcome.dependencies_checked);
    if let Some(fail) = &outcome.failure {
        if fail.first_differing_dependency.contains("FALSE ADMISSION") {
            *false_admissions = false_admissions.saturating_add(1);
        }
        failures.push(fail.clone());
    }
}

fn run_retraction_and_operation_checks(
    base_seed: u64,
    counts: &mut F10CaseCounts,
    strategies: &mut BTreeSet<String>,
    failures: &mut Vec<F10FailureRecord>,
) {
    counts.retraction_cases = 1;
    match verify_runner_up_becomes_first_after_retraction() {
        Ok(outcome) => {
            counts.dependencies_checked = counts
                .dependencies_checked
                .saturating_add(outcome.dependencies_checked);
        }
        Err(reason) => {
            let reproduced = verify_runner_up_becomes_first_after_retraction()
                .err()
                .is_some_and(|replay_err| replay_err == reason);
            failures.push(F10FailureRecord {
                seed: base_seed,
                case_id: "golden_runner_up_after_retraction".to_owned(),
                original_history_len: 3,
                minimized_history_len: 3,
                minimized_history: Vec::new(),
                requested_observations: vec![
                    ken_compiler::evidence::ObservationKind::Values,
                    ken_compiler::evidence::ObservationKind::RowOrder,
                    ken_compiler::evidence::ObservationKind::Lineage,
                ],
                first_differing_dependency: reason,
                shrink_iterations: 1,
                reproduced,
            });
        }
    }

    match verify_f08_operation_conformance() {
        Ok(op_count) => {
            counts.operation_cases = op_count;
            strategies.insert("SourceReplay".to_owned());
        }
        Err(reason) => {
            let reproduced = verify_f08_operation_conformance()
                .err()
                .is_some_and(|replay_err| replay_err == reason);
            failures.push(F10FailureRecord {
                seed: base_seed,
                case_id: "golden_f08_operation_conformance".to_owned(),
                original_history_len: 2,
                minimized_history_len: 2,
                minimized_history: Vec::new(),
                requested_observations: vec![ken_compiler::evidence::ObservationKind::Values],
                first_differing_dependency: reason,
                shrink_iterations: 1,
                reproduced,
            });
        }
    }
}
