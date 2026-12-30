//! Deliberately incomplete accepted-plan negative controls and promotion gate (`F10`: `EF06`, `EF09`).
//!
//! Per `flyingrobots/ken#92`:
//! - Inserts deliberately incomplete accepted plans as negative controls to prove the
//!   independent oracle, runtime trace containment checker, and ddmin minimizer catch them.
//! - **Risk invariant:** If ANY negative control passes uncaught, promotion MUST halt even if
//!   100% of generated cases pass.

use std::collections::BTreeSet;

use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{CompletenessKind, ObservationKind, PlanStrategy};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::sufficient_stats::{
    SufficientStatsRewritePolicy, analyze_sufficient_stats_rewrite,
};
use ken_compiler::trust::UtcTimestamp;
use ken_compiler::{
    CheckedAdmissionOutcome, CheckedAdmissionRequest, Layer, RelationRef,
    admit_checked_query_with_rewrite, parse_sql_to_ir,
};
use ken_exec::{
    CheckedDispatchContracts, CheckedSufficientStatsDispatchRequest, ExecContext,
    ExecutionMetadata, InMemoryCutProvider, Row, SufficientStatsExecBudget,
    execute_checked_sufficient_stats, execute_query,
};
use ken_numeric::NumericProfile;
use serde::{Deserialize, Serialize};

use crate::footprint_conformance::corpus::{
    ADMISSION_POLICY_DIGEST, CUT_BASE, F10FailureRecord, F10WorldEnv, NAMESPACE, PROVIDER_KIND,
    RESOLVER_VERSION, SmallWorldSegment, cohort_domain, collect_query_base_fields, daily_row,
    derive_canonical_footprint_for_control, ken_day_domain, make_cohort, minimize_f10_failure,
    rank_row, trial_row,
};
use crate::footprint_conformance::oracle::{
    CompletionDeterminacyVerdict, OracleEvalOutcome, OracleRow, OracleValue,
    check_completion_determinacy, compare_exec_rows_with_oracle, evaluate_oracle_query,
};
use crate::footprint_conformance::trace::{
    FieldRestrictedCutProvider, TracingCutProvider, TracingSufficientStatsProvider,
    check_cohort_trace_contained_in_footprint, check_row_trace_contained_in_footprint,
    independent_exec_row_matches_domain,
};

/// Result of running one deliberately defective accepted-plan negative control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct F10NegativeControlOutcome {
    /// Stable negative-control identifier.
    pub control_id: String,
    /// Human-readable description of the injected defect.
    pub injected_defect: String,
    /// `true` iff the F10 oracle / trace checker caught the injected defect.
    pub caught: bool,
    /// Minimized failure record retained when caught (`None` only if control escaped!).
    pub minimized_evidence: Option<F10FailureRecord>,
}

/// Runs all five mandatory negative controls and shrinks every caught failure via ddmin.
///
/// # Errors
///
/// Returns an error only if test-harness setup itself fails.
pub fn run_f10_negative_controls(seed: u64) -> Result<Vec<F10NegativeControlOutcome>, String> {
    let env = F10WorldEnv::new()?;
    Ok(vec![
        control_missing_middle_day(&env, seed)?,
        control_missing_unprojected_filter_field(&env, seed)?,
        control_preview_missing_competitor(&env, seed)?,
        control_ambiguous_lineage_tie(&env, seed)?,
        control_missing_sufficient_stats_cohort(&env, seed)?,
    ])
}

/// Negative control 1: deliberately accepts a 3-day query using a footprint that omits the middle day.
fn control_missing_middle_day(
    env: &F10WorldEnv,
    seed: u64,
) -> Result<F10NegativeControlOutcome, String> {
    let ir = parse_sql_to_ir(
        "SELECT repo, SUM(views) AS views FROM daily_metrics \
         WHERE repo = 'flyingrobots/ken' AND day >= '2026-01-01' AND day < '2026-01-04' \
         GROUP BY repo",
    )
    .map_err(|e| e.to_string())?;
    let obs = vec![ObservationKind::Values];

    // Full history has 5 rows (2 extra unrelated rows + 3 days) so ddmin visibly shrinks!
    let full_history = vec![
        daily_row("2026-01-01", "flyingrobots/echo", 10, Some(1), "ev-noise-1"),
        daily_row("2026-01-01", "flyingrobots/ken", 240, Some(10), "ev-d1"),
        daily_row("2026-01-02", "flyingrobots/ken", 90, Some(5), "ev-d2"),
        daily_row("2026-01-03", "flyingrobots/ken", 70, Some(2), "ev-d3"),
        daily_row(
            "2026-01-04",
            "flyingrobots/wesley",
            50,
            Some(2),
            "ev-noise-2",
        ),
    ];

    // Deliberately incomplete accepted footprint: covers day 1 AND day 3 separately, omitting ONLY middle day 2!
    let mut bad_fp = derive_canonical_footprint_for_control(env, &ir, &obs)?;
    let d1_domain = ken_day_domain("flyingrobots/ken", "2026-01-01", "2026-01-02");
    let d3_domain = ken_day_domain("flyingrobots/ken", "2026-01-03", "2026-01-04");
    let mut day3_req_id = None;
    if let Some(first_req) = bad_fp.requirements.first_mut() {
        let mut day3_req = first_req.clone();
        first_req.domain = d1_domain;
        day3_req.id = format!("{}-day3", first_req.id);
        day3_req.domain = d3_domain;
        day3_req_id = Some(day3_req.id.clone());
        bad_fp.requirements.push(day3_req);
    }
    if let (Some(alt), Some(req_id)) = (bad_fp.alternatives.first_mut(), day3_req_id) {
        alt.requirement_ids.push(req_id);
    }
    let alt_id = bad_fp
        .alternatives
        .first()
        .map(|a| a.alternative_id.clone())
        .unwrap_or_default();

    let minimized = minimize_f10_failure(
        seed,
        "neg_ctrl_missing_middle_day",
        &full_history,
        &obs,
        64,
        |candidate| {
            // Check whether any row matching the query escapes the deliberately incomplete footprint.
            let exec_rows: Vec<Row> = candidate
                .iter()
                .filter_map(|r| r.to_exec_row().ok())
                .collect();
            let matching_rows: Vec<Row> = exec_rows
                .iter()
                .filter(|r| {
                    let dom = ken_day_domain("flyingrobots/ken", "2026-01-01", "2026-01-04");
                    independent_exec_row_matches_domain(r, &dom)
                })
                .cloned()
                .collect();
            let rel = RelationRef {
                layer: Layer::Silver,
                name: "daily_metrics".to_owned(),
                schema_digest: None,
            };
            let report = check_row_trace_contained_in_footprint(
                &bad_fp,
                &alt_id,
                &[(rel, exec_rows)],
                &BTreeSet::from(["day".to_owned(), "repo".to_owned(), "views".to_owned()]),
                &matching_rows,
            );
            if report.contained {
                None
            } else {
                report.first_differing_dependency
            }
        },
    );

    let caught = minimized.as_ref().is_some_and(|ev| {
        ev.reproduced
            && ev.first_differing_dependency.contains("2026-01-02")
            && ev.minimized_history.iter().any(|r| {
                r.fields.get("day")
                    == Some(&OracleValue::String {
                        value: "2026-01-02".to_owned(),
                    })
            })
    });

    Ok(F10NegativeControlOutcome {
        control_id: "neg_ctrl_missing_middle_day".to_owned(),
        injected_defect:
            "deliberately incomplete accepted plan omits middle day 2026-01-02 from footprint"
                .to_owned(),
        caught,
        minimized_evidence: if caught { minimized } else { None },
    })
}

/// Negative control 2: deliberately drops unprojected `WHERE` predicate column `clones` from footprint.
fn control_missing_unprojected_filter_field(
    env: &F10WorldEnv,
    seed: u64,
) -> Result<F10NegativeControlOutcome, String> {
    let ir = parse_sql_to_ir(
        "SELECT day, repo, views FROM daily_metrics WHERE clones >= 5 ORDER BY views DESC",
    )
    .map_err(|e| e.to_string())?;
    let obs = vec![ObservationKind::Values, ObservationKind::RowOrder];

    let full_history = vec![
        daily_row("2026-01-01", "flyingrobots/ken", 240, Some(10), "ev-d1"),
        daily_row("2026-01-02", "flyingrobots/ken", 90, Some(1), "ev-d2"),
        daily_row("2026-01-03", "flyingrobots/echo", 120, Some(8), "ev-d3"),
    ];

    // Deliberately drop `clones` from footprint requirements!
    let mut bad_fp = derive_canonical_footprint_for_control(env, &ir, &obs)?;
    for req in &mut bad_fp.requirements {
        req.fields.retain(|f| f.field_id != "clones");
    }
    let allowed: BTreeSet<String> = bad_fp
        .requirements
        .iter()
        .flat_map(|r| r.fields.iter().map(|f| f.field_id.clone()))
        .collect();
    let plan = ken_compiler::AdmittedPlan {
        query_ir_digest: "ir-neg-field".to_owned(),
        cut_digest: CUT_BASE.to_owned(),
        catalog_digest: "cat-neg".to_owned(),
        obligations: Vec::new(),
    };
    let ctx = ExecContext::with_scopes(["daily_metrics"]);

    let minimized = minimize_f10_failure(
        seed,
        "neg_ctrl_missing_unprojected_filter_field",
        &full_history,
        &obs,
        64,
        |candidate| {
            let exec_rows: Vec<Row> = candidate
                .iter()
                .filter_map(|r| r.to_exec_row().ok())
                .collect();
            let mut mem = InMemoryCutProvider::new();
            mem.insert(CUT_BASE, "daily_metrics", exec_rows);
            let restricted = FieldRestrictedCutProvider::new(&mem, allowed.clone());
            let tracer = TracingCutProvider::new(restricted);
            match execute_query(&plan, &ir, &tracer, &ctx) {
                Err(err) => Some(format!("unprojected filter field escaped footprint: {err}")),
                Ok(_) => None,
            }
        },
    );

    Ok(F10NegativeControlOutcome {
        control_id: "neg_ctrl_missing_unprojected_filter_field".to_owned(),
        injected_defect:
            "deliberately incomplete accepted footprint drops unprojected WHERE field `clones`"
                .to_owned(),
        caught: minimized.is_some(),
        minimized_evidence: minimized,
    })
}

/// Negative control 3: deliberately accepts a 1-row preview for `ORDER BY views DESC LIMIT 1`.
fn control_preview_missing_competitor(
    _env: &F10WorldEnv,
    seed: u64,
) -> Result<F10NegativeControlOutcome, String> {
    let ir = parse_sql_to_ir("SELECT repo, views FROM repo_rank ORDER BY views DESC LIMIT 1")
        .map_err(|e| e.to_string())?;
    let obs = vec![
        ObservationKind::Values,
        ObservationKind::RowOrder,
        ObservationKind::Lineage,
    ];

    let preview = vec![
        rank_row("alpha", 15, "core", "ev-alpha"),
        rank_row("noise", 1, "core", "ev-noise"),
    ];

    let minimized = minimize_f10_failure(
        seed,
        "neg_ctrl_preview_missing_competitor",
        &preview,
        &obs,
        64,
        |candidate| {
            let mut with_competitor = candidate.to_vec();
            with_competitor.push(rank_row("gamma", 25, "core", "ev-gamma"));
            let completions = vec![
                ("preview_only", candidate.to_vec()),
                ("with_hidden_competitor", with_competitor),
            ];
            match check_completion_determinacy(&ir, &obs, &completions) {
                Ok(CompletionDeterminacyVerdict::Incomplete {
                    diverging_completion,
                    first_difference,
                }) => Some(format!(
                    "preview missing competitor diverged under {diverging_completion}: {first_difference}"
                )),
                _ => None,
            }
        },
    );

    Ok(F10NegativeControlOutcome {
        control_id: "neg_ctrl_preview_missing_competitor".to_owned(),
        injected_defect: "deliberately accepted 1-row preview omits a higher-ranked competitor"
            .to_owned(),
        caught: minimized.is_some(),
        minimized_evidence: minimized,
    })
}

/// Negative control 4: deliberately accepts a non-total-order query with a lineage tie.
fn control_ambiguous_lineage_tie(
    _env: &F10WorldEnv,
    seed: u64,
) -> Result<F10NegativeControlOutcome, String> {
    let ir = parse_sql_to_ir("SELECT views FROM repo_rank ORDER BY views DESC LIMIT 1")
        .map_err(|e| e.to_string())?;
    let obs = vec![
        ObservationKind::Values,
        ObservationKind::RowOrder,
        ObservationKind::Lineage,
    ];

    let history = vec![
        rank_row("filler-low", 5, "core", "ev-low"),
        rank_row("alpha", 100, "core", "ev-alpha"),
        rank_row("beta", 100, "core", "ev-beta"),
        rank_row("filler-mid", 50, "core", "ev-mid"),
    ];

    let minimized = minimize_f10_failure(
        seed,
        "neg_ctrl_ambiguous_lineage_tie",
        &history,
        &obs,
        64,
        |candidate| match evaluate_oracle_query(&ir, candidate, &obs) {
            Ok(OracleEvalOutcome::AmbiguousLineageTie {
                tied_fields,
                left_evidence,
                right_evidence,
            }) => Some(format!(
                "ambiguous lineage tie on {{{tied_fields}}} between {left_evidence:?} and {right_evidence:?}"
            )),
            _ => None,
        },
    );

    Ok(F10NegativeControlOutcome {
        control_id: "neg_ctrl_ambiguous_lineage_tie".to_owned(),
        injected_defect: "deliberately accepted non-total-order top-1 hides lineage tie between ev-alpha and ev-beta".to_owned(),
        caught: minimized.is_some(),
        minimized_evidence: minimized,
    })
}

struct MissingCohortControlContext<'a> {
    env: &'a F10WorldEnv,
    ir: &'a ken_compiler::QueryIr,
    c1_only_ir: &'a ken_compiler::QueryIr,
    obs: &'a [ObservationKind],
    subject: &'a ken_compiler::evidence::EvidenceSubject,
    auth: &'a ken_compiler::CheckedAuthorization,
    eval_time: UtcTimestamp,
    contracts: &'a CheckedDispatchContracts<'a>,
    ctx: &'a ExecContext,
    bad_fp: &'a ken_compiler::evidence::EvidenceFootprint,
    bad_alt_id: &'a str,
    required_fields: &'a BTreeSet<String>,
}

/// Negative control 5: deliberately accepts a sufficient-statistics plan missing cohort `c2`.
///
/// Exercises both `execute_checked_sufficient_stats` (via `TracingSufficientStatsProvider`)
/// and `check_cohort_trace_contained_in_footprint` against a deliberately cohort-omitting
/// footprint (`cohort = 'c1'` only) so both the oracle and the cohort-trace containment gate
/// are verified to catch missing cohort `c2`.
fn control_missing_sufficient_stats_cohort(
    env: &F10WorldEnv,
    seed: u64,
) -> Result<F10NegativeControlOutcome, String> {
    let ir = parse_sql_to_ir(
        "SELECT AVG(success) AS avg_success, SUM(success) AS total_success \
         FROM ab_trials WHERE cohort IN ('c1', 'c2')",
    )
    .map_err(|e| e.to_string())?;
    let c1_only_ir = parse_sql_to_ir(
        "SELECT AVG(success) AS avg_success, SUM(success) AS total_success \
         FROM ab_trials WHERE cohort = 'c1'",
    )
    .map_err(|e| e.to_string())?;
    let obs = vec![ObservationKind::Values];

    let full_rows = vec![
        trial_row("c1", "t1", "g1", Some(1), "ev-t1"),
        trial_row("c1", "t2", "g1", Some(0), "ev-t2"),
        trial_row("c2", "t3", "g1", Some(1), "ev-t3"),
        trial_row("c2", "t4", "g1", Some(1), "ev-t4"),
    ];

    let subject = env.subject(CUT_BASE, NumericProfile::ExactV1)?;
    let mut bad_fp_req =
        ken_compiler::footprint::FootprintRequest::query(&subject, &env.catalog, obs.clone());
    bad_fp_req.field_types.clone_from(&env.field_types);
    let bad_rewrite = analyze_sufficient_stats_rewrite(
        &c1_only_ir,
        &bad_fp_req,
        &DomainBudget::DEFAULT,
        SufficientStatsRewritePolicy::Enabled,
    )
    .map_err(|e| e.to_string())?;
    let bad_fp = bad_rewrite.footprint;
    let bad_alt_id = bad_fp
        .alternatives
        .iter()
        .find(|a| a.strategy == PlanStrategy::SufficientStatistics)
        .map(|a| a.alternative_id.clone())
        .ok_or_else(|| "c1-only footprint missing SufficientStatistics alternative".to_owned())?;
    let required_fields = collect_query_base_fields(&ir.root);

    let auth = F10WorldEnv::authorization("ab_trials");
    let eval_time = UtcTimestamp::parse("2026-06-15T12:00:00Z").map_err(|e| e.to_string())?;
    let dispatch_time = UtcTimestamp::parse("2026-06-15T12:05:00Z").map_err(|e| e.to_string())?;
    let contracts = CheckedDispatchContracts {
        provider_kind: PROVIDER_KIND,
        namespace: NAMESPACE,
        active_cut_digest: CUT_BASE,
        resolver_version: RESOLVER_VERSION,
        catalog_pair: &env.pair,
        trust_snapshot_digest: &env.trust_digest,
        admission_policy_digest: ADMISSION_POLICY_DIGEST,
        authorization: &auth,
        dispatch_time,
    };
    let ctx = ExecContext::with_scopes(["ab_trials"]);
    let control_ctx = MissingCohortControlContext {
        env,
        ir: &ir,
        c1_only_ir: &c1_only_ir,
        obs: &obs,
        subject: &subject,
        auth: &auth,
        eval_time,
        contracts: &contracts,
        ctx: &ctx,
        bad_fp: &bad_fp,
        bad_alt_id: &bad_alt_id,
        required_fields: &required_fields,
    };

    let minimized = minimize_f10_failure(
        seed,
        "neg_ctrl_missing_cohort_c2",
        &full_rows,
        &obs,
        64,
        |candidate| evaluate_missing_cohort_candidate(&control_ctx, candidate),
    );

    Ok(F10NegativeControlOutcome {
        control_id: "neg_ctrl_missing_cohort_c2".to_owned(),
        injected_defect: "deliberately accepted sufficient-statistics plan omits cohort c2"
            .to_owned(),
        caught: minimized.is_some(),
        minimized_evidence: minimized,
    })
}

fn evaluate_missing_cohort_candidate(
    c: &MissingCohortControlContext<'_>,
    candidate: &[OracleRow],
) -> Option<String> {
    let c1_seg = build_cohort_segment_from_rows(candidate, "seg-cohort-1", "c1", "ev-c1").ok()?;
    let c2_seg = build_cohort_segment_from_rows(candidate, "seg-cohort-2", "c2", "ev-c2").ok()?;

    // 1. Run the deliberately cohort-omitting sufficient-stats plan (`c1` only) through
    //    real checked sufficient-statistics execution and compare against full oracle.
    let (partial_rows, _) = run_checked_sufficient_stats_for_control(
        c,
        c.c1_only_ir,
        candidate,
        std::slice::from_ref(&c1_seg),
        "neg-ctrl-c1-only",
    )
    .ok()?;
    let Ok(OracleEvalOutcome::Deterministic(oracle_full)) =
        evaluate_oracle_query(c.ir, candidate, c.obs)
    else {
        return None;
    };
    let oracle_diff = compare_exec_rows_with_oracle(&partial_rows, &oracle_full, c.obs).err()?;

    // 2. Run the full sufficient-stats plan (`c1` + `c2`) through TracingSufficientStatsProvider
    //    and verify check_cohort_trace_contained_in_footprint catches missing cohort `c2`
    //    against the deliberately cohort-omitting footprint `bad_fp`.
    let (_, fetched_cohorts) = run_checked_sufficient_stats_for_control(
        c,
        c.ir,
        candidate,
        &[c1_seg, c2_seg],
        "neg-ctrl-full-trace",
    )
    .ok()?;
    let trace_report = check_cohort_trace_contained_in_footprint(
        c.bad_fp,
        c.bad_alt_id,
        &fetched_cohorts,
        c.required_fields,
    );
    if trace_report.contained {
        return None;
    }
    let trace_diff = trace_report
        .first_differing_dependency
        .unwrap_or_else(|| "cohort trace escaped footprint".to_owned());
    Some(format!("{trace_diff}; oracle divergence: {oracle_diff}"))
}

fn build_cohort_segment_from_rows(
    rows: &[OracleRow],
    segment_id: &str,
    cohort_val: &str,
    ev: &str,
) -> Result<SmallWorldSegment, String> {
    let mut row_count: usize = 0;
    let mut non_null_count: usize = 0;
    let mut sum: i128 = 0;
    for row in rows {
        let is_cohort = row.fields.get("cohort")
            == Some(&OracleValue::String {
                value: cohort_val.to_owned(),
            });
        if !is_cohort {
            continue;
        }
        row_count = row_count.saturating_add(1);
        if let Some(OracleValue::Int { value }) = row.fields.get("success") {
            non_null_count = non_null_count.saturating_add(1);
            sum = sum.checked_add(*value).ok_or("cohort sum overflow")?;
        }
    }
    let partial_sum = (non_null_count > 0).then(|| sum.to_string());
    let cohort = make_cohort(
        segment_id,
        cohort_val,
        partial_sum.as_deref(),
        &non_null_count.to_string(),
        &row_count.to_string(),
        ev,
    )?;
    Ok(SmallWorldSegment {
        segment_id: segment_id.to_owned(),
        relation: "ab_trials".to_owned(),
        layer: Layer::Silver,
        kind: CompletenessKind::SufficientStatistics,
        domain: cohort_domain(cohort_val),
        temporal_axis: None,
        cohort: Some(cohort),
    })
}

fn run_checked_sufficient_stats_for_control(
    c: &MissingCohortControlContext<'_>,
    ir: &ken_compiler::QueryIr,
    candidate: &[OracleRow],
    segments: &[SmallWorldSegment],
    invocation_tag: &str,
) -> Result<
    (
        Vec<Row>,
        Vec<crate::footprint_conformance::trace::TracedCohortRecord>,
    ),
    String,
> {
    let (manifest, claim_inputs, row_store, cohort_store) = c
        .env
        .build_manifest_and_stores(c.subject, candidate, segments)?;
    let empty_disjoint = BTreeSet::new();
    let req = CheckedAdmissionRequest {
        ir,
        operation: ken_compiler::evidence::OperationKind::Query,
        requested_observations: c.obs,
        subject: c.subject,
        catalog: &c.env.catalog,
        catalog_pair: &c.env.pair,
        field_types: &c.env.field_types,
        manifest: &manifest,
        claim_inputs: &claim_inputs,
        trust_snapshot: &c.env.trust_snapshot,
        authorization: c.auth,
        evaluation_time: c.eval_time,
        live_revocation_verified: false,
        disjointness_evidence: &[],
        required_disjointness_fields: &empty_disjoint,
        footprint_limits: FootprintLimits::DEFAULT,
        domain_budget: DomainBudget::DEFAULT,
        solver_config: &c.env.solver_config,
    };
    let CheckedAdmissionOutcome::Admitted(checked) = admit_checked_query_with_rewrite(
        &req,
        SufficientStatsRewritePolicy::Enabled,
        &c.env.verifier,
        &row_store,
    ) else {
        return Err(format!("expected admission for {invocation_tag}"));
    };
    if checked.selected_strategy() != PlanStrategy::SufficientStatistics {
        return Err(format!(
            "expected SufficientStatistics strategy for {invocation_tag}"
        ));
    }
    let spy = TracingSufficientStatsProvider::new(&cohort_store);
    let res = execute_checked_sufficient_stats(
        &CheckedSufficientStatsDispatchRequest {
            checked: &checked,
            ir,
            contracts: c.contracts,
            exec_ctx: c.ctx,
            budget: SufficientStatsExecBudget::default(),
            metadata: ExecutionMetadata {
                invocation_id: format!("inv-{invocation_tag}"),
                physical_plan_id: "phys-f10-neg-ctrl".to_owned(),
                elapsed_ms: 1,
                cache_hit: false,
            },
        },
        &spy,
    )
    .map_err(|e| e.to_string())?;
    Ok((res.rows, spy.fetched_cohorts()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_middle_day_control_retains_day_2_counterexample_with_day_1_and_3_covered()
    -> Result<(), String> {
        // Oracle: CR-21 — missing-middle-day negative control must cover both day 1 and day 3
        // so only the interior gap day 2026-01-02 escapes and is retained by minimization.
        let env = F10WorldEnv::new()?;
        let outcome = control_missing_middle_day(&env, 20_260_101)?;
        assert!(outcome.caught, "missing middle-day control must be caught");
        let ev = outcome
            .minimized_evidence
            .ok_or("caught control must retain minimized evidence")?;
        assert!(ev.reproduced);
        assert!(
            ev.first_differing_dependency.contains("2026-01-02"),
            "first differing dependency must name interior gap 2026-01-02, got: {}",
            ev.first_differing_dependency
        );
        assert_eq!(ev.minimized_history_len, 1);
        assert_eq!(
            ev.minimized_history[0].fields.get("day"),
            Some(&OracleValue::String {
                value: "2026-01-02".to_owned()
            })
        );
        Ok(())
    }
}
