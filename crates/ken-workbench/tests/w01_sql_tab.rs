//! Integration tests for the workbench SQL tab (`G6b`: `W01`, `Q10`, `E22`–`E23`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_catalog::load_catalog_v2_json;
use ken_compiler::{
    AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, FieldMeta, Layer,
    Measure, MeasureLaw, QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType,
};
use ken_exec::{CutProvider, ExecContext, ExecError, Row, Value};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};
use ken_workbench::{
    DiagnosticSeverity, PreviewStatus, SqlTabError, SqlTabOutcome, SqlTabRequest, SqlTabSession,
    SuggestionKind, WorkbenchIdentities, autocomplete_catalog,
};

struct CountingProvider {
    scans: AtomicUsize,
    rows: Option<Vec<Row>>,
}

impl CountingProvider {
    fn with_rows(rows: Vec<Row>) -> Self {
        Self {
            scans: AtomicUsize::new(0),
            rows: Some(rows),
        }
    }

    fn unavailable() -> Self {
        Self {
            scans: AtomicUsize::new(0),
            rows: None,
        }
    }

    fn scan_count(&self) -> usize {
        self.scans.load(Ordering::SeqCst)
    }
}

impl CutProvider for CountingProvider {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        self.scans.fetch_add(1, Ordering::SeqCst);
        ctx.check_cancelled()?;
        if !ctx.authorized_scopes.contains(&relation.name) {
            return Err(ExecError::ScopeDenied {
                relation: relation.name.clone(),
            });
        }
        self.rows
            .clone()
            .ok_or_else(|| ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            })
    }
}

fn sample_relations_meta() -> BTreeMap<String, RelationMeta> {
    let mut fields = BTreeMap::new();
    fields.insert(
        "day".to_owned(),
        FieldMeta {
            field_id: "day".to_owned(),
            quantity_kind: "CalendarDay".to_owned(),
            unit: "day".to_owned(),
            currency: None,
            temporal_role: None,
            law: MeasureLaw::NonAdditive,
            additive_across: BTreeSet::new(),
        },
    );
    fields.insert(
        "views".to_owned(),
        FieldMeta {
            field_id: "views".to_owned(),
            quantity_kind: "PageViewCount".to_owned(),
            unit: "count".to_owned(),
            currency: None,
            temporal_role: None,
            law: MeasureLaw::Sum,
            additive_across: BTreeSet::from(["day".to_owned()]),
        },
    );
    fields.insert(
        "unique_visitors".to_owned(),
        FieldMeta {
            field_id: "unique_visitors".to_owned(),
            quantity_kind: "UniqueVisitorCount".to_owned(),
            unit: "count".to_owned(),
            currency: None,
            temporal_role: None,
            law: MeasureLaw::NonAdditive,
            additive_across: BTreeSet::new(),
        },
    );
    let mut map = BTreeMap::new();
    map.insert(
        "repo_daily_traffic".to_owned(),
        RelationMeta {
            name: "repo_daily_traffic".to_owned(),
            grain: vec!["day".to_owned()],
            fields,
        },
    );
    map
}

fn sample_session(lineage_scopes: &[&str], export_authorized: bool) -> SqlTabSession {
    SqlTabSession {
        identities: WorkbenchIdentities {
            cut_digest: "a".repeat(64),
            catalog_digest: "b".repeat(64),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            query_ir_digest: None,
        },
        relations_meta: sample_relations_meta(),
        lineage_authorized_scopes: lineage_scopes.iter().map(|s| (*s).to_owned()).collect(),
        export_authorized,
    }
}

fn scan_ir() -> QueryIr {
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Scan {
            relation: RelationRef {
                name: "repo_daily_traffic".to_owned(),
                layer: Layer::Silver,
                schema_digest: None,
            },
        },
    }
}

fn row_with(day: &str, views: i128, ev: &str) -> Row {
    let tracker = ExactTracker::new(ExactBudget::default());
    let mut fields = BTreeMap::new();
    fields.insert("day".to_owned(), Value::String(day.to_owned()));
    fields.insert(
        "views".to_owned(),
        Value::ExactInt(ExactBigInt::from_i128(views, &tracker).expect("exact int")),
    );
    Row::with_evidence(fields, vec![ev.to_owned()])
}

#[test]
fn w01_catalog_autocomplete_is_deterministic_and_case_insensitive() {
    let json = include_str!("../../../vectors/catalog_v2_valid.json");
    let catalog = load_catalog_v2_json(json).expect("valid catalog v2");

    let all = autocomplete_catalog(&catalog, "");
    assert_eq!(all.len(), 6); // 1 relation + 5 fields
    assert_eq!(all[0].label, "repo_daily_traffic");
    assert_eq!(all[0].kind, SuggestionKind::Relation);

    let uniq = autocomplete_catalog(&catalog, "UNIQ");
    assert_eq!(uniq.len(), 1);
    assert_eq!(uniq[0].label, "repo_daily_traffic.unique_visitors");
    assert_eq!(uniq[0].kind, SuggestionKind::Field);
    assert!(uniq[0].detail.contains("UniqueVisitorCount"));
}

#[test]
fn w01_compile_error_appears_before_any_provider_scan() {
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(scan_ir().root),
            keys: Vec::new(),
            measures: vec![Measure {
                alias: "bad_sum".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "unique_visitors".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        },
    };

    let session = sample_session(&["repo_daily_traffic"], true);
    let provider = CountingProvider::with_rows(vec![row_with("2026-12-01", 10, "ev:1")]);
    let ctx = ExecContext::with_scopes(["repo_daily_traffic"]);

    let outcome = session
        .execute_sql_tab(
            &SqlTabRequest {
                ir,
                preview_cap: 10,
                offset: None,
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &ctx,
        )
        .expect("returns structured diagnostics outcome");

    assert_eq!(provider.scan_count(), 0, "must never scan on compile error");
    match outcome {
        SqlTabOutcome::Diagnostics {
            diagnostics,
            identities,
        } => {
            assert_eq!(identities.cut_digest, "a".repeat(64));
            assert_ne!(diagnostics.len(), 0);
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.severity == DiagnosticSeverity::Error)
            );
        }
        other => panic!("expected Diagnostics, got {other:?}"),
    }
}

#[test]
fn w01_cancellation_stops_execution_cleanly() {
    let session = sample_session(&["repo_daily_traffic"], true);
    let provider = CountingProvider::with_rows(vec![row_with("2026-12-01", 10, "ev:1")]);
    let ctx = ExecContext::with_scopes(["repo_daily_traffic"]);
    ctx.cancel();

    let outcome = session
        .execute_sql_tab(
            &SqlTabRequest {
                ir: scan_ir(),
                preview_cap: 10,
                offset: None,
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &ctx,
        )
        .expect("returns Cancelled outcome");

    assert_eq!(provider.scan_count(), 0);
    assert!(matches!(outcome, SqlTabOutcome::Cancelled { .. }));
}

#[test]
fn e22_preview_cap_emits_explicit_incomplete_state() {
    let rows = vec![
        row_with("2026-12-01", 1, "ev:1"),
        row_with("2026-12-02", 2, "ev:2"),
        row_with("2026-12-03", 3, "ev:3"),
        row_with("2026-12-04", 4, "ev:4"),
        row_with("2026-12-05", 5, "ev:5"),
    ];
    let session = sample_session(&["repo_daily_traffic"], true);
    let provider = CountingProvider::with_rows(rows);
    let ctx = ExecContext::with_scopes(["repo_daily_traffic"]);

    let outcome = session
        .execute_sql_tab(
            &SqlTabRequest {
                ir: scan_ir(),
                preview_cap: 2,
                offset: None,
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &ctx,
        )
        .expect("execute ok");

    match outcome {
        SqlTabOutcome::Completed {
            identities,
            typed_ir_jcs,
            preview,
            is_complete_derivation,
        } => {
            assert!(!is_complete_derivation);
            assert!(identities.query_ir_digest.is_some());
            assert_ne!(typed_ir_jcs, "");
            assert_eq!(preview.rows.len(), 2);
            assert!(matches!(
                preview.status,
                PreviewStatus::Incomplete {
                    shown_rows: 2,
                    total_rows: 5,
                    cap: 2,
                    ..
                }
            ));
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    // Zero preview cap edge case
    let zero_outcome = session
        .execute_sql_tab(
            &SqlTabRequest {
                ir: scan_ir(),
                preview_cap: 0,
                offset: None,
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &ctx,
        )
        .expect("execute ok with cap 0");
    assert!(matches!(
        zero_outcome,
        SqlTabOutcome::Completed {
            is_complete_derivation: false,
            preview,
            ..
        } if preview.rows.is_empty()
            && matches!(preview.status, PreviewStatus::Incomplete { shown_rows: 0, total_rows: 5, cap: 0, .. })
    ));
}

#[test]
fn e23_unauthorized_scope_lineage_and_export_refuse() {
    let row = row_with("2026-12-01", 42, "private:ev:99");
    let provider = CountingProvider::with_rows(vec![row.clone()]);

    // Denied scan scope
    let session_no_lineage = sample_session(&[], false);
    let empty_ctx = ExecContext::with_scopes(std::iter::empty::<&str>());
    let denied = session_no_lineage
        .execute_sql_tab(
            &SqlTabRequest {
                ir: scan_ir(),
                preview_cap: 10,
                offset: None,
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &empty_ctx,
        )
        .expect("returns Denied outcome");
    assert!(matches!(denied, SqlTabOutcome::Denied { .. }));

    // Result visible, but lineage and export refused independently.
    let read_ctx = ExecContext::with_scopes(["repo_daily_traffic"]);
    let visible = session_no_lineage
        .execute_sql_tab(
            &SqlTabRequest {
                ir: scan_ir(),
                preview_cap: 10,
                offset: None,
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &read_ctx,
        )
        .expect("read allowed");
    assert!(matches!(
        visible,
        SqlTabOutcome::Completed {
            is_complete_derivation: true,
            ..
        }
    ));

    assert!(matches!(
        session_no_lineage.inspect_lineage(&row, "repo_daily_traffic", &read_ctx),
        Err(SqlTabError::UnauthorizedLineage { .. })
    ));
    assert!(matches!(
        session_no_lineage.authorize_export(&read_ctx),
        Err(SqlTabError::UnauthorizedExport { .. })
    ));

    // Authorized session can inspect lineage and export.
    let full_session = sample_session(&["repo_daily_traffic"], true);
    let refs = full_session
        .inspect_lineage(&row, "repo_daily_traffic", &read_ctx)
        .expect("lineage authorized");
    assert_eq!(refs, vec!["private:ev:99".to_owned()]);
    full_session
        .authorize_export(&read_ctx)
        .expect("export authorized");
}

#[test]
fn w01_unavailable_history_and_offset_rejection() {
    let session = sample_session(&["repo_daily_traffic"], true);
    let ctx = ExecContext::with_scopes(["repo_daily_traffic"]);
    let provider = CountingProvider::unavailable();

    let unavailable = session
        .execute_sql_tab(
            &SqlTabRequest {
                ir: scan_ir(),
                preview_cap: 10,
                offset: None,
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &ctx,
        )
        .expect("returns Unavailable outcome");
    assert!(matches!(unavailable, SqlTabOutcome::Unavailable { .. }));

    let err = session
        .execute_sql_tab(
            &SqlTabRequest {
                ir: scan_ir(),
                preview_cap: 10,
                offset: Some(1),
                budget: ExactBudget::default(),
                evidence: Vec::new(),
                required_disjointness_fields: BTreeSet::new(),
            },
            &provider,
            &ctx,
        )
        .expect_err("OFFSET must be rejected in v1");
    assert_eq!(err, SqlTabError::OffsetNotSupported);
}
