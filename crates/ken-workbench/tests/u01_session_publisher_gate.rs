//! End-to-end verification that existing `SqlTabSession` checks remain mandatory
//! and cannot substitute for an explicit publisher export grant (`U01`, `DC01`, `E23`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_bundle::publisher::{
    AuthReason, CatalogPairBinding, HistoryAvailability, OverlapResolution, PreStagingOutcome,
    QueryAccessState, ReleaseAuthRequest, ReleaseAuthorizer, ReleaseMode, ReleaseVerdict,
    SessionExportState, TrustedPolicyRegistry, authorize_before_staging, parse_release_policy_json,
};
use ken_compiler::{
    DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, FieldMeta, Layer, MeasureLaw, QueryIr,
    QueryNode, RelationMeta, RelationRef,
};
use ken_exec::{ExecContext, InMemoryCutProvider, Row, Value};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};
use ken_workbench::{SqlTabOutcome, SqlTabRequest, SqlTabSession, WorkbenchIdentities};

const FIXTURE_POLICY_JSON: &str =
    include_str!("../../../fixtures/publisher/dc01_release_policy_v1.json");
const BASE_CATALOG_DIGEST: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
const SIDECAR_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn build_workbench_session(export_authorized: bool) -> (SqlTabSession, InMemoryCutProvider) {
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
    let relations_meta = BTreeMap::from([(
        "repo_daily_traffic".to_owned(),
        RelationMeta {
            name: "repo_daily_traffic".to_owned(),
            grain: vec!["day".to_owned()],
            fields,
        },
    )]);
    let session = SqlTabSession {
        identities: WorkbenchIdentities {
            cut_digest: "c".repeat(64),
            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            query_ir_digest: None,
        },
        relations_meta,
        lineage_authorized_scopes: BTreeSet::from(["repo_daily_traffic".to_owned()]),
        export_authorized,
    };

    let tracker = ExactTracker::new(ExactBudget::default());
    let row = Row::with_evidence(
        BTreeMap::from([
            ("day".to_owned(), Value::String("2026-12-01".to_owned())),
            (
                "views".to_owned(),
                Value::ExactInt(ExactBigInt::from_i128(42, &tracker).unwrap()),
            ),
        ]),
        vec!["ev:1".to_owned()],
    );
    let mut provider = InMemoryCutProvider::new();
    provider.insert(&"c".repeat(64), "repo_daily_traffic", vec![row]);
    (session, provider)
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

fn build_request(
    principal: &str,
    query_access: QueryAccessState,
    session_export: SessionExportState,
) -> ReleaseAuthRequest {
    ReleaseAuthRequest {
        policy_id: "policy.dc01.synthetic".to_owned(),
        policy_revision: 1,
        principal: principal.to_owned(),
        audience: "audience.public-web".to_owned(),
        purpose: "purpose.public-report".to_owned(),
        destination: "dest.public-cdn".to_owned(),
        operation: "export_bundle".to_owned(),
        catalog_pair: CatalogPairBinding::new(BASE_CATALOG_DIGEST, SIDECAR_DIGEST).unwrap(),
        provider_namespace: "parley.synthetic".to_owned(),
        scope: "repo_daily_traffic".to_owned(),
        mode: ReleaseMode::PublicMaterial,
        requested_fields: BTreeSet::from(["day".to_owned(), "views".to_owned()]),
        requested_relationships: BTreeSet::from(["repo_to_traffic".to_owned()]),
        requested_transformations: BTreeSet::from(["identity".to_owned()]),
        output_shape: "bundle.portable/v1".to_owned(),
        template: "template.public-report/v1".to_owned(),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        evaluated_at_epoch_secs: 1_775_000_000,
        query_access,
        session_export,
        overlap_resolution: OverlapResolution::Resolved,
        history_availability: HistoryAvailability::Available,
        active_review_triggers: BTreeSet::new(),
    }
}

#[test]
fn u01_workbench_session_export_flag_cannot_bypass_missing_publisher_grant() {
    let (session, provider) = build_workbench_session(true);
    let ctx = ExecContext::with_scopes(["repo_daily_traffic"]);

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
        .expect("query executes cleanly");
    assert!(matches!(
        outcome,
        SqlTabOutcome::Completed {
            is_complete_derivation: true,
            ..
        }
    ));
    // Existing session export check succeeds, yet cannot identify a recipient or grant publication.
    session
        .authorize_export(&ctx)
        .expect("session export flag is true");

    let policy = parse_release_policy_json(FIXTURE_POLICY_JSON).unwrap();
    let mut registry = TrustedPolicyRegistry::new(["ken.policy-owner.synthetic/v1"]);
    registry.register_policy(policy).unwrap();
    let authorizer = ReleaseAuthorizer::new(registry);

    // Bob has no publisher grant -> Deny before staging.
    let stage_calls = AtomicUsize::new(0);
    let req = build_request(
        "analyst.bob",
        QueryAccessState::Established,
        SessionExportState::Authorized,
    );
    let blocked = authorize_before_staging(&authorizer, &req, |_| {
        stage_calls.fetch_add(1, Ordering::SeqCst);
        Ok::<_, ()>(())
    })
    .unwrap();
    assert!(matches!(
        blocked,
        PreStagingOutcome::Blocked { decision }
            if decision.verdict() == ReleaseVerdict::Deny
                && decision.deny_reasons().contains(&AuthReason::MissingExportGrant)
    ));
    assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn u01_denied_workbench_session_blocks_even_with_valid_publisher_grant() {
    let (session, _provider) = build_workbench_session(false);
    let ctx = ExecContext::with_scopes(["repo_daily_traffic"]);
    assert!(session.authorize_export(&ctx).is_err());

    let policy = parse_release_policy_json(FIXTURE_POLICY_JSON).unwrap();
    let mut registry = TrustedPolicyRegistry::new(["ken.policy-owner.synthetic/v1"]);
    registry.register_policy(policy).unwrap();
    let authorizer = ReleaseAuthorizer::new(registry);

    // Alice holds an active publisher grant, but session export check failed -> still Deny.
    let req = build_request(
        "analyst.alice",
        QueryAccessState::Established,
        SessionExportState::Denied,
    );
    let decision = authorizer.authorize(&req);
    assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
    assert!(
        decision
            .deny_reasons()
            .contains(&AuthReason::SessionExportNotAuthorized)
    );
}
