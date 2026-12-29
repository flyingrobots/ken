//! Contract tests for U02 / DC03: Track associations through hidden query dependencies.
//!
//! Oracle: RFC 12 §3 & §6 (DC03), ADR 0003, `docs/topics/verification/evidence-exam.md` (DC03),
//! and `fixtures/publisher/dc03_{catalog_base_v2,evidence_companion_v1,release_policy_v1}.json`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_bundle::publisher::{
    AssociationKind, AuxiliaryAssociation, CandidateQuerySpec, CatalogPairBinding,
    DISCLOSURE_INVENTORY_VERSION, DependencyChannel, DisclosureClassifier, DisclosureContext,
    DisclosurePreStagingOutcome, DisclosureReason, FieldClassification, HiddenJoinDependency,
    HistoryAvailability, OverlapResolution, PriorReleaseSummary, PublicReleaseStatus,
    QueryAccessState, RELEASE_BLOCKED_CODE, ReleaseAuthRequest, ReleaseAuthorizer, ReleaseMode,
    ReleasePolicy, ReleaseVerdict, SessionExportState, SourceFieldRef, StableReference,
    StableReferenceKind, SurfaceAttachment, SurfaceKind, TrustedPolicyRegistry,
    evaluate_disclosure_before_staging, parse_release_policy_json,
};
use ken_catalog::{CheckedCatalogPair, EvidenceRole, load_checked_catalog_pair_json};
use ken_compiler::{
    AggregateOp, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, GroupKey,
    Layer, LiteralValue, Measure, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationRef,
    SemanticType, SortDirection, SortKey,
};

const FIXTURE_BASE_CATALOG_JSON: &str =
    include_str!("../../../fixtures/publisher/dc03_catalog_base_v2.json");
const FIXTURE_COMPANION_JSON: &str =
    include_str!("../../../fixtures/publisher/dc03_evidence_companion_v1.json");
const FIXTURE_POLICY_JSON: &str =
    include_str!("../../../fixtures/publisher/dc03_release_policy_v1.json");
const FIXTURE_PREDICATE_GRAPH_JSON: &str =
    include_str!("../../../fixtures/publisher/dc03_predicate_dependency_graph.json");

const TRUSTED_ISSUER: &str = "ken.policy-owner.synthetic/v1";
const ACTIVE_EPOCH_SECS: i64 = 1_775_000_000;

fn load_dc03_fixtures() -> (CheckedCatalogPair, ReleasePolicy, ReleaseAuthorizer) {
    let pair = load_checked_catalog_pair_json(FIXTURE_BASE_CATALOG_JSON, FIXTURE_COMPANION_JSON)
        .expect("valid DC03 catalog pair");
    let policy = parse_release_policy_json(FIXTURE_POLICY_JSON).expect("valid DC03 policy");
    assert_eq!(
        policy.catalog_pair().base_catalog_digest(),
        pair.base_digest(),
        "policy must pin exact DC03 base catalog digest"
    );
    assert_eq!(
        policy.catalog_pair().sidecar_digest(),
        pair.companion_digest(),
        "policy must pin exact DC03 evidence companion digest"
    );
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(policy.clone())
        .expect("trusted DC03 policy registers cleanly");
    (pair, policy, ReleaseAuthorizer::new(registry))
}

fn scan_node(relation: &str) -> QueryNode {
    QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: relation.to_owned(),
            schema_digest: None,
        },
    }
}

fn wrap_query(root: QueryNode) -> QueryIr {
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        root,
        parameters: BTreeMap::new(),
        numeric_profile: "bunny.exact/v1".to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
    }
}

fn field_expr(field_id: &str, semantic_type: SemanticType) -> Expr {
    Expr::Field {
        field_id: field_id.to_owned(),
        semantic_type,
    }
}

fn eq_string(field_id: &str, value: &str) -> Expr {
    Expr::Compare {
        cmp: CompareOp::Eq,
        left: Box::new(field_expr(field_id, SemanticType::String)),
        right: Box::new(Expr::Literal {
            value: LiteralValue::String(value.to_owned()),
        }),
    }
}

fn projected(alias: &str, field_id: &str, semantic_type: SemanticType) -> ProjectedField {
    ProjectedField {
        alias: alias.to_owned(),
        expr: field_expr(field_id, semantic_type),
        semantic_type,
    }
}

fn catalog_pair_binding(pair: &CheckedCatalogPair) -> CatalogPairBinding {
    CatalogPairBinding::new(pair.base_digest(), pair.companion_digest()).expect("valid pair")
}

fn clinic_public_auth_request(pair: &CheckedCatalogPair, fields: &[&str]) -> ReleaseAuthRequest {
    ReleaseAuthRequest {
        policy_id: "policy.dc03.synthetic".to_owned(),
        policy_revision: 1,
        principal: "analyst.alice".to_owned(),
        audience: "audience.public-web".to_owned(),
        purpose: "purpose.public-report".to_owned(),
        destination: "dest.public-cdn".to_owned(),
        operation: "export_bundle".to_owned(),
        catalog_pair: catalog_pair_binding(pair),
        provider_namespace: "parley.synthetic".to_owned(),
        scope: "ClinicRoster".to_owned(),
        mode: ReleaseMode::PublicMaterial,
        requested_fields: fields.iter().map(|s| (*s).to_owned()).collect(),
        requested_relationships: BTreeSet::new(),
        requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
        output_shape: "bundle.portable/v1".to_owned(),
        template: "template.public-report/v1".to_owned(),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        evaluated_at_epoch_secs: ACTIVE_EPOCH_SECS,
        query_access: QueryAccessState::Established,
        session_export: SessionExportState::Authorized,
        overlap_resolution: OverlapResolution::Resolved,
        history_availability: HistoryAvailability::Available,
        active_review_triggers: BTreeSet::new(),
    }
}

fn hr_auth_request(
    pair: &CheckedCatalogPair,
    principal: &str,
    scope: &str,
    fields: &[&str],
    relationships: &[&str],
) -> ReleaseAuthRequest {
    ReleaseAuthRequest {
        policy_id: "policy.dc03.synthetic".to_owned(),
        policy_revision: 1,
        principal: principal.to_owned(),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operation: "export_bundle".to_owned(),
        catalog_pair: catalog_pair_binding(pair),
        provider_namespace: "parley.synthetic".to_owned(),
        scope: scope.to_owned(),
        mode: ReleaseMode::FullDisclosure,
        requested_fields: fields.iter().map(|s| (*s).to_owned()).collect(),
        requested_relationships: relationships.iter().map(|s| (*s).to_owned()).collect(),
        requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
        output_shape: "bundle.portable/v1".to_owned(),
        template: "template.hr-table/v1".to_owned(),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        evaluated_at_epoch_secs: ACTIVE_EPOCH_SECS,
        query_access: QueryAccessState::Established,
        session_export: SessionExportState::Authorized,
        overlap_resolution: OverlapResolution::Resolved,
        history_availability: HistoryAvailability::Available,
        active_review_triggers: BTreeSet::new(),
    }
}

fn order_auth_request(
    pair: &CheckedCatalogPair,
    principal: &str,
    mode: ReleaseMode,
    relationships: &[&str],
) -> ReleaseAuthRequest {
    ReleaseAuthRequest {
        policy_id: "policy.dc03.synthetic".to_owned(),
        policy_revision: 1,
        principal: principal.to_owned(),
        audience: "audience.commerce-ops".to_owned(),
        purpose: "purpose.order-summary".to_owned(),
        destination: "dest.ops-drop".to_owned(),
        operation: "export_summary".to_owned(),
        catalog_pair: catalog_pair_binding(pair),
        provider_namespace: "parley.synthetic".to_owned(),
        scope: "Order".to_owned(),
        mode,
        requested_fields: BTreeSet::from(["public_channel".to_owned()]),
        requested_relationships: relationships.iter().map(|s| (*s).to_owned()).collect(),
        requested_transformations: BTreeSet::from(["identity".to_owned()]),
        output_shape: "table.summary/v1".to_owned(),
        template: "template.public-report/v1".to_owned(),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        evaluated_at_epoch_secs: ACTIVE_EPOCH_SECS,
        query_access: QueryAccessState::Established,
        session_export: SessionExportState::Authorized,
        overlap_resolution: OverlapResolution::Resolved,
        history_availability: HistoryAvailability::Available,
        active_review_triggers: BTreeSet::new(),
    }
}

fn worker_department_candidate() -> CandidateQuerySpec {
    CandidateQuerySpec {
        dataset_id: "WorkerDepartment".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("WorkerDepartment")),
            fields: vec![
                projected("worker_token", "worker_token", SemanticType::String),
                projected("department", "department", SemanticType::String),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    }
}

fn worker_compensation_candidate() -> CandidateQuerySpec {
    CandidateQuerySpec {
        dataset_id: "WorkerCompensation".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("WorkerCompensation")),
            fields: vec![
                projected("staff_ref", "staff_ref", SemanticType::String),
                projected("comp_band", "comp_band", SemanticType::String),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    }
}

mod ken_u02_contract {
    use super::*;

    fn clinic_diagnosis_candidate() -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: "ClinicDiagnosisCohort".to_owned(),
            query: wrap_query(QueryNode::Project {
                input: Box::new(QueryNode::Filter {
                    input: Box::new(scan_node("ClinicRoster")),
                    predicate: eq_string("diagnosis_code", "D42"),
                }),
                fields: vec![projected(
                    "public_label",
                    "display_name",
                    SemanticType::String,
                )],
            }),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        }
    }

    fn assert_clean_public_control(
        classifier: DisclosureClassifier,
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
    ) {
        let clean_public = CandidateQuerySpec {
            dataset_id: "ClinicPublicWard".to_owned(),
            query: wrap_query(QueryNode::Project {
                input: Box::new(QueryNode::Filter {
                    input: Box::new(scan_node("ClinicRoster")),
                    predicate: eq_string("public_ward", "north"),
                }),
                fields: vec![projected(
                    "public_label",
                    "display_name",
                    SemanticType::String,
                )],
            }),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let clean_req = clinic_public_auth_request(pair, &["display_name"]);
        let clean_dec = classifier
            .evaluate(
                pair,
                authorizer,
                &clean_req,
                &clean_public,
                &DisclosureContext::default(),
            )
            .expect("clean public query classifies");
        assert_eq!(
            clean_dec.verdict(),
            ReleaseVerdict::Allow,
            "pure public predicate must allow: deny={:?}, review={:?}",
            clean_dec.deny_reasons(),
            clean_dec.review_reasons()
        );
        assert_eq!(
            clean_dec.inventory().version(),
            DISCLOSURE_INVENTORY_VERSION
        );
        assert_eq!(clean_dec.inventory().inventory_digest().len(), 64);
        assert!(clean_dec.inventory().associations().is_empty());
    }

    fn assert_protected_predicate_propagates(
        classifier: DisclosureClassifier,
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
    ) -> String {
        let protected_pred_candidate = clinic_diagnosis_candidate();
        let clean_req = clinic_public_auth_request(pair, &["display_name"]);
        let staged_calls = AtomicUsize::new(0);
        let outcome = evaluate_disclosure_before_staging(
            &classifier,
            pair,
            authorizer,
            &clean_req,
            &protected_pred_candidate,
            &DisclosureContext::default(),
            |_| {
                staged_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(())
            },
        )
        .expect("classification succeeds")
        .expect("staging callback never errors");

        assert_eq!(
            staged_calls.load(Ordering::SeqCst),
            0,
            "zero staging on Deny"
        );
        let decision = match outcome {
            DisclosurePreStagingOutcome::Blocked { decision } => decision,
            DisclosurePreStagingOutcome::Staged { decision, .. } => {
                panic!("protected predicate selection must not stage in public mode: {decision:?}")
            }
        };

        assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
        assert_eq!(
            decision.public_status(),
            PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE
            }
        );

        let inv = decision.inventory();
        let entry = inv
            .entry_by_alias("public_label")
            .expect("public_label must exist in disclosure inventory");
        let diag_ref = SourceFieldRef::new("ClinicRoster", "diagnosis_code");
        let name_ref = SourceFieldRef::new("ClinicRoster", "display_name");

        assert!(entry.value_dependencies.contains(&name_ref));
        assert!(entry.hidden_dependencies.contains(&diag_ref));
        assert!(
            entry
                .channels
                .contains(&DependencyChannel::PredicatePresence)
        );
        assert!(entry.own_roles.contains(&EvidenceRole::Public));
        assert!(entry.propagated_roles.contains(&EvidenceRole::Sensitive));
        assert_eq!(
            entry.effective_classification,
            FieldClassification::Protected
        );

        let before = inv
            .before_projection_graph()
            .expect("before_projection_graph must be recorded");
        assert!(before.visible_fields.contains("diagnosis_code"));
        assert!(before.hidden_context_dependencies.contains(&diag_ref));

        let after = inv.after_projection_graph();
        assert_eq!(
            after.visible_fields,
            BTreeSet::from(["public_label".to_owned()])
        );
        assert!(after.hidden_context_dependencies.contains(&diag_ref));
        assert!(after.edges.iter().any(|edge| {
            edge.from == "ClinicRoster.diagnosis_code"
                && edge.to == "rows.col.public_label"
                && edge.channel == DependencyChannel::PredicatePresence
                && edge.roles.contains(&EvidenceRole::Sensitive)
        }));

        assert!(inv.simplification_audits().iter().any(|audit| {
            audit.dropped_columns.contains("diagnosis_code")
                && audit.retained_hidden_dependencies.contains(&diag_ref)
                && audit.retained_roles.contains(&EvidenceRole::Sensitive)
        }));

        let pred_assoc = inv
            .associations()
            .values()
            .find(|a| a.kind == AssociationKind::HiddenPredicateSelection)
            .expect("HiddenPredicateSelection association must be preserved");
        assert!(pred_assoc.source_fields.contains(&name_ref));
        assert!(pred_assoc.source_fields.contains(&diag_ref));
        assert!(pred_assoc.roles.contains(&EvidenceRole::Sensitive));

        assert!(decision.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::ProtectedDependencyInPublicMode { source, channel, .. }
                if source == &diag_ref && *channel == DependencyChannel::PredicatePresence
        )));
        pred_assoc.association_id.clone()
    }

    fn assert_explicit_predicate_grant_in_full_disclosure(
        classifier: DisclosureClassifier,
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
        pred_assoc_id: String,
    ) {
        let pred_no_literal_candidate = CandidateQuerySpec {
            dataset_id: "ClinicDiagnosisPresent".to_owned(),
            query: wrap_query(QueryNode::Project {
                input: Box::new(QueryNode::Filter {
                    input: Box::new(scan_node("ClinicRoster")),
                    predicate: Expr::IsNull {
                        input: Box::new(field_expr("diagnosis_code", SemanticType::String)),
                        negated: true,
                    },
                }),
                fields: vec![projected(
                    "public_label",
                    "display_name",
                    SemanticType::String,
                )],
            }),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let mut trusted_ctx = DisclosureContext::default();
        trusted_ctx
            .trusted_association_labels
            .insert(pred_assoc_id, "clinic_diagnosis_cohort".to_owned());
        let full_no_grant_req = hr_auth_request(
            pair,
            "analyst.alice",
            "ClinicRoster",
            &["display_name"],
            &[],
        );
        let denied_full = classifier
            .evaluate(
                pair,
                authorizer,
                &full_no_grant_req,
                &pred_no_literal_candidate,
                &trusted_ctx,
            )
            .expect("classifies");
        assert_eq!(denied_full.verdict(), ReleaseVerdict::Deny);

        let full_with_grant_req = hr_auth_request(
            pair,
            "analyst.linkage_lead",
            "ClinicRoster",
            &["display_name"],
            &["clinic_diagnosis_cohort"],
        );
        let allowed_full = classifier
            .evaluate(
                pair,
                authorizer,
                &full_with_grant_req,
                &pred_no_literal_candidate,
                &trusted_ctx,
            )
            .expect("classifies");
        assert_eq!(
            allowed_full.verdict(),
            ReleaseVerdict::Allow,
            "explicitly granted predicate association in FullDisclosure must Allow: deny={:?}, review={:?}",
            allowed_full.deny_reasons(),
            allowed_full.review_reasons()
        );
    }

    /// Oracle: Issue #107 Acceptance (`ken_u02_contract::golden`) and RFC 12 §3 / DC03.
    /// A public field selected by a protected predicate carries the association through projection.
    #[test]
    fn golden() {
        let (pair, _policy, authorizer) = load_dc03_fixtures();
        let classifier = DisclosureClassifier::new();
        assert_clean_public_control(classifier, &pair, &authorizer);
        let pred_assoc_id = assert_protected_predicate_propagates(classifier, &pair, &authorizer);
        assert_explicit_predicate_grant_in_full_disclosure(
            classifier,
            &pair,
            &authorizer,
            pred_assoc_id,
        );
    }

    fn assert_shared_token_linkage_without_join(
        classifier: DisclosureClassifier,
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
    ) {
        let empty_ctx = DisclosureContext::default();
        let dept_cand = worker_department_candidate();
        let comp_cand = worker_compensation_candidate();
        let dept_req = hr_auth_request(
            pair,
            "analyst.alice",
            "WorkerDepartment",
            &["worker_token", "department"],
            &["assoc.stable_ref.pseudonym.hr.worker/v1.WorkerDepartment"],
        );
        let comp_req = hr_auth_request(
            pair,
            "analyst.alice",
            "WorkerCompensation",
            &["staff_ref", "comp_band"],
            &["assoc.stable_ref.pseudonym.hr.worker/v1.WorkerCompensation"],
        );

        let dept_alone = classifier
            .evaluate(pair, authorizer, &dept_req, &dept_cand, &empty_ctx)
            .expect("dept classifies");
        assert_eq!(dept_alone.verdict(), ReleaseVerdict::Allow);
        let comp_alone = classifier
            .evaluate(pair, authorizer, &comp_req, &comp_cand, &empty_ctx)
            .expect("comp classifies");
        assert_eq!(comp_alone.verdict(), ReleaseVerdict::Allow);

        let linked_ctx = DisclosureContext {
            prior_releases: vec![PriorReleaseSummary::from_inventory(
                "rel-001",
                dept_alone.inventory(),
            )],
            ..DisclosureContext::default()
        };
        let staged_calls = AtomicUsize::new(0);
        let linked_outcome = evaluate_disclosure_before_staging(
            &classifier,
            pair,
            authorizer,
            &comp_req,
            &comp_cand,
            &linked_ctx,
            |_| {
                staged_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(())
            },
        )
        .expect("linked classification runs")
        .expect("staging callback never errors");

        assert_eq!(staged_calls.load(Ordering::SeqCst), 0);
        let linked_dec = match linked_outcome {
            DisclosurePreStagingOutcome::Blocked { decision } => decision,
            DisclosurePreStagingOutcome::Staged { decision, .. } => {
                panic!("shared token linkage without grant must Deny: {decision:?}")
            }
        };
        assert_eq!(linked_dec.verdict(), ReleaseVerdict::Deny);
        assert!(linked_dec.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::MissingLinkageGrant {
                kind: AssociationKind::SharedTokenLinkage,
                shared_key,
                linked_datasets,
                ..
            } if shared_key == "hr.worker/v1"
                && linked_datasets == &vec![
                    "WorkerCompensation".to_owned(),
                    "WorkerDepartment".to_owned()
                ]
        )));

        let multi_dec = classifier
            .evaluate_multi_dataset(
                pair,
                authorizer,
                &comp_req,
                "pkg-hr-combined",
                &[dept_cand, comp_cand.clone()],
                &empty_ctx,
            )
            .expect("multi-dataset classifies");
        assert_eq!(multi_dec.verdict(), ReleaseVerdict::Deny);

        let granted_comp_req = hr_auth_request(
            pair,
            "analyst.linkage_lead",
            "WorkerCompensation",
            &["staff_ref", "comp_band"],
            &[
                "assoc.stable_ref.pseudonym.hr.worker/v1.WorkerCompensation",
                "assoc.shared_token.hr.worker/v1.WorkerCompensation<->WorkerDepartment",
            ],
        );
        let granted_dec = classifier
            .evaluate(pair, authorizer, &granted_comp_req, &comp_cand, &linked_ctx)
            .expect("granted linkage classifies");
        assert_eq!(granted_dec.verdict(), ReleaseVerdict::Allow);
    }

    fn assert_auxiliary_association_linkage(
        classifier: DisclosureClassifier,
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
    ) {
        let empty_ctx = DisclosureContext::default();
        let badge_cand = CandidateQuerySpec {
            dataset_id: "BadgeDirectory".to_owned(),
            query: wrap_query(QueryNode::Project {
                input: Box::new(scan_node("BadgeDirectory")),
                fields: vec![
                    projected("badge_alias", "badge_alias", SemanticType::String),
                    projected("team_label", "team_label", SemanticType::String),
                ],
            }),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let payroll_cand = CandidateQuerySpec {
            dataset_id: "PayrollLedger".to_owned(),
            query: wrap_query(QueryNode::Project {
                input: Box::new(scan_node("PayrollLedger")),
                fields: vec![
                    projected("payroll_alias", "payroll_alias", SemanticType::String),
                    projected("pay_grade", "pay_grade", SemanticType::String),
                ],
            }),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let badge_req = hr_auth_request(
            pair,
            "analyst.alice",
            "BadgeDirectory",
            &["badge_alias", "team_label"],
            &["assoc.stable_ref.pseudonym.hr.badge/v1.BadgeDirectory"],
        );
        let payroll_req = hr_auth_request(
            pair,
            "analyst.alice",
            "PayrollLedger",
            &["payroll_alias", "pay_grade"],
            &["assoc.stable_ref.pseudonym.hr.payroll/v1.PayrollLedger"],
        );

        let badge_alone = classifier
            .evaluate(pair, authorizer, &badge_req, &badge_cand, &empty_ctx)
            .expect("badge classifies");
        assert_eq!(badge_alone.verdict(), ReleaseVerdict::Allow);
        let payroll_alone = classifier
            .evaluate(pair, authorizer, &payroll_req, &payroll_cand, &empty_ctx)
            .expect("payroll classifies");
        assert_eq!(payroll_alone.verdict(), ReleaseVerdict::Allow);

        let aux_ctx = DisclosureContext {
            prior_releases: vec![PriorReleaseSummary::from_inventory(
                "rel-badge-001",
                badge_alone.inventory(),
            )],
            auxiliary_associations: vec![AuxiliaryAssociation {
                association_id: "aux.badge_to_payroll".to_owned(),
                left_domains: BTreeSet::from(["hr.badge/v1".to_owned()]),
                right_domains: BTreeSet::from(["hr.payroll/v1".to_owned()]),
                left_fields: BTreeSet::new(),
                right_fields: BTreeSet::new(),
                roles: BTreeSet::from([EvidenceRole::Sensitive]),
                policy_relationship_label: Some("aux_badge_to_payroll_link".to_owned()),
            }],
            trusted_association_labels: BTreeMap::new(),
        };
        let aux_denied = classifier
            .evaluate(pair, authorizer, &payroll_req, &payroll_cand, &aux_ctx)
            .expect("aux linkage classifies");
        assert_eq!(aux_denied.verdict(), ReleaseVerdict::Deny);
        assert!(aux_denied.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::MissingLinkageGrant {
                kind: AssociationKind::AuxiliaryLinkage,
                ..
            }
        )));

        let aux_granted_req = hr_auth_request(
            pair,
            "analyst.linkage_lead",
            "PayrollLedger",
            &["payroll_alias", "pay_grade"],
            &[
                "assoc.stable_ref.pseudonym.hr.payroll/v1.PayrollLedger",
                "aux_badge_to_payroll_link",
            ],
        );
        let aux_allowed = classifier
            .evaluate(pair, authorizer, &aux_granted_req, &payroll_cand, &aux_ctx)
            .expect("granted aux linkage classifies");
        assert_eq!(aux_allowed.verdict(), ReleaseVerdict::Allow);
    }

    /// Oracle: Issue #107 Acceptance (`ken_u02_contract::boundary`) and RFC 12 §3–§4, §6 (DC03).
    /// A shared token linking two otherwise permitted datasets produces `Deny` without a
    /// linkage grant, even with no join node. Also verifies auxiliary association linkage.
    #[test]
    fn boundary() {
        let (pair, _policy, authorizer) = load_dc03_fixtures();
        let classifier = DisclosureClassifier::new();
        assert_shared_token_linkage_without_join(classifier, &pair, &authorizer);
        assert_auxiliary_association_linkage(classifier, &pair, &authorizer);
    }
}

/// Oracle: Issue #107 Edges & Known Failure Modes — Dropping join keys must never erase
/// membership sensitivity or the required catalog relationship authorization.
#[test]
fn dropping_join_columns_preserves_membership_sensitivity() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    let dropped_join_candidate = CandidateQuerySpec {
        dataset_id: "OrdersMatchedToCustomers".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("Order")),
            fields: vec![projected("channel", "public_channel", SemanticType::String)],
        }),
        hidden_joins: vec![HiddenJoinDependency {
            relationship_name: Some("purchase".to_owned()),
            left_key: vec![SourceFieldRef::new("Order", "buyer")],
            right_key: vec![SourceFieldRef::new("Customer", "id")],
            target_relation: "Customer".to_owned(),
            presence_only: true,
        }],
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };

    let pub_req = order_auth_request(&pair, "analyst.alice", ReleaseMode::PublicMaterial, &[]);
    let denied = classifier
        .evaluate(
            &pair,
            &authorizer,
            &pub_req,
            &dropped_join_candidate,
            &empty_ctx,
        )
        .expect("dropped join classifies");

    assert_eq!(denied.verdict(), ReleaseVerdict::Deny);
    let entry = denied
        .inventory()
        .entry_by_alias("channel")
        .expect("channel entry present");
    assert!(
        entry
            .hidden_dependencies
            .contains(&SourceFieldRef::new("Order", "buyer"))
    );
    assert!(
        entry
            .hidden_dependencies
            .contains(&SourceFieldRef::new("Customer", "id"))
    );
    assert!(entry.channels.contains(&DependencyChannel::JoinMembership));
    assert!(entry.propagated_roles.contains(&EvidenceRole::Sensitive));
    assert!(entry.propagated_roles.contains(&EvidenceRole::Pseudonymous));
    assert!(entry.identity_domains.contains("storeA.customer/v1"));
    assert!(denied.inventory().associations().values().any(|a| {
        a.kind == AssociationKind::JoinMembership
            && a.policy_relationship_label.as_deref() == Some("purchase")
    }));

    // With explicit `"purchase"` relationship grant in FullDisclosure mode -> Allow.
    let granted_req = order_auth_request(
        &pair,
        "analyst.linkage_lead",
        ReleaseMode::FullDisclosure,
        &["purchase"],
    );
    let allowed = classifier
        .evaluate(
            &pair,
            &authorizer,
            &granted_req,
            &dropped_join_candidate,
            &empty_ctx,
        )
        .expect("granted join classifies");
    assert_eq!(
        allowed.verdict(),
        ReleaseVerdict::Allow,
        "explicit purchase relationship grant must Allow: deny={:?}, review={:?}",
        allowed.deny_reasons(),
        allowed.review_reasons()
    );
}

/// Oracle: RFC 12 §3 — Published row hashes connect datasets even with no join node or shared token.
#[test]
fn published_row_hashes_link_datasets_and_deny_without_grant() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();

    let row_hash_ref = StableReference {
        kind: StableReferenceKind::RowHash,
        domain: "clinic.row_hash/v1".to_owned(),
        label: "row_digest_v1".to_owned(),
        value_fingerprint: None,
        source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "record_id")]),
    };
    let prior = PriorReleaseSummary {
        release_id: "rel-prior-hash".to_owned(),
        dataset_id: "PriorPublicClinic".to_owned(),
        exposed_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "public_ward")]),
        exposed_quasi_fields: BTreeSet::new(),
        exposed_domains: BTreeSet::from(["clinic.row_hash/v1".to_owned()]),
        stable_references: BTreeSet::from([row_hash_ref.clone()]),
    };

    let candidate = CandidateQuerySpec {
        dataset_id: "ClinicWithRenamedHash".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: vec![StableReference {
            kind: StableReferenceKind::RowHash,
            domain: "clinic.row_hash/v1".to_owned(),
            label: "opaque_checksum_alias".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "record_id")]),
        }],
    };
    let ctx = DisclosureContext {
        prior_releases: vec![prior],
        ..DisclosureContext::default()
    };
    let req = clinic_public_auth_request(&pair, &["display_name"]);
    let dec = classifier
        .evaluate(&pair, &authorizer, &req, &candidate, &ctx)
        .expect("row hash candidate classifies");

    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(dec.deny_reasons().iter().any(|r| matches!(
        r,
        DisclosureReason::MissingLinkageGrant {
            kind: AssociationKind::SharedCommitmentLinkage,
            shared_key,
            ..
        } if shared_key == "clinic.row_hash/v1"
    )));
}

/// Oracle: RFC 12 §3 — Hidden ordering (`Sort`), ranking (`Limit`), and grouping (`Group`)
/// propagate sensitive roles onto observable outputs even after the sensitive column is dropped.
#[test]
fn hidden_ordering_ranking_and_grouping_propagate_roles_after_projection() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();
    let pub_req = clinic_public_auth_request(&pair, &["display_name"]);

    // 1. Sort + Limit on sensitive `severity_rank`, projected to ONLY `display_name`.
    let ranked_candidate = CandidateQuerySpec {
        dataset_id: "ClinicTopSeverity".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Limit {
                input: Box::new(QueryNode::Sort {
                    input: Box::new(scan_node("ClinicRoster")),
                    keys: vec![SortKey {
                        expr: field_expr("severity_rank", SemanticType::ExactInt),
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                }),
                count: 5,
            }),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let ranked_dec = classifier
        .evaluate(&pair, &authorizer, &pub_req, &ranked_candidate, &empty_ctx)
        .expect("ranked classifies");
    assert_eq!(ranked_dec.verdict(), ReleaseVerdict::Deny);
    let entry = ranked_dec
        .inventory()
        .entry_by_alias("display_name")
        .expect("display_name present");
    assert!(
        entry
            .hidden_dependencies
            .contains(&SourceFieldRef::new("ClinicRoster", "severity_rank"))
    );
    assert!(entry.channels.contains(&DependencyChannel::Ordering));
    assert!(entry.channels.contains(&DependencyChannel::Ranking));
    assert!(entry.propagated_roles.contains(&EvidenceRole::Sensitive));

    // 2. Group by `(public_ward, diagnosis_code)` computing `SUM(visit_count)`, then drop `diagnosis_code`.
    let grouped_candidate = CandidateQuerySpec {
        dataset_id: "ClinicGroupedVisits".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Group {
                input: Box::new(scan_node("ClinicRoster")),
                keys: vec![
                    GroupKey {
                        alias: "ward".to_owned(),
                        expr: field_expr("public_ward", SemanticType::String),
                    },
                    GroupKey {
                        alias: "hidden_diag".to_owned(),
                        expr: field_expr("diagnosis_code", SemanticType::String),
                    },
                ],
                measures: vec![Measure {
                    alias: "total_visits".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(field_expr("visit_count", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                }],
            }),
            fields: vec![
                projected("ward", "ward", SemanticType::String),
                projected("total_visits", "total_visits", SemanticType::ExactInt),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let group_req = clinic_public_auth_request(&pair, &["public_ward", "visit_count"]);
    let group_dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &group_req,
            &grouped_candidate,
            &empty_ctx,
        )
        .expect("grouped classifies");
    assert_eq!(group_dec.verdict(), ReleaseVerdict::Deny);
    let visits = group_dec
        .inventory()
        .entry_by_alias("total_visits")
        .expect("total_visits present");
    assert!(
        visits
            .hidden_dependencies
            .contains(&SourceFieldRef::new("ClinicRoster", "diagnosis_code"))
    );
    assert!(visits.channels.contains(&DependencyChannel::Grouping));
    assert!(visits.propagated_roles.contains(&EvidenceRole::Sensitive));
}

/// Oracle: Issue #107 Safe intermediate state — Unclassified associations and unknown roles
/// block automatic release with `Review`, while explicit prohibitions still win with `Deny`.
#[test]
fn unclassified_associations_and_unknown_roles_yield_review_and_deny_wins() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    // 1. Filter by `mystery_flag` (role = Unknown) in FullDisclosure with active grant -> Review.
    let unknown_pred_candidate = CandidateQuerySpec {
        dataset_id: "ClinicUnknownPredicate".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("ClinicRoster")),
                predicate: Expr::IsNull {
                    input: Box::new(field_expr("mystery_flag", SemanticType::String)),
                    negated: true,
                },
            }),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let full_req = hr_auth_request(
        &pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let review_dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &full_req,
            &unknown_pred_candidate,
            &empty_ctx,
        )
        .expect("unknown predicate classifies");
    assert_eq!(review_dec.verdict(), ReleaseVerdict::Review);
    assert!(review_dec.verdict().blocks_release());
    assert!(review_dec.review_reasons().iter().any(|r| matches!(
        r,
        DisclosureReason::UnknownDependencyClassification { source, .. }
            if source == &SourceFieldRef::new("ClinicRoster", "mystery_flag")
    )));
    assert!(
        review_dec
            .review_reasons()
            .iter()
            .any(|r| matches!(r, DisclosureReason::UnclassifiedAssociation { .. }))
    );

    // 2. Unclassified surface attachment (e.g. unclassified branch note) -> Review.
    let unclassified_surface_candidate = CandidateQuerySpec {
        dataset_id: "ClinicWithBranchNote".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: vec![SurfaceAttachment {
            logical_location: "notes.branch_0".to_owned(),
            surface_kind: SurfaceKind::BranchNote,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "display_name")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::from([EvidenceRole::Unknown]),
            association_label: None,
            unclassified: true,
        }],
        stable_references: Vec::new(),
    };
    let note_review = classifier
        .evaluate(
            &pair,
            &authorizer,
            &full_req,
            &unclassified_surface_candidate,
            &empty_ctx,
        )
        .expect("unclassified note classifies");
    assert_eq!(note_review.verdict(), ReleaseVerdict::Review);

    // 3. Unknown predicate + simultaneous expired/missing grant -> Deny wins over Review.
    let mut bad_principal_req = full_req;
    bad_principal_req.principal = "analyst.unauthorized".to_owned();
    let deny_wins = classifier
        .evaluate(
            &pair,
            &authorizer,
            &bad_principal_req,
            &unknown_pred_candidate,
            &empty_ctx,
        )
        .expect("combined classifies");
    assert_eq!(deny_wins.verdict(), ReleaseVerdict::Deny);
    assert_ne!(deny_wins.deny_reasons(), []);
    assert_ne!(deny_wins.review_reasons(), []);
}

/// Oracle: Issue #107 Fuzz & Stress — Renamed fields and deeply nested aliases preserve
/// hidden predicate sensitivity and emit invariant canonical association IDs.
#[test]
fn fuzz_renamed_fields_and_nested_aliases_preserve_hidden_sensitivity() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();
    let pub_req = clinic_public_auth_request(&pair, &["display_name"]);

    let seed: u64 = 0xDC03_0002_2026_1229;
    let mut state = seed;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut canonical_pred_assoc_id: Option<String> = None;
    for case_idx in 0..32_u32 {
        let depth = usize::try_from(next_u64() % 6).unwrap_or(1) + 1;
        let pre_renames = usize::try_from(next_u64() % 3).unwrap_or(1) + 1;
        let mut node = scan_node("ClinicRoster");
        let mut cur_name = "display_name".to_owned();
        let mut cur_diag = "diagnosis_code".to_owned();

        for step in 0..pre_renames {
            let next_name = format!("n_{case_idx}_{step}_{}", next_u64() % 997);
            let next_diag = format!("d_{case_idx}_{step}_{}", next_u64() % 997);
            node = QueryNode::Project {
                input: Box::new(node),
                fields: vec![
                    projected(&next_name, &cur_name, SemanticType::String),
                    projected(&next_diag, &cur_diag, SemanticType::String),
                ],
            };
            cur_name = next_name;
            cur_diag = next_diag;
        }

        node = QueryNode::Filter {
            input: Box::new(node),
            predicate: eq_string(&cur_diag, "D42"),
        };

        for step in 0..depth {
            let next_name = format!("out_{case_idx}_{step}_{}", next_u64() % 997);
            node = QueryNode::Project {
                input: Box::new(node),
                fields: vec![projected(&next_name, &cur_name, SemanticType::String)],
            };
            cur_name = next_name;
        }

        let cand = CandidateQuerySpec {
            dataset_id: format!("RenamedChain_{case_idx}"),
            query: wrap_query(node),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let dec = classifier
            .evaluate(&pair, &authorizer, &pub_req, &cand, &empty_ctx)
            .expect("nested alias chain classifies");

        assert_eq!(
            dec.verdict(),
            ReleaseVerdict::Deny,
            "seed={seed:#x} case={case_idx}: nested rename chain must still Deny"
        );
        let out_entry = dec
            .inventory()
            .entry_by_alias(&cur_name)
            .expect("final alias must exist");
        assert!(
            out_entry
                .hidden_dependencies
                .contains(&SourceFieldRef::new("ClinicRoster", "diagnosis_code")),
            "seed={seed:#x} case={case_idx}: lost hidden diagnosis_code dependency"
        );
        assert!(
            out_entry
                .propagated_roles
                .contains(&EvidenceRole::Sensitive),
            "seed={seed:#x} case={case_idx}: lost Sensitive role"
        );

        let assoc_id = dec
            .inventory()
            .associations()
            .values()
            .find(|a| a.kind == AssociationKind::HiddenPredicateSelection)
            .expect("seed must preserve HiddenPredicateSelection")
            .association_id
            .clone();
        match &canonical_pred_assoc_id {
            None => canonical_pred_assoc_id = Some(assoc_id),
            Some(expected) => assert_eq!(
                &assoc_id, expected,
                "seed={seed:#x} case={case_idx}: association_id must be invariant under renames"
            ),
        }
    }
}

/// Oracle: Issue #107 Fuzz & Stress — Repeated parent references across surfaces are
/// detected and block release without authorization.
#[test]
fn repeated_parent_references_deny_without_authorization() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();
    let pub_req = clinic_public_auth_request(&pair, &["display_name"]);

    let parent_ref_a = StableReference {
        kind: StableReferenceKind::ParentReference,
        domain: "ken.parent_branch/v1".to_owned(),
        label: "parent_cut_head".to_owned(),
        value_fingerprint: Some("parent-sha-aaa111".to_owned()),
        source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "record_id")]),
    };
    let parent_ref_b = StableReference {
        kind: StableReferenceKind::ParentReference,
        domain: "ken.parent_branch/v1".to_owned(),
        label: "lineage_parent_copy".to_owned(),
        value_fingerprint: Some("parent-sha-aaa111".to_owned()),
        source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "record_id")]),
    };
    let repeated_parent_cand = CandidateQuerySpec {
        dataset_id: "ClinicRepeatedParent".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: vec![
            SurfaceAttachment {
                logical_location: "lineage.branch_a".to_owned(),
                surface_kind: SurfaceKind::LineageCommitment,
                source_fields: BTreeSet::from([SourceFieldRef::new(
                    "ClinicRoster",
                    "display_name",
                )]),
                stable_references: BTreeSet::from([parent_ref_a]),
                explicit_roles: BTreeSet::new(),
                association_label: None,
                unclassified: false,
            },
            SurfaceAttachment {
                logical_location: "lineage.branch_b".to_owned(),
                surface_kind: SurfaceKind::LineageCommitment,
                source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "public_ward")]),
                stable_references: BTreeSet::from([parent_ref_b]),
                explicit_roles: BTreeSet::new(),
                association_label: None,
                unclassified: false,
            },
        ],
        stable_references: Vec::new(),
    };
    let parent_dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &pub_req,
            &repeated_parent_cand,
            &empty_ctx,
        )
        .expect("repeated parent classifies");
    assert_eq!(parent_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        parent_dec
            .inventory()
            .associations()
            .values()
            .any(|a| a.kind == AssociationKind::RepeatedParentReference),
        "repeated parent reference must be flagged in association inventory"
    );
}

/// Oracle: Issue #107 Fuzz & Stress — Intra-dataset quasi-identifier combinations are
/// detected and block release without authorization.
#[test]
fn intra_dataset_quasi_identifier_combination_denies() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();
    let quasi_cand = CandidateQuerySpec {
        dataset_id: "ClinicQuasiCombo".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![
                projected("postal", "zip_prefix", SemanticType::String),
                projected("yob", "birth_year", SemanticType::ExactInt),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let quasi_req = hr_auth_request(
        &pair,
        "analyst.alice",
        "ClinicRoster",
        &["zip_prefix", "birth_year"],
        &[],
    );
    let quasi_dec = classifier
        .evaluate(&pair, &authorizer, &quasi_req, &quasi_cand, &empty_ctx)
        .expect("quasi combo classifies");
    assert_eq!(quasi_dec.verdict(), ReleaseVerdict::Deny);
    assert!(quasi_dec.inventory().associations().values().any(|a| {
        a.kind == AssociationKind::QuasiIdentifierCombination
            && a.source_fields
                .contains(&SourceFieldRef::new("ClinicRoster", "zip_prefix"))
            && a.source_fields
                .contains(&SourceFieldRef::new("ClinicRoster", "birth_year"))
    }));
}

/// Oracle: RFC 12 §2 & §4 — Exhausting `analysisLimits.maxWorkSteps` halts cleanly and yields `Review`.
#[test]
fn analysis_work_budget_exhaustion_yields_review() {
    let (pair, base_policy, _) = load_dc03_fixtures();
    let mut spec = base_policy.to_spec();
    spec.analysis_limits.max_work_steps = 1;
    let tight_policy = ReleasePolicy::from_spec(spec).expect("valid tight policy");
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(tight_policy)
        .expect("registers cleanly");
    let tight_authorizer = ReleaseAuthorizer::new(registry);

    let classifier = DisclosureClassifier::new();
    let cand = CandidateQuerySpec {
        dataset_id: "ClinicBudgetProbe".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("ClinicRoster")),
                predicate: eq_string("public_ward", "north"),
            }),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let req = clinic_public_auth_request(&pair, &["display_name"]);
    let dec = classifier
        .evaluate(
            &pair,
            &tight_authorizer,
            &req,
            &cand,
            &DisclosureContext::default(),
        )
        .expect("budget exhaustion returns structured Review");

    assert_eq!(dec.verdict(), ReleaseVerdict::Review);
    assert!(dec.review_reasons().iter().any(|r| matches!(
        r,
        DisclosureReason::AnalysisBudgetExhausted {
            max_work_steps: 1,
            ..
        }
    )));
}

/// Oracle: Issue #107 Definition of Done & RFC 12 §3 — Before/after dependency graph and
/// schema simplification audit match the committed golden fixture and produce deterministic digests.
#[test]
fn golden_before_and_after_dependency_graph_matches_fixture_deterministically() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let candidate = CandidateQuerySpec {
        dataset_id: "ClinicDiagnosisCohort".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("ClinicRoster")),
                predicate: eq_string("diagnosis_code", "D42"),
            }),
            fields: vec![projected(
                "public_label",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let req = clinic_public_auth_request(&pair, &["display_name"]);
    let dec1 = classifier
        .evaluate(
            &pair,
            &authorizer,
            &req,
            &candidate,
            &DisclosureContext::default(),
        )
        .expect("first run classifies");
    let dec2 = classifier
        .evaluate(
            &pair,
            &authorizer,
            &req,
            &candidate,
            &DisclosureContext::default(),
        )
        .expect("second run classifies");

    assert_eq!(
        dec1.inventory().inventory_digest(),
        dec2.inventory().inventory_digest(),
        "inventory digest must be deterministic"
    );
    assert_eq!(
        dec1.inventory().to_audit_json(),
        dec2.inventory().to_audit_json(),
        "audit JSON must be deterministic"
    );

    let fixture: serde_json::Value =
        serde_json::from_str(FIXTURE_PREDICATE_GRAPH_JSON).expect("valid golden graph JSON");
    let audit = dec1.inventory().to_audit_json();
    assert_eq!(audit["datasetId"], fixture["datasetId"]);
    assert_eq!(
        audit["beforeProjectionGraph"],
        fixture["beforeProjectionGraph"]
    );
    assert_eq!(
        audit["afterProjectionGraph"],
        fixture["afterProjectionGraph"]
    );
    assert_eq!(
        audit["simplificationAudits"],
        fixture["simplificationAudits"]
    );
}

/// Oracle: RFC 12 §3 — Linked releases combining `Quasi` fields across datasets trigger
/// `QuasiIdentifierCombination` and deny even if the shared-token linkage itself is granted.
#[test]
fn cross_release_quasi_identifier_combination_denies_without_grant() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();

    let dept_with_quasi = CandidateQuerySpec {
        dataset_id: "WorkerDepartment".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("WorkerDepartment")),
            fields: vec![
                projected("worker_token", "worker_token", SemanticType::String),
                projected("work_region", "work_region", SemanticType::String),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let comp_with_quasi = CandidateQuerySpec {
        dataset_id: "WorkerCompensation".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("WorkerCompensation")),
            fields: vec![
                projected("staff_ref", "staff_ref", SemanticType::String),
                projected("hire_year", "hire_year", SemanticType::ExactInt),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };

    let dept_inv = classifier
        .classify_candidate(&pair, &dept_with_quasi, &DisclosureContext::default())
        .expect("dept classifies");
    let ctx = DisclosureContext {
        prior_releases: vec![PriorReleaseSummary::from_inventory("rel-q1", &dept_inv)],
        ..DisclosureContext::default()
    };

    let req = hr_auth_request(
        &pair,
        "analyst.alice",
        "WorkerCompensation",
        &["staff_ref", "hire_year"],
        &["assoc.stable_ref.pseudonym.hr.worker/v1.WorkerCompensation"],
    );
    let dec = classifier
        .evaluate(&pair, &authorizer, &req, &comp_with_quasi, &ctx)
        .expect("cross-release quasi classifies");

    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(dec.inventory().associations().values().any(|a| {
        a.kind == AssociationKind::QuasiIdentifierCombination
            && a.source_fields
                .contains(&SourceFieldRef::new("WorkerDepartment", "work_region"))
            && a.source_fields
                .contains(&SourceFieldRef::new("WorkerCompensation", "hire_year"))
            && a.linked_datasets.contains("WorkerDepartment")
            && a.linked_datasets.contains("WorkerCompensation")
    }));
}

/// Oracle: RFC 12 §2–§3 — Mismatched `CheckedCatalogPair` digests and propagated `Forbidden`
/// dependencies always yield `Deny` even in `FullDisclosure` mode.
#[test]
fn catalog_pair_mismatch_and_propagated_forbidden_dependency_always_deny() {
    let (pair, base_policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();

    // 1. Mismatched catalog pair digest -> Deny(CatalogPairMismatch)
    let mut bad_req = clinic_public_auth_request(&pair, &["display_name"]);
    bad_req.catalog_pair =
        CatalogPairBinding::new("0".repeat(64), pair.companion_digest()).expect("valid binding");
    let clean_cand = CandidateQuerySpec {
        dataset_id: "ClinicMismatch".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let mismatch_dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &bad_req,
            &clean_cand,
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert_eq!(mismatch_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        mismatch_dec
            .deny_reasons()
            .contains(&DisclosureReason::CatalogPairMismatch)
    );

    // 2. Propagated Forbidden dependency -> Deny even in FullDisclosure mode with explicit grant!
    let mut forbidden_spec = base_policy.to_spec();
    forbidden_spec.field_classifications.insert(
        "ClinicRoster.diagnosis_code".to_owned(),
        FieldClassification::Forbidden,
    );
    let forbidden_policy = ReleasePolicy::from_spec(forbidden_spec).expect("valid policy");
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(forbidden_policy)
        .expect("registers cleanly");
    let forbidden_authorizer = ReleaseAuthorizer::new(registry);

    let pred_cand = CandidateQuerySpec {
        dataset_id: "ClinicForbiddenPred".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("ClinicRoster")),
                predicate: Expr::IsNull {
                    input: Box::new(field_expr("diagnosis_code", SemanticType::String)),
                    negated: true,
                },
            }),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let mut ctx = DisclosureContext::default();
    ctx.trusted_association_labels.insert(
        "assoc.predicate.ClinicRoster.display_name<-ClinicRoster.diagnosis_code".to_owned(),
        "clinic_diagnosis_cohort".to_owned(),
    );
    let granted_full_req = hr_auth_request(
        &pair,
        "analyst.linkage_lead",
        "ClinicRoster",
        &["display_name"],
        &["clinic_diagnosis_cohort"],
    );
    let forbidden_dec = classifier
        .evaluate(
            &pair,
            &forbidden_authorizer,
            &granted_full_req,
            &pred_cand,
            &ctx,
        )
        .expect("classifies");
    assert_eq!(forbidden_dec.verdict(), ReleaseVerdict::Deny);
    assert!(forbidden_dec.deny_reasons().iter().any(|r| matches!(
        r,
        DisclosureReason::PropagatedForbiddenDependency { source, channel, .. }
            if source == &SourceFieldRef::new("ClinicRoster", "diagnosis_code")
                && *channel == DependencyChannel::PredicatePresence
    )));
}
