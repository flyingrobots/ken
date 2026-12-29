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
    AssociationKind, AuthReason, AuxiliaryAssociation, CandidateQuerySpec, CatalogPairBinding,
    ContributionBounds, DISCLOSURE_INVENTORY_VERSION, DependencyChannel, DisclosureClassifier,
    DisclosureContext, DisclosurePreStagingOutcome, DisclosureReason, EffectiveInterval,
    FieldClassification, GrantEffect, HiddenJoinDependency, HistoryAvailability, OverlapResolution,
    PriorReleaseSummary, PublicReleaseStatus, QueryAccessState, RELEASE_BLOCKED_CODE,
    ReleaseAuthRequest, ReleaseAuthorizer, ReleaseGrant, ReleaseMode, ReleasePolicy,
    ReleaseVerdict, RestrictedAggregateRules, SessionExportState, SourceFieldRef, StableReference,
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

fn assert_bs1_full_disclosure_and_surface(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    authorizer: &ReleaseAuthorizer,
) -> CandidateQuerySpec {
    let empty_ctx = DisclosureContext::default();
    let omitted_protected_cand = CandidateQuerySpec {
        dataset_id: "ClinicOmittedProtected".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![
                projected("display_name", "display_name", SemanticType::String),
                projected("postal", "zip_prefix", SemanticType::String),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let narrow_full_req = hr_auth_request(
        pair,
        "analyst.linkage_lead",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let staged_a = AtomicUsize::new(0);
    let outcome_a = evaluate_disclosure_before_staging(
        &classifier,
        pair,
        authorizer,
        &narrow_full_req,
        &omitted_protected_cand,
        &empty_ctx,
        |_| {
            staged_a.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        },
    )
    .expect("classifies")
    .expect("no staging err");
    assert_eq!(staged_a.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            outcome_a,
            DisclosurePreStagingOutcome::Blocked { ref decision }
                if decision.verdict() == ReleaseVerdict::Deny
        ),
        "omitted protected field must Deny in FullDisclosure: {outcome_a:?}"
    );

    let surface_bypass_cand = CandidateQuerySpec {
        dataset_id: "ClinicSurfaceBypass".to_owned(),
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
            logical_location: "explanations.row_0".to_owned(),
            surface_kind: SurfaceKind::Explanation,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "severity_rank")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };
    let full_alice_req = hr_auth_request(
        pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let surface_dec = classifier
        .evaluate(
            pair,
            authorizer,
            &full_alice_req,
            &surface_bypass_cand,
            &empty_ctx,
        )
        .expect("classifies");
    assert_eq!(
        surface_dec.verdict(),
        ReleaseVerdict::Deny,
        "unexportable field on SurfaceAttachment must Deny in FullDisclosure"
    );
    omitted_protected_cand
}

fn assert_bs1_explicit_deny(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
    omitted_protected_cand: &CandidateQuerySpec,
) {
    let full_alice_req = hr_auth_request(
        pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let mut deny_spec = base_policy.to_spec();
    deny_spec.grants.push(ReleaseGrant {
        grant_id: "grant-deny-zip-prefix".to_owned(),
        effect: GrantEffect::Deny,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::FullDisclosure,
        principals: BTreeSet::from(["analyst.alice".to_owned()]),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
        allowed_fields: BTreeSet::from(["zip_prefix".to_owned()]),
        allowed_relationships: BTreeSet::new(),
        allowed_output_shapes: BTreeSet::new(),
        allowed_templates: BTreeSet::new(),
        distribution_conditions: BTreeSet::new(),
    });
    let mut deny_registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    deny_registry
        .register_policy(ReleasePolicy::from_spec(deny_spec).expect("valid deny policy"))
        .expect("registers");
    let deny_dec = classifier
        .evaluate(
            pair,
            &ReleaseAuthorizer::new(deny_registry),
            &full_alice_req,
            omitted_protected_cand,
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert_eq!(deny_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        deny_dec.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::AuthorityReason(AuthReason::ExplicitGrantDeny { grant_id })
                if grant_id == "grant-deny-zip-prefix"
        )),
        "explicit Deny grant must trigger even when omitted from requested_fields: {:?}",
        deny_dec.deny_reasons()
    );
}

fn assert_bs1_restricted_aggregate(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let mut ra_spec = base_policy.to_spec();
    ra_spec.restricted_aggregate =
        Some(RestrictedAggregateRules::new(5, ContributionBounds::new(0, 100).unwrap()).unwrap());
    ra_spec.grants.push(ReleaseGrant {
        grant_id: "grant-clinic-restricted-agg".to_owned(),
        effect: GrantEffect::Allow,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::RestrictedAggregate,
        principals: BTreeSet::from(["analyst.alice".to_owned()]),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
        allowed_fields: BTreeSet::from(["visit_count".to_owned()]),
        allowed_relationships: BTreeSet::new(),
        allowed_output_shapes: BTreeSet::from(["bundle.portable/v1".to_owned()]),
        allowed_templates: BTreeSet::from(["template.hr-table/v1".to_owned()]),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
    });
    let mut ra_registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    ra_registry
        .register_policy(ReleasePolicy::from_spec(ra_spec).expect("valid RA policy"))
        .expect("registers");
    let ra_cand = CandidateQuerySpec {
        dataset_id: "ClinicRestrictedBypass".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![
                projected("visit_count", "visit_count", SemanticType::ExactInt),
                projected("leaked_zip", "zip_prefix", SemanticType::String),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let mut ra_request =
        hr_auth_request(pair, "analyst.alice", "ClinicRoster", &["visit_count"], &[]);
    ra_request.mode = ReleaseMode::RestrictedAggregate;
    let staged_c = AtomicUsize::new(0);
    let outcome_c = evaluate_disclosure_before_staging(
        &classifier,
        pair,
        &ReleaseAuthorizer::new(ra_registry),
        &ra_request,
        &ra_cand,
        &DisclosureContext::default(),
        |_| {
            staged_c.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        },
    )
    .expect("classifies")
    .expect("no staging err");
    assert_eq!(staged_c.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            outcome_c,
            DisclosurePreStagingOutcome::Blocked { ref decision }
                if decision.verdict() == ReleaseVerdict::Deny
        ),
        "omitted protected field must Deny in RestrictedAggregate: {outcome_c:?}"
    );
}

/// Regression (BS-1): Omitted `Protected` projected fields, explicit `Deny` targets,
/// `SurfaceAttachment` dependencies, and non-exportable `Public` fields must never bypass
/// `evaluate` / `evaluate_disclosure_before_staging` in `FullDisclosure`,
/// `RestrictedAggregate`, or `PublicMaterial`.
#[test]
fn bs1_undeclared_denied_and_non_exportable_dependencies_cannot_bypass_authorization() {
    let (pair, base_policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let omitted_protected_cand =
        assert_bs1_full_disclosure_and_surface(classifier, &pair, &authorizer);
    assert_bs1_explicit_deny(classifier, &pair, &base_policy, &omitted_protected_cand);
    assert_bs1_restricted_aggregate(classifier, &pair, &base_policy);

    let mut non_exp_spec = base_policy.to_spec();
    non_exp_spec.exportable_fields.remove("public_ward");
    let mut non_exp_registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    non_exp_registry
        .register_policy(ReleasePolicy::from_spec(non_exp_spec).expect("valid policy"))
        .expect("registers");
    let non_exp_pub_cand = CandidateQuerySpec {
        dataset_id: "ClinicNonExportablePublic".to_owned(),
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
    let pub_req = clinic_public_auth_request(&pair, &["display_name"]);
    let staged_d = AtomicUsize::new(0);
    let outcome_d = evaluate_disclosure_before_staging(
        &classifier,
        &pair,
        &ReleaseAuthorizer::new(non_exp_registry),
        &pub_req,
        &non_exp_pub_cand,
        &DisclosureContext::default(),
        |_| {
            staged_d.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        },
    )
    .expect("classifies")
    .expect("no staging err");
    assert_eq!(staged_d.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            outcome_d,
            DisclosurePreStagingOutcome::Blocked { ref decision }
                if decision.verdict() == ReleaseVerdict::Deny
                    && decision.deny_reasons().iter().any(|r| matches!(
                        r,
                        DisclosureReason::AuthorityReason(AuthReason::FieldNotAuthorized { .. })
                    ))
        ),
        "non-exportable public field must Deny in PublicMaterial: {outcome_d:?}"
    );
}

/// Regression (BS-2): `SurfaceAttachment` with empty `source_fields` must classify
/// `effective_classification` from `explicit_roles` / `unclassified` and enforce
/// `Deny` in `PublicMaterial` and `Review` for `Unknown`.
#[test]
fn bs2_surface_attachment_explicit_roles_enforced_with_empty_source_fields() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    // Sensitive explicit role with empty source_fields -> Protected + Deny in PublicMaterial.
    let sensitive_surface_cand = CandidateQuerySpec {
        dataset_id: "ClinicSensitiveSurfaceOnly".to_owned(),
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
            logical_location: "hover.sensitive_badge".to_owned(),
            surface_kind: SurfaceKind::HoverCard,
            source_fields: BTreeSet::new(),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::from([EvidenceRole::Sensitive]),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };
    let pub_req = clinic_public_auth_request(&pair, &["display_name"]);
    let dec_sens = classifier
        .evaluate(
            &pair,
            &authorizer,
            &pub_req,
            &sensitive_surface_cand,
            &empty_ctx,
        )
        .expect("classifies");
    let surf_entry = dec_sens
        .inventory()
        .entries()
        .get("hover.sensitive_badge")
        .expect("surface entry exists");
    assert_eq!(
        surf_entry.effective_classification,
        FieldClassification::Protected
    );
    assert_eq!(
        dec_sens.verdict(),
        ReleaseVerdict::Deny,
        "sensitive empty-source surface must Deny in PublicMaterial"
    );

    // Unknown explicit role with empty source_fields -> Unknown + Review in FullDisclosure.
    let unknown_surface_cand = CandidateQuerySpec {
        dataset_id: "ClinicUnknownSurfaceOnly".to_owned(),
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
            logical_location: "notes.unknown_only".to_owned(),
            surface_kind: SurfaceKind::BranchNote,
            source_fields: BTreeSet::new(),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::from([EvidenceRole::Unknown]),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };
    let full_req = hr_auth_request(
        &pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let dec_unk = classifier
        .evaluate(
            &pair,
            &authorizer,
            &full_req,
            &unknown_surface_cand,
            &empty_ctx,
        )
        .expect("classifies");
    let unk_entry = dec_unk
        .inventory()
        .entries()
        .get("notes.unknown_only")
        .expect("unknown surface entry exists");
    assert_eq!(
        unk_entry.effective_classification,
        FieldClassification::Unknown
    );
    assert_eq!(dec_unk.verdict(), ReleaseVerdict::Review);
}

/// Regression (BS-3): Hidden Filter/Sort/Limit/Group associations must not be dropped when
/// the same source field is also a `HiddenJoinDependency` key.
#[test]
fn bs3_hidden_predicate_and_sort_not_dropped_when_field_is_also_join_key() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    let cand = CandidateQuerySpec {
        dataset_id: "OrdersJoinedAndFilteredOnBuyer".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("Order")),
                predicate: Expr::IsNull {
                    input: Box::new(field_expr("buyer", SemanticType::String)),
                    negated: true,
                },
            }),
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

    let req = order_auth_request(
        &pair,
        "analyst.linkage_lead",
        ReleaseMode::FullDisclosure,
        &["purchase"],
    );
    let dec = classifier
        .evaluate(&pair, &authorizer, &req, &cand, &empty_ctx)
        .expect("classifies");

    assert!(
        dec.inventory().associations().values().any(|a| {
            a.kind == AssociationKind::HiddenPredicateSelection
                && a.source_fields
                    .contains(&SourceFieldRef::new("Order", "buyer"))
        }),
        "HiddenPredicateSelection must be preserved even when Order.buyer is also a join key: {:?}",
        dec.inventory().associations().keys().collect::<Vec<_>>()
    );
    assert_eq!(
        dec.verdict(),
        ReleaseVerdict::Deny,
        "ungranted HiddenPredicateSelection on join key must Deny"
    );
}

/// Regression (BS-4): `pseudonym_domains` must include `exposed_domains` alongside
/// `Pseudonym` `StableReference` domains so hidden pseudonymous domains still trigger
/// cross-release `SharedTokenLinkage`.
#[test]
fn bs4_pseudonym_domains_includes_exposed_domains_alongside_stable_pseudonyms() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();

    // Candidate exposes BOTH a projected pseudonym (`WorkerDepartment.worker_token` in
    // `hr.worker/v1`, populating `stable_references`) AND a hidden surface dependency on
    // `BadgeDirectory.badge_alias` (`hr.badge/v1`, populating `exposed_domains` without a
    // `Pseudonym` StableReference).
    let cand = CandidateQuerySpec {
        dataset_id: "WorkerDepartment".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("WorkerDepartment")),
            fields: vec![
                projected("worker_token", "worker_token", SemanticType::String),
                projected("department", "department", SemanticType::String),
            ],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: vec![SurfaceAttachment {
            logical_location: "lineage.badge_link".to_owned(),
            surface_kind: SurfaceKind::Explanation,
            source_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };

    let prior_badge = PriorReleaseSummary {
        release_id: "rel-badge-prior".to_owned(),
        dataset_id: "BadgeDirectory".to_owned(),
        exposed_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
        exposed_quasi_fields: BTreeSet::new(),
        exposed_domains: BTreeSet::from(["hr.badge/v1".to_owned()]),
        stable_references: BTreeSet::from([StableReference {
            kind: StableReferenceKind::Pseudonym,
            domain: "hr.badge/v1".to_owned(),
            label: "badge_alias".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
        }]),
    };

    let ctx = DisclosureContext {
        prior_releases: vec![prior_badge],
        ..DisclosureContext::default()
    };
    let req = hr_auth_request(
        &pair,
        "analyst.alice",
        "WorkerDepartment",
        &["worker_token", "department"],
        &["assoc.stable_ref.pseudonym.hr.worker/v1.WorkerDepartment"],
    );
    let dec = classifier
        .evaluate(&pair, &authorizer, &req, &cand, &ctx)
        .expect("classifies");

    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        dec.inventory().associations().values().any(|a| {
            a.kind == AssociationKind::SharedTokenLinkage
                && a.identity_domains.contains("hr.badge/v1")
        }),
        "exposed_domains must not be skipped when stable_references already has another pseudonym: {:?}",
        dec.inventory().associations().keys().collect::<Vec<_>>()
    );
}

/// Regression (BS-7): `merge_classification(Protected, Unknown)` must not mask `Unknown`
/// on `FieldProvenance` or join `AssociationRecord`.
#[test]
fn bs7_merge_classification_does_not_mask_unknown_with_protected() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    // Projected `zip_prefix` (Protected) + hidden filter on `mystery_flag` (Unknown)
    // AND hidden join combining `Order.buyer` (Protected) with `ClinicRoster.mystery_flag` (Unknown).
    let cand = CandidateQuerySpec {
        dataset_id: "ClinicProtectedPlusUnknown".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("ClinicRoster")),
                predicate: Expr::IsNull {
                    input: Box::new(field_expr("mystery_flag", SemanticType::String)),
                    negated: true,
                },
            }),
            fields: vec![projected("postal", "zip_prefix", SemanticType::String)],
        }),
        hidden_joins: vec![HiddenJoinDependency {
            relationship_name: None,
            left_key: vec![
                SourceFieldRef::new("ClinicRoster", "record_id"),
                SourceFieldRef::new("ClinicRoster", "mystery_flag"),
            ],
            right_key: vec![SourceFieldRef::new("Customer", "id")],
            target_relation: "Customer".to_owned(),
            presence_only: true,
        }],
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let req = hr_auth_request(
        &pair,
        "analyst.alice",
        "ClinicRoster",
        &["zip_prefix", "mystery_flag"],
        &[],
    );
    let dec = classifier
        .evaluate(&pair, &authorizer, &req, &cand, &empty_ctx)
        .expect("classifies");

    let entry = dec
        .inventory()
        .entry_by_alias("postal")
        .expect("postal entry present");
    assert_eq!(
        entry.effective_classification,
        FieldClassification::Unknown,
        "Protected must not mask Unknown on FieldProvenance"
    );

    let join_assoc = dec
        .inventory()
        .associations()
        .values()
        .find(|a| a.kind == AssociationKind::JoinMembership)
        .expect("join association present");
    assert_eq!(
        join_assoc.effective_classification,
        FieldClassification::Unknown,
        "Protected must not mask Unknown on join AssociationRecord"
    );
    assert!(join_assoc.unclassified);
}

fn commitment_candidate(
    dataset_id: &str,
    field: &str,
    domain: &str,
    label_prefix: &str,
) -> CandidateQuerySpec {
    let make_ref = |idx: u8, fp: &str| StableReference {
        kind: StableReferenceKind::RowHash,
        domain: domain.to_owned(),
        label: format!("{label_prefix}_{idx}"),
        value_fingerprint: Some(fp.to_owned()),
        source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", field)]),
    };
    CandidateQuerySpec {
        dataset_id: dataset_id.to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected(field, field, SemanticType::String)],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: vec![make_ref(1, "fp-111"), make_ref(2, "fp-222")],
    }
}

/// Regression (BS-8): `detect_shared_commitments` must be pair-order invariant, include both
/// domains in `identity_domains`, and distinguish multiple commitments by matched fingerprint.
#[test]
fn bs8_shared_commitments_order_invariant_and_distinct_fingerprints_preserved() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();
    let cand_a = commitment_candidate("DatasetAlpha", "display_name", "dom.z_side/v1", "h");
    let cand_b = commitment_candidate("DatasetBeta", "public_ward", "dom.a_side/v1", "other_h");
    let req = clinic_public_auth_request(&pair, &["display_name", "public_ward"]);

    let dec_ab = classifier
        .evaluate_multi_dataset(
            &pair,
            &authorizer,
            &req,
            "pkg-commitments",
            &[cand_a.clone(), cand_b.clone()],
            &empty_ctx,
        )
        .expect("ab classifies");
    let dec_ba = classifier
        .evaluate_multi_dataset(
            &pair,
            &authorizer,
            &req,
            "pkg-commitments",
            &[cand_b, cand_a],
            &empty_ctx,
        )
        .expect("ba classifies");

    let shared_ab: Vec<_> = dec_ab
        .inventory()
        .associations()
        .values()
        .filter(|a| a.kind == AssociationKind::SharedCommitmentLinkage)
        .collect();
    let shared_ba: Vec<_> = dec_ba
        .inventory()
        .associations()
        .values()
        .filter(|a| a.kind == AssociationKind::SharedCommitmentLinkage)
        .collect();

    assert_eq!(shared_ab.len(), 2, "both fingerprints must be preserved");
    assert_eq!(
        shared_ab
            .iter()
            .map(|a| a.association_id.as_str())
            .collect::<Vec<_>>(),
        shared_ba
            .iter()
            .map(|a| a.association_id.as_str())
            .collect::<Vec<_>>(),
        "shared commitment association_ids must be invariant to dataset pair order"
    );
    for assoc in &shared_ab {
        assert!(assoc.identity_domains.contains("dom.a_side/v1"));
        assert!(assoc.identity_domains.contains("dom.z_side/v1"));
    }
    assert!(
        shared_ab
            .iter()
            .any(|a| a.association_id.contains("fp-111"))
    );
    assert!(
        shared_ab
            .iter()
            .any(|a| a.association_id.contains("fp-222"))
    );
}

fn assert_bs11_denied_classified_relationship(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let mut deny_rel_spec = base_policy.to_spec();
    deny_rel_spec.grants.push(ReleaseGrant {
        grant_id: "grant-deny-purchase-rel".to_owned(),
        effect: GrantEffect::Deny,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::FullDisclosure,
        principals: BTreeSet::from(["analyst.linkage_lead".to_owned()]),
        audience: "audience.commerce-ops".to_owned(),
        purpose: "purpose.order-summary".to_owned(),
        destination: "dest.ops-drop".to_owned(),
        operations: BTreeSet::from(["export_summary".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["Order".to_owned()]),
        allowed_fields: BTreeSet::new(),
        allowed_relationships: BTreeSet::from(["purchase".to_owned()]),
        allowed_output_shapes: BTreeSet::new(),
        allowed_templates: BTreeSet::new(),
        distribution_conditions: BTreeSet::new(),
    });
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(ReleasePolicy::from_spec(deny_rel_spec).expect("valid policy"))
        .expect("registers");
    let authorizer = ReleaseAuthorizer::new(registry);

    let joined_cand = CandidateQuerySpec {
        dataset_id: "OrdersDeniedPurchaseRel".to_owned(),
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
    // Caller omits "purchase" from requested_relationships even though an Allow grant covers it.
    let omit_rel_req = order_auth_request(
        pair,
        "analyst.linkage_lead",
        ReleaseMode::FullDisclosure,
        &[],
    );
    let staged = AtomicUsize::new(0);
    let outcome = evaluate_disclosure_before_staging(
        &classifier,
        pair,
        &authorizer,
        &omit_rel_req,
        &joined_cand,
        &DisclosureContext::default(),
        |_| {
            staged.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        },
    )
    .expect("classifies")
    .expect("no staging err");
    assert_eq!(staged.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            outcome,
            DisclosurePreStagingOutcome::Blocked { ref decision }
                if decision.verdict() == ReleaseVerdict::Deny
                    && decision.deny_reasons().iter().any(|r| matches!(
                        r,
                        DisclosureReason::AuthorityReason(AuthReason::ExplicitGrantDeny { grant_id })
                            if grant_id == "grant-deny-purchase-rel"
                    ))
        ),
        "relationship-scoped Deny grant must block even when caller omits relationship: {outcome:?}"
    );
}

fn assert_bs11_unclassified_denied_vs_review(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let mut spec = base_policy.to_spec();
    spec.grants.push(ReleaseGrant {
        grant_id: "grant-deny-unclassified-rel".to_owned(),
        effect: GrantEffect::Deny,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::FullDisclosure,
        principals: BTreeSet::from(["analyst.alice".to_owned()]),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
        allowed_fields: BTreeSet::new(),
        allowed_relationships: BTreeSet::from(["unclassified_blocked_rel".to_owned()]),
        allowed_output_shapes: BTreeSet::new(),
        allowed_templates: BTreeSet::new(),
        distribution_conditions: BTreeSet::new(),
    });
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(ReleasePolicy::from_spec(spec).expect("valid policy"))
        .expect("registers");
    let authorizer = ReleaseAuthorizer::new(registry);

    let make_unclassified = |label: &str| CandidateQuerySpec {
        dataset_id: format!("ClinicUnclassified_{label}"),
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
            logical_location: "notes.unclassified_rel".to_owned(),
            surface_kind: SurfaceKind::BranchNote,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "display_name")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::from([EvidenceRole::Unknown]),
            association_label: Some(label.to_owned()),
            unclassified: true,
        }],
        stable_references: Vec::new(),
    };

    let req = hr_auth_request(
        pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let denied = classifier
        .evaluate(
            pair,
            &authorizer,
            &req,
            &make_unclassified("unclassified_blocked_rel"),
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert_eq!(
        denied.verdict(),
        ReleaseVerdict::Deny,
        "explicit Deny on unclassified association label must win over Review: deny={:?}, review={:?}",
        denied.deny_reasons(),
        denied.review_reasons()
    );
    assert!(denied.deny_reasons().iter().any(|r| matches!(
        r,
        DisclosureReason::AuthorityReason(AuthReason::ExplicitGrantDeny { grant_id })
            if grant_id == "grant-deny-unclassified-rel"
    )));

    // Ordinary unclassified association not matched by any Deny grant must still yield Review.
    let review = classifier
        .evaluate(
            pair,
            &authorizer,
            &req,
            &make_unclassified("unclassified_ungranted_rel"),
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert_eq!(
        review.verdict(),
        ReleaseVerdict::Review,
        "non-denied unclassified association must remain Review: deny={:?}, review={:?}",
        review.deny_reasons(),
        review.review_reasons()
    );
}

fn clinic_hr_allow_grant(pair: &CheckedCatalogPair, id: &str, rels: &[&str]) -> ReleaseGrant {
    ReleaseGrant {
        grant_id: id.to_owned(),
        effect: GrantEffect::Allow,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::FullDisclosure,
        principals: BTreeSet::from(["analyst.alice".to_owned()]),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
        allowed_fields: BTreeSet::from(["display_name".to_owned()]),
        allowed_relationships: rels.iter().map(|s| (*s).to_owned()).collect(),
        allowed_output_shapes: BTreeSet::from(["bundle.portable/v1".to_owned()]),
        allowed_templates: BTreeSet::from(["template.hr-table/v1".to_owned()]),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
    }
}

fn dual_rel_clinic_candidate() -> CandidateQuerySpec {
    let make_surface = |loc: &str, rel: &str| SurfaceAttachment {
        logical_location: loc.to_owned(),
        surface_kind: SurfaceKind::Explanation,
        source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "display_name")]),
        stable_references: BTreeSet::new(),
        explicit_roles: BTreeSet::new(),
        association_label: Some(rel.to_owned()),
        unclassified: false,
    };
    CandidateQuerySpec {
        dataset_id: "ClinicDualRelationships".to_owned(),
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
            make_surface("explanations.alpha", "rel_alpha"),
            make_surface("explanations.beta", "rel_beta"),
        ],
        stable_references: Vec::new(),
    }
}

fn assert_bs11_split_grant_relationship_union_blocked(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let mut split_spec = base_policy.to_spec();
    split_spec
        .exportable_relationships
        .insert("rel_alpha".to_owned());
    split_spec
        .exportable_relationships
        .insert("rel_beta".to_owned());
    split_spec.grants.push(clinic_hr_allow_grant(
        pair,
        "grant-split-alpha",
        &["rel_alpha"],
    ));
    split_spec.grants.push(clinic_hr_allow_grant(
        pair,
        "grant-split-beta",
        &["rel_beta"],
    ));

    let mut split_registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    split_registry
        .register_policy(ReleasePolicy::from_spec(split_spec.clone()).expect("valid policy"))
        .expect("registers");
    let split_authorizer = ReleaseAuthorizer::new(split_registry);

    let dual_rel_cand = dual_rel_clinic_candidate();
    let req = hr_auth_request(
        pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let staged = AtomicUsize::new(0);
    let outcome = evaluate_disclosure_before_staging(
        &classifier,
        pair,
        &split_authorizer,
        &req,
        &dual_rel_cand,
        &DisclosureContext::default(),
        |_| {
            staged.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        },
    )
    .expect("classifies")
    .expect("no staging err");
    assert_eq!(staged.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            outcome,
            DisclosurePreStagingOutcome::Blocked { ref decision }
                if decision.verdict() == ReleaseVerdict::Deny
                    && decision.deny_reasons().iter().any(|r| matches!(
                        r,
                        DisclosureReason::AuthorityReason(AuthReason::MissingExportGrant)
                    ))
        ),
        "split Allow grants must never be unioned when caller omits relationships: {outcome:?}"
    );

    // Positive control: a single grant covering both rel_alpha and rel_beta yields Allow.
    split_spec.grants.push(clinic_hr_allow_grant(
        pair,
        "grant-combined-ab",
        &["rel_alpha", "rel_beta"],
    ));
    let mut combined_registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    combined_registry
        .register_policy(ReleasePolicy::from_spec(split_spec).expect("valid policy"))
        .expect("registers");
    let combined_dec = classifier
        .evaluate(
            pair,
            &ReleaseAuthorizer::new(combined_registry),
            &req,
            &dual_rel_cand,
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert_eq!(
        combined_dec.verdict(),
        ReleaseVerdict::Allow,
        "single grant covering both relationships must Allow: deny={:?}, review={:?}",
        combined_dec.deny_reasons(),
        combined_dec.review_reasons()
    );
}

/// Regression (BS-11): Explicit relationship-scoped `Deny` grants and split-grant relationship
/// unions must not be bypassed when the caller omits discovered relationships from
/// `auth_request.requested_relationships`, while non-denied unclassified associations stay `Review`.
#[test]
fn bs11_undeclared_denied_and_split_grant_relationships_cannot_bypass_authorization() {
    let (pair, base_policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    assert_bs11_denied_classified_relationship(classifier, &pair, &base_policy);
    assert_bs11_unclassified_denied_vs_review(classifier, &pair, &base_policy);
    assert_bs11_split_grant_relationship_union_blocked(classifier, &pair, &base_policy);
}

fn plain_clinic_query_candidate(dataset_id: &str, root: QueryNode) -> CandidateQuerySpec {
    CandidateQuerySpec {
        dataset_id: dataset_id.to_owned(),
        query: wrap_query(root),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    }
}

/// Regression (BLIND-1): `Sort` breaks ties across all input columns via canonical tie keys,
/// and unordered `Limit` depends on all input columns; projecting away protected columns AFTER
/// `Sort` or unordered `Limit` must Deny in `PublicMaterial`, whereas projecting them away
/// BEFORE `Sort` / `Limit` still Allows.
#[test]
fn blind1_sort_tiebreaker_and_unordered_limit_propagate_hidden_input_columns() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();
    let pub_req = clinic_public_auth_request(&pair, &["display_name"]);
    let sort_by_name = |input: QueryNode| QueryNode::Sort {
        input: Box::new(input),
        keys: vec![SortKey {
            expr: field_expr("display_name", SemanticType::String),
            direction: SortDirection::Asc,
            nulls: NullsOrder::Last,
        }],
    };
    let proj_name = |input: QueryNode| QueryNode::Project {
        input: Box::new(input),
        fields: vec![projected(
            "display_name",
            "display_name",
            SemanticType::String,
        )],
    };

    // 1. Project([display_name]) -> Sort([display_name ASC]) -> Scan(ClinicRoster):
    let sort_over_full_scan = plain_clinic_query_candidate(
        "ClinicSortTieLeak",
        proj_name(sort_by_name(scan_node("ClinicRoster"))),
    );
    let sort_dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &pub_req,
            &sort_over_full_scan,
            &empty_ctx,
        )
        .expect("sort classifies");
    assert_eq!(sort_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        sort_dec
            .inventory()
            .entry_by_alias("display_name")
            .expect("display_name entry")
            .hidden_dependencies
            .contains(&SourceFieldRef::new("ClinicRoster", "diagnosis_code"))
    );

    // 2. Project([display_name]) -> Limit(1) -> Scan(ClinicRoster) (unordered Limit):
    let unordered_limit = plain_clinic_query_candidate(
        "ClinicUnorderedLimitLeak",
        proj_name(QueryNode::Limit {
            input: Box::new(scan_node("ClinicRoster")),
            count: 1,
        }),
    );
    let limit_dec = classifier
        .evaluate(&pair, &authorizer, &pub_req, &unordered_limit, &empty_ctx)
        .expect("unordered limit classifies");
    assert_eq!(limit_dec.verdict(), ReleaseVerdict::Deny);

    // 3. Control: Sort([display_name ASC]) -> Project([display_name]) -> Scan(ClinicRoster):
    let sort_after_public_project = plain_clinic_query_candidate(
        "ClinicPublicOnlySort",
        sort_by_name(proj_name(scan_node("ClinicRoster"))),
    );
    let control_dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &pub_req,
            &sort_after_public_project,
            &empty_ctx,
        )
        .expect("public sort classifies");
    assert_eq!(
        control_dec.verdict(),
        ReleaseVerdict::Allow,
        "Sort after projecting away protected columns must Allow: deny={:?}, review={:?}",
        control_dec.deny_reasons(),
        control_dec.review_reasons()
    );
}

/// Regression (BLIND-2): Empty-schema `Project([])` and `Group([], [])` must retain hidden
/// filter and ordering dependencies (row-presence / row-count leakage) and never fail open.
#[test]
fn blind2_empty_project_and_empty_group_retain_hidden_filter_and_ordering_dependencies() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();
    let pub_req = clinic_public_auth_request(&pair, &["display_name"]);
    let full_req = hr_auth_request(
        &pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );

    let diag_filter = || QueryNode::Filter {
        input: Box::new(scan_node("ClinicRoster")),
        predicate: Expr::IsNull {
            input: Box::new(field_expr("diagnosis_code", SemanticType::String)),
            negated: true,
        },
    };

    let empty_project = CandidateQuerySpec {
        dataset_id: "ClinicEmptyProjectFilter".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(diag_filter()),
            fields: Vec::new(),
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let empty_group = CandidateQuerySpec {
        dataset_id: "ClinicEmptyGroupFilter".to_owned(),
        query: wrap_query(QueryNode::Group {
            input: Box::new(diag_filter()),
            keys: Vec::new(),
            measures: Vec::new(),
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let empty_project_sort = CandidateQuerySpec {
        dataset_id: "ClinicEmptyProjectSort".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Sort {
                input: Box::new(scan_node("ClinicRoster")),
                keys: vec![SortKey {
                    expr: field_expr("severity_rank", SemanticType::ExactInt),
                    direction: SortDirection::Desc,
                    nulls: NullsOrder::Last,
                }],
            }),
            fields: Vec::new(),
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };

    for (label, cand, req) in [
        ("empty_project_public", &empty_project, &pub_req),
        ("empty_project_full", &empty_project, &full_req),
        ("empty_group_public", &empty_group, &pub_req),
        ("empty_group_full", &empty_group, &full_req),
        ("empty_project_sort_public", &empty_project_sort, &pub_req),
    ] {
        let dec = classifier
            .evaluate(&pair, &authorizer, req, cand, &empty_ctx)
            .expect("empty schema classifies");
        assert_eq!(
            dec.verdict(),
            ReleaseVerdict::Deny,
            "{label} must Deny, not fail open: deny={:?}, review={:?}",
            dec.deny_reasons(),
            dec.review_reasons()
        );
        assert!(
            !dec.inventory().entries().is_empty(),
            "{label} must retain a presence_context entry"
        );
        assert!(
            !dec.inventory().associations().is_empty(),
            "{label} must emit hidden association records"
        );
    }
}

fn stable_ref_clinic_candidate(dataset_id: &str, sref: StableReference) -> CandidateQuerySpec {
    CandidateQuerySpec {
        dataset_id: dataset_id.to_owned(),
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
        stable_references: vec![sref],
    }
}

/// Regression (BLIND-3): `StableReference` must classify `source_fields` (never masking
/// `EvidenceRole::Unknown`) and enforce `PublicMaterial` protection even with empty `source_fields`
/// and a grant naming the stable-reference association.
#[test]
fn blind3_stable_reference_enforces_unknown_role_and_public_material_protection() {
    let (pair, base_policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    let unknown_sref_assoc = "assoc.stable_ref.row_hash.clinic.unknown_hash/v1.ClinicUnknownSref";
    let empty_pub_sref_assoc =
        "assoc.stable_ref.row_hash.clinic.empty_hash/v1.ClinicEmptySrefPublic";
    let mut spec = base_policy.to_spec();
    spec.exportable_relationships.extend([
        unknown_sref_assoc.to_owned(),
        empty_pub_sref_assoc.to_owned(),
    ]);
    for grant in &mut spec.grants {
        if grant.grant_id == "grant-clinic-full-no-pred" {
            grant
                .allowed_relationships
                .insert(unknown_sref_assoc.to_owned());
        }
        if grant.grant_id == "grant-public-clinic" {
            grant
                .allowed_relationships
                .insert(empty_pub_sref_assoc.to_owned());
        }
    }
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(ReleasePolicy::from_spec(spec).expect("valid policy"))
        .expect("registers");
    let authorizer = ReleaseAuthorizer::new(registry);

    let unknown_sref_cand = stable_ref_clinic_candidate(
        "ClinicUnknownSref",
        StableReference {
            kind: StableReferenceKind::RowHash,
            domain: "clinic.unknown_hash/v1".to_owned(),
            label: "hash_mystery".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "mystery_flag")]),
        },
    );
    let full_req = hr_auth_request(
        &pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name", "mystery_flag"],
        &[unknown_sref_assoc],
    );
    let dec_unknown = classifier
        .evaluate(
            &pair,
            &authorizer,
            &full_req,
            &unknown_sref_cand,
            &empty_ctx,
        )
        .expect("unknown sref classifies");
    assert_eq!(dec_unknown.verdict(), ReleaseVerdict::Review);
    assert!(
        dec_unknown
            .inventory()
            .associations()
            .get(unknown_sref_assoc)
            .is_some_and(
                |a| a.unclassified && a.effective_classification == FieldClassification::Unknown
            )
    );

    let empty_sref_pub_cand = stable_ref_clinic_candidate(
        "ClinicEmptySrefPublic",
        StableReference {
            kind: StableReferenceKind::RowHash,
            domain: "clinic.empty_hash/v1".to_owned(),
            label: "opaque_row_hash".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::new(),
        },
    );
    let mut pub_req = clinic_public_auth_request(&pair, &["display_name"]);
    pub_req
        .requested_relationships
        .insert(empty_pub_sref_assoc.to_owned());
    let dec_pub = classifier
        .evaluate(
            &pair,
            &authorizer,
            &pub_req,
            &empty_sref_pub_cand,
            &empty_ctx,
        )
        .expect("empty sref public classifies");
    assert_eq!(dec_pub.verdict(), ReleaseVerdict::Deny);
    assert!(dec_pub.deny_reasons().iter().any(|r| matches!(
        r,
        DisclosureReason::ProtectedDependencyInPublicMode {
            channel: DependencyChannel::StableReference,
            ..
        }
    )));
}

/// Regression (BLIND-6): Undeclared IR transformations (`rename`, `expression`, `agg_avg`, etc.)
/// must be propagated into `effective.requested_transformations` so callers cannot bypass
/// `ReleasePolicy.permitted_transformations` by declaring only `["identity"]`.
#[test]
fn blind6_undeclared_ir_transformation_cannot_bypass_permitted_transformations() {
    let (pair, base_policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    // Policy permits ONLY "identity" (not "rename", "expression", or "agg_avg").
    let mut strict_spec = base_policy.to_spec();
    strict_spec.permitted_transformations = BTreeSet::from(["identity".to_owned()]);
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(ReleasePolicy::from_spec(strict_spec).expect("valid strict policy"))
        .expect("registers");
    let strict_authorizer = ReleaseAuthorizer::new(registry);

    // 1. Query performs a `rename` (`display_name` -> `public_label`), while caller only declares ["identity"].
    let rename_cand = CandidateQuerySpec {
        dataset_id: "ClinicUndeclaredRename".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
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
    let mut identity_only_req = clinic_public_auth_request(&pair, &["display_name"]);
    identity_only_req.requested_transformations = BTreeSet::from(["identity".to_owned()]);
    let rename_dec = classifier
        .evaluate(
            &pair,
            &strict_authorizer,
            &identity_only_req,
            &rename_cand,
            &empty_ctx,
        )
        .expect("rename classifies");
    assert_eq!(rename_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        rename_dec.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::AuthorityReason(AuthReason::TransformationNotPermitted {
                transformation
            }) if transformation == "rename"
        )),
        "undeclared rename must trigger TransformationNotPermitted: {:?}",
        rename_dec.deny_reasons()
    );

    // 2. Query computes an unpermitted `Avg` aggregate over public `visit_count` while caller declares ["identity"].
    let avg_cand = CandidateQuerySpec {
        dataset_id: "ClinicUndeclaredAvg".to_owned(),
        query: wrap_query(QueryNode::Group {
            input: Box::new(scan_node("ClinicRoster")),
            keys: vec![GroupKey {
                alias: "public_ward".to_owned(),
                expr: field_expr("public_ward", SemanticType::String),
            }],
            measures: vec![Measure {
                alias: "avg_visits".to_owned(),
                op: AggregateOp::Avg,
                expr: Some(field_expr("visit_count", SemanticType::ExactInt)),
                semantic_type: SemanticType::ExactRational,
            }],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let mut avg_req = clinic_public_auth_request(&pair, &["public_ward", "visit_count"]);
    avg_req.requested_transformations = BTreeSet::from(["identity".to_owned()]);
    let avg_dec = classifier
        .evaluate(&pair, &strict_authorizer, &avg_req, &avg_cand, &empty_ctx)
        .expect("avg classifies");
    assert_eq!(avg_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        avg_dec.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::AuthorityReason(AuthReason::TransformationNotPermitted {
                transformation
            }) if transformation == "agg_avg"
        )),
        "undeclared agg_avg must trigger TransformationNotPermitted: {:?}",
        avg_dec.deny_reasons()
    );
}

/// Regression (CR-01): Multi-dataset batches with dotted dataset IDs and aliases must never
/// collide in `entries` and overwrite a protected entry with a later public entry.
#[test]
fn cr01_batch_location_dot_collision_cannot_overwrite_protected_entry() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let cand_protected = CandidateQuerySpec {
        dataset_id: "A".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected(
                "x.rows.col.y",
                "severity_rank",
                SemanticType::ExactInt,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let cand_public = CandidateQuerySpec {
        dataset_id: "A.rows.col.x".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected("y", "display_name", SemanticType::String)],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let req = clinic_public_auth_request(&pair, &["display_name"]);
    let dec = classifier
        .evaluate_multi_dataset(
            &pair,
            &authorizer,
            &req,
            "pkg-collision",
            &[cand_protected, cand_public],
            &DisclosureContext::default(),
        )
        .expect("batch classifies");
    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert_eq!(
        dec.inventory().entries().len(),
        2,
        "both dataset entries must survive without collision"
    );
}

/// Regression (CR-02): Attached surfaces must appear in `after_projection_graph().edges`.
#[test]
fn cr02_attached_surfaces_appear_in_after_projection_graph() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let cand = CandidateQuerySpec {
        dataset_id: "ClinicAttachedGraph".to_owned(),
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
            logical_location: "explanations.row_0".to_owned(),
            surface_kind: SurfaceKind::Explanation,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "diagnosis_code")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };
    let req = clinic_public_auth_request(&pair, &["display_name"]);
    let dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &req,
            &cand,
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert!(
        dec.inventory()
            .after_projection_graph()
            .edges
            .iter()
            .any(|edge| {
                edge.from == "ClinicRoster.diagnosis_code"
                    && edge.to == "explanations.row_0"
                    && edge.channel == DependencyChannel::Lineage
            }),
        "attached surface edge must be present in after_projection_graph: {:?}",
        dec.inventory().after_projection_graph().edges
    );
}

/// Regression (CR-03): Authorization scope must bind to the candidate's scanned relations so
/// a grant scoped to `WorkerDepartment` cannot authorize a query scanning `ClinicRoster`.
#[test]
fn cr03_relation_scope_mismatch_denied_even_when_field_name_allowed_in_other_scope() {
    let (pair, base_policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let mut spec = base_policy.to_spec();
    // Grant `display_name` ONLY under scope `WorkerDepartment` (NOT `ClinicRoster`).
    for grant in &mut spec.grants {
        if grant.grant_id == "grant-hr-marginal-dept" {
            grant.allowed_fields.insert("display_name".to_owned());
        }
    }
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(ReleasePolicy::from_spec(spec).expect("valid policy"))
        .expect("registers");
    let authorizer = ReleaseAuthorizer::new(registry);

    let clinic_cand = CandidateQuerySpec {
        dataset_id: "ClinicScopeMismatch".to_owned(),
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
    let wrong_scope_req = hr_auth_request(
        &pair,
        "analyst.alice",
        "WorkerDepartment",
        &["display_name"],
        &[],
    );
    let dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &wrong_scope_req,
            &clinic_cand,
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert_eq!(
        dec.verdict(),
        ReleaseVerdict::Deny,
        "grant scoped to WorkerDepartment must not allow scanning ClinicRoster"
    );
}

/// Regression (CR-04): Transformations on columns dropped after a Filter/Sort/Limit must be
/// preserved in `HiddenContext` and enforced against `permitted_transformations`.
#[test]
fn cr04_hidden_transformation_on_dropped_aggregate_enforces_permitted_transformations() {
    let (pair, base_policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let mut spec = base_policy.to_spec();
    spec.permitted_transformations = BTreeSet::from([
        "identity".to_owned(),
        "rename".to_owned(),
        "group_key".to_owned(),
    ]);
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(ReleasePolicy::from_spec(spec).expect("valid policy"))
        .expect("registers");
    let authorizer = ReleaseAuthorizer::new(registry);

    let cand = CandidateQuerySpec {
        dataset_id: "ClinicHiddenAvgFilter".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(QueryNode::Group {
                    input: Box::new(scan_node("ClinicRoster")),
                    keys: vec![GroupKey {
                        alias: "public_ward".to_owned(),
                        expr: field_expr("public_ward", SemanticType::String),
                    }],
                    measures: vec![Measure {
                        alias: "avg_visits".to_owned(),
                        op: AggregateOp::Avg,
                        expr: Some(field_expr("visit_count", SemanticType::ExactInt)),
                        semantic_type: SemanticType::ExactRational,
                    }],
                }),
                predicate: Expr::Compare {
                    cmp: CompareOp::Gt,
                    left: Box::new(Expr::AggregateRef {
                        alias: "avg_visits".to_owned(),
                        agg: AggregateOp::Avg,
                        semantic_type: SemanticType::ExactRational,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt("10".to_owned()),
                    }),
                },
            }),
            fields: vec![projected(
                "public_ward",
                "public_ward",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };
    let mut req = clinic_public_auth_request(&pair, &["public_ward", "visit_count"]);
    req.requested_transformations = BTreeSet::from(["identity".to_owned(), "group_key".to_owned()]);
    let dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &req,
            &cand,
            &DisclosureContext::default(),
        )
        .expect("classifies");
    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        dec.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::AuthorityReason(AuthReason::TransformationNotPermitted {
                transformation
            }) if transformation == "agg_avg"
        )),
        "dropped Avg column used in Filter must still trigger TransformationNotPermitted: {:?}",
        dec.deny_reasons()
    );
}

/// Regression (CR-05 & CR-06): Repeated cross-release quasi associations must merge
/// `linked_datasets` (order-invariant), and quasi fields must be identified individually
/// rather than tainting co-located public fields on the same surface.
#[test]
fn cr05_cr06_quasi_merges_linked_datasets_and_tracks_individual_quasi_fields() {
    let (pair, _policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();

    // CR-06: Surface combining public `department` + quasi `work_region` must NOT put `department`
    // into exposed_quasi_fields or `assoc.quasi.*`.
    let mixed_surface_cand = CandidateQuerySpec {
        dataset_id: "WorkerDeptMixedSurface".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("WorkerDepartment")),
            fields: vec![projected(
                "worker_token",
                "worker_token",
                SemanticType::String,
            )],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: vec![SurfaceAttachment {
            logical_location: "explanations.dept_region".to_owned(),
            surface_kind: SurfaceKind::Explanation,
            source_fields: BTreeSet::from([
                SourceFieldRef::new("WorkerDepartment", "department"),
                SourceFieldRef::new("WorkerDepartment", "work_region"),
            ]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };
    let mixed_inv = classifier
        .classify_candidate(&pair, &mixed_surface_cand, &DisclosureContext::default())
        .expect("mixed classifies");
    let mixed_summary = PriorReleaseSummary::from_inventory("rel-mixed", &mixed_inv);
    assert!(
        mixed_summary
            .exposed_quasi_fields
            .contains(&SourceFieldRef::new("WorkerDepartment", "work_region"))
    );
    assert!(
        !mixed_summary
            .exposed_quasi_fields
            .contains(&SourceFieldRef::new("WorkerDepartment", "department")),
        "public field must not be classified as quasi in PriorReleaseSummary"
    );

    // CR-05: Candidate A linked to BOTH prior B and prior C with same quasi field set must
    // preserve all 3 datasets in `linked_datasets`, independent of prior order.
    let prior_comp = |ds: &str| PriorReleaseSummary {
        release_id: format!("rel-{ds}"),
        dataset_id: ds.to_owned(),
        exposed_fields: BTreeSet::from([SourceFieldRef::new("WorkerCompensation", "hire_year")]),
        exposed_quasi_fields: BTreeSet::from([SourceFieldRef::new(
            "WorkerCompensation",
            "hire_year",
        )]),
        exposed_domains: BTreeSet::from(["hr.worker/v1".to_owned()]),
        stable_references: BTreeSet::from([StableReference {
            kind: StableReferenceKind::Pseudonym,
            domain: "hr.worker/v1".to_owned(),
            label: "staff_ref".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("WorkerCompensation", "staff_ref")]),
        }]),
    };
    let inv_bc = classifier
        .classify_candidate(
            &pair,
            &mixed_surface_cand,
            &DisclosureContext {
                prior_releases: vec![prior_comp("PriorB"), prior_comp("PriorC")],
                ..DisclosureContext::default()
            },
        )
        .expect("bc classifies");
    let inv_cb = classifier
        .classify_candidate(
            &pair,
            &mixed_surface_cand,
            &DisclosureContext {
                prior_releases: vec![prior_comp("PriorC"), prior_comp("PriorB")],
                ..DisclosureContext::default()
            },
        )
        .expect("cb classifies");
    let expected_id = "assoc.quasi.WorkerCompensation.hire_year+WorkerDepartment.work_region";
    let q_bc = inv_bc
        .associations()
        .get(expected_id)
        .expect("canonical quasi assoc without public department");
    let q_cb = inv_cb
        .associations()
        .get(expected_id)
        .expect("canonical quasi assoc reversed");
    assert_eq!(
        q_bc.linked_datasets,
        BTreeSet::from([
            "PriorB".to_owned(),
            "PriorC".to_owned(),
            "WorkerDeptMixedSurface".to_owned(),
        ])
    );
    assert_eq!(q_bc.linked_datasets, q_cb.linked_datasets);
    assert_eq!(inv_bc.inventory_digest(), inv_cb.inventory_digest());
}

/// Regression (CR-07 & CR-08): A commitment (`RowHash`) sharing a domain with a surface-exposed
/// token field (`BadgeDirectory.badge_alias` -> `hr.badge/v1`) must NOT suppress cross-release
/// `SharedTokenLinkage` against a prior release holding a `Pseudonym` in `hr.badge/v1`.
#[test]
fn cr07_cr08_token_domain_preserved_alongside_same_domain_commitment_and_indexed() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();

    let cand = CandidateQuerySpec {
        dataset_id: "ClinicBadgeSurfacePlusRowHash".to_owned(),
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
            logical_location: "explanations.badge".to_owned(),
            surface_kind: SurfaceKind::Explanation,
            source_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        }],
        stable_references: vec![StableReference {
            kind: StableReferenceKind::RowHash,
            domain: "hr.badge/v1".to_owned(),
            label: "badge_row_hash".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
        }],
    };
    let prior_badge = PriorReleaseSummary {
        release_id: "rel-badge-prior".to_owned(),
        dataset_id: "BadgeDirectory".to_owned(),
        exposed_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
        exposed_quasi_fields: BTreeSet::new(),
        exposed_domains: BTreeSet::from(["hr.badge/v1".to_owned()]),
        stable_references: BTreeSet::from([StableReference {
            kind: StableReferenceKind::Pseudonym,
            domain: "hr.badge/v1".to_owned(),
            label: "badge_alias".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
        }]),
    };
    let req = hr_auth_request(
        &pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let dec = classifier
        .evaluate(
            &pair,
            &authorizer,
            &req,
            &cand,
            &DisclosureContext {
                prior_releases: vec![prior_badge],
                ..DisclosureContext::default()
            },
        )
        .expect("classifies");
    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        dec.inventory().associations().values().any(|a| {
            a.kind == AssociationKind::SharedTokenLinkage
                && a.identity_domains.contains("hr.badge/v1")
        }),
        "RowHash in hr.badge/v1 must not suppress SharedTokenLinkage: {:?}",
        dec.inventory().associations().keys().collect::<Vec<_>>()
    );
}

fn f1_multi_scope_authorizer(
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
    extra_deny: ReleaseGrant,
) -> ReleaseAuthorizer {
    let mut spec = base_policy.to_spec();
    spec.grants.push(ReleaseGrant {
        grant_id: "grant-multi-scope-worker-clinic".to_owned(),
        effect: GrantEffect::Allow,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::FullDisclosure,
        principals: BTreeSet::from(["analyst.linkage_lead".to_owned()]),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["WorkerDepartment".to_owned(), "ClinicRoster".to_owned()]),
        allowed_fields: BTreeSet::from([
            "display_name".to_owned(),
            "ClinicRoster.diagnosis_code".to_owned(),
        ]),
        allowed_relationships: BTreeSet::from(["clinic_diagnosis_cohort".to_owned()]),
        allowed_output_shapes: BTreeSet::from(["bundle.portable/v1".to_owned()]),
        allowed_templates: BTreeSet::from(["template.hr-table/v1".to_owned()]),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
    });
    spec.grants.push(extra_deny);
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(ReleasePolicy::from_spec(spec).expect("valid policy"))
        .expect("registers");
    ReleaseAuthorizer::new(registry)
}

fn f1_clinic_deny_grant(
    pair: &CheckedCatalogPair,
    grant_id: &str,
    fields: &[&str],
    rels: &[&str],
) -> ReleaseGrant {
    ReleaseGrant {
        grant_id: grant_id.to_owned(),
        effect: GrantEffect::Deny,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::FullDisclosure,
        principals: BTreeSet::from(["analyst.linkage_lead".to_owned()]),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
        allowed_fields: fields.iter().map(|s| (*s).to_owned()).collect(),
        allowed_relationships: rels.iter().map(|s| (*s).to_owned()).collect(),
        allowed_output_shapes: BTreeSet::new(),
        allowed_templates: BTreeSet::new(),
        distribution_conditions: BTreeSet::new(),
    }
}

fn assert_explicit_grant_deny(
    dec: &ken_bundle::publisher::DisclosureDecision,
    expected_grant_id: &str,
    context: &str,
) {
    assert_eq!(
        dec.verdict(),
        ReleaseVerdict::Deny,
        "{context}: expected Deny, got deny={:?}, review={:?}",
        dec.deny_reasons(),
        dec.review_reasons()
    );
    assert!(
        dec.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::AuthorityReason(AuthReason::ExplicitGrantDeny { grant_id })
                if grant_id == expected_grant_id
        )),
        "{context}: expected ExplicitGrantDeny({expected_grant_id}), got {:?}",
        dec.deny_reasons()
    );
}

fn assert_f1_unclassified_deny_prevails(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let unclass_cand = CandidateQuerySpec {
        dataset_id: "ClinicF1Unclassified".to_owned(),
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
            logical_location: "notes.clinic_unclassified".to_owned(),
            surface_kind: SurfaceKind::BranchNote,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "display_name")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::from([EvidenceRole::Unknown]),
            association_label: Some("unclassified_clinic_note".to_owned()),
            unclassified: true,
        }],
        stable_references: Vec::new(),
    };
    let unclass_auth = f1_multi_scope_authorizer(
        pair,
        base_policy,
        f1_clinic_deny_grant(
            pair,
            "grant-deny-clinic-unclassified",
            &[],
            &["unclassified_clinic_note"],
        ),
    );
    let unclass_req = hr_auth_request(
        pair,
        "analyst.linkage_lead",
        "WorkerDepartment",
        &["display_name"],
        &[],
    );
    let dec_unclass = classifier
        .evaluate(
            pair,
            &unclass_auth,
            &unclass_req,
            &unclass_cand,
            &DisclosureContext::default(),
        )
        .expect("unclassified deny classifies");
    assert_explicit_grant_deny(
        &dec_unclass,
        "grant-deny-clinic-unclassified",
        "unclassified assoc deny",
    );
}

/// Regression (F-1): A scoped `Deny` grant targeting a scanned relation with a bare field name,
/// canonical `association_id`, or unclassified association label must never be bypassed by
/// passing a different `req.scope` covered by a multi-scope `Allow` grant.
#[test]
fn f1_scoped_deny_grant_with_bare_field_or_association_id_cannot_be_bypassed_via_req_scope() {
    let (pair, base_policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();

    let pred_cand = CandidateQuerySpec {
        dataset_id: "ClinicF1ScopedDeny".to_owned(),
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
    let mut trusted_ctx = DisclosureContext::default();
    trusted_ctx.trusted_association_labels.insert(
        "assoc.predicate.ClinicRoster.display_name<-ClinicRoster.diagnosis_code".to_owned(),
        "clinic_diagnosis_cohort".to_owned(),
    );

    let spoofed_scope_req = hr_auth_request(
        &pair,
        "analyst.linkage_lead",
        "WorkerDepartment",
        &["display_name"],
        &["clinic_diagnosis_cohort"],
    );

    // 1. Bare field name ("diagnosis_code") in a Deny grant scoped to "ClinicRoster".
    let bare_field_auth = f1_multi_scope_authorizer(
        &pair,
        &base_policy,
        f1_clinic_deny_grant(
            &pair,
            "grant-deny-clinic-bare-diag",
            &["diagnosis_code"],
            &[],
        ),
    );
    let dec_bare = classifier
        .evaluate(
            &pair,
            &bare_field_auth,
            &spoofed_scope_req,
            &pred_cand,
            &trusted_ctx,
        )
        .expect("bare field deny classifies");
    assert_explicit_grant_deny(&dec_bare, "grant-deny-clinic-bare-diag", "bare field deny");

    // 2. Canonical association_id in a Deny grant scoped to "ClinicRoster".
    let assoc_id_auth = f1_multi_scope_authorizer(
        &pair,
        &base_policy,
        f1_clinic_deny_grant(
            &pair,
            "grant-deny-clinic-assoc-id",
            &[],
            &["assoc.predicate.ClinicRoster.display_name<-ClinicRoster.diagnosis_code"],
        ),
    );
    let dec_assoc = classifier
        .evaluate(
            &pair,
            &assoc_id_auth,
            &spoofed_scope_req,
            &pred_cand,
            &trusted_ctx,
        )
        .expect("canonical assoc_id deny classifies");
    assert_explicit_grant_deny(
        &dec_assoc,
        "grant-deny-clinic-assoc-id",
        "canonical assoc_id",
    );

    // 3. Unclassified association label in a Deny grant scoped to "ClinicRoster" prevails over Review.
    assert_f1_unclassified_deny_prevails(classifier, &pair, &base_policy);
}

fn assert_f2_hidden_join_scope(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let mut no_customer_spec = base_policy.to_spec();
    no_customer_spec.permitted_cut_scopes.remove("Customer");
    for grant in &mut no_customer_spec.grants {
        grant.scopes.remove("Customer");
    }
    let mut no_cust_reg = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    no_cust_reg
        .register_policy(ReleasePolicy::from_spec(no_customer_spec).expect("valid policy"))
        .expect("registers");
    let no_cust_auth = ReleaseAuthorizer::new(no_cust_reg);

    let join_cand = CandidateQuerySpec {
        dataset_id: "F2HiddenJoinUnscoped".to_owned(),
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
    let order_req = order_auth_request(
        pair,
        "analyst.linkage_lead",
        ReleaseMode::FullDisclosure,
        &["purchase"],
    );
    let join_dec = classifier
        .evaluate(
            pair,
            &no_cust_auth,
            &order_req,
            &join_cand,
            &DisclosureContext::default(),
        )
        .expect("hidden join classifies");
    assert_eq!(join_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        join_dec.deny_reasons().iter().any(|r| matches!(
            r,
            DisclosureReason::AuthorityReason(AuthReason::ScopeNotPermitted { scope })
                if scope == "Customer"
        )),
        "expected ScopeNotPermitted(Customer), got {:?}",
        join_dec.deny_reasons()
    );
}

fn assert_f2_extra_surface_deny_grant(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let mut surface_spec = base_policy.to_spec();
    surface_spec
        .permitted_cut_scopes
        .insert("Customer".to_owned());
    for grant in &mut surface_spec.grants {
        if grant.grant_id == "grant-clinic-full-no-pred" {
            grant.allowed_fields.insert("Customer.id".to_owned());
        }
    }
    surface_spec.grants.push(ReleaseGrant {
        grant_id: "grant-deny-customer-id".to_owned(),
        effect: GrantEffect::Deny,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::FullDisclosure,
        principals: BTreeSet::from(["analyst.alice".to_owned()]),
        audience: "audience.hr-analytics".to_owned(),
        purpose: "purpose.hr-review".to_owned(),
        destination: "dest.hr-vault".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: catalog_pair_binding(pair),
        scopes: BTreeSet::from(["Customer".to_owned()]),
        allowed_fields: BTreeSet::from(["id".to_owned()]),
        allowed_relationships: BTreeSet::new(),
        allowed_output_shapes: BTreeSet::new(),
        allowed_templates: BTreeSet::new(),
        distribution_conditions: BTreeSet::new(),
    });
    let mut surf_reg = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    surf_reg
        .register_policy(ReleasePolicy::from_spec(surface_spec).expect("valid policy"))
        .expect("registers");
    let surf_auth = ReleaseAuthorizer::new(surf_reg);

    let surface_cand = CandidateQuerySpec {
        dataset_id: "F2ExtraSurfaceCustomer".to_owned(),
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
            logical_location: "explanations.customer_ref".to_owned(),
            surface_kind: SurfaceKind::Explanation,
            source_fields: BTreeSet::from([SourceFieldRef::new("Customer", "id")]),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };
    let alice_clinic_req = hr_auth_request(
        pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );
    let surf_dec = classifier
        .evaluate(
            pair,
            &surf_auth,
            &alice_clinic_req,
            &surface_cand,
            &DisclosureContext::default(),
        )
        .expect("surface classifies");
    assert_explicit_grant_deny(&surf_dec, "grant-deny-customer-id", "extra_surface deny");
}

fn assert_f2_stable_ref_scopes(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    base_policy: &ReleasePolicy,
) {
    let sref_assoc = "assoc.stable_ref.row_hash.cust.hash/v1.F2StableRefCustomer";
    let mut sref_spec = base_policy.to_spec();
    sref_spec.permitted_cut_scopes.remove("Customer");
    sref_spec
        .exportable_relationships
        .insert(sref_assoc.to_owned());
    for grant in &mut sref_spec.grants {
        grant.scopes.remove("Customer");
        if grant.grant_id == "grant-clinic-full-no-pred" {
            grant.allowed_fields.insert("Customer.id".to_owned());
            grant.allowed_relationships.insert(sref_assoc.to_owned());
        }
    }
    let mut sref_reg = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    sref_reg
        .register_policy(ReleasePolicy::from_spec(sref_spec).expect("valid policy"))
        .expect("registers");
    let sref_auth = ReleaseAuthorizer::new(sref_reg);
    let alice_clinic_req = hr_auth_request(
        pair,
        "analyst.alice",
        "ClinicRoster",
        &["display_name"],
        &[],
    );

    let cust_hash = StableReference {
        kind: StableReferenceKind::RowHash,
        domain: "cust.hash/v1".to_owned(),
        label: "customer_hash".to_owned(),
        value_fingerprint: None,
        source_fields: BTreeSet::from([SourceFieldRef::new("Customer", "id")]),
    };
    let sref_cand = CandidateQuerySpec {
        dataset_id: "F2StableRefCustomer".to_owned(),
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
        stable_references: vec![cust_hash.clone()],
    };
    let surface_sref_cand = CandidateQuerySpec {
        dataset_id: "F2SurfaceStableRefCustomer".to_owned(),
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
            logical_location: "lineage.surface_cust_hash".to_owned(),
            surface_kind: SurfaceKind::LineageCommitment,
            source_fields: BTreeSet::new(),
            stable_references: BTreeSet::from([cust_hash]),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        }],
        stable_references: Vec::new(),
    };

    for (label, cand) in [
        ("top_level_stable_ref", &sref_cand),
        ("surface_stable_ref", &surface_sref_cand),
    ] {
        let dec = classifier
            .evaluate(
                pair,
                &sref_auth,
                &alice_clinic_req,
                cand,
                &DisclosureContext::default(),
            )
            .expect("stable ref classifies");
        assert_eq!(dec.verdict(), ReleaseVerdict::Deny, "{label} must Deny");
        assert!(
            dec.deny_reasons().iter().any(|r| matches!(
                r,
                DisclosureReason::AuthorityReason(AuthReason::ScopeNotPermitted { scope })
                    if scope == "Customer"
            )),
            "{label}: expected ScopeNotPermitted(Customer), got {:?}",
            dec.deny_reasons()
        );
    }
}

/// Regression (F-2): Non-scan relations referenced in `hidden_joins`, `extra_surfaces`, and
/// `stable_references` must be enforced against `permitted_cut_scopes`, Allow grant `scopes`,
/// and scoped `Deny` grants.
#[test]
fn f2_hidden_join_extra_surface_and_stable_ref_relations_enforced_against_cut_scopes_and_deny_grants()
 {
    let (pair, base_policy, _authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    assert_f2_hidden_join_scope(classifier, &pair, &base_policy);
    assert_f2_extra_surface_deny_grant(classifier, &pair, &base_policy);
    assert_f2_stable_ref_scopes(classifier, &pair, &base_policy);
}

fn f3_commit_candidate(
    dataset_id: &str,
    field: &str,
    refs: Vec<StableReference>,
) -> CandidateQuerySpec {
    CandidateQuerySpec {
        dataset_id: dataset_id.to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(scan_node("ClinicRoster")),
            fields: vec![projected(field, field, SemanticType::String)],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: refs,
    }
}

fn shared_commitment_ids(dec: &ken_bundle::publisher::DisclosureDecision) -> BTreeSet<&str> {
    dec.inventory()
        .associations()
        .values()
        .filter(|a| a.kind == AssociationKind::SharedCommitmentLinkage)
        .map(|a| a.association_id.as_str())
        .collect()
}

fn assert_f3_cross_kind_commitments(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    authorizer: &ReleaseAuthorizer,
) {
    let empty_ctx = DisclosureContext::default();
    let cand_left = f3_commit_candidate(
        "F3LeftCommit",
        "display_name",
        vec![
            StableReference {
                kind: StableReferenceKind::SourceDigest,
                domain: "lineage.cut/v1".to_owned(),
                label: "cut_digest_a".to_owned(),
                value_fingerprint: Some("fp-cut-99".to_owned()),
                source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "record_id")]),
            },
            StableReference {
                kind: StableReferenceKind::RowHash,
                domain: "dom.alpha/v1".to_owned(),
                label: "row_digest_a".to_owned(),
                value_fingerprint: Some("fp-cross-dom-77".to_owned()),
                source_fields: BTreeSet::from([SourceFieldRef::new(
                    "ClinicRoster",
                    "display_name",
                )]),
            },
        ],
    );
    let cand_right = f3_commit_candidate(
        "F3RightCommit",
        "public_ward",
        vec![
            StableReference {
                kind: StableReferenceKind::ParentReference,
                domain: "lineage.cut/v1".to_owned(),
                label: "parent_ref_b".to_owned(),
                value_fingerprint: Some("fp-cut-99".to_owned()),
                source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "record_id")]),
            },
            StableReference {
                kind: StableReferenceKind::SourceDigest,
                domain: "dom.beta/v1".to_owned(),
                label: "src_digest_b".to_owned(),
                value_fingerprint: Some("fp-cross-dom-77".to_owned()),
                source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "public_ward")]),
            },
        ],
    );
    let pub_req = clinic_public_auth_request(pair, &["display_name", "public_ward"]);
    let dec_lr = classifier
        .evaluate_multi_dataset(
            pair,
            authorizer,
            &pub_req,
            "pkg-f3-cross-kind",
            &[cand_left.clone(), cand_right.clone()],
            &empty_ctx,
        )
        .expect("lr classifies");
    let dec_rl = classifier
        .evaluate_multi_dataset(
            pair,
            authorizer,
            &pub_req,
            "pkg-f3-cross-kind",
            &[cand_right, cand_left],
            &empty_ctx,
        )
        .expect("rl classifies");

    assert_eq!(dec_lr.verdict(), ReleaseVerdict::Deny);
    let ids_lr = shared_commitment_ids(&dec_lr);
    assert_eq!(ids_lr, shared_commitment_ids(&dec_rl));
    assert!(
        ids_lr
            .iter()
            .any(|id| id.contains("parent_reference<->source_digest") && id.contains("fp-cut-99")),
        "SourceDigest <-> ParentReference linkage must be detected: {ids_lr:?}"
    );
    assert!(
        ids_lr
            .iter()
            .any(|id| id.contains("row_hash<->source_digest") && id.contains("fp-cross-dom-77")),
        "RowHash <-> SourceDigest fingerprint linkage must be detected: {ids_lr:?}"
    );
    assert!(
        !dec_lr
            .inventory()
            .associations()
            .values()
            .any(|a| a.kind == AssociationKind::SharedTokenLinkage),
        "pure commitment pair must not emit SharedTokenLinkage"
    );
}

fn assert_f3_mixed_hidden_domain_with_commitment(
    classifier: DisclosureClassifier,
    pair: &CheckedCatalogPair,
    authorizer: &ReleaseAuthorizer,
) {
    let empty_ctx = DisclosureContext::default();
    let pub_req = clinic_public_auth_request(pair, &["display_name", "public_ward"]);
    let cand_hidden_plus_hash = CandidateQuerySpec {
        dataset_id: "F3BadgeHiddenPlusHash".to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("BadgeDirectory")),
                predicate: Expr::IsNull {
                    input: Box::new(field_expr("badge_alias", SemanticType::String)),
                    negated: true,
                },
            }),
            fields: vec![projected("team_label", "team_label", SemanticType::String)],
        }),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: vec![StableReference {
            kind: StableReferenceKind::RowHash,
            domain: "hr.badge/v1".to_owned(),
            label: "badge_hash_a".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("BadgeDirectory", "badge_alias")]),
        }],
    };
    let cand_pure_hash = CandidateQuerySpec {
        dataset_id: "F3ClinicPureHash".to_owned(),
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
            domain: "hr.badge/v1".to_owned(),
            label: "badge_hash_b".to_owned(),
            value_fingerprint: None,
            source_fields: BTreeSet::from([SourceFieldRef::new("ClinicRoster", "display_name")]),
        }],
    };

    let inv_mixed = classifier
        .classify_candidate(pair, &cand_hidden_plus_hash, &empty_ctx)
        .expect("mixed classifies");
    let inv_pure = classifier
        .classify_candidate(pair, &cand_pure_hash, &empty_ctx)
        .expect("pure classifies");
    let has_badge_token_linkage = |inv: &ken_bundle::publisher::DisclosureInventory| {
        inv.associations().values().any(|a| {
            a.kind == AssociationKind::SharedTokenLinkage
                && a.identity_domains.contains("hr.badge/v1")
        })
    };

    let batch_mixed = classifier
        .evaluate_multi_dataset(
            pair,
            authorizer,
            &pub_req,
            "pkg-f3-mixed",
            &[cand_hidden_plus_hash.clone(), cand_pure_hash.clone()],
            &empty_ctx,
        )
        .expect("batch mixed classifies");
    assert!(has_badge_token_linkage(batch_mixed.inventory()));

    let cross_a = classifier
        .evaluate(
            pair,
            authorizer,
            &pub_req,
            &cand_hidden_plus_hash,
            &DisclosureContext {
                prior_releases: vec![PriorReleaseSummary::from_inventory("rel-pure", &inv_pure)],
                ..DisclosureContext::default()
            },
        )
        .expect("cross_a classifies");
    assert!(has_badge_token_linkage(cross_a.inventory()));

    let cross_b = classifier
        .evaluate(
            pair,
            authorizer,
            &pub_req,
            &cand_pure_hash,
            &DisclosureContext {
                prior_releases: vec![PriorReleaseSummary::from_inventory("rel-mixed", &inv_mixed)],
                ..DisclosureContext::default()
            },
        )
        .expect("cross_b classifies");
    assert!(has_badge_token_linkage(cross_b.inventory()));
}

/// Regression (F-3): Cross-kind commitment linkage (`SourceDigest` <-> `ParentReference` /
/// `RowHash`) must be detected symmetrically, and a domain exposed via non-commitment entries
/// alongside a commitment `RowHash` must not be suppressed as a `pure_commitment_pair`.
#[test]
fn f3_cross_kind_commitments_and_mixed_hidden_domain_with_commitment_detected() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    assert_f3_cross_kind_commitments(classifier, &pair, &authorizer);
    assert_f3_mixed_hidden_domain_with_commitment(classifier, &pair, &authorizer);
}

fn f5_join_candidate(dataset_id: &str, left_field: SourceFieldRef) -> CandidateQuerySpec {
    CandidateQuerySpec {
        dataset_id: dataset_id.to_owned(),
        query: wrap_query(QueryNode::Project {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("ClinicRoster")),
                predicate: eq_string("diagnosis_code", "D42"),
            }),
            fields: vec![projected(
                "display_name",
                "display_name",
                SemanticType::String,
            )],
        }),
        hidden_joins: vec![HiddenJoinDependency {
            relationship_name: Some("purchase".to_owned()),
            left_key: vec![left_field],
            right_key: vec![SourceFieldRef::new("Customer", "id")],
            target_relation: "Customer".to_owned(),
            presence_only: true,
        }],
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    }
}

fn assert_f5_merged_associations(label: &str, dec: &ken_bundle::publisher::DisclosureDecision) {
    let join = dec
        .inventory()
        .associations()
        .get("assoc.join.purchase")
        .expect("merged assoc.join.purchase present");
    assert!(
        join.unclassified,
        "{label}: must preserve unclassified=true"
    );
    assert_eq!(join.effective_classification, FieldClassification::Unknown);
    assert!(join.roles.contains(&EvidenceRole::Unknown));
    assert!(
        join.source_fields
            .contains(&SourceFieldRef::new("ClinicRoster", "mystery_flag"))
    );
    assert!(
        join.source_fields
            .contains(&SourceFieldRef::new("Order", "buyer"))
    );
    assert_eq!(
        join.linked_datasets,
        BTreeSet::from([
            "Customer".to_owned(),
            "F5DatasetCleanJoin".to_owned(),
            "F5DatasetUnknownJoin".to_owned(),
        ])
    );

    let expected_pair = BTreeSet::from([
        "F5DatasetCleanJoin".to_owned(),
        "F5DatasetUnknownJoin".to_owned(),
    ]);
    let pred = dec
        .inventory()
        .associations()
        .get("assoc.predicate.ClinicRoster.display_name<-ClinicRoster.diagnosis_code")
        .expect("merged predicate assoc present");
    assert_eq!(pred.linked_datasets, expected_pair);
    let lit = dec
        .inventory()
        .associations()
        .get("assoc.query_literal.ClinicRoster.diagnosis_code")
        .expect("merged query_literal assoc present");
    assert_eq!(lit.linked_datasets, expected_pair);
}

/// Regression (F-5): Colliding `AssociationRecord` IDs across multi-dataset batches must merge
/// commutatively without overwriting `unclassified`, `effective_classification`, `roles`,
/// `source_fields`, or `linked_datasets`.
#[test]
fn f5_colliding_association_records_merge_without_dropping_unclassified_or_datasets() {
    let (pair, _policy, authorizer) = load_dc03_fixtures();
    let classifier = DisclosureClassifier::new();
    let empty_ctx = DisclosureContext::default();

    let ds_unknown = f5_join_candidate(
        "F5DatasetUnknownJoin",
        SourceFieldRef::new("ClinicRoster", "mystery_flag"),
    );
    let ds_clean = f5_join_candidate("F5DatasetCleanJoin", SourceFieldRef::new("Order", "buyer"));
    let req = hr_auth_request(
        &pair,
        "analyst.linkage_lead",
        "ClinicRoster",
        &["display_name"],
        &["purchase"],
    );

    let dec_ab = classifier
        .evaluate_multi_dataset(
            &pair,
            &authorizer,
            &req,
            "pkg-f5-merge",
            &[ds_unknown.clone(), ds_clean.clone()],
            &empty_ctx,
        )
        .expect("ab classifies");
    let dec_ba = classifier
        .evaluate_multi_dataset(
            &pair,
            &authorizer,
            &req,
            "pkg-f5-merge",
            &[ds_clean, ds_unknown],
            &empty_ctx,
        )
        .expect("ba classifies");

    assert_f5_merged_associations("ab", &dec_ab);
    assert_f5_merged_associations("ba", &dec_ba);
    assert_eq!(
        dec_ab.inventory().associations(),
        dec_ba.inventory().associations(),
        "merged associations must be order-invariant"
    );
}
