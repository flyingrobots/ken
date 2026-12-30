//! Contract tests for V08 / RFC 11 J07: Apply managed disclosure rules to joined results.
//!
//! Oracle: RFC 11 §J07, RFC 12 §2–§6 (DC03–DC08),
//! `docs/topics/verification/evidence-exam.md` (J07),
//! `fixtures/publisher/j07_joined_disclosure_cases.json`,
//! and `vectors/evidence_catalog_v1_customer_order_{base,companion}.json`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "contract integration tests fail loudly and assemble multi-step fixtures inline"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ken_bundle::publisher::{
    AdapterInterface, AnalysisLimits, AssociationKind, AudienceRecord, BranchValueBasis,
    CandidateQuerySpec, CatalogPairBinding, CommitCandidateInput, ContributionBounds,
    DependencyChannel, DisclosureClassifier, DisclosureContext, DisclosureReason,
    EarlierAudienceFileReview, EffectiveInterval, ExposureKind, FieldClassification, GrantEffect,
    HistoryAvailability, HistoryQueryRequest, HistoryResolutionOutcome, HistoryWatermarkCheck,
    InstrumentedSink, JOIN_DISCLOSURE_INVENTORY_VERSION, JoinCandidateSpec,
    JoinDisclosureClassifier, JoinDisclosureEvalRequest, JoinDisclosureReason,
    JoinedCellResolutionSpec, JoinedUnitRow, LedgerPartition, ManagedGateConfig,
    ManagedJoinPublicationGate, ManagedJoinSubmission, ManagedPublicResponse, ManagedSubmission,
    OverlapIndex, OverlapIndexSpec, OverlapResolution, PreaggregationCertificate,
    PreaggregationMode, PriorExposureModeling, PriorExposureRecord, PriorExposureWitness,
    PriorReleaseSummary, PrivilegedAuditLog, PrivilegedAuditReason, ProtectedHistoryLedger,
    ProtectedUnitKey, ProtectedWitnessStore, ProtectionUnitSpec, PublisherDeliveryWorker,
    PublisherStore, QueryAccessState, RELEASE_BLOCKED_CODE, RELEASE_POLICY_VERSION,
    ReleaseAuthRequest, ReleaseAuthorizer, ReleaseCoverageBinding, ReleaseGrant, ReleaseMode,
    ReleasePolicy, ReleasePolicySpec, ReleaseVerdict, RendererApproval, RestrictedAggregateRules,
    SeparationEvidence, SessionExportState, SourceFanout, SourceFieldRef, StableReference,
    StableReferenceKind, StagedCandidateInput, StagedCarrierKind, StagingLimits, StagingOutcome,
    StagingRequest, StagingTarget, StoreInitConfig, SubmitterSecret, TrustedPolicyRegistry,
    UnitKeyValue, UnitMapping, UnitResolutionOutcome, UnitResolutionReason, WitnessAvailability,
    evaluate_join_disclosure, resolve_history_snapshot, resolve_joined_cell_units,
    stage_publication,
};
use ken_bundle::{
    BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, PortableBundleV2,
    export_bundle_v2,
};
use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
use ken_catalog::{CheckedCatalogPair, EvidenceRole, load_checked_catalog_pair_json};
use ken_compiler::{
    AggregateOp, CompareOp, DATA_QUERY_IR_V2_VERSION, DATA_QUERY_IR_VERSION,
    DEFAULT_EXECUTION_PROFILE, Expr, ExprV2, GroupKeyV2, JOIN_DECISION_DOMAIN,
    JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand,
    JoinSide, Layer, LiteralValue, MeasureV2, NullsOrder, ProjectedField, ProjectedFieldV2,
    QueryIr, QueryIrV2, QueryNode, QueryNodeV2, RelationRef, SemanticType, SortDirection,
    SortKeyV2, query_ir_v2_digest_hex,
};
use ken_exec::{compute_join_receipt_digest_hex, decode_join_receipt_json};
use ken_numeric::EXACT_PROFILE_ID;
use serde_json::{Value, json};

const J07_FIXTURE_JSON: &str =
    include_str!("../../../fixtures/publisher/j07_joined_disclosure_cases.json");
const RFC11_BASE_JSON: &str =
    include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
const RFC11_COMPANION_JSON: &str =
    include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
const V06_JOIN_RECEIPT_VECTORS_JSON: &str = include_str!("../../../vectors/join_receipt_v1.json");

const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
const POLICY_ID: &str = "policy.v08.joined-disclosure";
const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
const INTERVAL_START: i64 = 1_770_000_000;
const INTERVAL_END: i64 = 1_790_000_000;
const PUBLIC_DOMAIN: &str = "domain.public.j07";
const COMMERCE_DOMAIN: &str = "comp.j07.commerce";
const DISJOINT_DOMAIN: &str = "comp.j07.disjoint";
const PUBLIC_AUDIENCE: &str = "audience.j07.public";
const COMMERCE_AUDIENCE: &str = "audience.j07.commerce";
const DISJOINT_AUDIENCE: &str = "audience.j07.disjoint";
const PRINCIPAL_ID: &str = "analyst.alice";
const SUBMITTER_ID: &str = "publisher.worker.j07";
const DEST_PUBLIC: &str = "dest.j07.public-cdn";
const DEST_COMMERCE: &str = "dest.j07.commerce-vault";
const CUT_DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ken-v08-contract-{label}-{}-{seq}",
            std::process::id()
        ));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        if self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn load_j07_fixture() -> (Value, CheckedCatalogPair) {
    let fixture: Value = serde_json::from_str(J07_FIXTURE_JSON).expect("parse J07 fixture JSON");
    let base_str = serde_json::to_string(&fixture["baseCatalog"]).expect("serialize baseCatalog");
    let comp_str =
        serde_json::to_string(&fixture["evidenceCompanion"]).expect("serialize companion");
    let pair = load_checked_catalog_pair_json(&base_str, &comp_str)
        .expect("J07 baseCatalog and evidenceCompanion must form a valid CheckedCatalogPair");
    (fixture, pair)
}

fn load_rfc11_customer_order_pair() -> CheckedCatalogPair {
    load_checked_catalog_pair_json(RFC11_BASE_JSON, RFC11_COMPANION_JSON)
        .expect("valid RFC 11 Customer/Order catalog pair")
}

fn silver_scan_v2(name: &str) -> JoinOperand {
    JoinOperand::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: name.to_owned(),
            schema_digest: None,
        },
    }
}

fn wrap_v2(pair: &CheckedCatalogPair, root: QueryNodeV2) -> QueryIrV2 {
    QueryIrV2 {
        version: DATA_QUERY_IR_V2_VERSION.to_owned(),
        companion_digest: pair.companion_digest().to_owned(),
        root,
        parameters: BTreeMap::new(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
    }
}

fn permitted_public_join_ir(pair: &CheckedCatalogPair) -> QueryIrV2 {
    // Drops BOTH join keys (`PublicOffer.category_code` and `PublicCategory.code`).
    wrap_v2(
        pair,
        QueryNodeV2::Project {
            input: Box::new(QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Inner,
                relationship: "catalog_listing".to_owned(),
                direction: JoinDirection::Forward,
                left: silver_scan_v2("PublicOffer"),
                right: silver_scan_v2("PublicCategory"),
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "category_code".to_owned(),
                    right_field: "code".to_owned(),
                }],
            })),
            fields: vec![
                ProjectedFieldV2 {
                    alias: "item_label".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "offer_label".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "tier_label".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "category_label".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
            ],
        },
    )
}

fn forbidden_purchase_unprojected_ir(pair: &CheckedCatalogPair) -> QueryIrV2 {
    // Identical two-column public-string projection shape (`item_label`, `tier_label`),
    // dropping BOTH join keys (`Order.buyer` and `Customer.id`), over `purchase`.
    wrap_v2(
        pair,
        QueryNodeV2::Project {
            input: Box::new(QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Inner,
                relationship: "purchase".to_owned(),
                direction: JoinDirection::Forward,
                left: silver_scan_v2("Order"),
                right: silver_scan_v2("Customer"),
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "buyer".to_owned(),
                    right_field: "id".to_owned(),
                }],
            })),
            fields: vec![
                ProjectedFieldV2 {
                    alias: "item_label".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "public_label".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "tier_label".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "public_tier".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
            ],
        },
    )
}

fn restricted_order_sum_join_ir(
    pair: &CheckedCatalogPair,
    left_relation: &str,
    relationship: &str,
) -> QueryIrV2 {
    wrap_v2(
        pair,
        QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Inner,
                relationship: relationship.to_owned(),
                direction: JoinDirection::Forward,
                left: silver_scan_v2(left_relation),
                right: silver_scan_v2("Customer"),
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "buyer".to_owned(),
                    right_field: "id".to_owned(),
                }],
            })),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "total_cents".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        },
    )
}

fn build_j07_policy_spec(
    pair: &CheckedCatalogPair,
    allow_purchase_relationship: bool,
    explicit_deny_purchase: bool,
) -> ReleasePolicySpec {
    let catalog_pair =
        CatalogPairBinding::new(pair.base_digest(), pair.companion_digest()).expect("pair binding");
    let effective_interval =
        EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("valid interval");

    let mut exportable_relationships = BTreeSet::from(["catalog_listing".to_owned()]);
    if allow_purchase_relationship {
        exportable_relationships.insert("purchase".to_owned());
        exportable_relationships.insert("unmapped_purchase".to_owned());
    }

    let mut grants = vec![
        // Public synthetic join grant (`catalog_listing` explicitly allowed)
        ReleaseGrant {
            grant_id: "grant.j07.public-join".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: PUBLIC_AUDIENCE.to_owned(),
            purpose: "purpose.j07.public-catalog".to_owned(),
            destination: DEST_PUBLIC.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from([
                "PublicOffer".to_owned(),
                "PublicCategory".to_owned(),
                "Order".to_owned(),
                "Customer".to_owned(),
            ]),
            allowed_fields: BTreeSet::from([
                "PublicOffer.offer_label".to_owned(),
                "PublicOffer.category_code".to_owned(),
                "PublicOffer.id".to_owned(),
                "PublicCategory.category_label".to_owned(),
                "PublicCategory.code".to_owned(),
                "Order.public_label".to_owned(),
                "Customer.public_tier".to_owned(),
            ]),
            allowed_relationships: BTreeSet::from(["catalog_listing".to_owned()]),
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        },
        // Commerce audience grant allowing reading BOTH `Order` and `Customer` (and `UnmappedOrder`),
        // but ONLY granting `purchase` when `allow_purchase_relationship == true`.
        ReleaseGrant {
            grant_id: "grant.j07.commerce-restricted".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::RestrictedAggregate,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: COMMERCE_AUDIENCE.to_owned(),
            purpose: "purpose.j07.commerce-report".to_owned(),
            destination: DEST_COMMERCE.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from([
                "Order".to_owned(),
                "Customer".to_owned(),
                "UnmappedOrder".to_owned(),
            ]),
            allowed_fields: BTreeSet::from([
                "Order.id".to_owned(),
                "Order.buyer".to_owned(),
                "Order.cents".to_owned(),
                "Order.public_label".to_owned(),
                "Customer.id".to_owned(),
                "Customer.region".to_owned(),
                "Customer.public_tier".to_owned(),
                "UnmappedOrder.id".to_owned(),
                "UnmappedOrder.buyer".to_owned(),
                "UnmappedOrder.cents".to_owned(),
            ]),
            allowed_relationships: if allow_purchase_relationship {
                BTreeSet::from(["purchase".to_owned(), "unmapped_purchase".to_owned()])
            } else {
                BTreeSet::new()
            },
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        },
        // Commerce audience public-file grant (used to commit an earlier permitted file in audience)
        ReleaseGrant {
            grant_id: "grant.j07.commerce-public-prior".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: COMMERCE_AUDIENCE.to_owned(),
            purpose: "purpose.j07.commerce-report".to_owned(),
            destination: DEST_COMMERCE.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["Order".to_owned(), "Customer".to_owned()]),
            allowed_fields: BTreeSet::from([
                "Order.public_label".to_owned(),
                "Customer.public_tier".to_owned(),
            ]),
            allowed_relationships: BTreeSet::new(),
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        },
        // Commerce audience full-disclosure grant (allows reading Order & Customer fields individually,
        // NOT `purchase` unless `allow_purchase_relationship` is true)
        ReleaseGrant {
            grant_id: "grant.j07.commerce-full".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::FullDisclosure,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: COMMERCE_AUDIENCE.to_owned(),
            purpose: "purpose.j07.commerce-report".to_owned(),
            destination: DEST_COMMERCE.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["Order".to_owned(), "Customer".to_owned()]),
            allowed_fields: BTreeSet::from([
                "Order.id".to_owned(),
                "Order.buyer".to_owned(),
                "Order.cents".to_owned(),
                "Order.public_label".to_owned(),
                "Customer.id".to_owned(),
                "Customer.region".to_owned(),
                "Customer.public_tier".to_owned(),
            ]),
            allowed_relationships: if allow_purchase_relationship {
                BTreeSet::from(["purchase".to_owned()])
            } else {
                BTreeSet::new()
            },
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        },
    ];

    if explicit_deny_purchase {
        grants.push(ReleaseGrant {
            grant_id: "grant.j07.deny-purchase".to_owned(),
            effect: GrantEffect::Deny,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: PUBLIC_AUDIENCE.to_owned(),
            purpose: "purpose.j07.public-catalog".to_owned(),
            destination: DEST_PUBLIC.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["Order".to_owned(), "Customer".to_owned()]),
            allowed_fields: BTreeSet::new(),
            allowed_relationships: BTreeSet::from(["purchase".to_owned()]),
            allowed_output_shapes: BTreeSet::new(),
            allowed_templates: BTreeSet::new(),
            distribution_conditions: BTreeSet::new(),
        });
    }

    ReleasePolicySpec {
        version: RELEASE_POLICY_VERSION.to_owned(),
        policy_id: POLICY_ID.to_owned(),
        revision: 1,
        issuer: ISSUER_ID.to_owned(),
        effective_interval,
        permitted_principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
        permitted_audiences: BTreeSet::from([
            PUBLIC_AUDIENCE.to_owned(),
            COMMERCE_AUDIENCE.to_owned(),
            DISJOINT_AUDIENCE.to_owned(),
        ]),
        permitted_purposes: BTreeSet::from([
            "purpose.j07.public-catalog".to_owned(),
            "purpose.j07.commerce-report".to_owned(),
        ]),
        permitted_destinations: BTreeSet::from([DEST_PUBLIC.to_owned(), DEST_COMMERCE.to_owned()]),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        catalog_pair,
        provider_namespaces: BTreeSet::from(["storeA.parley.synthetic".to_owned()]),
        permitted_cut_scopes: BTreeSet::from([
            "PublicOffer".to_owned(),
            "PublicCategory".to_owned(),
            "Order".to_owned(),
            "Customer".to_owned(),
            "UnmappedOrder".to_owned(),
        ]),
        unit_of_protection: Some("storeA.customer/v1".to_owned()),
        identity_domains: BTreeSet::from([
            "storeA.public_offer/v1".to_owned(),
            "storeA.public_category/v1".to_owned(),
            "storeA.customer/v1".to_owned(),
            "storeA.order/v1".to_owned(),
            "storeA.unmapped_order/v1".to_owned(),
        ]),
        exportable_fields: BTreeSet::from([
            "PublicOffer.offer_label".to_owned(),
            "PublicOffer.category_code".to_owned(),
            "PublicOffer.id".to_owned(),
            "PublicCategory.category_label".to_owned(),
            "PublicCategory.code".to_owned(),
            "Order.id".to_owned(),
            "Order.buyer".to_owned(),
            "Order.cents".to_owned(),
            "Order.public_label".to_owned(),
            "Customer.id".to_owned(),
            "Customer.region".to_owned(),
            "Customer.public_tier".to_owned(),
            "UnmappedOrder.id".to_owned(),
            "UnmappedOrder.buyer".to_owned(),
            "UnmappedOrder.cents".to_owned(),
        ]),
        exportable_relationships,
        permitted_transformations: BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "agg_sum".to_owned(),
            "sum_exact".to_owned(),
            "group_key".to_owned(),
            "expression".to_owned(),
        ]),
        permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
        permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
        permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
        auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
        composition_domain: COMMERCE_DOMAIN.to_owned(),
        restricted_aggregate: Some(
            RestrictedAggregateRules::new(2, ContributionBounds::new(0, 500).expect("bounds"))
                .expect("k=2 rules"),
        ),
        protected_facts: BTreeSet::from(["customer_purchase_association".to_owned()]),
        review_triggers: BTreeSet::new(),
        analysis_limits: AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        },
        field_classifications: BTreeMap::from([
            (
                "PublicOffer.offer_label".to_owned(),
                FieldClassification::Public,
            ),
            (
                "PublicOffer.category_code".to_owned(),
                FieldClassification::Public,
            ),
            ("PublicOffer.id".to_owned(), FieldClassification::Public),
            (
                "PublicCategory.category_label".to_owned(),
                FieldClassification::Public,
            ),
            (
                "PublicCategory.code".to_owned(),
                FieldClassification::Public,
            ),
            ("Order.public_label".to_owned(), FieldClassification::Public),
            (
                "Customer.public_tier".to_owned(),
                FieldClassification::Public,
            ),
            ("Order.id".to_owned(), FieldClassification::Protected),
            ("Order.buyer".to_owned(), FieldClassification::Protected),
            ("Order.cents".to_owned(), FieldClassification::Protected),
            ("Customer.id".to_owned(), FieldClassification::Protected),
            ("Customer.region".to_owned(), FieldClassification::Protected),
            (
                "UnmappedOrder.id".to_owned(),
                FieldClassification::Protected,
            ),
            (
                "UnmappedOrder.buyer".to_owned(),
                FieldClassification::Protected,
            ),
            (
                "UnmappedOrder.cents".to_owned(),
                FieldClassification::Protected,
            ),
        ]),
        grants,
    }
}

fn build_j07_policy(
    pair: &CheckedCatalogPair,
    allow_purchase_relationship: bool,
    explicit_deny_purchase: bool,
) -> ReleasePolicy {
    ReleasePolicy::from_spec(build_j07_policy_spec(
        pair,
        allow_purchase_relationship,
        explicit_deny_purchase,
    ))
    .expect("valid J07 release policy")
}

fn build_j07_overlap_index() -> OverlapIndex {
    OverlapIndex::from_spec(OverlapIndexSpec {
        generation: 1,
        public_domains: BTreeSet::from([PUBLIC_DOMAIN.to_owned()]),
        audiences: vec![
            AudienceRecord {
                audience_id: PUBLIC_AUDIENCE.to_owned(),
                aliases: BTreeSet::new(),
                composition_domains: BTreeSet::from([COMMERCE_DOMAIN.to_owned()]),
                collusion_groups: BTreeSet::from(["cg.j07.public".to_owned()]),
                policy_namespaces: BTreeSet::from(["ns.j07".to_owned()]),
                separation: SeparationEvidence::VerifiedDisjoint {
                    attestation_id: "att.j07.public".to_owned(),
                    attested_by: ISSUER_ID.to_owned(),
                },
            },
            AudienceRecord {
                audience_id: COMMERCE_AUDIENCE.to_owned(),
                aliases: BTreeSet::new(),
                composition_domains: BTreeSet::from([COMMERCE_DOMAIN.to_owned()]),
                collusion_groups: BTreeSet::from(["cg.j07.commerce".to_owned()]),
                policy_namespaces: BTreeSet::from(["ns.j07".to_owned()]),
                separation: SeparationEvidence::VerifiedDisjoint {
                    attestation_id: "att.j07.commerce".to_owned(),
                    attested_by: ISSUER_ID.to_owned(),
                },
            },
            AudienceRecord {
                audience_id: DISJOINT_AUDIENCE.to_owned(),
                aliases: BTreeSet::new(),
                composition_domains: BTreeSet::from([DISJOINT_DOMAIN.to_owned()]),
                collusion_groups: BTreeSet::from(["cg.j07.disjoint".to_owned()]),
                policy_namespaces: BTreeSet::from(["ns.j07.disjoint".to_owned()]),
                separation: SeparationEvidence::VerifiedDisjoint {
                    attestation_id: "att.j07.disjoint".to_owned(),
                    attested_by: ISSUER_ID.to_owned(),
                },
            },
        ],
        edges: Vec::new(),
    })
    .expect("valid overlap index")
}

fn build_synthetic_join_bundle(query_json: &Value, rows_json: &Value) -> PortableBundleV2 {
    let entries = vec![
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::Query,
            path: "query/join_v2.json".to_owned(),
            bytes: canonicalize_value_jcs(query_json).expect("canon query"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::BaseCatalog,
            path: "catalog/base.json".to_owned(),
            bytes: canonicalize_value_jcs(&json!({"format": "wesley-data-catalog/v2"}))
                .expect("canon base"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::EvidenceCatalog,
            path: "catalog/evidence.json".to_owned(),
            bytes: canonicalize_value_jcs(&json!({"format": "ken.evidence-catalog/v1"}))
                .expect("canon evidence"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::NumericProfile,
            path: "profiles/numeric.json".to_owned(),
            bytes: canonicalize_value_jcs(&json!({"numericProfile": EXACT_PROFILE_ID}))
                .expect("canon numeric"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExecutionProfile,
            path: "profiles/exec.json".to_owned(),
            bytes: canonicalize_value_jcs(&json!({"executionProfile": JOIN_EXECUTION_PROFILE_V2}))
                .expect("canon exec"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::CoverageManifest,
            path: "coverage/manifest.json".to_owned(),
            bytes: canonicalize_value_jcs(&json!({"status": "established"}))
                .expect("canon coverage"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::PinnedInput,
            path: "input/pinned_cut.json".to_owned(),
            bytes: canonicalize_value_jcs(&json!({"cut": CUT_DIGEST})).expect("canon pinned input"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExpectedResult,
            path: "expected/result.json".to_owned(),
            bytes: canonicalize_value_jcs(rows_json).expect("canon rows"),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExpectedLineage,
            path: "expected/lineage.json".to_owned(),
            bytes: canonicalize_value_jcs(&json!({"lineageRefs": []})).expect("canon lineage"),
        },
    ];
    export_bundle_v2(
        BundleKindV2::Baseline,
        None,
        entries,
        BundleLimitsV2::default(),
    )
    .expect("export synthetic join bundle")
}

fn build_renderer_approval() -> RendererApproval {
    RendererApproval {
        carrier_kind: StagedCarrierKind::KenBinaryV2,
        template_id: "template.ken-v2/v1".to_owned(),
        output_shape: "bundle.portable/v2".to_owned(),
        approved_shell_version: None,
        approved_wasm_sha256: None,
        approved_script_sha256_integrity: None,
        approved_style_sha256_integrity: None,
        approved_worker_sha256: None,
        allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
        allow_nested_carriers: false,
        allow_external_entries: false,
    }
}

fn build_gate_and_store(
    dir: &TempStoreDir,
    policy: ReleasePolicy,
    allow_restricted: bool,
) -> (
    ManagedJoinPublicationGate,
    SubmitterSecret,
    SubmitterSecret,
    PrivilegedAuditLog,
) {
    let mut cfg = StoreInitConfig::new(
        "store.j07.v08",
        BTreeSet::from([ISSUER_ID.to_owned()]),
        vec![policy],
        build_j07_overlap_index(),
    );
    cfg.publication_enabled = true;
    let store = PublisherStore::initialize(dir.path(), cfg).expect("init publisher store");
    let worker = PublisherDeliveryWorker::new(store);
    let submitter_secret = SubmitterSecret::new("j07-submitter-secret-token");
    let audit_secret = SubmitterSecret::new("j07-audit-secret-token");
    let gate_config = ManagedGateConfig::opt_in()
        .with_submitter(SUBMITTER_ID, submitter_secret.clone())
        .with_audit_access_secret(audit_secret.clone())
        .with_restricted_aggregate_approved(allow_restricted);
    let gate = ManagedJoinPublicationGate::new(worker, gate_config);
    let audit_log = PrivilegedAuditLog::new(audit_secret.clone());
    (gate, submitter_secret, audit_secret, audit_log)
}

fn build_auth_request(
    pair: &CheckedCatalogPair,
    audience: &str,
    purpose: &str,
    destination: &str,
    scope: &str,
    mode: ReleaseMode,
    requested_fields: &[&str],
    requested_relationships: &[&str],
) -> ReleaseAuthRequest {
    ReleaseAuthRequest {
        policy_id: POLICY_ID.to_owned(),
        policy_revision: 1,
        principal: PRINCIPAL_ID.to_owned(),
        audience: audience.to_owned(),
        purpose: purpose.to_owned(),
        destination: destination.to_owned(),
        operation: "export_bundle".to_owned(),
        catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("pair"),
        provider_namespace: "storeA.parley.synthetic".to_owned(),
        scope: scope.to_owned(),
        mode,
        requested_fields: requested_fields.iter().map(|s| (*s).to_owned()).collect(),
        requested_relationships: requested_relationships
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        requested_transformations: BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "agg_sum".to_owned(),
            "sum_exact".to_owned(),
        ]),
        output_shape: "bundle.portable/v2".to_owned(),
        template: "template.ken-v2/v1".to_owned(),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        evaluated_at_epoch_secs: EVAL_EPOCH_SECS,
        query_access: QueryAccessState::Established,
        session_export: SessionExportState::Authorized,
        overlap_resolution: OverlapResolution::Resolved,
        history_availability: HistoryAvailability::Available,
        active_review_triggers: BTreeSet::new(),
    }
}

fn build_history_request(audience: &str, artifact_name: &str) -> HistoryQueryRequest {
    HistoryQueryRequest {
        target_audience: audience.to_owned(),
        policy_id: POLICY_ID.to_owned(),
        policy_revision: 1,
        candidate_composition_domain: COMMERCE_DOMAIN.to_owned(),
        candidate_artifact_name: artifact_name.to_owned(),
        limits: AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        },
        watermark_check: HistoryWatermarkCheck::LedgerOnly,
    }
}

fn build_coverage(dataset: &str) -> ReleaseCoverageBinding {
    ReleaseCoverageBinding {
        query_access: QueryAccessState::Established,
        coverage_decision_digest: Some("e".repeat(64)),
        footprint_digest: Some("f".repeat(64)),
        operation_kind: Some(format!("join:{dataset}")),
    }
}

fn make_buyer_row(order_id: &str, buyer: Option<&str>, cents: i128) -> JoinedUnitRow {
    JoinedUnitRow {
        left_grain_id: order_id.to_owned(),
        mapping: UnitMapping::Resolved(BTreeMap::from([(
            "buyer".to_owned(),
            buyer.map(|b| UnitKeyValue::String(b.to_owned())),
        )])),
        contribution_minor_units: cents,
        source_fanout: SourceFanout::None,
        match_state: None,
    }
}

/// Deterministic xorshift64* PRNG for seeded fuzz/stress trials (no ambient randomness).
struct SeededRng(u64);

impl SeededRng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        let bound_u64 = u64::try_from(bound).expect("bound fits u64");
        usize::try_from(self.next_u64() % bound_u64).expect("remainder fits usize")
    }
}

mod ken_v08_contract {
    use super::*;

    /// V08 Golden:
    /// 1. A permitted synthetic public join (dropping both join keys) passes through the managed
    ///    publication gate and delivers exact committed bytes.
    /// 2. An otherwise identical projection (with neither join key projected!) carrying a forbidden
    ///    `purchase` association yields `Deny`, uniform `RELEASE_BLOCKED`, and zero delivered bytes,
    ///    with the unprojected `purchase` relationship visible strictly in the private release
    ///    inventory and privileged audit log (never in public response or public log).
    #[test]
    fn golden() {
        let (fixture, pair) = load_j07_fixture();
        assert_eq!(fixture["probe"], "J07");
        assert_eq!(fixture["card"], "V08");

        let dir = TempStoreDir::new("golden");
        let policy = build_j07_policy(&pair, false, true);
        let (gate, submitter_secret, audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        // --- Part 1: Permitted synthetic public join delivers exact committed bytes ---
        let public_ir = permitted_public_join_ir(&pair);
        let public_candidate = JoinCandidateSpec {
            dataset_id: "PublicOfferCatalog".to_owned(),
            query: public_ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let public_bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&public_ir).expect("v2 ir json"),
            &json!([{"item_label": "Starter Pack", "tier_label": "Public Tier"}]),
        );
        let public_auth = build_auth_request(
            &pair,
            PUBLIC_AUDIENCE,
            "purpose.j07.public-catalog",
            DEST_PUBLIC,
            "PublicOffer",
            ReleaseMode::PublicMaterial,
            &["PublicOffer.offer_label", "PublicCategory.category_label"],
            &["catalog_listing"],
        );
        let public_history = build_history_request(PUBLIC_AUDIENCE, "public-catalog-join.ken");
        let mut public_sink = InstrumentedSink::new(DEST_PUBLIC);

        let public_outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.v08.golden.public-join.1".to_owned(),
                artifact_name: "public-catalog-join.ken".to_owned(),
                auth_request: &public_auth,
                catalog_pair: &pair,
                candidate: &public_candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("PublicOfferCatalog"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &public_history,
                bundle: &public_bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut public_sink,
            &mut audit_log,
        );

        assert!(
            public_outcome.public_response.is_allowed(),
            "permitted synthetic public join must pass managed gate: decision={:?}, audit={:?}",
            public_outcome.private_decision,
            audit_log.read_authorized(&audit_secret)
        );
        let intent_id = public_outcome
            .committed_intent_id
            .as_deref()
            .expect("permitted join must commit a delivery intent");
        let committed_bytes = gate
            .inner_gate()
            .worker()
            .store()
            .read_committed_blob(intent_id)
            .expect("committed join bytes must exist in store");
        assert!(public_outcome.delivered_bytes_count > 0);
        assert_eq!(
            public_outcome.delivered_bytes_count,
            u64::try_from(committed_bytes.len()).expect("len fits u64"),
            "delivered byte count must equal exact committed byte length"
        );
        assert_eq!(
            public_sink.accepted_payloads().last().copied(),
            Some(committed_bytes.as_slice()),
            "recipient sink must receive exact committed bytes"
        );
        let public_priv = public_outcome
            .private_decision
            .as_ref()
            .expect("private join decision recorded");
        assert_eq!(public_priv.verdict(), ReleaseVerdict::Allow);
        assert_eq!(
            public_priv.join_inventory().version(),
            JOIN_DISCLOSURE_INVENTORY_VERSION
        );
        assert!(
            public_priv
                .join_inventory()
                .join_lineage()
                .both_join_keys_dropped,
            "public join fixture drops both join keys"
        );

        // --- Part 2: Otherwise identical projection (both keys dropped!) over forbidden `purchase` ---
        let forbidden_ir = forbidden_purchase_unprojected_ir(&pair);
        let forbidden_candidate = JoinCandidateSpec {
            dataset_id: "ForbiddenPurchaseProjection".to_owned(),
            query: forbidden_ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let forbidden_bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&forbidden_ir).expect("v2 ir json"),
            &json!([{"item_label": "Starter Pack", "tier_label": "Public Tier"}]),
        );
        let forbidden_auth = build_auth_request(
            &pair,
            PUBLIC_AUDIENCE,
            "purpose.j07.public-catalog",
            DEST_PUBLIC,
            "Order",
            ReleaseMode::PublicMaterial,
            &["Order.public_label", "Customer.public_tier"],
            &[],
        );
        let forbidden_history =
            build_history_request(PUBLIC_AUDIENCE, "forbidden-purchase-join.ken");
        let mut forbidden_sink = InstrumentedSink::new(DEST_PUBLIC);

        let forbidden_outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.v08.golden.forbidden-purchase.1".to_owned(),
                artifact_name: "forbidden-purchase-join.ken".to_owned(),
                auth_request: &forbidden_auth,
                catalog_pair: &pair,
                candidate: &forbidden_candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("ForbiddenPurchaseProjection"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &forbidden_history,
                bundle: &forbidden_bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut forbidden_sink,
            &mut audit_log,
        );

        assert_eq!(
            forbidden_outcome.public_response,
            ManagedPublicResponse::Blocked {
                code: RELEASE_BLOCKED_CODE.to_owned()
            },
            "forbidden purchase join must return uniform RELEASE_BLOCKED"
        );
        assert_eq!(
            forbidden_outcome.committed_intent_id, None,
            "blocked join must create zero committed delivery intents"
        );
        assert_eq!(
            forbidden_outcome.delivered_bytes_count, 0,
            "blocked join must deliver zero bytes"
        );
        assert_eq!(
            forbidden_sink.total_bytes_written(),
            0,
            "counting sink must record zero recipient-visible bytes"
        );
        assert_eq!(forbidden_sink.attempts(), []);

        // Uniform public response and redacted public log must not leak relationship, keys, or Deny/Review
        let pub_resp_json =
            serde_json::to_string(&forbidden_outcome.public_response).expect("serialize pub resp");
        let pub_log_json =
            serde_json::to_string(&forbidden_outcome.public_log).expect("serialize pub log");
        for leak in ["purchase", "buyer", "Customer", "Order", "deny", "review"] {
            assert!(
                !pub_resp_json.to_lowercase().contains(&leak.to_lowercase()),
                "public response leaked {leak:?}: {pub_resp_json}"
            );
            assert!(
                !pub_log_json.to_lowercase().contains(&leak.to_lowercase()),
                "public log leaked {leak:?}: {pub_log_json}"
            );
        }

        // Private release inventory and privileged audit MUST expose the unprojected `purchase` relationship
        let priv_decision = forbidden_outcome
            .private_decision
            .as_ref()
            .expect("private join decision must exist");
        assert_eq!(priv_decision.verdict(), ReleaseVerdict::Deny);
        let join_inv = priv_decision.join_inventory();
        assert!(
            join_inv.join_lineage().both_join_keys_dropped,
            "neither join key appeared in final projection"
        );
        let purchase_assoc = join_inv
            .disclosure_inventory()
            .associations()
            .get("assoc.join.purchase")
            .expect("unprojected purchase relationship must appear in private release inventory");
        assert_eq!(purchase_assoc.kind, AssociationKind::JoinMembership);
        assert_eq!(purchase_assoc.required_relationship_label(), "purchase");
        assert!(
            purchase_assoc
                .source_fields
                .contains(&SourceFieldRef::new("Order", "buyer")),
            "private inventory must retain dropped left join key Order.buyer"
        );
        assert!(
            purchase_assoc
                .source_fields
                .contains(&SourceFieldRef::new("Customer", "id")),
            "private inventory must retain dropped right join key Customer.id"
        );
        assert!(purchase_assoc.roles.contains(&EvidenceRole::Sensitive));

        let audit_entries = audit_log
            .read_authorized(&audit_secret)
            .expect("privileged audit access with valid credential");
        let last_audit = audit_entries.last().expect("audit entry recorded");
        match &last_audit.reason {
            PrivilegedAuditReason::ReleaseDenied { reasons, .. } => {
                assert!(
                    reasons.iter().any(|r| r.contains("purchase")),
                    "privileged audit denial reasons must name unprojected purchase relationship: {reasons:?}"
                );
            }
            other => panic!("expected PrivilegedAuditReason::ReleaseDenied, got {other:?}"),
        }

        // --- Part 3: Private V06 JoinReceipt match lineage propagates into private v2 inventory ---
        let rfc11_pair = load_rfc11_customer_order_pair();
        let vectors: Value =
            serde_json::from_str(V06_JOIN_RECEIPT_VECTORS_JSON).expect("parse V06 vectors");
        let left_vec = vectors["vectors"]
            .as_array()
            .expect("vectors array")
            .iter()
            .find(|v| v["id"] == "V06-forward-left-matched-null-and-absent")
            .expect("V06 forward left vector");
        let mut v06_receipt =
            decode_join_receipt_json(left_vec["input"].as_str().expect("input json").as_bytes())
                .expect("decode V06 join receipt");
        // Bind the receipt's query_ir_digest to a key-dropping forward left join over RFC 11 Customer/Order
        let rfc11_left_ir = wrap_v2(
            &rfc11_pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Left,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: silver_scan_v2("Order"),
                    right: silver_scan_v2("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                fields: vec![ProjectedFieldV2 {
                    alias: "buyer_region".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        );
        v06_receipt.query_ir_digest =
            query_ir_v2_digest_hex(&rfc11_left_ir).expect("digest rfc11 left ir");
        v06_receipt.coverage.decision_digest = domain_digest_hex(
            JOIN_DECISION_DOMAIN,
            &json!({
                "queryIrDigest": v06_receipt.query_ir_digest,
                "status": "established",
                "leftWitnessDigest": v06_receipt.coverage.left_witness_digest,
                "matchWitnessDigest": v06_receipt.coverage.match_witness_digest,
                "demandedKeysDigest": v06_receipt.coverage.demanded_keys_digest,
                "coverageMode": v06_receipt.coverage.coverage_mode,
                "trustSnapshotDigest": v06_receipt.coverage.trust_snapshot_digest,
                "admissionPolicyDigest": v06_receipt.coverage.admission_policy_digest,
            }),
        )
        .expect("recompute decision digest");
        v06_receipt.receipt_digest =
            compute_join_receipt_digest_hex(&v06_receipt).expect("recompute receipt digest");

        let v06_candidate = JoinCandidateSpec {
            dataset_id: "Rfc11LeftWithV06Lineage".to_owned(),
            query: rfc11_left_ir.clone(),
            join_receipt: Some(v06_receipt.clone()),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let v06_inv = JoinDisclosureClassifier::new()
            .classify_join_candidate(&rfc11_pair, &v06_candidate, &DisclosureContext::default())
            .expect("classify v06 join candidate");
        let lineage = v06_inv.join_lineage();
        assert!(lineage.both_join_keys_dropped);
        assert_eq!(
            lineage.receipt_digest.as_deref(),
            Some(v06_receipt.receipt_digest.as_str())
        );
        assert_eq!(lineage.demanded_key_count, Some(2));
        assert_eq!(lineage.matched_contributor_count, Some(1));
        assert_eq!(lineage.verified_absence_count, Some(1));
        assert_eq!(lineage.null_key_count, Some(1));
        assert_eq!(lineage.max_right_multiplicity, Some(1));
        assert!(
            v06_inv
                .disclosure_inventory()
                .associations()
                .contains_key("assoc.join.purchase")
        );

        // Tampered V06 JoinReceipt fails closed with JoinReceiptMismatch (Deny)
        let mut tampered_receipt = v06_receipt;
        tampered_receipt.query_ir_digest = "9".repeat(64);
        let tampered_candidate = JoinCandidateSpec {
            dataset_id: "Rfc11TamperedReceipt".to_owned(),
            query: rfc11_left_ir,
            join_receipt: Some(tampered_receipt),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let empty_reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        let empty_auth = ReleaseAuthorizer::new(empty_reg);
        let tampered_auth = build_auth_request(
            &rfc11_pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Customer.region"],
            &["purchase"],
        );
        let tampered_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &tampered_auth,
            authorizer: &empty_auth,
            catalog_pair: &rfc11_pair,
            candidate: &tampered_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("Rfc11TamperedReceipt"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("tampered receipt evaluates fail-closed");
        assert_eq!(tampered_dec.verdict(), ReleaseVerdict::Deny);
        assert!(
            tampered_dec
                .deny_reasons()
                .iter()
                .any(|r| matches!(r, JoinDisclosureReason::JoinReceiptMismatch { .. })),
            "tampered V06 receipt must yield JoinReceiptMismatch: {:?}",
            tampered_dec.deny_reasons()
        );
    }

    /// V08 Boundary & Fuzz/Stress:
    /// 1. Two orders belonging to one buyer CANNOT satisfy a two-buyer (`k = 2`) threshold (Deny, 0 bytes).
    /// 2. Unresolved/unknown unit mapping (NULL buyer, explicit Unresolved, and `privacyUnit: null`
    ///    relation) in restricted output yields `Review` (0 bytes).
    /// 3. Missing relationship grant with relevant earlier audience files triggers review of those
    ///    earlier files in that audience (while unrelated files are not flagged).
    /// 4. Deterministic seeded fuzz/stress across visible fields, prior pseudonyms, hidden join
    ///    predicates (key equality, absence/anti-join, sort order, filters), and repeated buyers
    ///    proves 0 recipient-visible bytes on every blocked path.
    #[test]
    fn boundary() {
        let (fixture, pair) = load_j07_fixture();
        let rfc11_pair = load_rfc11_customer_order_pair();
        assert_eq!(
            rfc11_pair
                .relationship("purchase")
                .expect("purchase")
                .from
                .relation,
            "Order"
        );

        let renderer = build_renderer_approval();

        // === Boundary 1: Two orders from ONE buyer cannot satisfy k = 2 (Deny, 0 bytes) ===
        {
            let dir = TempStoreDir::new("boundary-repeated-buyer");
            let policy = build_j07_policy(&pair, true, false);
            let (gate, submitter_secret, audit_secret, mut audit_log) =
                build_gate_and_store(&dir, policy.clone(), true);

            let unit_spec = ProtectionUnitSpec::from_catalog_relation(&pair, "Order")
                .expect("Order privacyUnit");
            let cert = PreaggregationCertificate::new(
                "cert.j07.order-by-buyer",
                "ken.verifier/v1",
                unit_spec.clone(),
                "cents",
                CUT_DIGEST,
            )
            .expect("valid cert");

            // Two orders (1, A, 100) and (2, A, 200) -> 2 rows, 1 distinct buyer < k=2
            let repeated_cell = JoinedCellResolutionSpec {
                cell_id: "cell.j07.repeated-buyer".to_owned(),
                cut_digest: CUT_DIGEST.to_owned(),
                measure_name: "cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                left_relation: "Order".to_owned(),
                right_relation: "Customer".to_owned(),
                unit_spec: Some(unit_spec.clone()),
                preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert.clone()),
                rows: vec![
                    make_buyer_row("1", Some("A"), 100),
                    make_buyer_row("2", Some("A"), 200),
                ],
            };

            let direct_res = resolve_joined_cell_units(&policy, &pair, &repeated_cell)
                .expect("unit resolution runs");
            assert!(
                matches!(
                    direct_res,
                    UnitResolutionOutcome::Blocked {
                        verdict: ReleaseVerdict::Deny,
                        ref reasons,
                        ..
                    } if reasons.contains(&UnitResolutionReason::InsufficientDistinctUnits {
                        observed_distinct_units: 1,
                        min_required_units: 2,
                    })
                ),
                "two orders from one buyer must count as 1 distinct unit and Deny k=2: {direct_res:?}"
            );

            // End-to-end through ManagedJoinPublicationGate -> RELEASE_BLOCKED, 0 delivered bytes
            let ir = restricted_order_sum_join_ir(&pair, "Order", "purchase");
            let candidate = JoinCandidateSpec {
                dataset_id: "OrderSumRepeatedBuyer".to_owned(),
                query: ir.clone(),
                join_receipt: None,
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let bundle = build_synthetic_join_bundle(
                &serde_json::to_value(&ir).expect("ir json"),
                &json!([{"total_cents": 300}]),
            );
            let auth = build_auth_request(
                &pair,
                COMMERCE_AUDIENCE,
                "purpose.j07.commerce-report",
                DEST_COMMERCE,
                "Order",
                ReleaseMode::RestrictedAggregate,
                &["Order.cents"],
                &["purchase"],
            );
            let hist = build_history_request(COMMERCE_AUDIENCE, "repeated-buyer.ken");
            let mut sink = InstrumentedSink::new(DEST_COMMERCE);

            let outcome = gate.submit_joined_and_deliver(
                &ManagedJoinSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: SUBMITTER_ID.to_owned(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.v08.boundary.repeated-buyer.1".to_owned(),
                    artifact_name: "repeated-buyer.ken".to_owned(),
                    auth_request: &auth,
                    catalog_pair: &pair,
                    candidate: &candidate,
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: build_coverage("OrderSumRepeatedBuyer"),
                    source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                    history_request: &hist,
                    bundle: &bundle,
                    renderer: &renderer,
                    staging_target: &StagingTarget::KenBinaryV2,
                    protected_markers: BTreeSet::new(),
                    staging_limits: StagingLimits::default(),
                    joined_cells: &[repeated_cell],
                    restricted_value_basis: BranchValueBasis::FrozenContributions,
                    restricted_known_units: &[],
                    staged_projection: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                },
                &mut sink,
                &mut audit_log,
            );

            assert_eq!(
                outcome.public_response,
                ManagedPublicResponse::Blocked {
                    code: RELEASE_BLOCKED_CODE.to_owned()
                }
            );
            assert_eq!(outcome.delivered_bytes_count, 0);
            assert_eq!(sink.total_bytes_written(), 0);
            let priv_dec = outcome.private_decision.as_ref().expect("private decision");
            assert_eq!(priv_dec.verdict(), ReleaseVerdict::Deny);
            assert!(
                priv_dec.deny_reasons().iter().any(|r| matches!(
                    r,
                    JoinDisclosureReason::JoinUnitResolutionBlocked {
                        verdict: ReleaseVerdict::Deny,
                        ..
                    }
                )),
                "deny reasons must record unit resolution block: {:?}",
                priv_dec.deny_reasons()
            );

            // Positive control: 2 distinct buyers (A=100, B=200) satisfies k=2 unit resolution
            // AND passes full join disclosure evaluation when `purchase` is granted.
            let two_buyers_cell = JoinedCellResolutionSpec {
                cell_id: "cell.j07.two-distinct-buyers".to_owned(),
                cut_digest: CUT_DIGEST.to_owned(),
                measure_name: "cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                left_relation: "Order".to_owned(),
                right_relation: "Customer".to_owned(),
                unit_spec: Some(unit_spec.clone()),
                preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert.clone()),
                rows: vec![
                    make_buyer_row("1", Some("A"), 100),
                    make_buyer_row("2", Some("B"), 200),
                ],
            };
            let ok_res = resolve_joined_cell_units(&policy, &pair, &two_buyers_cell)
                .expect("unit resolution runs");
            assert!(
                matches!(ok_res, UnitResolutionOutcome::Checked(ref checked) if checked.distinct_unit_count() == 2 && checked.cell_total_minor_units() == 300),
                "two distinct interior buyers must pass k=2 unit resolution: {ok_res:?}"
            );
            let snap_allowed = gate
                .inner_gate()
                .worker()
                .store()
                .read_snapshot()
                .expect("snapshot");
            let two_buyers_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
                auth_request: &auth,
                authorizer: &snap_allowed.authorizer(),
                catalog_pair: &pair,
                candidate: &candidate,
                context: &DisclosureContext::default(),
                history_snapshot: None,
                witness_store: None,
                coverage: build_coverage("OrderSumTwoDistinctBuyers"),
                joined_cells: std::slice::from_ref(&two_buyers_cell),
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
            })
            .expect("evaluate two distinct buyers");
            assert_eq!(
                two_buyers_dec.verdict(),
                ReleaseVerdict::Allow,
                "two distinct interior buyers with authorized purchase grant must Allow: deny={:?} review={:?}",
                two_buyers_dec.deny_reasons(),
                two_buyers_dec.review_reasons()
            );

            // Boundary interiority check: 2 distinct buyers at endpoint sum (0 + 0 = 0) must Deny
            let endpoint_cell = JoinedCellResolutionSpec {
                cell_id: "cell.j07.endpoint-sum".to_owned(),
                cut_digest: CUT_DIGEST.to_owned(),
                measure_name: "cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                left_relation: "Order".to_owned(),
                right_relation: "Customer".to_owned(),
                unit_spec: Some(unit_spec),
                preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert),
                rows: vec![
                    make_buyer_row("1", Some("A"), 0),
                    make_buyer_row("2", Some("B"), 0),
                ],
            };
            let endpoint_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
                auth_request: &auth,
                authorizer: &snap_allowed.authorizer(),
                catalog_pair: &pair,
                candidate: &candidate,
                context: &DisclosureContext::default(),
                history_snapshot: None,
                witness_store: None,
                coverage: build_coverage("OrderSumEndpoint"),
                joined_cells: &[endpoint_cell],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
            })
            .expect("evaluate endpoint sum");
            assert_eq!(
                endpoint_dec.verdict(),
                ReleaseVerdict::Deny,
                "endpoint sum 0 over 2 buyers must Deny per RFC 12 §4 strict interior rule"
            );
            let entries = audit_log.read_authorized(&audit_secret).expect("audit");
            assert!(matches!(
                entries.last().expect("entry").reason,
                PrivilegedAuditReason::ReleaseDenied { .. }
            ));
        }

        // === Boundary 2: Unresolved / unknown unit mapping yields Review (0 bytes) ===
        {
            let dir = TempStoreDir::new("boundary-unresolved-unit");
            let policy = build_j07_policy(&pair, true, false);
            let (gate, submitter_secret, audit_secret, mut audit_log) =
                build_gate_and_store(&dir, policy.clone(), true);

            let unit_spec = ProtectionUnitSpec::from_catalog_relation(&pair, "Order")
                .expect("Order privacyUnit");
            let cert = PreaggregationCertificate::new(
                "cert.j07.order-by-buyer",
                "ken.verifier/v1",
                unit_spec.clone(),
                "cents",
                CUT_DIGEST,
            )
            .expect("valid cert");

            // 2a: NULL buyer row (3, null, 300) alongside 2 known buyers A & B -> Review (0 bytes)
            let null_buyer_cell = JoinedCellResolutionSpec {
                cell_id: "cell.j07.null-buyer".to_owned(),
                cut_digest: CUT_DIGEST.to_owned(),
                measure_name: "cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                left_relation: "Order".to_owned(),
                right_relation: "Customer".to_owned(),
                unit_spec: Some(unit_spec.clone()),
                preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert.clone()),
                rows: vec![
                    make_buyer_row("1", Some("A"), 100),
                    make_buyer_row("2", Some("B"), 200),
                    make_buyer_row("3", None, 300),
                ],
            };
            // 2b: Explicit UnitMapping::Unresolved -> Review (0 bytes)
            let explicit_unresolved_cell = JoinedCellResolutionSpec {
                cell_id: "cell.j07.explicit-unresolved".to_owned(),
                cut_digest: CUT_DIGEST.to_owned(),
                measure_name: "cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                left_relation: "Order".to_owned(),
                right_relation: "Customer".to_owned(),
                unit_spec: Some(unit_spec),
                preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert),
                rows: vec![
                    make_buyer_row("1", Some("A"), 100),
                    make_buyer_row("2", Some("B"), 200),
                    JoinedUnitRow {
                        left_grain_id: "4".to_owned(),
                        mapping: UnitMapping::Unresolved {
                            detail: "redacted buyer mapping".to_owned(),
                        },
                        contribution_minor_units: 50,
                        source_fanout: SourceFanout::None,
                        match_state: None,
                    },
                ],
            };
            // 2c: Relation with `privacyUnit: null` (`UnmappedOrder`) -> Review (0 bytes)
            let unmapped_relation_cell = JoinedCellResolutionSpec {
                cell_id: "cell.j07.unmapped-relation".to_owned(),
                cut_digest: CUT_DIGEST.to_owned(),
                measure_name: "cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                left_relation: "UnmappedOrder".to_owned(),
                right_relation: "Customer".to_owned(),
                unit_spec: None,
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                rows: vec![
                    make_buyer_row("1", Some("A"), 100),
                    make_buyer_row("2", Some("B"), 200),
                ],
            };

            let cases = [
                (
                    "req.v08.boundary.null-buyer",
                    "Order",
                    "purchase",
                    null_buyer_cell,
                ),
                (
                    "req.v08.boundary.explicit-unresolved",
                    "Order",
                    "purchase",
                    explicit_unresolved_cell,
                ),
                (
                    "req.v08.boundary.unmapped-relation",
                    "UnmappedOrder",
                    "unmapped_purchase",
                    unmapped_relation_cell,
                ),
            ];

            for (req_id, left_rel, rel_name, cell) in cases {
                let ir = restricted_order_sum_join_ir(&pair, left_rel, rel_name);
                let candidate = JoinCandidateSpec {
                    dataset_id: format!("Dataset_{req_id}"),
                    query: ir.clone(),
                    join_receipt: None,
                    extra_surfaces: Vec::new(),
                    stable_references: Vec::new(),
                };
                let bundle = build_synthetic_join_bundle(
                    &serde_json::to_value(&ir).expect("ir json"),
                    &json!([{"total_cents": 600}]),
                );
                let auth = build_auth_request(
                    &pair,
                    COMMERCE_AUDIENCE,
                    "purpose.j07.commerce-report",
                    DEST_COMMERCE,
                    left_rel,
                    ReleaseMode::RestrictedAggregate,
                    &[&format!("{left_rel}.cents")],
                    &[rel_name],
                );
                let hist = build_history_request(COMMERCE_AUDIENCE, &format!("{req_id}.ken"));
                let mut sink = InstrumentedSink::new(DEST_COMMERCE);

                let outcome = gate.submit_joined_and_deliver(
                    &ManagedJoinSubmission {
                        interface: AdapterInterface::Cli,
                        submitter_id: SUBMITTER_ID.to_owned(),
                        submitter_credential: &submitter_secret,
                        session_export: SessionExportState::Authorized,
                        request_id: req_id.to_owned(),
                        artifact_name: format!("{req_id}.ken"),
                        auth_request: &auth,
                        catalog_pair: &pair,
                        candidate: &candidate,
                        auxiliary_associations: &[],
                        trusted_association_labels: &BTreeMap::new(),
                        coverage: build_coverage(req_id),
                        source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                        history_request: &hist,
                        bundle: &bundle,
                        renderer: &renderer,
                        staging_target: &StagingTarget::KenBinaryV2,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                        joined_cells: &[cell],
                        restricted_value_basis: BranchValueBasis::FrozenContributions,
                        restricted_known_units: &[],
                        staged_projection: None,
                        non_restricted_witness: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                    },
                    &mut sink,
                    &mut audit_log,
                );

                assert_eq!(
                    outcome.public_response,
                    ManagedPublicResponse::Blocked {
                        code: RELEASE_BLOCKED_CODE.to_owned()
                    },
                    "{req_id} must return uniform RELEASE_BLOCKED"
                );
                assert_eq!(outcome.delivered_bytes_count, 0);
                assert_eq!(sink.total_bytes_written(), 0);
                let priv_dec = outcome.private_decision.as_ref().expect("private decision");
                assert_eq!(
                    priv_dec.verdict(),
                    ReleaseVerdict::Review,
                    "{req_id} with unresolved/unknown unit mapping must yield Review, got {:?} (deny={:?}, review={:?})",
                    priv_dec.verdict(),
                    priv_dec.deny_reasons(),
                    priv_dec.review_reasons()
                );
                let audit_entries = audit_log.read_authorized(&audit_secret).expect("audit");
                assert!(matches!(
                    audit_entries.last().expect("entry").reason,
                    PrivilegedAuditReason::ReleaseReviewRequired { .. }
                ));
            }
        }

        // === Boundary 3: Missing relationship grant with relevant earlier audience files triggers review ===
        {
            let dir = TempStoreDir::new("boundary-earlier-files");
            // Policy permits reading Order & Customer, does NOT grant `purchase`!
            let policy = build_j07_policy(&pair, false, false);
            let (gate, submitter_secret, audit_secret, mut audit_log) =
                build_gate_and_store(&dir, policy.clone(), false);

            // Step 1: Commit an earlier permitted file to `COMMERCE_AUDIENCE` touching `Customer`
            let prior_query = CandidateQuerySpec {
                dataset_id: "PriorCustomerTiers".to_owned(),
                query: QueryIr {
                    version: DATA_QUERY_IR_VERSION.to_owned(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    parameters: BTreeMap::new(),
                    root: QueryNode::Project {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "Customer".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        fields: vec![ProjectedField {
                            alias: "tier".to_owned(),
                            expr: Expr::Field {
                                field_id: "public_tier".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    },
                },
                hidden_joins: Vec::new(),
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let prior_auth = build_auth_request(
                &pair,
                COMMERCE_AUDIENCE,
                "purpose.j07.commerce-report",
                DEST_COMMERCE,
                "Customer",
                ReleaseMode::PublicMaterial,
                &["Customer.public_tier"],
                &[],
            );
            let snap = gate
                .inner_gate()
                .worker()
                .store()
                .read_snapshot()
                .expect("read snapshot");
            let prior_disclosure = DisclosureClassifier::new()
                .evaluate(
                    &pair,
                    &snap.authorizer(),
                    &prior_auth,
                    &prior_query,
                    &DisclosureContext::default(),
                )
                .expect("classify prior release");
            assert_eq!(prior_disclosure.verdict(), ReleaseVerdict::Allow);
            let prior_bundle = build_synthetic_join_bundle(
                &serde_json::to_value(&prior_query.query).expect("v1 query"),
                &json!([{"tier": "Gold"}]),
            );
            let prior_staged = match stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &prior_disclosure,
                staged_projection: None,
                bundle: &prior_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage prior")
            {
                StagingOutcome::Staged(c) => c,
                other @ StagingOutcome::Blocked { .. } => {
                    panic!("expected prior staging to succeed, got {other:?}")
                }
            };
            let prior_hist = build_history_request(COMMERCE_AUDIENCE, "prior-customer-summary.ken");
            let mut prior_sink = InstrumentedSink::new(DEST_COMMERCE);
            let prior_outcome = gate.inner_gate().submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: SUBMITTER_ID.to_owned(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: CommitCandidateInput {
                        request_id: "req.v08.prior-customer.1".to_owned(),
                        package_id: None,
                        artifact_name: "prior-customer-summary.ken".to_owned(),
                        auth_request: &prior_auth,
                        catalog_pair: &pair,
                        candidate_queries: std::slice::from_ref(&prior_query),
                        auxiliary_associations: &[],
                        trusted_association_labels: &BTreeMap::new(),
                        coverage: build_coverage("PriorCustomerTiers"),
                        source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                        parent_artifact_digest: None,
                        scenario_digest: None,
                        overlay_digest: None,
                        branch_receipt_digest: None,
                        staged_projection: None,
                        history_request: &prior_hist,
                        staged_candidate: StagedCandidateInput::Staged(&prior_staged),
                        restricted_composition: None,
                        cross_policy_comparison: None,
                        non_restricted_witness: Some(PriorExposureModeling::DisclosedKnownUnits {
                            known_units: Vec::new(),
                            auxiliary_cells: Vec::new(),
                        }),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                    },
                },
                &mut prior_sink,
                &mut audit_log,
            );
            assert!(
                prior_outcome.public_response.is_allowed(),
                "earlier permitted Customer file must commit and deliver"
            );

            // Step 1b: Also commit an unrelated public catalog file (PublicOffer/PublicCategory)
            // to prove unrelated earlier files are NOT falsely flagged for `purchase` review.
            let unrelated_ir = permitted_public_join_ir(&pair);
            let unrelated_candidate = JoinCandidateSpec {
                dataset_id: "UnrelatedPublicCatalog".to_owned(),
                query: unrelated_ir.clone(),
                join_receipt: None,
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let unrelated_bundle = build_synthetic_join_bundle(
                &serde_json::to_value(&unrelated_ir).expect("v2 ir"),
                &json!([{"item_label": "Catalog", "tier_label": "Open"}]),
            );
            let unrelated_auth = build_auth_request(
                &pair,
                PUBLIC_AUDIENCE,
                "purpose.j07.public-catalog",
                DEST_PUBLIC,
                "PublicOffer",
                ReleaseMode::PublicMaterial,
                &["PublicOffer.offer_label", "PublicCategory.category_label"],
                &["catalog_listing"],
            );
            let unrelated_hist =
                build_history_request(PUBLIC_AUDIENCE, "disjoint-public-catalog.ken");
            let mut unrelated_sink = InstrumentedSink::new(DEST_PUBLIC);
            let unrelated_out = gate.submit_joined_and_deliver(
                &ManagedJoinSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: SUBMITTER_ID.to_owned(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.v08.unrelated-public.1".to_owned(),
                    artifact_name: "disjoint-public-catalog.ken".to_owned(),
                    auth_request: &unrelated_auth,
                    catalog_pair: &pair,
                    candidate: &unrelated_candidate,
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: build_coverage("UnrelatedPublicCatalog"),
                    source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                    history_request: &unrelated_hist,
                    bundle: &unrelated_bundle,
                    renderer: &renderer,
                    staging_target: &StagingTarget::KenBinaryV2,
                    protected_markers: BTreeSet::new(),
                    staging_limits: StagingLimits::default(),
                    joined_cells: &[],
                    restricted_value_basis: BranchValueBasis::FrozenContributions,
                    restricted_known_units: &[],
                    staged_projection: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                },
                &mut unrelated_sink,
                &mut audit_log,
            );
            assert!(unrelated_out.public_response.is_allowed());

            // Step 2: Now submit a joined candidate (`Order` ⋈ `Customer` on ungranted `purchase`)
            // to `COMMERCE_AUDIENCE` (which holds read grants for BOTH Order and Customer,
            // but NO relationship grant for `purchase`).
            let ungranted_ir = forbidden_purchase_unprojected_ir(&pair);
            let ungranted_candidate = JoinCandidateSpec {
                dataset_id: "UngrantedPurchaseJoin".to_owned(),
                query: ungranted_ir.clone(),
                join_receipt: None,
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let ungranted_bundle = build_synthetic_join_bundle(
                &serde_json::to_value(&ungranted_ir).expect("v2 ir"),
                &json!([{"item_label": "Widget", "tier_label": "Gold"}]),
            );
            let ungranted_auth = build_auth_request(
                &pair,
                COMMERCE_AUDIENCE,
                "purpose.j07.commerce-report",
                DEST_COMMERCE,
                "Order",
                ReleaseMode::FullDisclosure,
                &["Order.public_label", "Customer.public_tier"],
                &[],
            );
            let ungranted_hist =
                build_history_request(COMMERCE_AUDIENCE, "ungranted-purchase-join.ken");
            let mut join_sink = InstrumentedSink::new(DEST_COMMERCE);

            let outcome = gate.submit_joined_and_deliver(
                &ManagedJoinSubmission {
                    interface: AdapterInterface::Cli,
                    submitter_id: SUBMITTER_ID.to_owned(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.v08.boundary.ungranted-with-prior.1".to_owned(),
                    artifact_name: "ungranted-purchase-join.ken".to_owned(),
                    auth_request: &ungranted_auth,
                    catalog_pair: &pair,
                    candidate: &ungranted_candidate,
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: build_coverage("UngrantedPurchaseJoin"),
                    source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                    history_request: &ungranted_hist,
                    bundle: &ungranted_bundle,
                    renderer: &renderer,
                    staging_target: &StagingTarget::KenBinaryV2,
                    protected_markers: BTreeSet::new(),
                    staging_limits: StagingLimits::default(),
                    joined_cells: &[],
                    restricted_value_basis: BranchValueBasis::FrozenContributions,
                    restricted_known_units: &[],
                    staged_projection: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                },
                &mut join_sink,
                &mut audit_log,
            );

            assert_eq!(
                outcome.public_response,
                ManagedPublicResponse::Blocked {
                    code: RELEASE_BLOCKED_CODE.to_owned()
                }
            );
            assert_eq!(outcome.delivered_bytes_count, 0);
            assert_eq!(join_sink.total_bytes_written(), 0);

            let priv_dec = outcome.private_decision.as_ref().expect("private decision");
            assert_eq!(priv_dec.verdict(), ReleaseVerdict::Deny);
            assert!(
                !priv_dec.earlier_files_requiring_review().is_empty(),
                "missing relationship grant with relevant earlier audience file must trigger review of earlier files"
            );
            assert!(
                priv_dec
                    .earlier_files_requiring_review()
                    .iter()
                    .all(|f| f.artifact_name == "prior-customer-summary.ken"
                        && f.domain_id != "context"),
                "only the relevant Customer file should be flagged (no unrelated PublicOffer catalog or duplicate context entries): {:?}",
                priv_dec.earlier_files_requiring_review()
            );
            let flagged: &EarlierAudienceFileReview = &priv_dec.earlier_files_requiring_review()[0];
            assert_eq!(flagged.artifact_name, "prior-customer-summary.ken");
            assert_eq!(flagged.ungranted_relationship, "purchase");
            assert!(
                flagged.overlapping_relations.contains("Customer"),
                "flagged earlier file must record overlapping relation Customer: {flagged:?}"
            );
            assert!(
                priv_dec.review_reasons().iter().any(|r| matches!(
                    r,
                    JoinDisclosureReason::PriorAudienceFilesRequireReview { relationship, .. }
                        if relationship == "purchase"
                )),
                "review reasons must carry PriorAudienceFilesRequireReview: {:?}",
                priv_dec.review_reasons()
            );

            let entries = audit_log.read_authorized(&audit_secret).expect("audit");
            match &entries.last().expect("audit entry").reason {
                PrivilegedAuditReason::ReleaseDenied { reasons, .. } => {
                    assert!(
                        reasons
                            .iter()
                            .any(|r| r.contains("prior-customer-summary.ken")),
                        "privileged audit must name earlier audience file requiring review: {reasons:?}"
                    );
                }
                other => panic!("expected ReleaseDenied in privileged audit, got {other:?}"),
            }
        }

        // === Boundary 4: Deterministic seeded fuzz & stress ===
        // Varies visible fields, prior pseudonyms, hidden join predicates (key equality,
        // absence/anti-join, left outer, sort order, local & post-join filters), and repeated
        // buyers across seeded trials while recording recipient-visible byte counts (0 on every
        // blocked path!).
        {
            let seed = fixture["fuzzStress"]["seed"].as_u64().expect("fuzz seed");
            let trial_count = usize::try_from(
                fixture["fuzzStress"]["trialCount"]
                    .as_u64()
                    .expect("trialCount"),
            )
            .expect("trialCount fits usize");
            let mut rng = SeededRng::new(seed);

            let mut blocked_trials = 0usize;
            let mut allowed_trials = 0usize;
            let mut anti_join_trials = 0usize;
            let mut sort_filter_trials = 0usize;
            let mut prior_pseudonym_trials = 0usize;
            let mut repeated_buyer_trials = 0usize;
            let mut unresolved_unit_trials = 0usize;

            let dir = TempStoreDir::new("boundary-fuzz-stress");
            let policy = build_j07_policy(&pair, false, false);
            let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
            reg.register_policy(policy.clone()).expect("register");
            let authorizer = ReleaseAuthorizer::new(reg);
            let (gate, submitter_secret, _audit_secret, mut audit_log) =
                build_gate_and_store(&dir, policy.clone(), true);
            let unit_spec = ProtectionUnitSpec::from_catalog_relation(&pair, "Order")
                .expect("Order privacyUnit");
            let cert = PreaggregationCertificate::new(
                "cert.j07.fuzz",
                "ken.verifier/v1",
                unit_spec.clone(),
                "cents",
                CUT_DIGEST,
            )
            .expect("cert");

            for trial in 0..trial_count {
                let kind_pick = rng.next_usize(4);
                let visible_pick = rng.next_usize(3);
                let add_local_filter = rng.next_usize(2) == 1;
                let add_sort_limit = rng.next_usize(2) == 1;
                let add_prior_pseudonym = rng.next_usize(2) == 1;
                let buyer_mode = rng.next_usize(3); // 0=repeated single buyer, 1=null buyer, 2=permitted public join

                if buyer_mode == 2 && kind_pick == 0 && !add_prior_pseudonym {
                    // Permitted public join control inside stress loop
                    let ir = permitted_public_join_ir(&pair);
                    let candidate = JoinCandidateSpec {
                        dataset_id: format!("FuzzPublic_{trial}"),
                        query: ir.clone(),
                        join_receipt: None,
                        extra_surfaces: Vec::new(),
                        stable_references: Vec::new(),
                    };
                    let bundle = build_synthetic_join_bundle(
                        &serde_json::to_value(&ir).expect("ir"),
                        &json!([{"item_label": format!("Item-{trial}"), "tier_label": "Pub"}]),
                    );
                    let auth = build_auth_request(
                        &pair,
                        PUBLIC_AUDIENCE,
                        "purpose.j07.public-catalog",
                        DEST_PUBLIC,
                        "PublicOffer",
                        ReleaseMode::PublicMaterial,
                        &["PublicOffer.offer_label", "PublicCategory.category_label"],
                        &["catalog_listing"],
                    );
                    let hist =
                        build_history_request(PUBLIC_AUDIENCE, &format!("fuzz-pub-{trial}.ken"));
                    let mut sink = InstrumentedSink::new(DEST_PUBLIC);
                    let out = gate.submit_joined_and_deliver(
                        &ManagedJoinSubmission {
                            interface: AdapterInterface::Cli,
                            submitter_id: SUBMITTER_ID.to_owned(),
                            submitter_credential: &submitter_secret,
                            session_export: SessionExportState::Authorized,
                            request_id: format!("req.v08.fuzz.pub.{trial}"),
                            artifact_name: format!("fuzz-pub-{trial}.ken"),
                            auth_request: &auth,
                            catalog_pair: &pair,
                            candidate: &candidate,
                            auxiliary_associations: &[],
                            trusted_association_labels: &BTreeMap::new(),
                            coverage: build_coverage(&format!("FuzzPublic_{trial}")),
                            source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                            history_request: &hist,
                            bundle: &bundle,
                            renderer: &renderer,
                            staging_target: &StagingTarget::KenBinaryV2,
                            protected_markers: BTreeSet::new(),
                            staging_limits: StagingLimits::default(),
                            joined_cells: &[],
                            restricted_value_basis: BranchValueBasis::FrozenContributions,
                            restricted_known_units: &[],
                            staged_projection: None,
                            non_restricted_witness: None,
                            recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                        },
                        &mut sink,
                        &mut audit_log,
                    );
                    assert!(
                        out.public_response.is_allowed(),
                        "seed={seed} trial={trial}: permitted public control failed"
                    );
                    assert!(out.delivered_bytes_count > 0);
                    allowed_trials += 1;
                    continue;
                }

                // Build a protected `Order` <-> `Customer` join varying kind/direction/predicates/sort/projection
                let (join_kind, direction, left_op, right_op, eq_pairs) = match kind_pick {
                    0 => (
                        JoinKind::Inner,
                        JoinDirection::Forward,
                        if add_local_filter {
                            JoinOperand::Filter {
                                input: Box::new(silver_scan_v2("Order")),
                                predicate: Expr::Compare {
                                    cmp: CompareOp::Gte,
                                    left: Box::new(Expr::Field {
                                        field_id: "cents".to_owned(),
                                        semantic_type: SemanticType::ExactInt,
                                    }),
                                    right: Box::new(Expr::Literal {
                                        value: LiteralValue::ExactInt("100".to_owned()),
                                    }),
                                },
                            }
                        } else {
                            silver_scan_v2("Order")
                        },
                        if add_local_filter {
                            JoinOperand::Filter {
                                input: Box::new(silver_scan_v2("Customer")),
                                predicate: Expr::Compare {
                                    cmp: CompareOp::Eq,
                                    left: Box::new(Expr::Field {
                                        field_id: "region".to_owned(),
                                        semantic_type: SemanticType::String,
                                    }),
                                    right: Box::new(Expr::Literal {
                                        value: LiteralValue::String("us-west".to_owned()),
                                    }),
                                },
                            }
                        } else {
                            silver_scan_v2("Customer")
                        },
                        vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    ),
                    1 => (
                        JoinKind::Left,
                        JoinDirection::Forward,
                        silver_scan_v2("Order"),
                        silver_scan_v2("Customer"),
                        vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    ),
                    2 => {
                        anti_join_trials += 1;
                        (
                            JoinKind::Anti,
                            JoinDirection::Reverse,
                            silver_scan_v2("Customer"),
                            if add_local_filter {
                                JoinOperand::Filter {
                                    input: Box::new(silver_scan_v2("Order")),
                                    predicate: Expr::Compare {
                                        cmp: CompareOp::Gte,
                                        left: Box::new(Expr::Field {
                                            field_id: "cents".to_owned(),
                                            semantic_type: SemanticType::ExactInt,
                                        }),
                                        right: Box::new(Expr::Literal {
                                            value: LiteralValue::ExactInt("50".to_owned()),
                                        }),
                                    },
                                }
                            } else {
                                silver_scan_v2("Order")
                            },
                            vec![JoinEqualityPair {
                                left_field: "id".to_owned(),
                                right_field: "buyer".to_owned(),
                            }],
                        )
                    }
                    _ => {
                        anti_join_trials += 1;
                        (
                            JoinKind::Anti,
                            JoinDirection::Forward,
                            silver_scan_v2("Order"),
                            silver_scan_v2("Customer"),
                            vec![JoinEqualityPair {
                                left_field: "buyer".to_owned(),
                                right_field: "id".to_owned(),
                            }],
                        )
                    }
                };

                let mut node = QueryNodeV2::Join(JoinNode {
                    kind: join_kind,
                    relationship: "purchase".to_owned(),
                    direction,
                    left: left_op,
                    right: right_op,
                    equality_pairs: eq_pairs,
                });

                if add_sort_limit {
                    sort_filter_trials += 1;
                    let sort_field = if direction == JoinDirection::Reverse {
                        "region"
                    } else {
                        "cents"
                    };
                    let sort_type = if direction == JoinDirection::Reverse {
                        SemanticType::String
                    } else {
                        SemanticType::ExactInt
                    };
                    node = QueryNodeV2::Limit {
                        input: Box::new(QueryNodeV2::Sort {
                            input: Box::new(node),
                            keys: vec![SortKeyV2 {
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: sort_field.to_owned(),
                                    semantic_type: sort_type,
                                },
                                direction: SortDirection::Desc,
                                nulls: NullsOrder::Last,
                            }],
                        }),
                        count: 5,
                    };
                }

                // Vary visible projected fields (always valid for join kind/direction)
                let projected_fields = if direction == JoinDirection::Reverse {
                    match visible_pick {
                        0 => vec![ProjectedFieldV2 {
                            alias: format!("tier_out_{trial}"),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "public_tier".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                        1 => vec![ProjectedFieldV2 {
                            alias: format!("region_out_{trial}"),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                        _ => vec![ProjectedFieldV2 {
                            alias: format!("cust_alias_{trial}"),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    }
                } else {
                    match visible_pick {
                        0 => vec![ProjectedFieldV2 {
                            alias: format!("lbl_out_{trial}"),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "public_label".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                        1 if join_kind != JoinKind::Anti => vec![
                            ProjectedFieldV2 {
                                alias: format!("lbl_out_{trial}"),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "public_label".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedFieldV2 {
                                alias: format!("tier_out_{trial}"),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "public_tier".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                        ],
                        _ => vec![ProjectedFieldV2 {
                            alias: format!("buyer_tok_{trial}"),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "buyer".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    }
                };

                let ir = wrap_v2(
                    &pair,
                    QueryNodeV2::Project {
                        input: Box::new(node),
                        fields: projected_fields,
                    },
                );

                let mut context = DisclosureContext::default();
                if add_prior_pseudonym {
                    prior_pseudonym_trials += 1;
                    context.prior_releases.push(PriorReleaseSummary {
                        release_id: format!("prior.fuzz.{trial}"),
                        dataset_id: format!("PriorCustomerDataset_{trial}"),
                        exposed_fields: BTreeSet::from([SourceFieldRef::new("Customer", "id")]),
                        exposed_quasi_fields: BTreeSet::new(),
                        exposed_domains: BTreeSet::from(["storeA.customer/v1".to_owned()]),
                        stable_references: BTreeSet::from([StableReference {
                            kind: StableReferenceKind::Pseudonym,
                            domain: "storeA.customer/v1".to_owned(),
                            label: format!("renamed_pseudonym_{trial}"),
                            value_fingerprint: None,
                            source_fields: BTreeSet::from([SourceFieldRef::new("Customer", "id")]),
                        }]),
                    });
                }

                // Vary repeated buyers vs null buyer rows on restricted evaluation, matching actual
                // join operand relations and left-operand privacyUnit key (`buyer` vs `id`).
                let (cell_left_rel, cell_right_rel, cell_key_field) =
                    if direction == JoinDirection::Reverse {
                        ("Customer", "Order", "id")
                    } else {
                        ("Order", "Customer", "buyer")
                    };
                let cell_unit_spec =
                    ProtectionUnitSpec::new("storeA.customer/v1", vec![cell_key_field.to_owned()])
                        .expect("valid fuzz unit spec");
                let make_fuzz_row =
                    |grain_id: &str, unit_val: Option<&str>, cents: i128| JoinedUnitRow {
                        left_grain_id: grain_id.to_owned(),
                        mapping: UnitMapping::Resolved(BTreeMap::from([(
                            cell_key_field.to_owned(),
                            unit_val.map(|v| UnitKeyValue::String(v.to_owned())),
                        )])),
                        contribution_minor_units: cents,
                        source_fanout: SourceFanout::None,
                        match_state: None,
                    };
                let (mode, cells) = if buyer_mode == 0 {
                    repeated_buyer_trials += 1;
                    let order_count = 2 + rng.next_usize(3);
                    let rows: Vec<JoinedUnitRow> = (0..order_count)
                        .map(|idx| make_fuzz_row(&format!("ord-{trial}-{idx}"), Some("A"), 50))
                        .collect();
                    (
                        ReleaseMode::RestrictedAggregate,
                        vec![JoinedCellResolutionSpec {
                            cell_id: format!("cell.fuzz.rep.{trial}"),
                            cut_digest: CUT_DIGEST.to_owned(),
                            measure_name: "cents".to_owned(),
                            time_basis: "EVENT_TIME".to_owned(),
                            left_relation: cell_left_rel.to_owned(),
                            right_relation: cell_right_rel.to_owned(),
                            unit_spec: Some(cell_unit_spec),
                            preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert.clone()),
                            rows,
                        }],
                    )
                } else {
                    unresolved_unit_trials += 1;
                    (
                        ReleaseMode::RestrictedAggregate,
                        vec![JoinedCellResolutionSpec {
                            cell_id: format!("cell.fuzz.null.{trial}"),
                            cut_digest: CUT_DIGEST.to_owned(),
                            measure_name: "cents".to_owned(),
                            time_basis: "EVENT_TIME".to_owned(),
                            left_relation: cell_left_rel.to_owned(),
                            right_relation: cell_right_rel.to_owned(),
                            unit_spec: Some(cell_unit_spec),
                            preaggregation: PreaggregationMode::CertifiedPerUnitSum(cert.clone()),
                            rows: vec![
                                make_fuzz_row(&format!("ord-{trial}-a"), Some("A"), 100),
                                make_fuzz_row(&format!("ord-{trial}-b"), Some("B"), 100),
                                make_fuzz_row(&format!("ord-{trial}-n"), None, 100),
                            ],
                        }],
                    )
                };

                let candidate = JoinCandidateSpec {
                    dataset_id: format!("FuzzProtected_{trial}"),
                    query: ir.clone(),
                    join_receipt: None,
                    extra_surfaces: Vec::new(),
                    stable_references: Vec::new(),
                };
                let left_scope = if direction == JoinDirection::Reverse {
                    "Customer"
                } else {
                    "Order"
                };
                let auth = build_auth_request(
                    &pair,
                    COMMERCE_AUDIENCE,
                    "purpose.j07.commerce-report",
                    DEST_COMMERCE,
                    left_scope,
                    mode,
                    &["Order.public_label", "Customer.public_tier"],
                    &[],
                );

                // Direct classifier invariant check: `assoc.join.purchase` is ALWAYS present
                let inv = JoinDisclosureClassifier::new()
                    .classify_join_candidate(&pair, &candidate, &context)
                    .expect("classify v2 join candidate");
                assert!(
                    inv.disclosure_inventory()
                        .associations()
                        .contains_key("assoc.join.purchase"),
                    "seed={seed} trial={trial}: assoc.join.purchase must be preserved in private inventory"
                );
                if add_sort_limit {
                    assert!(inv.join_lineage().has_sort_ordering);
                    assert!(inv.join_lineage().has_limit_ranking);
                }

                // Direct evaluation invariant check
                let eval_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
                    auth_request: &auth,
                    authorizer: &authorizer,
                    catalog_pair: &pair,
                    candidate: &candidate,
                    context: &context,
                    history_snapshot: None,
                    witness_store: None,
                    coverage: build_coverage(&format!("FuzzProtected_{trial}")),
                    joined_cells: &cells,
                    restricted_value_basis: BranchValueBasis::FrozenContributions,
                    restricted_known_units: &[],
                })
                .expect("evaluate join disclosure");
                assert!(
                    eval_dec.verdict().blocks_release(),
                    "seed={seed} trial={trial}: ungranted protected join must block"
                );

                // Full managed gate check with counting sink: 0 recipient-visible bytes!
                let bundle = build_synthetic_join_bundle(
                    &serde_json::to_value(&ir).expect("ir"),
                    &json!([{"val": 1}]),
                );
                let hist =
                    build_history_request(COMMERCE_AUDIENCE, &format!("fuzz-blk-{trial}.ken"));
                let mut sink = InstrumentedSink::new(DEST_COMMERCE);
                let gate_out = gate.submit_joined_and_deliver(
                    &ManagedJoinSubmission {
                        interface: AdapterInterface::Cli,
                        submitter_id: SUBMITTER_ID.to_owned(),
                        submitter_credential: &submitter_secret,
                        session_export: SessionExportState::Authorized,
                        request_id: format!("req.v08.fuzz.blk.{trial}"),
                        artifact_name: format!("fuzz-blk-{trial}.ken"),
                        auth_request: &auth,
                        catalog_pair: &pair,
                        candidate: &candidate,
                        auxiliary_associations: &[],
                        trusted_association_labels: &BTreeMap::new(),
                        coverage: build_coverage(&format!("FuzzProtected_{trial}")),
                        source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                        history_request: &hist,
                        bundle: &bundle,
                        renderer: &renderer,
                        staging_target: &StagingTarget::KenBinaryV2,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                        joined_cells: &cells,
                        restricted_value_basis: BranchValueBasis::FrozenContributions,
                        restricted_known_units: &[],
                        staged_projection: None,
                        non_restricted_witness: None,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                    },
                    &mut sink,
                    &mut audit_log,
                );

                assert_eq!(
                    gate_out.public_response,
                    ManagedPublicResponse::Blocked {
                        code: RELEASE_BLOCKED_CODE.to_owned()
                    },
                    "seed={seed} trial={trial}: blocked trial must return uniform RELEASE_BLOCKED"
                );
                assert_eq!(
                    gate_out.delivered_bytes_count, 0,
                    "seed={seed} trial={trial}: blocked trial must report 0 delivered bytes"
                );
                assert_eq!(
                    sink.total_bytes_written(),
                    0,
                    "seed={seed} trial={trial}: counting sink must record 0 bytes on blocked path"
                );
                blocked_trials += 1;
            }

            // Classify generated trials to guarantee non-zero witness counts across all categories
            assert!(blocked_trials > 0, "must exercise blocked fuzz trials");
            assert!(allowed_trials > 0, "must exercise permitted control trials");
            assert!(anti_join_trials > 0, "must exercise anti-join trials");
            assert!(sort_filter_trials > 0, "must exercise sort/limit trials");
            assert!(
                prior_pseudonym_trials > 0,
                "must exercise prior pseudonym trials"
            );
            assert!(
                repeated_buyer_trials > 0,
                "must exercise repeated buyer trials"
            );
            assert!(
                unresolved_unit_trials > 0,
                "must exercise unresolved/null unit trials"
            );
            assert_eq!(blocked_trials + allowed_trials, trial_count);
        }
    }

    /// F-4 regression (1/2): `evaluate_joined_restricted_units` must bind `JoinedCellResolutionSpec`
    /// relations to `QueryIrV2` operands so masking `UnmappedOrder` as `Order` fails closed with `Review`.
    /// Oracle: RFC 11 §J01, RFC 12 §4, V08.
    #[test]
    fn f4_relation_substitution_masking_unmapped_order_as_order_fails_closed_with_review() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, true, false);
        let dir = TempStoreDir::new("f4-rel-subst");
        let (gate, submitter_secret, _audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy.clone(), true);
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(policy).expect("register policy");
        let authorizer = ReleaseAuthorizer::new(reg);

        let ir = restricted_order_sum_join_ir(&pair, "UnmappedOrder", "unmapped_purchase");
        let candidate = JoinCandidateSpec {
            dataset_id: "F4MaskedUnmappedOrder".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "UnmappedOrder",
            ReleaseMode::RestrictedAggregate,
            &["UnmappedOrder.cents"],
            &["unmapped_purchase"],
        );
        // Spoofed cell spec claims `left_relation: "Order"` (which has `privacyUnit`) instead of
        // the query's actual `UnmappedOrder` (which has `privacyUnit: null`).
        let spoofed_cell = JoinedCellResolutionSpec {
            cell_id: "cell.f4.spoofed".to_owned(),
            cut_digest: CUT_DIGEST.to_owned(),
            measure_name: "cents".to_owned(),
            time_basis: "EVENT_TIME".to_owned(),
            left_relation: "Order".to_owned(),
            right_relation: "Customer".to_owned(),
            unit_spec: None,
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            rows: vec![
                make_buyer_row("1", Some("A"), 100),
                make_buyer_row("2", Some("B"), 200),
            ],
        };

        let decision = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authorizer,
            catalog_pair: &pair,
            candidate: &candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F4MaskedUnmappedOrder"),
            joined_cells: std::slice::from_ref(&spoofed_cell),
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate join disclosure");

        assert_eq!(
            decision.verdict(),
            ReleaseVerdict::Review,
            "relation substitution masking UnmappedOrder as Order must fail closed with Review, got {:?} (deny={:?}, review={:?})",
            decision.verdict(),
            decision.deny_reasons(),
            decision.review_reasons()
        );
        assert!(
            decision.review_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::JoinUnitResolutionBlocked {
                    verdict: ReleaseVerdict::Review,
                    reasons,
                    ..
                } if reasons.iter().any(|ur| matches!(ur, UnitResolutionReason::UnresolvedUnitMapping { .. }))
            )),
            "review reasons must report JoinUnitResolutionBlocked/UnresolvedUnitMapping: {:?}",
            decision.review_reasons()
        );

        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"total_cents": 300}]),
        );
        let renderer = build_renderer_approval();
        let hist = build_history_request(COMMERCE_AUDIENCE, "f4-spoofed.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);
        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f4.spoofed".to_owned(),
                artifact_name: "f4-spoofed.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("F4MaskedUnmappedOrder"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[spoofed_cell],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );
        assert_eq!(
            outcome.public_response,
            ManagedPublicResponse::Blocked {
                code: RELEASE_BLOCKED_CODE.to_owned()
            }
        );
        assert_eq!(outcome.delivered_bytes_count, 0);
        assert_eq!(sink.total_bytes_written(), 0);
    }

    /// F-4 regression (2/2): Reverse join whose non-public `right_relation` (`UnmappedOrder`) has
    /// `privacyUnit = null` must fail closed with `Review`, while purely public lookup tables
    /// (`PublicCategory`) with `privacyUnit = null` remain allowed.
    /// Oracle: RFC 11 §J01, RFC 12 §4, V08.
    #[test]
    fn f4_reverse_join_non_public_right_relation_without_privacy_unit_requires_review() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, true, false);
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(policy.clone())
            .expect("register policy");
        let authorizer = ReleaseAuthorizer::new(reg);

        let customer_unit_spec =
            ProtectionUnitSpec::new("storeA.customer/v1", vec!["id".to_owned()])
                .expect("customer unit spec");
        let reverse_cell = JoinedCellResolutionSpec {
            cell_id: "cell.f4.reverse-unmapped".to_owned(),
            cut_digest: CUT_DIGEST.to_owned(),
            measure_name: "cents".to_owned(),
            time_basis: "EVENT_TIME".to_owned(),
            left_relation: "Customer".to_owned(),
            right_relation: "UnmappedOrder".to_owned(),
            unit_spec: Some(customer_unit_spec),
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            rows: vec![
                JoinedUnitRow {
                    left_grain_id: "cust-1".to_owned(),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        "id".to_owned(),
                        Some(UnitKeyValue::String("A".to_owned())),
                    )])),
                    contribution_minor_units: 100,
                    source_fanout: SourceFanout::None,
                    match_state: None,
                },
                JoinedUnitRow {
                    left_grain_id: "cust-2".to_owned(),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        "id".to_owned(),
                        Some(UnitKeyValue::String("B".to_owned())),
                    )])),
                    contribution_minor_units: 200,
                    source_fanout: SourceFanout::None,
                    match_state: None,
                },
            ],
        };

        // Direct unit-resolution check: non-public right_relation with privacyUnit = null -> Review
        let direct_outcome =
            resolve_joined_cell_units(&policy, &pair, &reverse_cell).expect("resolve units");
        assert!(
            matches!(
                direct_outcome,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ref reasons,
                    ..
                } if reasons.iter().any(|r| matches!(r, UnitResolutionReason::UnresolvedUnitMapping { .. }))
            ),
            "reverse join with non-public UnmappedOrder right_relation must block with Review, got {direct_outcome:?}"
        );

        // Whole-candidate evaluation check: reverse anti-join Customer ANTI JOIN UnmappedOrder
        let reverse_ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "unmapped_purchase".to_owned(),
                    direction: JoinDirection::Reverse,
                    left: silver_scan_v2("Customer"),
                    right: silver_scan_v2("UnmappedOrder"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "id".to_owned(),
                        right_field: "buyer".to_owned(),
                    }],
                })),
                keys: Vec::new(),
                measures: vec![MeasureV2 {
                    alias: "unmatched_count".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "F4ReverseUnmappedAnti".to_owned(),
            query: reverse_ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let mut auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Customer",
            ReleaseMode::RestrictedAggregate,
            &["Customer.id", "UnmappedOrder.buyer"],
            &["unmapped_purchase"],
        );
        auth.requested_transformations = BTreeSet::from(["identity".to_owned()]);
        let decision = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authorizer,
            catalog_pair: &pair,
            candidate: &candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F4ReverseUnmappedAnti"),
            joined_cells: &[reverse_cell],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate reverse join");
        assert!(
            decision.review_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::JoinUnitResolutionBlocked {
                    verdict: ReleaseVerdict::Review,
                    ..
                }
            )),
            "reverse join over UnmappedOrder must record Review unit resolution block: deny={:?}, review={:?}",
            decision.deny_reasons(),
            decision.review_reasons()
        );

        // Positive control: purely public right_relation (`PublicCategory`, privacyUnit = null,
        // all fields Public) still resolves to Checked.
        let public_lookup_cell = JoinedCellResolutionSpec {
            cell_id: "cell.f4.public-lookup".to_owned(),
            cut_digest: CUT_DIGEST.to_owned(),
            measure_name: "cents".to_owned(),
            time_basis: "EVENT_TIME".to_owned(),
            left_relation: "Order".to_owned(),
            right_relation: "PublicCategory".to_owned(),
            unit_spec: None,
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            rows: vec![
                make_buyer_row("1", Some("A"), 100),
                make_buyer_row("2", Some("B"), 200),
            ],
        };
        let public_outcome = resolve_joined_cell_units(&policy, &pair, &public_lookup_cell)
            .expect("resolve public lookup cell");
        assert!(
            matches!(public_outcome, UnitResolutionOutcome::Checked(_)),
            "purely public right lookup table PublicCategory must remain Checked, got {public_outcome:?}"
        );
    }

    /// F-5 regression (1/3): Right-only projection with dropped left pseudonymous key (`Order.buyer`)
    /// must NOT promote `Order.buyer` to a visible `RowField` / pseudonym `StableReference` in the
    /// v1 ledger bridge.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn f5_right_only_projection_does_not_promote_dropped_left_pseudonymous_key() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, true, false);
        let dir = TempStoreDir::new("f5-right-only");
        let (gate, submitter_secret, _audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        // Projects ONLY `Customer.public_tier` (right-only; `Order.buyer` dropped!).
        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Inner,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: silver_scan_v2("Order"),
                    right: silver_scan_v2("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                fields: vec![ProjectedFieldV2 {
                    alias: "tier_only".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "public_tier".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "F5RightOnlyJoin".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"tier_only": "Gold"}]),
        );
        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Customer.public_tier"],
            &["purchase"],
        );
        let hist = build_history_request(COMMERCE_AUDIENCE, "f5-right-only.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f5.right-only".to_owned(),
                artifact_name: "f5-right-only.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("F5RightOnlyJoin"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );

        assert!(
            outcome.public_response.is_allowed(),
            "granted right-only join with dropped left pseudonymous key must succeed, got {:?}",
            outcome.public_response
        );
        assert!(outcome.delivered_bytes_count > 0);
        assert_eq!(sink.total_bytes_written(), outcome.delivered_bytes_count);

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "f5-right-only.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "buyer")),
            "committed summary must retain dropped join key Order.buyer: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary.exposed_domains.contains("storeA.customer/v1"),
            "committed summary must retain customer identity domain: {:?}",
            summary.exposed_domains
        );
        assert!(
            summary.stable_references.is_empty(),
            "dropped left pseudonymous key must NOT be promoted into a visible pseudonym StableReference: {:?}",
            summary.stable_references
        );
    }

    /// F-5 regression (2/3): Grouped `COUNT` join must succeed through `ManagedJoinPublicationGate`
    /// when policy permits `count_exact`/`group_key` and does NOT permit `sum_exact`/`agg_sum`.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn f5_grouped_count_join_succeeds_without_sum_exact_permission() {
        let (_fixture, pair) = load_j07_fixture();
        // Clone J07 policy spec and replace `sum_exact`/`agg_sum` with `count_exact`/`agg_count`.
        let mut spec = build_j07_policy_spec(&pair, true, false);
        spec.permitted_transformations = BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "group_key".to_owned(),
            "count_exact".to_owned(),
            "agg_count".to_owned(),
        ]);
        let count_only_policy = ReleasePolicy::from_spec(spec).expect("valid count-only policy");

        let dir = TempStoreDir::new("f5-grouped-count");
        let (gate, submitter_secret, _audit_secret, mut audit_log) =
            build_gate_and_store(&dir, count_only_policy, false);
        let renderer = build_renderer_approval();

        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Inner,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: silver_scan_v2("Order"),
                    right: silver_scan_v2("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                keys: vec![
                    GroupKeyV2 {
                        alias: "offer_lbl".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "public_label".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    },
                    GroupKeyV2 {
                        alias: "cust_tier".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "public_tier".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    },
                ],
                measures: vec![MeasureV2 {
                    alias: "order_count".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "F5GroupedCountJoin".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"offer_lbl": "Widget", "cust_tier": "Gold", "order_count": 3}]),
        );
        let mut auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.public_label", "Customer.public_tier"],
            &["purchase"],
        );
        auth.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "group_key".to_owned(),
            "count_exact".to_owned(),
            "agg_count".to_owned(),
        ]);
        let hist = build_history_request(COMMERCE_AUDIENCE, "f5-grouped-count.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f5.grouped-count".to_owned(),
                artifact_name: "f5-grouped-count.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("F5GroupedCountJoin"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );

        assert!(
            outcome.public_response.is_allowed(),
            "grouped COUNT join without sum_exact permission must succeed, got {:?}",
            outcome.public_response
        );
        assert!(outcome.delivered_bytes_count > 0);
    }

    /// F-5 regression (3/3): Committed `PriorExposureRecord.release_summary` through
    /// `ManagedJoinPublicationGate` must retain hidden filter/sort fields and identity domains.
    /// Oracle: RFC 11 §J07, RFC 12 §3 & §5, V08.
    #[test]
    fn f5_committed_exposure_summary_retains_hidden_filter_and_sort_domains() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, true, false);
        let dir = TempStoreDir::new("f5-hidden-summary");
        let (gate, submitter_secret, _audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        // Hidden local filter on `Order.id` (domain `storeA.order/v1`) and hidden post-join sort
        // on `Customer.region` (role `Quasi`), projecting only `Order.public_label`.
        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Sort {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Inner,
                        relationship: "purchase".to_owned(),
                        direction: JoinDirection::Forward,
                        left: JoinOperand::Filter {
                            input: Box::new(silver_scan_v2("Order")),
                            predicate: Expr::IsNull {
                                input: Box::new(Expr::Field {
                                    field_id: "id".to_owned(),
                                    semantic_type: SemanticType::String,
                                }),
                                negated: true,
                            },
                        },
                        right: silver_scan_v2("Customer"),
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    })),
                    keys: vec![SortKeyV2 {
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    }],
                }),
                fields: vec![ProjectedFieldV2 {
                    alias: "lbl".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "public_label".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "F5HiddenFilterSortJoin".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        // Pre-classify to label the hidden filter/sort associations under granted `purchase`
        // so the release commits and we can inspect the ledger's `PriorExposureRecord.release_summary`.
        let inv = JoinDisclosureClassifier::new()
            .classify_join_candidate(&pair, &candidate, &DisclosureContext::default())
            .expect("classify hidden filter/sort join");
        let trusted_labels: BTreeMap<String, String> = inv
            .disclosure_inventory()
            .associations()
            .keys()
            .filter(|id| !id.starts_with("assoc.join."))
            .map(|id| (id.clone(), "purchase".to_owned()))
            .collect();

        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"lbl": "Widget"}]),
        );
        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.public_label"],
            &["purchase"],
        );
        let hist = build_history_request(COMMERCE_AUDIENCE, "f5-hidden-filter-sort.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f5.hidden-filter-sort".to_owned(),
                artifact_name: "f5-hidden-filter-sort.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels,
                coverage: build_coverage("F5HiddenFilterSortJoin"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );
        assert!(
            outcome.public_response.is_allowed(),
            "trusted-labeled hidden filter/sort join must commit, got {:?}",
            outcome.public_response
        );

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "f5-hidden-filter-sort.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "id")),
            "committed summary must retain hidden local filter field Order.id: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Customer", "region")),
            "committed summary must retain hidden sort field Customer.region: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary.exposed_domains.contains("storeA.order/v1"),
            "committed summary must retain hidden filter identity domain storeA.order/v1: {:?}",
            summary.exposed_domains
        );
        assert!(
            summary
                .exposed_quasi_fields
                .contains(&SourceFieldRef::new("Customer", "region")),
            "committed summary must retain hidden sort quasi field Customer.region: {:?}",
            summary.exposed_quasi_fields
        );
    }

    /// F-6 regression: Granted `JoinKind::Anti` and granted `JoinKind::Left` with a `V06`
    /// absence/null receipt must return `Allow` (join-absence `PredicatePresence` is governed by
    /// `assoc.join.<relationship>`), while ungranted anti/left joins and unlabeled local/post-join
    /// filters still return `Deny` with 0 delivered bytes.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn f6_granted_anti_and_left_v06_absence_joins_allow_while_ungranted_and_filtered_deny() {
        let (_fixture, pair) = load_j07_fixture();
        let granted_policy = build_j07_policy(&pair, true, false);
        let ungranted_policy = build_j07_policy(&pair, false, false);

        let mut granted_reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        granted_reg
            .register_policy(granted_policy.clone())
            .expect("register granted policy");
        let granted_authz = ReleaseAuthorizer::new(granted_reg);

        let mut ungranted_reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        ungranted_reg
            .register_policy(ungranted_policy.clone())
            .expect("register ungranted policy");
        let ungranted_authz = ReleaseAuthorizer::new(ungranted_reg);

        // --- Part A: Granted JoinKind::Anti returns Allow (and passes ManagedJoinPublicationGate) ---
        let anti_ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: silver_scan_v2("Order"),
                    right: silver_scan_v2("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                fields: vec![ProjectedFieldV2 {
                    alias: "unmatched_offer".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "public_label".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        );
        let anti_candidate = JoinCandidateSpec {
            dataset_id: "F6GrantedAntiJoin".to_owned(),
            query: anti_ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let anti_auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.public_label"],
            &["purchase"],
        );
        let anti_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &anti_auth,
            authorizer: &granted_authz,
            catalog_pair: &pair,
            candidate: &anti_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F6GrantedAntiJoin"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate granted anti join");
        assert_eq!(
            anti_dec.verdict(),
            ReleaseVerdict::Allow,
            "granted Anti join must return Allow, got {:?} (deny={:?}, review={:?})",
            anti_dec.verdict(),
            anti_dec.deny_reasons(),
            anti_dec.review_reasons()
        );
        let join_assoc = anti_dec
            .join_inventory()
            .disclosure_inventory()
            .associations()
            .get("assoc.join.purchase")
            .expect("assoc.join.purchase recorded");
        assert!(
            join_assoc
                .channels
                .contains(&DependencyChannel::PredicatePresence),
            "assoc.join.purchase must still record PredicatePresence channel"
        );

        // Full gate check: granted anti join delivers committed bytes (> 0)
        let granted_dir = TempStoreDir::new("f6-granted-anti");
        let (granted_gate, granted_sub_secret, _granted_audit_secret, mut granted_audit_log) =
            build_gate_and_store(&granted_dir, granted_policy, false);
        let renderer = build_renderer_approval();
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&anti_ir).expect("ir json"),
            &json!([{"unmatched_offer": "Widget"}]),
        );
        let granted_hist = build_history_request(COMMERCE_AUDIENCE, "f6-granted-anti.ken");
        let mut granted_sink = InstrumentedSink::new(DEST_COMMERCE);
        let granted_gate_out = granted_gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &granted_sub_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f6.granted-anti".to_owned(),
                artifact_name: "f6-granted-anti.ken".to_owned(),
                auth_request: &anti_auth,
                catalog_pair: &pair,
                candidate: &anti_candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("F6GrantedAntiJoin"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &granted_hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut granted_sink,
            &mut granted_audit_log,
        );
        assert!(
            granted_gate_out.public_response.is_allowed(),
            "granted Anti join must pass ManagedJoinPublicationGate, got {:?}",
            granted_gate_out.public_response
        );
        assert!(granted_gate_out.delivered_bytes_count > 0);
        assert_eq!(
            granted_sink.total_bytes_written(),
            granted_gate_out.delivered_bytes_count
        );

        // Full gate check: ungranted anti join still returns Deny + RELEASE_BLOCKED + 0 bytes
        let dir = TempStoreDir::new("f6-ungranted-anti");
        let (ungranted_gate, submitter_secret, _audit_secret, mut audit_log) =
            build_gate_and_store(&dir, ungranted_policy, false);
        let hist = build_history_request(COMMERCE_AUDIENCE, "f6-ungranted-anti.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);
        let ungranted_gate_out = ungranted_gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f6.ungranted-anti".to_owned(),
                artifact_name: "f6-ungranted-anti.ken".to_owned(),
                auth_request: &anti_auth,
                catalog_pair: &pair,
                candidate: &anti_candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("F6GrantedAntiJoin"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );
        assert_eq!(
            ungranted_gate_out.public_response,
            ManagedPublicResponse::Blocked {
                code: RELEASE_BLOCKED_CODE.to_owned()
            }
        );
        assert_eq!(ungranted_gate_out.delivered_bytes_count, 0);
        assert_eq!(sink.total_bytes_written(), 0);

        // Control: Granted Anti join with an unlabeled local Filter on `Order.buyer` MUST STILL DENY
        let filtered_anti_ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: JoinOperand::Filter {
                        input: Box::new(silver_scan_v2("Order")),
                        predicate: Expr::IsNull {
                            input: Box::new(Expr::Field {
                                field_id: "buyer".to_owned(),
                                semantic_type: SemanticType::String,
                            }),
                            negated: true,
                        },
                    },
                    right: silver_scan_v2("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                fields: vec![ProjectedFieldV2 {
                    alias: "unmatched_offer".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "public_label".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        );
        let filtered_anti_candidate = JoinCandidateSpec {
            dataset_id: "F6FilteredAntiJoin".to_owned(),
            query: filtered_anti_ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let filtered_anti_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &anti_auth,
            authorizer: &granted_authz,
            catalog_pair: &pair,
            candidate: &filtered_anti_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F6FilteredAntiJoin"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate filtered anti join");
        assert_eq!(
            filtered_anti_dec.verdict(),
            ReleaseVerdict::Deny,
            "unlabeled local filter on join key inside granted Anti join must still Deny"
        );

        // --- Part B: Granted JoinKind::Left with V06 absence/null receipt returns Allow ---
        let rfc11_pair = load_rfc11_customer_order_pair();
        let vectors: Value =
            serde_json::from_str(V06_JOIN_RECEIPT_VECTORS_JSON).expect("parse V06 vectors");
        let left_vec = vectors["vectors"]
            .as_array()
            .expect("vectors array")
            .iter()
            .find(|v| v["id"] == "V06-forward-left-matched-null-and-absent")
            .expect("V06 forward left vector");
        let mut v06_receipt =
            decode_join_receipt_json(left_vec["input"].as_str().expect("input json").as_bytes())
                .expect("decode V06 join receipt");
        let rfc11_left_ir = wrap_v2(
            &rfc11_pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Left,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: silver_scan_v2("Order"),
                    right: silver_scan_v2("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                fields: vec![ProjectedFieldV2 {
                    alias: "buyer_region".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        );
        v06_receipt.query_ir_digest =
            query_ir_v2_digest_hex(&rfc11_left_ir).expect("digest rfc11 left ir");
        v06_receipt.coverage.decision_digest = domain_digest_hex(
            JOIN_DECISION_DOMAIN,
            &json!({
                "queryIrDigest": v06_receipt.query_ir_digest,
                "status": "established",
                "leftWitnessDigest": v06_receipt.coverage.left_witness_digest,
                "matchWitnessDigest": v06_receipt.coverage.match_witness_digest,
                "demandedKeysDigest": v06_receipt.coverage.demanded_keys_digest,
                "coverageMode": v06_receipt.coverage.coverage_mode,
                "trustSnapshotDigest": v06_receipt.coverage.trust_snapshot_digest,
                "admissionPolicyDigest": v06_receipt.coverage.admission_policy_digest,
            }),
        )
        .expect("recompute decision digest");
        v06_receipt.receipt_digest =
            compute_join_receipt_digest_hex(&v06_receipt).expect("recompute receipt digest");

        let rfc11_granted_policy = build_j07_policy(&rfc11_pair, true, false);
        let mut rfc11_granted_reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        rfc11_granted_reg
            .register_policy(rfc11_granted_policy)
            .expect("register rfc11 granted policy");
        let rfc11_granted_authz = ReleaseAuthorizer::new(rfc11_granted_reg);

        let rfc11_ungranted_policy = build_j07_policy(&rfc11_pair, false, false);
        let mut rfc11_ungranted_reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        rfc11_ungranted_reg
            .register_policy(rfc11_ungranted_policy)
            .expect("register rfc11 ungranted policy");
        let rfc11_ungranted_authz = ReleaseAuthorizer::new(rfc11_ungranted_reg);

        let left_candidate = JoinCandidateSpec {
            dataset_id: "F6GrantedLeftV06".to_owned(),
            query: rfc11_left_ir,
            join_receipt: Some(v06_receipt),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let left_auth = build_auth_request(
            &rfc11_pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Customer.region"],
            &["purchase"],
        );
        let left_granted_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &left_auth,
            authorizer: &rfc11_granted_authz,
            catalog_pair: &rfc11_pair,
            candidate: &left_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F6GrantedLeftV06"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate granted left v06 join");
        assert_eq!(
            left_granted_dec.verdict(),
            ReleaseVerdict::Allow,
            "granted Left join with V06 absence/null receipt must return Allow, got {:?} (deny={:?}, review={:?})",
            left_granted_dec.verdict(),
            left_granted_dec.deny_reasons(),
            left_granted_dec.review_reasons()
        );
        assert_eq!(
            left_granted_dec
                .join_inventory()
                .join_lineage()
                .verified_absence_count,
            Some(1)
        );
        assert_eq!(
            left_granted_dec
                .join_inventory()
                .join_lineage()
                .null_key_count,
            Some(1)
        );

        let left_ungranted_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &left_auth,
            authorizer: &rfc11_ungranted_authz,
            catalog_pair: &rfc11_pair,
            candidate: &left_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F6GrantedLeftV06"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate ungranted left v06 join");
        assert_eq!(
            left_ungranted_dec.verdict(),
            ReleaseVerdict::Deny,
            "ungranted Left join with V06 absence/null receipt must Deny"
        );
        let _ = ungranted_authz;
    }

    /// F-7 regression (1/2): `is_purely_public_join_domain` must respect policy field-classification
    /// overrides (a field overridden to `Protected` must NOT be auto-labeled as a purely public
    /// join domain across prior releases).
    /// Oracle: RFC 12 §3 & §6, V08.
    #[test]
    fn f7_policy_protected_override_prevents_public_join_domain_auto_labeling() {
        let (_fixture, pair) = load_j07_fixture();
        let mut spec = build_j07_policy_spec(&pair, false, false);
        // Override `PublicOffer.category_code` to `Protected` and add a FullDisclosure grant
        // covering `PublicOffer`/`PublicCategory`/`catalog_listing`.
        spec.field_classifications.insert(
            "PublicOffer.category_code".to_owned(),
            FieldClassification::Protected,
        );
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("pair binding");
        let effective_interval =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("valid interval");
        spec.grants.push(ReleaseGrant {
            grant_id: "grant.f7.public-override-full".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::FullDisclosure,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: PUBLIC_AUDIENCE.to_owned(),
            purpose: "purpose.j07.public-catalog".to_owned(),
            destination: DEST_PUBLIC.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair,
            scopes: BTreeSet::from(["PublicOffer".to_owned(), "PublicCategory".to_owned()]),
            allowed_fields: BTreeSet::from([
                "PublicOffer.offer_label".to_owned(),
                "PublicOffer.category_code".to_owned(),
                "PublicCategory.category_label".to_owned(),
                "PublicCategory.code".to_owned(),
            ]),
            allowed_relationships: BTreeSet::from(["catalog_listing".to_owned()]),
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        });
        let override_policy = ReleasePolicy::from_spec(spec).expect("valid override policy");

        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(override_policy)
            .expect("register override policy");
        let authorizer = ReleaseAuthorizer::new(reg);

        let ir = permitted_public_join_ir(&pair);
        let candidate = JoinCandidateSpec {
            dataset_id: "F7OverridePublicJoin".to_owned(),
            query: ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let context = DisclosureContext {
            prior_releases: vec![PriorReleaseSummary {
                release_id: "prior.f7.cat".to_owned(),
                dataset_id: "PriorPublicCategory".to_owned(),
                exposed_fields: BTreeSet::from([SourceFieldRef::new("PublicCategory", "code")]),
                exposed_quasi_fields: BTreeSet::new(),
                exposed_domains: BTreeSet::from(["storeA.public_category/v1".to_owned()]),
                stable_references: BTreeSet::new(),
            }],
            auxiliary_associations: Vec::new(),
            trusted_association_labels: BTreeMap::new(),
        };
        let auth = build_auth_request(
            &pair,
            PUBLIC_AUDIENCE,
            "purpose.j07.public-catalog",
            DEST_PUBLIC,
            "PublicOffer",
            ReleaseMode::FullDisclosure,
            &["PublicOffer.offer_label", "PublicCategory.category_label"],
            &["catalog_listing"],
        );

        let decision = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authorizer,
            catalog_pair: &pair,
            candidate: &candidate,
            context: &context,
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F7OverridePublicJoin"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate override join");

        assert_eq!(
            decision.verdict(),
            ReleaseVerdict::Deny,
            "policy Protected override on PublicOffer.category_code must block auto-labeling cross-release shared token linkage, got {:?}",
            decision.verdict()
        );
        assert!(
            decision.deny_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::Disclosure(DisclosureReason::MissingLinkageGrant {
                    shared_key,
                    ..
                }) if shared_key == "storeA.public_category/v1"
            )),
            "deny reasons must include MissingLinkageGrant on storeA.public_category/v1: {:?}",
            decision.deny_reasons()
        );

        // Control: Without the Protected override (all fields Public), auto-labeling succeeds -> Allow.
        let mut public_spec = build_j07_policy_spec(&pair, false, false);
        let catalog_pair_ctrl =
            CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("pair binding");
        let effective_interval_ctrl =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("valid interval");
        public_spec.grants.push(ReleaseGrant {
            grant_id: "grant.f7.public-control-full".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval: effective_interval_ctrl,
            mode: ReleaseMode::FullDisclosure,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: PUBLIC_AUDIENCE.to_owned(),
            purpose: "purpose.j07.public-catalog".to_owned(),
            destination: DEST_PUBLIC.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair_ctrl,
            scopes: BTreeSet::from(["PublicOffer".to_owned(), "PublicCategory".to_owned()]),
            allowed_fields: BTreeSet::from([
                "PublicOffer.offer_label".to_owned(),
                "PublicOffer.category_code".to_owned(),
                "PublicCategory.category_label".to_owned(),
                "PublicCategory.code".to_owned(),
            ]),
            allowed_relationships: BTreeSet::from(["catalog_listing".to_owned()]),
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        });
        let public_policy = ReleasePolicy::from_spec(public_spec).expect("valid control policy");
        let mut ctrl_reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        ctrl_reg
            .register_policy(public_policy)
            .expect("register control policy");
        let ctrl_authorizer = ReleaseAuthorizer::new(ctrl_reg);
        let ctrl_decision = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &ctrl_authorizer,
            catalog_pair: &pair,
            candidate: &candidate,
            context: &context,
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F7OverridePublicJoin"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate control join");
        assert_eq!(
            ctrl_decision.verdict(),
            ReleaseVerdict::Allow,
            "purely public join domain without Protected override must remain Allow, got {:?}",
            ctrl_decision.verdict()
        );
    }

    /// F-7 regression (2/2): `match_exposure_overlap` must NEVER silently skip legacy/external
    /// exposures with `release_summary: None` when an ungranted join relationship is evaluated;
    /// it must extract witness-store domains when available and conservatively flag them for review.
    /// Oracle: RFC 11 §J07, RFC 12 §5, V08.
    #[test]
    fn f7_earlier_exposure_without_release_summary_is_flagged_for_review_when_ungranted() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, false, false);
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(policy).expect("register policy");
        let authorizer = ReleaseAuthorizer::new(reg);

        let overlap = build_j07_overlap_index();
        let mut ledger = ProtectedHistoryLedger::new();
        ledger
            .insert_partition(LedgerPartition::empty(PUBLIC_DOMAIN).expect("pub part"))
            .expect("insert pub");
        let mut comm = LedgerPartition::empty(COMMERCE_DOMAIN).expect("comm part");

        // 1. Legacy exposure with `release_summary: None` and no witness store entry
        comm.append(PriorExposureRecord {
            exposure_id: "exp.f7.legacy-no-summary".to_owned(),
            domain_id: COMMERCE_DOMAIN.to_owned(),
            sequence: 1,
            decision_id: "dec.f7.legacy.1".to_owned(),
            audience_id: COMMERCE_AUDIENCE.to_owned(),
            policy_id: POLICY_ID.to_owned(),
            policy_revision: 1,
            mode: ReleaseMode::FullDisclosure,
            kind: ExposureKind::FullDisclosure,
            artifact_name: "legacy-external-import.ken".to_owned(),
            byte_digest: "1".repeat(64),
            witness: WitnessAvailability::NotRequired,
            release_summary: None,
        })
        .expect("append legacy exposure");

        // 2. Witness-backed exposure with `release_summary: None` whose witness mentions `storeA.customer/v1`
        let known_unit = ProtectedUnitKey::new(
            "storeA.customer/v1",
            vec![UnitKeyValue::String("A".to_owned())],
        )
        .expect("unit key");
        let witness = PriorExposureWitness::new(
            "wit.f7.summaryless.2",
            "exp.f7.witness-no-summary",
            PriorExposureModeling::DisclosedKnownUnits {
                known_units: vec![ken_bundle::publisher::KnownUnitDisclosure::with_value(
                    known_unit, 100,
                )],
                auxiliary_cells: Vec::new(),
            },
        )
        .expect("build witness");
        let witness_digest = witness.witness_digest().to_owned();
        let mut witness_store = ProtectedWitnessStore::new();
        witness_store.insert(witness).expect("insert witness");

        comm.append(PriorExposureRecord {
            exposure_id: "exp.f7.witness-no-summary".to_owned(),
            domain_id: COMMERCE_DOMAIN.to_owned(),
            sequence: 2,
            decision_id: "dec.f7.witness.2".to_owned(),
            audience_id: COMMERCE_AUDIENCE.to_owned(),
            policy_id: POLICY_ID.to_owned(),
            policy_revision: 1,
            mode: ReleaseMode::FullDisclosure,
            kind: ExposureKind::FullDisclosure,
            artifact_name: "witness-backed-legacy.ken".to_owned(),
            byte_digest: "2".repeat(64),
            witness: WitnessAvailability::Present { witness_digest },
            release_summary: None,
        })
        .expect("append witness exposure");
        ledger.insert_partition(comm).expect("insert comm");

        let hist_req = build_history_request(COMMERCE_AUDIENCE, "candidate-ungranted.ken");
        let HistoryResolutionOutcome::Resolved(history_snapshot) =
            resolve_history_snapshot(&overlap, &ledger, &hist_req).expect("resolve history")
        else {
            panic!("expected resolved history snapshot");
        };

        let ir = forbidden_purchase_unprojected_ir(&pair);
        let candidate = JoinCandidateSpec {
            dataset_id: "F7UngrantedJoin".to_owned(),
            query: ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.public_label", "Customer.public_tier"],
            &[],
        );

        let decision = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authorizer,
            catalog_pair: &pair,
            candidate: &candidate,
            context: &DisclosureContext::default(),
            history_snapshot: Some(&history_snapshot),
            witness_store: Some(&witness_store),
            coverage: build_coverage("F7UngrantedJoin"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate ungranted join with summaryless history");

        assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
        let flagged_names: BTreeSet<&str> = decision
            .earlier_files_requiring_review()
            .iter()
            .map(|f| f.artifact_name.as_str())
            .collect();
        assert!(
            flagged_names.contains("legacy-external-import.ken"),
            "legacy exposure with release_summary: None must be conservatively flagged: {:?}",
            decision.earlier_files_requiring_review()
        );
        assert!(
            flagged_names.contains("witness-backed-legacy.ken"),
            "witness-backed exposure with release_summary: None must be flagged: {:?}",
            decision.earlier_files_requiring_review()
        );
        let witness_flagged = decision
            .earlier_files_requiring_review()
            .iter()
            .find(|f| f.artifact_name == "witness-backed-legacy.ken")
            .expect("witness-backed review entry");
        assert!(
            witness_flagged
                .overlapping_domains
                .contains("storeA.customer/v1"),
            "witness-backed exposure should record overlapping domain from witness_store: {witness_flagged:?}"
        );
        assert!(
            decision.review_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::PriorAudienceFilesRequireReview { relationship, .. }
                    if relationship == "purchase"
            )),
            "review reasons must carry PriorAudienceFilesRequireReview: {:?}",
            decision.review_reasons()
        );
    }

    /// F-8 regression (1/3): Stacked pass-through `Project` (`tier = AliasRef("tier")`) below
    /// `Group` must resolve against the previous stage's alias map instead of overwriting
    /// `"tier" => AliasRef("tier")` in place and stack-overflowing in `ManagedJoinPublicationGate`.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn f8_stacked_passthrough_project_below_group_commits_without_overflow() {
        let (_fixture, pair) = load_j07_fixture();
        let mut spec = build_j07_policy_spec(&pair, false, false);
        spec.permitted_transformations
            .insert("agg_count".to_owned());
        spec.permitted_transformations
            .insert("count_exact".to_owned());
        let policy = ReleasePolicy::from_spec(spec).expect("valid policy");

        let dir = TempStoreDir::new("f8-passthrough-below-group");
        let (gate, submitter_secret, audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        // Project1(tier = JoinField(Left, "offer_label"))
        //   -> Project2(tier = AliasRef("tier"))
        //   -> Group(keys = [tier = AliasRef("tier")], measures = [cnt = Count(*)])
        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(QueryNodeV2::Join(JoinNode {
                            kind: JoinKind::Inner,
                            relationship: "catalog_listing".to_owned(),
                            direction: JoinDirection::Forward,
                            left: silver_scan_v2("PublicOffer"),
                            right: silver_scan_v2("PublicCategory"),
                            equality_pairs: vec![JoinEqualityPair {
                                left_field: "category_code".to_owned(),
                                right_field: "code".to_owned(),
                            }],
                        })),
                        fields: vec![ProjectedFieldV2 {
                            alias: "tier".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "offer_label".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    }),
                    fields: vec![ProjectedFieldV2 {
                        alias: "tier".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "tier".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                }),
                keys: vec![GroupKeyV2 {
                    alias: "tier".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "tier".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![MeasureV2 {
                    alias: "cnt".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );

        let candidate = JoinCandidateSpec {
            dataset_id: "F8PassthroughBelowGroup".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let inv = JoinDisclosureClassifier::new()
            .classify_join_candidate(&pair, &candidate, &DisclosureContext::default())
            .expect("classify pass-through below group");
        let trusted_labels: BTreeMap<String, String> = inv
            .disclosure_inventory()
            .associations()
            .keys()
            .filter(|id| !id.starts_with("assoc.join."))
            .map(|id| (id.clone(), "catalog_listing".to_owned()))
            .collect();
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"tier": "Starter Pack", "cnt": 2}]),
        );
        let mut auth = build_auth_request(
            &pair,
            PUBLIC_AUDIENCE,
            "purpose.j07.public-catalog",
            DEST_PUBLIC,
            "PublicOffer",
            ReleaseMode::PublicMaterial,
            &["PublicOffer.offer_label"],
            &["catalog_listing"],
        );
        auth.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "group_key".to_owned(),
            "agg_count".to_owned(),
            "count_exact".to_owned(),
        ]);
        let hist = build_history_request(PUBLIC_AUDIENCE, "f8-passthrough-below-group.ken");
        let mut sink = InstrumentedSink::new(DEST_PUBLIC);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f8.passthrough-below-group".to_owned(),
                artifact_name: "f8-passthrough-below-group.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels,
                coverage: build_coverage("F8PassthroughBelowGroup"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );

        assert!(
            outcome.public_response.is_allowed(),
            "stacked pass-through Project below Group must commit cleanly, got {:?} (audit={:?})",
            outcome.public_response,
            audit_log.read_authorized(&audit_secret)
        );
        assert!(outcome.delivered_bytes_count > 0);
        assert_eq!(sink.total_bytes_written(), outcome.delivered_bytes_count);

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "f8-passthrough-below-group.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("PublicOffer", "offer_label")),
            "committed summary must preserve resolved pass-through field PublicOffer.offer_label: {:?}",
            summary.exposed_fields
        );
    }

    /// F-8 regression (2/3): Stacked swapped `Project` (`a = AliasRef("b"), b = AliasRef("a")`)
    /// below `Group` must evaluate against the prior stage without cycling and must resolve
    /// swapped aliases to their true sides in `ManagedJoinPublicationGate`.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn f8_stacked_swapped_project_below_group_resolves_swapped_sides_without_overflow() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, true, false);
        let dir = TempStoreDir::new("f8-swapped-below-group");
        let (gate, submitter_secret, audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        // Project1(a = Left.cents, b = Right.region)
        //   -> Project2(a = AliasRef("b"), b = AliasRef("a"))
        //   -> Group(keys = [region_key = AliasRef("a")], measures = [total_cents = Sum(AliasRef("b"))])
        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(QueryNodeV2::Join(JoinNode {
                            kind: JoinKind::Inner,
                            relationship: "purchase".to_owned(),
                            direction: JoinDirection::Forward,
                            left: silver_scan_v2("Order"),
                            right: silver_scan_v2("Customer"),
                            equality_pairs: vec![JoinEqualityPair {
                                left_field: "buyer".to_owned(),
                                right_field: "id".to_owned(),
                            }],
                        })),
                        fields: vec![
                            ProjectedFieldV2 {
                                alias: "a".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                            ProjectedFieldV2 {
                                alias: "b".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "region".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                        ],
                    }),
                    fields: vec![
                        ProjectedFieldV2 {
                            alias: "a".to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: "b".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedFieldV2 {
                            alias: "b".to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: "a".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                }),
                keys: vec![GroupKeyV2 {
                    alias: "region_key".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "a".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![MeasureV2 {
                    alias: "total_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::AliasRef {
                        alias: "b".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );

        let candidate = JoinCandidateSpec {
            dataset_id: "F8SwappedBelowGroup".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let inv = JoinDisclosureClassifier::new()
            .classify_join_candidate(&pair, &candidate, &DisclosureContext::default())
            .expect("classify swapped below group");
        let trusted_labels: BTreeMap<String, String> = inv
            .disclosure_inventory()
            .associations()
            .keys()
            .filter(|id| !id.starts_with("assoc.join."))
            .map(|id| (id.clone(), "purchase".to_owned()))
            .collect();
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"region_key": "us-west", "total_cents": 300}]),
        );
        let mut auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.cents", "Customer.region"],
            &["purchase"],
        );
        auth.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "group_key".to_owned(),
            "agg_sum".to_owned(),
            "sum_exact".to_owned(),
        ]);
        let hist = build_history_request(COMMERCE_AUDIENCE, "f8-swapped-below-group.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f8.swapped-below-group".to_owned(),
                artifact_name: "f8-swapped-below-group.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels,
                coverage: build_coverage("F8SwappedBelowGroup"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );

        assert!(
            outcome.public_response.is_allowed(),
            "stacked swapped Project below Group must commit cleanly, got {:?} (audit={:?})",
            outcome.public_response,
            audit_log.read_authorized(&audit_secret)
        );
        assert!(outcome.delivered_bytes_count > 0);
        assert_eq!(sink.total_bytes_written(), outcome.delivered_bytes_count);

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "f8-swapped-below-group.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Customer", "region")),
            "committed summary must preserve swapped group key Customer.region: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "cents")),
            "committed summary must preserve swapped measure field Order.cents: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary
                .exposed_quasi_fields
                .contains(&SourceFieldRef::new("Customer", "region")),
            "committed summary must retain quasi field Customer.region: {:?}",
            summary.exposed_quasi_fields
        );
    }

    /// F-8 regression (3/3): Stacked renaming `Project` nodes above `Group`
    /// (`ProjectOuter(out = AliasRef("mid")) -> ProjectInner(mid = AggregateRef("cnt")) -> Group`)
    /// must map `surviving_aliases` backward through each projection scope rather than intersecting
    /// aliases across distinct scopes and dropping group keys/measures.
    /// Oracle: RFC 11 §J07, RFC 12 §3 & §5, V08.
    #[test]
    fn f8_stacked_renaming_projects_above_group_preserve_keys_and_measures() {
        let (_fixture, pair) = load_j07_fixture();
        let mut spec = build_j07_policy_spec(&pair, true, false);
        spec.permitted_transformations
            .insert("agg_count".to_owned());
        spec.permitted_transformations
            .insert("count_exact".to_owned());
        let policy = ReleasePolicy::from_spec(spec).expect("valid policy");

        let dir = TempStoreDir::new("f8-stacked-above-group");
        let (gate, submitter_secret, audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        // Part A: Stacked renaming Projects above Group preserving renamed group key (`Customer.region`),
        // renamed sum measure (`Order.cents`), and renamed count measure (`Count(*)`).
        let ir_with_keys = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Join(JoinNode {
                            kind: JoinKind::Inner,
                            relationship: "purchase".to_owned(),
                            direction: JoinDirection::Forward,
                            left: silver_scan_v2("Order"),
                            right: silver_scan_v2("Customer"),
                            equality_pairs: vec![JoinEqualityPair {
                                left_field: "buyer".to_owned(),
                                right_field: "id".to_owned(),
                            }],
                        })),
                        keys: vec![GroupKeyV2 {
                            alias: "grp_region".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Right,
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        }],
                        measures: vec![
                            MeasureV2 {
                                alias: "total_cents".to_owned(),
                                op: AggregateOp::Sum,
                                expr: Some(ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                semantic_type: SemanticType::ExactInt,
                            },
                            MeasureV2 {
                                alias: "cnt".to_owned(),
                                op: AggregateOp::Count,
                                expr: None,
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    fields: vec![
                        ProjectedFieldV2 {
                            alias: "mid_region".to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: "grp_region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedFieldV2 {
                            alias: "mid_sum".to_owned(),
                            expr: ExprV2::AggregateRef {
                                alias: "total_cents".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                        ProjectedFieldV2 {
                            alias: "mid_cnt".to_owned(),
                            expr: ExprV2::AggregateRef {
                                alias: "cnt".to_owned(),
                                agg: AggregateOp::Count,
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                }),
                fields: vec![
                    ProjectedFieldV2 {
                        alias: "out_region".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "mid_region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    },
                    ProjectedFieldV2 {
                        alias: "out_sum".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "mid_sum".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                    ProjectedFieldV2 {
                        alias: "out_cnt".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "mid_cnt".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
            },
        );

        let candidate_a = JoinCandidateSpec {
            dataset_id: "F8StackedAboveGroupKeysAndMeasures".to_owned(),
            query: ir_with_keys.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let inv_a = JoinDisclosureClassifier::new()
            .classify_join_candidate(&pair, &candidate_a, &DisclosureContext::default())
            .expect("classify stacked above group");
        let trusted_labels_a: BTreeMap<String, String> = inv_a
            .disclosure_inventory()
            .associations()
            .keys()
            .filter(|id| !id.starts_with("assoc.join."))
            .map(|id| (id.clone(), "purchase".to_owned()))
            .collect();
        let bundle_a = build_synthetic_join_bundle(
            &serde_json::to_value(&ir_with_keys).expect("ir json"),
            &json!([{"out_region": "us-west", "out_sum": 300, "out_cnt": 2}]),
        );
        let mut auth_a = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.cents", "Customer.region"],
            &["purchase"],
        );
        auth_a.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "expression".to_owned(),
            "group_key".to_owned(),
            "agg_sum".to_owned(),
            "sum_exact".to_owned(),
            "agg_count".to_owned(),
            "count_exact".to_owned(),
        ]);
        let hist_a = build_history_request(COMMERCE_AUDIENCE, "f8-stacked-above-group-a.ken");
        let mut sink_a = InstrumentedSink::new(DEST_COMMERCE);

        let outcome_a = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f8.stacked-above-group.a".to_owned(),
                artifact_name: "f8-stacked-above-group-a.ken".to_owned(),
                auth_request: &auth_a,
                catalog_pair: &pair,
                candidate: &candidate_a,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels_a,
                coverage: build_coverage("F8StackedAboveGroupKeysAndMeasures"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_a,
                bundle: &bundle_a,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_a,
            &mut audit_log,
        );

        assert!(
            outcome_a.public_response.is_allowed(),
            "stacked renaming Projects above Group must commit cleanly, got {:?} (audit={:?})",
            outcome_a.public_response,
            audit_log.read_authorized(&audit_secret)
        );
        assert!(outcome_a.delivered_bytes_count > 0);
        assert_eq!(
            sink_a.total_bytes_written(),
            outcome_a.delivered_bytes_count
        );

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "f8-stacked-above-group-a.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Customer", "region")),
            "committed summary must preserve renamed group key Customer.region: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "cents")),
            "committed summary must preserve renamed measure Order.cents: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary
                .exposed_quasi_fields
                .contains(&SourceFieldRef::new("Customer", "region")),
            "committed summary must retain quasi field Customer.region: {:?}",
            summary.exposed_quasi_fields
        );

        // Part B: Pure count shape `ProjectOuter(out = AliasRef("mid")) -> ProjectInner(mid = AggregateRef("cnt")) -> Group(cnt = Count(*))`
        // also commits and delivers cleanly under a count-only policy.
        let mut count_only_spec = build_j07_policy_spec(&pair, true, false);
        count_only_spec.permitted_transformations = BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "expression".to_owned(),
            "agg_count".to_owned(),
            "count_exact".to_owned(),
        ]);
        let count_only_policy =
            ReleasePolicy::from_spec(count_only_spec).expect("valid count-only policy");
        let dir_b = TempStoreDir::new("f8-stacked-above-group-cnt");
        let (gate_b, submitter_secret_b, audit_secret_b, mut audit_log_b) =
            build_gate_and_store(&dir_b, count_only_policy, false);

        let ir_cnt = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Join(JoinNode {
                            kind: JoinKind::Inner,
                            relationship: "purchase".to_owned(),
                            direction: JoinDirection::Forward,
                            left: silver_scan_v2("Order"),
                            right: silver_scan_v2("Customer"),
                            equality_pairs: vec![JoinEqualityPair {
                                left_field: "buyer".to_owned(),
                                right_field: "id".to_owned(),
                            }],
                        })),
                        keys: Vec::new(),
                        measures: vec![MeasureV2 {
                            alias: "cnt".to_owned(),
                            op: AggregateOp::Count,
                            expr: None,
                            semantic_type: SemanticType::ExactInt,
                        }],
                    }),
                    fields: vec![ProjectedFieldV2 {
                        alias: "mid".to_owned(),
                        expr: ExprV2::AggregateRef {
                            alias: "cnt".to_owned(),
                            agg: AggregateOp::Count,
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    }],
                }),
                fields: vec![ProjectedFieldV2 {
                    alias: "out".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "mid".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );
        let candidate_b = JoinCandidateSpec {
            dataset_id: "F8StackedAboveGroupCountOnly".to_owned(),
            query: ir_cnt.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let bundle_b = build_synthetic_join_bundle(
            &serde_json::to_value(&ir_cnt).expect("ir json"),
            &json!([{"out": 2}]),
        );
        let mut auth_b = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &[],
            &["purchase"],
        );
        auth_b.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "expression".to_owned(),
            "agg_count".to_owned(),
            "count_exact".to_owned(),
        ]);
        let hist_b = build_history_request(COMMERCE_AUDIENCE, "f8-stacked-above-group-b.ken");
        let mut sink_b = InstrumentedSink::new(DEST_COMMERCE);

        let outcome_b = gate_b.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret_b,
                session_export: SessionExportState::Authorized,
                request_id: "req.f8.stacked-above-group.b".to_owned(),
                artifact_name: "f8-stacked-above-group-b.ken".to_owned(),
                auth_request: &auth_b,
                catalog_pair: &pair,
                candidate: &candidate_b,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("F8StackedAboveGroupCountOnly"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_b,
                bundle: &bundle_b,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_b,
            &mut audit_log_b,
        );

        assert!(
            outcome_b.public_response.is_allowed(),
            "stacked renaming Projects above Count(*) Group must commit cleanly, got {:?} (audit={:?})",
            outcome_b.public_response,
            audit_log_b.read_authorized(&audit_secret_b)
        );
        assert!(outcome_b.delivered_bytes_count > 0);
        assert_eq!(
            sink_b.total_bytes_written(),
            outcome_b.delivered_bytes_count
        );
    }

    /// F-1 regression (1/3): Empty projection (`Project { fields: [] }`) over a post-join
    /// `Filter(Order.cents IS NOT NULL)` must still record the hidden predicate association and
    /// fail closed with `Deny(UnauthorizedAssociation)`.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn empty_projection_over_hidden_filter_denies_unauthorized_association() {
        let (_fixture, pair) = load_j07_fixture();
        let granted_policy = build_j07_policy(&pair, true, false);
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(granted_policy)
            .expect("register granted policy");
        let authz = ReleaseAuthorizer::new(reg);

        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Inner,
                        relationship: "purchase".to_owned(),
                        direction: JoinDirection::Forward,
                        left: silver_scan_v2("Order"),
                        right: silver_scan_v2("Customer"),
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    })),
                    predicate: ExprV2::IsNull {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        negated: true,
                    },
                }),
                fields: Vec::new(),
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "F1EmptyProjHiddenFilter".to_owned(),
            query: ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &[],
            &["purchase"],
        );
        let dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authz,
            catalog_pair: &pair,
            candidate: &candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F1EmptyProjHiddenFilter"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate empty projection over hidden filter");

        assert_eq!(
            dec.verdict(),
            ReleaseVerdict::Deny,
            "empty projection over hidden filter must Deny, got {:?} (deny={:?}, review={:?})",
            dec.verdict(),
            dec.deny_reasons(),
            dec.review_reasons()
        );
        assert!(
            dec.deny_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::Disclosure(DisclosureReason::UnauthorizedAssociation {
                    association_id,
                    kind: AssociationKind::HiddenPredicateSelection,
                    ..
                }) if association_id == "assoc.predicate.presence_context<-Order.cents"
            )),
            "expected UnauthorizedAssociation for assoc.predicate.presence_context<-Order.cents, got {:?}",
            dec.deny_reasons()
        );
    }

    /// F-1 regression (2/3): Empty projection (`Project { fields: [] }`) over
    /// `Limit(1) -> Sort(Order.cents)` must record hidden ordering/ranking associations and fail
    /// closed with `Deny(UnauthorizedAssociation)`.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn empty_projection_over_limit_sort_denies_unauthorized_association() {
        let (_fixture, pair) = load_j07_fixture();
        let granted_policy = build_j07_policy(&pair, true, false);
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(granted_policy)
            .expect("register granted policy");
        let authz = ReleaseAuthorizer::new(reg);

        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Limit {
                    input: Box::new(QueryNodeV2::Sort {
                        input: Box::new(QueryNodeV2::Join(JoinNode {
                            kind: JoinKind::Inner,
                            relationship: "purchase".to_owned(),
                            direction: JoinDirection::Forward,
                            left: silver_scan_v2("Order"),
                            right: silver_scan_v2("Customer"),
                            equality_pairs: vec![JoinEqualityPair {
                                left_field: "buyer".to_owned(),
                                right_field: "id".to_owned(),
                            }],
                        })),
                        keys: vec![SortKeyV2 {
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            direction: SortDirection::Asc,
                            nulls: NullsOrder::Last,
                        }],
                    }),
                    count: 1,
                }),
                fields: Vec::new(),
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "F1EmptyProjLimitSort".to_owned(),
            query: ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &[],
            &["purchase"],
        );
        let dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authz,
            catalog_pair: &pair,
            candidate: &candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F1EmptyProjLimitSort"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate empty projection over limit/sort");

        assert_eq!(
            dec.verdict(),
            ReleaseVerdict::Deny,
            "empty projection over Limit(1) -> Sort(Order.cents) must Deny, got {:?} (deny={:?}, review={:?})",
            dec.verdict(),
            dec.deny_reasons(),
            dec.review_reasons()
        );
        assert!(
            dec.deny_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::Disclosure(DisclosureReason::UnauthorizedAssociation {
                    association_id,
                    kind: AssociationKind::HiddenRankingDependency,
                    ..
                }) if association_id == "assoc.ranking.presence_context<-Order.cents"
            )),
            "expected UnauthorizedAssociation for assoc.ranking.presence_context<-Order.cents, got {:?}",
            dec.deny_reasons()
        );
    }

    /// F-1 regression (3/3): Positive control verifying an unfiltered granted `JoinKind::Anti`
    /// with empty projection (`Project { fields: [] }`) still returns `Allow` (preserving
    /// `join_absence_keys` vs `filter_predicate_sources`), while adding a filter on the join key
    /// `Order.buyer` flips it to `Deny(UnauthorizedAssociation)`.
    /// Oracle: RFC 11 §J07, RFC 12 §3, V08.
    #[test]
    fn empty_projection_over_unfiltered_granted_anti_join_allows_while_key_filter_denies() {
        let (_fixture, pair) = load_j07_fixture();
        let granted_policy = build_j07_policy(&pair, true, false);
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(granted_policy)
            .expect("register granted policy");
        let authz = ReleaseAuthorizer::new(reg);

        let unfiltered_ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: silver_scan_v2("Order"),
                    right: silver_scan_v2("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                fields: Vec::new(),
            },
        );
        let unfiltered_candidate = JoinCandidateSpec {
            dataset_id: "F1EmptyProjGrantedAnti".to_owned(),
            query: unfiltered_ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &[],
            &["purchase"],
        );
        let unfiltered_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authz,
            catalog_pair: &pair,
            candidate: &unfiltered_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F1EmptyProjGrantedAnti"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate empty projection over unfiltered anti join");

        assert_eq!(
            unfiltered_dec.verdict(),
            ReleaseVerdict::Allow,
            "unfiltered granted Anti join with empty projection must Allow, got {:?} (deny={:?}, review={:?})",
            unfiltered_dec.verdict(),
            unfiltered_dec.deny_reasons(),
            unfiltered_dec.review_reasons()
        );
        assert!(
            unfiltered_dec
                .join_inventory()
                .disclosure_inventory()
                .associations()
                .get("assoc.join.purchase")
                .is_some_and(|a| a.channels.contains(&DependencyChannel::PredicatePresence)),
            "assoc.join.purchase must retain PredicatePresence channel"
        );
        assert!(
            !unfiltered_dec
                .join_inventory()
                .disclosure_inventory()
                .associations()
                .keys()
                .any(|id| id.starts_with("assoc.predicate.presence_context<-")),
            "unfiltered granted Anti join must not synthesize spurious hidden predicate associations: {:?}",
            unfiltered_dec
                .join_inventory()
                .disclosure_inventory()
                .associations()
                .keys()
                .collect::<Vec<_>>()
        );

        // Negative control on the same join-absence key `Order.buyer`: an explicit filter on
        // `Order.buyer` must NOT be masked by `join_absence_keys`.
        let key_filtered_ir = wrap_v2(
            &pair,
            QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Anti,
                        relationship: "purchase".to_owned(),
                        direction: JoinDirection::Forward,
                        left: silver_scan_v2("Order"),
                        right: silver_scan_v2("Customer"),
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    })),
                    predicate: ExprV2::IsNull {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "buyer".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        negated: true,
                    },
                }),
                fields: Vec::new(),
            },
        );
        let key_filtered_candidate = JoinCandidateSpec {
            dataset_id: "F1EmptyProjKeyFilteredAnti".to_owned(),
            query: key_filtered_ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let key_filtered_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &authz,
            catalog_pair: &pair,
            candidate: &key_filtered_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("F1EmptyProjKeyFilteredAnti"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate empty projection over key-filtered anti join");

        assert_eq!(
            key_filtered_dec.verdict(),
            ReleaseVerdict::Deny,
            "empty projection over Anti join with Filter(Order.buyer IS NOT NULL) must Deny"
        );
        assert!(
            key_filtered_dec.deny_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::Disclosure(DisclosureReason::UnauthorizedAssociation {
                    association_id,
                    kind: AssociationKind::HiddenPredicateSelection,
                    ..
                }) if association_id == "assoc.predicate.presence_context<-Order.buyer"
            )),
            "expected UnauthorizedAssociation for assoc.predicate.presence_context<-Order.buyer, got {:?}",
            key_filtered_dec.deny_reasons()
        );
    }

    /// F-2 regression (1/2): Stacked `Group2(Group1(Join))` referencing inner measures via
    /// `ExprV2::AggregateRef` must preserve the inner measure source fields (`Order.id`,
    /// `Order.cents`) and identity domain (`storeA.order/v1`) in the committed
    /// `PriorReleaseSummary`.
    /// Oracle: RFC 11 §J07, RFC 12 §3 & §5, V08.
    #[test]
    fn stacked_group_over_group_preserves_inner_measure_fields_and_domains_in_ledger_summary() {
        let (_fixture, pair) = load_j07_fixture();
        let mut spec = build_j07_policy_spec(&pair, true, false);
        spec.permitted_transformations.insert("agg_max".to_owned());
        let policy = ReleasePolicy::from_spec(spec).expect("valid policy");

        let dir = TempStoreDir::new("f2-stacked-group-over-group");
        let (gate, submitter_secret, audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Inner,
                        relationship: "purchase".to_owned(),
                        direction: JoinDirection::Forward,
                        left: silver_scan_v2("Order"),
                        right: silver_scan_v2("Customer"),
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    })),
                    keys: vec![GroupKeyV2 {
                        alias: "grp_region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![
                        MeasureV2 {
                            alias: "max_order_id".to_owned(),
                            op: AggregateOp::Max,
                            expr: Some(ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "id".to_owned(),
                                semantic_type: SemanticType::String,
                            }),
                            semantic_type: SemanticType::String,
                        },
                        MeasureV2 {
                            alias: "region_cents".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                }),
                keys: vec![GroupKeyV2 {
                    alias: "order_bucket".to_owned(),
                    expr: ExprV2::AggregateRef {
                        alias: "max_order_id".to_owned(),
                        agg: AggregateOp::Max,
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![MeasureV2 {
                    alias: "grand_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::AggregateRef {
                        alias: "region_cents".to_owned(),
                        agg: AggregateOp::Sum,
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );

        let candidate = JoinCandidateSpec {
            dataset_id: "F2StackedGroupOverGroup".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let inv = JoinDisclosureClassifier::new()
            .classify_join_candidate(&pair, &candidate, &DisclosureContext::default())
            .expect("classify stacked group over group");
        let trusted_labels: BTreeMap<String, String> = inv
            .disclosure_inventory()
            .associations()
            .keys()
            .filter(|id| !id.starts_with("assoc.join."))
            .map(|id| (id.clone(), "purchase".to_owned()))
            .collect();
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"order_bucket": "ord-9", "grand_cents": 300}]),
        );
        let mut auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.id", "Order.cents"],
            &["purchase"],
        );
        auth.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "group_key".to_owned(),
            "agg_max".to_owned(),
            "agg_sum".to_owned(),
            "sum_exact".to_owned(),
        ]);
        let hist = build_history_request(COMMERCE_AUDIENCE, "f2-stacked-group-over-group.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f2.stacked-group-over-group".to_owned(),
                artifact_name: "f2-stacked-group-over-group.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels,
                coverage: build_coverage("F2StackedGroupOverGroup"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );

        assert!(
            outcome.public_response.is_allowed(),
            "stacked Group2(Group1(Join)) must commit cleanly, got {:?} (audit={:?})",
            outcome.public_response,
            audit_log.read_authorized(&audit_secret)
        );
        assert!(outcome.delivered_bytes_count > 0);
        assert_eq!(sink.total_bytes_written(), outcome.delivered_bytes_count);

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "f2-stacked-group-over-group.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "id")),
            "committed summary must preserve inner measure field Order.id: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "cents")),
            "committed summary must preserve inner measure field Order.cents: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary.exposed_domains.contains("storeA.order/v1"),
            "committed summary must preserve inner measure identity domain storeA.order/v1: {:?}",
            summary.exposed_domains
        );
    }

    /// F-2 regression (2/2): Stacked `Group2(Project(Group1(Join)))` where an intermediate
    /// `Project` re-aliases inner `AggregateRef` measures and outer `Group2` references them via
    /// `AliasRef` must preserve `Order.id`, `Order.cents`, and identity domain `storeA.order/v1`
    /// in the committed `PriorReleaseSummary`.
    /// Oracle: RFC 11 §J07, RFC 12 §3 & §5, V08.
    #[test]
    fn stacked_group_over_project_over_group_preserves_inner_measure_fields_and_domains() {
        let (_fixture, pair) = load_j07_fixture();
        let mut spec = build_j07_policy_spec(&pair, true, false);
        spec.permitted_transformations.insert("agg_max".to_owned());
        let policy = ReleasePolicy::from_spec(spec).expect("valid policy");

        let dir = TempStoreDir::new("f2-stacked-group-project-group");
        let (gate, submitter_secret, audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Join(JoinNode {
                            kind: JoinKind::Inner,
                            relationship: "purchase".to_owned(),
                            direction: JoinDirection::Forward,
                            left: silver_scan_v2("Order"),
                            right: silver_scan_v2("Customer"),
                            equality_pairs: vec![JoinEqualityPair {
                                left_field: "buyer".to_owned(),
                                right_field: "id".to_owned(),
                            }],
                        })),
                        keys: vec![GroupKeyV2 {
                            alias: "grp_region".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Right,
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        }],
                        measures: vec![
                            MeasureV2 {
                                alias: "max_order_id".to_owned(),
                                op: AggregateOp::Max,
                                expr: Some(ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "id".to_owned(),
                                    semantic_type: SemanticType::String,
                                }),
                                semantic_type: SemanticType::String,
                            },
                            MeasureV2 {
                                alias: "region_cents".to_owned(),
                                op: AggregateOp::Sum,
                                expr: Some(ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    fields: vec![
                        ProjectedFieldV2 {
                            alias: "mid_order_id".to_owned(),
                            expr: ExprV2::AggregateRef {
                                alias: "max_order_id".to_owned(),
                                agg: AggregateOp::Max,
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedFieldV2 {
                            alias: "mid_cents".to_owned(),
                            expr: ExprV2::AggregateRef {
                                alias: "region_cents".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                }),
                keys: vec![GroupKeyV2 {
                    alias: "order_bucket".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "mid_order_id".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![MeasureV2 {
                    alias: "grand_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::AliasRef {
                        alias: "mid_cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );

        let candidate = JoinCandidateSpec {
            dataset_id: "F2StackedGroupProjectGroup".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let inv = JoinDisclosureClassifier::new()
            .classify_join_candidate(&pair, &candidate, &DisclosureContext::default())
            .expect("classify stacked group over project over group");
        let trusted_labels: BTreeMap<String, String> = inv
            .disclosure_inventory()
            .associations()
            .keys()
            .filter(|id| !id.starts_with("assoc.join."))
            .map(|id| (id.clone(), "purchase".to_owned()))
            .collect();
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"order_bucket": "ord-9", "grand_cents": 300}]),
        );
        let mut auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.id", "Order.cents"],
            &["purchase"],
        );
        auth.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "rename".to_owned(),
            "expression".to_owned(),
            "group_key".to_owned(),
            "agg_max".to_owned(),
            "agg_sum".to_owned(),
            "sum_exact".to_owned(),
        ]);
        let hist = build_history_request(COMMERCE_AUDIENCE, "f2-stacked-group-project-group.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.f2.stacked-group-project-group".to_owned(),
                artifact_name: "f2-stacked-group-project-group.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels,
                coverage: build_coverage("F2StackedGroupProjectGroup"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );

        assert!(
            outcome.public_response.is_allowed(),
            "stacked Group2(Project(Group1(Join))) must commit cleanly, got {:?} (audit={:?})",
            outcome.public_response,
            audit_log.read_authorized(&audit_secret)
        );
        assert!(outcome.delivered_bytes_count > 0);
        assert_eq!(sink.total_bytes_written(), outcome.delivered_bytes_count);

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "f2-stacked-group-project-group.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "id")),
            "committed summary must preserve re-aliased inner measure field Order.id: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "cents")),
            "committed summary must preserve re-aliased inner measure field Order.cents: {:?}",
            summary.exposed_fields
        );
        assert!(
            summary.exposed_domains.contains("storeA.order/v1"),
            "committed summary must preserve re-aliased inner measure domain storeA.order/v1: {:?}",
            summary.exposed_domains
        );
    }

    /// CR-3 regression: `ManagedJoinPublicationGate` must bind `submission.bundle` to the
    /// assessed `QueryIrV2` candidate and its projected output schema before staging so an
    /// authenticated submission cannot pair an allowed `catalog_listing` candidate with a
    /// bundle carrying a substituted query or unprojected/mismatched result payload.
    /// Oracle: RFC 11 §J07, RFC 12 §5–§6, V08.
    #[test]
    fn cr3_substituted_bundle_query_and_result_fail_closed() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, false, false);
        let dir = TempStoreDir::new("cr3-bundle-binding");
        let (gate, submitter_secret, _audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        let public_ir = permitted_public_join_ir(&pair);
        let forbidden_ir = forbidden_purchase_unprojected_ir(&pair);
        let candidate = JoinCandidateSpec {
            dataset_id: "Cr3PublicCatalog".to_owned(),
            query: public_ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let auth = build_auth_request(
            &pair,
            PUBLIC_AUDIENCE,
            "purpose.j07.public-catalog",
            DEST_PUBLIC,
            "PublicOffer",
            ReleaseMode::PublicMaterial,
            &["PublicOffer.offer_label", "PublicCategory.category_label"],
            &["catalog_listing"],
        );

        // Part A: Allowed `catalog_listing` candidate paired with a bundle containing a
        // substituted `purchase` QueryIrV2 must fail closed with RELEASE_BLOCKED and 0 bytes.
        let substituted_query_bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&forbidden_ir).expect("forbidden ir json"),
            &json!([{"item_label": "Starter Pack", "tier_label": "Public Tier"}]),
        );
        let hist_a = build_history_request(PUBLIC_AUDIENCE, "cr3-sub-query.ken");
        let mut sink_a = InstrumentedSink::new(DEST_PUBLIC);
        let out_a = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr3.sub-query".to_owned(),
                artifact_name: "cr3-sub-query.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr3PublicCatalog"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_a,
                bundle: &substituted_query_bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_a,
            &mut audit_log,
        );
        assert_eq!(
            out_a.public_response,
            ManagedPublicResponse::blocked(),
            "bundle with substituted QueryIrV2 must fail closed with RELEASE_BLOCKED, got {:?}",
            out_a.public_response
        );
        assert_eq!(out_a.delivered_bytes_count, 0);
        assert_eq!(sink_a.total_bytes_written(), 0);
        assert!(out_a.committed_intent_id.is_none());

        // Part B: Matching QueryIrV2 paired with a substituted result payload carrying an
        // unprojected column must fail closed with RELEASE_BLOCKED and 0 bytes.
        let substituted_result_bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&public_ir).expect("public ir json"),
            &json!([{
                "item_label": "Starter Pack",
                "tier_label": "Public Tier",
                "leaked_buyer": "buyer-A"
            }]),
        );
        let hist_b = build_history_request(PUBLIC_AUDIENCE, "cr3-sub-result.ken");
        let mut sink_b = InstrumentedSink::new(DEST_PUBLIC);
        let out_b = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr3.sub-result".to_owned(),
                artifact_name: "cr3-sub-result.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr3PublicCatalog"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_b,
                bundle: &substituted_result_bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_b,
            &mut audit_log,
        );
        assert_eq!(
            out_b.public_response,
            ManagedPublicResponse::blocked(),
            "bundle with unprojected result column must fail closed with RELEASE_BLOCKED, got {:?}",
            out_b.public_response
        );
        assert_eq!(out_b.delivered_bytes_count, 0);
        assert_eq!(sink_b.total_bytes_written(), 0);
        assert!(out_b.committed_intent_id.is_none());

        // Part C: Positive control — matching QueryIrV2 and exact projected schema allows.
        let matching_bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&public_ir).expect("public ir json"),
            &json!([{"item_label": "Starter Pack", "tier_label": "Public Tier"}]),
        );
        let hist_c = build_history_request(PUBLIC_AUDIENCE, "cr3-matching.ken");
        let mut sink_c = InstrumentedSink::new(DEST_PUBLIC);
        let out_c = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr3.matching".to_owned(),
                artifact_name: "cr3-matching.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr3PublicCatalog"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_c,
                bundle: &matching_bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_c,
            &mut audit_log,
        );
        assert!(
            out_c.public_response.is_allowed(),
            "matching bundle must allow, got {:?}",
            out_c.public_response
        );
        assert!(out_c.delivered_bytes_count > 0);
        assert_eq!(sink_c.total_bytes_written(), out_c.delivered_bytes_count);
    }

    /// CR-5 regression: Keyless stacked `Group(total = Sum(AggregateRef("subtotal")))` over
    /// `Group(subtotal = Sum(Left.cents))` (nested measure referencing `AggregateRef` without
    /// any outer `GroupKey`) must preserve `Order.cents` in the v1 ledger bridge and in the
    /// committed `PriorReleaseSummary`.
    /// Oracle: RFC 11 §J07, RFC 12 §3 & §5, V08.
    #[test]
    fn cr5_keyless_stacked_group_measure_aggregate_ref_preserves_cents_in_summary() {
        let (_fixture, pair) = load_j07_fixture();
        let policy = build_j07_policy(&pair, true, false);
        let dir = TempStoreDir::new("cr5-keyless-stacked-group");
        let (gate, submitter_secret, audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Inner,
                        relationship: "purchase".to_owned(),
                        direction: JoinDirection::Forward,
                        left: silver_scan_v2("Order"),
                        right: silver_scan_v2("Customer"),
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    })),
                    keys: vec![GroupKeyV2 {
                        alias: "grp_region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "subtotal".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                }),
                keys: Vec::new(),
                measures: vec![MeasureV2 {
                    alias: "total".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::AggregateRef {
                        alias: "subtotal".to_owned(),
                        agg: AggregateOp::Sum,
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );

        let candidate = JoinCandidateSpec {
            dataset_id: "Cr5KeylessStackedGroup".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let inv = JoinDisclosureClassifier::new()
            .classify_join_candidate(&pair, &candidate, &DisclosureContext::default())
            .expect("classify keyless stacked group");
        let trusted_labels: BTreeMap<String, String> = inv
            .disclosure_inventory()
            .associations()
            .keys()
            .filter(|id| !id.starts_with("assoc.join."))
            .map(|id| (id.clone(), "purchase".to_owned()))
            .collect();
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"total": 300}]),
        );
        let mut auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::FullDisclosure,
            &["Order.cents"],
            &["purchase"],
        );
        auth.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "group_key".to_owned(),
            "agg_sum".to_owned(),
            "sum_exact".to_owned(),
        ]);
        let hist = build_history_request(COMMERCE_AUDIENCE, "cr5-keyless-stacked-group.ken");
        let mut sink = InstrumentedSink::new(DEST_COMMERCE);

        let outcome = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr5.keyless-stacked".to_owned(),
                artifact_name: "cr5-keyless-stacked-group.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels,
                coverage: build_coverage("Cr5KeylessStackedGroup"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );

        assert!(
            outcome.public_response.is_allowed(),
            "keyless stacked Group(Sum(AggregateRef)) must commit cleanly, got {:?} (audit={:?})",
            outcome.public_response,
            audit_log.read_authorized(&audit_secret)
        );
        assert!(outcome.delivered_bytes_count > 0);

        let snap = gate
            .inner_gate()
            .worker()
            .store()
            .read_snapshot()
            .expect("read store snapshot");
        let part = snap
            .ledger()
            .partition(COMMERCE_DOMAIN)
            .expect("commerce partition");
        let exp = part
            .exposures()
            .iter()
            .find(|e| e.artifact_name == "cr5-keyless-stacked-group.ken")
            .expect("committed exposure");
        let summary = exp
            .release_summary
            .as_ref()
            .expect("committed release_summary");
        assert!(
            summary
                .exposed_fields
                .contains(&SourceFieldRef::new("Order", "cents")),
            "committed summary must preserve Order.cents from keyless Group(Sum(AggregateRef)): {:?}",
            summary.exposed_fields
        );
    }

    /// CR-6 regression: `Sort` (and `Limit`) after `Project` drops the left relation grain
    /// (`PublicOffer.id`) still breaks ties using the preserved left grain during execution
    /// (`ken-exec/src/forward_join/eval.rs`). The disclosure inventory must retain the hidden
    /// left-grain dependency so a `Forbidden` classification on `PublicOffer.id` returns `Deny`
    /// and `0` delivered bytes, while a `Public` classification on `PublicOffer.id` still allows.
    /// Oracle: RFC 11 §J05 & §J07, RFC 12 §3, V08.
    #[test]
    fn cr6_post_project_constant_sort_retains_dropped_left_grain_dependency() {
        let (_fixture, pair) = load_j07_fixture();

        // Project ONLY `PublicOffer.offer_label` (dropping `PublicOffer.id`), then Sort on a
        // constant so execution tie-breaks by preserved left grain `PublicOffer.id`.
        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Sort {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Inner,
                        relationship: "catalog_listing".to_owned(),
                        direction: JoinDirection::Forward,
                        left: silver_scan_v2("PublicOffer"),
                        right: silver_scan_v2("PublicCategory"),
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "category_code".to_owned(),
                            right_field: "code".to_owned(),
                        }],
                    })),
                    fields: vec![ProjectedFieldV2 {
                        alias: "offer_label".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "offer_label".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                }),
                keys: vec![SortKeyV2 {
                    expr: ExprV2::Literal {
                        value: LiteralValue::ExactInt("1".to_owned()),
                    },
                    direction: SortDirection::Asc,
                    nulls: NullsOrder::Last,
                }],
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "Cr6DroppedGrainSort".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"offer_label": "Starter Pack"}]),
        );
        let auth = build_auth_request(
            &pair,
            PUBLIC_AUDIENCE,
            "purpose.j07.public-catalog",
            DEST_PUBLIC,
            "PublicOffer",
            ReleaseMode::PublicMaterial,
            &["PublicOffer.offer_label"],
            &["catalog_listing"],
        );
        let renderer = build_renderer_approval();

        // Negative case: `PublicOffer.id` classified `Forbidden` -> MUST Deny + 0 bytes.
        let mut forbidden_spec = build_j07_policy_spec(&pair, false, false);
        forbidden_spec
            .field_classifications
            .insert("PublicOffer.id".to_owned(), FieldClassification::Forbidden);
        let forbidden_policy = ReleasePolicy::from_spec(forbidden_spec).expect("valid policy");
        let dir_deny = TempStoreDir::new("cr6-grain-forbidden");
        let (gate_deny, sub_secret_deny, _audit_secret_deny, mut audit_deny) =
            build_gate_and_store(&dir_deny, forbidden_policy, false);
        let hist_deny = build_history_request(PUBLIC_AUDIENCE, "cr6-grain-forbidden.ken");
        let mut sink_deny = InstrumentedSink::new(DEST_PUBLIC);

        let deny_out = gate_deny.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &sub_secret_deny,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr6.grain-forbidden".to_owned(),
                artifact_name: "cr6-grain-forbidden.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr6DroppedGrainSort"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_deny,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_deny,
            &mut audit_deny,
        );
        assert_eq!(
            deny_out.public_response,
            ManagedPublicResponse::blocked(),
            "post-Project constant Sort with Forbidden left grain PublicOffer.id must Deny, got {:?}",
            deny_out.public_response
        );
        assert_eq!(deny_out.delivered_bytes_count, 0);
        assert_eq!(sink_deny.total_bytes_written(), 0);
        let priv_dec = deny_out
            .private_decision
            .as_ref()
            .expect("private decision present");
        assert_eq!(priv_dec.verdict(), ReleaseVerdict::Deny);
        assert!(
            priv_dec.deny_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::Disclosure(DisclosureReason::PropagatedForbiddenDependency {
                    source,
                    channel: DependencyChannel::Ordering,
                    ..
                }) if source == &SourceFieldRef::new("PublicOffer", "id")
            )),
            "deny reasons must record Ordering PropagatedForbiddenDependency on PublicOffer.id, got {:?}",
            priv_dec.deny_reasons()
        );

        // Positive control: base policy (`PublicOffer.id = Public`) still allows cleanly.
        let public_policy = build_j07_policy(&pair, false, false);
        let dir_allow = TempStoreDir::new("cr6-grain-public");
        let (gate_allow, sub_secret_allow, audit_secret_allow, mut audit_allow) =
            build_gate_and_store(&dir_allow, public_policy, false);
        let hist_allow = build_history_request(PUBLIC_AUDIENCE, "cr6-grain-public.ken");
        let mut sink_allow = InstrumentedSink::new(DEST_PUBLIC);

        let allow_out = gate_allow.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &sub_secret_allow,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr6.grain-public".to_owned(),
                artifact_name: "cr6-grain-public.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr6DroppedGrainSort"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_allow,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_allow,
            &mut audit_allow,
        );
        assert!(
            allow_out.public_response.is_allowed(),
            "public-grain tie-break on authorized PublicOffer must allow, got {:?} (audit={:?})",
            allow_out.public_response,
            audit_allow.read_authorized(&audit_secret_allow)
        );
        assert!(allow_out.delivered_bytes_count > 0);

        // Also verify `Limit` directly after `Project` retains the dropped left grain (`Ranking`).
        let limit_ir = wrap_v2(
            &pair,
            QueryNodeV2::Limit {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Inner,
                        relationship: "catalog_listing".to_owned(),
                        direction: JoinDirection::Forward,
                        left: silver_scan_v2("PublicOffer"),
                        right: silver_scan_v2("PublicCategory"),
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "category_code".to_owned(),
                            right_field: "code".to_owned(),
                        }],
                    })),
                    fields: vec![ProjectedFieldV2 {
                        alias: "offer_label".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "offer_label".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                }),
                count: 1,
            },
        );
        let limit_candidate = JoinCandidateSpec {
            dataset_id: "Cr6DroppedGrainLimit".to_owned(),
            query: limit_ir,
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        let mut limit_forbidden_spec = build_j07_policy_spec(&pair, false, false);
        limit_forbidden_spec
            .field_classifications
            .insert("PublicOffer.id".to_owned(), FieldClassification::Forbidden);
        reg.register_policy(ReleasePolicy::from_spec(limit_forbidden_spec).expect("valid policy"))
            .expect("register policy");
        let limit_authz = ReleaseAuthorizer::new(reg);
        let limit_dec = evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: &auth,
            authorizer: &limit_authz,
            catalog_pair: &pair,
            candidate: &limit_candidate,
            context: &DisclosureContext::default(),
            history_snapshot: None,
            witness_store: None,
            coverage: build_coverage("Cr6DroppedGrainLimit"),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
        })
        .expect("evaluate post-project limit");
        assert_eq!(limit_dec.verdict(), ReleaseVerdict::Deny);
        assert!(
            limit_dec.deny_reasons().iter().any(|r| matches!(
                r,
                JoinDisclosureReason::Disclosure(DisclosureReason::PropagatedForbiddenDependency {
                    source,
                    channel: DependencyChannel::Ranking,
                    ..
                }) if source == &SourceFieldRef::new("PublicOffer", "id")
            )),
            "post-Project Limit with Forbidden PublicOffer.id must record Ranking PropagatedForbiddenDependency, got {:?}",
            limit_dec.deny_reasons()
        );
    }

    /// CR-7 regression: `resolve_joined_cell_units` must enforce policy field classification
    /// overrides on a `privacyUnit = null` right relation (`PublicCategory`). Overriding
    /// `PublicCategory.code` to `Protected` (or `Unknown`) must return `Review` (`0` delivered
    /// bytes) in `RestrictedAggregate` mode rather than `Allow`, while the base `Public`
    /// classification stays `Allow`.
    /// Oracle: RFC 11 §J01 & §J07, RFC 12 §4, V08.
    #[test]
    fn cr7_right_null_privacy_unit_honors_policy_protected_override_in_restricted_mode() {
        let mut fixture: Value =
            serde_json::from_str(J07_FIXTURE_JSON).expect("parse J07 fixture JSON");

        // Extend `Order` with `category_code` and declare `order_category` (`Order -> PublicCategory`)
        // so `Order` (privacyUnit = customer) joins `PublicCategory` (privacyUnit = null, catalog
        // roles = ["public"]) in `RestrictedAggregate` mode.
        let order_rel = fixture["baseCatalog"]["relations"]
            .as_array_mut()
            .expect("base relations")
            .iter_mut()
            .find(|r| r["name"] == "Order")
            .expect("Order base relation");
        order_rel["fields"]
            .as_array_mut()
            .expect("Order fields")
            .push(json!({
                "id": "category_code",
                "physicalType": "String",
                "semanticType": {
                    "quantityKind": "CategoryCode",
                    "unit": "code",
                    "currency": null,
                    "temporalRole": null,
                    "law": "NON_ADDITIVE",
                    "additiveAcross": [],
                    "zeroDenominator": null
                }
            }));
        let base_str =
            serde_json::to_string(&fixture["baseCatalog"]).expect("serialize extended base");
        let base_cat = ken_catalog::load_catalog_v2_json(&base_str).expect("valid extended base");
        let base_digest = ken_catalog::catalog_digest_hex(&base_cat).expect("base digest");

        fixture["evidenceCompanion"]["baseCatalogDigest"] = json!(base_digest);
        fixture["evidenceCompanion"]["relations"]["Order"]["fields"]["category_code"] = json!({
            "nullable": false,
            "domain": "storeA.public_category/v1",
            "roles": ["public"]
        });
        fixture["evidenceCompanion"]["relationships"]["order_category"] = json!({
            "from": { "relation": "Order", "key": ["category_code"] },
            "to": { "relation": "PublicCategory", "key": ["code"] },
            "cardinality": "MANY_TO_ONE",
            "alignment": "SAME_CUT",
            "roles": ["public"]
        });
        let comp_str = serde_json::to_string(&fixture["evidenceCompanion"])
            .expect("serialize extended companion");
        let pair = load_checked_catalog_pair_json(&base_str, &comp_str)
            .expect("valid extended CheckedCatalogPair");

        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Inner,
                    relationship: "order_category".to_owned(),
                    direction: JoinDirection::Forward,
                    left: silver_scan_v2("Order"),
                    right: silver_scan_v2("PublicCategory"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "category_code".to_owned(),
                        right_field: "code".to_owned(),
                    }],
                })),
                keys: Vec::new(),
                measures: vec![MeasureV2 {
                    alias: "total_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "Cr7OrderPublicCategorySum".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"total_cents": 300}]),
        );
        let cell = JoinedCellResolutionSpec {
            cell_id: "cell.cr7.order-cat".to_owned(),
            cut_digest: CUT_DIGEST.to_owned(),
            measure_name: "cents".to_owned(),
            time_basis: "EVENT_TIME".to_owned(),
            left_relation: "Order".to_owned(),
            right_relation: "PublicCategory".to_owned(),
            unit_spec: None,
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            rows: vec![
                make_buyer_row("1", Some("A"), 100),
                make_buyer_row("2", Some("B"), 200),
            ],
        };

        let build_policy_for_code_class = |code_class: FieldClassification| {
            let mut spec = build_j07_policy_spec(&pair, true, false);
            spec.exportable_fields
                .insert("Order.category_code".to_owned());
            spec.exportable_relationships
                .insert("order_category".to_owned());
            spec.field_classifications.insert(
                "Order.category_code".to_owned(),
                FieldClassification::Public,
            );
            spec.field_classifications
                .insert("PublicCategory.code".to_owned(), code_class);
            for grant in &mut spec.grants {
                if grant.grant_id == "grant.j07.commerce-restricted" {
                    grant.scopes.insert("PublicCategory".to_owned());
                    grant
                        .allowed_fields
                        .insert("Order.category_code".to_owned());
                    grant
                        .allowed_fields
                        .insert("PublicCategory.code".to_owned());
                    grant
                        .allowed_fields
                        .insert("PublicCategory.category_label".to_owned());
                    grant
                        .allowed_relationships
                        .insert("order_category".to_owned());
                }
            }
            ReleasePolicy::from_spec(spec).expect("valid policy")
        };

        let auth = build_auth_request(
            &pair,
            COMMERCE_AUDIENCE,
            "purpose.j07.commerce-report",
            DEST_COMMERCE,
            "Order",
            ReleaseMode::RestrictedAggregate,
            &["Order.cents"],
            &["order_category"],
        );
        let renderer = build_renderer_approval();

        // Negative case A: policy overrides `PublicCategory.code` to `Protected` -> MUST Review + 0 bytes.
        let protected_policy = build_policy_for_code_class(FieldClassification::Protected);
        let direct_protected = resolve_joined_cell_units(&protected_policy, &pair, &cell)
            .expect("resolve units with protected override");
        assert!(
            matches!(
                direct_protected,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ..
                }
            ),
            "Protected override on PublicCategory.code with privacyUnit=null must return Review, got {direct_protected:?}"
        );

        let dir_prot = TempStoreDir::new("cr7-protected-override");
        let (gate_prot, sub_prot, _audit_prot_sec, mut audit_prot) =
            build_gate_and_store(&dir_prot, protected_policy, true);
        let hist_prot = build_history_request(COMMERCE_AUDIENCE, "cr7-protected.ken");
        let mut sink_prot = InstrumentedSink::new(DEST_COMMERCE);
        let prot_out = gate_prot.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &sub_prot,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr7.protected".to_owned(),
                artifact_name: "cr7-protected.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr7OrderPublicCategorySum"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_prot,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: std::slice::from_ref(&cell),
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_prot,
            &mut audit_prot,
        );
        assert_eq!(
            prot_out.public_response,
            ManagedPublicResponse::blocked(),
            "RestrictedAggregate with policy-Protected right relation (privacyUnit=null) must block, got {:?}",
            prot_out.public_response
        );
        assert_eq!(prot_out.delivered_bytes_count, 0);
        assert_eq!(sink_prot.total_bytes_written(), 0);
        let prot_dec = prot_out
            .private_decision
            .as_ref()
            .expect("private decision");
        assert_eq!(prot_dec.verdict(), ReleaseVerdict::Review);

        // Negative case B: policy overrides `PublicCategory.code` to `Unknown` -> Review.
        let unknown_policy = build_policy_for_code_class(FieldClassification::Unknown);
        let direct_unknown = resolve_joined_cell_units(&unknown_policy, &pair, &cell)
            .expect("resolve units with unknown override");
        assert!(
            matches!(
                direct_unknown,
                UnitResolutionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ..
                }
            ),
            "Unknown override on PublicCategory.code with privacyUnit=null must return Review, got {direct_unknown:?}"
        );

        // Positive control: `PublicCategory.code = Public` -> Checked and Allow.
        let public_policy = build_policy_for_code_class(FieldClassification::Public);
        let direct_public = resolve_joined_cell_units(&public_policy, &pair, &cell)
            .expect("resolve units with public policy");
        assert!(
            matches!(direct_public, UnitResolutionOutcome::Checked(_)),
            "Public PublicCategory.code must remain Checked, got {direct_public:?}"
        );
        let dir_pub = TempStoreDir::new("cr7-public-control");
        let (gate_pub, sub_pub, audit_pub_sec, mut audit_pub) =
            build_gate_and_store(&dir_pub, public_policy, true);
        let hist_pub = build_history_request(COMMERCE_AUDIENCE, "cr7-public.ken");
        let mut sink_pub = InstrumentedSink::new(DEST_COMMERCE);
        let pub_out = gate_pub.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &sub_pub,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr7.public".to_owned(),
                artifact_name: "cr7-public.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr7OrderPublicCategorySum"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist_pub,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: std::slice::from_ref(&cell),
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink_pub,
            &mut audit_pub,
        );
        assert!(
            pub_out.public_response.is_allowed(),
            "positive control with PublicCategory.code = Public must Allow, got {:?} (audit={:?})",
            pub_out.public_response,
            audit_pub.read_authorized(&audit_pub_sec)
        );
        assert!(pub_out.delivered_bytes_count > 0);
    }

    /// CR-4 end-to-end regression: a 20-stage doubling projection chain (`x = AND(x, x)`)
    /// feeding a `Group` submitted to `ManagedJoinPublicationGate` must fail closed cleanly
    /// with `RELEASE_BLOCKED` and `0` delivered bytes instead of expanding 2^20 nodes.
    /// Oracle: RFC 12 §5–§6, V08.
    #[test]
    fn cr4_doubling_projection_chain_rejected_fail_closed_at_managed_gate() {
        let (_fixture, pair) = load_j07_fixture();
        let mut spec = build_j07_policy_spec(&pair, false, false);
        spec.permitted_transformations
            .insert("agg_count".to_owned());
        spec.permitted_transformations
            .insert("count_exact".to_owned());
        let policy = ReleasePolicy::from_spec(spec).expect("valid policy");
        let dir = TempStoreDir::new("cr4-doubling-gate");
        let (gate, submitter_secret, _audit_secret, mut audit_log) =
            build_gate_and_store(&dir, policy, false);
        let renderer = build_renderer_approval();

        let mut inner = QueryNodeV2::Project {
            input: Box::new(QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Inner,
                relationship: "catalog_listing".to_owned(),
                direction: JoinDirection::Forward,
                left: silver_scan_v2("PublicOffer"),
                right: silver_scan_v2("PublicCategory"),
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "category_code".to_owned(),
                    right_field: "code".to_owned(),
                }],
            })),
            fields: vec![ProjectedFieldV2 {
                alias: "x".to_owned(),
                expr: ExprV2::IsNull {
                    input: Box::new(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "offer_label".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    negated: true,
                },
                semantic_type: SemanticType::Bool,
            }],
        };
        for _ in 0..20 {
            inner = QueryNodeV2::Project {
                input: Box::new(inner),
                fields: vec![ProjectedFieldV2 {
                    alias: "x".to_owned(),
                    expr: ExprV2::Boolean {
                        bool_op: ken_compiler::BooleanOp::And,
                        args: vec![
                            ExprV2::AliasRef {
                                alias: "x".to_owned(),
                                semantic_type: SemanticType::Bool,
                            },
                            ExprV2::AliasRef {
                                alias: "x".to_owned(),
                                semantic_type: SemanticType::Bool,
                            },
                        ],
                    },
                    semantic_type: SemanticType::Bool,
                }],
            };
        }
        let ir = wrap_v2(
            &pair,
            QueryNodeV2::Group {
                input: Box::new(inner),
                keys: vec![GroupKeyV2 {
                    alias: "flag".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "x".to_owned(),
                        semantic_type: SemanticType::Bool,
                    },
                }],
                measures: vec![MeasureV2 {
                    alias: "cnt".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        );
        let candidate = JoinCandidateSpec {
            dataset_id: "Cr4DoublingChain".to_owned(),
            query: ir.clone(),
            join_receipt: None,
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        let bundle = build_synthetic_join_bundle(
            &serde_json::to_value(&ir).expect("ir json"),
            &json!([{"flag": true, "cnt": 1}]),
        );
        let mut auth = build_auth_request(
            &pair,
            PUBLIC_AUDIENCE,
            "purpose.j07.public-catalog",
            DEST_PUBLIC,
            "PublicOffer",
            ReleaseMode::PublicMaterial,
            &["PublicOffer.offer_label"],
            &["catalog_listing"],
        );
        auth.requested_transformations = BTreeSet::from([
            "identity".to_owned(),
            "expression".to_owned(),
            "group_key".to_owned(),
            "agg_count".to_owned(),
            "count_exact".to_owned(),
        ]);
        let hist = build_history_request(PUBLIC_AUDIENCE, "cr4-doubling.ken");
        let mut sink = InstrumentedSink::new(DEST_PUBLIC);

        let out = gate.submit_joined_and_deliver(
            &ManagedJoinSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &submitter_secret,
                session_export: SessionExportState::Authorized,
                request_id: "req.cr4.doubling".to_owned(),
                artifact_name: "cr4-doubling.ken".to_owned(),
                auth_request: &auth,
                catalog_pair: &pair,
                candidate: &candidate,
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: build_coverage("Cr4DoublingChain"),
                source_cut_digests: BTreeSet::from([CUT_DIGEST.to_owned()]),
                history_request: &hist,
                bundle: &bundle,
                renderer: &renderer,
                staging_target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                staging_limits: StagingLimits::default(),
                joined_cells: &[],
                restricted_value_basis: BranchValueBasis::FrozenContributions,
                restricted_known_units: &[],
                staged_projection: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            },
            &mut sink,
            &mut audit_log,
        );
        assert_eq!(
            out.public_response,
            ManagedPublicResponse::blocked(),
            "20-stage doubling projection chain must fail closed with RELEASE_BLOCKED, got {:?}",
            out.public_response
        );
        assert_eq!(out.delivered_bytes_count, 0);
        assert_eq!(sink.total_bytes_written(), 0);
        assert!(out.committed_intent_id.is_none());
    }
}
