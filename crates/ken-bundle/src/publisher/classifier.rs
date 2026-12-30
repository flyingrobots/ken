//! This module owns publisher disclosure classification, hidden query dependency
//! propagation, implicit cross-release linkage detection, and policy integration
//! (`RFC 12` §3 & §6, `ADR 0003`, `DC03`, `U02`).
//!
//! # Examples
//!
//! ```
//! use std::collections::{BTreeMap, BTreeSet};
//! use ken_bundle::publisher::{
//!     CandidateQuerySpec, CatalogPairBinding, DisclosureClassifier, DisclosureContext,
//!     HistoryAvailability, OverlapResolution, QueryAccessState, ReleaseAuthRequest,
//!     ReleaseAuthorizer, ReleaseMode, ReleaseVerdict, SessionExportState,
//!     TrustedPolicyRegistry, parse_release_policy_json,
//! };
//! use ken_catalog::load_checked_catalog_pair_json;
//! use ken_compiler::{
//!     CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, LiteralValue,
//!     ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType,
//! };
//!
//! let pair = load_checked_catalog_pair_json(
//!     include_str!("../../../../fixtures/publisher/dc03_catalog_base_v2.json"),
//!     include_str!("../../../../fixtures/publisher/dc03_evidence_companion_v1.json"),
//! )?;
//! let policy = parse_release_policy_json(include_str!(
//!     "../../../../fixtures/publisher/dc03_release_policy_v1.json"
//! ))?;
//! let mut registry = TrustedPolicyRegistry::new(["ken.policy-owner.synthetic/v1"]);
//! registry.register_policy(policy)?;
//! let authorizer = ReleaseAuthorizer::new(registry);
//!
//! let candidate = CandidateQuerySpec {
//!     dataset_id: "ClinicDiagnosisCohort".to_owned(),
//!     query: QueryIr {
//!         version: DATA_QUERY_IR_VERSION.to_owned(),
//!         numeric_profile: "bunny.exact/v1".to_owned(),
//!         execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
//!         parameters: BTreeMap::new(),
//!         root: QueryNode::Project {
//!             input: Box::new(QueryNode::Filter {
//!                 input: Box::new(QueryNode::Scan {
//!                     relation: RelationRef {
//!                         layer: Layer::Silver,
//!                         name: "ClinicRoster".to_owned(),
//!                         schema_digest: None,
//!                     },
//!                 }),
//!                 predicate: Expr::Compare {
//!                     cmp: CompareOp::Eq,
//!                     left: Box::new(Expr::Field {
//!                         field_id: "diagnosis_code".to_owned(),
//!                         semantic_type: SemanticType::String,
//!                     }),
//!                     right: Box::new(Expr::Literal {
//!                         value: LiteralValue::String("D42".to_owned()),
//!                     }),
//!                 },
//!             }),
//!             fields: vec![ProjectedField {
//!                 alias: "public_label".to_owned(),
//!                 expr: Expr::Field {
//!                     field_id: "display_name".to_owned(),
//!                     semantic_type: SemanticType::String,
//!                 },
//!                 semantic_type: SemanticType::String,
//!             }],
//!         },
//!     },
//!     hidden_joins: Vec::new(),
//!     extra_surfaces: Vec::new(),
//!     stable_references: Vec::new(),
//! };
//!
//! let req = ReleaseAuthRequest {
//!     policy_id: "policy.dc03.synthetic".to_owned(),
//!     policy_revision: 1,
//!     principal: "analyst.alice".to_owned(),
//!     audience: "audience.public-web".to_owned(),
//!     purpose: "purpose.public-report".to_owned(),
//!     destination: "dest.public-cdn".to_owned(),
//!     operation: "export_bundle".to_owned(),
//!     catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())?,
//!     provider_namespace: "parley.synthetic".to_owned(),
//!     scope: "ClinicRoster".to_owned(),
//!     mode: ReleaseMode::PublicMaterial,
//!     requested_fields: BTreeSet::from(["display_name".to_owned()]),
//!     requested_relationships: BTreeSet::new(),
//!     requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
//!     output_shape: "bundle.portable/v1".to_owned(),
//!     template: "template.public-report/v1".to_owned(),
//!     distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
//!     evaluated_at_epoch_secs: 1_775_000_000,
//!     query_access: QueryAccessState::Established,
//!     session_export: SessionExportState::Authorized,
//!     overlap_resolution: OverlapResolution::Resolved,
//!     history_availability: HistoryAvailability::Available,
//!     active_review_triggers: BTreeSet::new(),
//! };
//!
//! let decision = DisclosureClassifier::new().evaluate(
//!     &pair,
//!     &authorizer,
//!     &req,
//!     &candidate,
//!     &DisclosureContext::default(),
//! )?;
//! assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_catalog::{CheckedCatalogPair, EvidenceRole};
use ken_compiler::{Expr, LiteralValue, QueryIr, QueryNode, query_ir_digest_hex, validate_ir};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::authority::{
    AuthReason, PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseAuthDecision, ReleaseAuthRequest,
    ReleaseAuthorizer, ReleaseVerdict,
};
use super::inventory::{
    AssociationKind, AssociationRecord, DependencyChannel, DependencyEdge, DependencyGraphSnapshot,
    DisclosureInventory, DisclosureInventorySpec, FieldProvenance, InventoryError,
    SchemaSimplificationAudit, SourceFieldRef, StableReference, StableReferenceKind, SurfaceKind,
    validate_inventory_id,
};
use super::linkage::{
    LinkagePass, classify_source_field, detect_intra_quasi_and_parent_refs,
    merge_association_record, merge_classification, summarize_candidate,
};
use super::policy::{FieldClassification, GrantEffect, ReleaseGrant, ReleaseMode, ReleasePolicy};

/// Upstream join, semi-join, or anti-join dependency whose join columns or right-side
/// attributes may be dropped by subsequent projection (`RFC 12` §3, `U02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HiddenJoinDependency {
    /// Declared `ken.evidence-catalog/v1` relationship name, if any (`None` for anonymous joins).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship_name: Option<String>,
    /// Ordered source-side join key fields.
    pub left_key: Vec<SourceFieldRef>,
    /// Ordered target-side join key fields.
    pub right_key: Vec<SourceFieldRef>,
    /// Target relation participating in the join.
    pub target_relation: String,
    /// `true` when join columns/target fields are dropped and only membership survives.
    pub presence_only: bool,
}

/// Non-row surface attached to a candidate publication (explanations, hover cards,
/// branch notes, transitions, tombstones, exclusions, missing groups, metadata,
/// or lineage commitments; `RFC 12` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SurfaceAttachment {
    /// Unique logical location within the candidate package (e.g. `"explanations.row_0"`).
    pub logical_location: String,
    /// Surface category.
    pub surface_kind: SurfaceKind,
    /// Catalog source fields contributing to this surface.
    pub source_fields: BTreeSet<SourceFieldRef>,
    /// Stable references or commitments exposed on this surface.
    pub stable_references: BTreeSet<StableReference>,
    /// Additional companion roles directly carried by this surface.
    pub explicit_roles: BTreeSet<EvidenceRole>,
    /// Optional explicit association label if classified by the publisher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub association_label: Option<String>,
    /// Marks an unclassified association or surface that blocks automatic release.
    pub unclassified: bool,
}

/// Candidate dataset query and attached surfaces submitted for publisher classification.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateQuerySpec {
    /// Logical dataset or artifact identifier for linkage accounting.
    pub dataset_id: String,
    /// Logical `data-query-ir/v1` query producing the projected output.
    pub query: QueryIr,
    /// Hidden join or membership dependencies evaluated prior to/alongside `query`.
    pub hidden_joins: Vec<HiddenJoinDependency>,
    /// Additional non-row surfaces (explanations, notes, tombstones, metadata, lineage).
    pub extra_surfaces: Vec<SurfaceAttachment>,
    /// Explicit stable commitments (row hashes, source digests, parent references) exposed.
    pub stable_references: Vec<StableReference>,
}

/// Summary of a prior release visible to the same or an overlapping audience (`RFC 12` §3–§5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PriorReleaseSummary {
    /// Identifier of the previously committed release.
    pub release_id: String,
    /// Dataset identifier carried by the prior release.
    pub dataset_id: String,
    /// Source fields exposed (directly or through hidden dependencies) in the prior release.
    pub exposed_fields: BTreeSet<SourceFieldRef>,
    /// `Quasi` fields exposed in the prior release.
    pub exposed_quasi_fields: BTreeSet<SourceFieldRef>,
    /// Non-commitment identity domains exposed via output surfaces or pseudonyms.
    pub exposed_domains: BTreeSet<String>,
    /// Stable references (pseudonyms, row hashes, source digests, parent references) exposed.
    pub stable_references: BTreeSet<StableReference>,
}

impl PriorReleaseSummary {
    /// Extracts a [`PriorReleaseSummary`] from a previously classified [`DisclosureInventory`].
    #[must_use]
    pub fn from_inventory(release_id: impl Into<String>, inventory: &DisclosureInventory) -> Self {
        let mut summary = summarize_candidate(
            inventory.dataset_id(),
            None,
            Some(&inventory.after_projection_graph().edges),
            inventory.entries(),
            inventory.stable_references(),
        );
        summary.release_id = release_id.into();
        summary
    }
}

/// Declared external/auxiliary association or identity mapping known to the audience
/// (`RFC 12` §3, `DC03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuxiliaryAssociation {
    /// Unique identifier for this auxiliary association.
    pub association_id: String,
    /// Identity domains on the left side of the auxiliary mapping.
    pub left_domains: BTreeSet<String>,
    /// Identity domains on the right side of the auxiliary mapping.
    pub right_domains: BTreeSet<String>,
    /// Source fields on the left side of the auxiliary mapping.
    pub left_fields: BTreeSet<SourceFieldRef>,
    /// Source fields on the right side of the auxiliary mapping.
    pub right_fields: BTreeSet<SourceFieldRef>,
    /// Companion roles attached to the resulting linked association.
    pub roles: BTreeSet<EvidenceRole>,
    /// Optional policy relationship label required to authorize this auxiliary linkage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_relationship_label: Option<String>,
}

/// Trusted publisher context supplied alongside a candidate during disclosure classification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisclosureContext {
    /// Relevant prior releases already available to the audience or overlapping audiences.
    pub prior_releases: Vec<PriorReleaseSummary>,
    /// Declared auxiliary knowledge mappings linking domains or field sets.
    pub auxiliary_associations: Vec<AuxiliaryAssociation>,
    /// Trusted publisher mapping from canonical `association_id` to an explicit policy
    /// relationship label authorized by the policy owner (never populated from untrusted input).
    pub trusted_association_labels: BTreeMap<String, String>,
}

/// Privileged internal audit reason emitted during U02 disclosure classification (`RFC 12` §6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum DisclosureReason {
    /// Bound `CheckedCatalogPair` digests did not match `ReleaseAuthRequest::catalog_pair`.
    CatalogPairMismatch,
    /// A `Forbidden` source dependency propagated onto an observable output surface.
    PropagatedForbiddenDependency {
        /// Affected output logical location.
        output_location: String,
        /// Forbidden source field.
        source: SourceFieldRef,
        /// Channel through which the dependency propagated.
        channel: DependencyChannel,
    },
    /// A `Protected` or non-public source dependency propagated into `PublicMaterial` mode.
    ProtectedDependencyInPublicMode {
        /// Affected output logical location.
        output_location: String,
        /// Protected or non-public source field.
        source: SourceFieldRef,
        /// Channel through which the dependency propagated.
        channel: DependencyChannel,
    },
    /// A detected association lacked authorization in the policy or active grant.
    UnauthorizedAssociation {
        /// Canonical association identifier.
        association_id: String,
        /// Structural category of the association.
        kind: AssociationKind,
        /// Policy relationship label required to authorize the association.
        required_relationship: String,
    },
    /// Two datasets were linked via shared token, commitment, or auxiliary mapping without a grant.
    MissingLinkageGrant {
        /// Canonical association identifier.
        association_id: String,
        /// Linkage association category.
        kind: AssociationKind,
        /// Shared domain, commitment, or auxiliary mapping key.
        shared_key: String,
        /// Sorted dataset identifiers linked together.
        linked_datasets: Vec<String>,
    },
    /// An `Unknown` companion role or policy classification propagated onto an output (`Review`).
    UnknownDependencyClassification {
        /// Affected output logical location.
        output_location: String,
        /// Source field with unknown classification.
        source: SourceFieldRef,
        /// Channel through which the dependency propagated.
        channel: DependencyChannel,
    },
    /// An unclassified association or unknown-role linkage blocked automatic release (`Review`).
    UnclassifiedAssociation {
        /// Canonical association identifier.
        association_id: String,
        /// Association category.
        kind: AssociationKind,
    },
    /// Classification work exceeded `policy.analysis_limits().max_work_steps` (`Review`).
    AnalysisBudgetExhausted {
        /// Work steps consumed when analysis halted.
        work_steps: u64,
        /// Policy-configured maximum work steps.
        max_work_steps: u64,
    },
    /// Underlying U01 publisher authority reason.
    AuthorityReason(AuthReason),
}

/// Immutable private disclosure evaluation decision combining U01 authority checks and
/// U02 dependency/association classification (`RFC 12` §2–§3, `ADR 0003`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct DisclosureDecision {
    verdict: ReleaseVerdict,
    query_ir_digest: String,
    authority_decision: ReleaseAuthDecision,
    inventory: DisclosureInventory,
    deny_reasons: Vec<DisclosureReason>,
    review_reasons: Vec<DisclosureReason>,
}

impl DisclosureDecision {
    /// Final verdict (`Allow`, `Review`, or `Deny`), with `Deny` taking precedence over `Review`.
    pub const fn verdict(&self) -> ReleaseVerdict {
        self.verdict
    }

    /// Canonical SHA-256 hex digest of the assessed logical `QueryIr` (or domain-separated batch
    /// query digest for multi-dataset evaluations).
    #[must_use]
    pub fn query_ir_digest(&self) -> &str {
        &self.query_ir_digest
    }

    /// Uniform unprivileged external status (`RFC 12` §6).
    pub const fn public_status(&self) -> PublicReleaseStatus {
        match self.verdict {
            ReleaseVerdict::Allow => PublicReleaseStatus::Allowed,
            ReleaseVerdict::Review | ReleaseVerdict::Deny => PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
        }
    }

    /// Underlying U01 publisher authority decision.
    #[must_use]
    pub const fn authority_decision(&self) -> &ReleaseAuthDecision {
        &self.authority_decision
    }

    /// Private typed disclosure inventory with canonical SHA-256 identity.
    #[must_use]
    pub const fn inventory(&self) -> &DisclosureInventory {
        &self.inventory
    }

    /// Sorted internal denial reasons (privileged audit record only).
    #[must_use]
    pub fn deny_reasons(&self) -> &[DisclosureReason] {
        &self.deny_reasons
    }

    /// Sorted internal review reasons (privileged audit record only).
    #[must_use]
    pub fn review_reasons(&self) -> &[DisclosureReason] {
        &self.review_reasons
    }
}

/// Result of enforcing U02 disclosure classification + U01 authority before private staging.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum DisclosurePreStagingOutcome<T> {
    /// Classification and authorization both yielded `Allow` and private staging completed.
    Staged {
        /// Immutable disclosure decision that admitted staging.
        decision: DisclosureDecision,
        /// Private staged artifact handle returned by the staging callback.
        staged: T,
    },
    /// Classification or authorization returned `Deny` or `Review`; zero staging calls ran.
    Blocked {
        /// Immutable blocking disclosure decision.
        decision: DisclosureDecision,
    },
}

pub(crate) struct WorkBudget {
    pub(crate) used: u64,
    pub(crate) limit: Option<u64>,
    pub(crate) exhausted: bool,
}

impl WorkBudget {
    const fn new(limit: Option<u64>) -> Self {
        Self {
            used: 0,
            limit,
            exhausted: false,
        }
    }

    pub(crate) fn tick(&mut self) -> bool {
        self.used = self.used.saturating_add(1);
        if self.limit.is_some_and(|max| self.used > max) {
            self.exhausted = true;
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, Default)]
struct ColumnState {
    value_deps: BTreeSet<SourceFieldRef>,
    hidden_deps: BTreeMap<SourceFieldRef, BTreeSet<DependencyChannel>>,
    transformations: BTreeSet<String>,
    extra_roles: BTreeSet<EvidenceRole>,
    extra_domains: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
struct HiddenContext {
    deps: BTreeMap<SourceFieldRef, BTreeSet<DependencyChannel>>,
    extra_roles: BTreeSet<EvidenceRole>,
    extra_domains: BTreeSet<String>,
    extra_transformations: BTreeSet<String>,
    join_associations: Vec<AssociationRecord>,
    query_literals: Vec<QueryLiteralWitness>,
    has_deterministic_order: bool,
}

#[derive(Debug, Clone)]
struct QueryLiteralWitness {
    source: SourceFieldRef,
    literal_label: String,
    roles: BTreeSet<EvidenceRole>,
    classification: FieldClassification,
}

struct PropagationRun<'a> {
    catalog_pair: &'a CheckedCatalogPair,
    policy: Option<&'a ReleasePolicy>,
    dataset_id: &'a str,
    hidden_joins: &'a [HiddenJoinDependency],
    context: &'a DisclosureContext,
    budget: &'a mut WorkBudget,
    before_projection_graph: Option<DependencyGraphSnapshot>,
    simplification_audits: Vec<SchemaSimplificationAudit>,
    project_stage_count: usize,
    group_stage_count: usize,
}

struct InventoryBuilder<'a> {
    catalog_pair: &'a CheckedCatalogPair,
    policy: Option<&'a ReleasePolicy>,
    dataset_id: &'a str,
    context: &'a DisclosureContext,
    entries: BTreeMap<String, FieldProvenance>,
    associations: BTreeMap<String, AssociationRecord>,
    stable_references: BTreeSet<StableReference>,
    all_parent_refs: Vec<StableReference>,
    hidden_channel_index: BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
}

struct ClassifiedParts {
    referenced_relations: BTreeSet<String>,
    entries: BTreeMap<String, FieldProvenance>,
    associations: BTreeMap<String, AssociationRecord>,
    stable_references: BTreeSet<StableReference>,
    all_parent_refs: Vec<StableReference>,
    before_projection_graph: Option<DependencyGraphSnapshot>,
    after_projection_graph: DependencyGraphSnapshot,
    simplification_audits: Vec<SchemaSimplificationAudit>,
    hidden_channel_index: BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
}

struct DecisionEvalContext<'a> {
    catalog_pair: &'a CheckedCatalogPair,
    policy: Option<&'a ReleasePolicy>,
    mode: ReleaseMode,
    hidden_channel_index: &'a BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
    deny_reasons: BTreeSet<DisclosureReason>,
    review_reasons: BTreeSet<DisclosureReason>,
}

/// Stateless disclosure classifier that traces hidden query dependencies, constructs
/// canonical private [`DisclosureInventory`] records, detects implicit cross-release
/// linkages, and integrates with [`ReleaseAuthorizer`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DisclosureClassifier;

impl DisclosureClassifier {
    /// Creates a new disclosure classifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Builds a private [`DisclosureInventory`] for `candidate` against `catalog_pair`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the query IR is invalid or references unknown catalog
    /// relations, fields, or relationships.
    pub fn classify_candidate(
        &self,
        catalog_pair: &CheckedCatalogPair,
        candidate: &CandidateQuerySpec,
        context: &DisclosureContext,
    ) -> Result<DisclosureInventory, InventoryError> {
        let mut budget = WorkBudget::new(None);
        let mut parts = classify_single_parts(catalog_pair, None, candidate, context, &mut budget)?;
        let mut linkage = LinkagePass {
            context,
            associations: &mut parts.associations,
            budget: &mut budget,
        };
        linkage.detect_cross_release(
            &candidate.dataset_id,
            catalog_pair,
            &parts.after_projection_graph.edges,
            &parts.entries,
            &parts.stable_references,
        );
        DisclosureInventory::from_spec(DisclosureInventorySpec {
            dataset_id: candidate.dataset_id.clone(),
            base_catalog_digest: catalog_pair.base_digest().to_owned(),
            companion_digest: catalog_pair.companion_digest().to_owned(),
            entries: parts.entries,
            associations: parts.associations,
            stable_references: parts.stable_references,
            before_projection_graph: parts.before_projection_graph,
            after_projection_graph: parts.after_projection_graph,
            simplification_audits: parts.simplification_audits,
            work_steps: budget.used,
        })
    }

    /// Classifies `candidate` and evaluates it against `authorizer`, `auth_request`, and
    /// `context` (prior releases, auxiliary associations, trusted relationship bindings).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the query IR or catalog references are malformed.
    pub fn evaluate(
        &self,
        catalog_pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
        auth_request: &ReleaseAuthRequest,
        candidate: &CandidateQuerySpec,
        context: &DisclosureContext,
    ) -> Result<DisclosureDecision, InventoryError> {
        let resolved_policy = authorizer
            .registry()
            .resolve(&auth_request.policy_id, auth_request.policy_revision);
        let max_steps = resolved_policy.map(|p| p.analysis_limits().max_work_steps);
        let mut budget = WorkBudget::new(max_steps);

        let mut parts = classify_single_parts(
            catalog_pair,
            resolved_policy,
            candidate,
            context,
            &mut budget,
        )?;
        let query_ir_digest = query_ir_digest_hex(&candidate.query)
            .map_err(|err| InventoryError::InvalidQueryIr(err.to_string()))?;
        let mut linkage = LinkagePass {
            context,
            associations: &mut parts.associations,
            budget: &mut budget,
        };
        linkage.detect_cross_release(
            &candidate.dataset_id,
            catalog_pair,
            &parts.after_projection_graph.edges,
            &parts.entries,
            &parts.stable_references,
        );

        let inventory = DisclosureInventory::from_spec(DisclosureInventorySpec {
            dataset_id: candidate.dataset_id.clone(),
            base_catalog_digest: catalog_pair.base_digest().to_owned(),
            companion_digest: catalog_pair.companion_digest().to_owned(),
            entries: parts.entries,
            associations: parts.associations,
            stable_references: parts.stable_references,
            before_projection_graph: parts.before_projection_graph,
            after_projection_graph: parts.after_projection_graph,
            simplification_audits: parts.simplification_audits,
            work_steps: budget.used,
        })?;

        Ok(finalize_decision(
            catalog_pair,
            authorizer,
            resolved_policy,
            auth_request,
            query_ir_digest,
            &parts.referenced_relations,
            inventory,
            &parts.hidden_channel_index,
            &budget,
        ))
    }

    /// Classifies a multi-dataset release batch (multiple queries packaged together with no
    /// join node) and checks all cross-dataset and prior-release linkages.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if dataset IDs are duplicated or any query is malformed.
    pub fn evaluate_multi_dataset(
        &self,
        catalog_pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
        auth_request: &ReleaseAuthRequest,
        package_id: &str,
        candidates: &[CandidateQuerySpec],
        context: &DisclosureContext,
    ) -> Result<DisclosureDecision, InventoryError> {
        validate_inventory_id("packageId", package_id)?;
        let resolved_policy = authorizer
            .registry()
            .resolve(&auth_request.policy_id, auth_request.policy_revision);
        let max_steps = resolved_policy.map(|p| p.analysis_limits().max_work_steps);
        let mut budget = WorkBudget::new(max_steps);

        let mut merged = BatchAccumulator::default();
        let mut batch_query_digests = BTreeMap::new();
        for candidate in candidates {
            if !merged.seen_ids.insert(candidate.dataset_id.clone()) {
                return Err(InventoryError::DuplicateDatasetId {
                    dataset_id: candidate.dataset_id.clone(),
                });
            }
            let parts = classify_single_parts(
                catalog_pair,
                resolved_policy,
                candidate,
                context,
                &mut budget,
            )?;
            let query_digest = query_ir_digest_hex(&candidate.query)
                .map_err(|err| InventoryError::InvalidQueryIr(err.to_string()))?;
            batch_query_digests.insert(candidate.dataset_id.clone(), query_digest);
            merged.absorb(&candidate.dataset_id, catalog_pair, parts)?;
        }
        let batch_query_ir_digest = domain_digest_hex(
            "ken.disclosure-batch-queries/v1",
            &json!({
                "packageId": package_id,
                "queryIrDigests": batch_query_digests,
            }),
        )?;

        detect_intra_quasi_and_parent_refs(
            package_id,
            catalog_pair,
            &merged.entries,
            &merged.parent_refs,
            context,
            &mut merged.associations,
        );
        let mut linkage = LinkagePass {
            context,
            associations: &mut merged.associations,
            budget: &mut budget,
        };
        linkage.detect_batch(&merged.summaries);

        let inventory = DisclosureInventory::from_spec(DisclosureInventorySpec {
            dataset_id: package_id.to_owned(),
            base_catalog_digest: catalog_pair.base_digest().to_owned(),
            companion_digest: catalog_pair.companion_digest().to_owned(),
            entries: merged.entries,
            associations: merged.associations,
            stable_references: merged.stable_refs,
            before_projection_graph: merged.first_before_graph,
            after_projection_graph: DependencyGraphSnapshot {
                stage: "after_projection".to_owned(),
                visible_fields: merged.visible_fields,
                hidden_context_dependencies: merged.hidden_ctx_deps,
                edges: merged.edges,
            },
            simplification_audits: merged.audits,
            work_steps: budget.used,
        })?;

        Ok(finalize_decision(
            catalog_pair,
            authorizer,
            resolved_policy,
            auth_request,
            batch_query_ir_digest,
            &merged.referenced_relations,
            inventory,
            &merged.hidden_channel_index,
            &budget,
        ))
    }
}

#[derive(Default)]
struct BatchAccumulator {
    seen_ids: BTreeSet<String>,
    referenced_relations: BTreeSet<String>,
    entries: BTreeMap<String, FieldProvenance>,
    associations: BTreeMap<String, AssociationRecord>,
    stable_refs: BTreeSet<StableReference>,
    parent_refs: Vec<StableReference>,
    audits: Vec<SchemaSimplificationAudit>,
    edges: BTreeSet<DependencyEdge>,
    visible_fields: BTreeSet<String>,
    hidden_ctx_deps: BTreeSet<SourceFieldRef>,
    hidden_channel_index: BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
    summaries: Vec<PriorReleaseSummary>,
    first_before_graph: Option<DependencyGraphSnapshot>,
}

impl BatchAccumulator {
    fn absorb(
        &mut self,
        dataset_id: &str,
        catalog_pair: &CheckedCatalogPair,
        parts: ClassifiedParts,
    ) -> Result<(), InventoryError> {
        let prefix = format!("dataset[{}:{dataset_id}]", dataset_id.len());
        self.referenced_relations.extend(parts.referenced_relations);
        self.summaries.push(summarize_candidate(
            dataset_id,
            Some(catalog_pair),
            Some(&parts.after_projection_graph.edges),
            &parts.entries,
            &parts.stable_references,
        ));
        if self.first_before_graph.is_none() {
            self.first_before_graph = parts.before_projection_graph;
        }
        for (loc, mut prov) in parts.entries {
            let prefixed_loc = format!("{prefix}.{loc}");
            if self.entries.contains_key(&prefixed_loc) {
                return Err(InventoryError::DuplicateSurfaceLocation {
                    location: prefixed_loc,
                });
            }
            prov.logical_location.clone_from(&prefixed_loc);
            self.entries.insert(prefixed_loc, prov);
        }
        for ((loc, src), channels) in parts.hidden_channel_index {
            let prefixed_loc = format!("{prefix}.{loc}");
            self.hidden_channel_index
                .entry((prefixed_loc, src))
                .or_default()
                .extend(channels);
        }
        for (_, assoc) in parts.associations {
            merge_association_record(&mut self.associations, assoc);
        }
        self.stable_refs.extend(parts.stable_references);
        self.parent_refs.extend(parts.all_parent_refs);
        self.audits.extend(parts.simplification_audits);
        self.edges.extend(parts.after_projection_graph.edges);
        for vf in parts.after_projection_graph.visible_fields {
            self.visible_fields.insert(format!("{prefix}.{vf}"));
        }
        self.hidden_ctx_deps
            .extend(parts.after_projection_graph.hidden_context_dependencies);
        Ok(())
    }
}

/// Enforces full U02 disclosure classification and U01 authority checks **before** invoking
/// `stage_fn` (`DC01`, `DC03`).
///
/// Guarantees that `stage_fn` is never called unless classification and policy authorization
/// both yield [`ReleaseVerdict::Allow`].
///
/// # Errors
///
/// Returns [`InventoryError`] if candidate classification fails structurally, or returns
/// `Ok(Err(e))` when `stage_fn` returns an error after admission.
pub fn evaluate_disclosure_before_staging<F, T, E>(
    classifier: &DisclosureClassifier,
    catalog_pair: &CheckedCatalogPair,
    authorizer: &ReleaseAuthorizer,
    auth_request: &ReleaseAuthRequest,
    candidate: &CandidateQuerySpec,
    context: &DisclosureContext,
    stage_fn: F,
) -> Result<Result<DisclosurePreStagingOutcome<T>, E>, InventoryError>
where
    F: FnOnce(&DisclosureDecision) -> Result<T, E>,
{
    let decision =
        classifier.evaluate(catalog_pair, authorizer, auth_request, candidate, context)?;
    if !decision.verdict().is_allow() {
        return Ok(Ok(DisclosurePreStagingOutcome::Blocked { decision }));
    }
    match stage_fn(&decision) {
        Ok(staged) => Ok(Ok(DisclosurePreStagingOutcome::Staged { decision, staged })),
        Err(err) => Ok(Err(err)),
    }
}

fn classify_single_parts(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    candidate: &CandidateQuerySpec,
    context: &DisclosureContext,
    budget: &mut WorkBudget,
) -> Result<ClassifiedParts, InventoryError> {
    validate_inventory_id("datasetId", &candidate.dataset_id)?;
    validate_ir(&candidate.query).map_err(|err| InventoryError::InvalidQueryIr(err.to_string()))?;

    let mut run = PropagationRun {
        catalog_pair,
        policy,
        dataset_id: &candidate.dataset_id,
        hidden_joins: &candidate.hidden_joins,
        context,
        budget,
        before_projection_graph: None,
        simplification_audits: Vec::new(),
        project_stage_count: 0,
        group_stage_count: 0,
    };

    let mut referenced_relations = BTreeSet::new();
    collect_referenced_relations(candidate, &mut referenced_relations);

    let (mut final_env, hidden_ctx) = run.walk_node(&candidate.query.root)?;
    for col in final_env.values_mut() {
        merge_hidden_context_into_column(col, &hidden_ctx);
    }

    let mut builder = InventoryBuilder::new(catalog_pair, policy, &candidate.dataset_id, context);
    for join_assoc in &hidden_ctx.join_associations {
        merge_association_record(&mut builder.associations, join_assoc.clone());
    }
    builder.add_row_entries(&final_env, run.budget);
    builder.add_presence_context_if_empty_schema(&final_env, &hidden_ctx, run.budget);
    builder.add_query_literals(&hidden_ctx.query_literals);
    builder.add_explicit_refs_and_surfaces(candidate, run.budget)?;
    detect_intra_quasi_and_parent_refs(
        &candidate.dataset_id,
        catalog_pair,
        &builder.entries,
        &builder.all_parent_refs,
        context,
        &mut builder.associations,
    );

    let mut after_projection_graph =
        build_graph_snapshot("after_projection", catalog_pair, &final_env, &hidden_ctx);
    append_attached_surface_edges(
        catalog_pair,
        &builder.entries,
        &builder.hidden_channel_index,
        &mut after_projection_graph.edges,
    );

    Ok(ClassifiedParts {
        referenced_relations,
        entries: builder.entries,
        associations: builder.associations,
        stable_references: builder.stable_references,
        all_parent_refs: builder.all_parent_refs,
        before_projection_graph: run.before_projection_graph,
        after_projection_graph,
        simplification_audits: run.simplification_audits,
        hidden_channel_index: builder.hidden_channel_index,
    })
}

impl<'a> InventoryBuilder<'a> {
    fn new(
        catalog_pair: &'a CheckedCatalogPair,
        policy: Option<&'a ReleasePolicy>,
        dataset_id: &'a str,
        context: &'a DisclosureContext,
    ) -> Self {
        Self {
            catalog_pair,
            policy,
            dataset_id,
            context,
            entries: BTreeMap::new(),
            associations: BTreeMap::new(),
            stable_references: BTreeSet::new(),
            all_parent_refs: Vec::new(),
            hidden_channel_index: BTreeMap::new(),
        }
    }

    fn add_row_entries(
        &mut self,
        final_env: &BTreeMap<String, ColumnState>,
        budget: &mut WorkBudget,
    ) {
        for (alias, col) in final_env {
            if !budget.tick() {
                return;
            }
            self.add_single_row_entry(alias, col);
        }
    }

    fn add_presence_context_if_empty_schema(
        &mut self,
        final_env: &BTreeMap<String, ColumnState>,
        hidden_ctx: &HiddenContext,
        budget: &mut WorkBudget,
    ) {
        if !final_env.is_empty()
            || (hidden_ctx.deps.is_empty()
                && hidden_ctx.extra_roles.is_empty()
                && hidden_ctx.extra_domains.is_empty())
        {
            return;
        }
        if !budget.tick() {
            return;
        }
        let location = "rows.presence_context".to_owned();
        let mut propagated_roles = hidden_ctx.extra_roles.clone();
        let mut identity_domains = hidden_ctx.extra_domains.clone();
        let mut effective = classify_extra_roles(&hidden_ctx.extra_roles);
        let mut channels = BTreeSet::new();

        for (hidden_src, dep_channels) in &hidden_ctx.deps {
            let (roles, domain, class) =
                classify_source_field(self.catalog_pair, self.policy, hidden_src);
            propagated_roles.extend(roles.iter().copied());
            effective = merge_classification(effective, class);
            if let Some(d) = &domain {
                identity_domains.insert(d.clone());
            }
            channels.extend(dep_channels.iter().copied());
            self.hidden_channel_index
                .entry((location.clone(), hidden_src.clone()))
                .or_default()
                .extend(dep_channels.iter().copied());

            let non_join_channels: BTreeSet<DependencyChannel> = dep_channels
                .iter()
                .copied()
                .filter(|ch| *ch != DependencyChannel::JoinMembership)
                .collect();
            let is_pure_public = domain.is_none()
                && class == FieldClassification::Public
                && roles.iter().all(|r| *r == EvidenceRole::Public);
            if !is_pure_public && !non_join_channels.is_empty() {
                self.record_hidden_assoc(
                    "presence_context",
                    &BTreeSet::new(),
                    hidden_src,
                    &non_join_channels,
                );
            }
        }

        let hidden_dependencies: BTreeSet<SourceFieldRef> =
            hidden_ctx.deps.keys().cloned().collect();
        self.entries.insert(
            location.clone(),
            FieldProvenance {
                output_alias: "presence_context".to_owned(),
                logical_location: location,
                surface_kind: SurfaceKind::RowField,
                transformations: hidden_ctx.extra_transformations.clone(),
                value_dependencies: BTreeSet::new(),
                hidden_dependencies,
                channels,
                own_roles: BTreeSet::new(),
                propagated_roles,
                identity_domains,
                effective_classification: effective,
                stable_references: BTreeSet::new(),
            },
        );
    }

    fn add_single_row_entry(&mut self, alias: &str, col: &ColumnState) {
        let location = format!("rows.col.{alias}");
        let mut own_roles = BTreeSet::new();
        let mut propagated_roles = col.extra_roles.clone();
        let mut identity_domains = col.extra_domains.clone();
        let mut effective = classify_extra_roles(&col.extra_roles);
        let mut channels = BTreeSet::from([DependencyChannel::Value]);
        let mut entry_refs = BTreeSet::new();

        for src in &col.value_deps {
            let (roles, domain, class) = classify_source_field(self.catalog_pair, self.policy, src);
            own_roles.extend(roles.iter().copied());
            propagated_roles.extend(roles.iter().copied());
            effective = merge_classification(effective, class);
            if let Some(d) = &domain {
                identity_domains.insert(d.clone());
            }
            if roles.contains(&EvidenceRole::Pseudonymous)
                || roles.contains(&EvidenceRole::Direct)
                || domain.is_some()
            {
                let ref_domain = domain.unwrap_or_else(|| format!("field.{}", src.canonical_id()));
                let sref = StableReference {
                    kind: StableReferenceKind::Pseudonym,
                    domain: ref_domain.clone(),
                    label: alias.to_owned(),
                    value_fingerprint: None,
                    source_fields: BTreeSet::from([src.clone()]),
                };
                channels.insert(DependencyChannel::StableReference);
                entry_refs.insert(sref.clone());
                self.stable_references.insert(sref);
                self.record_stable_ref_exposure(
                    StableReferenceKind::Pseudonym,
                    &ref_domain,
                    &BTreeSet::from([src.clone()]),
                    &roles,
                    class,
                );
            }
        }

        let value_sources_label = col
            .value_deps
            .iter()
            .map(SourceFieldRef::canonical_id)
            .collect::<Vec<_>>()
            .join("+");

        for (hidden_src, dep_channels) in &col.hidden_deps {
            let (roles, domain, class) =
                classify_source_field(self.catalog_pair, self.policy, hidden_src);
            propagated_roles.extend(roles.iter().copied());
            effective = merge_classification(effective, class);
            if let Some(d) = &domain {
                identity_domains.insert(d.clone());
            }
            channels.extend(dep_channels.iter().copied());
            self.hidden_channel_index
                .entry((location.clone(), hidden_src.clone()))
                .or_default()
                .extend(dep_channels.iter().copied());

            let non_join_channels: BTreeSet<DependencyChannel> = dep_channels
                .iter()
                .copied()
                .filter(|ch| *ch != DependencyChannel::JoinMembership)
                .collect();
            let is_pure_public = domain.is_none()
                && class == FieldClassification::Public
                && roles.iter().all(|r| *r == EvidenceRole::Public);
            if !is_pure_public && !non_join_channels.is_empty() {
                self.record_hidden_assoc(
                    &value_sources_label,
                    &col.value_deps,
                    hidden_src,
                    &non_join_channels,
                );
            }
        }

        let hidden_dependencies: BTreeSet<SourceFieldRef> =
            col.hidden_deps.keys().cloned().collect();
        self.entries.insert(
            location.clone(),
            FieldProvenance {
                output_alias: alias.to_owned(),
                logical_location: location,
                surface_kind: SurfaceKind::RowField,
                transformations: col.transformations.clone(),
                value_dependencies: col.value_deps.clone(),
                hidden_dependencies,
                channels,
                own_roles,
                propagated_roles,
                identity_domains,
                effective_classification: effective,
                stable_references: entry_refs,
            },
        );
    }

    fn record_hidden_assoc(
        &mut self,
        value_sources_label: &str,
        value_deps: &BTreeSet<SourceFieldRef>,
        hidden_src: &SourceFieldRef,
        dep_channels: &BTreeSet<DependencyChannel>,
    ) {
        let (roles, domain, class) =
            classify_source_field(self.catalog_pair, self.policy, hidden_src);
        let (prefix, kind) = primary_hidden_channel_kind(dep_channels);
        let assoc_id = format!(
            "assoc.{prefix}.{value_sources_label}<-{}",
            hidden_src.canonical_id()
        );
        let policy_label = self
            .context
            .trusted_association_labels
            .get(&assoc_id)
            .cloned();
        let mut source_fields = value_deps.clone();
        source_fields.insert(hidden_src.clone());
        let identity_domains: BTreeSet<String> = domain.into_iter().collect();
        let unclassified =
            roles.contains(&EvidenceRole::Unknown) || class == FieldClassification::Unknown;

        merge_association_record(
            &mut self.associations,
            AssociationRecord {
                association_id: assoc_id,
                policy_relationship_label: policy_label,
                kind,
                channels: dep_channels.clone(),
                source_fields,
                linked_datasets: BTreeSet::from([self.dataset_id.to_owned()]),
                identity_domains,
                roles,
                effective_classification: class,
                unclassified,
            },
        );
    }

    fn record_stable_ref_exposure(
        &mut self,
        kind: StableReferenceKind,
        domain: &str,
        source_fields: &BTreeSet<SourceFieldRef>,
        roles: &BTreeSet<EvidenceRole>,
        class: FieldClassification,
    ) {
        let assoc_id = format!(
            "assoc.stable_ref.{}.{domain}.{}",
            kind.as_str(),
            self.dataset_id
        );
        let policy_label = self
            .context
            .trusted_association_labels
            .get(&assoc_id)
            .cloned();
        let effective_roles = if roles.is_empty() {
            BTreeSet::from([EvidenceRole::Pseudonymous])
        } else {
            roles.clone()
        };
        let unclassified = effective_roles.contains(&EvidenceRole::Unknown)
            || class == FieldClassification::Unknown;
        merge_association_record(
            &mut self.associations,
            AssociationRecord {
                association_id: assoc_id,
                policy_relationship_label: policy_label,
                kind: AssociationKind::StableReferenceExposure,
                channels: BTreeSet::from([DependencyChannel::StableReference]),
                source_fields: source_fields.clone(),
                linked_datasets: BTreeSet::from([self.dataset_id.to_owned()]),
                identity_domains: BTreeSet::from([domain.to_owned()]),
                roles: effective_roles,
                effective_classification: class,
                unclassified,
            },
        );
    }

    fn add_query_literals(&mut self, literals: &[QueryLiteralWitness]) {
        for (idx, lit) in literals.iter().enumerate() {
            let loc = format!("metadata.query_literal.{}.{idx}", lit.source.canonical_id());
            self.hidden_channel_index
                .entry((loc.clone(), lit.source.clone()))
                .or_default()
                .insert(DependencyChannel::QueryLiteral);

            self.entries.insert(
                loc.clone(),
                FieldProvenance {
                    output_alias: lit.literal_label.clone(),
                    logical_location: loc,
                    surface_kind: SurfaceKind::QueryLiteral,
                    transformations: BTreeSet::from(["query_literal".to_owned()]),
                    value_dependencies: BTreeSet::new(),
                    hidden_dependencies: BTreeSet::from([lit.source.clone()]),
                    channels: BTreeSet::from([DependencyChannel::QueryLiteral]),
                    own_roles: BTreeSet::new(),
                    propagated_roles: lit.roles.clone(),
                    identity_domains: BTreeSet::new(),
                    effective_classification: lit.classification,
                    stable_references: BTreeSet::new(),
                },
            );

            let assoc_id = format!("assoc.query_literal.{}", lit.source.canonical_id());
            let policy_label = self
                .context
                .trusted_association_labels
                .get(&assoc_id)
                .cloned();
            let unclassified = lit.roles.contains(&EvidenceRole::Unknown)
                || lit.classification == FieldClassification::Unknown;
            merge_association_record(
                &mut self.associations,
                AssociationRecord {
                    association_id: assoc_id,
                    policy_relationship_label: policy_label,
                    kind: AssociationKind::QueryLiteralExposure,
                    channels: BTreeSet::from([DependencyChannel::QueryLiteral]),
                    source_fields: BTreeSet::from([lit.source.clone()]),
                    linked_datasets: BTreeSet::from([self.dataset_id.to_owned()]),
                    identity_domains: BTreeSet::new(),
                    roles: lit.roles.clone(),
                    effective_classification: lit.classification,
                    unclassified,
                },
            );
        }
    }

    fn add_explicit_refs_and_surfaces(
        &mut self,
        candidate: &CandidateQuerySpec,
        budget: &mut WorkBudget,
    ) -> Result<(), InventoryError> {
        for (idx, sref) in candidate.stable_references.iter().enumerate() {
            if !budget.tick() {
                return Ok(());
            }
            validate_inventory_id("stableReference.domain", &sref.domain)?;
            for src in &sref.source_fields {
                validate_catalog_field(self.catalog_pair, src)?;
            }
            let (sref_roles, sref_domains, sref_class) =
                classify_stable_ref_sources(self.catalog_pair, self.policy, sref);
            if sref.kind == StableReferenceKind::ParentReference {
                self.all_parent_refs.push(sref.clone());
            }
            self.stable_references.insert(sref.clone());
            self.record_stable_ref_exposure(
                sref.kind,
                &sref.domain,
                &sref.source_fields,
                &sref_roles,
                sref_class,
            );
            let loc = format!(
                "lineage.stable_ref.{}.{}.{idx}",
                sref.kind.as_str(),
                sref.domain
            );
            for src in &sref.source_fields {
                self.hidden_channel_index
                    .entry((loc.clone(), src.clone()))
                    .or_default()
                    .insert(DependencyChannel::StableReference);
            }
            self.entries.insert(
                loc.clone(),
                FieldProvenance {
                    output_alias: sref.label.clone(),
                    logical_location: loc,
                    surface_kind: SurfaceKind::LineageCommitment,
                    transformations: BTreeSet::new(),
                    value_dependencies: BTreeSet::new(),
                    hidden_dependencies: sref.source_fields.clone(),
                    channels: BTreeSet::from([DependencyChannel::StableReference]),
                    own_roles: BTreeSet::from([EvidenceRole::Pseudonymous]),
                    propagated_roles: sref_roles,
                    identity_domains: sref_domains,
                    effective_classification: sref_class,
                    stable_references: BTreeSet::from([sref.clone()]),
                },
            );
        }

        for surface in &candidate.extra_surfaces {
            if !budget.tick() {
                return Ok(());
            }
            self.add_surface_attachment(surface)?;
        }
        Ok(())
    }

    fn add_surface_attachment(
        &mut self,
        surface: &SurfaceAttachment,
    ) -> Result<(), InventoryError> {
        validate_inventory_id("surface.logicalLocation", &surface.logical_location)?;
        if self.entries.contains_key(&surface.logical_location) {
            return Err(InventoryError::DuplicateSurfaceLocation {
                location: surface.logical_location.clone(),
            });
        }
        let mut roles = surface.explicit_roles.clone();
        let mut domains = BTreeSet::new();
        let mut effective = if surface.unclassified {
            FieldClassification::Unknown
        } else {
            classify_extra_roles(&roles)
        };
        let mut channels = BTreeSet::from([DependencyChannel::Lineage]);
        let mut hidden_deps = surface.source_fields.clone();

        for src in &surface.source_fields {
            validate_catalog_field(self.catalog_pair, src)?;
            let (froles, domain, fclass) =
                classify_source_field(self.catalog_pair, self.policy, src);
            roles.extend(froles);
            if let Some(d) = domain {
                domains.insert(d);
            }
            effective = merge_classification(effective, fclass);
            self.hidden_channel_index
                .entry((surface.logical_location.clone(), src.clone()))
                .or_default()
                .insert(DependencyChannel::Lineage);
        }

        for sref in &surface.stable_references {
            validate_inventory_id("surface.stableReference.domain", &sref.domain)?;
            for src in &sref.source_fields {
                validate_catalog_field(self.catalog_pair, src)?;
                hidden_deps.insert(src.clone());
                self.hidden_channel_index
                    .entry((surface.logical_location.clone(), src.clone()))
                    .or_default()
                    .insert(DependencyChannel::StableReference);
            }
            let (sref_roles, sref_domains, sref_class) =
                classify_stable_ref_sources(self.catalog_pair, self.policy, sref);
            channels.insert(DependencyChannel::StableReference);
            roles.extend(sref_roles.iter().copied());
            domains.extend(sref_domains);
            effective = merge_classification(effective, sref_class);
            if sref.kind == StableReferenceKind::ParentReference {
                self.all_parent_refs.push(sref.clone());
            }
            self.stable_references.insert(sref.clone());
            self.record_stable_ref_exposure(
                sref.kind,
                &sref.domain,
                &sref.source_fields,
                &sref_roles,
                sref_class,
            );
        }

        self.entries.insert(
            surface.logical_location.clone(),
            FieldProvenance {
                output_alias: surface.logical_location.clone(),
                logical_location: surface.logical_location.clone(),
                surface_kind: surface.surface_kind,
                transformations: BTreeSet::from(["surface_attachment".to_owned()]),
                value_dependencies: BTreeSet::new(),
                hidden_dependencies: hidden_deps.clone(),
                channels: channels.clone(),
                own_roles: surface.explicit_roles.clone(),
                propagated_roles: roles.clone(),
                identity_domains: domains.clone(),
                effective_classification: effective,
                stable_references: surface.stable_references.clone(),
            },
        );

        self.record_surface_association(surface, channels, hidden_deps, domains, roles, effective);
        Ok(())
    }

    fn record_surface_association(
        &mut self,
        surface: &SurfaceAttachment,
        channels: BTreeSet<DependencyChannel>,
        source_fields: BTreeSet<SourceFieldRef>,
        identity_domains: BTreeSet<String>,
        roles: BTreeSet<EvidenceRole>,
        effective: FieldClassification,
    ) {
        if surface.unclassified
            || roles.contains(&EvidenceRole::Unknown)
            || effective == FieldClassification::Unknown
        {
            let assoc_id = format!("assoc.unclassified.{}", surface.logical_location);
            merge_association_record(
                &mut self.associations,
                AssociationRecord {
                    association_id: assoc_id,
                    policy_relationship_label: surface.association_label.clone(),
                    kind: AssociationKind::Unclassified,
                    channels,
                    source_fields,
                    linked_datasets: BTreeSet::from([self.dataset_id.to_owned()]),
                    identity_domains,
                    roles,
                    effective_classification: FieldClassification::Unknown,
                    unclassified: true,
                },
            );
        } else if let Some(label) = &surface.association_label {
            let assoc_id = format!("assoc.surface.{}", surface.logical_location);
            merge_association_record(
                &mut self.associations,
                AssociationRecord {
                    association_id: assoc_id,
                    policy_relationship_label: Some(label.clone()),
                    kind: AssociationKind::CatalogRelationship,
                    channels,
                    source_fields,
                    linked_datasets: BTreeSet::from([self.dataset_id.to_owned()]),
                    identity_domains,
                    roles,
                    effective_classification: effective,
                    unclassified: false,
                },
            );
        }
    }
}

impl PropagationRun<'_> {
    fn walk_node(
        &mut self,
        node: &QueryNode,
    ) -> Result<(BTreeMap<String, ColumnState>, HiddenContext), InventoryError> {
        if !self.budget.tick() {
            return Ok((BTreeMap::new(), HiddenContext::default()));
        }
        match node {
            QueryNode::Scan { relation } => self.walk_scan(&relation.name),
            QueryNode::Filter { input, predicate } => self.walk_filter(input, predicate),
            QueryNode::Sort { input, keys } => self.walk_sort(input, keys),
            QueryNode::Limit { input, .. } => self.walk_limit(input),
            QueryNode::Group {
                input,
                keys,
                measures,
            } => self.walk_group(input, keys, measures),
            QueryNode::Project { input, fields } => self.walk_project(input, fields),
        }
    }

    fn walk_scan(
        &mut self,
        relation: &str,
    ) -> Result<(BTreeMap<String, ColumnState>, HiddenContext), InventoryError> {
        let Some(rel_ev) = self.catalog_pair.relation_evidence(relation) else {
            return Err(InventoryError::UnknownRelation {
                relation: relation.to_owned(),
            });
        };
        let mut env = BTreeMap::new();
        for field_id in rel_ev.fields.keys() {
            let src = SourceFieldRef::new(relation, field_id);
            env.insert(
                field_id.clone(),
                ColumnState {
                    value_deps: BTreeSet::from([src]),
                    hidden_deps: BTreeMap::new(),
                    transformations: BTreeSet::from(["identity".to_owned()]),
                    extra_roles: BTreeSet::new(),
                    extra_domains: BTreeSet::new(),
                },
            );
        }
        let mut hidden_ctx = HiddenContext::default();
        self.apply_hidden_joins(&mut hidden_ctx)?;
        Ok((env, hidden_ctx))
    }

    fn apply_hidden_joins(&mut self, hidden_ctx: &mut HiddenContext) -> Result<(), InventoryError> {
        for join in self.hidden_joins {
            if !self.budget.tick() {
                return Ok(());
            }
            if self
                .catalog_pair
                .relation_evidence(&join.target_relation)
                .is_none()
            {
                return Err(InventoryError::UnknownRelation {
                    relation: join.target_relation.clone(),
                });
            }
            let mut roles = BTreeSet::new();
            let mut domains = BTreeSet::new();
            let mut source_fields = BTreeSet::new();
            let mut effective = FieldClassification::Public;

            for key_ref in join.left_key.iter().chain(join.right_key.iter()) {
                validate_catalog_field(self.catalog_pair, key_ref)?;
                let (field_roles, domain, field_class) =
                    classify_source_field(self.catalog_pair, self.policy, key_ref);
                roles.extend(field_roles);
                if let Some(d) = domain {
                    domains.insert(d.clone());
                    hidden_ctx.extra_domains.insert(d);
                }
                effective = merge_classification(effective, field_class);
                source_fields.insert(key_ref.clone());
                hidden_ctx
                    .deps
                    .entry(key_ref.clone())
                    .or_default()
                    .insert(DependencyChannel::JoinMembership);
            }

            if let Some(rel_name) = &join.relationship_name {
                let Some(rel_ev) = self.catalog_pair.relationship(rel_name) else {
                    return Err(InventoryError::UnknownRelationship {
                        relationship: rel_name.clone(),
                    });
                };
                for role in &rel_ev.roles {
                    roles.insert(*role);
                    hidden_ctx.extra_roles.insert(*role);
                }
                effective = merge_classification(effective, classify_extra_roles(&roles));
            }

            let assoc_id = if let Some(name) = &join.relationship_name {
                format!("assoc.join.{name}")
            } else {
                let left_s = join_key_string(&join.left_key);
                let right_s = join_key_string(&join.right_key);
                format!("assoc.join.{left_s}->{right_s}")
            };
            let policy_label = join.relationship_name.clone().or_else(|| {
                self.context
                    .trusted_association_labels
                    .get(&assoc_id)
                    .cloned()
            });
            let unclassified =
                roles.contains(&EvidenceRole::Unknown) || effective == FieldClassification::Unknown;

            hidden_ctx.join_associations.push(AssociationRecord {
                association_id: assoc_id,
                policy_relationship_label: policy_label,
                kind: AssociationKind::JoinMembership,
                channels: BTreeSet::from([DependencyChannel::JoinMembership]),
                source_fields,
                linked_datasets: BTreeSet::from([
                    self.dataset_id.to_owned(),
                    join.target_relation.clone(),
                ]),
                identity_domains: domains,
                roles,
                effective_classification: effective,
                unclassified,
            });
        }
        Ok(())
    }

    fn walk_filter(
        &mut self,
        input: &QueryNode,
        predicate: &Expr,
    ) -> Result<(BTreeMap<String, ColumnState>, HiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        let pred_state = self.resolve_expr(predicate, &env, "filter")?;
        merge_expr_into_hidden_ctx(
            pred_state,
            DependencyChannel::PredicatePresence,
            &mut hidden_ctx,
        );
        self.collect_query_literals(predicate, &env, &mut hidden_ctx.query_literals)?;
        Ok((env, hidden_ctx))
    }

    fn walk_sort(
        &mut self,
        input: &QueryNode,
        keys: &[ken_compiler::SortKey],
    ) -> Result<(BTreeMap<String, ColumnState>, HiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        for key in keys {
            let key_state = self.resolve_expr(&key.expr, &env, "sort")?;
            merge_expr_into_hidden_ctx(key_state, DependencyChannel::Ordering, &mut hidden_ctx);
        }
        // `ken-exec` breaks Sort ties via `Row::canonical_tie_key()`, reading every column
        // present in Sort's input row. Propagate all current input columns under Ordering.
        for col in env.values() {
            merge_expr_into_hidden_ctx(col.clone(), DependencyChannel::Ordering, &mut hidden_ctx);
        }
        hidden_ctx.has_deterministic_order = true;
        Ok((env, hidden_ctx))
    }

    fn walk_limit(
        &mut self,
        input: &QueryNode,
    ) -> Result<(BTreeMap<String, ColumnState>, HiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        if !hidden_ctx.has_deterministic_order {
            for col in env.values() {
                merge_expr_into_hidden_ctx(
                    col.clone(),
                    DependencyChannel::Ranking,
                    &mut hidden_ctx,
                );
            }
        }
        for channels in hidden_ctx.deps.values_mut() {
            channels.insert(DependencyChannel::Ranking);
        }
        Ok((env, hidden_ctx))
    }

    fn walk_group(
        &mut self,
        input: &QueryNode,
        keys: &[ken_compiler::GroupKey],
        measures: &[ken_compiler::Measure],
    ) -> Result<(BTreeMap<String, ColumnState>, HiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        self.group_stage_count = self.group_stage_count.saturating_add(1);
        if self.before_projection_graph.is_none() {
            self.before_projection_graph = Some(build_graph_snapshot(
                "before_projection",
                self.catalog_pair,
                &env,
                &hidden_ctx,
            ));
        }

        let mut group_key_deps = BTreeSet::new();
        let mut new_env = BTreeMap::new();
        for key in keys {
            let mut st = self.resolve_expr(&key.expr, &env, "group.key")?;
            st.transformations.insert("group_key".to_owned());
            for src in &st.value_deps {
                group_key_deps.insert(src.clone());
                hidden_ctx
                    .deps
                    .entry(src.clone())
                    .or_default()
                    .insert(DependencyChannel::Grouping);
            }
            for (src, channels) in &st.hidden_deps {
                group_key_deps.insert(src.clone());
                let entry = hidden_ctx.deps.entry(src.clone()).or_default();
                entry.extend(channels.iter().copied());
                entry.insert(DependencyChannel::Grouping);
            }
            new_env.insert(key.alias.clone(), st);
        }

        for measure in measures {
            let mut st = if let Some(expr) = &measure.expr {
                self.resolve_expr(expr, &env, "group.measure")?
            } else {
                ColumnState::default()
            };
            st.transformations
                .insert(format!("agg_{:?}", measure.op).to_lowercase());
            for gk in &group_key_deps {
                st.hidden_deps
                    .entry(gk.clone())
                    .or_default()
                    .insert(DependencyChannel::Grouping);
            }
            merge_hidden_context_into_column(&mut st, &hidden_ctx);
            new_env.insert(measure.alias.clone(), st);
        }

        for col in new_env.values_mut() {
            merge_hidden_context_into_column(col, &hidden_ctx);
        }
        hidden_ctx.has_deterministic_order = true;

        let dropped: BTreeSet<String> = env
            .keys()
            .filter(|k| !new_env.contains_key(*k))
            .cloned()
            .collect();
        if !dropped.is_empty() {
            self.record_simplification_audit(
                format!("group#{}", self.group_stage_count),
                dropped,
                &hidden_ctx,
            );
        }
        Ok((new_env, hidden_ctx))
    }

    fn walk_project(
        &mut self,
        input: &QueryNode,
        fields: &[ken_compiler::ProjectedField],
    ) -> Result<(BTreeMap<String, ColumnState>, HiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        self.project_stage_count = self.project_stage_count.saturating_add(1);

        let mut direct_refs = BTreeSet::new();
        let mut new_env = BTreeMap::new();
        for proj in fields {
            collect_expr_field_names(&proj.expr, &mut direct_refs);
            self.collect_query_literals(&proj.expr, &env, &mut hidden_ctx.query_literals)?;
            let mut st = self.resolve_expr(&proj.expr, &env, "project")?;
            match &proj.expr {
                Expr::Field { field_id, .. } if field_id != &proj.alias => {
                    st.transformations.insert("rename".to_owned());
                }
                Expr::Field { .. } => {
                    st.transformations.insert("identity".to_owned());
                }
                _ => {
                    st.transformations.insert("expression".to_owned());
                }
            }
            merge_hidden_context_into_column(&mut st, &hidden_ctx);
            new_env.insert(proj.alias.clone(), st);
        }

        let dropped: BTreeSet<String> = env
            .keys()
            .filter(|k| !direct_refs.contains(*k))
            .cloned()
            .collect();
        if !dropped.is_empty() && self.before_projection_graph.is_none() {
            self.before_projection_graph = Some(build_graph_snapshot(
                "before_projection",
                self.catalog_pair,
                &env,
                &hidden_ctx,
            ));
        }
        if !dropped.is_empty() {
            self.record_simplification_audit(
                format!("project#{}", self.project_stage_count),
                dropped,
                &hidden_ctx,
            );
        }
        Ok((new_env, hidden_ctx))
    }

    fn record_simplification_audit(
        &mut self,
        stage: String,
        dropped_columns: BTreeSet<String>,
        hidden_ctx: &HiddenContext,
    ) {
        let mut retained_roles = hidden_ctx.extra_roles.clone();
        let mut retained_domains = hidden_ctx.extra_domains.clone();
        let retained_hidden_dependencies: BTreeSet<SourceFieldRef> =
            hidden_ctx.deps.keys().cloned().collect();
        for src in &retained_hidden_dependencies {
            let (roles, domain, _) = classify_source_field(self.catalog_pair, self.policy, src);
            retained_roles.extend(roles);
            if let Some(d) = domain {
                retained_domains.insert(d);
            }
        }
        self.simplification_audits.push(SchemaSimplificationAudit {
            stage,
            dropped_columns,
            retained_hidden_dependencies,
            retained_roles,
            retained_domains,
        });
    }

    fn resolve_expr(
        &mut self,
        expr: &Expr,
        env: &BTreeMap<String, ColumnState>,
        scope: &str,
    ) -> Result<ColumnState, InventoryError> {
        if !self.budget.tick() {
            return Ok(ColumnState::default());
        }
        match expr {
            Expr::Field { field_id, .. } => {
                env.get(field_id)
                    .cloned()
                    .ok_or_else(|| InventoryError::UnknownField {
                        scope: scope.to_owned(),
                        field_id: field_id.clone(),
                    })
            }
            Expr::AggregateRef { alias, .. } => {
                env.get(alias)
                    .cloned()
                    .ok_or_else(|| InventoryError::UnknownAggregateRef {
                        alias: alias.clone(),
                    })
            }
            Expr::Literal { .. } => Ok(ColumnState::default()),
            Expr::Compare { left, right, .. } => {
                let mut acc = self.resolve_expr(left, env, scope)?;
                let rhs = self.resolve_expr(right, env, scope)?;
                merge_column_states(&mut acc, rhs);
                Ok(acc)
            }
            Expr::Boolean { args, .. } => {
                let mut acc = ColumnState::default();
                for arg in args {
                    let st = self.resolve_expr(arg, env, scope)?;
                    merge_column_states(&mut acc, st);
                }
                Ok(acc)
            }
            Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
                self.resolve_expr(input, env, scope)
            }
            Expr::In { input, values, .. } => {
                let mut acc = self.resolve_expr(input, env, scope)?;
                for val in values {
                    let st = self.resolve_expr(val, env, scope)?;
                    merge_column_states(&mut acc, st);
                }
                Ok(acc)
            }
        }
    }

    fn collect_query_literals(
        &mut self,
        expr: &Expr,
        env: &BTreeMap<String, ColumnState>,
        out: &mut Vec<QueryLiteralWitness>,
    ) -> Result<(), InventoryError> {
        if self.budget.exhausted {
            return Ok(());
        }
        match expr {
            Expr::Compare { left, right, .. } => {
                if let Expr::Literal { value } = right.as_ref()
                    && !matches!(value, LiteralValue::Null)
                {
                    let st = self.resolve_expr(left, env, "filter.literal")?;
                    self.push_literal_witness(&st, &literal_summary(value), out);
                } else if let Expr::Literal { value } = left.as_ref()
                    && !matches!(value, LiteralValue::Null)
                {
                    let st = self.resolve_expr(right, env, "filter.literal")?;
                    self.push_literal_witness(&st, &literal_summary(value), out);
                }
            }
            Expr::In { input, values, .. } => {
                let st = self.resolve_expr(input, env, "filter.in")?;
                for v in values {
                    if let Expr::Literal { value } = v
                        && !matches!(value, LiteralValue::Null)
                    {
                        self.push_literal_witness(&st, &literal_summary(value), out);
                    }
                }
            }
            Expr::Like { input, pattern, .. } => {
                let st = self.resolve_expr(input, env, "filter.like")?;
                self.push_literal_witness(&st, &format!("like:{pattern}"), out);
            }
            Expr::Boolean { args, .. } => {
                for arg in args {
                    self.collect_query_literals(arg, env, out)?;
                }
            }
            Expr::Field { .. }
            | Expr::Literal { .. }
            | Expr::IsNull { .. }
            | Expr::AggregateRef { .. } => {}
        }
        Ok(())
    }

    fn push_literal_witness(
        &self,
        state: &ColumnState,
        literal_label: &str,
        out: &mut Vec<QueryLiteralWitness>,
    ) {
        for src in &state.value_deps {
            let (roles, domain, classification) =
                classify_source_field(self.catalog_pair, self.policy, src);
            let is_pure_public = domain.is_none()
                && classification == FieldClassification::Public
                && roles.iter().all(|r| *r == EvidenceRole::Public);
            if !is_pure_public {
                out.push(QueryLiteralWitness {
                    source: src.clone(),
                    literal_label: literal_label.to_owned(),
                    roles,
                    classification,
                });
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal decision finalizer binds policy, referenced relations, inventory, and budget"
)]
fn finalize_decision(
    catalog_pair: &CheckedCatalogPair,
    authorizer: &ReleaseAuthorizer,
    resolved_policy: Option<&ReleasePolicy>,
    auth_request: &ReleaseAuthRequest,
    query_ir_digest: String,
    referenced_relations: &BTreeSet<String>,
    inventory: DisclosureInventory,
    hidden_channel_index: &BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
    budget: &WorkBudget,
) -> DisclosureDecision {
    let effective_request = build_effective_auth_request(
        auth_request,
        resolved_policy,
        referenced_relations,
        &inventory,
    );
    let authority_decision = authorizer.authorize(&effective_request);
    let mut eval = DecisionEvalContext {
        catalog_pair,
        policy: resolved_policy,
        mode: auth_request.mode,
        hidden_channel_index,
        deny_reasons: BTreeSet::new(),
        review_reasons: BTreeSet::new(),
    };

    for r in authority_decision.deny_reasons() {
        eval.deny_reasons
            .insert(DisclosureReason::AuthorityReason(r.clone()));
    }
    for r in authority_decision.review_reasons() {
        eval.review_reasons
            .insert(DisclosureReason::AuthorityReason(r.clone()));
    }

    if catalog_pair.base_digest() != auth_request.catalog_pair.base_catalog_digest()
        || catalog_pair.companion_digest() != auth_request.catalog_pair.sidecar_digest()
    {
        eval.deny_reasons
            .insert(DisclosureReason::CatalogPairMismatch);
    }

    if budget.exhausted
        && let Some(max_work_steps) = budget.limit
    {
        eval.review_reasons
            .insert(DisclosureReason::AnalysisBudgetExhausted {
                work_steps: budget.used,
                max_work_steps,
            });
    }

    eval.check_referenced_relation_scopes(
        &effective_request,
        &authority_decision,
        referenced_relations,
        &inventory,
    );
    eval.check_dependencies(&inventory);
    eval.check_associations(&authority_decision, &inventory);

    let verdict = if !eval.deny_reasons.is_empty() {
        ReleaseVerdict::Deny
    } else if !eval.review_reasons.is_empty() {
        ReleaseVerdict::Review
    } else {
        ReleaseVerdict::Allow
    };

    DisclosureDecision {
        verdict,
        query_ir_digest,
        authority_decision,
        inventory,
        deny_reasons: eval.deny_reasons.into_iter().collect(),
        review_reasons: eval.review_reasons.into_iter().collect(),
    }
}

fn collect_inventory_source_fields(inventory: &DisclosureInventory) -> BTreeSet<SourceFieldRef> {
    let mut discovered_sources = BTreeSet::new();
    for entry in inventory.entries().values() {
        discovered_sources.extend(entry.value_dependencies.iter().cloned());
        discovered_sources.extend(entry.hidden_dependencies.iter().cloned());
    }
    for sref in inventory.stable_references() {
        discovered_sources.extend(sref.source_fields.iter().cloned());
    }
    discovered_sources.extend(
        inventory
            .after_projection_graph()
            .hidden_context_dependencies
            .iter()
            .cloned(),
    );
    discovered_sources
}

fn build_effective_auth_request(
    auth_request: &ReleaseAuthRequest,
    resolved_policy: Option<&ReleasePolicy>,
    referenced_relations: &BTreeSet<String>,
    inventory: &DisclosureInventory,
) -> ReleaseAuthRequest {
    let mut effective = auth_request.clone();
    let discovered_sources = collect_inventory_source_fields(inventory);

    for entry in inventory.entries().values() {
        if entry.surface_kind == SurfaceKind::RowField {
            for transform in &entry.transformations {
                effective
                    .requested_transformations
                    .insert(canonical_policy_transformation(transform, resolved_policy));
            }
        }
    }

    for src in &discovered_sources {
        collect_effective_field_names(
            src,
            resolved_policy,
            auth_request,
            referenced_relations,
            &mut effective.requested_fields,
        );
    }

    for assoc in inventory.associations().values() {
        collect_effective_relationship_names(
            assoc,
            resolved_policy,
            auth_request,
            referenced_relations,
            &mut effective.requested_relationships,
        );
    }

    effective
}

fn canonical_policy_transformation(raw: &str, policy: Option<&ReleasePolicy>) -> String {
    let permitted = policy.map(|p| &p.spec().permitted_transformations);
    match raw {
        "agg_sum" => {
            if permitted.is_some_and(|set| set.contains("agg_sum")) {
                "agg_sum".to_owned()
            } else {
                "sum_exact".to_owned()
            }
        }
        "agg_count" => {
            if permitted.is_some_and(|set| set.contains("agg_count")) {
                "agg_count".to_owned()
            } else {
                "count_exact".to_owned()
            }
        }
        other => other.to_owned(),
    }
}

fn classify_stable_ref_sources(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    sref: &StableReference,
) -> (
    BTreeSet<EvidenceRole>,
    BTreeSet<String>,
    FieldClassification,
) {
    let mut roles = BTreeSet::from([EvidenceRole::Pseudonymous]);
    let mut domains = BTreeSet::from([sref.domain.clone()]);
    let mut effective = FieldClassification::Protected;

    for src in &sref.source_fields {
        let (froles, domain, fclass) = classify_source_field(catalog_pair, policy, src);
        roles.extend(froles);
        if let Some(d) = domain {
            domains.insert(d);
        }
        effective = merge_classification(effective, fclass);
    }
    (roles, domains, effective)
}

fn is_active_deny_grant_base(grant: &ReleaseGrant, req: &ReleaseAuthRequest) -> bool {
    grant.effect == GrantEffect::Deny
        && grant.mode == req.mode
        && grant.principals.contains(&req.principal)
        && grant.audience == req.audience
        && grant.purpose == req.purpose
        && grant.destination == req.destination
        && grant.operations.contains(&req.operation)
        && grant.catalog_pair == req.catalog_pair
        && grant
            .effective_interval
            .contains(req.evaluated_at_epoch_secs)
}

fn is_active_deny_grant_for_request(
    grant: &ReleaseGrant,
    req: &ReleaseAuthRequest,
    referenced_relations: &BTreeSet<String>,
) -> bool {
    is_active_deny_grant_base(grant, req)
        && (grant.scopes.contains(&req.scope) || !grant.scopes.is_disjoint(referenced_relations))
}

fn is_unclassified_association(assoc: &AssociationRecord) -> bool {
    assoc.unclassified
        || assoc.roles.contains(&EvidenceRole::Unknown)
        || assoc.effective_classification == FieldClassification::Unknown
}

fn collect_effective_relationship_names(
    assoc: &AssociationRecord,
    resolved_policy: Option<&ReleasePolicy>,
    auth_request: &ReleaseAuthRequest,
    referenced_relations: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    let required = assoc.required_relationship_label();
    if !is_unclassified_association(assoc) {
        out.insert(required.to_owned());
        if let Some(policy) = resolved_policy {
            for grant in policy.grants() {
                if is_active_deny_grant_for_request(grant, auth_request, referenced_relations)
                    && grant.allowed_relationships.contains(&assoc.association_id)
                {
                    out.insert(assoc.association_id.clone());
                }
            }
        }
        return;
    }

    // Ordinary unclassified associations stay Review, unless an active Deny grant
    // explicitly targets the association's required label or canonical ID.
    let Some(policy) = resolved_policy else {
        return;
    };
    for grant in policy.grants() {
        if !is_active_deny_grant_for_request(grant, auth_request, referenced_relations) {
            continue;
        }
        if grant.allowed_relationships.contains(required) {
            out.insert(required.to_owned());
        }
        if grant.allowed_relationships.contains(&assoc.association_id) {
            out.insert(assoc.association_id.clone());
        }
    }
}

fn collect_effective_field_names(
    src: &SourceFieldRef,
    resolved_policy: Option<&ReleasePolicy>,
    auth_request: &ReleaseAuthRequest,
    referenced_relations: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    let canonical = src.canonical_id();
    let bare = &src.field_id;
    let Some(policy) = resolved_policy else {
        out.insert(canonical);
        return;
    };
    let spec = policy.spec();

    // Never let bare vs qualified field naming or scope mismatch sidestep an active Deny grant.
    let mut matched_deny = false;
    for grant in policy.grants() {
        if !is_active_deny_grant_base(grant, auth_request) {
            continue;
        }
        let scope_matches_request = grant.scopes.contains(&auth_request.scope)
            || !grant.scopes.is_disjoint(referenced_relations);
        let scope_matches_field_relation =
            grant.scopes.contains(&auth_request.scope) || grant.scopes.contains(&src.relation);
        if (scope_matches_request || scope_matches_field_relation)
            && grant.allowed_fields.contains(&canonical)
        {
            out.insert(canonical.clone());
            matched_deny = true;
        }
        if scope_matches_field_relation && grant.allowed_fields.contains(bare) {
            out.insert(bare.clone());
            matched_deny = true;
        }
    }
    if matched_deny {
        return;
    }

    let canon_exportable = spec.exportable_fields.contains(&canonical);
    let bare_exportable = spec.exportable_fields.contains(bare);
    match (canon_exportable, bare_exportable) {
        (true, false) => {
            out.insert(canonical);
        }
        (false, true) => {
            out.insert(bare.clone());
        }
        (true, true) => {
            if auth_request.requested_fields.contains(&canonical) {
                out.insert(canonical);
            } else if auth_request.requested_fields.contains(bare) {
                out.insert(bare.clone());
            } else {
                let canon_in_grant = policy.grants().iter().any(|g| {
                    g.effect == GrantEffect::Allow
                        && g.mode == auth_request.mode
                        && g.allowed_fields.contains(&canonical)
                });
                if canon_in_grant {
                    out.insert(canonical);
                } else {
                    out.insert(bare.clone());
                }
            }
        }
        (false, false) => {
            let classifications = policy.field_classifications();
            if classifications.contains_key(&canonical) {
                out.insert(canonical);
            } else if classifications.contains_key(bare) {
                out.insert(bare.clone());
            } else {
                out.insert(canonical);
            }
        }
    }
}

impl DecisionEvalContext<'_> {
    fn check_referenced_relation_scopes(
        &mut self,
        effective_request: &ReleaseAuthRequest,
        authority_decision: &ReleaseAuthDecision,
        referenced_relations: &BTreeSet<String>,
        inventory: &DisclosureInventory,
    ) {
        let Some(policy) = self.policy else {
            return;
        };
        let spec = policy.spec();
        for rel in referenced_relations {
            if !spec.permitted_cut_scopes.contains(rel) {
                self.deny_reasons.insert(DisclosureReason::AuthorityReason(
                    AuthReason::ScopeNotPermitted { scope: rel.clone() },
                ));
            }
        }
        let discovered_sources = collect_inventory_source_fields(inventory);
        for grant in policy.grants() {
            if is_active_deny_grant_base(grant, effective_request)
                && !grant.scopes.is_disjoint(referenced_relations)
                && deny_grant_matches_candidate(
                    grant,
                    effective_request,
                    &discovered_sources,
                    inventory,
                )
            {
                self.deny_reasons.insert(DisclosureReason::AuthorityReason(
                    AuthReason::ExplicitGrantDeny {
                        grant_id: grant.grant_id.clone(),
                    },
                ));
            }
        }
        let matched_ids: BTreeSet<&str> = authority_decision
            .matched_grant_ids()
            .iter()
            .map(String::as_str)
            .collect();
        let covered_by_matched_grant = policy.grants().iter().any(|g| {
            matched_ids.contains(g.grant_id.as_str()) && referenced_relations.is_subset(&g.scopes)
        });
        if !referenced_relations.is_empty() && !covered_by_matched_grant {
            self.deny_reasons.insert(DisclosureReason::AuthorityReason(
                AuthReason::MissingExportGrant,
            ));
        }
    }

    fn check_dependencies(&mut self, inventory: &DisclosureInventory) {
        for (loc, entry) in inventory.entries() {
            let mut emitted_forbidden = false;
            let mut emitted_protected_public = false;
            let mut emitted_unknown = false;

            for src in &entry.value_dependencies {
                self.check_single_dep(
                    loc,
                    src,
                    DependencyChannel::Value,
                    &mut emitted_forbidden,
                    &mut emitted_protected_public,
                    &mut emitted_unknown,
                );
            }
            for src in &entry.hidden_dependencies {
                let channels = self
                    .hidden_channel_index
                    .get(&(loc.clone(), src.clone()))
                    .cloned()
                    .unwrap_or_else(|| BTreeSet::from([DependencyChannel::PredicatePresence]));
                for channel in channels {
                    self.check_single_dep(
                        loc,
                        src,
                        channel,
                        &mut emitted_forbidden,
                        &mut emitted_protected_public,
                        &mut emitted_unknown,
                    );
                }
            }

            self.check_entry_level_classification(
                inventory.dataset_id(),
                loc,
                entry,
                emitted_forbidden,
                emitted_protected_public,
                emitted_unknown,
            );
        }
    }

    fn check_single_dep(
        &mut self,
        output_location: &str,
        src: &SourceFieldRef,
        channel: DependencyChannel,
        emitted_forbidden: &mut bool,
        emitted_protected_public: &mut bool,
        emitted_unknown: &mut bool,
    ) {
        let (roles, _domain, class) = classify_source_field(self.catalog_pair, self.policy, src);
        match class {
            FieldClassification::Forbidden => {
                *emitted_forbidden = true;
                self.deny_reasons
                    .insert(DisclosureReason::PropagatedForbiddenDependency {
                        output_location: output_location.to_owned(),
                        source: src.clone(),
                        channel,
                    });
            }
            FieldClassification::Unknown => {
                *emitted_unknown = true;
                self.review_reasons
                    .insert(DisclosureReason::UnknownDependencyClassification {
                        output_location: output_location.to_owned(),
                        source: src.clone(),
                        channel,
                    });
            }
            FieldClassification::Protected => {
                if self.mode == ReleaseMode::PublicMaterial {
                    *emitted_protected_public = true;
                    self.deny_reasons
                        .insert(DisclosureReason::ProtectedDependencyInPublicMode {
                            output_location: output_location.to_owned(),
                            source: src.clone(),
                            channel,
                        });
                }
            }
            FieldClassification::Public => {
                if self.mode == ReleaseMode::PublicMaterial
                    && roles.iter().any(|r| *r != EvidenceRole::Public)
                {
                    *emitted_protected_public = true;
                    self.deny_reasons
                        .insert(DisclosureReason::ProtectedDependencyInPublicMode {
                            output_location: output_location.to_owned(),
                            source: src.clone(),
                            channel,
                        });
                }
            }
        }
    }

    fn check_entry_level_classification(
        &mut self,
        dataset_id: &str,
        output_location: &str,
        entry: &FieldProvenance,
        emitted_forbidden: bool,
        emitted_protected_public: bool,
        emitted_unknown: bool,
    ) {
        let channel = if entry.channels.contains(&DependencyChannel::Lineage) {
            DependencyChannel::Lineage
        } else {
            entry
                .channels
                .iter()
                .copied()
                .next()
                .unwrap_or(DependencyChannel::Lineage)
        };
        let entry_source = SourceFieldRef::new(dataset_id, &entry.logical_location);

        if entry.effective_classification == FieldClassification::Forbidden && !emitted_forbidden {
            self.deny_reasons
                .insert(DisclosureReason::PropagatedForbiddenDependency {
                    output_location: output_location.to_owned(),
                    source: entry_source.clone(),
                    channel,
                });
        }

        if (entry.effective_classification == FieldClassification::Unknown
            || entry.propagated_roles.contains(&EvidenceRole::Unknown))
            && !emitted_unknown
        {
            self.review_reasons
                .insert(DisclosureReason::UnknownDependencyClassification {
                    output_location: output_location.to_owned(),
                    source: entry_source.clone(),
                    channel,
                });
        }

        let has_non_public_known_role = entry
            .propagated_roles
            .iter()
            .any(|r| !matches!(r, EvidenceRole::Public | EvidenceRole::Unknown));
        if self.mode == ReleaseMode::PublicMaterial
            && (entry.effective_classification == FieldClassification::Protected
                || has_non_public_known_role)
            && !emitted_protected_public
        {
            self.deny_reasons
                .insert(DisclosureReason::ProtectedDependencyInPublicMode {
                    output_location: output_location.to_owned(),
                    source: entry_source,
                    channel,
                });
        }
    }

    fn check_associations(
        &mut self,
        authority_decision: &ReleaseAuthDecision,
        inventory: &DisclosureInventory,
    ) {
        let active_grant_ids: BTreeSet<&str> = authority_decision
            .matched_grant_ids()
            .iter()
            .map(String::as_str)
            .collect();

        for assoc in inventory.associations().values() {
            if is_unclassified_association(assoc) {
                self.review_reasons
                    .insert(DisclosureReason::UnclassifiedAssociation {
                        association_id: assoc.association_id.clone(),
                        kind: assoc.kind,
                    });
                continue;
            }

            let required = assoc.required_relationship_label();
            let authorized = self.policy.is_some_and(|p| {
                p.spec().exportable_relationships.contains(required)
                    && p.grants().iter().any(|g| {
                        active_grant_ids.contains(g.grant_id.as_str())
                            && g.allowed_relationships.contains(required)
                    })
            });

            if !authorized {
                match assoc.kind {
                    AssociationKind::SharedTokenLinkage
                    | AssociationKind::SharedCommitmentLinkage
                    | AssociationKind::AuxiliaryLinkage => {
                        let shared_key = assoc
                            .identity_domains
                            .iter()
                            .next()
                            .cloned()
                            .unwrap_or_else(|| assoc.association_id.clone());
                        self.deny_reasons
                            .insert(DisclosureReason::MissingLinkageGrant {
                                association_id: assoc.association_id.clone(),
                                kind: assoc.kind,
                                shared_key,
                                linked_datasets: assoc.linked_datasets.iter().cloned().collect(),
                            });
                    }
                    _ => {
                        self.deny_reasons
                            .insert(DisclosureReason::UnauthorizedAssociation {
                                association_id: assoc.association_id.clone(),
                                kind: assoc.kind,
                                required_relationship: required.to_owned(),
                            });
                    }
                }
            }
        }
    }
}

fn primary_hidden_channel_kind(
    dep_channels: &BTreeSet<DependencyChannel>,
) -> (&'static str, AssociationKind) {
    if dep_channels.contains(&DependencyChannel::PredicatePresence) {
        ("predicate", AssociationKind::HiddenPredicateSelection)
    } else if dep_channels.contains(&DependencyChannel::Ranking) {
        ("ranking", AssociationKind::HiddenRankingDependency)
    } else if dep_channels.contains(&DependencyChannel::Ordering) {
        ("ordering", AssociationKind::HiddenOrderingDependency)
    } else {
        ("grouping", AssociationKind::HiddenGroupingDependency)
    }
}

fn classify_extra_roles(roles: &BTreeSet<EvidenceRole>) -> FieldClassification {
    if roles.contains(&EvidenceRole::Unknown) {
        FieldClassification::Unknown
    } else if roles.iter().any(|r| *r != EvidenceRole::Public) {
        FieldClassification::Protected
    } else {
        FieldClassification::Public
    }
}

fn merge_expr_into_hidden_ctx(
    state: ColumnState,
    channel: DependencyChannel,
    hidden_ctx: &mut HiddenContext,
) {
    for src in state.value_deps {
        hidden_ctx.deps.entry(src).or_default().insert(channel);
    }
    for (src, channels) in state.hidden_deps {
        let entry = hidden_ctx.deps.entry(src).or_default();
        entry.extend(channels);
        entry.insert(channel);
    }
    hidden_ctx.extra_roles.extend(state.extra_roles);
    hidden_ctx.extra_domains.extend(state.extra_domains);
    hidden_ctx
        .extra_transformations
        .extend(state.transformations);
}

fn validate_catalog_field(
    catalog_pair: &CheckedCatalogPair,
    src: &SourceFieldRef,
) -> Result<(), InventoryError> {
    if catalog_pair.relation_evidence(&src.relation).is_none() {
        return Err(InventoryError::UnknownRelation {
            relation: src.relation.clone(),
        });
    }
    if catalog_pair
        .field_evidence(&src.relation, &src.field_id)
        .is_none()
    {
        return Err(InventoryError::UnknownField {
            scope: src.relation.clone(),
            field_id: src.field_id.clone(),
        });
    }
    Ok(())
}

fn merge_column_states(target: &mut ColumnState, other: ColumnState) {
    target.value_deps.extend(other.value_deps);
    for (src, channels) in other.hidden_deps {
        target.hidden_deps.entry(src).or_default().extend(channels);
    }
    target.transformations.extend(other.transformations);
    target.extra_roles.extend(other.extra_roles);
    target.extra_domains.extend(other.extra_domains);
}

fn merge_hidden_context_into_column(col: &mut ColumnState, hidden_ctx: &HiddenContext) {
    for (src, channels) in &hidden_ctx.deps {
        col.hidden_deps
            .entry(src.clone())
            .or_default()
            .extend(channels.iter().copied());
    }
    col.extra_roles
        .extend(hidden_ctx.extra_roles.iter().copied());
    col.extra_domains
        .extend(hidden_ctx.extra_domains.iter().cloned());
    col.transformations
        .extend(hidden_ctx.extra_transformations.iter().cloned());
}

fn deny_grant_matches_candidate(
    grant: &ReleaseGrant,
    effective_request: &ReleaseAuthRequest,
    discovered_sources: &BTreeSet<SourceFieldRef>,
    inventory: &DisclosureInventory,
) -> bool {
    let has_scope_filter = !grant.allowed_fields.is_empty()
        || !grant.allowed_relationships.is_empty()
        || !grant.allowed_output_shapes.is_empty()
        || !grant.allowed_templates.is_empty();
    if !has_scope_filter {
        return true;
    }
    if !grant
        .allowed_fields
        .is_disjoint(&effective_request.requested_fields)
        || !grant
            .allowed_relationships
            .is_disjoint(&effective_request.requested_relationships)
        || grant
            .allowed_output_shapes
            .contains(&effective_request.output_shape)
        || grant
            .allowed_templates
            .contains(&effective_request.template)
    {
        return true;
    }
    let matches_inventory_field = discovered_sources.iter().any(|src| {
        grant.allowed_fields.contains(&src.canonical_id())
            || ((grant.scopes.contains(&src.relation)
                || grant.scopes.contains(&effective_request.scope))
                && grant.allowed_fields.contains(&src.field_id))
    });
    if matches_inventory_field {
        return true;
    }
    inventory.associations().values().any(|assoc| {
        grant.allowed_relationships.contains(&assoc.association_id)
            || grant
                .allowed_relationships
                .contains(assoc.required_relationship_label())
    })
}

fn collect_referenced_relations(candidate: &CandidateQuerySpec, out: &mut BTreeSet<String>) {
    collect_scanned_relations(&candidate.query.root, out);
    for join in &candidate.hidden_joins {
        out.insert(join.target_relation.clone());
        for key in join.left_key.iter().chain(join.right_key.iter()) {
            out.insert(key.relation.clone());
        }
    }
    for surface in &candidate.extra_surfaces {
        for src in &surface.source_fields {
            out.insert(src.relation.clone());
        }
        for sref in &surface.stable_references {
            for src in &sref.source_fields {
                out.insert(src.relation.clone());
            }
        }
    }
    for sref in &candidate.stable_references {
        for src in &sref.source_fields {
            out.insert(src.relation.clone());
        }
    }
}

fn collect_scanned_relations(node: &QueryNode, out: &mut BTreeSet<String>) {
    match node {
        QueryNode::Scan { relation } => {
            out.insert(relation.name.clone());
        }
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Project { input, .. } => collect_scanned_relations(input, out),
    }
}

fn append_attached_surface_edges(
    catalog_pair: &CheckedCatalogPair,
    entries: &BTreeMap<String, FieldProvenance>,
    hidden_channel_index: &BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
    edges: &mut BTreeSet<DependencyEdge>,
) {
    for (loc, entry) in entries {
        if matches!(
            entry.surface_kind,
            SurfaceKind::RowField | SurfaceKind::QueryLiteral
        ) {
            continue;
        }
        for src in &entry.hidden_dependencies {
            let (roles, domain, _) = classify_source_field(catalog_pair, None, src);
            let domains: BTreeSet<String> = domain.into_iter().collect();
            let channels = hidden_channel_index
                .get(&(loc.clone(), src.clone()))
                .cloned()
                .unwrap_or_else(|| BTreeSet::from([DependencyChannel::Lineage]));
            for channel in channels {
                edges.insert(DependencyEdge {
                    from: src.canonical_id(),
                    to: loc.clone(),
                    channel,
                    roles: roles.clone(),
                    identity_domains: domains.clone(),
                });
            }
        }
    }
}

fn build_graph_snapshot(
    stage: &str,
    catalog_pair: &CheckedCatalogPair,
    env: &BTreeMap<String, ColumnState>,
    hidden_ctx: &HiddenContext,
) -> DependencyGraphSnapshot {
    let mut visible_fields = BTreeSet::new();
    let mut edges = BTreeSet::new();
    let hidden_context_dependencies: BTreeSet<SourceFieldRef> =
        hidden_ctx.deps.keys().cloned().collect();

    for (alias, col) in env {
        visible_fields.insert(alias.clone());
        let to_node = format!("rows.col.{alias}");
        for src in &col.value_deps {
            let (roles, domain, _) = classify_source_field(catalog_pair, None, src);
            edges.insert(DependencyEdge {
                from: src.canonical_id(),
                to: to_node.clone(),
                channel: DependencyChannel::Value,
                roles,
                identity_domains: domain.into_iter().collect(),
            });
        }
        for (src, channels) in &col.hidden_deps {
            let (roles, domain, _) = classify_source_field(catalog_pair, None, src);
            let domains: BTreeSet<String> = domain.into_iter().collect();
            for channel in channels {
                edges.insert(DependencyEdge {
                    from: src.canonical_id(),
                    to: to_node.clone(),
                    channel: *channel,
                    roles: roles.clone(),
                    identity_domains: domains.clone(),
                });
            }
        }
    }

    for (src, channels) in &hidden_ctx.deps {
        let (roles, domain, _) = classify_source_field(catalog_pair, None, src);
        let domains: BTreeSet<String> = domain.into_iter().collect();
        for channel in channels {
            edges.insert(DependencyEdge {
                from: src.canonical_id(),
                to: "presence_context".to_owned(),
                channel: *channel,
                roles: roles.clone(),
                identity_domains: domains.clone(),
            });
        }
    }

    DependencyGraphSnapshot {
        stage: stage.to_owned(),
        visible_fields,
        hidden_context_dependencies,
        edges,
    }
}

fn collect_expr_field_names(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::Field { field_id, .. } => {
            out.insert(field_id.clone());
        }
        Expr::AggregateRef { alias, .. } => {
            out.insert(alias.clone());
        }
        Expr::Literal { .. } => {}
        Expr::Compare { left, right, .. } => {
            collect_expr_field_names(left, out);
            collect_expr_field_names(right, out);
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                collect_expr_field_names(arg, out);
            }
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            collect_expr_field_names(input, out);
        }
        Expr::In { input, values, .. } => {
            collect_expr_field_names(input, out);
            for v in values {
                collect_expr_field_names(v, out);
            }
        }
    }
}

fn join_key_string(keys: &[SourceFieldRef]) -> String {
    keys.iter()
        .map(SourceFieldRef::canonical_id)
        .collect::<Vec<_>>()
        .join("+")
}

fn literal_summary(value: &LiteralValue) -> String {
    match value {
        LiteralValue::Null => "null".to_owned(),
        LiteralValue::Bool(b) => format!("bool:{b}"),
        LiteralValue::String(s) => format!("str:{s}"),
        LiteralValue::ExactInt(s) => format!("int:{s}"),
        LiteralValue::ExactRational(s) => format!("rat:{s}"),
        LiteralValue::Binary64Finite(f) => format!("f64:{f}"),
    }
}
