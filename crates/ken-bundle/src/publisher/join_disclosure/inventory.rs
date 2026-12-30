//! Join-aware v2 disclosure inventory mapping (`RFC 11` §J07, `RFC 12` §3, `V08`).
//!
//! Walks `data-query-ir/v2` join plans (`QueryIrV2`, `QueryNodeV2`, `JoinNode`,
//! `JoinOperand`, `ExprV2`) and optional verified `ken.join-receipt/v1` (`V06`)
//! private match lineage to produce a canonical private [`JoinDisclosureInventory`]
//! wrapping [`DisclosureInventory`]. Even when both join keys are dropped from the
//! final projection, join key equality, absence (anti-join/unmatched rows), match
//! counts, sort ordering, filters, and private match lineage remain recorded in
//! the private release inventory.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_catalog::{CheckedCatalogPair, EvidenceRole};
use ken_compiler::{
    Expr, ExprV2, GroupKeyV2, JoinDirection, JoinKind, JoinNode, JoinOperand, JoinSide,
    LiteralValue, MeasureV2, ProjectedFieldV2, QueryIrV2, QueryNodeV2, SortKeyV2,
    query_ir_v2_digest_hex, validate_ir_v2,
};
use ken_exec::{JoinReceipt, JoinReceiptEvidenceState, verify_join_receipt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::super::classifier::{DisclosureContext, SurfaceAttachment, WorkBudget};
use super::super::inventory::{
    AssociationKind, AssociationRecord, DependencyChannel, DependencyEdge, DependencyGraphSnapshot,
    DisclosureInventory, DisclosureInventorySpec, FieldProvenance, InventoryError,
    SchemaSimplificationAudit, SourceFieldRef, StableReference, StableReferenceKind, SurfaceKind,
    validate_inventory_id,
};
use super::super::linkage::{
    LinkagePass, classify_source_field, detect_intra_quasi_and_parent_refs,
    merge_association_record, merge_classification,
};
use super::super::policy::{FieldClassification, ReleasePolicy};

/// Wire version tag for private joined disclosure inventories (`V08`).
pub const JOIN_DISCLOSURE_INVENTORY_VERSION: &str = "ken.join-disclosure-inventory/v1";

/// Domain separator for canonical `ken.join-disclosure-inventory/v1` SHA-256 digests.
pub const JOIN_DISCLOSURE_INVENTORY_DOMAIN: &str = "ken.join-disclosure-inventory/v1";

/// Candidate `data-query-ir/v2` joined dataset and optional private `V06` match lineage
/// submitted for publisher disclosure classification.
#[derive(Debug, Clone, PartialEq)]
pub struct JoinCandidateSpec {
    /// Logical dataset or artifact identifier for linkage accounting.
    pub dataset_id: String,
    /// Opt-in `data-query-ir/v2` bounded Silver equijoin plan.
    pub query: QueryIrV2,
    /// Optional verified `ken.join-receipt/v1` (`V06`) supplying private match lineage,
    /// per-key multiplicities, and verified absence / null-key counts.
    pub join_receipt: Option<JoinReceipt>,
    /// Additional non-row surfaces (explanations, notes, tombstones, metadata, lineage).
    pub extra_surfaces: Vec<SurfaceAttachment>,
    /// Explicit stable commitments exposed alongside the joined output.
    pub stable_references: Vec<StableReference>,
}

/// Private summary of join predicates, dropped keys, and `V06` match lineage retained
/// inside [`JoinDisclosureInventory`] (never exposed to unprivileged callers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "explicit boolean audit flags preserve flat camelCase private audit schema"
)]
pub struct JoinMatchLineageSummary {
    /// Declared `ken.evidence-catalog/v1` relationship name.
    pub relationship: String,
    /// Executed join kind (`inner`, `left`, or `anti`).
    pub join_kind: JoinKind,
    /// Traversal direction (`forward` or `reverse`).
    pub direction: JoinDirection,
    /// Left Silver relation name.
    pub left_relation: String,
    /// Right Silver relation name.
    pub right_relation: String,
    /// Ordered left join key source fields from `equality_pairs`.
    pub left_key_fields: Vec<SourceFieldRef>,
    /// Ordered right join key source fields from `equality_pairs`.
    pub right_key_fields: Vec<SourceFieldRef>,
    /// `true` iff any left join key field appears directly in a final projected output column.
    pub projected_left_key_present: bool,
    /// `true` iff any right join key field appears directly in a final projected output column.
    pub projected_right_key_present: bool,
    /// `true` iff neither join key appears directly in the final projected output.
    pub both_join_keys_dropped: bool,
    /// `true` iff the left operand carried one or more local filters.
    pub has_local_left_filters: bool,
    /// `true` iff the right operand carried one or more local filters.
    pub has_local_right_filters: bool,
    /// `true` iff a post-join `Filter` operator was applied.
    pub has_post_join_filters: bool,
    /// `true` iff a post-join `Sort` operator was applied.
    pub has_sort_ordering: bool,
    /// `true` iff a post-join `Limit` operator was applied.
    pub has_limit_ranking: bool,
    /// `true` iff a post-join `Group` operator was applied.
    pub has_grouping: bool,
    /// Verified `ken.join-receipt/v1` receipt digest, when supplied and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_digest: Option<String>,
    /// Verified `ken.join-receipt-lineage/v1` digest, when supplied and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_digest: Option<String>,
    /// Number of distinct demanded join keys `|K|` observed in `match_evidence`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demanded_key_count: Option<usize>,
    /// Number of matched contributing left rows observed in `row_lineages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_contributor_count: Option<usize>,
    /// Number of verified-absence contributing left rows observed in `row_lineages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_absence_count: Option<usize>,
    /// Number of SQL `NULL` join-key contributing left rows observed in `row_lineages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub null_key_count: Option<usize>,
    /// Highest observed right-side match multiplicity across `K`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_right_multiplicity: Option<u64>,
}

/// Immutable private disclosure inventory for a `data-query-ir/v2` joined candidate (`V08`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct JoinDisclosureInventory {
    version: String,
    join_inventory_digest: String,
    query_ir_v2_digest: String,
    disclosure_inventory: DisclosureInventory,
    join_lineage: JoinMatchLineageSummary,
}

impl JoinDisclosureInventory {
    /// Wire format version tag (`ken.join-disclosure-inventory/v1`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Canonical domain-separated SHA-256 hex digest over this private join inventory.
    #[must_use]
    pub fn join_inventory_digest(&self) -> &str {
        &self.join_inventory_digest
    }

    /// Canonical SHA-256 hex digest of the assessed `data-query-ir/v2` plan.
    #[must_use]
    pub fn query_ir_v2_digest(&self) -> &str {
        &self.query_ir_v2_digest
    }

    /// Underlying private `ken.disclosure-inventory/v1` record carrying all propagated
    /// surface entries, associations, stable references, graphs, and simplification audits.
    #[must_use]
    pub const fn disclosure_inventory(&self) -> &DisclosureInventory {
        &self.disclosure_inventory
    }

    /// Private join-predicate and `V06` match-lineage summary.
    #[must_use]
    pub const fn join_lineage(&self) -> &JoinMatchLineageSummary {
        &self.join_lineage
    }

    /// Canonical private JSON audit payload (never exposed to unprivileged callers).
    #[must_use]
    pub fn to_audit_json(&self) -> Value {
        json!({
            "version": self.version,
            "joinInventoryDigest": self.join_inventory_digest,
            "queryIrV2Digest": self.query_ir_v2_digest,
            "joinLineage": self.join_lineage,
            "disclosureInventory": self.disclosure_inventory.to_audit_json(),
        })
    }
}

/// Internal classification bundle produced for downstream policy/grant evaluation.
pub(crate) struct ClassifiedJoinBundle {
    pub(crate) inventory: JoinDisclosureInventory,
    pub(crate) referenced_relations: BTreeSet<String>,
    pub(crate) hidden_channel_index:
        BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
    pub(crate) receipt_mismatch: Option<String>,
    pub(crate) work_budget_exhausted: bool,
    pub(crate) work_steps_used: u64,
    pub(crate) work_steps_limit: Option<u64>,
    pub(crate) projected_left_fields: BTreeSet<String>,
    pub(crate) projected_right_fields: BTreeSet<String>,
}

/// Stateless join-aware disclosure classifier for `data-query-ir/v2` plans (`V08`).
#[derive(Debug, Clone, Copy, Default)]
pub struct JoinDisclosureClassifier;

impl JoinDisclosureClassifier {
    /// Creates a new join-aware disclosure classifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Classifies `candidate` against `catalog_pair` and `context`, returning the private
    /// [`JoinDisclosureInventory`] carrying all hidden join keys, absence/match-count
    /// dependencies, local/post-join filters, ordering, and `V06` match lineage.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if the `QueryIrV2` plan is structurally invalid or
    /// references unknown catalog relations, fields, or relationships.
    pub fn classify_join_candidate(
        &self,
        catalog_pair: &CheckedCatalogPair,
        candidate: &JoinCandidateSpec,
        context: &DisclosureContext,
    ) -> Result<JoinDisclosureInventory, InventoryError> {
        let bundle = classify_join_internal(catalog_pair, None, candidate, context, None)?;
        Ok(bundle.inventory)
    }
}

#[derive(Debug, Clone, Default)]
struct ColumnState {
    value_deps: BTreeSet<SourceFieldRef>,
    hidden_deps: BTreeMap<SourceFieldRef, BTreeSet<DependencyChannel>>,
    join_absence_keys: BTreeSet<SourceFieldRef>,
    filter_predicate_sources: BTreeSet<SourceFieldRef>,
    transformations: BTreeSet<String>,
    extra_roles: BTreeSet<EvidenceRole>,
    extra_domains: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ColKey {
    SideField(JoinSide, String),
    Alias(String),
}

impl ColKey {
    fn label(&self) -> String {
        match self {
            Self::SideField(side, field) => format!("{side}.{field}"),
            Self::Alias(alias) => alias.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum JoinStageFlag {
    DeterministicOrder,
    LocalLeftFilter,
    LocalRightFilter,
    PostJoinFilter,
    SortOrdering,
    LimitRanking,
    Grouping,
}

#[derive(Debug, Clone, Default)]
struct JoinHiddenContext {
    deps: BTreeMap<SourceFieldRef, BTreeSet<DependencyChannel>>,
    preserved_left_grain: Vec<SourceFieldRef>,
    join_absence_keys: BTreeSet<SourceFieldRef>,
    filter_predicate_sources: BTreeSet<SourceFieldRef>,
    extra_roles: BTreeSet<EvidenceRole>,
    extra_domains: BTreeSet<String>,
    extra_transformations: BTreeSet<String>,
    join_associations: Vec<AssociationRecord>,
    query_literals: Vec<QueryLiteralWitness>,
    flags: BTreeSet<JoinStageFlag>,
}

#[derive(Debug, Clone)]
struct QueryLiteralWitness {
    source: SourceFieldRef,
    literal_label: String,
    roles: BTreeSet<EvidenceRole>,
    classification: FieldClassification,
}

#[derive(Debug, Clone, Default)]
struct ExtractedReceiptMetrics {
    receipt_digest: Option<String>,
    lineage_digest: Option<String>,
    demanded_key_count: Option<usize>,
    matched_contributor_count: Option<usize>,
    verified_absence_count: Option<usize>,
    null_key_count: Option<usize>,
    max_right_multiplicity: Option<u64>,
    mismatch: Option<String>,
}

struct V2PropagationRun<'a> {
    catalog_pair: &'a CheckedCatalogPair,
    policy: Option<&'a ReleasePolicy>,
    dataset_id: &'a str,
    receipt_metrics: &'a ExtractedReceiptMetrics,
    budget: &'a mut WorkBudget,
    before_projection_graph: Option<DependencyGraphSnapshot>,
    simplification_audits: Vec<SchemaSimplificationAudit>,
    project_stage_count: usize,
    group_stage_count: usize,
}

pub(crate) fn classify_join_internal(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    candidate: &JoinCandidateSpec,
    context: &DisclosureContext,
    max_steps: Option<u64>,
) -> Result<ClassifiedJoinBundle, InventoryError> {
    let query_ir_v2_digest = validate_join_candidate_and_digest(catalog_pair, candidate)?;
    let join_node = candidate.query.join_node();
    let receipt_metrics = inspect_join_receipt(
        candidate.join_receipt.as_ref(),
        &query_ir_v2_digest,
        catalog_pair,
        join_node,
    );

    let mut budget = WorkBudget {
        used: 0,
        limit: max_steps,
        exhausted: false,
    };
    let mut run = V2PropagationRun {
        catalog_pair,
        policy,
        dataset_id: &candidate.dataset_id,
        receipt_metrics: &receipt_metrics,
        budget: &mut budget,
        before_projection_graph: None,
        simplification_audits: Vec::new(),
        project_stage_count: 0,
        group_stage_count: 0,
    };

    let (mut final_env, hidden_ctx) = run.walk_v2_node(&candidate.query.root)?;
    for col in final_env.values_mut() {
        merge_hidden_into_col(col, &hidden_ctx);
    }

    let (left_rel, right_rel, left_key_fields, right_key_fields) = extract_join_keys(join_node);
    let (projected_left_fields, projected_right_fields) =
        collect_projected_side_fields(&final_env, &left_rel, &right_rel);
    let (projected_left_key_present, projected_right_key_present) =
        detect_projected_join_keys(&final_env, &left_key_fields, &right_key_fields);

    let mut builder =
        JoinInventoryBuilder::new(catalog_pair, policy, &candidate.dataset_id, context);
    populate_join_inventory_builder(&mut builder, candidate, &final_env, &hidden_ctx, run.budget)?;
    let after_projection_graph = finalize_after_projection_graph(
        catalog_pair,
        &final_env,
        &hidden_ctx,
        &builder.entries,
        &builder.hidden_channel_index,
    );
    run_join_linkage_pass(
        catalog_pair,
        policy,
        &candidate.dataset_id,
        join_node,
        context,
        &after_projection_graph.edges,
        &mut builder,
        run.budget,
    );

    let referenced_relations = collect_join_referenced_relations(&left_rel, &right_rel, candidate);
    let disclosure_inventory = DisclosureInventory::from_spec(DisclosureInventorySpec {
        dataset_id: candidate.dataset_id.clone(),
        base_catalog_digest: catalog_pair.base_digest().to_owned(),
        companion_digest: catalog_pair.companion_digest().to_owned(),
        entries: builder.entries,
        associations: builder.associations,
        stable_references: builder.stable_references,
        before_projection_graph: run.before_projection_graph,
        after_projection_graph,
        simplification_audits: run.simplification_audits,
        work_steps: budget.used,
    })?;
    let join_lineage = build_join_lineage_summary(
        join_node,
        left_rel,
        right_rel,
        left_key_fields,
        right_key_fields,
        projected_left_key_present,
        projected_right_key_present,
        &hidden_ctx.flags,
        &receipt_metrics,
    );
    let inventory =
        seal_join_disclosure_inventory(query_ir_v2_digest, disclosure_inventory, join_lineage)?;

    Ok(ClassifiedJoinBundle {
        inventory,
        referenced_relations,
        hidden_channel_index: builder.hidden_channel_index,
        receipt_mismatch: receipt_metrics.mismatch,
        work_budget_exhausted: budget.exhausted,
        work_steps_used: budget.used,
        work_steps_limit: budget.limit,
        projected_left_fields,
        projected_right_fields,
    })
}

fn validate_join_candidate_and_digest(
    catalog_pair: &CheckedCatalogPair,
    candidate: &JoinCandidateSpec,
) -> Result<String, InventoryError> {
    validate_inventory_id("datasetId", &candidate.dataset_id)?;
    validate_ir_v2(&candidate.query)
        .map_err(|err| InventoryError::InvalidQueryIr(err.to_string()))?;
    candidate
        .query
        .verify_catalog_pair(catalog_pair)
        .map_err(|err| InventoryError::InvalidQueryIr(err.to_string()))?;
    let digest = query_ir_v2_digest_hex(&candidate.query)
        .map_err(|err| InventoryError::InvalidQueryIr(err.to_string()))?;
    validate_join_against_catalog(catalog_pair, candidate.query.join_node())?;
    Ok(digest)
}

fn extract_join_keys(
    join_node: &JoinNode,
) -> (String, String, Vec<SourceFieldRef>, Vec<SourceFieldRef>) {
    let left_rel = join_node.left.scan_relation().name.clone();
    let right_rel = join_node.right.scan_relation().name.clone();
    let left_key_fields: Vec<SourceFieldRef> = join_node
        .equality_pairs
        .iter()
        .map(|p| SourceFieldRef::new(&left_rel, &p.left_field))
        .collect();
    let right_key_fields: Vec<SourceFieldRef> = join_node
        .equality_pairs
        .iter()
        .map(|p| SourceFieldRef::new(&right_rel, &p.right_field))
        .collect();
    (left_rel, right_rel, left_key_fields, right_key_fields)
}

fn detect_projected_join_keys(
    final_env: &BTreeMap<ColKey, ColumnState>,
    left_key_fields: &[SourceFieldRef],
    right_key_fields: &[SourceFieldRef],
) -> (bool, bool) {
    let left_present = final_env
        .values()
        .any(|col| left_key_fields.iter().any(|k| col.value_deps.contains(k)));
    let right_present = final_env
        .values()
        .any(|col| right_key_fields.iter().any(|k| col.value_deps.contains(k)));
    (left_present, right_present)
}

fn finalize_after_projection_graph(
    catalog_pair: &CheckedCatalogPair,
    final_env: &BTreeMap<ColKey, ColumnState>,
    hidden_ctx: &JoinHiddenContext,
    entries: &BTreeMap<String, FieldProvenance>,
    hidden_channel_index: &BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
) -> DependencyGraphSnapshot {
    let mut graph =
        build_v2_graph_snapshot("after_projection", catalog_pair, final_env, hidden_ctx);
    append_attached_surface_edges(
        catalog_pair,
        entries,
        hidden_channel_index,
        &mut graph.edges,
    );
    graph
}

#[expect(
    clippy::too_many_arguments,
    reason = "runs cross-release linkage detection with policy-aware public domain checks"
)]
fn run_join_linkage_pass(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    dataset_id: &str,
    join_node: &JoinNode,
    context: &DisclosureContext,
    edges: &BTreeSet<DependencyEdge>,
    builder: &mut JoinInventoryBuilder<'_>,
    budget: &mut WorkBudget,
) {
    let mut effective_context = context.clone();
    bind_public_only_join_domain_labels(
        catalog_pair,
        policy,
        dataset_id,
        join_node,
        &mut effective_context,
    );
    let mut linkage = LinkagePass {
        context: &effective_context,
        associations: &mut builder.associations,
        budget,
    };
    linkage.detect_cross_release(
        dataset_id,
        catalog_pair,
        edges,
        &builder.entries,
        &builder.stable_references,
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "assembles the complete JoinMatchLineageSummary from extracted plan and receipt fields"
)]
fn build_join_lineage_summary(
    join_node: &JoinNode,
    left_relation: String,
    right_relation: String,
    left_key_fields: Vec<SourceFieldRef>,
    right_key_fields: Vec<SourceFieldRef>,
    projected_left_key_present: bool,
    projected_right_key_present: bool,
    flags: &BTreeSet<JoinStageFlag>,
    receipt_metrics: &ExtractedReceiptMetrics,
) -> JoinMatchLineageSummary {
    JoinMatchLineageSummary {
        relationship: join_node.relationship.clone(),
        join_kind: join_node.kind,
        direction: join_node.direction,
        left_relation,
        right_relation,
        left_key_fields,
        right_key_fields,
        projected_left_key_present,
        projected_right_key_present,
        both_join_keys_dropped: !projected_left_key_present && !projected_right_key_present,
        has_local_left_filters: flags.contains(&JoinStageFlag::LocalLeftFilter),
        has_local_right_filters: flags.contains(&JoinStageFlag::LocalRightFilter),
        has_post_join_filters: flags.contains(&JoinStageFlag::PostJoinFilter),
        has_sort_ordering: flags.contains(&JoinStageFlag::SortOrdering),
        has_limit_ranking: flags.contains(&JoinStageFlag::LimitRanking),
        has_grouping: flags.contains(&JoinStageFlag::Grouping),
        receipt_digest: receipt_metrics.receipt_digest.clone(),
        lineage_digest: receipt_metrics.lineage_digest.clone(),
        demanded_key_count: receipt_metrics.demanded_key_count,
        matched_contributor_count: receipt_metrics.matched_contributor_count,
        verified_absence_count: receipt_metrics.verified_absence_count,
        null_key_count: receipt_metrics.null_key_count,
        max_right_multiplicity: receipt_metrics.max_right_multiplicity,
    }
}

fn populate_join_inventory_builder(
    builder: &mut JoinInventoryBuilder<'_>,
    candidate: &JoinCandidateSpec,
    final_env: &BTreeMap<ColKey, ColumnState>,
    hidden_ctx: &JoinHiddenContext,
    budget: &mut WorkBudget,
) -> Result<(), InventoryError> {
    for assoc in &hidden_ctx.join_associations {
        merge_association_record(&mut builder.associations, assoc.clone());
    }
    builder.add_row_entries(final_env, budget);
    builder.add_presence_context_if_empty(final_env, hidden_ctx, budget);
    builder.add_query_literals(&hidden_ctx.query_literals);
    builder.add_explicit_refs_and_surfaces(candidate, budget)?;
    detect_intra_quasi_and_parent_refs(
        &candidate.dataset_id,
        builder.catalog_pair,
        &builder.entries,
        &builder.all_parent_refs,
        builder.context,
        &mut builder.associations,
    );
    Ok(())
}

fn collect_join_referenced_relations(
    left_rel: &str,
    right_rel: &str,
    candidate: &JoinCandidateSpec,
) -> BTreeSet<String> {
    let mut referenced_relations = BTreeSet::from([left_rel.to_owned(), right_rel.to_owned()]);
    for surface in &candidate.extra_surfaces {
        for src in &surface.source_fields {
            referenced_relations.insert(src.relation.clone());
        }
        for sref in &surface.stable_references {
            for src in &sref.source_fields {
                referenced_relations.insert(src.relation.clone());
            }
        }
    }
    for sref in &candidate.stable_references {
        for src in &sref.source_fields {
            referenced_relations.insert(src.relation.clone());
        }
    }
    referenced_relations
}

fn seal_join_disclosure_inventory(
    query_ir_v2_digest: String,
    disclosure_inventory: DisclosureInventory,
    join_lineage: JoinMatchLineageSummary,
) -> Result<JoinDisclosureInventory, InventoryError> {
    let join_inventory_digest = domain_digest_hex(
        JOIN_DISCLOSURE_INVENTORY_DOMAIN,
        &json!({
            "version": JOIN_DISCLOSURE_INVENTORY_VERSION,
            "queryIrV2Digest": query_ir_v2_digest,
            "disclosureInventoryDigest": disclosure_inventory.inventory_digest(),
            "joinLineage": join_lineage,
        }),
    )?;
    Ok(JoinDisclosureInventory {
        version: JOIN_DISCLOSURE_INVENTORY_VERSION.to_owned(),
        join_inventory_digest,
        query_ir_v2_digest,
        disclosure_inventory,
        join_lineage,
    })
}

fn validate_join_against_catalog(
    catalog_pair: &CheckedCatalogPair,
    join: &JoinNode,
) -> Result<(), InventoryError> {
    let left_rel = &join.left.scan_relation().name;
    let right_rel = &join.right.scan_relation().name;
    if catalog_pair.relation_evidence(left_rel).is_none() {
        return Err(InventoryError::UnknownRelation {
            relation: left_rel.clone(),
        });
    }
    if catalog_pair.relation_evidence(right_rel).is_none() {
        return Err(InventoryError::UnknownRelation {
            relation: right_rel.clone(),
        });
    }
    let Some(rel_ev) = catalog_pair.relationship(&join.relationship) else {
        return Err(InventoryError::UnknownRelationship {
            relationship: join.relationship.clone(),
        });
    };
    let (expected_left_rel, expected_right_rel, expected_left_keys, expected_right_keys) =
        match join.direction {
            JoinDirection::Forward => (
                &rel_ev.from.relation,
                &rel_ev.to.relation,
                &rel_ev.from.key,
                &rel_ev.to.key,
            ),
            JoinDirection::Reverse => (
                &rel_ev.to.relation,
                &rel_ev.from.relation,
                &rel_ev.to.key,
                &rel_ev.from.key,
            ),
        };
    if left_rel != expected_left_rel || right_rel != expected_right_rel {
        return Err(InventoryError::InvalidQueryIr(format!(
            "join operands ({left_rel}, {right_rel}) do not match relationship {:?} in {:?} direction ({expected_left_rel}, {expected_right_rel})",
            join.relationship, join.direction
        )));
    }
    let actual_left_keys: Vec<&str> = join
        .equality_pairs
        .iter()
        .map(|p| p.left_field.as_str())
        .collect();
    let actual_right_keys: Vec<&str> = join
        .equality_pairs
        .iter()
        .map(|p| p.right_field.as_str())
        .collect();
    let exp_l: Vec<&str> = expected_left_keys.iter().map(String::as_str).collect();
    let exp_r: Vec<&str> = expected_right_keys.iter().map(String::as_str).collect();
    if actual_left_keys != exp_l || actual_right_keys != exp_r {
        return Err(InventoryError::InvalidQueryIr(format!(
            "join equalityPairs disagreed with declared relationship {:?} keys",
            join.relationship
        )));
    }
    Ok(())
}

fn inspect_join_receipt(
    receipt: Option<&JoinReceipt>,
    expected_query_digest: &str,
    catalog_pair: &CheckedCatalogPair,
    join: &JoinNode,
) -> ExtractedReceiptMetrics {
    let Some(receipt) = receipt else {
        return ExtractedReceiptMetrics::default();
    };
    if let Err(err) = verify_join_receipt(receipt) {
        return ExtractedReceiptMetrics {
            mismatch: Some(format!("join receipt verification failed: {err}")),
            ..ExtractedReceiptMetrics::default()
        };
    }
    if receipt.query_ir_digest != expected_query_digest {
        return ExtractedReceiptMetrics {
            mismatch: Some(
                "join receipt query_ir_digest disagreed with candidate QueryIrV2".to_owned(),
            ),
            ..ExtractedReceiptMetrics::default()
        };
    }
    if receipt.base_catalog_digest != catalog_pair.base_digest()
        || receipt.evidence_catalog_digest != catalog_pair.companion_digest()
    {
        return ExtractedReceiptMetrics {
            mismatch: Some(
                "join receipt catalog digests disagreed with bound CheckedCatalogPair".to_owned(),
            ),
            ..ExtractedReceiptMetrics::default()
        };
    }
    if receipt.relationship != join.relationship
        || receipt.join_kind != join.kind
        || receipt.direction != join.direction
    {
        return ExtractedReceiptMetrics {
            mismatch: Some(
                "join receipt relationship, kind, or direction disagreed with QueryIrV2".to_owned(),
            ),
            ..ExtractedReceiptMetrics::default()
        };
    }

    let mut matched_count = 0usize;
    let mut absence_count = 0usize;
    let mut null_key_count = 0usize;
    for row_lin in &receipt.row_lineages {
        for contrib in &row_lin.contributors {
            match &contrib.evidence {
                JoinReceiptEvidenceState::Matched { .. } => {
                    matched_count = matched_count.saturating_add(1);
                }
                JoinReceiptEvidenceState::VerifiedAbsence { .. } => {
                    absence_count = absence_count.saturating_add(1);
                }
                JoinReceiptEvidenceState::NullJoinKey { .. } => {
                    null_key_count = null_key_count.saturating_add(1);
                }
            }
        }
    }
    let max_mult = receipt
        .match_evidence
        .key_multiplicities
        .iter()
        .map(|m| m.right_match_count)
        .max()
        .unwrap_or(0);

    ExtractedReceiptMetrics {
        receipt_digest: Some(receipt.receipt_digest.clone()),
        lineage_digest: Some(receipt.lineage_digest.clone()),
        demanded_key_count: Some(receipt.match_evidence.key_multiplicities.len()),
        matched_contributor_count: Some(matched_count),
        verified_absence_count: Some(absence_count),
        null_key_count: Some(null_key_count),
        max_right_multiplicity: Some(max_mult),
        mismatch: None,
    }
}

impl V2PropagationRun<'_> {
    fn walk_v2_node(
        &mut self,
        node: &QueryNodeV2,
    ) -> Result<(BTreeMap<ColKey, ColumnState>, JoinHiddenContext), InventoryError> {
        if !self.budget.tick() {
            return Ok((BTreeMap::new(), JoinHiddenContext::default()));
        }
        match node {
            QueryNodeV2::Join(join) => self.walk_join(join),
            QueryNodeV2::Filter { input, predicate } => self.walk_v2_filter(input, predicate),
            QueryNodeV2::Sort { input, keys } => self.walk_v2_sort(input, keys),
            QueryNodeV2::Limit { input, .. } => self.walk_v2_limit(input),
            QueryNodeV2::Group {
                input,
                keys,
                measures,
            } => self.walk_v2_group(input, keys, measures),
            QueryNodeV2::Project { input, fields } => self.walk_v2_project(input, fields),
        }
    }

    fn walk_join(
        &mut self,
        join: &JoinNode,
    ) -> Result<(BTreeMap<ColKey, ColumnState>, JoinHiddenContext), InventoryError> {
        let mut hidden_ctx = JoinHiddenContext::default();
        let left_rel = &join.left.scan_relation().name;
        let right_rel = &join.right.scan_relation().name;

        if let Some(base_left) = self
            .catalog_pair
            .base()
            .relations
            .iter()
            .find(|r| r.name == *left_rel)
        {
            for grain_dim in &base_left.grain {
                hidden_ctx
                    .preserved_left_grain
                    .push(SourceFieldRef::new(left_rel, grain_dim));
            }
        }

        let left_env = self.walk_operand(&join.left, JoinSide::Left, &mut hidden_ctx)?;
        let right_env = self.walk_operand(&join.right, JoinSide::Right, &mut hidden_ctx)?;

        let mut assoc_roles = BTreeSet::new();
        let mut assoc_domains = BTreeSet::new();
        let mut assoc_fields = BTreeSet::new();
        let mut assoc_class = FieldClassification::Public;

        let has_absence_channel = join.kind == JoinKind::Anti
            || self
                .receipt_metrics
                .verified_absence_count
                .is_some_and(|c| c > 0)
            || self.receipt_metrics.null_key_count.is_some_and(|c| c > 0);

        let mut join_channels = BTreeSet::from([DependencyChannel::JoinMembership]);
        if has_absence_channel {
            join_channels.insert(DependencyChannel::PredicatePresence);
        }
        if self.receipt_metrics.receipt_digest.is_some() {
            join_channels.insert(DependencyChannel::Lineage);
        }

        for pair in &join.equality_pairs {
            let lref = SourceFieldRef::new(left_rel, &pair.left_field);
            let rref = SourceFieldRef::new(right_rel, &pair.right_field);
            for key_ref in [lref, rref] {
                validate_catalog_field(self.catalog_pair, &key_ref)?;
                let (roles, domain, class) =
                    classify_source_field(self.catalog_pair, self.policy, &key_ref);
                assoc_roles.extend(roles);
                if let Some(d) = domain {
                    assoc_domains.insert(d.clone());
                    hidden_ctx.extra_domains.insert(d);
                }
                assoc_class = merge_classification(assoc_class, class);
                assoc_fields.insert(key_ref.clone());
                if has_absence_channel {
                    hidden_ctx.join_absence_keys.insert(key_ref.clone());
                }
                hidden_ctx
                    .deps
                    .entry(key_ref)
                    .or_default()
                    .extend(join_channels.iter().copied());
            }
        }

        if let Some(rel_ev) = self.catalog_pair.relationship(&join.relationship) {
            for role in &rel_ev.roles {
                assoc_roles.insert(*role);
                hidden_ctx.extra_roles.insert(*role);
            }
            assoc_class = merge_classification(assoc_class, classify_extra_roles(&assoc_roles));
        }

        let assoc_id = format!("assoc.join.{}", join.relationship);
        let unclassified = assoc_roles.contains(&EvidenceRole::Unknown)
            || assoc_class == FieldClassification::Unknown;

        hidden_ctx.join_associations.push(AssociationRecord {
            association_id: assoc_id,
            policy_relationship_label: Some(join.relationship.clone()),
            kind: AssociationKind::JoinMembership,
            channels: join_channels,
            source_fields: assoc_fields,
            linked_datasets: BTreeSet::from([
                self.dataset_id.to_owned(),
                left_rel.clone(),
                right_rel.clone(),
            ]),
            identity_domains: assoc_domains,
            roles: assoc_roles,
            effective_classification: assoc_class,
            unclassified,
        });

        let mut env = BTreeMap::new();
        for (field_id, st) in left_env {
            env.insert(ColKey::SideField(JoinSide::Left, field_id), st);
        }
        // Anti-joins expose only left-side columns downstream (right columns are inaccessible).
        if join.kind != JoinKind::Anti {
            for (field_id, st) in right_env {
                env.insert(ColKey::SideField(JoinSide::Right, field_id), st);
            }
        }

        Ok((env, hidden_ctx))
    }

    fn walk_operand(
        &mut self,
        operand: &JoinOperand,
        side: JoinSide,
        hidden_ctx: &mut JoinHiddenContext,
    ) -> Result<BTreeMap<String, ColumnState>, InventoryError> {
        let relation = &operand.scan_relation().name;
        let Some(rel_ev) = self.catalog_pair.relation_evidence(relation) else {
            return Err(InventoryError::UnknownRelation {
                relation: relation.clone(),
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
                    join_absence_keys: BTreeSet::new(),
                    filter_predicate_sources: BTreeSet::new(),
                    transformations: BTreeSet::from(["identity".to_owned()]),
                    extra_roles: BTreeSet::new(),
                    extra_domains: BTreeSet::new(),
                },
            );
        }
        for predicate in operand.local_filters() {
            if !self.budget.tick() {
                return Ok(env);
            }
            match side {
                JoinSide::Left => {
                    hidden_ctx.flags.insert(JoinStageFlag::LocalLeftFilter);
                }
                JoinSide::Right => {
                    hidden_ctx.flags.insert(JoinStageFlag::LocalRightFilter);
                }
            }
            let st = self.resolve_v1_expr(predicate, &env, relation)?;
            merge_expr_into_hidden(st, DependencyChannel::PredicatePresence, hidden_ctx);
            self.collect_v1_query_literals(
                predicate,
                &env,
                relation,
                &mut hidden_ctx.query_literals,
            )?;
        }
        Ok(env)
    }

    fn walk_v2_filter(
        &mut self,
        input: &QueryNodeV2,
        predicate: &ExprV2,
    ) -> Result<(BTreeMap<ColKey, ColumnState>, JoinHiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_v2_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        hidden_ctx.flags.insert(JoinStageFlag::PostJoinFilter);
        let pred_state = self.resolve_v2_expr(predicate, &env, "filter")?;
        merge_expr_into_hidden(
            pred_state,
            DependencyChannel::PredicatePresence,
            &mut hidden_ctx,
        );
        self.collect_v2_query_literals(predicate, &env, &mut hidden_ctx.query_literals)?;
        Ok((env, hidden_ctx))
    }

    fn walk_v2_sort(
        &mut self,
        input: &QueryNodeV2,
        keys: &[SortKeyV2],
    ) -> Result<(BTreeMap<ColKey, ColumnState>, JoinHiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_v2_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        hidden_ctx.flags.insert(JoinStageFlag::SortOrdering);
        for key in keys {
            let key_state = self.resolve_v2_expr(&key.expr, &env, "sort")?;
            merge_expr_into_hidden(key_state, DependencyChannel::Ordering, &mut hidden_ctx);
        }
        // RFC 11 §J05 deterministic tie-break reads every in-scope column and the
        // preserved left-relation grain (carried through Project/Group in ken-exec).
        for col in env.values() {
            merge_expr_into_hidden(col.clone(), DependencyChannel::Ordering, &mut hidden_ctx);
        }
        let preserved_grains = hidden_ctx.preserved_left_grain.clone();
        for grain_ref in preserved_grains {
            hidden_ctx
                .deps
                .entry(grain_ref)
                .or_default()
                .insert(DependencyChannel::Ordering);
        }
        hidden_ctx.flags.insert(JoinStageFlag::DeterministicOrder);
        Ok((env, hidden_ctx))
    }

    fn walk_v2_limit(
        &mut self,
        input: &QueryNodeV2,
    ) -> Result<(BTreeMap<ColKey, ColumnState>, JoinHiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_v2_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        hidden_ctx.flags.insert(JoinStageFlag::LimitRanking);
        if !hidden_ctx
            .flags
            .contains(&JoinStageFlag::DeterministicOrder)
        {
            for col in env.values() {
                merge_expr_into_hidden(col.clone(), DependencyChannel::Ranking, &mut hidden_ctx);
            }
            let preserved_grains = hidden_ctx.preserved_left_grain.clone();
            for grain_ref in preserved_grains {
                hidden_ctx
                    .deps
                    .entry(grain_ref)
                    .or_default()
                    .insert(DependencyChannel::Ranking);
            }
        }
        for channels in hidden_ctx.deps.values_mut() {
            channels.insert(DependencyChannel::Ranking);
        }
        Ok((env, hidden_ctx))
    }

    fn walk_v2_group(
        &mut self,
        input: &QueryNodeV2,
        keys: &[GroupKeyV2],
        measures: &[MeasureV2],
    ) -> Result<(BTreeMap<ColKey, ColumnState>, JoinHiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_v2_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        hidden_ctx.flags.insert(JoinStageFlag::Grouping);
        self.group_stage_count = self.group_stage_count.saturating_add(1);
        if self.before_projection_graph.is_none() {
            self.before_projection_graph = Some(build_v2_graph_snapshot(
                "before_projection",
                self.catalog_pair,
                &env,
                &hidden_ctx,
            ));
        }

        let mut group_key_deps = BTreeSet::new();
        let mut new_env = BTreeMap::new();
        for key in keys {
            let mut st = self.resolve_v2_expr(&key.expr, &env, "group.key")?;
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
            new_env.insert(ColKey::Alias(key.alias.clone()), st);
        }

        for measure in measures {
            let mut st = if let Some(expr) = &measure.expr {
                self.resolve_v2_expr(expr, &env, "group.measure")?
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
            merge_hidden_into_col(&mut st, &hidden_ctx);
            new_env.insert(ColKey::Alias(measure.alias.clone()), st);
        }

        for col in new_env.values_mut() {
            merge_hidden_into_col(col, &hidden_ctx);
        }
        hidden_ctx.flags.insert(JoinStageFlag::DeterministicOrder);

        let dropped: BTreeSet<String> = env.keys().map(ColKey::label).collect();
        if !dropped.is_empty() {
            self.record_simplification_audit(
                format!("group#{}", self.group_stage_count),
                dropped,
                &hidden_ctx,
            );
        }
        Ok((new_env, hidden_ctx))
    }

    fn walk_v2_project(
        &mut self,
        input: &QueryNodeV2,
        fields: &[ProjectedFieldV2],
    ) -> Result<(BTreeMap<ColKey, ColumnState>, JoinHiddenContext), InventoryError> {
        let (env, mut hidden_ctx) = self.walk_v2_node(input)?;
        if self.budget.exhausted {
            return Ok((env, hidden_ctx));
        }
        self.project_stage_count = self.project_stage_count.saturating_add(1);

        let mut direct_refs = BTreeSet::new();
        let mut new_env = BTreeMap::new();
        for proj in fields {
            collect_v2_expr_refs(&proj.expr, &mut direct_refs);
            self.collect_v2_query_literals(&proj.expr, &env, &mut hidden_ctx.query_literals)?;
            let mut st = self.resolve_v2_expr(&proj.expr, &env, "project")?;
            match &proj.expr {
                ExprV2::JoinField { field_id, .. } if field_id != &proj.alias => {
                    st.transformations.insert("rename".to_owned());
                }
                ExprV2::AliasRef { alias, .. } if alias != &proj.alias => {
                    st.transformations.insert("rename".to_owned());
                }
                ExprV2::JoinField { .. } | ExprV2::AliasRef { .. } => {
                    st.transformations.insert("identity".to_owned());
                }
                _ => {
                    st.transformations.insert("expression".to_owned());
                }
            }
            merge_hidden_into_col(&mut st, &hidden_ctx);
            new_env.insert(ColKey::Alias(proj.alias.clone()), st);
        }

        let dropped: BTreeSet<String> = env
            .keys()
            .filter(|k| !direct_refs.contains(*k))
            .map(ColKey::label)
            .collect();
        if !dropped.is_empty() && self.before_projection_graph.is_none() {
            self.before_projection_graph = Some(build_v2_graph_snapshot(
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
        hidden_ctx: &JoinHiddenContext,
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

    fn resolve_v1_expr(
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
                let mut acc = self.resolve_v1_expr(left, env, scope)?;
                let rhs = self.resolve_v1_expr(right, env, scope)?;
                merge_col_states(&mut acc, rhs);
                Ok(acc)
            }
            Expr::Boolean { args, .. } => {
                let mut acc = ColumnState::default();
                for arg in args {
                    let st = self.resolve_v1_expr(arg, env, scope)?;
                    merge_col_states(&mut acc, st);
                }
                Ok(acc)
            }
            Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
                self.resolve_v1_expr(input, env, scope)
            }
            Expr::In { input, values, .. } => {
                let mut acc = self.resolve_v1_expr(input, env, scope)?;
                for val in values {
                    let st = self.resolve_v1_expr(val, env, scope)?;
                    merge_col_states(&mut acc, st);
                }
                Ok(acc)
            }
        }
    }

    fn resolve_v2_expr(
        &mut self,
        expr: &ExprV2,
        env: &BTreeMap<ColKey, ColumnState>,
        scope: &str,
    ) -> Result<ColumnState, InventoryError> {
        if !self.budget.tick() {
            return Ok(ColumnState::default());
        }
        match expr {
            ExprV2::JoinField { side, field_id, .. } => env
                .get(&ColKey::SideField(*side, field_id.clone()))
                .cloned()
                .ok_or_else(|| InventoryError::UnknownField {
                    scope: format!("{scope}.{side}"),
                    field_id: field_id.clone(),
                }),
            ExprV2::AliasRef { alias, .. } => env
                .get(&ColKey::Alias(alias.clone()))
                .cloned()
                .ok_or_else(|| InventoryError::UnknownField {
                    scope: scope.to_owned(),
                    field_id: alias.clone(),
                }),
            ExprV2::AggregateRef { alias, .. } => env
                .get(&ColKey::Alias(alias.clone()))
                .cloned()
                .ok_or_else(|| InventoryError::UnknownAggregateRef {
                    alias: alias.clone(),
                }),
            ExprV2::Literal { .. } => Ok(ColumnState::default()),
            ExprV2::Compare { left, right, .. } => {
                let mut acc = self.resolve_v2_expr(left, env, scope)?;
                let rhs = self.resolve_v2_expr(right, env, scope)?;
                merge_col_states(&mut acc, rhs);
                Ok(acc)
            }
            ExprV2::Boolean { args, .. } => {
                let mut acc = ColumnState::default();
                for arg in args {
                    let st = self.resolve_v2_expr(arg, env, scope)?;
                    merge_col_states(&mut acc, st);
                }
                Ok(acc)
            }
            ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => {
                self.resolve_v2_expr(input, env, scope)
            }
            ExprV2::In { input, values, .. } => {
                let mut acc = self.resolve_v2_expr(input, env, scope)?;
                for val in values {
                    let st = self.resolve_v2_expr(val, env, scope)?;
                    merge_col_states(&mut acc, st);
                }
                Ok(acc)
            }
        }
    }

    fn collect_v1_query_literals(
        &mut self,
        expr: &Expr,
        env: &BTreeMap<String, ColumnState>,
        scope: &str,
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
                    let st = self.resolve_v1_expr(left, env, scope)?;
                    self.push_literal_witness(&st, &literal_summary(value), out);
                } else if let Expr::Literal { value } = left.as_ref()
                    && !matches!(value, LiteralValue::Null)
                {
                    let st = self.resolve_v1_expr(right, env, scope)?;
                    self.push_literal_witness(&st, &literal_summary(value), out);
                }
            }
            Expr::In { input, values, .. } => {
                let st = self.resolve_v1_expr(input, env, scope)?;
                for v in values {
                    if let Expr::Literal { value } = v
                        && !matches!(value, LiteralValue::Null)
                    {
                        self.push_literal_witness(&st, &literal_summary(value), out);
                    }
                }
            }
            Expr::Like { input, pattern, .. } => {
                let st = self.resolve_v1_expr(input, env, scope)?;
                self.push_literal_witness(&st, &format!("like:{pattern}"), out);
            }
            Expr::Boolean { args, .. } => {
                for arg in args {
                    self.collect_v1_query_literals(arg, env, scope, out)?;
                }
            }
            Expr::Field { .. }
            | Expr::Literal { .. }
            | Expr::IsNull { .. }
            | Expr::AggregateRef { .. } => {}
        }
        Ok(())
    }

    fn collect_v2_query_literals(
        &mut self,
        expr: &ExprV2,
        env: &BTreeMap<ColKey, ColumnState>,
        out: &mut Vec<QueryLiteralWitness>,
    ) -> Result<(), InventoryError> {
        if self.budget.exhausted {
            return Ok(());
        }
        match expr {
            ExprV2::Compare { left, right, .. } => {
                if let ExprV2::Literal { value } = right.as_ref()
                    && !matches!(value, LiteralValue::Null)
                {
                    let st = self.resolve_v2_expr(left, env, "filter.literal")?;
                    self.push_literal_witness(&st, &literal_summary(value), out);
                } else if let ExprV2::Literal { value } = left.as_ref()
                    && !matches!(value, LiteralValue::Null)
                {
                    let st = self.resolve_v2_expr(right, env, "filter.literal")?;
                    self.push_literal_witness(&st, &literal_summary(value), out);
                }
            }
            ExprV2::In { input, values, .. } => {
                let st = self.resolve_v2_expr(input, env, "filter.in")?;
                for v in values {
                    if let ExprV2::Literal { value } = v
                        && !matches!(value, LiteralValue::Null)
                    {
                        self.push_literal_witness(&st, &literal_summary(value), out);
                    }
                }
            }
            ExprV2::Like { input, pattern, .. } => {
                let st = self.resolve_v2_expr(input, env, "filter.like")?;
                self.push_literal_witness(&st, &format!("like:{pattern}"), out);
            }
            ExprV2::Boolean { args, .. } => {
                for arg in args {
                    self.collect_v2_query_literals(arg, env, out)?;
                }
            }
            ExprV2::JoinField { .. }
            | ExprV2::AliasRef { .. }
            | ExprV2::Literal { .. }
            | ExprV2::IsNull { .. }
            | ExprV2::AggregateRef { .. } => {}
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

struct JoinInventoryBuilder<'a> {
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

impl<'a> JoinInventoryBuilder<'a> {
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
        final_env: &BTreeMap<ColKey, ColumnState>,
        budget: &mut WorkBudget,
    ) {
        for (key, col) in final_env {
            if !budget.tick() {
                return;
            }
            self.add_single_row_entry(&key.label(), col);
        }
    }

    fn add_presence_context_if_empty(
        &mut self,
        final_env: &BTreeMap<ColKey, ColumnState>,
        hidden_ctx: &JoinHiddenContext,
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

            let non_join_channels = filter_non_join_hidden_channels(
                &hidden_ctx.join_absence_keys,
                &hidden_ctx.filter_predicate_sources,
                hidden_src,
                dep_channels,
            );
            let domain_is_pure_public = domain
                .as_deref()
                .is_none_or(|d| is_purely_public_domain(self.catalog_pair, self.policy, d));
            let is_pure_public = domain_is_pure_public
                && class == FieldClassification::Public
                && !roles.is_empty()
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

        self.entries.insert(
            location.clone(),
            FieldProvenance {
                output_alias: "presence_context".to_owned(),
                logical_location: location,
                surface_kind: SurfaceKind::RowField,
                transformations: hidden_ctx.extra_transformations.clone(),
                value_dependencies: BTreeSet::new(),
                hidden_dependencies: hidden_ctx.deps.keys().cloned().collect(),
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
            let is_non_public_id = roles.contains(&EvidenceRole::Pseudonymous)
                || roles.contains(&EvidenceRole::Direct)
                || (domain.is_some()
                    && (class != FieldClassification::Public
                        || roles.iter().any(|r| *r != EvidenceRole::Public)));
            if is_non_public_id {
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

            let non_join_channels = filter_non_join_hidden_channels(
                &col.join_absence_keys,
                &col.filter_predicate_sources,
                hidden_src,
                dep_channels,
            );
            let domain_is_pure_public = domain
                .as_deref()
                .is_none_or(|d| is_purely_public_domain(self.catalog_pair, self.policy, d));
            let is_pure_public = domain_is_pure_public
                && class == FieldClassification::Public
                && !roles.is_empty()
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

        self.entries.insert(
            location.clone(),
            FieldProvenance {
                output_alias: alias.to_owned(),
                logical_location: location,
                surface_kind: SurfaceKind::RowField,
                transformations: col.transformations.clone(),
                value_dependencies: col.value_deps.clone(),
                hidden_dependencies: col.hidden_deps.keys().cloned().collect(),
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
                identity_domains: domain.into_iter().collect(),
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
        candidate: &JoinCandidateSpec,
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
        hidden_deps: BTreeSet<SourceFieldRef>,
        domains: BTreeSet<String>,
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
                    source_fields: hidden_deps,
                    linked_datasets: BTreeSet::from([self.dataset_id.to_owned()]),
                    identity_domains: domains,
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
                    source_fields: hidden_deps,
                    linked_datasets: BTreeSet::from([self.dataset_id.to_owned()]),
                    identity_domains: domains,
                    roles,
                    effective_classification: effective,
                    unclassified: false,
                },
            );
        }
    }
}

fn collect_projected_side_fields(
    final_env: &BTreeMap<ColKey, ColumnState>,
    left_rel: &str,
    right_rel: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut left_fields = BTreeSet::new();
    let mut right_fields = BTreeSet::new();
    for col in final_env.values() {
        for src in &col.value_deps {
            if src.relation == left_rel {
                left_fields.insert(src.field_id.clone());
            } else if src.relation == right_rel {
                right_fields.insert(src.field_id.clone());
            }
        }
    }
    (left_fields, right_fields)
}

fn collect_v2_expr_refs(expr: &ExprV2, out: &mut BTreeSet<ColKey>) {
    match expr {
        ExprV2::JoinField { side, field_id, .. } => {
            out.insert(ColKey::SideField(*side, field_id.clone()));
        }
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            out.insert(ColKey::Alias(alias.clone()));
        }
        ExprV2::Literal { .. } => {}
        ExprV2::Compare { left, right, .. } => {
            collect_v2_expr_refs(left, out);
            collect_v2_expr_refs(right, out);
        }
        ExprV2::Boolean { args, .. } => {
            for arg in args {
                collect_v2_expr_refs(arg, out);
            }
        }
        ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => {
            collect_v2_expr_refs(input, out);
        }
        ExprV2::In { input, values, .. } => {
            collect_v2_expr_refs(input, out);
            for v in values {
                collect_v2_expr_refs(v, out);
            }
        }
    }
}

fn build_v2_graph_snapshot(
    stage: &str,
    catalog_pair: &CheckedCatalogPair,
    env: &BTreeMap<ColKey, ColumnState>,
    hidden_ctx: &JoinHiddenContext,
) -> DependencyGraphSnapshot {
    let mut visible_fields = BTreeSet::new();
    let mut edges = BTreeSet::new();
    let hidden_context_dependencies: BTreeSet<SourceFieldRef> =
        hidden_ctx.deps.keys().cloned().collect();

    for (key, col) in env {
        let label = key.label();
        visible_fields.insert(label.clone());
        let to_node = format!("rows.col.{label}");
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

fn classify_extra_roles(roles: &BTreeSet<EvidenceRole>) -> FieldClassification {
    if roles.contains(&EvidenceRole::Unknown) {
        FieldClassification::Unknown
    } else if roles.iter().any(|r| *r != EvidenceRole::Public) {
        FieldClassification::Protected
    } else {
        FieldClassification::Public
    }
}

fn filter_non_join_hidden_channels(
    join_absence_keys: &BTreeSet<SourceFieldRef>,
    filter_predicate_sources: &BTreeSet<SourceFieldRef>,
    hidden_src: &SourceFieldRef,
    dep_channels: &BTreeSet<DependencyChannel>,
) -> BTreeSet<DependencyChannel> {
    let is_join_absence_only =
        join_absence_keys.contains(hidden_src) && !filter_predicate_sources.contains(hidden_src);
    dep_channels
        .iter()
        .copied()
        .filter(|ch| {
            let is_join_governed = matches!(
                ch,
                DependencyChannel::JoinMembership | DependencyChannel::Lineage
            ) || (is_join_absence_only
                && *ch == DependencyChannel::PredicatePresence);
            !is_join_governed
        })
        .collect()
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

fn merge_expr_into_hidden(
    state: ColumnState,
    channel: DependencyChannel,
    hidden_ctx: &mut JoinHiddenContext,
) {
    let is_filter_predicate = channel == DependencyChannel::PredicatePresence;
    for src in state.value_deps {
        if is_filter_predicate {
            hidden_ctx.filter_predicate_sources.insert(src.clone());
        }
        hidden_ctx.deps.entry(src).or_default().insert(channel);
    }
    for (src, channels) in state.hidden_deps {
        if is_filter_predicate {
            hidden_ctx.filter_predicate_sources.insert(src.clone());
        }
        let entry = hidden_ctx.deps.entry(src).or_default();
        entry.extend(channels);
        entry.insert(channel);
    }
    hidden_ctx.join_absence_keys.extend(state.join_absence_keys);
    hidden_ctx
        .filter_predicate_sources
        .extend(state.filter_predicate_sources);
    hidden_ctx.extra_roles.extend(state.extra_roles);
    hidden_ctx.extra_domains.extend(state.extra_domains);
    hidden_ctx
        .extra_transformations
        .extend(state.transformations);
}

fn merge_col_states(target: &mut ColumnState, other: ColumnState) {
    target.value_deps.extend(other.value_deps);
    for (src, channels) in other.hidden_deps {
        target.hidden_deps.entry(src).or_default().extend(channels);
    }
    target.join_absence_keys.extend(other.join_absence_keys);
    target
        .filter_predicate_sources
        .extend(other.filter_predicate_sources);
    target.transformations.extend(other.transformations);
    target.extra_roles.extend(other.extra_roles);
    target.extra_domains.extend(other.extra_domains);
}

fn merge_hidden_into_col(col: &mut ColumnState, hidden_ctx: &JoinHiddenContext) {
    for (src, channels) in &hidden_ctx.deps {
        col.hidden_deps
            .entry(src.clone())
            .or_default()
            .extend(channels.iter().copied());
    }
    col.join_absence_keys
        .extend(hidden_ctx.join_absence_keys.iter().cloned());
    col.filter_predicate_sources
        .extend(hidden_ctx.filter_predicate_sources.iter().cloned());
    col.extra_roles
        .extend(hidden_ctx.extra_roles.iter().copied());
    col.extra_domains
        .extend(hidden_ctx.extra_domains.iter().cloned());
    col.transformations
        .extend(hidden_ctx.extra_transformations.iter().cloned());
}

fn is_purely_public_domain(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    domain: &str,
) -> bool {
    let mut saw_domain = false;
    for (rel_name, rel) in &catalog_pair.companion().relations {
        for (field_name, field_ev) in &rel.fields {
            if field_ev.domain.as_deref() == Some(domain) {
                saw_domain = true;
                if field_ev.roles.is_empty()
                    || !field_ev.roles.iter().all(|r| *r == EvidenceRole::Public)
                {
                    return false;
                }
                let src = SourceFieldRef::new(rel_name, field_name);
                let (_, _, effective_class) = classify_source_field(catalog_pair, policy, &src);
                if effective_class != FieldClassification::Public {
                    return false;
                }
            }
        }
    }
    saw_domain
}

pub(crate) fn is_purely_public_join_domain(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    relationship: &str,
    domain: &str,
) -> bool {
    let Some(rel_ev) = catalog_pair.relationship(relationship) else {
        return false;
    };
    if rel_ev.roles.is_empty() || !rel_ev.roles.iter().all(|r| *r == EvidenceRole::Public) {
        return false;
    }
    is_purely_public_domain(catalog_pair, policy, domain)
}

fn bind_public_only_join_domain_labels(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    dataset_id: &str,
    join: &JoinNode,
    context: &mut DisclosureContext,
) {
    let left_rel = &join.left.scan_relation().name;
    let right_rel = &join.right.scan_relation().name;
    let mut public_domains = BTreeSet::new();
    for pair in &join.equality_pairs {
        for (rel, field) in [
            (left_rel.as_str(), pair.left_field.as_str()),
            (right_rel.as_str(), pair.right_field.as_str()),
        ] {
            if let Some(ev) = catalog_pair.field_evidence(rel, field)
                && let Some(domain) = &ev.domain
                && is_purely_public_join_domain(catalog_pair, policy, &join.relationship, domain)
            {
                public_domains.insert(domain.clone());
            }
        }
    }
    if public_domains.is_empty() {
        return;
    }
    for prior in &context.prior_releases {
        let (ds_a, ds_b) = if dataset_id <= prior.dataset_id.as_str() {
            (dataset_id, prior.dataset_id.as_str())
        } else {
            (prior.dataset_id.as_str(), dataset_id)
        };
        for domain in &public_domains {
            let assoc_id = format!("assoc.shared_token.{domain}.{ds_a}<->{ds_b}");
            context
                .trusted_association_labels
                .entry(assoc_id)
                .or_insert_with(|| join.relationship.clone());
        }
    }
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
