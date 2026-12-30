//! Relationship/linkage grant enforcement, earlier-audience-file review triggers,
//! and whole-candidate v2 join disclosure evaluation (`RFC 11` §J07, `RFC 12` §2–§6, `V08`).

use std::collections::{BTreeMap, BTreeSet};

use ken_catalog::{CheckedCatalogPair, EvidenceRole};
use ken_compiler::{JoinDirection, JoinKind};
use serde::{Deserialize, Serialize};

use super::super::authority::{
    AuthReason, PublicReleaseStatus, QueryAccessState, RELEASE_BLOCKED_CODE, ReleaseAuthDecision,
    ReleaseAuthRequest, ReleaseAuthorizer, ReleaseVerdict,
};
use super::super::classifier::{DisclosureContext, DisclosureReason, PriorReleaseSummary};
use super::super::decision::composition::evaluate_restricted_composition;
use super::super::decision::{
    BranchValueBasis, CandidateCellComponent, CandidateCellRole, DecisionReason,
    PriorExposureModeling, ProtectedWitnessStore, ReleaseCoverageBinding,
    RestrictedCompositionInput,
};
use super::super::history::{
    HistoryResolutionReason, PriorExposureRecord, ProtectedHistorySnapshot,
};
use super::super::inventory::{
    AssociationKind, AssociationRecord, DependencyChannel, DisclosureInventory, FieldProvenance,
    InventoryError, SourceFieldRef, SurfaceKind,
};
use super::super::linkage::classify_source_field;
use super::super::policy::{
    FieldClassification, GrantEffect, ReleaseGrant, ReleaseMode, ReleasePolicy,
};
use super::super::residual_classes::KnownUnitDisclosure;
use super::super::unit_resolution::{
    CheckedCellContributions, UnitResolutionOutcome, UnitResolutionReason,
};
use super::inventory::{
    ClassifiedJoinBundle, JoinCandidateSpec, JoinDisclosureInventory, JoinMatchLineageSummary,
    classify_join_internal,
};
use super::units::{JoinedCellResolutionSpec, resolve_joined_cell_units};

/// Record identifying a relevant earlier file already available to the audience that must
/// be reviewed when an ungranted or forbidden joined association is attempted (`V08`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EarlierAudienceFileReview {
    /// Committed prior exposure identifier (or prior release ID).
    pub exposure_id: String,
    /// Composition domain containing the earlier exposure.
    pub domain_id: String,
    /// Audience identifier that received the earlier exposure.
    pub audience_id: String,
    /// Logical artifact filename of the earlier file.
    pub artifact_name: String,
    /// Joined relation names (`left` / `right`) touched by the earlier file.
    pub overlapping_relations: BTreeSet<String>,
    /// Join identity domains touched by the earlier file.
    pub overlapping_domains: BTreeSet<String>,
    /// Specific source fields touched by the earlier file that overlap the join.
    pub overlapping_fields: BTreeSet<SourceFieldRef>,
    /// Ungranted or forbidden relationship name that triggered review of this earlier file.
    pub ungranted_relationship: String,
}

/// Privileged internal audit reason emitted during `V08` joined disclosure evaluation.
///
/// Unprivileged callers receive strictly [`PublicReleaseStatus::Blocked`] with
/// [`RELEASE_BLOCKED_CODE`] (`RFC 12` §6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JoinDisclosureReason {
    /// Underlying `U02` disclosure or `U01` authority reason.
    Disclosure(DisclosureReason),
    /// Declared relationship lacked explicit policy/grant authorization (`Deny`).
    MissingRelationshipGrant {
        /// Relationship name from `ken.evidence-catalog/v1`.
        relationship: String,
        /// Left Silver relation participating in the join.
        left_relation: String,
        /// Right Silver relation participating in the join.
        right_relation: String,
        /// Join kind (`inner`, `left`, or `anti`).
        join_kind: JoinKind,
        /// Traversal direction (`forward` or `reverse`).
        direction: JoinDirection,
    },
    /// An active `Deny` grant explicitly forbade the declared join relationship (`Deny`).
    ForbiddenRelationshipGrant {
        /// Forbidden relationship name.
        relationship: String,
        /// Matching explicit `Deny` grant identifier.
        grant_id: String,
    },
    /// Missing/forbidden relationship grant with relevant earlier files in the audience
    /// triggers review of those earlier files (`Review` audit trigger).
    PriorAudienceFilesRequireReview {
        /// Ungranted or forbidden relationship name.
        relationship: String,
        /// Relevant earlier files in the audience touching the joined relations or domains.
        earlier_files: Vec<EarlierAudienceFileReview>,
    },
    /// Attached `ken.join-receipt/v1` failed verification or disagreed with `QueryIrV2` (`Deny`).
    JoinReceiptMismatch {
        /// Privileged verification mismatch detail.
        detail: String,
    },
    /// Protected-unit resolution for a joined restricted-sum cell blocked (`Deny` or `Review`).
    JoinUnitResolutionBlocked {
        /// Blocked candidate cell identifier.
        cell_id: String,
        /// Verdict emitted by `U03` (`Deny` or `Review`).
        verdict: ReleaseVerdict,
        /// Detailed internal `U03` audit reasons.
        reasons: Vec<UnitResolutionReason>,
    },
    /// Joint `U04`/`U08` residual membership-class composition blocked (`Deny` or `Review`).
    RestrictedCompositionBlocked {
        /// Verdict emitted by residual composition (`Deny` or `Review`).
        verdict: ReleaseVerdict,
        /// Internal denial reasons.
        deny_reasons: Vec<DecisionReason>,
        /// Internal review reasons.
        review_reasons: Vec<DecisionReason>,
    },
    /// Audience prior-history resolution blocked (`Review`).
    HistoryBlocked {
        /// Underlying `U05` history resolution reasons.
        reasons: Vec<HistoryResolutionReason>,
    },
    /// Query coverage was not `Established` prior to publication (`Deny`).
    CoverageNotEstablished {
        /// Observed query access state.
        state: QueryAccessState,
    },
}

/// Complete trusted-publisher evaluation request for a `data-query-ir/v2` joined candidate (`V08`).
#[derive(Debug, Clone)]
pub struct JoinDisclosureEvalRequest<'a> {
    /// Subject authorization coordinates checked fresh against `authorizer`.
    pub auth_request: &'a ReleaseAuthRequest,
    /// Independent `U01` publisher authorizer.
    pub authorizer: &'a ReleaseAuthorizer,
    /// Verified `(wesley-data-catalog/v2, ken.evidence-catalog/v1)` catalog pair.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// Joined v2 query plan, optional `V06` receipt, and extra surfaces.
    pub candidate: &'a JoinCandidateSpec,
    /// Additional prior releases, auxiliary associations, and trusted association labels.
    pub context: &'a DisclosureContext,
    /// Optional resolved `U05` overlapping-audience history snapshot.
    pub history_snapshot: Option<&'a ProtectedHistorySnapshot>,
    /// Optional protected witness store for `RestrictedAggregate` composition.
    pub witness_store: Option<&'a ProtectedWitnessStore>,
    /// Verified query admission and coverage binding.
    pub coverage: ReleaseCoverageBinding,
    /// Private joined cells for `ReleaseMode::RestrictedAggregate` unit & residual checks.
    pub joined_cells: &'a [JoinedCellResolutionSpec],
    /// Value-basis provenance for restricted joined cells.
    pub restricted_value_basis: BranchValueBasis,
    /// Additional known unit disclosures modeled during restricted composition.
    pub restricted_known_units: &'a [KnownUnitDisclosure],
}

/// Immutable private decision produced by [`evaluate_join_disclosure`] (`V08`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct JoinDisclosureDecision {
    verdict: ReleaseVerdict,
    query_ir_v2_digest: String,
    join_inventory: JoinDisclosureInventory,
    authority_decision: ReleaseAuthDecision,
    earlier_files_requiring_review: Vec<EarlierAudienceFileReview>,
    deny_reasons: Vec<JoinDisclosureReason>,
    review_reasons: Vec<JoinDisclosureReason>,
    checked_cells: Vec<CheckedCellContributions>,
    projected_left_fields: BTreeSet<String>,
    projected_right_fields: BTreeSet<String>,
}

impl JoinDisclosureDecision {
    /// Final verdict (`Allow`, `Review`, or `Deny`), with `Deny` prevailing over `Review`.
    pub const fn verdict(&self) -> ReleaseVerdict {
        self.verdict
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

    /// Canonical SHA-256 hex digest of the assessed `data-query-ir/v2` plan.
    #[must_use]
    pub fn query_ir_v2_digest(&self) -> &str {
        &self.query_ir_v2_digest
    }

    /// Private join-aware disclosure inventory (retaining unprojected relationships and keys).
    #[must_use]
    pub const fn join_inventory(&self) -> &JoinDisclosureInventory {
        &self.join_inventory
    }

    /// Underlying `U01` publisher authority decision.
    #[must_use]
    pub const fn authority_decision(&self) -> &ReleaseAuthDecision {
        &self.authority_decision
    }

    /// Relevant earlier audience files flagged for review due to an ungranted join association.
    #[must_use]
    pub fn earlier_files_requiring_review(&self) -> &[EarlierAudienceFileReview] {
        &self.earlier_files_requiring_review
    }

    /// Sorted privileged denial reasons (never exposed to unprivileged callers).
    #[must_use]
    pub fn deny_reasons(&self) -> &[JoinDisclosureReason] {
        &self.deny_reasons
    }

    /// Sorted privileged review reasons (never exposed to unprivileged callers).
    #[must_use]
    pub fn review_reasons(&self) -> &[JoinDisclosureReason] {
        &self.review_reasons
    }

    /// Checked `U03` per-unit contribution maps when restricted unit resolution passed.
    #[must_use]
    pub fn checked_cells(&self) -> &[CheckedCellContributions] {
        &self.checked_cells
    }

    pub(crate) const fn projected_left_fields(&self) -> &BTreeSet<String> {
        &self.projected_left_fields
    }

    pub(crate) const fn projected_right_fields(&self) -> &BTreeSet<String> {
        &self.projected_right_fields
    }
}

/// Evaluates a `data-query-ir/v2` joined candidate against policy, relationship/linkage
/// grants, overlapping audience history, earlier-audience-file review rules, and (for
/// `RestrictedAggregate`) protected-unit and residual membership-class rules (`V08`).
///
/// # Errors
///
/// Returns [`InventoryError`] if the `QueryIrV2` plan or catalog references are malformed.
pub fn evaluate_join_disclosure(
    request: &JoinDisclosureEvalRequest<'_>,
) -> Result<JoinDisclosureDecision, InventoryError> {
    let resolved_policy = request.authorizer.registry().resolve(
        &request.auth_request.policy_id,
        request.auth_request.policy_revision,
    );
    let max_steps = resolved_policy.map(|p| p.analysis_limits().max_work_steps);

    let merged_context = build_merged_context(request.context, request.history_snapshot);
    let bundle = classify_join_internal(
        request.catalog_pair,
        resolved_policy,
        request.candidate,
        &merged_context,
        max_steps,
    )?;

    let effective_auth_req = build_effective_join_auth_request(
        request.auth_request,
        resolved_policy,
        &bundle.referenced_relations,
        bundle.inventory.disclosure_inventory(),
        request.coverage.query_access,
    );
    let authority_decision = request.authorizer.authorize(&effective_auth_req);

    let mut acc = JoinEvalAcc::default();
    absorb_authority_and_preflight(request, &authority_decision, &bundle, &mut acc);
    check_referenced_scopes(
        resolved_policy,
        &effective_auth_req,
        &authority_decision,
        &bundle.referenced_relations,
        bundle.inventory.disclosure_inventory(),
        &mut acc,
    );
    check_join_dependencies(
        request.catalog_pair,
        resolved_policy,
        request.auth_request.mode,
        bundle.inventory.disclosure_inventory(),
        &bundle.hidden_channel_index,
        &mut acc,
    );
    let relationship_ungranted = check_join_relationship_and_associations(
        resolved_policy,
        &effective_auth_req,
        &authority_decision,
        &bundle,
        &mut acc,
    );

    let earlier_files_requiring_review = if relationship_ungranted {
        collect_relevant_earlier_files(
            request.history_snapshot,
            request.witness_store,
            request.context,
            &bundle.inventory,
        )
    } else {
        Vec::new()
    };
    if !earlier_files_requiring_review.is_empty() {
        acc.review_reasons
            .insert(JoinDisclosureReason::PriorAudienceFilesRequireReview {
                relationship: bundle.inventory.join_lineage().relationship.clone(),
                earlier_files: earlier_files_requiring_review.clone(),
            });
    }

    let checked_cells = evaluate_joined_restricted_units(
        request,
        resolved_policy,
        bundle.inventory.join_lineage(),
        &mut acc,
    );

    let verdict = if !acc.deny_reasons.is_empty() {
        ReleaseVerdict::Deny
    } else if !acc.review_reasons.is_empty() {
        ReleaseVerdict::Review
    } else {
        ReleaseVerdict::Allow
    };

    let query_ir_v2_digest = bundle.inventory.query_ir_v2_digest().to_owned();
    Ok(JoinDisclosureDecision {
        verdict,
        query_ir_v2_digest,
        join_inventory: bundle.inventory,
        authority_decision,
        earlier_files_requiring_review,
        deny_reasons: acc.deny_reasons.into_iter().collect(),
        review_reasons: acc.review_reasons.into_iter().collect(),
        checked_cells,
        projected_left_fields: bundle.projected_left_fields,
        projected_right_fields: bundle.projected_right_fields,
    })
}

#[derive(Default)]
struct JoinEvalAcc {
    deny_reasons: BTreeSet<JoinDisclosureReason>,
    review_reasons: BTreeSet<JoinDisclosureReason>,
}

fn build_merged_context(
    context: &DisclosureContext,
    history_snapshot: Option<&ProtectedHistorySnapshot>,
) -> DisclosureContext {
    let mut prior_releases = context.prior_releases.clone();
    if let Some(snap) = history_snapshot {
        let existing_ids: BTreeSet<String> = prior_releases
            .iter()
            .map(|r| r.release_id.clone())
            .collect();
        for summary in snap.prior_release_summaries() {
            if !existing_ids.contains(&summary.release_id) {
                prior_releases.push(summary);
            }
        }
    }
    DisclosureContext {
        prior_releases,
        auxiliary_associations: context.auxiliary_associations.clone(),
        trusted_association_labels: context.trusted_association_labels.clone(),
    }
}

fn absorb_authority_and_preflight(
    request: &JoinDisclosureEvalRequest<'_>,
    authority_decision: &ReleaseAuthDecision,
    bundle: &ClassifiedJoinBundle,
    acc: &mut JoinEvalAcc,
) {
    if request.coverage.query_access != QueryAccessState::Established {
        acc.deny_reasons
            .insert(JoinDisclosureReason::CoverageNotEstablished {
                state: request.coverage.query_access,
            });
    }
    for r in authority_decision.deny_reasons() {
        acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::AuthorityReason(r.clone()),
        ));
    }
    for r in authority_decision.review_reasons() {
        acc.review_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::AuthorityReason(r.clone()),
        ));
    }
    if request.catalog_pair.base_digest() != request.auth_request.catalog_pair.base_catalog_digest()
        || request.catalog_pair.companion_digest()
            != request.auth_request.catalog_pair.sidecar_digest()
    {
        acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::CatalogPairMismatch,
        ));
    }
    if let Some(detail) = &bundle.receipt_mismatch {
        acc.deny_reasons
            .insert(JoinDisclosureReason::JoinReceiptMismatch {
                detail: detail.clone(),
            });
    }
    if bundle.work_budget_exhausted
        && let Some(max_work_steps) = bundle.work_steps_limit
    {
        acc.review_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::AnalysisBudgetExhausted {
                work_steps: bundle.work_steps_used,
                max_work_steps,
            },
        ));
    }
}

fn collect_inventory_sources(inventory: &DisclosureInventory) -> BTreeSet<SourceFieldRef> {
    let mut sources = BTreeSet::new();
    for entry in inventory.entries().values() {
        sources.extend(entry.value_dependencies.iter().cloned());
        sources.extend(entry.hidden_dependencies.iter().cloned());
    }
    for sref in inventory.stable_references() {
        sources.extend(sref.source_fields.iter().cloned());
    }
    sources.extend(
        inventory
            .after_projection_graph()
            .hidden_context_dependencies
            .iter()
            .cloned(),
    );
    sources
}

fn build_effective_join_auth_request(
    auth_request: &ReleaseAuthRequest,
    resolved_policy: Option<&ReleasePolicy>,
    referenced_relations: &BTreeSet<String>,
    inventory: &DisclosureInventory,
    coverage_access: QueryAccessState,
) -> ReleaseAuthRequest {
    let mut effective = auth_request.clone();
    effective.query_access = match (effective.query_access, coverage_access) {
        (QueryAccessState::Denied, _) | (_, QueryAccessState::Denied) => QueryAccessState::Denied,
        (QueryAccessState::RequiresEvidence, _) | (_, QueryAccessState::RequiresEvidence) => {
            QueryAccessState::RequiresEvidence
        }
        (QueryAccessState::Established, QueryAccessState::Established) => {
            QueryAccessState::Established
        }
    };

    for entry in inventory.entries().values() {
        if entry.surface_kind == SurfaceKind::RowField {
            for transform in &entry.transformations {
                let mapped = canonical_transformation(transform, resolved_policy);
                effective.requested_transformations.insert(mapped);
            }
        }
    }

    for src in collect_inventory_sources(inventory) {
        collect_effective_field_name(
            &src,
            resolved_policy,
            auth_request,
            referenced_relations,
            &mut effective.requested_fields,
        );
    }

    for assoc in inventory.associations().values() {
        let required = assoc.required_relationship_label();
        let unclassified = is_unclassified_association(assoc);
        if !unclassified {
            effective
                .requested_relationships
                .insert(required.to_owned());
        }
        if let Some(policy) = resolved_policy {
            for grant in policy.grants() {
                if is_active_deny_grant(grant, auth_request, referenced_relations) {
                    if grant.allowed_relationships.contains(required) {
                        effective
                            .requested_relationships
                            .insert(required.to_owned());
                    }
                    if grant.allowed_relationships.contains(&assoc.association_id) {
                        effective
                            .requested_relationships
                            .insert(assoc.association_id.clone());
                    }
                }
            }
        }
    }

    effective
}

fn canonical_transformation(raw: &str, policy: Option<&ReleasePolicy>) -> String {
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

fn collect_effective_field_name(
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
    for grant in policy.grants() {
        if !is_active_deny_grant(grant, auth_request, referenced_relations) {
            continue;
        }
        if grant.allowed_fields.contains(&canonical) {
            out.insert(canonical);
            return;
        }
        if grant.allowed_fields.contains(bare) {
            out.insert(bare.clone());
            return;
        }
    }
    if spec.exportable_fields.contains(&canonical) {
        out.insert(canonical);
    } else if spec.exportable_fields.contains(bare) {
        out.insert(bare.clone());
    } else {
        out.insert(canonical);
    }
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

fn is_active_deny_grant(
    grant: &ReleaseGrant,
    req: &ReleaseAuthRequest,
    referenced_relations: &BTreeSet<String>,
) -> bool {
    is_active_deny_grant_base(grant, req)
        && (grant.scopes.contains(&req.scope) || !grant.scopes.is_disjoint(referenced_relations))
}

fn check_referenced_scopes(
    resolved_policy: Option<&ReleasePolicy>,
    effective_request: &ReleaseAuthRequest,
    authority_decision: &ReleaseAuthDecision,
    referenced_relations: &BTreeSet<String>,
    inventory: &DisclosureInventory,
    acc: &mut JoinEvalAcc,
) {
    let Some(policy) = resolved_policy else {
        return;
    };
    let spec = policy.spec();
    for rel in referenced_relations {
        if !spec.permitted_cut_scopes.contains(rel) {
            acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
                DisclosureReason::AuthorityReason(AuthReason::ScopeNotPermitted {
                    scope: rel.clone(),
                }),
            ));
        }
    }
    let discovered_sources = collect_inventory_sources(inventory);
    for grant in policy.grants() {
        if is_active_deny_grant(grant, effective_request, referenced_relations)
            && deny_grant_matches(grant, effective_request, &discovered_sources, inventory)
        {
            acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
                DisclosureReason::AuthorityReason(AuthReason::ExplicitGrantDeny {
                    grant_id: grant.grant_id.clone(),
                }),
            ));
        }
    }
    let matched_ids: BTreeSet<&str> = authority_decision
        .matched_grant_ids()
        .iter()
        .map(String::as_str)
        .collect();
    let covered = policy.grants().iter().any(|g| {
        matched_ids.contains(g.grant_id.as_str()) && referenced_relations.is_subset(&g.scopes)
    });
    if !referenced_relations.is_empty() && !covered {
        acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::AuthorityReason(AuthReason::MissingExportGrant),
        ));
    }
}

fn deny_grant_matches(
    grant: &ReleaseGrant,
    effective_request: &ReleaseAuthRequest,
    discovered_sources: &BTreeSet<SourceFieldRef>,
    inventory: &DisclosureInventory,
) -> bool {
    let has_filter = !grant.allowed_fields.is_empty()
        || !grant.allowed_relationships.is_empty()
        || !grant.allowed_output_shapes.is_empty()
        || !grant.allowed_templates.is_empty();
    if !has_filter {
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
    if discovered_sources.iter().any(|src| {
        grant.allowed_fields.contains(&src.canonical_id())
            || grant.allowed_fields.contains(&src.field_id)
    }) {
        return true;
    }
    inventory.associations().values().any(|assoc| {
        grant.allowed_relationships.contains(&assoc.association_id)
            || grant
                .allowed_relationships
                .contains(assoc.required_relationship_label())
    })
}

fn check_join_dependencies(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    mode: ReleaseMode,
    inventory: &DisclosureInventory,
    hidden_channel_index: &BTreeMap<(String, SourceFieldRef), BTreeSet<DependencyChannel>>,
    acc: &mut JoinEvalAcc,
) {
    for (loc, entry) in inventory.entries() {
        let mut emitted_forbidden = false;
        let mut emitted_protected_public = false;
        let mut emitted_unknown = false;

        for src in &entry.value_dependencies {
            check_single_dep(
                catalog_pair,
                policy,
                mode,
                loc,
                src,
                DependencyChannel::Value,
                &mut emitted_forbidden,
                &mut emitted_protected_public,
                &mut emitted_unknown,
                acc,
            );
        }
        for src in &entry.hidden_dependencies {
            let channels = hidden_channel_index
                .get(&(loc.clone(), src.clone()))
                .cloned()
                .unwrap_or_else(|| BTreeSet::from([DependencyChannel::JoinMembership]));
            for channel in channels {
                check_single_dep(
                    catalog_pair,
                    policy,
                    mode,
                    loc,
                    src,
                    channel,
                    &mut emitted_forbidden,
                    &mut emitted_protected_public,
                    &mut emitted_unknown,
                    acc,
                );
            }
        }
        check_entry_level(
            inventory.dataset_id(),
            mode,
            loc,
            entry,
            emitted_forbidden,
            emitted_protected_public,
            emitted_unknown,
            acc,
        );
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "checks one source dependency against catalog roles, policy classification, and mode"
)]
fn check_single_dep(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    mode: ReleaseMode,
    output_location: &str,
    src: &SourceFieldRef,
    channel: DependencyChannel,
    emitted_forbidden: &mut bool,
    emitted_protected_public: &mut bool,
    emitted_unknown: &mut bool,
    acc: &mut JoinEvalAcc,
) {
    let (roles, _domain, class) = classify_source_field(catalog_pair, policy, src);
    match class {
        FieldClassification::Forbidden => {
            *emitted_forbidden = true;
            acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
                DisclosureReason::PropagatedForbiddenDependency {
                    output_location: output_location.to_owned(),
                    source: src.clone(),
                    channel,
                },
            ));
        }
        FieldClassification::Unknown => {
            *emitted_unknown = true;
            acc.review_reasons.insert(JoinDisclosureReason::Disclosure(
                DisclosureReason::UnknownDependencyClassification {
                    output_location: output_location.to_owned(),
                    source: src.clone(),
                    channel,
                },
            ));
        }
        FieldClassification::Protected => {
            if mode == ReleaseMode::PublicMaterial {
                *emitted_protected_public = true;
                acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
                    DisclosureReason::ProtectedDependencyInPublicMode {
                        output_location: output_location.to_owned(),
                        source: src.clone(),
                        channel,
                    },
                ));
            }
        }
        FieldClassification::Public => {
            if mode == ReleaseMode::PublicMaterial
                && roles.iter().any(|r| *r != EvidenceRole::Public)
            {
                *emitted_protected_public = true;
                acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
                    DisclosureReason::ProtectedDependencyInPublicMode {
                        output_location: output_location.to_owned(),
                        source: src.clone(),
                        channel,
                    },
                ));
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "checks propagated entry-level roles and classifications after per-source checks"
)]
fn check_entry_level(
    dataset_id: &str,
    mode: ReleaseMode,
    output_location: &str,
    entry: &FieldProvenance,
    emitted_forbidden: bool,
    emitted_protected_public: bool,
    emitted_unknown: bool,
    acc: &mut JoinEvalAcc,
) {
    let channel = entry
        .channels
        .iter()
        .copied()
        .next()
        .unwrap_or(DependencyChannel::JoinMembership);
    let entry_source = SourceFieldRef::new(dataset_id, &entry.logical_location);

    if entry.effective_classification == FieldClassification::Forbidden && !emitted_forbidden {
        acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::PropagatedForbiddenDependency {
                output_location: output_location.to_owned(),
                source: entry_source.clone(),
                channel,
            },
        ));
    }
    if (entry.effective_classification == FieldClassification::Unknown
        || entry.propagated_roles.contains(&EvidenceRole::Unknown))
        && !emitted_unknown
    {
        acc.review_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::UnknownDependencyClassification {
                output_location: output_location.to_owned(),
                source: entry_source.clone(),
                channel,
            },
        ));
    }
    let has_non_public_known = entry
        .propagated_roles
        .iter()
        .any(|r| !matches!(r, EvidenceRole::Public | EvidenceRole::Unknown));
    if mode == ReleaseMode::PublicMaterial
        && (entry.effective_classification == FieldClassification::Protected
            || has_non_public_known)
        && !emitted_protected_public
    {
        acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
            DisclosureReason::ProtectedDependencyInPublicMode {
                output_location: output_location.to_owned(),
                source: entry_source,
                channel,
            },
        ));
    }
}

fn check_join_relationship_and_associations(
    policy: Option<&ReleasePolicy>,
    effective_request: &ReleaseAuthRequest,
    authority_decision: &ReleaseAuthDecision,
    bundle: &ClassifiedJoinBundle,
    acc: &mut JoinEvalAcc,
) -> bool {
    let lineage = bundle.inventory.join_lineage();
    let active_grant_ids: BTreeSet<&str> = authority_decision
        .matched_grant_ids()
        .iter()
        .map(String::as_str)
        .collect();

    let mut relationship_ungranted = false;

    // Explicit Deny grant check on the declared join relationship
    if let Some(pol) = policy {
        let join_assoc_id = format!("assoc.join.{}", lineage.relationship);
        for grant in pol.grants() {
            if is_active_deny_grant(grant, effective_request, &bundle.referenced_relations)
                && (grant.allowed_relationships.contains(&lineage.relationship)
                    || grant.allowed_relationships.contains(&join_assoc_id))
            {
                relationship_ungranted = true;
                acc.deny_reasons
                    .insert(JoinDisclosureReason::ForbiddenRelationshipGrant {
                        relationship: lineage.relationship.clone(),
                        grant_id: grant.grant_id.clone(),
                    });
            }
        }
    }

    // Positive relationship grant check on the declared join relationship
    let rel_authorized = policy.is_some_and(|p| {
        p.spec()
            .exportable_relationships
            .contains(&lineage.relationship)
            && p.grants().iter().any(|g| {
                active_grant_ids.contains(g.grant_id.as_str())
                    && g.allowed_relationships.contains(&lineage.relationship)
            })
    });
    if !rel_authorized {
        relationship_ungranted = true;
        acc.deny_reasons
            .insert(JoinDisclosureReason::MissingRelationshipGrant {
                relationship: lineage.relationship.clone(),
                left_relation: lineage.left_relation.clone(),
                right_relation: lineage.right_relation.clone(),
                join_kind: lineage.join_kind,
                direction: lineage.direction,
            });
    }

    for assoc in bundle
        .inventory
        .disclosure_inventory()
        .associations()
        .values()
    {
        if is_unclassified_association(assoc) {
            acc.review_reasons.insert(JoinDisclosureReason::Disclosure(
                DisclosureReason::UnclassifiedAssociation {
                    association_id: assoc.association_id.clone(),
                    kind: assoc.kind,
                },
            ));
            continue;
        }
        let required = assoc.required_relationship_label();
        let authorized = policy.is_some_and(|p| {
            p.spec().exportable_relationships.contains(required)
                && p.grants().iter().any(|g| {
                    active_grant_ids.contains(g.grant_id.as_str())
                        && g.allowed_relationships.contains(required)
                })
        });
        if !authorized {
            relationship_ungranted = true;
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
                    acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
                        DisclosureReason::MissingLinkageGrant {
                            association_id: assoc.association_id.clone(),
                            kind: assoc.kind,
                            shared_key,
                            linked_datasets: assoc.linked_datasets.iter().cloned().collect(),
                        },
                    ));
                }
                _ => {
                    acc.deny_reasons.insert(JoinDisclosureReason::Disclosure(
                        DisclosureReason::UnauthorizedAssociation {
                            association_id: assoc.association_id.clone(),
                            kind: assoc.kind,
                            required_relationship: required.to_owned(),
                        },
                    ));
                }
            }
        }
    }

    relationship_ungranted
}

fn is_unclassified_association(assoc: &AssociationRecord) -> bool {
    assoc.unclassified
        || assoc.roles.contains(&EvidenceRole::Unknown)
        || assoc.effective_classification == FieldClassification::Unknown
}

fn collect_relevant_earlier_files(
    history_snapshot: Option<&ProtectedHistorySnapshot>,
    witness_store: Option<&ProtectedWitnessStore>,
    context: &DisclosureContext,
    join_inv: &JoinDisclosureInventory,
) -> Vec<EarlierAudienceFileReview> {
    let lineage = join_inv.join_lineage();
    let target_relations: BTreeSet<&str> = BTreeSet::from([
        lineage.left_relation.as_str(),
        lineage.right_relation.as_str(),
    ]);
    let mut target_domains: BTreeSet<String> = BTreeSet::new();
    let mut target_fields: BTreeSet<SourceFieldRef> = BTreeSet::new();
    target_fields.extend(lineage.left_key_fields.iter().cloned());
    target_fields.extend(lineage.right_key_fields.iter().cloned());
    for assoc in join_inv.disclosure_inventory().associations().values() {
        target_domains.extend(assoc.identity_domains.iter().cloned());
        target_fields.extend(assoc.source_fields.iter().cloned());
    }
    for entry in join_inv.disclosure_inventory().entries().values() {
        target_domains.extend(entry.identity_domains.iter().cloned());
        target_fields.extend(entry.all_dependencies());
    }

    let mut flagged = BTreeSet::new();
    let mut seen_release_ids = BTreeSet::new();

    if let Some(snap) = history_snapshot {
        for exp in snap.exposures() {
            seen_release_ids.insert(exp.exposure_id.clone());
            if let Some(summary) = &exp.release_summary {
                seen_release_ids.insert(summary.release_id.clone());
            }
            if let Some(review) = match_exposure_overlap(
                exp,
                witness_store,
                &target_relations,
                &target_domains,
                &target_fields,
                &lineage.relationship,
            ) {
                flagged.insert(review);
            }
        }
    }

    for summary in &context.prior_releases {
        if seen_release_ids.contains(&summary.release_id) {
            continue;
        }
        if let Some(review) = match_summary_overlap(
            &summary.release_id,
            "context",
            "context",
            &summary.dataset_id,
            summary,
            &target_relations,
            &target_domains,
            &target_fields,
            &lineage.relationship,
        ) {
            flagged.insert(review);
        }
    }

    flagged.into_iter().collect()
}

fn match_exposure_overlap(
    exp: &PriorExposureRecord,
    witness_store: Option<&ProtectedWitnessStore>,
    target_relations: &BTreeSet<&str>,
    target_domains: &BTreeSet<String>,
    target_fields: &BTreeSet<SourceFieldRef>,
    ungranted_relationship: &str,
) -> Option<EarlierAudienceFileReview> {
    if let Some(summary) = exp.release_summary.as_ref() {
        return match_summary_overlap(
            &exp.exposure_id,
            &exp.domain_id,
            &exp.audience_id,
            &exp.artifact_name,
            summary,
            target_relations,
            target_domains,
            target_fields,
            ungranted_relationship,
        );
    }

    // Without a `PriorReleaseSummary` (e.g. legacy or external exposures), non-overlap with the
    // ungranted join cannot be proven; extract any matching domains from `witness_store` and
    // conservatively flag the earlier file for review.
    let overlapping_domains = witness_store
        .and_then(|store| store.get(&exp.exposure_id))
        .map(|witness| collect_witness_overlapping_domains(witness.modeling(), target_domains))
        .unwrap_or_default();

    Some(EarlierAudienceFileReview {
        exposure_id: exp.exposure_id.clone(),
        domain_id: exp.domain_id.clone(),
        audience_id: exp.audience_id.clone(),
        artifact_name: exp.artifact_name.clone(),
        overlapping_relations: BTreeSet::new(),
        overlapping_domains,
        overlapping_fields: BTreeSet::new(),
        ungranted_relationship: ungranted_relationship.to_owned(),
    })
}

fn collect_witness_overlapping_domains(
    modeling: &PriorExposureModeling,
    target_domains: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut domains = BTreeSet::new();
    match modeling {
        PriorExposureModeling::RestrictedCells { cells, known_units } => {
            for cell in cells {
                let d = cell.unit_spec().domain();
                if target_domains.contains(d) {
                    domains.insert(d.to_owned());
                }
            }
            for ku in known_units {
                let d = ku.unit.domain();
                if target_domains.contains(d) {
                    domains.insert(d.to_owned());
                }
            }
        }
        PriorExposureModeling::DisclosedKnownUnits {
            known_units,
            auxiliary_cells,
        } => {
            for ku in known_units {
                let d = ku.unit.domain();
                if target_domains.contains(d) {
                    domains.insert(d.to_owned());
                }
            }
            for cell in auxiliary_cells {
                let d = cell.unit_spec().domain();
                if target_domains.contains(d) {
                    domains.insert(d.to_owned());
                }
            }
        }
        PriorExposureModeling::UnrelatedToMeasure { unit_spec, .. } => {
            let d = unit_spec.domain();
            if target_domains.contains(d) {
                domains.insert(d.to_owned());
            }
        }
    }
    domains
}

#[expect(
    clippy::too_many_arguments,
    reason = "checks one earlier release summary against joined relations, domains, and fields"
)]
fn match_summary_overlap(
    exposure_id: &str,
    domain_id: &str,
    audience_id: &str,
    artifact_name: &str,
    summary: &PriorReleaseSummary,
    target_relations: &BTreeSet<&str>,
    target_domains: &BTreeSet<String>,
    target_fields: &BTreeSet<SourceFieldRef>,
    ungranted_relationship: &str,
) -> Option<EarlierAudienceFileReview> {
    let mut overlapping_relations = BTreeSet::new();
    let mut overlapping_fields = BTreeSet::new();
    for field in &summary.exposed_fields {
        if target_relations.contains(field.relation.as_str()) {
            overlapping_relations.insert(field.relation.clone());
        }
        if target_fields.contains(field) {
            overlapping_fields.insert(field.clone());
        }
    }
    let mut overlapping_domains: BTreeSet<String> = summary
        .exposed_domains
        .intersection(target_domains)
        .cloned()
        .collect();
    for sref in &summary.stable_references {
        if target_domains.contains(&sref.domain) {
            overlapping_domains.insert(sref.domain.clone());
        }
        for src in &sref.source_fields {
            if target_relations.contains(src.relation.as_str()) {
                overlapping_relations.insert(src.relation.clone());
            }
            if target_fields.contains(src) {
                overlapping_fields.insert(src.clone());
            }
        }
    }

    if overlapping_relations.is_empty()
        && overlapping_domains.is_empty()
        && overlapping_fields.is_empty()
    {
        return None;
    }

    Some(EarlierAudienceFileReview {
        exposure_id: exposure_id.to_owned(),
        domain_id: domain_id.to_owned(),
        audience_id: audience_id.to_owned(),
        artifact_name: artifact_name.to_owned(),
        overlapping_relations,
        overlapping_domains,
        overlapping_fields,
        ungranted_relationship: ungranted_relationship.to_owned(),
    })
}

fn evaluate_joined_restricted_units(
    request: &JoinDisclosureEvalRequest<'_>,
    resolved_policy: Option<&ReleasePolicy>,
    join_lineage: &JoinMatchLineageSummary,
    acc: &mut JoinEvalAcc,
) -> Vec<CheckedCellContributions> {
    if request.auth_request.mode != ReleaseMode::RestrictedAggregate {
        return Vec::new();
    }
    let Some(policy) = resolved_policy else {
        return Vec::new();
    };
    if request.joined_cells.is_empty() {
        acc.review_reasons
            .insert(JoinDisclosureReason::JoinUnitResolutionBlocked {
                cell_id: "<missing>".to_owned(),
                verdict: ReleaseVerdict::Review,
                reasons: vec![UnitResolutionReason::UnresolvedUnitMapping {
                    detail: "restricted joined release supplied zero cell unit-resolution specs"
                        .to_owned(),
                }],
            });
        return Vec::new();
    }

    let mut checked_cells = Vec::with_capacity(request.joined_cells.len());
    let mut all_cells_checked = true;
    for cell_spec in request.joined_cells {
        if !resolve_single_joined_cell(
            policy,
            request.catalog_pair,
            join_lineage,
            cell_spec,
            &mut checked_cells,
            acc,
        ) {
            all_cells_checked = false;
        }
    }

    if !all_cells_checked || checked_cells.is_empty() {
        return checked_cells;
    }

    run_restricted_join_composition(request, policy, &checked_cells, acc);
    checked_cells
}

fn resolve_single_joined_cell(
    policy: &ReleasePolicy,
    catalog_pair: &CheckedCatalogPair,
    join_lineage: &JoinMatchLineageSummary,
    cell_spec: &JoinedCellResolutionSpec,
    checked_cells: &mut Vec<CheckedCellContributions>,
    acc: &mut JoinEvalAcc,
) -> bool {
    if cell_spec.left_relation != join_lineage.left_relation
        || cell_spec.right_relation != join_lineage.right_relation
    {
        acc.review_reasons
            .insert(JoinDisclosureReason::JoinUnitResolutionBlocked {
                cell_id: cell_spec.cell_id.clone(),
                verdict: ReleaseVerdict::Review,
                reasons: vec![UnitResolutionReason::UnresolvedUnitMapping {
                    detail: format!(
                        "joined cell relations ({:?}, {:?}) disagreed with QueryIrV2 join operands ({:?}, {:?})",
                        cell_spec.left_relation,
                        cell_spec.right_relation,
                        join_lineage.left_relation,
                        join_lineage.right_relation
                    ),
                }],
            });
        return false;
    }
    match resolve_joined_cell_units(policy, catalog_pair, cell_spec) {
        Ok(UnitResolutionOutcome::Checked(checked)) => {
            checked_cells.push(*checked);
            true
        }
        Ok(UnitResolutionOutcome::Blocked {
            verdict, reasons, ..
        }) => {
            let reason = JoinDisclosureReason::JoinUnitResolutionBlocked {
                cell_id: cell_spec.cell_id.clone(),
                verdict,
                reasons,
            };
            if verdict == ReleaseVerdict::Deny {
                acc.deny_reasons.insert(reason);
            } else {
                acc.review_reasons.insert(reason);
            }
            false
        }
        Err(err) => {
            acc.review_reasons
                .insert(JoinDisclosureReason::JoinUnitResolutionBlocked {
                    cell_id: cell_spec.cell_id.clone(),
                    verdict: ReleaseVerdict::Review,
                    reasons: vec![UnitResolutionReason::UnresolvedUnitMapping {
                        detail: err.to_string(),
                    }],
                });
            false
        }
    }
}

fn run_restricted_join_composition(
    request: &JoinDisclosureEvalRequest<'_>,
    policy: &ReleasePolicy,
    checked_cells: &[CheckedCellContributions],
    acc: &mut JoinEvalAcc,
) {
    let Some(first) = checked_cells.first() else {
        return;
    };
    let components: Vec<CandidateCellComponent> = checked_cells
        .iter()
        .enumerate()
        .map(|(idx, cell)| {
            CandidateCellComponent::from_checked(
                format!("join_cell_{idx}"),
                CandidateCellRole::Baseline,
                request.restricted_value_basis.clone(),
                cell.clone(),
            )
        })
        .collect();
    let comp_input = RestrictedCompositionInput {
        cut_digest: first.cut_digest().to_owned(),
        measure_name: first.measure_name().to_owned(),
        time_basis: first.time_basis().to_owned(),
        unit_spec: first.unit_spec().clone(),
        candidate_cells: components,
        additional_known_units: request.restricted_known_units.to_vec(),
    };
    let empty_witnesses = ProtectedWitnessStore::default();
    let witnesses = request.witness_store.unwrap_or(&empty_witnesses);

    match evaluate_restricted_composition(
        policy,
        request.authorizer,
        request.history_snapshot,
        witnesses,
        &comp_input,
    ) {
        Ok(comp_out) => {
            if !comp_out.deny_reasons.is_empty() || !comp_out.review_reasons.is_empty() {
                let verdict = if comp_out.deny_reasons.is_empty() {
                    ReleaseVerdict::Review
                } else {
                    ReleaseVerdict::Deny
                };
                let reason = JoinDisclosureReason::RestrictedCompositionBlocked {
                    verdict,
                    deny_reasons: comp_out.deny_reasons.into_iter().collect(),
                    review_reasons: comp_out.review_reasons.into_iter().collect(),
                };
                if verdict == ReleaseVerdict::Deny {
                    acc.deny_reasons.insert(reason);
                } else {
                    acc.review_reasons.insert(reason);
                }
            }
        }
        Err(err) => {
            acc.review_reasons
                .insert(JoinDisclosureReason::RestrictedCompositionBlocked {
                    verdict: ReleaseVerdict::Review,
                    deny_reasons: Vec::new(),
                    review_reasons: vec![DecisionReason::ResidualPolicyMismatch {
                        detail: err.to_string(),
                    }],
                });
        }
    }
}
