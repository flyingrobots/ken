//! Private helper module for U02 implicit association and cross-release linkage detection
//! (`RFC 12` §3–§4, `DC03`).

use std::collections::{BTreeMap, BTreeSet};

use ken_catalog::{CheckedCatalogPair, EvidenceRole};

use super::classifier::{AuxiliaryAssociation, DisclosureContext, PriorReleaseSummary, WorkBudget};
use super::inventory::{
    AssociationKind, AssociationRecord, DependencyChannel, DependencyEdge, FieldProvenance,
    SourceFieldRef, StableReference, StableReferenceKind, SurfaceKind,
};
use super::policy::{FieldClassification, ReleasePolicy};

pub(crate) struct LinkagePass<'a> {
    pub(crate) context: &'a DisclosureContext,
    pub(crate) associations: &'a mut BTreeMap<String, AssociationRecord>,
    pub(crate) budget: &'a mut WorkBudget,
}

impl LinkagePass<'_> {
    pub(crate) fn detect_cross_release(
        &mut self,
        dataset_id: &str,
        catalog_pair: &CheckedCatalogPair,
        graph_edges: &BTreeSet<DependencyEdge>,
        entries: &BTreeMap<String, FieldProvenance>,
        stable_refs: &BTreeSet<StableReference>,
    ) {
        let candidate_summary = summarize_candidate(
            dataset_id,
            Some(catalog_pair),
            Some(graph_edges),
            entries,
            stable_refs,
        );
        for prior in &self.context.prior_releases {
            if !self.budget.tick() {
                return;
            }
            self.detect_pair(&candidate_summary, prior);
        }
        self.detect_single_dataset_auxiliary(&candidate_summary);
    }

    pub(crate) fn detect_batch(&mut self, summaries: &[PriorReleaseSummary]) {
        for (idx, left) in summaries.iter().enumerate() {
            for right in summaries.iter().skip(idx + 1) {
                if !self.budget.tick() {
                    return;
                }
                self.detect_pair(left, right);
            }
            for prior in &self.context.prior_releases {
                if !self.budget.tick() {
                    return;
                }
                self.detect_pair(left, prior);
            }
            self.detect_single_dataset_auxiliary(left);
        }
    }

    fn detect_pair(&mut self, left: &PriorReleaseSummary, right: &PriorReleaseSummary) {
        let (ds_a, ds_b) = ordered_pair(&left.dataset_id, &right.dataset_id);
        let mut linked = false;

        linked |= self.detect_shared_token_domains(left, right, ds_a, ds_b);
        linked |= self.detect_shared_commitments(left, right, ds_a, ds_b);
        linked |= self.detect_auxiliary_pair(left, right, ds_a, ds_b);

        if linked {
            self.detect_cross_release_quasi(left, right, ds_a, ds_b);
        }
    }

    fn detect_shared_token_domains(
        &mut self,
        left: &PriorReleaseSummary,
        right: &PriorReleaseSummary,
        ds_a: &str,
        ds_b: &str,
    ) -> bool {
        let shared = shared_token_domains(left, right);
        let mut found = false;

        for domain in shared {
            if !self.budget.tick() {
                return found;
            }
            found = true;
            let assoc_id = format!("assoc.shared_token.{domain}.{ds_a}<->{ds_b}");
            let mut source_fields = BTreeSet::new();
            source_fields.extend(fields_for_domain(left, domain));
            source_fields.extend(fields_for_domain(right, domain));
            let policy_label = self
                .context
                .trusted_association_labels
                .get(&assoc_id)
                .cloned();

            merge_association_record(
                self.associations,
                AssociationRecord {
                    association_id: assoc_id,
                    policy_relationship_label: policy_label,
                    kind: AssociationKind::SharedTokenLinkage,
                    channels: BTreeSet::from([DependencyChannel::StableReference]),
                    source_fields,
                    linked_datasets: BTreeSet::from([ds_a.to_owned(), ds_b.to_owned()]),
                    identity_domains: BTreeSet::from([domain.to_owned()]),
                    roles: BTreeSet::from([EvidenceRole::Pseudonymous, EvidenceRole::Sensitive]),
                    effective_classification: FieldClassification::Protected,
                    unclassified: false,
                },
            );
        }
        found
    }

    fn detect_shared_commitments(
        &mut self,
        left: &PriorReleaseSummary,
        right: &PriorReleaseSummary,
        ds_a: &str,
        ds_b: &str,
    ) -> bool {
        let mut found = false;
        for lref in &left.stable_references {
            if lref.kind == StableReferenceKind::Pseudonym {
                continue;
            }
            for rref in &right.stable_references {
                if !self.budget.tick() {
                    return found;
                }
                if rref.kind == StableReferenceKind::Pseudonym {
                    continue;
                }
                let domain_match = lref.domain == rref.domain;
                let fingerprint_match = lref.value_fingerprint.is_some()
                    && lref.value_fingerprint == rref.value_fingerprint;
                if !domain_match && !fingerprint_match {
                    continue;
                }
                found = true;
                let (kind_a, kind_b) = ordered_pair(lref.kind.as_str(), rref.kind.as_str());
                let kind_key = if kind_a == kind_b {
                    kind_a.to_owned()
                } else {
                    format!("{kind_a}<->{kind_b}")
                };
                let (dom_a, dom_b) = ordered_pair(&lref.domain, &rref.domain);
                let domain_key = if dom_a == dom_b {
                    dom_a.to_owned()
                } else {
                    format!("{dom_a}<->{dom_b}")
                };
                let assoc_id = if let Some(fp) = lref
                    .value_fingerprint
                    .as_deref()
                    .filter(|_| fingerprint_match)
                {
                    format!("assoc.shared_commitment.{kind_key}.{domain_key}.{fp}.{ds_a}<->{ds_b}")
                } else {
                    format!("assoc.shared_commitment.{kind_key}.{domain_key}.{ds_a}<->{ds_b}")
                };
                let mut source_fields = lref.source_fields.clone();
                source_fields.extend(rref.source_fields.iter().cloned());
                let identity_domains = BTreeSet::from([lref.domain.clone(), rref.domain.clone()]);
                let policy_label = self
                    .context
                    .trusted_association_labels
                    .get(&assoc_id)
                    .cloned();

                merge_association_record(
                    self.associations,
                    AssociationRecord {
                        association_id: assoc_id,
                        policy_relationship_label: policy_label,
                        kind: AssociationKind::SharedCommitmentLinkage,
                        channels: BTreeSet::from([DependencyChannel::StableReference]),
                        source_fields,
                        linked_datasets: BTreeSet::from([ds_a.to_owned(), ds_b.to_owned()]),
                        identity_domains,
                        roles: BTreeSet::from([
                            EvidenceRole::Pseudonymous,
                            EvidenceRole::Sensitive,
                        ]),
                        effective_classification: FieldClassification::Protected,
                        unclassified: false,
                    },
                );
            }
        }
        found
    }

    fn detect_auxiliary_pair(
        &mut self,
        left: &PriorReleaseSummary,
        right: &PriorReleaseSummary,
        ds_a: &str,
        ds_b: &str,
    ) -> bool {
        let mut found = false;
        for aux in &self.context.auxiliary_associations {
            if !self.budget.tick() {
                return found;
            }
            let forward = summary_matches_side(left, &aux.left_domains, &aux.left_fields)
                && summary_matches_side(right, &aux.right_domains, &aux.right_fields);
            let reverse = summary_matches_side(left, &aux.right_domains, &aux.right_fields)
                && summary_matches_side(right, &aux.left_domains, &aux.left_fields);
            if !forward && !reverse {
                continue;
            }
            found = true;
            self.insert_auxiliary(aux, ds_a, ds_b);
        }
        found
    }

    fn detect_single_dataset_auxiliary(&mut self, summary: &PriorReleaseSummary) {
        for aux in &self.context.auxiliary_associations {
            if !self.budget.tick() {
                return;
            }
            if summary_matches_side(summary, &aux.left_domains, &aux.left_fields)
                && summary_matches_side(summary, &aux.right_domains, &aux.right_fields)
            {
                self.insert_auxiliary(aux, &summary.dataset_id, &summary.dataset_id);
            }
        }
    }

    fn insert_auxiliary(&mut self, aux: &AuxiliaryAssociation, ds_a: &str, ds_b: &str) {
        let assoc_id = format!("assoc.auxiliary.{}.{ds_a}<->{ds_b}", aux.association_id);
        let policy_label = aux.policy_relationship_label.clone().or_else(|| {
            self.context
                .trusted_association_labels
                .get(&assoc_id)
                .cloned()
        });
        let mut domains = aux.left_domains.clone();
        domains.extend(aux.right_domains.iter().cloned());
        let mut fields = aux.left_fields.clone();
        fields.extend(aux.right_fields.iter().cloned());
        let roles = if aux.roles.is_empty() {
            BTreeSet::from([EvidenceRole::Unknown])
        } else {
            aux.roles.clone()
        };
        let unclassified = roles.contains(&EvidenceRole::Unknown);
        let effective_classification = if unclassified {
            FieldClassification::Unknown
        } else {
            FieldClassification::Protected
        };

        merge_association_record(
            self.associations,
            AssociationRecord {
                association_id: assoc_id,
                policy_relationship_label: policy_label,
                kind: AssociationKind::AuxiliaryLinkage,
                channels: BTreeSet::from([DependencyChannel::AuxiliaryLinkage]),
                source_fields: fields,
                linked_datasets: BTreeSet::from([ds_a.to_owned(), ds_b.to_owned()]),
                identity_domains: domains,
                roles,
                effective_classification,
                unclassified,
            },
        );
    }

    fn detect_cross_release_quasi(
        &mut self,
        left: &PriorReleaseSummary,
        right: &PriorReleaseSummary,
        ds_a: &str,
        ds_b: &str,
    ) {
        if left.exposed_quasi_fields.is_empty() || right.exposed_quasi_fields.is_empty() {
            return;
        }
        let combined: BTreeSet<SourceFieldRef> = left
            .exposed_quasi_fields
            .union(&right.exposed_quasi_fields)
            .cloned()
            .collect();
        if combined.len() < 2 {
            return;
        }
        let joined = combined
            .iter()
            .map(SourceFieldRef::canonical_id)
            .collect::<Vec<_>>()
            .join("+");
        let assoc_id = format!("assoc.quasi.{joined}");
        let policy_label = self
            .context
            .trusted_association_labels
            .get(&assoc_id)
            .cloned();

        let channels =
            BTreeSet::from([DependencyChannel::Value, DependencyChannel::StableReference]);
        merge_association_record(
            self.associations,
            AssociationRecord {
                association_id: assoc_id,
                policy_relationship_label: policy_label,
                kind: AssociationKind::QuasiIdentifierCombination,
                channels,
                source_fields: combined,
                linked_datasets: BTreeSet::from([ds_a.to_owned(), ds_b.to_owned()]),
                identity_domains: BTreeSet::new(),
                roles: BTreeSet::from([EvidenceRole::Quasi]),
                effective_classification: FieldClassification::Protected,
                unclassified: false,
            },
        );
    }
}

pub(crate) fn summarize_candidate(
    dataset_id: &str,
    catalog_pair: Option<&CheckedCatalogPair>,
    graph_edges: Option<&BTreeSet<DependencyEdge>>,
    entries: &BTreeMap<String, FieldProvenance>,
    stable_refs: &BTreeSet<StableReference>,
) -> PriorReleaseSummary {
    let mut exposed_fields = BTreeSet::new();
    let mut exposed_quasi_fields = BTreeSet::new();
    let mut exposed_domains = BTreeSet::new();
    let edge_quasi_index: BTreeMap<&str, bool> = graph_edges
        .map(|edges| {
            let mut idx: BTreeMap<&str, bool> = BTreeMap::new();
            for edge in edges {
                let is_quasi = edge.roles.contains(&EvidenceRole::Quasi);
                idx.entry(edge.from.as_str())
                    .and_modify(|prev| *prev |= is_quasi)
                    .or_insert(is_quasi);
            }
            idx
        })
        .unwrap_or_default();

    for (loc, entry) in entries {
        let deps = entry.all_dependencies();
        if entry.propagated_roles.contains(&EvidenceRole::Quasi) {
            for dep in &deps {
                let is_quasi = if let Some(pair) = catalog_pair {
                    pair.field_evidence(&dep.relation, &dep.field_id)
                        .is_some_and(|ev| ev.roles.contains(&EvidenceRole::Quasi))
                } else {
                    let canon = dep.canonical_id();
                    edge_quasi_index
                        .get(canon.as_str())
                        .copied()
                        .unwrap_or(true)
                };
                if is_quasi {
                    exposed_quasi_fields.insert(dep.clone());
                }
            }
        }
        exposed_fields.extend(deps);
        let has_commitment_ref = entry
            .stable_references
            .iter()
            .any(|r| r.kind != StableReferenceKind::Pseudonym);
        if entry.surface_kind != SurfaceKind::LineageCommitment && !has_commitment_ref {
            exposed_domains.extend(entry.identity_domains.iter().cloned());
        } else if let Some(edges) = graph_edges {
            for edge in edges {
                if edge.to == *loc && edge.channel != DependencyChannel::StableReference {
                    exposed_domains.extend(edge.identity_domains.iter().cloned());
                }
            }
        }
    }
    for reference in stable_refs {
        if reference.kind == StableReferenceKind::Pseudonym {
            exposed_domains.insert(reference.domain.clone());
        }
        exposed_fields.extend(reference.source_fields.iter().cloned());
    }

    PriorReleaseSummary {
        release_id: format!("candidate:{dataset_id}"),
        dataset_id: dataset_id.to_owned(),
        exposed_fields,
        exposed_quasi_fields,
        exposed_domains,
        stable_references: stable_refs.clone(),
    }
}

pub(crate) fn detect_intra_quasi_and_parent_refs(
    dataset_id: &str,
    catalog_pair: &CheckedCatalogPair,
    entries: &BTreeMap<String, FieldProvenance>,
    all_parent_refs: &[StableReference],
    context: &DisclosureContext,
    associations: &mut BTreeMap<String, AssociationRecord>,
) {
    let mut quasi_fields = BTreeSet::new();
    for entry in entries.values() {
        for dep in entry.all_dependencies() {
            if let Some(ev) = catalog_pair.field_evidence(&dep.relation, &dep.field_id)
                && ev.roles.contains(&EvidenceRole::Quasi)
            {
                quasi_fields.insert(dep);
            }
        }
    }
    if quasi_fields.len() >= 2 {
        let joined = quasi_fields
            .iter()
            .map(SourceFieldRef::canonical_id)
            .collect::<Vec<_>>()
            .join("+");
        let assoc_id = format!("assoc.quasi.{joined}");
        let policy_label = context.trusted_association_labels.get(&assoc_id).cloned();
        merge_association_record(
            associations,
            AssociationRecord {
                association_id: assoc_id,
                policy_relationship_label: policy_label,
                kind: AssociationKind::QuasiIdentifierCombination,
                channels: BTreeSet::from([DependencyChannel::Value]),
                source_fields: quasi_fields,
                linked_datasets: BTreeSet::from([dataset_id.to_owned()]),
                identity_domains: BTreeSet::new(),
                roles: BTreeSet::from([EvidenceRole::Quasi]),
                effective_classification: FieldClassification::Protected,
                unclassified: false,
            },
        );
    }

    let mut parent_counts: BTreeMap<(String, String), (usize, BTreeSet<SourceFieldRef>)> =
        BTreeMap::new();
    for pref in all_parent_refs {
        if pref.kind != StableReferenceKind::ParentReference {
            continue;
        }
        let key = (
            pref.domain.clone(),
            pref.value_fingerprint
                .clone()
                .unwrap_or_else(|| pref.label.clone()),
        );
        let entry = parent_counts
            .entry(key)
            .or_insert_with(|| (0, BTreeSet::new()));
        entry.0 = entry.0.saturating_add(1);
        entry.1.extend(pref.source_fields.iter().cloned());
    }
    for ((domain, fp), (count, fields)) in parent_counts {
        if count >= 2 {
            let assoc_id = format!("assoc.parent_ref.{domain}.{fp}");
            let policy_label = context.trusted_association_labels.get(&assoc_id).cloned();
            merge_association_record(
                associations,
                AssociationRecord {
                    association_id: assoc_id,
                    policy_relationship_label: policy_label,
                    kind: AssociationKind::RepeatedParentReference,
                    channels: BTreeSet::from([
                        DependencyChannel::Lineage,
                        DependencyChannel::StableReference,
                    ]),
                    source_fields: fields,
                    linked_datasets: BTreeSet::from([dataset_id.to_owned()]),
                    identity_domains: BTreeSet::from([domain]),
                    roles: BTreeSet::from([EvidenceRole::Pseudonymous]),
                    effective_classification: FieldClassification::Protected,
                    unclassified: false,
                },
            );
        }
    }
}

pub(crate) fn classify_source_field(
    catalog_pair: &CheckedCatalogPair,
    policy: Option<&ReleasePolicy>,
    src: &SourceFieldRef,
) -> (BTreeSet<EvidenceRole>, Option<String>, FieldClassification) {
    let Some(ev) = catalog_pair.field_evidence(&src.relation, &src.field_id) else {
        return (
            BTreeSet::from([EvidenceRole::Unknown]),
            None,
            FieldClassification::Unknown,
        );
    };
    let roles: BTreeSet<EvidenceRole> = ev.roles.iter().copied().collect();
    let domain = ev.domain.clone();

    let policy_class = policy.and_then(|p| {
        let map = p.field_classifications();
        map.get(&src.canonical_id())
            .or_else(|| map.get(&src.field_id))
            .copied()
    });

    let effective = if matches!(policy_class, Some(FieldClassification::Forbidden)) {
        FieldClassification::Forbidden
    } else if roles.contains(&EvidenceRole::Unknown)
        || matches!(policy_class, Some(FieldClassification::Unknown))
        || (policy.is_some() && policy_class.is_none())
    {
        FieldClassification::Unknown
    } else if matches!(policy_class, Some(FieldClassification::Protected))
        || roles.iter().any(|r| *r != EvidenceRole::Public)
    {
        FieldClassification::Protected
    } else {
        FieldClassification::Public
    };

    (roles, domain, effective)
}

pub(crate) fn merge_association_record(
    map: &mut BTreeMap<String, AssociationRecord>,
    record: AssociationRecord,
) {
    map.entry(record.association_id.clone())
        .and_modify(|existing| {
            match (
                &existing.policy_relationship_label,
                &record.policy_relationship_label,
            ) {
                (None, Some(label)) => {
                    existing.policy_relationship_label = Some(label.clone());
                }
                (Some(left), Some(right)) if left != right => {
                    if right < left {
                        existing.policy_relationship_label = Some(right.clone());
                    }
                    existing.unclassified = true;
                }
                _ => {}
            }
            if record.kind == AssociationKind::Unclassified
                || (existing.kind != AssociationKind::Unclassified && record.kind < existing.kind)
            {
                existing.kind = record.kind;
            }
            existing.channels.extend(record.channels.iter().copied());
            existing
                .source_fields
                .extend(record.source_fields.iter().cloned());
            existing
                .linked_datasets
                .extend(record.linked_datasets.iter().cloned());
            existing
                .identity_domains
                .extend(record.identity_domains.iter().cloned());
            existing.roles.extend(record.roles.iter().copied());
            existing.effective_classification = merge_classification(
                existing.effective_classification,
                record.effective_classification,
            );
            existing.unclassified |= record.unclassified;
        })
        .or_insert(record);
}

pub(crate) const fn merge_classification(
    left: FieldClassification,
    right: FieldClassification,
) -> FieldClassification {
    match (left, right) {
        (FieldClassification::Forbidden, _) | (_, FieldClassification::Forbidden) => {
            FieldClassification::Forbidden
        }
        (FieldClassification::Unknown, _) | (_, FieldClassification::Unknown) => {
            FieldClassification::Unknown
        }
        (FieldClassification::Protected, _) | (_, FieldClassification::Protected) => {
            FieldClassification::Protected
        }
        (FieldClassification::Public, FieldClassification::Public) => FieldClassification::Public,
    }
}

fn index_reference_domains(summary: &PriorReleaseSummary) -> (BTreeSet<&str>, BTreeSet<&str>) {
    let mut pseudonym_refs = BTreeSet::new();
    let mut commitment_refs = BTreeSet::new();
    for r in &summary.stable_references {
        if r.kind == StableReferenceKind::Pseudonym {
            pseudonym_refs.insert(r.domain.as_str());
        } else {
            commitment_refs.insert(r.domain.as_str());
        }
    }
    (pseudonym_refs, commitment_refs)
}

fn shared_token_domains<'a>(
    left: &'a PriorReleaseSummary,
    right: &'a PriorReleaseSummary,
) -> BTreeSet<&'a str> {
    let (left_pseudo, left_commit) = index_reference_domains(left);
    let (right_pseudo, right_commit) = index_reference_domains(right);
    let mut left_non_commit: BTreeSet<&str> =
        left.exposed_domains.iter().map(String::as_str).collect();
    left_non_commit.extend(left_pseudo.iter().copied());
    let mut right_non_commit: BTreeSet<&str> =
        right.exposed_domains.iter().map(String::as_str).collect();
    right_non_commit.extend(right_pseudo.iter().copied());

    let mut left_all = left_non_commit.clone();
    left_all.extend(left_commit.iter().copied());
    let mut right_all = right_non_commit.clone();
    right_all.extend(right_commit.iter().copied());

    let mut out = BTreeSet::new();
    for domain in left_all.intersection(&right_all) {
        let pure_commitment_pair = left_commit.contains(domain)
            && right_commit.contains(domain)
            && !left_non_commit.contains(domain)
            && !right_non_commit.contains(domain);
        if !pure_commitment_pair {
            out.insert(*domain);
        }
    }
    out
}

fn fields_for_domain(summary: &PriorReleaseSummary, domain: &str) -> BTreeSet<SourceFieldRef> {
    let mut out = BTreeSet::new();
    for r in &summary.stable_references {
        if r.domain == domain {
            out.extend(r.source_fields.iter().cloned());
        }
    }
    if out.is_empty() {
        out.extend(summary.exposed_fields.iter().cloned());
    }
    out
}

fn summary_matches_side(
    summary: &PriorReleaseSummary,
    domains: &BTreeSet<String>,
    fields: &BTreeSet<SourceFieldRef>,
) -> bool {
    let domain_hit = !domains.is_empty()
        && (!domains.is_disjoint(&summary.exposed_domains)
            || summary
                .stable_references
                .iter()
                .any(|r| domains.contains(&r.domain)));
    let field_hit = !fields.is_empty() && !fields.is_disjoint(&summary.exposed_fields);
    domain_hit || field_hit
}

fn ordered_pair<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a <= b { (a, b) } else { (b, a) }
}
