//! This module owns typed private disclosure inventory records, before/after
//! dependency graph snapshots, schema-simplification audits, implicit association
//! records, and canonical `ken.disclosure-inventory/v1` digesting
//! (`RFC 12` §3, `ADR 0003`, `DC03`, `U02`).
//!
//! All records in this module are **private** publisher artifacts: they can
//! contain sensitive field names, hidden dependency witnesses, and linkage keys,
//! and must never be returned verbatim to unprivileged callers (`RFC 12` §6).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ken_canon::{CanonError, domain_digest_hex};
use ken_catalog::EvidenceRole;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use super::policy::FieldClassification;

/// Wire version tag for private disclosure inventory records (`RFC 12` §3).
pub const DISCLOSURE_INVENTORY_VERSION: &str = "ken.disclosure-inventory/v1";

/// Domain separator for canonical `ken.disclosure-inventory/v1` SHA-256 digests.
pub const DISCLOSURE_INVENTORY_DOMAIN: &str = "ken.disclosure-inventory/v1";

/// Errors produced when building or validating a [`DisclosureInventory`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InventoryError {
    /// Canonical JCS framing or hashing failed.
    #[error("canonical disclosure inventory encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Logical query IR validation failed prior to classification.
    #[error("invalid logical query IR: {0}")]
    InvalidQueryIr(String),
    /// Required identifier or dataset coordinate was empty or contained NUL.
    #[error("invalid inventory identifier {field:?}: {detail}")]
    InvalidIdentifier {
        /// Coordinate or field name that failed validation.
        field: String,
        /// Validation failure detail.
        detail: String,
    },
    /// Referenced relation does not exist in the bound `ken.evidence-catalog/v1` companion.
    #[error("relation {relation:?} not found in bound evidence catalog companion")]
    UnknownRelation {
        /// Missing relation name.
        relation: String,
    },
    /// Referenced field does not exist in the bound relation or upstream alias scope.
    #[error("field {field_id:?} not found in scope {scope:?}")]
    UnknownField {
        /// Relation or operator stage name.
        scope: String,
        /// Missing field or alias identifier.
        field_id: String,
    },
    /// Referenced catalog relationship does not exist in the bound companion.
    #[error("relationship {relationship:?} not found in bound evidence catalog companion")]
    UnknownRelationship {
        /// Missing relationship identifier.
        relationship: String,
    },
    /// Referenced aggregate measure alias does not exist in the current grouping scope.
    #[error("aggregate reference {alias:?} not found in current scope")]
    UnknownAggregateRef {
        /// Missing aggregate measure alias.
        alias: String,
    },
    /// Duplicate dataset identifier appeared inside a single multi-dataset release batch.
    #[error("duplicate dataset id {dataset_id:?} in candidate release batch")]
    DuplicateDatasetId {
        /// Duplicated dataset identifier.
        dataset_id: String,
    },
    /// Duplicate logical location appeared inside a single candidate inventory.
    #[error("duplicate logical surface location {location:?}")]
    DuplicateSurfaceLocation {
        /// Duplicated logical location.
        location: String,
    },
}

/// Canonical reference to a source field in a bound catalog relation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceFieldRef {
    /// Relation name in the bound `wesley-data-catalog/v2` + companion pair.
    pub relation: String,
    /// Field identifier within `relation`.
    pub field_id: String,
}

impl SourceFieldRef {
    /// Constructs a canonical source field reference.
    #[must_use]
    pub fn new(relation: impl Into<String>, field_id: impl Into<String>) -> Self {
        Self {
            relation: relation.into(),
            field_id: field_id.into(),
        }
    }

    /// Returns the canonical qualified identifier `"Relation.field_id"`.
    #[must_use]
    pub fn canonical_id(&self) -> String {
        format!("{}.{}", self.relation, self.field_id)
    }
}

impl fmt::Display for SourceFieldRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.relation, self.field_id)
    }
}

/// Channel through which a source dependency reaches an observable output surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyChannel {
    /// Direct value flow through an expression or projection.
    Value,
    /// Row presence or exclusion determined by a filter predicate.
    PredicatePresence,
    /// Grouping partition, multiplicity, or missing-group presence.
    Grouping,
    /// Observable row ordering established by a sort key.
    Ordering,
    /// Top-N membership or rank established by limit over ordering/filtering.
    Ranking,
    /// Join, semi-join, or anti-join membership preserved across projection.
    JoinMembership,
    /// Query literal compared against a source field and exposed in metadata.
    QueryLiteral,
    /// Lineage, explanation, hover card, branch note, transition, tombstone, or exclusion.
    Lineage,
    /// Stable pseudonym, row hash, source digest, or parent reference.
    StableReference,
    /// Declared auxiliary knowledge or external identity mapping.
    AuxiliaryLinkage,
}

impl DependencyChannel {
    /// Returns `true` when this channel carries an indirect/hidden dependency rather than
    /// a direct value expression.
    #[must_use]
    pub const fn is_hidden(self) -> bool {
        !matches!(self, Self::Value)
    }
}

/// Category of stable cross-release identifier or private commitment (`RFC 12` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StableReferenceKind {
    /// Scoped pseudonymous or direct token capable of linking records.
    Pseudonym,
    /// Published row hash or row-level commitment.
    RowHash,
    /// Digest of an upstream source payload or cut.
    SourceDigest,
    /// Reference to a parent branch, parent cut, or parent artifact.
    ParentReference,
}

impl StableReferenceKind {
    /// Canonical lowercase label for association IDs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pseudonym => "pseudonym",
            Self::RowHash => "row_hash",
            Self::SourceDigest => "source_digest",
            Self::ParentReference => "parent_reference",
        }
    }
}

/// Stable identifier or commitment exposed on a publication surface.
///
/// Renaming `label` never defeats linkage because cross-release matching operates
/// on `(kind, domain)` and `value_fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StableReference {
    /// Category of stable reference or commitment.
    pub kind: StableReferenceKind,
    /// Scoped identity or commitment domain (e.g. `"hr.worker/v1"`).
    pub domain: String,
    /// Surface or column label in this artifact (mutable by renames).
    pub label: String,
    /// Optional opaque reference fingerprint (e.g. shared parent artifact or row-hash tag).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_fingerprint: Option<String>,
    /// Underlying catalog source fields that produced this reference.
    pub source_fields: BTreeSet<SourceFieldRef>,
}

/// Logical publication surface audited by the disclosure inventory (`RFC 12` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceKind {
    /// Projected row column.
    RowField,
    /// Query or delta explanation surface.
    Explanation,
    /// Interactive hover card or tooltip surface.
    HoverCard,
    /// Counterfactual branch note or scenario label.
    BranchNote,
    /// State or lineage transition record.
    Transition,
    /// Retraction tombstone.
    Tombstone,
    /// Explicit row or cohort exclusion record.
    Exclusion,
    /// Observable missing group in grouped output.
    MissingGroup,
    /// Artifact metadata (field names, paths, author, counts, lengths, coordinates).
    Metadata,
    /// Query literal exposed in query or plan metadata.
    QueryLiteral,
    /// Private commitment or lineage hash surface.
    LineageCommitment,
}

/// Category of detected direct, hidden, or cross-release association (`RFC 12` §3, `DC03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssociationKind {
    /// Public or lower-sensitivity output selected by a protected/hidden filter predicate.
    HiddenPredicateSelection,
    /// Row order determined by a protected or hidden sort key.
    HiddenOrderingDependency,
    /// Top-N membership or ranking determined by a protected or hidden sort/limit chain.
    HiddenRankingDependency,
    /// Output multiplicity or grouping partition determined by a protected or hidden group key.
    HiddenGroupingDependency,
    /// Join, semi-join, or anti-join membership retained even after join columns are dropped.
    JoinMembership,
    /// Sensitive query literal exposed through filter metadata.
    QueryLiteralExposure,
    /// Exposure of a stable pseudonym, row hash, source digest, or parent reference.
    StableReferenceExposure,
    /// Declared `ken.evidence-catalog/v1` relationship exercised by the candidate.
    CatalogRelationship,
    /// Two or more `Quasi` fields combined in one output or across linked releases.
    QuasiIdentifierCombination,
    /// Two datasets linked by a shared identity-domain token with no join node required.
    SharedTokenLinkage,
    /// Two datasets linked by a shared row hash, source digest, or parent reference.
    SharedCommitmentLinkage,
    /// Two datasets linked through a declared auxiliary association or identity mapping.
    AuxiliaryLinkage,
    /// Repeated parent reference appearing across surfaces or releases.
    RepeatedParentReference,
    /// Unclassified association or unknown evidence blocking automatic release.
    Unclassified,
}

/// Complete provenance and classification record for one observable surface or output column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldProvenance {
    /// Output column alias or surface name.
    pub output_alias: String,
    /// Logical location inside the staged publication (e.g. `"rows.col.public_label"`).
    pub logical_location: String,
    /// Surface category.
    pub surface_kind: SurfaceKind,
    /// Ordered set of deterministic transformation labels applied to produce this surface.
    pub transformations: BTreeSet<String>,
    /// Direct source fields contributing to the emitted value.
    pub value_dependencies: BTreeSet<SourceFieldRef>,
    /// Indirect/hidden source fields contributing through predicates, grouping, ordering,
    /// ranking, join membership, or lineage.
    pub hidden_dependencies: BTreeSet<SourceFieldRef>,
    /// All provenance channels active on this output surface.
    pub channels: BTreeSet<DependencyChannel>,
    /// Companion roles contributed directly by `value_dependencies`.
    pub own_roles: BTreeSet<EvidenceRole>,
    /// Full propagated companion roles across both `value_dependencies` and `hidden_dependencies`.
    pub propagated_roles: BTreeSet<EvidenceRole>,
    /// All identity domains propagated from direct and hidden dependencies.
    pub identity_domains: BTreeSet<String>,
    /// Effective trusted policy classification after propagation.
    pub effective_classification: FieldClassification,
    /// Stable references carried on this surface.
    pub stable_references: BTreeSet<StableReference>,
}

impl FieldProvenance {
    /// Returns the union of direct value dependencies and hidden dependencies.
    #[must_use]
    pub fn all_dependencies(&self) -> BTreeSet<SourceFieldRef> {
        self.value_dependencies
            .union(&self.hidden_dependencies)
            .cloned()
            .collect()
    }

    /// Returns `true` if any hidden dependency propagated onto this output.
    #[must_use]
    pub fn has_hidden_dependencies(&self) -> bool {
        !self.hidden_dependencies.is_empty()
    }

    /// Returns `true` if any propagated role is non-public (`Direct`, `Pseudonymous`,
    /// `Quasi`, `Sensitive`, or `Unknown`).
    #[must_use]
    pub fn has_non_public_role(&self) -> bool {
        self.propagated_roles
            .iter()
            .any(|role| *role != EvidenceRole::Public)
    }
}

/// Typed association record preserved in the private [`DisclosureInventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssociationRecord {
    /// Deterministic canonical identifier anchored to source fields / identity domains
    /// (invariant under column renaming and nested aliases).
    pub association_id: String,
    /// Policy relationship label checked against `exportable_relationships` and grant
    /// `allowed_relationships` (either a named catalog/trusted relationship or `association_id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_relationship_label: Option<String>,
    /// Structural category of the association.
    pub kind: AssociationKind,
    /// Provenance channels that established this association.
    pub channels: BTreeSet<DependencyChannel>,
    /// Source fields participating in the association.
    pub source_fields: BTreeSet<SourceFieldRef>,
    /// Dataset identifiers linked by this association.
    pub linked_datasets: BTreeSet<String>,
    /// Scoped identity or commitment domains involved in the association.
    pub identity_domains: BTreeSet<String>,
    /// Union of companion roles carried by this association.
    pub roles: BTreeSet<EvidenceRole>,
    /// Effective trusted classification of the association.
    pub effective_classification: FieldClassification,
    /// Whether this association is unclassified and therefore blocks automatic release.
    pub unclassified: bool,
}

impl AssociationRecord {
    /// Returns the relationship label that must be authorized by policy and active grant.
    #[must_use]
    pub fn required_relationship_label(&self) -> &str {
        self.policy_relationship_label
            .as_deref()
            .unwrap_or(&self.association_id)
    }
}

/// Directed edge inside a [`DependencyGraphSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DependencyEdge {
    /// Source node identifier (e.g. `"ClinicRoster.diagnosis_code"`).
    pub from: String,
    /// Target node identifier (e.g. `"rows.col.public_label"` or `"presence_context"`).
    pub to: String,
    /// Channel carrying the dependency.
    pub channel: DependencyChannel,
    /// Roles carried along this edge.
    pub roles: BTreeSet<EvidenceRole>,
    /// Identity domains carried along this edge.
    pub identity_domains: BTreeSet<String>,
}

/// Deterministic dependency graph captured before or after projection simplification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DependencyGraphSnapshot {
    /// Stage label (e.g. `"before_projection"` or `"after_projection"`).
    pub stage: String,
    /// Output columns visible at this stage.
    pub visible_fields: BTreeSet<String>,
    /// Hidden source fields currently active in the row-set presence/ordering/join context.
    pub hidden_context_dependencies: BTreeSet<SourceFieldRef>,
    /// Canonically ordered dependency edges at this stage.
    pub edges: BTreeSet<DependencyEdge>,
}

/// Audit record emitted whenever a `Project` or `Group` stage simplifies the output schema
/// (`RFC 12` §3; issue #107 risk mitigation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SchemaSimplificationAudit {
    /// Operator stage label (e.g. `"project#1"` or `"group#1"`).
    pub stage: String,
    /// Upstream columns removed from the visible output schema.
    pub dropped_columns: BTreeSet<String>,
    /// Hidden source dependencies retained across the schema simplification.
    pub retained_hidden_dependencies: BTreeSet<SourceFieldRef>,
    /// Non-public or unknown roles retained across the schema simplification.
    pub retained_roles: BTreeSet<EvidenceRole>,
    /// Identity domains retained across the schema simplification.
    pub retained_domains: BTreeSet<String>,
}

/// Unvalidated construction payload for building a canonical [`DisclosureInventory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosureInventorySpec {
    /// Logical dataset or package identifier for the evaluated candidate.
    pub dataset_id: String,
    /// Canonical SHA-256 hex digest of the bound base `wesley-data-catalog/v2`.
    pub base_catalog_digest: String,
    /// Canonical SHA-256 hex digest of the bound `ken.evidence-catalog/v1` companion.
    pub companion_digest: String,
    /// Per-surface provenance entries keyed by logical location.
    pub entries: BTreeMap<String, FieldProvenance>,
    /// Detected direct, hidden, and cross-release associations keyed by `association_id`.
    pub associations: BTreeMap<String, AssociationRecord>,
    /// All stable references and commitments exposed anywhere in the candidate.
    pub stable_references: BTreeSet<StableReference>,
    /// Dependency graph immediately before the outermost schema-simplifying projection, if any.
    pub before_projection_graph: Option<DependencyGraphSnapshot>,
    /// Final dependency graph after all projections and attached surfaces.
    pub after_projection_graph: DependencyGraphSnapshot,
    /// Per-stage schema simplification audit trail.
    pub simplification_audits: Vec<SchemaSimplificationAudit>,
    /// Bounded analysis work steps consumed during classification.
    pub work_steps: u64,
}

/// Immutable private disclosure inventory record (`ken.disclosure-inventory/v1`).
///
/// Binds every observable surface, hidden dependency, propagated role, identity
/// domain, stable reference, association record, and before/after dependency graph
/// under a canonical domain-separated SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct DisclosureInventory {
    version: String,
    inventory_digest: String,
    dataset_id: String,
    base_catalog_digest: String,
    companion_digest: String,
    entries: BTreeMap<String, FieldProvenance>,
    associations: BTreeMap<String, AssociationRecord>,
    stable_references: BTreeSet<StableReference>,
    before_projection_graph: Option<DependencyGraphSnapshot>,
    after_projection_graph: DependencyGraphSnapshot,
    simplification_audits: Vec<SchemaSimplificationAudit>,
    work_steps: u64,
}

impl DisclosureInventory {
    /// Validates `spec` and computes its canonical `ken.disclosure-inventory/v1` digest.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] if identifiers are empty/NUL or canonical JCS framing fails.
    pub fn from_spec(spec: DisclosureInventorySpec) -> Result<Self, InventoryError> {
        validate_inventory_id("datasetId", &spec.dataset_id)?;
        validate_inventory_id("baseCatalogDigest", &spec.base_catalog_digest)?;
        validate_inventory_id("companionDigest", &spec.companion_digest)?;
        let payload = canonical_inventory_payload(&spec);
        let inventory_digest = domain_digest_hex(DISCLOSURE_INVENTORY_DOMAIN, &payload)?;
        Ok(Self {
            version: DISCLOSURE_INVENTORY_VERSION.to_owned(),
            inventory_digest,
            dataset_id: spec.dataset_id,
            base_catalog_digest: spec.base_catalog_digest,
            companion_digest: spec.companion_digest,
            entries: spec.entries,
            associations: spec.associations,
            stable_references: spec.stable_references,
            before_projection_graph: spec.before_projection_graph,
            after_projection_graph: spec.after_projection_graph,
            simplification_audits: spec.simplification_audits,
            work_steps: spec.work_steps,
        })
    }

    /// Wire format version tag (`ken.disclosure-inventory/v1`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Canonical SHA-256 hex digest over the framed JCS inventory payload.
    #[must_use]
    pub fn inventory_digest(&self) -> &str {
        &self.inventory_digest
    }

    /// Logical dataset or package identifier.
    #[must_use]
    pub fn dataset_id(&self) -> &str {
        &self.dataset_id
    }

    /// Bound base catalog canonical digest.
    #[must_use]
    pub fn base_catalog_digest(&self) -> &str {
        &self.base_catalog_digest
    }

    /// Bound evidence companion canonical digest.
    #[must_use]
    pub fn companion_digest(&self) -> &str {
        &self.companion_digest
    }

    /// Ordered map of observable surface provenance records keyed by logical location.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<String, FieldProvenance> {
        &self.entries
    }

    /// Looks up a provenance record by its output alias (if unique/first match).
    #[must_use]
    pub fn entry_by_alias(&self, alias: &str) -> Option<&FieldProvenance> {
        self.entries
            .values()
            .find(|entry| entry.output_alias == alias)
    }

    /// Ordered map of detected associations keyed by canonical `association_id`.
    #[must_use]
    pub const fn associations(&self) -> &BTreeMap<String, AssociationRecord> {
        &self.associations
    }

    /// All stable references and commitments exposed anywhere in this candidate.
    #[must_use]
    pub const fn stable_references(&self) -> &BTreeSet<StableReference> {
        &self.stable_references
    }

    /// Dependency graph immediately before the outermost projection simplification, if any.
    #[must_use]
    pub const fn before_projection_graph(&self) -> Option<&DependencyGraphSnapshot> {
        self.before_projection_graph.as_ref()
    }

    /// Final dependency graph after all projections and attached surfaces.
    #[must_use]
    pub const fn after_projection_graph(&self) -> &DependencyGraphSnapshot {
        &self.after_projection_graph
    }

    /// Per-stage schema simplification audit trail.
    #[must_use]
    pub fn simplification_audits(&self) -> &[SchemaSimplificationAudit] {
        &self.simplification_audits
    }

    /// Bounded work steps consumed during classification.
    #[must_use]
    pub const fn work_steps(&self) -> u64 {
        self.work_steps
    }

    /// Returns a canonical JSON representation of this private inventory (excluding
    /// `inventoryDigest` from the hashed payload, and attaching `inventoryDigest` on
    /// the returned audit object).
    #[must_use]
    pub fn to_audit_json(&self) -> Value {
        json!({
            "version": self.version,
            "inventoryDigest": self.inventory_digest,
            "datasetId": self.dataset_id,
            "baseCatalogDigest": self.base_catalog_digest,
            "companionDigest": self.companion_digest,
            "entries": self.entries,
            "associations": self.associations,
            "stableReferences": self.stable_references,
            "beforeProjectionGraph": self.before_projection_graph,
            "afterProjectionGraph": self.after_projection_graph,
            "simplificationAudits": self.simplification_audits,
            "workSteps": self.work_steps,
        })
    }
}

pub(crate) fn validate_inventory_id(field: &str, value: &str) -> Result<(), InventoryError> {
    if value.trim().is_empty() {
        return Err(InventoryError::InvalidIdentifier {
            field: field.to_owned(),
            detail: "must not be empty or whitespace".to_owned(),
        });
    }
    if value.contains('\0') {
        return Err(InventoryError::InvalidIdentifier {
            field: field.to_owned(),
            detail: "must not contain NUL byte".to_owned(),
        });
    }
    Ok(())
}

fn canonical_inventory_payload(spec: &DisclosureInventorySpec) -> Value {
    json!({
        "afterProjectionGraph": spec.after_projection_graph,
        "associations": spec.associations,
        "baseCatalogDigest": spec.base_catalog_digest,
        "beforeProjectionGraph": spec.before_projection_graph,
        "companionDigest": spec.companion_digest,
        "datasetId": spec.dataset_id,
        "entries": spec.entries,
        "simplificationAudits": spec.simplification_audits,
        "stableReferences": spec.stable_references,
        "version": DISCLOSURE_INVENTORY_VERSION,
        "workSteps": spec.work_steps,
    })
}
