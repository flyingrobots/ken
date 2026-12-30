//! Trusted-side private derivation mapping and public byte-inventory records
//! (`RFC 12` §3, `ADR 0003`, `DC02`, `U06`).
//!
//! **Safe intermediate state:** [`PrivateDerivationMapping`],
//! [`PrivateBranchMapping`], and [`PrivateCellMapping`] remain strictly on the
//! trusted publisher side and intentionally omit `serde::Serialize` so private
//! source cuts, original receipts, branch notes, and lineage references cannot
//! accidentally serialize into a public carrier.

use ken_canon::domain_digest_hex;
use ken_exec::CheckedExecutionReceipt;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use super::cut::{ProjectionError, validate_hex_digest, validate_non_empty};

/// Wire version tag for trusted-side private derivation mappings (`U06`).
pub const PRIVATE_DERIVATION_MAPPING_VERSION: &str = "ken.private-derivation-mapping/v1";

/// Canonical domain separator for [`PrivateDerivationMapping`] SHA-256 digests.
pub const PRIVATE_DERIVATION_MAPPING_DOMAIN: &str = "ken.private-derivation-mapping/v1";

/// Canonical domain separator for [`ProjectionByteInventory`] SHA-256 digests.
pub const PROJECTION_BYTE_INVENTORY_DOMAIN: &str = "ken.projection-byte-inventory/v1";

/// Disposition recorded for a private branch's parent link (`RFC 12` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentLinkDisposition {
    /// Candidate was not a derived branch.
    NotApplicable,
    /// Private parent link was withheld; output is an independently assessed summary
    /// carrying zero private parent digest.
    OmittedInIndependentSummary,
    /// An explicitly authorized public parent link was bound on a `ReplayableBranch`.
    AuthorizedPublicParentLink {
        /// Policy relationship label that authorized the parent link.
        relationship: String,
        /// Canonical SHA-256 hex digest of the authorized public parent projected cut.
        public_parent_cut_digest: String,
    },
}

/// Trusted-side record retaining private counterfactual/branch provenance without
/// leaking it into public outputs (`RFC 12` §3, `ADR 0004`).
///
/// Intentionally omits `Serialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateBranchMapping {
    private_parent_cut_digest: String,
    private_parent_derivation_digest: String,
    private_overlay_digest: Option<String>,
    private_rehearsal_digest: Option<String>,
    private_scenario_id: String,
    private_branch_note: Option<String>,
    parent_reference_domain: String,
    parent_link_disposition: ParentLinkDisposition,
}

impl PrivateBranchMapping {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        private_parent_cut_digest: String,
        private_parent_derivation_digest: String,
        private_overlay_digest: Option<String>,
        private_rehearsal_digest: Option<String>,
        private_scenario_id: String,
        private_branch_note: Option<String>,
        parent_reference_domain: String,
        parent_link_disposition: ParentLinkDisposition,
    ) -> Self {
        Self {
            private_parent_cut_digest,
            private_parent_derivation_digest,
            private_overlay_digest,
            private_rehearsal_digest,
            private_scenario_id,
            private_branch_note,
            parent_reference_domain,
            parent_link_disposition,
        }
    }

    /// Original private parent cut digest retained strictly on the trusted side.
    #[must_use]
    pub fn private_parent_cut_digest(&self) -> &str {
        &self.private_parent_cut_digest
    }

    /// Original private parent derivation receipt digest retained on the trusted side.
    #[must_use]
    pub fn private_parent_derivation_digest(&self) -> &str {
        &self.private_parent_derivation_digest
    }

    /// Optional private counterfactual overlay digest.
    #[must_use]
    pub fn private_overlay_digest(&self) -> Option<&str> {
        self.private_overlay_digest.as_deref()
    }

    /// Optional private counterfactual rehearsal receipt digest.
    #[must_use]
    pub fn private_rehearsal_digest(&self) -> Option<&str> {
        self.private_rehearsal_digest.as_deref()
    }

    /// Original private scenario identifier retained on the trusted side.
    #[must_use]
    pub fn private_scenario_id(&self) -> &str {
        &self.private_scenario_id
    }

    /// Optional private branch rationale note retained on the trusted side.
    #[must_use]
    pub fn private_branch_note(&self) -> Option<&str> {
        self.private_branch_note.as_deref()
    }

    /// Identity/commitment domain of the private parent reference.
    #[must_use]
    pub fn parent_reference_domain(&self) -> &str {
        &self.parent_reference_domain
    }

    /// How the publisher disposed of the branch's parent link.
    #[must_use]
    pub const fn parent_link_disposition(&self) -> &ParentLinkDisposition {
        &self.parent_link_disposition
    }

    fn to_commitment_json(&self) -> JsonValue {
        let disposition = match &self.parent_link_disposition {
            ParentLinkDisposition::NotApplicable => json!({ "kind": "not_applicable" }),
            ParentLinkDisposition::OmittedInIndependentSummary => {
                json!({ "kind": "omitted_in_independent_summary" })
            }
            ParentLinkDisposition::AuthorizedPublicParentLink {
                relationship,
                public_parent_cut_digest,
            } => json!({
                "kind": "authorized_public_parent_link",
                "publicParentCutDigest": public_parent_cut_digest,
                "relationship": relationship,
            }),
        };
        json!({
            "parentLinkDisposition": disposition,
            "parentReferenceDomain": self.parent_reference_domain,
            "privateBranchNote": self.private_branch_note,
            "privateOverlayDigest": self.private_overlay_digest,
            "privateParentCutDigest": self.private_parent_cut_digest,
            "privateParentDerivationDigest": self.private_parent_derivation_digest,
            "privateRehearsalDigest": self.private_rehearsal_digest,
            "privateScenarioId": self.private_scenario_id,
        })
    }
}

/// Trusted-side correspondence between one fresh public cell reference (`pubcell:...`)
/// and the private source row, private evidence references, and optional `U03` anchor.
///
/// Intentionally omits `Serialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateCellMapping {
    public_cell_ref: String,
    source_row_index: usize,
    private_evidence_refs: Vec<String>,
    checked_cell_commitment_digest: Option<String>,
}

impl PrivateCellMapping {
    pub(crate) const fn new(
        public_cell_ref: String,
        source_row_index: usize,
        private_evidence_refs: Vec<String>,
        checked_cell_commitment_digest: Option<String>,
    ) -> Self {
        Self {
            public_cell_ref,
            source_row_index,
            private_evidence_refs,
            checked_cell_commitment_digest,
        }
    }

    /// Fresh public cell reference (`pubcell:<sha256>`) published in the projected cut.
    #[must_use]
    pub fn public_cell_ref(&self) -> &str {
        &self.public_cell_ref
    }

    /// Zero-based index of the corresponding row in the private checked execution result.
    #[must_use]
    pub const fn source_row_index(&self) -> usize {
        self.source_row_index
    }

    /// Sorted private evidence references preserved strictly on the trusted side.
    #[must_use]
    pub fn private_evidence_refs(&self) -> &[String] {
        &self.private_evidence_refs
    }

    /// Optional `U03` [`super::super::CheckedCellContributions`] commitment digest.
    #[must_use]
    pub fn checked_cell_commitment_digest(&self) -> Option<&str> {
        self.checked_cell_commitment_digest.as_deref()
    }

    fn to_commitment_json(&self) -> JsonValue {
        json!({
            "checkedCellCommitmentDigest": self.checked_cell_commitment_digest,
            "privateEvidenceRefs": self.private_evidence_refs,
            "publicCellRef": self.public_cell_ref,
            "sourceRowIndex": self.source_row_index,
        })
    }
}

pub(crate) struct PrivateDerivationMappingParts {
    pub(crate) original_checked_receipt: CheckedExecutionReceipt,
    pub(crate) disclosure_inventory_digest: String,
    pub(crate) authority_subject_digest: String,
    pub(crate) policy_id: String,
    pub(crate) policy_revision: u64,
    pub(crate) projected_cut_digest: String,
    pub(crate) projected_claim_digest: String,
    pub(crate) projected_derivation_digest: String,
    pub(crate) projected_bytes_digest: String,
    pub(crate) branch_mapping: Option<PrivateBranchMapping>,
    pub(crate) cell_mappings: Vec<PrivateCellMapping>,
    pub(crate) independent_summary_assessment_id: Option<String>,
    pub(crate) independent_summary_inventory_digest: Option<String>,
    pub(crate) residual_partition_digest: Option<String>,
}

/// Trusted-side private derivation mapping linking an immutable private
/// [`CheckedExecutionReceipt`] (`F07`), its `U02` disclosure inventory, and any
/// private branch provenance to the freshly materialized public projection (`U06`).
///
/// Intentionally omits `Serialize`: retained exclusively inside the trusted publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct PrivateDerivationMapping {
    version: String,
    mapping_digest: String,
    original_checked_receipt: CheckedExecutionReceipt,
    disclosure_inventory_digest: String,
    authority_subject_digest: String,
    policy_id: String,
    policy_revision: u64,
    projected_cut_digest: String,
    projected_claim_digest: String,
    projected_derivation_digest: String,
    projected_bytes_digest: String,
    branch_mapping: Option<PrivateBranchMapping>,
    cell_mappings: Vec<PrivateCellMapping>,
    independent_summary_assessment_id: Option<String>,
    independent_summary_inventory_digest: Option<String>,
    residual_partition_digest: Option<String>,
}

impl PrivateDerivationMapping {
    pub(crate) fn build(parts: PrivateDerivationMappingParts) -> Result<Self, ProjectionError> {
        let orig = &parts.original_checked_receipt;
        let cell_json: Vec<JsonValue> = parts
            .cell_mappings
            .iter()
            .map(PrivateCellMapping::to_commitment_json)
            .collect();
        let payload = json!({
            "authoritySubjectDigest": parts.authority_subject_digest,
            "branchMapping": parts.branch_mapping.as_ref().map(PrivateBranchMapping::to_commitment_json),
            "cellMappings": cell_json,
            "disclosureInventoryDigest": parts.disclosure_inventory_digest,
            "independentSummaryAssessmentId": parts.independent_summary_assessment_id,
            "independentSummaryInventoryDigest": parts.independent_summary_inventory_digest,
            "originalCatalogDigest": orig.derivation_receipt.catalog_digest,
            "originalCheckedReceiptDigest": orig.checked_receipt_digest,
            "originalContextBindingDigest": orig.context_binding_digest,
            "originalCutDigest": orig.derivation_receipt.cut_digest,
            "originalDecisionDigest": orig.decision_digest,
            "originalDerivationDigest": orig.derivation_receipt.derivation_digest,
            "originalLineageRefs": orig.derivation_receipt.lineage_refs,
            "originalQueryIrDigest": orig.derivation_receipt.query_ir_digest,
            "policyId": parts.policy_id,
            "policyRevision": parts.policy_revision,
            "projectedBytesDigest": parts.projected_bytes_digest,
            "projectedClaimDigest": parts.projected_claim_digest,
            "projectedCutDigest": parts.projected_cut_digest,
            "projectedDerivationDigest": parts.projected_derivation_digest,
            "residualPartitionDigest": parts.residual_partition_digest,
            "version": PRIVATE_DERIVATION_MAPPING_VERSION,
        });
        let mapping_digest = domain_digest_hex(PRIVATE_DERIVATION_MAPPING_DOMAIN, &payload)?;
        Ok(Self {
            version: PRIVATE_DERIVATION_MAPPING_VERSION.to_owned(),
            mapping_digest,
            original_checked_receipt: parts.original_checked_receipt,
            disclosure_inventory_digest: parts.disclosure_inventory_digest,
            authority_subject_digest: parts.authority_subject_digest,
            policy_id: parts.policy_id,
            policy_revision: parts.policy_revision,
            projected_cut_digest: parts.projected_cut_digest,
            projected_claim_digest: parts.projected_claim_digest,
            projected_derivation_digest: parts.projected_derivation_digest,
            projected_bytes_digest: parts.projected_bytes_digest,
            branch_mapping: parts.branch_mapping,
            cell_mappings: parts.cell_mappings,
            independent_summary_assessment_id: parts.independent_summary_assessment_id,
            independent_summary_inventory_digest: parts.independent_summary_inventory_digest,
            residual_partition_digest: parts.residual_partition_digest,
        })
    }

    /// Wire version tag (`ken.private-derivation-mapping/v1`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Canonical domain-separated SHA-256 hex digest of this trusted-side mapping.
    #[must_use]
    pub fn mapping_digest(&self) -> &str {
        &self.mapping_digest
    }

    /// Immutable snapshot of the original verified `F07` [`CheckedExecutionReceipt`].
    #[must_use]
    pub const fn original_checked_receipt(&self) -> &CheckedExecutionReceipt {
        &self.original_checked_receipt
    }

    /// Original private provider cut digest (preserved strictly on the trusted side).
    #[must_use]
    pub fn original_cut_digest(&self) -> &str {
        &self.original_checked_receipt.derivation_receipt.cut_digest
    }

    /// Original private derivation receipt digest.
    #[must_use]
    pub fn original_derivation_digest(&self) -> &str {
        &self
            .original_checked_receipt
            .derivation_receipt
            .derivation_digest
    }

    /// Original private lineage references preserved unchanged on the trusted side.
    #[must_use]
    pub fn original_lineage_refs(&self) -> &[String] {
        &self
            .original_checked_receipt
            .derivation_receipt
            .lineage_refs
    }

    /// Bound `U02` disclosure inventory digest.
    #[must_use]
    pub fn disclosure_inventory_digest(&self) -> &str {
        &self.disclosure_inventory_digest
    }

    /// Bound `U01` authority subject digest.
    #[must_use]
    pub fn authority_subject_digest(&self) -> &str {
        &self.authority_subject_digest
    }

    /// Policy identifier bound to this projection.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Policy revision bound to this projection.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Fresh public projected cut digest.
    #[must_use]
    pub fn projected_cut_digest(&self) -> &str {
        &self.projected_cut_digest
    }

    /// Fresh public projected claim digest.
    #[must_use]
    pub fn projected_claim_digest(&self) -> &str {
        &self.projected_claim_digest
    }

    /// Fresh public derivation receipt digest over the projected cut.
    #[must_use]
    pub fn projected_derivation_digest(&self) -> &str {
        &self.projected_derivation_digest
    }

    /// Exact SHA-256 hex digest of the immutable staged public bytes.
    #[must_use]
    pub fn projected_bytes_digest(&self) -> &str {
        &self.projected_bytes_digest
    }

    /// Trusted-side private branch mapping, if the private source was a branch.
    #[must_use]
    pub const fn branch_mapping(&self) -> Option<&PrivateBranchMapping> {
        self.branch_mapping.as_ref()
    }

    /// Per-cell private correspondence mappings ordered by canonical `public_cell_ref`.
    #[must_use]
    pub fn cell_mappings(&self) -> &[PrivateCellMapping] {
        &self.cell_mappings
    }

    /// Optional independent summary assessment identifier.
    #[must_use]
    pub fn independent_summary_assessment_id(&self) -> Option<&str> {
        self.independent_summary_assessment_id.as_deref()
    }

    /// Optional `U02` disclosure inventory digest of the independent summary assessment.
    #[must_use]
    pub fn independent_summary_inventory_digest(&self) -> Option<&str> {
        self.independent_summary_inventory_digest.as_deref()
    }

    /// Optional `U04` residual partition digest attached to an independent summary.
    #[must_use]
    pub fn residual_partition_digest(&self) -> Option<&str> {
        self.residual_partition_digest.as_deref()
    }
}

/// Explanation entry for one top-level public surface inside staged projected bytes (`U06` → `U07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ByteInventorySurface {
    /// Logical surface path inside the canonical projected claim JSON.
    pub logical_path: String,
    /// Canonical JCS byte length of this surface's serialized value.
    pub byte_len: usize,
    /// Lowercase SHA-256 hex digest of this surface's canonical JCS bytes.
    pub sha256: String,
    /// Human-readable audit explanation justifying why these public bytes exist.
    pub explanation: String,
}

/// Public byte-inventory explanation accompanying a staged projection (`U06` risk mitigation:
/// any changed public byte carries an inventory explanation before handoff to `U07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectionByteInventory {
    /// Canonical domain-separated SHA-256 hex digest of this byte inventory.
    pub inventory_digest: String,
    /// Lowercase SHA-256 hex digest of the complete staged `projected_bytes`.
    pub projected_bytes_digest: String,
    /// Exact byte length of the complete staged `projected_bytes`.
    pub projected_bytes_len: usize,
    /// Ordered per-surface byte explanations covering every public section of the claim.
    pub surfaces: Vec<ByteInventorySurface>,
}

impl ProjectionByteInventory {
    /// Builds a canonical [`ProjectionByteInventory`] explaining every top-level surface
    /// of `projected_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] if any digest is invalid or canonical framing fails.
    pub fn build(
        projected_bytes_digest: String,
        projected_bytes_len: usize,
        surfaces: Vec<ByteInventorySurface>,
    ) -> Result<Self, ProjectionError> {
        validate_hex_digest("projectedBytesDigest", &projected_bytes_digest)?;
        for s in &surfaces {
            validate_non_empty("surface.logicalPath", &s.logical_path)?;
            validate_hex_digest("surface.sha256", &s.sha256)?;
            validate_non_empty("surface.explanation", &s.explanation)?;
        }
        let payload = json!({
            "projectedBytesDigest": projected_bytes_digest,
            "projectedBytesLen": projected_bytes_len,
            "surfaces": surfaces,
            "version": PROJECTION_BYTE_INVENTORY_DOMAIN,
        });
        let inventory_digest = domain_digest_hex(PROJECTION_BYTE_INVENTORY_DOMAIN, &payload)?;
        Ok(Self {
            inventory_digest,
            projected_bytes_digest,
            projected_bytes_len,
            surfaces,
        })
    }
}
