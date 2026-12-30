//! Child carrier inventory, parent-link policy enforcement, and detached
//! `ken.release-decision/v1` exact-byte binding verification (`RFC 13` §4–§5, `PR07`, `T14`).

use std::collections::BTreeSet;

use ken_canon::{CanonError, domain_digest_hex};
use ken_delta::{compute_branch_receipt_digest_hex, decode_branch_receipt_json};
use ken_history::{compute_assertion_overlay_digest, parse_assertion_overlay_json};
use serde_json::json;
use thiserror::Error;

use crate::child::{ChildDependencyDisposition, ChildReleaseStatus, StagedChildInvestigation};
use crate::v2::{
    BundleKindV2, BundleLimitsV2, BundleRoleV2, EntryResolutionV2, parse_manifest_v2_bytes,
    sha256_hex,
};

use super::super::authority::ReleaseVerdict;
use super::super::decision::ReleaseDecision;
use super::super::staging::{RendererApproval, StagedCarrierKind, StagedPublicationCandidate};

/// Positive allowlist of [`BundleRoleV2`] permitted for a full offline-replayable `T11`
/// child investigation (`PR07`, `T14`).
///
/// Extends [`RendererApproval::standard_branch_roles`] with [`BundleRoleV2::Auxiliary`]
/// strictly so `T11`'s inherited parent baseline commitments (`parent/baseline/...`) can
/// be byte-accounted by `U07`; [`inspect_child_carrier_inventory`] enforces fail-closed
/// that EVERY `Auxiliary` entry in a child bundle matches a required semantic entry
/// declared in the embedded `parentManifest` (rejecting any unreferenced auxiliary blob).
#[must_use]
pub fn replayable_child_allowed_roles() -> BTreeSet<BundleRoleV2> {
    let mut roles = RendererApproval::standard_branch_roles();
    roles.insert(BundleRoleV2::Auxiliary);
    roles
}

/// Wire format version tag for private child carrier inventories (`T14`, `PR07`).
pub const CHILD_CARRIER_INVENTORY_VERSION: &str = "ken.child-carrier-inventory/v1";

/// Canonical domain separator for [`ChildCarrierInventory`] SHA-256 digests (`T14`, `PR07`).
pub const CHILD_CARRIER_INVENTORY_DOMAIN: &str = "ken.child-carrier-inventory/v1";

/// Policy controlling whether a child publication may carry a parent investigation link (`PR07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildParentLinkPolicy {
    /// Permits a replayable `Branch` child ONLY when its parent digest matches
    /// `expected_parent_artifact_digest` and `authorized_relationship` is permitted by policy.
    AuthorizedParent {
        /// Expected canonical v2 `artifactDigest` of the approved parent investigation.
        expected_parent_artifact_digest: String,
        /// Policy relationship identifier authorizing parent linkage.
        authorized_relationship: String,
    },
    /// Forbids any parent link (for aggregate-only distributions or disallowed branch links).
    Forbidden,
}

/// Inherited evidence entry carried from the parent investigation into a child carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildInheritedEvidenceEntry {
    /// Logical v2 bundle role.
    pub role: BundleRoleV2,
    /// Safe relative POSIX path inside the child bundle.
    pub path: String,
    /// Exact declared byte length.
    pub size_bytes: u64,
    /// Lowercase 64-hex SHA-256 digest of the entry content.
    pub sha256: String,
    /// Provenance disposition recorded during child assembly.
    pub disposition: ChildDependencyDisposition,
}

/// Stable references bound into a replayable child carrier (`RFC 13` §3–§5, `PR07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildStableReferences {
    /// Canonical v2 `artifactDigest` of the child bundle.
    pub child_artifact_digest: String,
    /// Canonical v2 `artifactDigest` of the parent investigation.
    pub parent_artifact_digest: String,
    /// Source cut digest bound by both overlay and branch receipt.
    pub base_cut_digest: String,
    /// Observed baseline derivation receipt digest.
    pub baseline_derivation_digest: String,
    /// Counterfactual scenario identifier from `ken.assertion-overlay/v1`.
    pub scenario_id: String,
    /// Canonical `ken.scenario/v1` digest.
    pub scenario_digest: String,
    /// Canonical `ken.assertion-overlay/v1` digest.
    pub overlay_digest: String,
    /// Canonical `ken.branch-receipt/v1` digest.
    pub branch_receipt_digest: String,
    /// Canonical `ken.evidence-footprint/v1` digest bound in the branch receipt.
    pub footprint_digest: String,
    /// Canonical `ken.coverage-decision/v1` digest bound in the branch receipt.
    pub coverage_decision_digest: String,
}

/// Final shell and carrier byte-level binding audited for a child publication (`PR07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildShellBinding {
    /// Carrier format family (`.ken` binary, inert `.html`, or offline-reader `.html`).
    pub carrier_kind: StagedCarrierKind,
    /// Exact byte length of the final staged file.
    pub final_byte_len: usize,
    /// Lowercase 64-hex SHA-256 digest of the final staged file bytes.
    pub final_file_sha256: String,
    /// Lowercase 64-hex SHA-256 digest of the embedded `.ken` binary carrier bytes.
    pub carrier_sha256: String,
    /// Canonical distribution digest (`ken.html-distribution/v1` for HTML; carrier SHA-256 for `.ken`).
    pub distribution_digest: String,
    /// Optional HTML shell digest (`ken.html-shell/v1`) for HTML carriers.
    pub shell_digest: Option<String>,
    /// Optional embedded compiled WASM SHA-256 digest for offline HTML reader carriers.
    pub wasm_build_sha256: Option<String>,
    /// Canonical `ken.staged-renderer-binding/v1` digest pinning renderer, template, and assets.
    pub renderer_binding_digest: String,
}

/// Private publisher inventory combining final shell, inherited evidence, stable references,
/// and assertion overlay metadata for a staged child carrier (`RFC 13` §5, `PR07`, `T14`).
///
/// Intentionally omits `serde::Serialize` so private inventory details never leak to recipients.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ChildCarrierInventory {
    pub(crate) inventory_digest: String,
    pub(crate) stable_references: ChildStableReferences,
    pub(crate) inherited_evidence: Vec<ChildInheritedEvidenceEntry>,
    pub(crate) overlay_entry_path: String,
    pub(crate) overlay_target_count: usize,
    pub(crate) shell_binding: ChildShellBinding,
    pub(crate) staged_inventory_digest: String,
    pub(crate) parent_link_authorized: bool,
    pub(crate) offline_complete: bool,
    pub(crate) parent_replay_available: bool,
}

impl ChildCarrierInventory {
    /// Canonical domain-separated SHA-256 hex digest of this child carrier inventory.
    #[must_use]
    pub fn inventory_digest(&self) -> &str {
        &self.inventory_digest
    }

    /// Stable parent, scenario, overlay, and receipt references bound into the child.
    #[must_use]
    pub const fn stable_references(&self) -> &ChildStableReferences {
        &self.stable_references
    }

    /// Ordered inherited parent evidence entries carried by this child.
    #[must_use]
    pub fn inherited_evidence(&self) -> &[ChildInheritedEvidenceEntry] {
        &self.inherited_evidence
    }

    /// Relative bundle path of the embedded `ken.assertion-overlay/v1` entry.
    #[must_use]
    pub fn overlay_entry_path(&self) -> &str {
        &self.overlay_entry_path
    }

    /// Number of assertion targets in the child's counterfactual overlay.
    #[must_use]
    pub const fn overlay_target_count(&self) -> usize {
        self.overlay_target_count
    }

    /// Exact shell and final-byte binding audited for this carrier.
    #[must_use]
    pub const fn shell_binding(&self) -> &ChildShellBinding {
        &self.shell_binding
    }

    /// Bound `U07` private `ken.staged-byte-inventory/v1` digest.
    #[must_use]
    pub fn staged_inventory_digest(&self) -> &str {
        &self.staged_inventory_digest
    }

    /// `true` iff the child's parent link satisfied the configured [`ChildParentLinkPolicy`].
    #[must_use]
    pub const fn parent_link_authorized(&self) -> bool {
        self.parent_link_authorized
    }

    /// Observed v2 `offline_complete` capability on the staged child.
    #[must_use]
    pub const fn offline_complete(&self) -> bool {
        self.offline_complete
    }

    /// Observed v2 `parent_replay_available` capability on the staged child.
    #[must_use]
    pub const fn parent_replay_available(&self) -> bool {
        self.parent_replay_available
    }
}

/// Errors produced when inspecting child carrier inventory or verifying a detached
/// `ken.release-decision/v1` against released child bytes (`PR07`, `T14`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildReleaseBindingError {
    /// Detached release decision did not grant `Allow`.
    #[error("release decision verdict {verdict:?} does not authorize child delivery")]
    NotAllowed {
        /// Observed non-Allow verdict.
        verdict: ReleaseVerdict,
    },
    /// Decision lacked a verified staged byte subject binding.
    #[error("release decision lacks a fully staged byte subject binding")]
    MissingStagedSubject,
    /// Emitted bytes disagreed with the decision's exact final byte digest or length.
    #[error(
        "released child bytes disagreed with detached decision: expected {expected_len} bytes ({expected_sha256}), observed {actual_len} bytes ({actual_sha256})"
    )]
    ExactBytesMismatch {
        /// Expected lowercase SHA-256 hex digest from the detached decision.
        expected_sha256: String,
        /// Actual SHA-256 hex digest of the emitted bytes.
        actual_sha256: String,
        /// Expected byte length from the detached decision.
        expected_len: usize,
        /// Actual byte length of the emitted bytes.
        actual_len: usize,
    },
    /// Decision bound a different investigation `artifactDigest` (e.g. parent approval reuse).
    #[error("decision artifact digest {actual} disagreed with expected child artifact {expected}")]
    ArtifactDigestMismatch {
        /// Expected child `artifactDigest`.
        expected: String,
        /// Artifact digest bound on the decision.
        actual: String,
    },
    /// Decision bound a different carrier format (e.g. `.ken` approval reused for `.html`).
    #[error("decision carrier kind {actual:?} disagreed with expected {expected:?}")]
    CarrierKindMismatch {
        /// Expected carrier format family.
        expected: StagedCarrierKind,
        /// Carrier format bound on the decision.
        actual: StagedCarrierKind,
    },
    /// Parent link binding on the child or decision failed policy verification.
    #[error("parent link binding mismatch: expected {expected:?}, observed {actual:?}")]
    ParentLinkMismatch {
        /// Expected parent artifact digest, if any.
        expected: Option<String>,
        /// Observed parent artifact digest, if any.
        actual: Option<String>,
    },
    /// Child scenario, overlay, or branch receipt provenance disagreed with decision bindings.
    #[error("child provenance mismatch on {field}: expected {expected:?}, observed {actual:?}")]
    ProvenanceBindingMismatch {
        /// Provenance field name.
        field: &'static str,
        /// Expected binding value.
        expected: Option<String>,
        /// Observed binding value.
        actual: Option<String>,
    },
    /// Child bundle structure or release status violated child-gate invariants.
    #[error("invalid child bundle for managed publication: {detail}")]
    InvalidChildBundle {
        /// Actionable structural failure detail.
        detail: String,
    },
    /// Committed delivery intent or store audit record was missing or inconsistent.
    #[error("committed child delivery audit failed ({field}): {detail}")]
    CommittedAuditFailed {
        /// Audit field or table name.
        field: &'static str,
        /// Actionable audit mismatch detail.
        detail: String,
    },
    /// Canonical JCS framing failed.
    #[error("canonical child inventory encoding failed: {0}")]
    Canon(#[from] CanonError),
}

/// Inventories the final shell, inherited evidence, stable references, and overlay of a
/// staged child carrier and checks its parent link against `parent_link_policy` (`PR07`).
///
/// # Errors
///
/// Returns [`ChildReleaseBindingError`] if the child lacks valid branch provenance,
/// disagrees with `staged_candidate`, or fails `parent_link_policy`.
pub fn inspect_child_carrier_inventory(
    staged_child: &StagedChildInvestigation,
    staged_candidate: &StagedPublicationCandidate,
    parent_link_policy: &ChildParentLinkPolicy,
) -> Result<ChildCarrierInventory, ChildReleaseBindingError> {
    verify_child_staging_status(staged_child)?;
    let parent_digest = verify_child_branch_parent(staged_child, parent_link_policy)?;
    let (stable_references, overlay_entry_path, overlay_target_count) =
        extract_and_verify_child_provenance(staged_child, &parent_digest)?;

    let staged_inv = staged_candidate.inventory();
    if staged_inv.artifact_digest() != staged_child.bundle().artifact_digest() {
        return Err(ChildReleaseBindingError::ArtifactDigestMismatch {
            expected: staged_child.bundle().artifact_digest().to_owned(),
            actual: staged_inv.artifact_digest().to_owned(),
        });
    }

    let inherited_evidence = collect_inherited_evidence(staged_child);
    let shell_binding = ChildShellBinding {
        carrier_kind: staged_inv.carrier_kind(),
        final_byte_len: staged_inv.final_byte_len(),
        final_file_sha256: staged_inv.final_file_sha256().to_owned(),
        carrier_sha256: staged_inv.carrier_sha256().to_owned(),
        distribution_digest: staged_inv.distribution_digest().to_owned(),
        shell_digest: staged_inv.shell_digest().map(ToOwned::to_owned),
        wasm_build_sha256: staged_inv.wasm_build_sha256().map(ToOwned::to_owned),
        renderer_binding_digest: staged_inv.renderer_binding_digest().to_owned(),
    };

    let inventory_digest = compute_child_inventory_digest(
        &stable_references,
        &inherited_evidence,
        &overlay_entry_path,
        overlay_target_count,
        &shell_binding,
        staged_inv.inventory_digest(),
        staged_child.capabilities().offline_complete,
        staged_child.capabilities().parent_replay_available,
    )?;

    Ok(ChildCarrierInventory {
        inventory_digest,
        stable_references,
        inherited_evidence,
        overlay_entry_path,
        overlay_target_count,
        shell_binding,
        staged_inventory_digest: staged_inv.inventory_digest().to_owned(),
        parent_link_authorized: true,
        offline_complete: staged_child.capabilities().offline_complete,
        parent_replay_available: staged_child.capabilities().parent_replay_available,
    })
}

/// Independently verifies that a detached `ken.release-decision/v1` grants `Allow` for the
/// exact `emitted_bytes`, `expected_artifact_digest`, `expected_carrier_kind`, and
/// `expected_parent_artifact_digest` (`RFC 13` §5, `PR07`).
///
/// # Errors
///
/// Returns [`ChildReleaseBindingError`] if the decision is not `Allow`, lacks a staged
/// byte subject, or mismatches the emitted bytes, artifact digest, carrier kind, or parent link.
pub fn verify_detached_child_decision(
    decision: &ReleaseDecision,
    emitted_bytes: &[u8],
    expected_artifact_digest: &str,
    expected_carrier_kind: StagedCarrierKind,
    expected_parent_artifact_digest: Option<&str>,
) -> Result<(), ChildReleaseBindingError> {
    if decision.verdict() != ReleaseVerdict::Allow {
        return Err(ChildReleaseBindingError::NotAllowed {
            verdict: decision.verdict(),
        });
    }
    let Some(staged) = decision.staged_subject() else {
        return Err(ChildReleaseBindingError::MissingStagedSubject);
    };
    if staged.carrier_kind != expected_carrier_kind {
        return Err(ChildReleaseBindingError::CarrierKindMismatch {
            expected: expected_carrier_kind,
            actual: staged.carrier_kind,
        });
    }
    if staged.artifact_digest != expected_artifact_digest {
        return Err(ChildReleaseBindingError::ArtifactDigestMismatch {
            expected: expected_artifact_digest.to_owned(),
            actual: staged.artifact_digest.clone(),
        });
    }
    let actual_sha = sha256_hex(emitted_bytes);
    if emitted_bytes.len() != staged.final_byte_len || actual_sha != staged.final_byte_digest {
        return Err(ChildReleaseBindingError::ExactBytesMismatch {
            expected_sha256: staged.final_byte_digest.clone(),
            actual_sha256: actual_sha,
            expected_len: staged.final_byte_len,
            actual_len: emitted_bytes.len(),
        });
    }

    let Some(source) = decision.source_identities() else {
        return Err(ChildReleaseBindingError::ProvenanceBindingMismatch {
            field: "sourceIdentities",
            expected: expected_parent_artifact_digest.map(ToOwned::to_owned),
            actual: None,
        });
    };
    if source.parent_artifact_digest.as_deref() != expected_parent_artifact_digest {
        return Err(ChildReleaseBindingError::ParentLinkMismatch {
            expected: expected_parent_artifact_digest.map(ToOwned::to_owned),
            actual: source.parent_artifact_digest.clone(),
        });
    }

    verify_branch_provenance_presence(source, expected_parent_artifact_digest.is_some())
}

fn verify_branch_provenance_presence(
    source: &super::super::decision::SourceIdentitiesBinding,
    expect_branch_provenance: bool,
) -> Result<(), ChildReleaseBindingError> {
    let fields = [
        ("scenarioDigest", source.scenario_digest.as_deref()),
        ("overlayDigest", source.overlay_digest.as_deref()),
        (
            "branchReceiptDigest",
            source.branch_receipt_digest.as_deref(),
        ),
    ];
    for (name, value) in fields {
        if expect_branch_provenance && value.is_none() {
            return Err(ChildReleaseBindingError::ProvenanceBindingMismatch {
                field: name,
                expected: Some("<required-branch-digest>".to_owned()),
                actual: None,
            });
        }
        if !expect_branch_provenance && value.is_some() {
            return Err(ChildReleaseBindingError::ProvenanceBindingMismatch {
                field: name,
                expected: None,
                actual: value.map(ToOwned::to_owned),
            });
        }
    }
    Ok(())
}

fn verify_child_staging_status(
    staged_child: &StagedChildInvestigation,
) -> Result<(), ChildReleaseBindingError> {
    if staged_child.release_status() != ChildReleaseStatus::PrivateStagingOnlyNoGrant
        || staged_child.publication_grant_inherited()
    {
        return Err(ChildReleaseBindingError::InvalidChildBundle {
            detail: "staged child violated non-inheritable private staging invariant".to_owned(),
        });
    }
    Ok(())
}

fn verify_child_branch_parent(
    staged_child: &StagedChildInvestigation,
    policy: &ChildParentLinkPolicy,
) -> Result<String, ChildReleaseBindingError> {
    let bundle = staged_child.bundle();
    if bundle.manifest.kind != BundleKindV2::Branch {
        return Err(ChildReleaseBindingError::InvalidChildBundle {
            detail: format!(
                "expected Branch bundle for replayable child, found {:?}",
                bundle.manifest.kind
            ),
        });
    }
    let Some(parent_ref) = &bundle.manifest.parent else {
        return Err(ChildReleaseBindingError::InvalidChildBundle {
            detail: "replayable child manifest is missing parent reference".to_owned(),
        });
    };
    let parent_digest = parent_ref.parent_artifact_digest.clone();
    if staged_child.dependency_inventory().parent_artifact_digest != parent_digest {
        return Err(ChildReleaseBindingError::ParentLinkMismatch {
            expected: Some(parent_digest),
            actual: Some(
                staged_child
                    .dependency_inventory()
                    .parent_artifact_digest
                    .clone(),
            ),
        });
    }

    if let Some(EntryResolutionV2::Embedded { bytes, .. }) =
        bundle.resolve_singleton_role(BundleRoleV2::ParentManifest)
    {
        let embedded_parent =
            parse_manifest_v2_bytes(bytes, BundleLimitsV2::default()).map_err(|err| {
                ChildReleaseBindingError::InvalidChildBundle {
                    detail: format!("embedded parentManifest failed parsing: {err}"),
                }
            })?;
        if embedded_parent.artifact_digest != parent_digest {
            return Err(ChildReleaseBindingError::ParentLinkMismatch {
                expected: Some(parent_digest),
                actual: Some(embedded_parent.artifact_digest),
            });
        }
        if embedded_parent.kind != BundleKindV2::Baseline || embedded_parent.parent.is_some() {
            return Err(ChildReleaseBindingError::InvalidChildBundle {
                detail: "embedded parentManifest is not an observed Baseline parent".to_owned(),
            });
        }
        verify_child_auxiliary_entries_belong_to_parent(bundle, &embedded_parent)?;
    } else if bundle
        .manifest
        .entries
        .iter()
        .any(|e| e.role == BundleRoleV2::Auxiliary)
    {
        return Err(ChildReleaseBindingError::InvalidChildBundle {
            detail: "child bundle without embedded parentManifest must not carry auxiliary blobs"
                .to_owned(),
        });
    }

    match policy {
        ChildParentLinkPolicy::Forbidden => Err(ChildReleaseBindingError::ParentLinkMismatch {
            expected: None,
            actual: Some(parent_digest),
        }),
        ChildParentLinkPolicy::AuthorizedParent {
            expected_parent_artifact_digest,
            authorized_relationship,
        } => {
            if authorized_relationship.trim().is_empty() {
                return Err(ChildReleaseBindingError::InvalidChildBundle {
                    detail: "authorized_relationship must be non-empty".to_owned(),
                });
            }
            if parent_digest != *expected_parent_artifact_digest {
                return Err(ChildReleaseBindingError::ParentLinkMismatch {
                    expected: Some(expected_parent_artifact_digest.clone()),
                    actual: Some(parent_digest),
                });
            }
            Ok(parent_digest)
        }
    }
}

fn verify_child_auxiliary_entries_belong_to_parent(
    child_bundle: &crate::v2::PortableBundleV2,
    parent_manifest: &crate::v2::BundleManifestV2,
) -> Result<(), ChildReleaseBindingError> {
    let parent_semantic_digests: BTreeSet<(&str, u64)> = parent_manifest
        .entries
        .iter()
        .filter(|e| e.role.is_required_for_parent_replay())
        .map(|e| (e.sha256.as_str(), e.size_bytes))
        .collect();
    for entry in &child_bundle.manifest.entries {
        if entry.role == BundleRoleV2::Auxiliary
            && !parent_semantic_digests.contains(&(entry.sha256.as_str(), entry.size_bytes))
        {
            return Err(ChildReleaseBindingError::InvalidChildBundle {
                detail: format!(
                    "child auxiliary entry {:?} is not a required semantic entry of parentManifest",
                    entry.path
                ),
            });
        }
    }
    Ok(())
}

fn extract_and_verify_child_provenance(
    staged_child: &StagedChildInvestigation,
    parent_digest: &str,
) -> Result<(ChildStableReferences, String, usize), ChildReleaseBindingError> {
    let bundle = staged_child.bundle();
    let Some(EntryResolutionV2::Embedded {
        entry: overlay_entry,
        bytes: overlay_bytes,
    }) = bundle.resolve_singleton_role(BundleRoleV2::AssertionOverlay)
    else {
        return Err(ChildReleaseBindingError::InvalidChildBundle {
            detail: "replayable child lacks embedded assertionOverlay".to_owned(),
        });
    };
    let overlay_str = std::str::from_utf8(overlay_bytes).map_err(|_| {
        ChildReleaseBindingError::InvalidChildBundle {
            detail: "embedded assertionOverlay is not valid UTF-8".to_owned(),
        }
    })?;
    let overlay = parse_assertion_overlay_json(overlay_str).map_err(|err| {
        ChildReleaseBindingError::InvalidChildBundle {
            detail: format!("invalid assertionOverlay: {err}"),
        }
    })?;
    let overlay_digest = compute_assertion_overlay_digest(&overlay).map_err(|err| {
        ChildReleaseBindingError::InvalidChildBundle {
            detail: format!("failed hashing assertionOverlay: {err}"),
        }
    })?;

    let Some(EntryResolutionV2::Embedded {
        bytes: receipt_bytes,
        ..
    }) = bundle.resolve_singleton_role(BundleRoleV2::BranchReceipt)
    else {
        return Err(ChildReleaseBindingError::InvalidChildBundle {
            detail: "replayable child lacks embedded branchReceipt".to_owned(),
        });
    };
    let receipt = decode_branch_receipt_json(receipt_bytes).map_err(|err| {
        ChildReleaseBindingError::InvalidChildBundle {
            detail: format!("invalid branchReceipt: {err}"),
        }
    })?;
    let branch_receipt_digest = compute_branch_receipt_digest_hex(&receipt).map_err(|err| {
        ChildReleaseBindingError::InvalidChildBundle {
            detail: format!("failed hashing branchReceipt: {err}"),
        }
    })?;

    verify_receipt_matches_overlay_and_parent(&receipt, &overlay, &overlay_digest, parent_digest)?;

    let refs = ChildStableReferences {
        child_artifact_digest: bundle.artifact_digest().to_owned(),
        parent_artifact_digest: parent_digest.to_owned(),
        base_cut_digest: receipt.base_cut_digest,
        baseline_derivation_digest: receipt.baseline_derivation_digest,
        scenario_id: receipt.scenario_id,
        scenario_digest: receipt.scenario_digest,
        overlay_digest,
        branch_receipt_digest,
        footprint_digest: receipt.footprint_digest,
        coverage_decision_digest: receipt.coverage_decision_digest,
    };
    Ok((refs, overlay_entry.path.clone(), overlay.targets().len()))
}

fn verify_receipt_matches_overlay_and_parent(
    receipt: &ken_delta::BranchReceipt,
    overlay: &ken_history::AssertionOverlay,
    overlay_digest: &str,
    parent_digest: &str,
) -> Result<(), ChildReleaseBindingError> {
    if !receipt.is_counterfactual {
        return Err(ChildReleaseBindingError::InvalidChildBundle {
            detail: "branchReceipt must declare isCounterfactual = true".to_owned(),
        });
    }
    if receipt.parent_artifact_digest != parent_digest {
        return Err(ChildReleaseBindingError::ParentLinkMismatch {
            expected: Some(parent_digest.to_owned()),
            actual: Some(receipt.parent_artifact_digest.clone()),
        });
    }
    if receipt.scenario_id != overlay.scenario_id() {
        return Err(ChildReleaseBindingError::ProvenanceBindingMismatch {
            field: "scenarioId",
            expected: Some(overlay.scenario_id().to_owned()),
            actual: Some(receipt.scenario_id.clone()),
        });
    }
    if receipt.overlay_digest != overlay_digest {
        return Err(ChildReleaseBindingError::ProvenanceBindingMismatch {
            field: "overlayDigest",
            expected: Some(overlay_digest.to_owned()),
            actual: Some(receipt.overlay_digest.clone()),
        });
    }
    if receipt.base_cut_digest != overlay.binding().base_cut_digest {
        return Err(ChildReleaseBindingError::ProvenanceBindingMismatch {
            field: "baseCutDigest",
            expected: Some(overlay.binding().base_cut_digest.clone()),
            actual: Some(receipt.base_cut_digest.clone()),
        });
    }
    Ok(())
}

fn collect_inherited_evidence(
    staged_child: &StagedChildInvestigation,
) -> Vec<ChildInheritedEvidenceEntry> {
    staged_child
        .dependency_inventory()
        .entries
        .iter()
        .filter(|e| {
            matches!(
                e.disposition,
                ChildDependencyDisposition::SharedDeduplicated
                    | ChildDependencyDisposition::InheritedParentBaselineOnly
                    | ChildDependencyDisposition::ExternalReferenceOnly
            ) || matches!(
                e.role,
                BundleRoleV2::PinnedInput
                    | BundleRoleV2::BaselineInput
                    | BundleRoleV2::BaselineReceipt
                    | BundleRoleV2::ParentManifest
            )
        })
        .map(|e| ChildInheritedEvidenceEntry {
            role: e.role,
            path: e.path.clone(),
            size_bytes: e.size_bytes,
            sha256: e.sha256.clone(),
            disposition: e.disposition,
        })
        .collect()
}

#[expect(
    clippy::too_many_arguments,
    reason = "hashes all canonical child carrier inventory components under one domain separator"
)]
fn compute_child_inventory_digest(
    refs: &ChildStableReferences,
    inherited: &[ChildInheritedEvidenceEntry],
    overlay_entry_path: &str,
    overlay_target_count: usize,
    shell: &ChildShellBinding,
    staged_inventory_digest: &str,
    offline_complete: bool,
    parent_replay_available: bool,
) -> Result<String, ChildReleaseBindingError> {
    let inherited_json: Vec<serde_json::Value> = inherited
        .iter()
        .map(|e| {
            json!({
                "disposition": format!("{:?}", e.disposition),
                "path": e.path,
                "role": e.role.as_str(),
                "sha256": e.sha256,
                "sizeBytes": e.size_bytes,
            })
        })
        .collect();
    let payload = json!({
        "baseCutDigest": refs.base_cut_digest,
        "baselineDerivationDigest": refs.baseline_derivation_digest,
        "branchReceiptDigest": refs.branch_receipt_digest,
        "carrierKind": shell.carrier_kind.as_str(),
        "carrierSha256": shell.carrier_sha256,
        "childArtifactDigest": refs.child_artifact_digest,
        "coverageDecisionDigest": refs.coverage_decision_digest,
        "distributionDigest": shell.distribution_digest,
        "finalByteLen": shell.final_byte_len,
        "finalFileSha256": shell.final_file_sha256,
        "footprintDigest": refs.footprint_digest,
        "inheritedEvidence": inherited_json,
        "offlineComplete": offline_complete,
        "overlayDigest": refs.overlay_digest,
        "overlayEntryPath": overlay_entry_path,
        "overlayTargetCount": overlay_target_count,
        "parentArtifactDigest": refs.parent_artifact_digest,
        "parentReplayAvailable": parent_replay_available,
        "rendererBindingDigest": shell.renderer_binding_digest,
        "scenarioDigest": refs.scenario_digest,
        "scenarioId": refs.scenario_id,
        "shellDigest": shell.shell_digest,
        "stagedInventoryDigest": staged_inventory_digest,
        "version": CHILD_CARRIER_INVENTORY_VERSION,
        "wasmBuildSha256": shell.wasm_build_sha256,
    });
    Ok(domain_digest_hex(CHILD_CARRIER_INVENTORY_DOMAIN, &payload)?)
}
