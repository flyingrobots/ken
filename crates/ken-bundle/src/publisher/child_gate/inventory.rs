//! Child carrier inventory, parent-link policy enforcement, and detached
//! `ken.release-decision/v1` exact-byte binding verification (`RFC 13` §4–§5, `PR07`, `T14`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, decode_strict_json, domain_digest_hex};
use ken_catalog::CheckedCatalogPair;
use ken_compiler::{QueryIr, QueryNode, query_ir_digest_hex, validate_ir};
use ken_delta::{compute_branch_receipt_digest_hex, decode_branch_receipt_json};
use ken_exec::DerivationReceipt;
use ken_history::{compute_assertion_overlay_digest, parse_assertion_overlay_json};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::child::{ChildDependencyDisposition, ChildReleaseStatus, StagedChildInvestigation};
use crate::v2::{
    BundleKindV2, BundleLimitsV2, BundleRoleV2, EntryResolutionV2, parse_manifest_v2_bytes,
    sha256_hex,
};

use super::super::authority::{ReleaseAuthRequest, ReleaseVerdict};
use super::super::classifier::{CandidateQuerySpec, SurfaceAttachment};
use super::super::decision::ReleaseDecision;
use super::super::inventory::{SourceFieldRef, SurfaceKind};
use super::super::policy::ReleasePolicy;
use super::super::staging::{
    RendererApproval, StagedCarrierKind, StagedPublicationCandidate, StagingLimits,
};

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

/// Allowed wrapper metadata keys on structured JSON input documents carrying a `"rows"` array.
const KNOWN_INPUT_WRAPPER_KEYS: [&str; 9] = [
    "relation",
    "table",
    "cutDigest",
    "cut_digest",
    "schemaDigest",
    "schema_digest",
    "version",
    "rowCount",
    "row_count",
];

/// Allowed wrapper metadata keys on `ExpectedResult` JSON documents carrying a `"rows"` array.
const KNOWN_RESULT_WRAPPER_KEYS: [&str; 9] = [
    "version",
    "resultDigest",
    "result_digest",
    "rowCount",
    "row_count",
    "rows",
    "relation",
    "table",
    "columns",
];

/// Allowed top-level keys on `ExpectedLineage` JSON documents.
const KNOWN_LINEAGE_TOP_KEYS: [&str; 4] = ["version", "rowCount", "rows", "refs"];

/// Allowed per-row keys on `ExpectedLineage` row objects.
const KNOWN_LINEAGE_ROW_KEYS: [&str; 3] = ["ordinal", "evidenceRefs", "refs"];

/// Allowed wrapper metadata keys on `ExpectedExplanation` JSON documents carrying a `"rows"` array.
const KNOWN_EXPLANATION_WRAPPER_KEYS: [&str; 5] =
    ["version", "rows", "relation", "table", "rowCount"];

/// Derives disclosure-augmented [`CandidateQuerySpec`]s covering every inherited evidence,
/// input, overlay, receipt, embedded query, and parent-baseline auxiliary surface carried by
/// a replayable child investigation (`RFC 13` §5, `PR07`, `T14`).
///
/// Fails closed if any inherited surface is external/unreadable, exceeds configured entry
/// limits, fails strict JSON/JSONL parsing, references an unknown or out-of-scope relation,
/// or contains unrecognized/unclassifiable fields.
pub(crate) fn augment_replayable_child_candidate_queries(
    staged_child: &StagedChildInvestigation,
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_queries: &[CandidateQuerySpec],
    staging_limits: &StagingLimits,
) -> Result<Vec<CandidateQuerySpec>, String> {
    verify_child_staging_status(staged_child).map_err(|err| err.to_string())?;
    let bundle = staged_child.bundle();
    if bundle.manifest.kind != BundleKindV2::Branch || bundle.manifest.parent.is_none() {
        return Err(
            "replayable child carrier must be a Branch bundle with a parent reference".to_owned(),
        );
    }

    let mut steps_remaining = policy
        .analysis_limits()
        .max_work_steps
        .min(staging_limits.max_work_steps)
        .max(1);

    let mut candidate_relations = BTreeSet::new();
    let mut query_scanned_relations = BTreeSet::new();
    let mut existing_query_digests = BTreeSet::new();
    for spec in candidate_queries {
        collect_query_scan_relations(&spec.query.root, &mut query_scanned_relations);
        let digest = query_ir_digest_hex(&spec.query)
            .map_err(|err| format!("failed hashing candidate query IR: {err}"))?;
        existing_query_digests.insert(digest);
    }
    candidate_relations.extend(query_scanned_relations.iter().cloned());

    let mut extra_queries: Vec<QueryIr> = Vec::new();
    inspect_embedded_child_query(
        bundle,
        catalog_pair,
        staging_limits,
        &mut existing_query_digests,
        &mut query_scanned_relations,
        &mut candidate_relations,
        &mut extra_queries,
    )?;
    inspect_embedded_child_overlay_and_receipts(
        bundle,
        catalog_pair,
        policy,
        staging_limits,
        &mut candidate_relations,
    )?;
    let parent_roles_by_digest = extract_parent_manifest_role_index(bundle, staging_limits)?;

    let mut derived_field_sets: Vec<(String, BTreeSet<SourceFieldRef>)> = Vec::new();
    for entry in &bundle.manifest.entries {
        consume_budget_step(&mut steps_remaining, &entry.path)?;
        let Some(EntryResolutionV2::Embedded { bytes, .. }) = bundle.resolve_path(&entry.path)
        else {
            return Err(format!(
                "inherited child entry {:?} ({:?}) is not embedded and cannot be classified",
                entry.path, entry.role
            ));
        };
        if bytes.len() > staging_limits.bundle.max_entry_bytes {
            return Err(format!(
                "inherited child entry {:?} exceeds max_entry_bytes ({} > {})",
                entry.path,
                bytes.len(),
                staging_limits.bundle.max_entry_bytes
            ));
        }

        inspect_child_entry_for_inherited_fields(
            entry,
            bytes,
            catalog_pair,
            policy,
            auth_request,
            &candidate_relations,
            &query_scanned_relations,
            &parent_roles_by_digest,
            &mut existing_query_digests,
            &mut extra_queries,
            &mut derived_field_sets,
            &mut steps_remaining,
        )?;
    }

    let mut effective_queries = candidate_queries.to_vec();
    attach_inherited_surfaces(&mut effective_queries, derived_field_sets);
    append_extra_embedded_queries(&mut effective_queries, extra_queries);
    Ok(effective_queries)
}

fn inspect_embedded_child_query(
    bundle: &crate::v2::PortableBundleV2,
    catalog_pair: &CheckedCatalogPair,
    staging_limits: &StagingLimits,
    existing_query_digests: &mut BTreeSet<String>,
    query_scanned_relations: &mut BTreeSet<String>,
    candidate_relations: &mut BTreeSet<String>,
    extra_queries: &mut Vec<QueryIr>,
) -> Result<(), String> {
    let Some(EntryResolutionV2::Embedded { entry, bytes }) =
        bundle.resolve_singleton_role(BundleRoleV2::Query)
    else {
        return Err("replayable child lacks embedded query entry".to_owned());
    };
    if bytes.len() > staging_limits.bundle.max_entry_bytes {
        return Err(format!(
            "embedded child query {:?} exceeds max_entry_bytes",
            entry.path
        ));
    }
    parse_and_register_embedded_query(
        &entry.path,
        bytes,
        catalog_pair,
        existing_query_digests,
        query_scanned_relations,
        candidate_relations,
        extra_queries,
    )
}

fn parse_and_register_embedded_query(
    path: &str,
    bytes: &[u8],
    catalog_pair: &CheckedCatalogPair,
    existing_query_digests: &mut BTreeSet<String>,
    query_scanned_relations: &mut BTreeSet<String>,
    candidate_relations: &mut BTreeSet<String>,
    extra_queries: &mut Vec<QueryIr>,
) -> Result<(), String> {
    let val = decode_strict_json(bytes)
        .map_err(|err| format!("embedded query {path:?} failed strict JSON decoding: {err}"))?;
    let query: QueryIr = serde_json::from_value(val)
        .map_err(|err| format!("embedded query {path:?} is not a valid QueryIr: {err}"))?;
    validate_ir(&query)
        .map_err(|err| format!("embedded query {path:?} failed QueryIr validation: {err}"))?;

    let mut rels = BTreeSet::new();
    collect_query_scan_relations(&query.root, &mut rels);
    for rel in &rels {
        if catalog_pair.relation_evidence(rel).is_none() {
            return Err(format!(
                "embedded query {path:?} references unknown catalog relation {rel:?}"
            ));
        }
    }
    query_scanned_relations.extend(rels.iter().cloned());
    candidate_relations.extend(rels);

    let digest = query_ir_digest_hex(&query)
        .map_err(|err| format!("failed hashing embedded query {path:?}: {err}"))?;
    if existing_query_digests.insert(digest) {
        extra_queries.push(query);
    }
    Ok(())
}

fn inspect_embedded_child_overlay_and_receipts(
    bundle: &crate::v2::PortableBundleV2,
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    staging_limits: &StagingLimits,
    candidate_relations: &mut BTreeSet<String>,
) -> Result<(), String> {
    let Some(EntryResolutionV2::Embedded { entry, bytes }) =
        bundle.resolve_singleton_role(BundleRoleV2::AssertionOverlay)
    else {
        return Err("replayable child lacks embedded assertionOverlay".to_owned());
    };
    if bytes.len() > staging_limits.bundle.max_entry_bytes {
        return Err(format!(
            "embedded assertionOverlay {:?} exceeds max_entry_bytes",
            entry.path
        ));
    }
    let overlay_str = std::str::from_utf8(bytes)
        .map_err(|_| "embedded assertionOverlay is not valid UTF-8".to_owned())?;
    let overlay = parse_assertion_overlay_json(overlay_str)
        .map_err(|err| format!("invalid embedded assertionOverlay: {err}"))?;
    let overlay_rel = &overlay.binding().relation;
    if catalog_pair.relation_evidence(overlay_rel).is_none() {
        return Err(format!(
            "embedded assertionOverlay references unknown catalog relation {overlay_rel:?}"
        ));
    }
    if !policy.spec().permitted_cut_scopes.contains(overlay_rel) {
        return Err(format!(
            "embedded assertionOverlay relation {overlay_rel:?} is not permitted by release policy"
        ));
    }
    candidate_relations.insert(overlay_rel.clone());

    let Some(EntryResolutionV2::Embedded {
        entry: br_entry,
        bytes: br_bytes,
    }) = bundle.resolve_singleton_role(BundleRoleV2::BaselineReceipt)
    else {
        return Err("replayable child lacks embedded baselineReceipt".to_owned());
    };
    if br_bytes.len() > staging_limits.bundle.max_entry_bytes {
        return Err(format!(
            "embedded baselineReceipt {:?} exceeds max_entry_bytes",
            br_entry.path
        ));
    }
    let br_val = decode_strict_json(br_bytes)
        .map_err(|err| format!("embedded baselineReceipt failed strict JSON decoding: {err}"))?;
    let baseline_receipt: DerivationReceipt = serde_json::from_value(br_val)
        .map_err(|err| format!("invalid embedded baselineReceipt: {err}"))?;
    for scope in &baseline_receipt.authorized_scope {
        if catalog_pair.relation_evidence(scope).is_none() {
            return Err(format!(
                "embedded baselineReceipt references unknown catalog scope {scope:?}"
            ));
        }
        if !policy.spec().permitted_cut_scopes.contains(scope) {
            return Err(format!(
                "embedded baselineReceipt scope {scope:?} is not permitted by release policy"
            ));
        }
        candidate_relations.insert(scope.clone());
    }

    let Some(EntryResolutionV2::Embedded {
        bytes: rcpt_bytes, ..
    }) = bundle.resolve_singleton_role(BundleRoleV2::BranchReceipt)
    else {
        return Err("replayable child lacks embedded branchReceipt".to_owned());
    };
    let branch_receipt = decode_branch_receipt_json(rcpt_bytes)
        .map_err(|err| format!("invalid embedded branchReceipt: {err}"))?;
    if !branch_receipt.is_counterfactual {
        return Err("embedded branchReceipt must declare isCounterfactual = true".to_owned());
    }
    Ok(())
}

fn extract_parent_manifest_role_index(
    bundle: &crate::v2::PortableBundleV2,
    staging_limits: &StagingLimits,
) -> Result<BTreeMap<(String, u64), Vec<BundleRoleV2>>, String> {
    let mut index: BTreeMap<(String, u64), Vec<BundleRoleV2>> = BTreeMap::new();
    let Some(res) = bundle.resolve_singleton_role(BundleRoleV2::ParentManifest) else {
        return Ok(index);
    };
    let EntryResolutionV2::Embedded { bytes, .. } = res else {
        return Err("embedded parentManifest is external and cannot be verified".to_owned());
    };
    let parent_manifest = parse_manifest_v2_bytes(bytes, staging_limits.bundle)
        .map_err(|err| format!("embedded parentManifest failed parsing: {err}"))?;
    if parent_manifest.kind != BundleKindV2::Baseline || parent_manifest.parent.is_some() {
        return Err("embedded parentManifest is not an observed Baseline parent".to_owned());
    }
    for entry in &parent_manifest.entries {
        if entry.role.is_required_for_parent_replay() {
            index
                .entry((entry.sha256.clone(), entry.size_bytes))
                .or_default()
                .push(entry.role);
        }
    }
    Ok(index)
}

#[expect(
    clippy::too_many_arguments,
    reason = "dispatches every child bundle entry role into fail-closed inherited field extraction"
)]
fn inspect_child_entry_for_inherited_fields(
    entry: &crate::v2::BundleEntryV2,
    bytes: &[u8],
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    parent_roles_by_digest: &BTreeMap<(String, u64), Vec<BundleRoleV2>>,
    existing_query_digests: &mut BTreeSet<String>,
    extra_queries: &mut Vec<QueryIr>,
    derived_field_sets: &mut Vec<(String, BTreeSet<SourceFieldRef>)>,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    match entry.role {
        BundleRoleV2::PinnedInput | BundleRoleV2::BaselineInput => {
            let fields = extract_input_entry_fields(
                &entry.path,
                bytes,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                steps_remaining,
            )?;
            if !fields.is_empty() {
                derived_field_sets.push((entry.path.clone(), fields));
            }
        }
        BundleRoleV2::ExpectedResult => {
            let fields = extract_result_entry_fields(
                &entry.path,
                bytes,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                steps_remaining,
            )?;
            if !fields.is_empty() {
                derived_field_sets.push((entry.path.clone(), fields));
            }
        }
        BundleRoleV2::ExpectedLineage => {
            validate_lineage_entry(&entry.path, bytes, steps_remaining)?;
        }
        BundleRoleV2::ExpectedExplanation => {
            let fields = extract_explanation_entry_fields(
                &entry.path,
                bytes,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                steps_remaining,
            )?;
            if !fields.is_empty() {
                derived_field_sets.push((entry.path.clone(), fields));
            }
        }
        BundleRoleV2::Auxiliary => {
            let key = (entry.sha256.clone(), entry.size_bytes);
            let Some(parent_roles) = parent_roles_by_digest.get(&key) else {
                return Err(format!(
                    "auxiliary entry {:?} is not a required semantic entry of parentManifest",
                    entry.path
                ));
            };
            let mut local_scanned = query_scanned_relations.clone();
            let mut local_candidates = candidate_relations.clone();
            for parent_role in parent_roles {
                inspect_auxiliary_by_parent_role(
                    &entry.path,
                    *parent_role,
                    bytes,
                    catalog_pair,
                    policy,
                    auth_request,
                    &mut local_candidates,
                    &mut local_scanned,
                    existing_query_digests,
                    extra_queries,
                    derived_field_sets,
                    steps_remaining,
                )?;
            }
        }
        BundleRoleV2::Query
        | BundleRoleV2::AssertionOverlay
        | BundleRoleV2::BaselineReceipt
        | BundleRoleV2::BranchReceipt
        | BundleRoleV2::ParentManifest => {}
        BundleRoleV2::BaseCatalog
        | BundleRoleV2::EvidenceCatalog
        | BundleRoleV2::NumericProfile
        | BundleRoleV2::ExecutionProfile
        | BundleRoleV2::ResolutionProfile
        | BundleRoleV2::CoverageManifest
        | BundleRoleV2::CoverageDecision
        | BundleRoleV2::TrustSnapshot => {
            validate_json_object_entry(&entry.path, bytes)?;
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "classifies parent-baseline auxiliary blob according to its verified parent role"
)]
fn inspect_auxiliary_by_parent_role(
    path: &str,
    parent_role: BundleRoleV2,
    bytes: &[u8],
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &mut BTreeSet<String>,
    query_scanned_relations: &mut BTreeSet<String>,
    existing_query_digests: &mut BTreeSet<String>,
    extra_queries: &mut Vec<QueryIr>,
    derived_field_sets: &mut Vec<(String, BTreeSet<SourceFieldRef>)>,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    match parent_role {
        BundleRoleV2::PinnedInput | BundleRoleV2::BaselineInput => {
            let fields = extract_input_entry_fields(
                path,
                bytes,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                steps_remaining,
            )?;
            if !fields.is_empty() {
                derived_field_sets.push((path.to_owned(), fields));
            }
        }
        BundleRoleV2::ExpectedResult => {
            let fields = extract_result_entry_fields(
                path,
                bytes,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                steps_remaining,
            )?;
            if !fields.is_empty() {
                derived_field_sets.push((path.to_owned(), fields));
            }
        }
        BundleRoleV2::ExpectedLineage => {
            validate_lineage_entry(path, bytes, steps_remaining)?;
        }
        BundleRoleV2::ExpectedExplanation => {
            let fields = extract_explanation_entry_fields(
                path,
                bytes,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                steps_remaining,
            )?;
            if !fields.is_empty() {
                derived_field_sets.push((path.to_owned(), fields));
            }
        }
        BundleRoleV2::Query => {
            parse_and_register_embedded_query(
                path,
                bytes,
                catalog_pair,
                existing_query_digests,
                query_scanned_relations,
                candidate_relations,
                extra_queries,
            )?;
        }
        BundleRoleV2::BaseCatalog
        | BundleRoleV2::EvidenceCatalog
        | BundleRoleV2::NumericProfile
        | BundleRoleV2::ExecutionProfile
        | BundleRoleV2::ResolutionProfile
        | BundleRoleV2::CoverageManifest
        | BundleRoleV2::CoverageDecision
        | BundleRoleV2::TrustSnapshot => {
            validate_json_object_entry(path, bytes)?;
        }
        other => {
            return Err(format!(
                "auxiliary entry {path:?} maps to unexpected parent role {other:?}"
            ));
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "parses strict JSON/JSONL inherited input rows and resolves every field against catalog"
)]
fn extract_input_entry_fields(
    path: &str,
    bytes: &[u8],
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    steps_remaining: &mut u64,
) -> Result<BTreeSet<SourceFieldRef>, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("inherited input {path:?} is not valid UTF-8"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("inherited input {path:?} is empty"));
    }

    let mut out = BTreeSet::new();
    if let Ok(val) = decode_strict_json(trimmed.as_bytes()) {
        extract_fields_from_input_json_value(
            path,
            &val,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            &mut out,
            steps_remaining,
        )?;
        return Ok(out);
    }

    let mut line_count = 0usize;
    for line in trimmed.lines().map(str::trim).filter(|l| !l.is_empty()) {
        line_count = line_count.saturating_add(1);
        consume_budget_step(steps_remaining, path)?;
        let val = decode_strict_json(line.as_bytes()).map_err(|err| {
            format!("inherited input {path:?} line {line_count} failed strict JSON decoding: {err}")
        })?;
        let Some(obj) = val.as_object() else {
            return Err(format!(
                "inherited input {path:?} line {line_count} must be a JSON object"
            ));
        };
        extract_fields_from_row_object(
            path,
            obj,
            None,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            &mut out,
            steps_remaining,
        )?;
    }
    if line_count == 0 {
        return Err(format!(
            "inherited input {path:?} contained zero parseable JSON records"
        ));
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "handles JSON object/array/relation-map inherited input formats"
)]
fn extract_fields_from_input_json_value(
    path: &str,
    val: &Value,
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    out: &mut BTreeSet<SourceFieldRef>,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    match val {
        Value::Array(items) => extract_fields_from_row_array(
            path,
            items,
            None,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            out,
            steps_remaining,
        ),
        Value::Object(map) => extract_fields_from_input_object(
            path,
            map,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            out,
            steps_remaining,
        ),
        _ => Err(format!(
            "inherited input {path:?} must be a JSON object, JSON array of objects, or JSONL records"
        )),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "dispatches wrapped rows, relation-keyed maps, and single-row JSON input objects"
)]
fn extract_fields_from_input_object(
    path: &str,
    map: &Map<String, Value>,
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    out: &mut BTreeSet<SourceFieldRef>,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    if let Some(Value::Array(rows)) = map.get("rows")
        && map
            .keys()
            .all(|k| k == "rows" || KNOWN_INPUT_WRAPPER_KEYS.contains(&k.as_str()))
    {
        for (k, v) in map {
            if k != "rows" && value_contains_nested_object(v) {
                return Err(format!(
                    "inherited input {path:?} wrapper key {k:?} must not contain nested objects"
                ));
            }
        }
        let rel_hint = extract_optional_relation_hint(path, map, catalog_pair)?;
        return extract_fields_from_row_array(
            path,
            rows,
            rel_hint,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            out,
            steps_remaining,
        );
    }

    if !map.is_empty()
        && map
            .iter()
            .all(|(k, v)| catalog_pair.relation_evidence(k).is_some() && v.is_array())
    {
        for (rel_name, v) in map {
            if let Some(rows) = v.as_array() {
                extract_fields_from_row_array(
                    path,
                    rows,
                    Some(rel_name.as_str()),
                    catalog_pair,
                    policy,
                    auth_request,
                    candidate_relations,
                    query_scanned_relations,
                    out,
                    steps_remaining,
                )?;
            }
        }
        return Ok(());
    }

    extract_fields_from_row_object(
        path,
        map,
        None,
        catalog_pair,
        policy,
        auth_request,
        candidate_relations,
        query_scanned_relations,
        out,
        steps_remaining,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "extracts catalog fields from a JSON array of inherited row objects"
)]
fn extract_fields_from_row_array(
    path: &str,
    rows: &[Value],
    relation_hint: Option<&str>,
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    out: &mut BTreeSet<SourceFieldRef>,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    for item in rows {
        consume_budget_step(steps_remaining, path)?;
        let Some(obj) = item.as_object() else {
            return Err(format!(
                "inherited input {path:?} row element must be a JSON object"
            ));
        };
        extract_fields_from_row_object(
            path,
            obj,
            relation_hint,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            out,
            steps_remaining,
        )?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "parses ExpectedResult JSON and resolves every column present in committed rows"
)]
fn extract_result_entry_fields(
    path: &str,
    bytes: &[u8],
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    steps_remaining: &mut u64,
) -> Result<BTreeSet<SourceFieldRef>, String> {
    let val = decode_strict_json(bytes).map_err(|err| {
        format!("expected result entry {path:?} failed strict JSON decoding: {err}")
    })?;
    let Some(map) = val.as_object() else {
        return Err(format!(
            "expected result entry {path:?} must be a JSON object"
        ));
    };
    for (key, value) in map {
        if !KNOWN_RESULT_WRAPPER_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "expected result entry {path:?} contains unrecognized top-level key {key:?}"
            ));
        }
        if key != "rows" && value_contains_nested_object(value) {
            return Err(format!(
                "expected result entry {path:?} wrapper key {key:?} must not contain nested objects"
            ));
        }
    }
    let rel_hint = extract_optional_relation_hint(path, map, catalog_pair)?;
    let mut out = BTreeSet::new();
    if let Some(cols_val) = map.get("columns") {
        let Some(cols) = cols_val.as_array() else {
            return Err(format!(
                "expected result entry {path:?} \"columns\" must be an array of field names"
            ));
        };
        for col in cols {
            consume_budget_step(steps_remaining, path)?;
            let Some(col_name) = col.as_str() else {
                return Err(format!(
                    "expected result entry {path:?} \"columns\" entries must be strings"
                ));
            };
            resolve_inherited_field_key(
                path,
                col_name,
                rel_hint,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                &mut out,
            )?;
        }
    }
    let Some(Value::Array(rows)) = map.get("rows") else {
        return Err(format!(
            "expected result entry {path:?} is missing a JSON array \"rows\" field"
        ));
    };
    for item in rows {
        consume_budget_step(steps_remaining, path)?;
        let Some(obj) = item.as_object() else {
            return Err(format!(
                "expected result entry {path:?} row must be a JSON object"
            ));
        };
        extract_fields_from_row_object(
            path,
            obj,
            rel_hint,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            &mut out,
            steps_remaining,
        )?;
    }
    Ok(out)
}

fn validate_lineage_string_array(
    path: &str,
    field_label: &str,
    value: &Value,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    let Some(items) = value.as_array() else {
        return Err(format!(
            "expected lineage entry {path:?} {field_label} must be a JSON array of strings"
        ));
    };
    for item in items {
        consume_budget_step(steps_remaining, path)?;
        if !item.is_string() {
            return Err(format!(
                "expected lineage entry {path:?} {field_label} entries must be JSON strings"
            ));
        }
    }
    Ok(())
}

fn validate_lineage_row(
    path: &str,
    row_obj: &Map<String, Value>,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    for (k, v) in row_obj {
        if !KNOWN_LINEAGE_ROW_KEYS.contains(&k.as_str()) {
            return Err(format!(
                "expected lineage entry {path:?} row contains unrecognized key {k:?}"
            ));
        }
        if value_contains_nested_object(v) {
            return Err(format!(
                "expected lineage entry {path:?} row key {k:?} must not contain nested objects"
            ));
        }
        match k.as_str() {
            "ordinal" => {
                if v.as_u64().is_none() {
                    return Err(format!(
                        "expected lineage entry {path:?} row \"ordinal\" must be a non-negative integer"
                    ));
                }
            }
            "evidenceRefs" | "refs" => {
                validate_lineage_string_array(path, &format!("row {k:?}"), v, steps_remaining)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_lineage_entry(
    path: &str,
    bytes: &[u8],
    steps_remaining: &mut u64,
) -> Result<(), String> {
    let val = decode_strict_json(bytes).map_err(|err| {
        format!("expected lineage entry {path:?} failed strict JSON decoding: {err}")
    })?;
    let Some(map) = val.as_object() else {
        return Err(format!(
            "expected lineage entry {path:?} must be a JSON object"
        ));
    };
    for (key, value) in map {
        if !KNOWN_LINEAGE_TOP_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "expected lineage entry {path:?} contains unrecognized key {key:?}"
            ));
        }
        if key != "rows" && value_contains_nested_object(value) {
            return Err(format!(
                "expected lineage entry {path:?} top-level key {key:?} must not contain nested objects"
            ));
        }
    }
    if let Some(version_val) = map.get("version")
        && !version_val.is_string()
    {
        return Err(format!(
            "expected lineage entry {path:?} \"version\" must be a JSON string"
        ));
    }
    if let Some(row_count_val) = map.get("rowCount")
        && row_count_val.as_u64().is_none()
    {
        return Err(format!(
            "expected lineage entry {path:?} \"rowCount\" must be a non-negative integer"
        ));
    }
    if let Some(refs_val) = map.get("refs") {
        validate_lineage_string_array(path, "\"refs\"", refs_val, steps_remaining)?;
    }
    if let Some(rows_val) = map.get("rows") {
        let Some(rows) = rows_val.as_array() else {
            return Err(format!(
                "expected lineage entry {path:?} \"rows\" must be a JSON array"
            ));
        };
        for item in rows {
            consume_budget_step(steps_remaining, path)?;
            let Some(row_obj) = item.as_object() else {
                return Err(format!(
                    "expected lineage entry {path:?} row must be a JSON object"
                ));
            };
            validate_lineage_row(path, row_obj, steps_remaining)?;
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "classifies ExpectedExplanation entries and rejects opaque or unrecognized data"
)]
fn extract_explanation_entry_fields(
    path: &str,
    bytes: &[u8],
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    steps_remaining: &mut u64,
) -> Result<BTreeSet<SourceFieldRef>, String> {
    let val = decode_strict_json(bytes).map_err(|err| {
        format!("expected explanation entry {path:?} failed strict JSON decoding: {err}")
    })?;
    let Some(map) = val.as_object() else {
        return Err(format!(
            "expected explanation entry {path:?} must be a JSON object"
        ));
    };
    for (key, value) in map {
        if !KNOWN_EXPLANATION_WRAPPER_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "expected explanation entry {path:?} contains unrecognized top-level key {key:?}"
            ));
        }
        if key != "rows" && value_contains_nested_object(value) {
            return Err(format!(
                "expected explanation entry {path:?} wrapper key {key:?} must not contain nested objects"
            ));
        }
    }
    if let Some(version_val) = map.get("version")
        && !version_val.is_string()
    {
        return Err(format!(
            "expected explanation entry {path:?} \"version\" must be a JSON string"
        ));
    }
    if let Some(row_count_val) = map.get("rowCount")
        && row_count_val.as_u64().is_none()
    {
        return Err(format!(
            "expected explanation entry {path:?} \"rowCount\" must be a non-negative integer"
        ));
    }
    let rel_hint = extract_optional_relation_hint(path, map, catalog_pair)?;
    let mut out = BTreeSet::new();
    if let Some(rows_val) = map.get("rows") {
        let Some(rows) = rows_val.as_array() else {
            return Err(format!(
                "expected explanation entry {path:?} \"rows\" must be a JSON array"
            ));
        };
        for item in rows {
            consume_budget_step(steps_remaining, path)?;
            let Some(obj) = item.as_object() else {
                return Err(format!(
                    "expected explanation entry {path:?} row must be a JSON object"
                ));
            };
            extract_fields_from_row_object(
                path,
                obj,
                rel_hint,
                catalog_pair,
                policy,
                auth_request,
                candidate_relations,
                query_scanned_relations,
                &mut out,
                steps_remaining,
            )?;
        }
        return Ok(out);
    }
    Err(format!(
        "expected explanation entry {path:?} carries unclassifiable structure without typed rows"
    ))
}

fn validate_json_object_entry(path: &str, bytes: &[u8]) -> Result<(), String> {
    let val = decode_strict_json(bytes).map_err(|err| {
        format!("inherited metadata entry {path:?} failed strict JSON decoding: {err}")
    })?;
    if !val.is_object() {
        return Err(format!(
            "inherited metadata entry {path:?} must be a JSON object"
        ));
    }
    Ok(())
}

fn extract_optional_relation_hint<'a>(
    path: &str,
    map: &'a Map<String, Value>,
    catalog_pair: &CheckedCatalogPair,
) -> Result<Option<&'a str>, String> {
    let mut resolved: Option<&'a str> = None;
    for key in ["relation", "table"] {
        let Some(val) = map.get(key) else {
            continue;
        };
        let Some(rel) = val.as_str() else {
            return Err(format!(
                "inherited entry {path:?} relation metadata {key:?} must be a string"
            ));
        };
        if catalog_pair.relation_evidence(rel).is_none() {
            return Err(format!(
                "inherited entry {path:?} references unknown catalog relation {rel:?}"
            ));
        }
        if let Some(prev) = resolved
            && prev != rel
        {
            return Err(format!(
                "inherited entry {path:?} has conflicting relation metadata {prev:?} vs {rel:?}"
            ));
        }
        resolved = Some(rel);
    }
    Ok(resolved)
}

#[expect(
    clippy::too_many_arguments,
    reason = "resolves every key in an inherited record object against catalog and policy scope"
)]
fn extract_fields_from_row_object(
    path: &str,
    obj: &Map<String, Value>,
    relation_hint: Option<&str>,
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    out: &mut BTreeSet<SourceFieldRef>,
    steps_remaining: &mut u64,
) -> Result<(), String> {
    if obj.is_empty() {
        return Err(format!(
            "inherited entry {path:?} contains an empty record object"
        ));
    }
    if relation_hint.is_none()
        && obj.len() == 2
        && let Some(Value::String(rel)) = obj.get("relation")
        && let Some(Value::Object(inner)) = obj.get("row").or_else(|| obj.get("fields"))
    {
        if catalog_pair.relation_evidence(rel).is_none() {
            return Err(format!(
                "inherited entry {path:?} references unknown catalog relation {rel:?}"
            ));
        }
        return extract_fields_from_row_object(
            path,
            inner,
            Some(rel.as_str()),
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            out,
            steps_remaining,
        );
    }

    for (key, value) in obj {
        consume_budget_step(steps_remaining, path)?;
        if value_contains_nested_object(value) {
            return Err(format!(
                "inherited entry {path:?} field {key:?} contains nested structured objects"
            ));
        }
        resolve_inherited_field_key(
            path,
            key,
            relation_hint,
            catalog_pair,
            policy,
            auth_request,
            candidate_relations,
            query_scanned_relations,
            out,
        )?;
    }
    Ok(())
}

fn value_contains_nested_object(value: &Value) -> bool {
    match value {
        Value::Object(_) => true,
        Value::Array(items) => items.iter().any(value_contains_nested_object),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "maps qualified or bare inherited field key into catalog SourceFieldRef and checks policy scope"
)]
fn resolve_inherited_field_key(
    path: &str,
    key: &str,
    relation_hint: Option<&str>,
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    candidate_relations: &BTreeSet<String>,
    query_scanned_relations: &BTreeSet<String>,
    out: &mut BTreeSet<SourceFieldRef>,
) -> Result<(), String> {
    let mut matched = Vec::new();
    if let Some((rel, field_id)) = key.split_once('.') {
        if catalog_pair.field_evidence(rel, field_id).is_none() {
            return Err(format!(
                "inherited entry {path:?} contains unrecognized qualified field {key:?}"
            ));
        }
        matched.push(SourceFieldRef::new(rel, field_id));
    } else if let Some(rel) = relation_hint {
        if catalog_pair.field_evidence(rel, key).is_none() {
            return Err(format!(
                "inherited entry {path:?} contains unrecognized field {key:?} for relation {rel:?}"
            ));
        }
        matched.push(SourceFieldRef::new(rel, key));
    } else {
        for rel in candidate_relations {
            if catalog_pair.field_evidence(rel, key).is_some() {
                matched.push(SourceFieldRef::new(rel, key));
            }
        }
        if matched.is_empty() {
            return Err(format!(
                "inherited entry {path:?} contains unrecognized field {key:?} not present in candidate relations"
            ));
        }
    }

    for src in matched {
        if !policy.spec().permitted_cut_scopes.contains(&src.relation) {
            return Err(format!(
                "inherited entry {path:?} field {} references out-of-scope relation {:?}",
                src.canonical_id(),
                src.relation
            ));
        }
        if src.relation != auth_request.scope && !query_scanned_relations.contains(&src.relation) {
            return Err(format!(
                "inherited entry {path:?} field {} references relation {:?} outside authorized request scope {:?}",
                src.canonical_id(),
                src.relation,
                auth_request.scope
            ));
        }
        out.insert(src);
    }
    Ok(())
}

fn collect_query_scan_relations(node: &QueryNode, out: &mut BTreeSet<String>) {
    match node {
        QueryNode::Scan { relation } => {
            out.insert(relation.name.clone());
        }
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Project { input, .. } => {
            collect_query_scan_relations(input, out);
        }
    }
}

fn attach_inherited_surfaces(
    effective_queries: &mut [CandidateQuerySpec],
    derived_field_sets: Vec<(String, BTreeSet<SourceFieldRef>)>,
) {
    let Some(first) = effective_queries.first_mut() else {
        return;
    };
    let mut used_locations: BTreeSet<String> = first
        .extra_surfaces
        .iter()
        .map(|s| s.logical_location.clone())
        .collect();
    let mut seq = 0usize;
    for (_path, source_fields) in derived_field_sets {
        let mut loc = format!("child_inherited.evidence.{seq}");
        while !used_locations.insert(loc.clone()) {
            seq = seq.saturating_add(1);
            loc = format!("child_inherited.evidence.{seq}");
        }
        seq = seq.saturating_add(1);
        first.extra_surfaces.push(SurfaceAttachment {
            logical_location: loc,
            surface_kind: SurfaceKind::Metadata,
            source_fields,
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: None,
            unclassified: false,
        });
    }
}

fn append_extra_embedded_queries(
    effective_queries: &mut Vec<CandidateQuerySpec>,
    extra_queries: Vec<QueryIr>,
) {
    let mut used_ids: BTreeSet<String> = effective_queries
        .iter()
        .map(|q| q.dataset_id.clone())
        .collect();
    let mut seq = 0usize;
    for query in extra_queries {
        let mut dataset_id = format!("child.inherited_query.{seq}");
        while !used_ids.insert(dataset_id.clone()) {
            seq = seq.saturating_add(1);
            dataset_id = format!("child.inherited_query.{seq}");
        }
        seq = seq.saturating_add(1);
        effective_queries.push(CandidateQuerySpec {
            dataset_id,
            query,
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        });
    }
}

fn consume_budget_step(steps_remaining: &mut u64, path: &str) -> Result<(), String> {
    if *steps_remaining == 0 {
        return Err(format!(
            "inherited evidence inspection work budget exhausted while inspecting {path:?}"
        ));
    }
    *steps_remaining = steps_remaining.saturating_sub(1);
    Ok(())
}
