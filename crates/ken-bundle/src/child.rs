//! Independently replayable child investigation assembly and private staging
//! adapter within `ken.investigation-bundle/v2` (`RFC 13` §4, `ADR 0004`, `PR04`, `T11`).
//!
//! This module owns:
//! - Assembling a counterfactual [`BundleKindV2::Branch`] child candidate from an
//!   immutable completed observed-baseline parent [`PortableBundleV2`] and a checked
//!   scenario (`ken.assertion-overlay/v1`, `ken.derivation-receipt/v1`,
//!   `ken.branch-receipt/v1`, branch `expectedResult`, `expectedLineage`, and
//!   optional `expectedExplanation`).
//! - Refusing nested scenario ancestry (branching from a branch) fail-closed.
//! - Selecting only required semantic parent dependencies, excluding unrelated
//!   parent [`BundleRoleV2::Auxiliary`] blobs, deduplicating common entries so shared
//!   blobs appear once, and enforcing total byte limits across both generations.
//! - Rendering both `.ken` binary and `.html` carriers (plus optional offline
//!   executable HTML reader) with mandatory hypothetical presentation markers.
//! - Holding candidates strictly inside an unserializable private staging type
//!   ([`StagedChildInvestigation`]) that inherits zero publication grants and
//!   requires a relocated replay check before advertising offline completeness.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use ken_canon::decode_strict_json;
use ken_delta::{
    BranchReceipt, ScenarioIdentity, compute_scenario_digest, decode_branch_delta_json,
    decode_branch_lineage_json, decode_branch_receipt_json, verify_branch_delta_explanation,
    verify_branch_lineage,
};
use ken_exec::DerivationReceipt;
use ken_history::{
    AssertionOverlay, compute_assertion_overlay_digest, parse_assertion_overlay_json,
};
use serde_json::Value;
use thiserror::Error;

use crate::carrier::{encode_carrier_v2, read_carrier_v2_from_path, write_carrier_v2_to_path};
use crate::html::{
    HTML_OFFLINE_READER_SHELL_VERSION, HtmlCarrierDocument, HtmlCarrierError, HtmlCarrierLimits,
    HtmlCarrierProfile, HtmlShellSpec, OfflineReaderDocument, OfflineReaderLimits,
    OfflineReaderShellSpec, extract_carrier_bytes_from_html, read_html_carrier_v2_from_path,
    render_html_carrier_v2, render_offline_html_reader_v2,
};
use crate::v2::{
    BundleEntryInputV2, BundleEntryV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, BundleV2Error,
    CarrierCapabilitiesV2, EntryAvailabilityV2, EntryResolutionV2, ParentRefV2, PortableBundleV2,
    encode_manifest_v2_jcs, export_bundle_v2, parse_manifest_v2_bytes, sha256_hex,
    verify_bundle_v2,
};

/// Mandatory visible prefix identifying hypothetical counterfactual presentations (`RFC 13` §5).
pub const HYPOTHETICAL_TITLE_PREFIX: &str = "[HYPOTHETICAL]";

/// Default combined embedded-byte cap across both parent and child generations (128 MiB).
pub const DEFAULT_MAX_COMBINED_GENERATION_BYTES: usize = 128 * 1024 * 1024;

/// Default canonical path for the embedded parent v2 manifest inside a child bundle.
const CHILD_PARENT_MANIFEST_PATH: &str = "parent/manifest.v2.json";

/// Bounded resource limits enforced across parent verification, child assembly,
/// cross-generation byte accounting, and carrier rendering (`PR04`, `T11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildAssemblyLimits {
    /// Underlying v2 bundle and `.ken` binary carrier limits.
    pub bundle: BundleLimitsV2,
    /// Inert HTML carrier rendering and extraction limits.
    pub html: HtmlCarrierLimits,
    /// Offline executable HTML reader rendering limits.
    pub offline_reader: OfflineReaderLimits,
    /// Maximum combined embedded payload bytes across parent and child generations
    /// (`parent_embedded_bytes + child_embedded_bytes`).
    pub max_combined_generation_bytes: usize,
}

impl Default for ChildAssemblyLimits {
    fn default() -> Self {
        Self {
            bundle: BundleLimitsV2::default(),
            html: HtmlCarrierLimits::default(),
            offline_reader: OfflineReaderLimits::default(),
            max_combined_generation_bytes: DEFAULT_MAX_COMBINED_GENERATION_BYTES,
        }
    }
}

/// Controls whether a child embeds full parent replay material or only a parent digest reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentInclusionMode {
    /// Embed the completed parent manifest and deduplicated required parent entries so the
    /// child can reproduce both parent and branch offline without the parent file.
    FullOfflineReplay,
    /// Record only `parent.parentArtifactDigest` (omitting `parentManifest` and parent-only
    /// baseline blobs). Produces an explicitly non-offline-complete reference-only candidate.
    DigestReferenceOnly,
}

/// Replaces one inherited parent dependency path with a declarative external reference only
/// (never fetched; prevents offline completeness).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalDependencyOverride {
    /// Exact safe relative path of the inherited parent entry to externalize.
    pub path: String,
    /// Non-empty declarative external reference locator.
    pub locator: String,
}

/// Policy governing how parent dependencies are carried into the staged child candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildAssemblyPolicy {
    /// Whether to embed full parent replay material or only a parent digest reference.
    pub parent_inclusion: ParentInclusionMode,
    /// Optional inherited parent paths replaced by external references only.
    pub external_overrides: Vec<ExternalDependencyOverride>,
}

impl Default for ChildAssemblyPolicy {
    fn default() -> Self {
        Self {
            parent_inclusion: ParentInclusionMode::FullOfflineReplay,
            external_overrides: Vec::new(),
        }
    }
}

/// Checked counterfactual scenario artifacts bound into the child investigation (`T11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildScenarioSpec {
    /// Canonical `ken.assertion-overlay/v1` JSON bytes.
    pub assertion_overlay_json: Vec<u8>,
    /// Verified observed baseline `ken.derivation-receipt/v1` JSON bytes.
    pub baseline_receipt_json: Vec<u8>,
    /// Verified counterfactual `ken.branch-receipt/v1` JSON bytes.
    pub branch_receipt_json: Vec<u8>,
    /// Claimed branch `expectedResult` JSON bytes (withheld from evaluator until comparison).
    pub expected_result_json: Vec<u8>,
    /// Claimed branch `expectedLineage` (`ken.branch-lineage/v1`) JSON bytes.
    pub expected_lineage_json: Vec<u8>,
    /// Optional claimed branch `expectedExplanation` (`ken.branch-delta/v1`) JSON bytes.
    pub expected_explanation_json: Option<Vec<u8>>,
    /// Optional branch `ken.coverage-decision/v1` JSON bytes.
    pub coverage_decision_json: Option<Vec<u8>>,
    /// Optional `resolutionProfile` JSON bytes (required if the parent baseline omitted one).
    pub resolution_profile_json: Option<Vec<u8>>,
    /// Optional `trustSnapshot` JSON bytes for historical coverage checks.
    pub trust_snapshot_json: Option<Vec<u8>>,
}

/// Presentation inputs for rendering the child's inert HTML carrier and optional offline reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildPresentationSpec {
    /// Human-readable title (marked with [`HYPOTHETICAL_TITLE_PREFIX`] in every presentation).
    pub title: String,
    /// Static unverified summary shown when scripting is disabled.
    pub static_summary: String,
    /// Inert HTML carrier shell version label.
    pub inert_shell_version: String,
    /// Offline executable HTML reader shell version label.
    pub offline_reader_shell_version: String,
    /// Optional compiled zero-import `ken_wasm.wasm` binary for rendering the offline HTML reader.
    pub wasm_bytes: Option<Vec<u8>>,
    /// Whether the offline HTML reader starts replay automatically on open.
    pub auto_replay: bool,
    /// When `true`, refuses a caller-supplied `title` or `static_summary` that does not already
    /// explicitly declare hypothetical status. When `false`, enforces hypothetical prefixes
    /// deterministically via [`build_hypothetical_html_shell`] and
    /// [`build_hypothetical_offline_reader_shell`].
    pub require_explicit_hypothetical_marker: bool,
}

impl Default for ChildPresentationSpec {
    fn default() -> Self {
        Self {
            title: "KEN Counterfactual Child Investigation".to_owned(),
            static_summary: "Hypothetical counterfactual branch (offline replay not run)."
                .to_owned(),
            inert_shell_version: "ken.shell-inert/v1".to_owned(),
            offline_reader_shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
            wasm_bytes: None,
            auto_replay: true,
            require_explicit_hypothetical_marker: false,
        }
    }
}

/// Explicit release status of a staged child candidate (`T11` safe intermediate state).
///
/// Managed publication authorization belongs to `flyingrobots/ken#119`; staged child
/// assembly never inherits a parent publication grant or enables a public output path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildReleaseStatus {
    /// Candidate remains strictly in private staging with zero inherited publication grant.
    PrivateStagingOnlyNoGrant,
}

/// Concrete reason why a staged child investigation cannot claim offline completeness.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildIncompleteReason {
    /// Parent manifest was intentionally omitted (`DigestReferenceOnly`).
    ParentManifestOmitted,
    /// Parent investigation itself was not offline-complete.
    ParentNotOfflineComplete,
    /// One or more declared entries are external references only (never fetched).
    ExternalDependencyPresent {
        /// Externalized safe relative path.
        path: String,
        /// Declarative external locator.
        locator: String,
    },
    /// Required parent replay material is missing from the child's embedded bytes.
    ParentReplayMaterialMissing,
}

/// Offline completeness state machine enforcing the relocated replay gate (`T11` Risks).
///
/// A candidate CANNOT advertise offline completeness until [`StagedChildInvestigation::verify_relocated_replay`]
/// removes the original staging folder, reopens both carriers without the parent file, and
/// independently passes replay verification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildOfflineCompletenessClaim {
    /// Structural or parent dependency requirements are unsatisfied; offline completeness is false.
    NotOfflineComplete {
        /// Concrete reasons offline completeness cannot be claimed.
        reasons: Vec<ChildIncompleteReason>,
    },
    /// Structurally self-contained, but relocated replay verification has not yet run.
    PendingRelocatedReplayCheck,
    /// Relocated replay succeeded across both carriers without the parent file.
    VerifiedAfterRelocatedReplay(RelocatedChildReceipt),
}

/// Receipt proving a staged child candidate survived relocation with the original staging
/// directory removed and zero parent file present (`PR04`, `T11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocatedChildReceipt {
    /// Verified canonical v2 `artifactDigest` of the child investigation.
    pub child_artifact_digest: String,
    /// Verified canonical v2 `artifactDigest` of the completed parent baseline.
    pub parent_artifact_digest: String,
    /// SHA-256 hex digest of the relocated `.ken` v2 carrier bytes.
    pub carrier_sha256: String,
    /// Domain-framed distribution digest of the relocated inert `.html` carrier.
    pub inert_html_distribution_digest: String,
    /// Domain-framed distribution digest of the relocated offline HTML reader (when rendered).
    pub offline_reader_distribution_digest: Option<String>,
    /// Confirmed `true` after deleting the original staging folder prior to replay.
    pub original_staging_removed: bool,
    /// Confirmed `true` that no parent carrier file existed in the relocated directory.
    pub parent_file_absent: bool,
    /// Confirmed `true` that `.ken` bytes extracted from `.html` matched `.ken` byte-for-byte.
    pub both_carriers_byte_identical: bool,
}

/// Provenance disposition of each entry carried inside a child investigation bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildDependencyDisposition {
    /// Common entry shared by parent and child, stored once (deduplicated).
    SharedDeduplicated,
    /// Parent-only commitment/material carried under `BaselineInput` for offline parent replay.
    InheritedParentBaselineOnly,
    /// Counterfactual branch-specific artifact (`AssertionOverlay`, `BranchReceipt`, branch outputs, `ParentManifest`).
    BranchSpecific,
    /// Inherited dependency explicitly replaced by a declarative external reference only.
    ExternalReferenceOnly,
}

/// Inventory record for a single entry declared in the assembled child manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildDependencyEntry {
    /// Logical v2 bundle role.
    pub role: BundleRoleV2,
    /// Safe relative POSIX path inside the child bundle.
    pub path: String,
    /// Exact byte length declared in the manifest.
    pub size_bytes: u64,
    /// Lowercase 64-hex SHA-256 digest of the entry content.
    pub sha256: String,
    /// Deduplication/provenance classification.
    pub disposition: ChildDependencyDisposition,
}

/// Reason a parent entry was intentionally excluded from the assembled child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentExclusionReason {
    /// Non-semantic parent `Auxiliary` blob excluded so unrelated parent data never leaks.
    UnrelatedParentAuxiliary,
    /// Parent-only entry omitted because `ParentInclusionMode::DigestReferenceOnly` was selected.
    OmittedByDigestReferenceOnlyPolicy,
}

/// Inventory record for a parent entry excluded during child assembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedParentEntry {
    /// Logical v2 role on the parent manifest.
    pub role: BundleRoleV2,
    /// Safe relative path on the parent manifest.
    pub path: String,
    /// Exact byte length on the parent manifest.
    pub size_bytes: u64,
    /// Lowercase 64-hex SHA-256 digest on the parent manifest.
    pub sha256: String,
    /// Concrete exclusion reason.
    pub reason: ParentExclusionReason,
}

/// Deterministic dependency and byte-accounting inventory across parent and child generations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildDependencyInventory {
    /// Canonical v2 `artifactDigest` of the assembled child bundle.
    pub child_artifact_digest: String,
    /// Canonical v2 `artifactDigest` of the immutable completed parent baseline.
    pub parent_artifact_digest: String,
    /// Scenario identifier from `ken.assertion-overlay/v1`.
    pub scenario_id: String,
    /// Canonical `ken.scenario/v1` digest bound in `ken.branch-receipt/v1`.
    pub scenario_digest: String,
    /// Total embedded payload bytes in the parent baseline bundle.
    pub parent_embedded_bytes: usize,
    /// Total embedded payload bytes in the assembled child bundle.
    pub child_embedded_bytes: usize,
    /// Combined embedded bytes across both generations (`parent_embedded_bytes + child_embedded_bytes`).
    pub combined_generation_bytes: usize,
    /// Count of shared parent entries stored once without duplication.
    pub deduplicated_shared_entry_count: usize,
    /// Total bytes saved by storing shared parent entries once instead of duplicating them.
    pub deduplicated_bytes_saved: usize,
    /// Canonical ordered list of all entries declared in the child bundle.
    pub entries: Vec<ChildDependencyEntry>,
    /// Ordered list of all parent entries excluded from the child bundle.
    pub excluded_parent_entries: Vec<ExcludedParentEntry>,
}

/// Private staged child investigation candidate (`T11` safe intermediate state).
///
/// Intentionally does NOT implement `serde::Serialize` so a private staging candidate
/// cannot accidentally cross into a public output path. No publication grant is inherited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedChildInvestigation {
    bundle: PortableBundleV2,
    capabilities: CarrierCapabilitiesV2,
    ken_carrier_bytes: Vec<u8>,
    inert_html: HtmlCarrierDocument,
    offline_reader_html: Option<OfflineReaderDocument>,
    dependency_inventory: ChildDependencyInventory,
    release_status: ChildReleaseStatus,
    completeness_claim: ChildOfflineCompletenessClaim,
    limits: ChildAssemblyLimits,
}

impl StagedChildInvestigation {
    /// Returns the verified canonical `ken.investigation-bundle/v2` child bundle.
    #[must_use]
    pub const fn bundle(&self) -> &PortableBundleV2 {
        &self.bundle
    }

    /// Returns the observed v2 carrier capabilities (`offline_complete`, `parent_replay_available`, external deps).
    #[must_use]
    pub const fn capabilities(&self) -> &CarrierCapabilitiesV2 {
        &self.capabilities
    }

    /// Returns the exact canonical `.ken` v2 binary carrier bytes.
    #[must_use]
    pub fn ken_carrier_bytes(&self) -> &[u8] {
        &self.ken_carrier_bytes
    }

    /// Returns the rendered inert HTML carrier (`ken.html-carrier/v1`) marking hypothetical status.
    #[must_use]
    pub const fn inert_html(&self) -> &HtmlCarrierDocument {
        &self.inert_html
    }

    /// Returns the rendered offline executable HTML reader (when compiled WASM bytes were supplied).
    #[must_use]
    pub const fn offline_reader_html(&self) -> Option<&OfflineReaderDocument> {
        self.offline_reader_html.as_ref()
    }

    /// Returns the cross-generation dependency and deduplication inventory.
    #[must_use]
    pub const fn dependency_inventory(&self) -> &ChildDependencyInventory {
        &self.dependency_inventory
    }

    /// Returns the explicit private release status (always [`ChildReleaseStatus::PrivateStagingOnlyNoGrant`]).
    #[must_use]
    pub const fn release_status(&self) -> ChildReleaseStatus {
        self.release_status
    }

    /// Always returns `false`: child assembly never inherits any publication grant from its parent.
    #[must_use]
    pub const fn publication_grant_inherited(&self) -> bool {
        false
    }

    /// Returns the current offline-completeness claim state.
    #[must_use]
    pub const fn completeness_claim(&self) -> &ChildOfflineCompletenessClaim {
        &self.completeness_claim
    }

    /// Returns `true` ONLY after [`Self::verify_relocated_replay`] has succeeded across both
    /// carriers on a clean relocated directory with the original staging directory removed.
    #[must_use]
    pub const fn can_advertise_offline_completeness(&self) -> bool {
        matches!(
            self.completeness_claim,
            ChildOfflineCompletenessClaim::VerifiedAfterRelocatedReplay(_)
        )
    }

    /// Executes the mandatory relocated replay check (`PR04`, `T11` Risks):
    /// 1. Refuses immediately if the child is not structurally offline-complete or lacks
    ///    parent replay material.
    /// 2. Writes `.ken`, inert `.html`, and optional offline reader `.html` into `staging_dir`.
    /// 3. Copies ONLY the child carriers into `relocated_dir` (never any parent file) and
    ///    removes `staging_dir` completely.
    /// 4. Re-reads and verifies both carriers from `relocated_dir`, checking byte-for-byte
    ///    carrier parity, `artifactDigest`, `offline_complete`, and `parent_replay_available`.
    /// 5. Invokes `verify_fn(&relocated_ken, &relocated_inert_html, relocated_reader_html.as_deref())`
    ///    to run independent native/browser replay against the relocated files.
    /// 6. Transitions [`Self::completeness_claim`] to
    ///    [`ChildOfflineCompletenessClaim::VerifiedAfterRelocatedReplay`] ONLY on full success.
    ///
    /// # Errors
    ///
    /// Returns [`ChildAssemblyError`] if the child has unresolved parent references, directory
    /// paths overlap or are invalid, carrier reload/parity fails, or `verify_fn` returns `Err`.
    pub fn verify_relocated_replay<F, E>(
        &mut self,
        staging_dir: &Path,
        relocated_dir: &Path,
        verify_fn: F,
    ) -> Result<RelocatedChildReceipt, ChildAssemblyError>
    where
        F: FnOnce(&Path, &Path, Option<&Path>) -> Result<(), E>,
        E: std::fmt::Display,
    {
        if !self.capabilities.offline_complete || !self.capabilities.parent_replay_available {
            return Err(ChildAssemblyError::UnresolvedParentReference {
                detail: format!(
                    "cannot certify relocated replay when offline_complete={} and parent_replay_available={}",
                    self.capabilities.offline_complete, self.capabilities.parent_replay_available
                ),
            });
        }
        validate_disjoint_staging_dirs(staging_dir, relocated_dir)?;

        let (rel_ken, rel_inert, rel_reader) =
            self.write_and_relocate_carriers(staging_dir, relocated_dir)?;

        // Reopen both carriers strictly from `relocated_dir` and confirm exact carrier parity.
        let reloaded_ken = read_carrier_v2_from_path(&rel_ken, self.limits.bundle)?;
        let reloaded_ken_caps = verify_bundle_v2(&reloaded_ken, self.limits.bundle)?;
        let reloaded_inert =
            read_html_carrier_v2_from_path(&rel_inert, HtmlCarrierProfile::V1, self.limits.html)?;

        let rel_ken_bytes =
            fs::read(&rel_ken).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
        if rel_ken_bytes != self.ken_carrier_bytes
            || reloaded_inert.extracted.carrier_bytes != rel_ken_bytes
            || reloaded_ken.artifact_digest() != self.bundle.artifact_digest()
            || reloaded_inert.bundle.artifact_digest() != self.bundle.artifact_digest()
        {
            return Err(ChildAssemblyError::RelocatedReplayFailed {
                detail: "relocated .ken and .html carriers diverged from staged child bytes"
                    .to_owned(),
            });
        }
        if !reloaded_ken_caps.offline_complete || !reloaded_ken_caps.parent_replay_available {
            return Err(ChildAssemblyError::UnresolvedParentReference {
                detail: "reloaded child lost offline parent replay readiness after relocation"
                    .to_owned(),
            });
        }

        let reader_dist_digest =
            self.verify_relocated_reader_html(rel_reader.as_deref(), &rel_ken_bytes)?;

        verify_fn(&rel_ken, &rel_inert, rel_reader.as_deref()).map_err(|e| {
            ChildAssemblyError::RelocatedReplayFailed {
                detail: e.to_string(),
            }
        })?;

        let receipt = RelocatedChildReceipt {
            child_artifact_digest: self.bundle.artifact_digest().to_owned(),
            parent_artifact_digest: self.dependency_inventory.parent_artifact_digest.clone(),
            carrier_sha256: reloaded_inert.extracted.carrier_sha256,
            inert_html_distribution_digest: reloaded_inert.extracted.distribution_digest,
            offline_reader_distribution_digest: reader_dist_digest,
            original_staging_removed: !staging_dir.exists(),
            parent_file_absent: !relocated_dir.join("parent.ken").exists(),
            both_carriers_byte_identical: true,
        };
        self.completeness_claim =
            ChildOfflineCompletenessClaim::VerifiedAfterRelocatedReplay(receipt.clone());
        Ok(receipt)
    }

    fn write_and_relocate_carriers(
        &self,
        staging_dir: &Path,
        relocated_dir: &Path,
    ) -> Result<(PathBuf, PathBuf, Option<PathBuf>), ChildAssemblyError> {
        let (canon_stage, canon_reloc) =
            prepare_canonical_disjoint_staging_dirs(staging_dir, relocated_dir)?;

        let stg_ken = canon_stage.join("child.ken");
        let stg_inert = canon_stage.join("child.inert.html");
        let stg_reader = canon_stage.join("child.reader.html");

        write_carrier_v2_to_path(&self.bundle, &stg_ken, self.limits.bundle)?;
        fs::write(&stg_inert, &self.inert_html.html_bytes)
            .map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
        if let Some(reader_doc) = &self.offline_reader_html {
            fs::write(&stg_reader, &reader_doc.html_bytes)
                .map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
        }

        let rel_ken = canon_reloc.join("child.ken");
        let rel_inert = canon_reloc.join("child.inert.html");
        let rel_reader = self
            .offline_reader_html
            .as_ref()
            .map(|_| canon_reloc.join("child.reader.html"));

        fs::copy(&stg_ken, &rel_ken).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
        fs::copy(&stg_inert, &rel_inert).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
        if let Some(ref rel_reader_path) = rel_reader {
            fs::copy(&stg_reader, rel_reader_path)
                .map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
        }

        fs::remove_dir_all(&canon_stage).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
        if canon_stage.exists() || staging_dir.exists() {
            return Err(ChildAssemblyError::RelocatedReplayFailed {
                detail: format!(
                    "original staging directory {} still exists after removal",
                    staging_dir.display()
                ),
            });
        }
        Ok((rel_ken, rel_inert, rel_reader))
    }

    fn verify_relocated_reader_html(
        &self,
        rel_reader: Option<&Path>,
        rel_ken_bytes: &[u8],
    ) -> Result<Option<String>, ChildAssemblyError> {
        let Some(rel_reader_path) = rel_reader else {
            return Ok(None);
        };
        let reader_limits = HtmlCarrierLimits {
            max_document_bytes: self.limits.offline_reader.max_document_bytes,
            ..self.limits.offline_reader.html
        };
        let reloaded_reader =
            read_html_carrier_v2_from_path(rel_reader_path, HtmlCarrierProfile::V1, reader_limits)?;
        if reloaded_reader.extracted.carrier_bytes != rel_ken_bytes {
            return Err(ChildAssemblyError::RelocatedReplayFailed {
                detail: "relocated offline HTML reader carrier bytes diverged from .ken".to_owned(),
            });
        }
        Ok(Some(reloaded_reader.extracted.distribution_digest))
    }
}

/// Errors produced by child investigation assembly, parent reconstruction, or relocated staging.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildAssemblyError {
    /// Attempted to branch from an existing counterfactual `Branch` (nested scenario ancestry).
    #[error(
        "nested scenario ancestry is refused: parent {parent_artifact_digest} is already a counterfactual branch"
    )]
    NestedScenarioAncestry {
        /// Artifact digest of the rejected branch parent.
        parent_artifact_digest: String,
    },
    /// Supplied parent bundle failed v2 verification.
    #[error("parent investigation failed v2 verification: {0}")]
    InvalidParentBundle(#[source] BundleV2Error),
    /// A supplied scenario artifact failed strict JSON or canonical schema decoding.
    #[error("invalid scenario artifact {field}: {detail}")]
    InvalidScenarioArtifact {
        /// Artifact role or field name.
        field: &'static str,
        /// Actionable parse/validation detail.
        detail: String,
    },
    /// Cross-artifact binding check failed between parent, overlay, baseline receipt, and branch receipt.
    #[error("scenario binding mismatch on {field}: expected {expected}, actual {actual}")]
    ScenarioBindingMismatch {
        /// Mismatched binding field name.
        field: &'static str,
        /// Expected bound value.
        expected: String,
        /// Observed value.
        actual: String,
    },
    /// Presentation spec omitted mandatory hypothetical status marking when strict checking was enabled.
    #[error("missing mandatory hypothetical presentation marker on {surface}")]
    MissingHypotheticalPresentation {
        /// Presentation surface lacking hypothetical marking (`title` or `static_summary`).
        surface: &'static str,
    },
    /// An [`ExternalDependencyOverride`] named a path not inherited from the parent bundle.
    #[error("external dependency override path {path:?} does not match any inherited parent entry")]
    UnknownExternalOverridePath {
        /// Unmatched path.
        path: String,
    },
    /// Duplicate [`ExternalDependencyOverride`] path supplied in policy.
    #[error("duplicate external dependency override for path {path:?}")]
    DuplicateExternalOverridePath {
        /// Duplicated override path.
        path: String,
    },
    /// Parent manifest or required parent replay material is absent or externalized.
    #[error("unresolved parent reference: {detail}")]
    UnresolvedParentReference {
        /// Specific missing or external parent dependency detail.
        detail: String,
    },
    /// Relocated replay verification failed or detected carrier divergence.
    #[error("relocated child replay check failed: {detail}")]
    RelocatedReplayFailed {
        /// Specific relocation or replay failure detail.
        detail: String,
    },
    /// Staging and relocated directories overlapped or were invalid.
    #[error("invalid staging directory configuration: {detail}")]
    InvalidStagingDirectory {
        /// Specific directory validation failure.
        detail: String,
    },
    /// Configured resource limit (including combined cross-generation bytes) was exceeded.
    #[error("child assembly limit exceeded for {kind}: limit {limit}, actual {actual}")]
    LimitExceeded {
        /// Limit dimension (`combined_generation_bytes`, `total_bytes`, `entries`, etc.).
        kind: &'static str,
        /// Configured upper bound.
        limit: usize,
        /// Observed value.
        actual: usize,
    },
    /// Underlying v2 bundle export or verification error.
    #[error("v2 bundle error during child assembly: {0}")]
    Bundle(#[from] BundleV2Error),
    /// Underlying HTML carrier or offline reader rendering error.
    #[error("html carrier error during child assembly: {0}")]
    Html(#[from] HtmlCarrierError),
    /// Filesystem I/O error during private staging relocation.
    #[error("child staging i/o error: {0}")]
    Io(String),
}

/// Builds an inert [`HtmlShellSpec`] guaranteed to mark hypothetical status visibly in both
/// `<title>` and static fallback summary (`RFC 13` §5, `PR04`).
#[must_use]
pub fn build_hypothetical_html_shell(
    title: &str,
    static_summary: &str,
    shell_version: &str,
    scenario_id: &str,
    parent_artifact_digest: &str,
) -> HtmlShellSpec {
    let prefixed_title = ensure_hypothetical_title(title);
    let marked_summary =
        ensure_hypothetical_summary(static_summary, scenario_id, parent_artifact_digest);
    HtmlShellSpec {
        title: prefixed_title,
        shell_version: shell_version.to_owned(),
        static_summary: marked_summary,
    }
}

/// Builds an [`OfflineReaderShellSpec`] guaranteed to mark hypothetical status visibly in
/// `<title>`, `<h1>`, and static fallback summary even with scripting disabled (`RFC 13` §5).
#[must_use]
pub fn build_hypothetical_offline_reader_shell(
    title: &str,
    static_summary: &str,
    shell_version: &str,
    scenario_id: &str,
    parent_artifact_digest: &str,
    auto_replay: bool,
) -> OfflineReaderShellSpec {
    let prefixed_title = ensure_hypothetical_title(title);
    let marked_summary =
        ensure_hypothetical_summary(static_summary, scenario_id, parent_artifact_digest);
    OfflineReaderShellSpec {
        title: prefixed_title,
        shell_version: shell_version.to_owned(),
        static_summary: marked_summary,
        auto_replay,
    }
}

/// Assembles, deduplicates, verifies, and privately stages a counterfactual child investigation
/// candidate from an immutable completed observed-baseline `parent` and a checked `scenario`
/// (`RFC 13` §4, `ADR 0004`, `PR04`, `T11`).
///
/// Guarantees:
/// - `parent` is borrowed immutably and never modified.
/// - Nested scenario ancestry (`parent.manifest.kind != Baseline`) is refused fail-closed.
/// - Non-semantic parent [`BundleRoleV2::Auxiliary`] blobs are excluded and recorded in the inventory.
/// - Common entries shared between parent and child are stored once.
/// - Cross-generation byte limits (`max_combined_generation_bytes` and `bundle.max_total_bytes`)
///   are enforced before final carrier export.
/// - Both `.ken` and `.html` presentations mark hypothetical status visibly.
/// - Zero publication grant is inherited; offline completeness cannot be advertised until
///   [`StagedChildInvestigation::verify_relocated_replay`] succeeds.
///
/// # Errors
///
/// Returns [`ChildAssemblyError`] on nested ancestry, invalid parent/scenario artifacts,
/// binding mismatches, unknown external overrides, missing hypothetical markers (when required),
/// or exceeded byte/entry limits.
pub fn assemble_staged_child_investigation(
    parent: &PortableBundleV2,
    scenario: ChildScenarioSpec,
    policy: &ChildAssemblyPolicy,
    presentation: &ChildPresentationSpec,
    limits: ChildAssemblyLimits,
) -> Result<StagedChildInvestigation, ChildAssemblyError> {
    let parent_caps = verify_parent_baseline(parent, limits.bundle)?;
    let validated = validate_and_bind_scenario(parent, &scenario)?;
    validate_presentation_markers(presentation)?;

    let override_map = index_external_overrides(&policy.external_overrides)?;
    let parent_embedded_bytes = sum_embedded_bytes(&parent.files, limits.bundle.max_total_bytes)?;

    let assembled = collect_deduplicated_child_entries(
        parent,
        scenario,
        &validated,
        policy,
        &override_map,
        &limits,
        parent_embedded_bytes,
    )?;

    let child_bundle = export_bundle_v2(
        BundleKindV2::Branch,
        Some(ParentRefV2 {
            parent_artifact_digest: parent.artifact_digest().to_owned(),
        }),
        assembled.inputs,
        limits.bundle,
    )?;
    let child_caps = verify_bundle_v2(&child_bundle, limits.bundle)?;
    let ken_carrier_bytes = encode_carrier_v2(&child_bundle, limits.bundle)?;

    let inert_shell = build_hypothetical_html_shell(
        &presentation.title,
        &presentation.static_summary,
        &presentation.inert_shell_version,
        validated.overlay.scenario_id(),
        parent.artifact_digest(),
    );
    let inert_html = render_html_carrier_v2(
        &child_bundle,
        HtmlCarrierProfile::V1,
        &inert_shell,
        limits.html,
    )?;
    let extracted_check = extract_carrier_bytes_from_html(
        &inert_html.html_bytes,
        HtmlCarrierProfile::V1,
        limits.html,
    )?;
    if extracted_check.carrier_bytes != ken_carrier_bytes {
        return Err(ChildAssemblyError::RelocatedReplayFailed {
            detail: "inert HTML carrier extraction diverged from canonical .ken bytes".to_owned(),
        });
    }

    let offline_reader_html = if let Some(wasm_bytes) = &presentation.wasm_bytes {
        let reader_shell = build_hypothetical_offline_reader_shell(
            &presentation.title,
            &presentation.static_summary,
            &presentation.offline_reader_shell_version,
            validated.overlay.scenario_id(),
            parent.artifact_digest(),
            presentation.auto_replay,
        );
        Some(render_offline_html_reader_v2(
            &child_bundle,
            HtmlCarrierProfile::V1,
            &reader_shell,
            wasm_bytes,
            limits.offline_reader,
        )?)
    } else {
        None
    };

    let inventory = build_dependency_inventory(
        &child_bundle,
        parent.artifact_digest(),
        &validated,
        parent_embedded_bytes,
        assembled.child_embedded_bytes,
        assembled.deduplicated_shared_count,
        assembled.deduplicated_bytes_saved,
        &assembled.dispositions_by_path,
        assembled.excluded_parent_entries,
    )?;

    let completeness_claim =
        classify_initial_completeness_claim(policy.parent_inclusion, &parent_caps, &child_caps);

    Ok(StagedChildInvestigation {
        bundle: child_bundle,
        capabilities: child_caps,
        ken_carrier_bytes,
        inert_html,
        offline_reader_html,
        dependency_inventory: inventory,
        release_status: ChildReleaseStatus::PrivateStagingOnlyNoGrant,
        completeness_claim,
        limits,
    })
}

/// Reconstructs the completed observed-baseline parent [`PortableBundleV2`] solely from a
/// self-contained child `BundleKindV2::Branch` bundle (zero access to the original parent file)
/// (`PR04`, `T11`).
///
/// Matches every entry declared by the embedded `parentManifest` against the child's verified
/// embedded blobs by `(sha256, size_bytes)` and re-verifies the reconstructed parent with
/// [`verify_bundle_v2`]. Fails closed with [`ChildAssemblyError::UnresolvedParentReference`] if
/// `child` is not a branch, omits `parentManifest`, references nested scenario ancestry, or lacks
/// any embedded blob required by the parent manifest — including when the parent manifest declared
/// non-semantic [`BundleRoleV2::Auxiliary`] blobs that were excluded during child assembly
/// (because reconstructing a byte-identical verified parent bundle requires every entry declared
/// in `parentManifest`).
///
/// # Errors
///
/// Returns [`ChildAssemblyError`] on unresolved parent references (including non-semantic
/// [`BundleRoleV2::Auxiliary`] parent blobs excluded during child assembly), nested ancestry, or
/// verification failure.
pub fn reconstruct_parent_bundle_from_child(
    child: &PortableBundleV2,
    limits: BundleLimitsV2,
) -> Result<PortableBundleV2, ChildAssemblyError> {
    let _caps = verify_bundle_v2(child, limits)?;
    if child.manifest.kind != BundleKindV2::Branch {
        return Err(ChildAssemblyError::UnresolvedParentReference {
            detail: "cannot reconstruct parent from a non-branch bundle".to_owned(),
        });
    }
    let Some(parent_ref) = &child.manifest.parent else {
        return Err(ChildAssemblyError::UnresolvedParentReference {
            detail: "branch bundle is missing parent artifact reference".to_owned(),
        });
    };
    let Some(EntryResolutionV2::Embedded {
        bytes: parent_manifest_bytes,
        ..
    }) = child.resolve_singleton_role(BundleRoleV2::ParentManifest)
    else {
        return Err(ChildAssemblyError::UnresolvedParentReference {
            detail: "child bundle does not embed parentManifest".to_owned(),
        });
    };

    let parent_manifest = parse_manifest_v2_bytes(parent_manifest_bytes, limits)?;
    if parent_manifest.artifact_digest != parent_ref.parent_artifact_digest {
        return Err(ChildAssemblyError::ScenarioBindingMismatch {
            field: "parentManifest.artifactDigest",
            expected: parent_ref.parent_artifact_digest.clone(),
            actual: parent_manifest.artifact_digest,
        });
    }
    if parent_manifest.kind != BundleKindV2::Baseline || parent_manifest.parent.is_some() {
        return Err(ChildAssemblyError::NestedScenarioAncestry {
            parent_artifact_digest: parent_manifest.artifact_digest,
        });
    }

    let child_blobs_by_digest = index_embedded_blobs_by_digest(child);
    let mut parent_files = Vec::with_capacity(parent_manifest.entries.len());
    for entry in &parent_manifest.entries {
        match &entry.availability {
            EntryAvailabilityV2::Embedded => {
                let Some(&bytes) =
                    child_blobs_by_digest.get(&(entry.sha256.as_str(), entry.size_bytes))
                else {
                    return Err(ChildAssemblyError::UnresolvedParentReference {
                        detail: format!(
                            "parent entry {:?} (role {:?}, sha256 {}) is not embedded in child",
                            entry.path, entry.role, entry.sha256
                        ),
                    });
                };
                parent_files.push((entry.path.clone(), bytes.to_vec()));
            }
            EntryAvailabilityV2::External { locator } => {
                return Err(ChildAssemblyError::UnresolvedParentReference {
                    detail: format!(
                        "parent entry {:?} is external ({locator:?}) and cannot be reconstructed offline",
                        entry.path
                    ),
                });
            }
        }
    }

    let reconstructed = PortableBundleV2 {
        manifest: parent_manifest,
        files: parent_files,
    };
    verify_bundle_v2(&reconstructed, limits)?;
    Ok(reconstructed)
}

/// Verified scenario artifacts parsed before child entry assembly.
struct ValidatedScenario {
    overlay: AssertionOverlay,
    branch_receipt: BranchReceipt,
}

/// Collected child entries and deduplication metrics before `export_bundle_v2`.
struct CollectedChildEntries {
    inputs: Vec<BundleEntryInputV2>,
    dispositions_by_path: BTreeMap<String, ChildDependencyDisposition>,
    excluded_parent_entries: Vec<ExcludedParentEntry>,
    child_embedded_bytes: usize,
    deduplicated_shared_count: usize,
    deduplicated_bytes_saved: usize,
}

fn verify_parent_baseline(
    parent: &PortableBundleV2,
    limits: BundleLimitsV2,
) -> Result<CarrierCapabilitiesV2, ChildAssemblyError> {
    let caps = verify_bundle_v2(parent, limits).map_err(ChildAssemblyError::InvalidParentBundle)?;
    if parent.manifest.kind != BundleKindV2::Baseline || parent.manifest.parent.is_some() {
        return Err(ChildAssemblyError::NestedScenarioAncestry {
            parent_artifact_digest: parent.artifact_digest().to_owned(),
        });
    }
    if parent
        .manifest
        .entries
        .iter()
        .any(|e| e.role.is_branch_only())
    {
        return Err(ChildAssemblyError::NestedScenarioAncestry {
            parent_artifact_digest: parent.artifact_digest().to_owned(),
        });
    }
    Ok(caps)
}

fn validate_and_bind_scenario(
    parent: &PortableBundleV2,
    scenario: &ChildScenarioSpec,
) -> Result<ValidatedScenario, ChildAssemblyError> {
    let overlay_str = std::str::from_utf8(&scenario.assertion_overlay_json).map_err(|_| {
        ChildAssemblyError::InvalidScenarioArtifact {
            field: "assertionOverlay",
            detail: "assertionOverlay is not valid UTF-8".to_owned(),
        }
    })?;
    let overlay = parse_assertion_overlay_json(overlay_str).map_err(|e| {
        ChildAssemblyError::InvalidScenarioArtifact {
            field: "assertionOverlay",
            detail: e.to_string(),
        }
    })?;
    let overlay_digest = compute_assertion_overlay_digest(&overlay).map_err(|e| {
        ChildAssemblyError::InvalidScenarioArtifact {
            field: "assertionOverlay",
            detail: e.to_string(),
        }
    })?;

    let baseline_val = decode_strict_json(&scenario.baseline_receipt_json).map_err(|e| {
        ChildAssemblyError::InvalidScenarioArtifact {
            field: "baselineReceipt",
            detail: e.to_string(),
        }
    })?;
    let baseline_receipt: DerivationReceipt =
        serde_json::from_value(baseline_val).map_err(|e| {
            ChildAssemblyError::InvalidScenarioArtifact {
                field: "baselineReceipt",
                detail: e.to_string(),
            }
        })?;

    let branch_receipt =
        decode_branch_receipt_json(&scenario.branch_receipt_json).map_err(|e| {
            ChildAssemblyError::InvalidScenarioArtifact {
                field: "branchReceipt",
                detail: e.to_string(),
            }
        })?;

    let lineage = decode_branch_lineage_json(&scenario.expected_lineage_json).map_err(|e| {
        ChildAssemblyError::InvalidScenarioArtifact {
            field: "expectedLineage",
            detail: e.to_string(),
        }
    })?;
    let lineage_digest = verify_branch_lineage(&lineage).map_err(|e| {
        ChildAssemblyError::InvalidScenarioArtifact {
            field: "expectedLineage",
            detail: e.to_string(),
        }
    })?;

    let expected_result_val = decode_strict_json(&scenario.expected_result_json).map_err(|e| {
        ChildAssemblyError::InvalidScenarioArtifact {
            field: "expectedResult",
            detail: e.to_string(),
        }
    })?;
    let expected_result_digest = extract_expected_result_digest(&expected_result_val)?;

    let explanation_digest = match &scenario.expected_explanation_json {
        Some(bytes) => {
            let expl = decode_branch_delta_json(bytes).map_err(|e| {
                ChildAssemblyError::InvalidScenarioArtifact {
                    field: "expectedExplanation",
                    detail: e.to_string(),
                }
            })?;
            let digest = verify_branch_delta_explanation(&expl).map_err(|e| {
                ChildAssemblyError::InvalidScenarioArtifact {
                    field: "expectedExplanation",
                    detail: e.to_string(),
                }
            })?;
            Some(digest)
        }
        None => None,
    };

    check_receipt_bindings(
        parent.artifact_digest(),
        &overlay,
        &overlay_digest,
        &baseline_receipt,
        &branch_receipt,
        expected_result_digest.as_deref(),
        &lineage_digest,
        explanation_digest.as_deref(),
    )?;

    Ok(ValidatedScenario {
        overlay,
        branch_receipt,
    })
}

fn extract_expected_result_digest(val: &Value) -> Result<Option<String>, ChildAssemblyError> {
    let Some(obj) = val.as_object() else {
        return Err(ChildAssemblyError::InvalidScenarioArtifact {
            field: "expectedResult",
            detail: "expectedResult must be a JSON object".to_owned(),
        });
    };
    let Some(digest_val) = obj.get("resultDigest") else {
        return Ok(None);
    };
    let Some(digest_str) = digest_val.as_str() else {
        return Err(ChildAssemblyError::InvalidScenarioArtifact {
            field: "expectedResult",
            detail: "expectedResult.resultDigest must be a string".to_owned(),
        });
    };
    Ok(Some(digest_str.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn check_receipt_bindings(
    parent_artifact_digest: &str,
    overlay: &AssertionOverlay,
    overlay_digest: &str,
    baseline_receipt: &DerivationReceipt,
    branch_receipt: &BranchReceipt,
    expected_result_digest: Option<&str>,
    expected_lineage_digest: &str,
    expected_explanation_digest: Option<&str>,
) -> Result<(), ChildAssemblyError> {
    if !branch_receipt.is_counterfactual {
        return Err(ChildAssemblyError::ScenarioBindingMismatch {
            field: "branchReceipt.isCounterfactual",
            expected: "true".to_owned(),
            actual: "false".to_owned(),
        });
    }
    check_equal(
        "branchReceipt.parentArtifactDigest",
        parent_artifact_digest,
        &branch_receipt.parent_artifact_digest,
    )?;
    check_equal(
        "branchReceipt.scenarioId",
        overlay.scenario_id(),
        &branch_receipt.scenario_id,
    )?;
    check_equal(
        "branchReceipt.overlayDigest",
        overlay_digest,
        &branch_receipt.overlay_digest,
    )?;
    check_equal(
        "branchReceipt.baseCutDigest",
        overlay.base_cut_digest(),
        &branch_receipt.base_cut_digest,
    )?;
    check_equal(
        "branchReceipt.baselineDerivationDigest",
        &baseline_receipt.derivation_digest,
        &branch_receipt.baseline_derivation_digest,
    )?;
    check_equal(
        "branchReceipt.baselineResultDigest",
        &baseline_receipt.result_digest,
        &branch_receipt.baseline_result_digest,
    )?;
    check_equal(
        "branchReceipt.lineageDigest",
        expected_lineage_digest,
        &branch_receipt.lineage_digest,
    )?;
    if let Some(res_digest) = expected_result_digest {
        check_equal(
            "branchReceipt.resultDigest",
            res_digest,
            &branch_receipt.result_digest,
        )?;
    }

    let scenario_identity = ScenarioIdentity::new(
        overlay.base_cut_digest().to_owned(),
        overlay_digest.to_owned(),
        branch_receipt.resolution_profile_digest.clone(),
    )
    .map_err(|e| ChildAssemblyError::InvalidScenarioArtifact {
        field: "scenarioIdentity",
        detail: e.to_string(),
    })?;
    let expected_scenario_digest = compute_scenario_digest(&scenario_identity)
        .map_err(|e| ChildAssemblyError::InvalidScenarioArtifact {
            field: "scenarioIdentity",
            detail: e.to_string(),
        })?
        .into_inner();
    check_equal(
        "branchReceipt.scenarioDigest",
        &expected_scenario_digest,
        &branch_receipt.scenario_digest,
    )?;

    match (
        expected_explanation_digest,
        branch_receipt.delta_digest.as_deref(),
    ) {
        (Some(expected), Some(actual)) => {
            check_equal("branchReceipt.deltaDigest", expected, actual)?;
        }
        (None, None) => {}
        (Some(expected), None) => {
            return Err(ChildAssemblyError::ScenarioBindingMismatch {
                field: "branchReceipt.deltaDigest",
                expected: expected.to_owned(),
                actual: "null".to_owned(),
            });
        }
        (None, Some(actual)) => {
            return Err(ChildAssemblyError::ScenarioBindingMismatch {
                field: "branchReceipt.deltaDigest",
                expected: "null".to_owned(),
                actual: actual.to_owned(),
            });
        }
    }

    Ok(())
}

fn check_equal(
    field: &'static str,
    expected: &str,
    actual: &str,
) -> Result<(), ChildAssemblyError> {
    if expected != actual {
        return Err(ChildAssemblyError::ScenarioBindingMismatch {
            field,
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        });
    }
    Ok(())
}

fn validate_presentation_markers(
    presentation: &ChildPresentationSpec,
) -> Result<(), ChildAssemblyError> {
    if !presentation.require_explicit_hypothetical_marker {
        return Ok(());
    }
    if !presentation
        .title
        .to_ascii_lowercase()
        .contains("hypothetical")
    {
        return Err(ChildAssemblyError::MissingHypotheticalPresentation { surface: "title" });
    }
    if !presentation
        .static_summary
        .to_ascii_lowercase()
        .contains("hypothetical")
    {
        return Err(ChildAssemblyError::MissingHypotheticalPresentation {
            surface: "static_summary",
        });
    }
    Ok(())
}

fn index_external_overrides(
    overrides: &[ExternalDependencyOverride],
) -> Result<BTreeMap<&str, &str>, ChildAssemblyError> {
    let mut map = BTreeMap::new();
    for ov in overrides {
        if map.insert(ov.path.as_str(), ov.locator.as_str()).is_some() {
            return Err(ChildAssemblyError::DuplicateExternalOverridePath {
                path: ov.path.clone(),
            });
        }
    }
    Ok(map)
}

fn is_inherited_shared_input_role(role: BundleRoleV2) -> bool {
    matches!(
        role,
        BundleRoleV2::Query
            | BundleRoleV2::BaseCatalog
            | BundleRoleV2::EvidenceCatalog
            | BundleRoleV2::NumericProfile
            | BundleRoleV2::ExecutionProfile
            | BundleRoleV2::ResolutionProfile
            | BundleRoleV2::CoverageManifest
            | BundleRoleV2::TrustSnapshot
            | BundleRoleV2::PinnedInput
    )
}

fn is_parent_only_commitment_role(role: BundleRoleV2) -> bool {
    matches!(
        role,
        BundleRoleV2::ExpectedResult
            | BundleRoleV2::ExpectedLineage
            | BundleRoleV2::ExpectedExplanation
            | BundleRoleV2::CoverageDecision
    )
}

/// Helper accumulating child entries with content-addressed deduplication and byte limits.
struct ChildEntryAccumulator {
    inputs: Vec<BundleEntryInputV2>,
    dispositions_by_path: BTreeMap<String, ChildDependencyDisposition>,
    used_paths: BTreeSet<String>,
    embedded_digests: BTreeSet<(String, u64)>,
    child_embedded_bytes: usize,
    parent_embedded_bytes: usize,
    limits: ChildAssemblyLimits,
}

impl ChildEntryAccumulator {
    fn new(parent_embedded_bytes: usize, limits: &ChildAssemblyLimits) -> Self {
        Self {
            inputs: Vec::new(),
            dispositions_by_path: BTreeMap::new(),
            used_paths: BTreeSet::new(),
            embedded_digests: BTreeSet::new(),
            child_embedded_bytes: 0,
            parent_embedded_bytes,
            limits: *limits,
        }
    }

    fn push_embedded(
        &mut self,
        role: BundleRoleV2,
        path: String,
        bytes: Vec<u8>,
        disposition: ChildDependencyDisposition,
    ) -> Result<(), ChildAssemblyError> {
        let next_entries = self.inputs.len().saturating_add(1);
        if next_entries > self.limits.bundle.max_entries {
            return Err(ChildAssemblyError::LimitExceeded {
                kind: "entries",
                limit: self.limits.bundle.max_entries,
                actual: next_entries,
            });
        }
        if bytes.len() > self.limits.bundle.max_entry_bytes {
            return Err(ChildAssemblyError::LimitExceeded {
                kind: "entry_bytes",
                limit: self.limits.bundle.max_entry_bytes,
                actual: bytes.len(),
            });
        }
        let next_child_total = self.child_embedded_bytes.checked_add(bytes.len()).ok_or(
            ChildAssemblyError::LimitExceeded {
                kind: "total_bytes",
                limit: self.limits.bundle.max_total_bytes,
                actual: usize::MAX,
            },
        )?;
        if next_child_total > self.limits.bundle.max_total_bytes {
            return Err(ChildAssemblyError::LimitExceeded {
                kind: "total_bytes",
                limit: self.limits.bundle.max_total_bytes,
                actual: next_child_total,
            });
        }
        let combined = self
            .parent_embedded_bytes
            .checked_add(next_child_total)
            .ok_or(ChildAssemblyError::LimitExceeded {
                kind: "combined_generation_bytes",
                limit: self.limits.max_combined_generation_bytes,
                actual: usize::MAX,
            })?;
        if combined > self.limits.max_combined_generation_bytes {
            return Err(ChildAssemblyError::LimitExceeded {
                kind: "combined_generation_bytes",
                limit: self.limits.max_combined_generation_bytes,
                actual: combined,
            });
        }

        let sha = sha256_hex(&bytes);
        let size_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.child_embedded_bytes = next_child_total;
        self.used_paths.insert(path.clone());
        self.dispositions_by_path.insert(path.clone(), disposition);
        self.embedded_digests.insert((sha, size_u64));
        self.inputs
            .push(BundleEntryInputV2::Embedded { role, path, bytes });
        Ok(())
    }

    fn push_external(
        &mut self,
        role: BundleRoleV2,
        path: String,
        locator: String,
        size_bytes: u64,
        sha256: String,
    ) -> Result<(), ChildAssemblyError> {
        let next_entries = self.inputs.len().saturating_add(1);
        if next_entries > self.limits.bundle.max_entries {
            return Err(ChildAssemblyError::LimitExceeded {
                kind: "entries",
                limit: self.limits.bundle.max_entries,
                actual: next_entries,
            });
        }
        self.used_paths.insert(path.clone());
        self.dispositions_by_path.insert(
            path.clone(),
            ChildDependencyDisposition::ExternalReferenceOnly,
        );
        self.inputs.push(BundleEntryInputV2::External {
            role,
            path,
            locator,
            size_bytes,
            sha256,
        });
        Ok(())
    }

    fn has_path_conflict(&self, candidate: &str) -> bool {
        if self.used_paths.contains(candidate) {
            return true;
        }
        // Reject ancestor conflicts: an existing path is a directory prefix of `candidate`.
        for (slash_idx, _) in candidate.match_indices('/') {
            if let Some(prefix) = candidate.get(..slash_idx)
                && self.used_paths.contains(prefix)
            {
                return true;
            }
        }
        // Reject descendant conflicts: `candidate` is a directory prefix of an existing path.
        let descendant_prefix = format!("{candidate}/");
        self.used_paths
            .range::<str, _>((
                std::ops::Bound::Included(descendant_prefix.as_str()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|next| next.starts_with(&descendant_prefix))
    }

    fn allocate_unique_path(&self, preferred: &str) -> String {
        if !self.has_path_conflict(preferred) {
            return preferred.to_owned();
        }
        // Avoid an infinite loop if `"parent"` itself is occupied in `used_paths`.
        let base_prefix = if self.used_paths.contains("parent") {
            "dedup"
        } else {
            "parent/dedup"
        };
        let mut suffix: usize = 1;
        loop {
            let candidate = format!("{base_prefix}-{suffix}/{preferred}");
            if !self.has_path_conflict(&candidate) {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn collect_deduplicated_child_entries(
    parent: &PortableBundleV2,
    scenario: ChildScenarioSpec,
    _validated: &ValidatedScenario,
    policy: &ChildAssemblyPolicy,
    override_map: &BTreeMap<&str, &str>,
    limits: &ChildAssemblyLimits,
    parent_embedded_bytes: usize,
) -> Result<CollectedChildEntries, ChildAssemblyError> {
    let mut acc = ChildEntryAccumulator::new(parent_embedded_bytes, limits);
    let mut matched_overrides: BTreeSet<&str> = BTreeSet::new();
    let mut excluded_parent_entries = Vec::new();
    let mut deduplicated_shared_count: usize = 0;
    let mut deduplicated_bytes_saved: usize = 0;
    let mut parent_has_resolution_profile = false;
    let mut parent_has_trust_snapshot = false;
    let mut scenario_replaces_parent_trust_snapshot = false;
    let mut parent_replaced_entries: Vec<(&BundleEntryV2, &[u8])> = Vec::new();

    // 1. Inherit required semantic input roles from parent (excluding non-semantic Auxiliary).
    for entry in &parent.manifest.entries {
        if entry.role == BundleRoleV2::Auxiliary {
            excluded_parent_entries.push(ExcludedParentEntry {
                role: entry.role,
                path: entry.path.clone(),
                size_bytes: entry.size_bytes,
                sha256: entry.sha256.clone(),
                reason: ParentExclusionReason::UnrelatedParentAuxiliary,
            });
            continue;
        }
        if is_parent_only_commitment_role(entry.role) {
            continue;
        }
        if !is_inherited_shared_input_role(entry.role) {
            continue;
        }

        // If scenario explicitly supplies replacement TrustSnapshot bytes (different from parent,
        // or supplying embedded bytes when parent's TrustSnapshot is external and not overridden),
        // preserve parent's embedded TrustSnapshot for parent replay below instead of duplicating
        // the singleton role.
        if entry.role == BundleRoleV2::TrustSnapshot {
            parent_has_trust_snapshot = true;
            if let Some(ref branch_ts) = scenario.trust_snapshot_json {
                let branch_ts_sha = sha256_hex(branch_ts);
                let branch_ts_len = u64::try_from(branch_ts.len()).unwrap_or(u64::MAX);
                let differs_from_parent =
                    branch_ts_sha != entry.sha256 || branch_ts_len != entry.size_bytes;
                let parent_is_external_unoverridden =
                    matches!(entry.availability, EntryAvailabilityV2::External { .. })
                        && !override_map.contains_key(entry.path.as_str());
                if differs_from_parent || parent_is_external_unoverridden {
                    scenario_replaces_parent_trust_snapshot = true;
                    if let Some(EntryResolutionV2::Embedded { bytes, .. }) =
                        parent.resolve_path(&entry.path)
                    {
                        parent_replaced_entries.push((entry, bytes));
                    }
                    continue;
                }
            }
        }
        if entry.role == BundleRoleV2::ResolutionProfile {
            parent_has_resolution_profile = true;
            if let Some(ref branch_rp) = scenario.resolution_profile_json {
                let branch_rp_sha = sha256_hex(branch_rp);
                let branch_rp_len = u64::try_from(branch_rp.len()).unwrap_or(u64::MAX);
                if branch_rp_sha != entry.sha256 || branch_rp_len != entry.size_bytes {
                    return Err(ChildAssemblyError::ScenarioBindingMismatch {
                        field: "resolutionProfile",
                        expected: entry.sha256.clone(),
                        actual: branch_rp_sha,
                    });
                }
            }
        }

        if let Some(&locator) = override_map.get(entry.path.as_str()) {
            matched_overrides.insert(entry.path.as_str());
            acc.push_external(
                entry.role,
                entry.path.clone(),
                locator.to_owned(),
                entry.size_bytes,
                entry.sha256.clone(),
            )?;
            continue;
        }

        match parent.resolve_path(&entry.path) {
            Some(EntryResolutionV2::Embedded { bytes, .. }) => {
                acc.push_embedded(
                    entry.role,
                    entry.path.clone(),
                    bytes.to_vec(),
                    ChildDependencyDisposition::SharedDeduplicated,
                )?;
                deduplicated_shared_count = deduplicated_shared_count.saturating_add(1);
                deduplicated_bytes_saved = deduplicated_bytes_saved.saturating_add(bytes.len());
            }
            Some(EntryResolutionV2::External { locator, .. }) => {
                acc.push_external(
                    entry.role,
                    entry.path.clone(),
                    locator.to_owned(),
                    entry.size_bytes,
                    entry.sha256.clone(),
                )?;
            }
            None => {
                return Err(ChildAssemblyError::UnresolvedParentReference {
                    detail: format!("parent entry {:?} could not be resolved", entry.path),
                });
            }
        }
    }

    // Fail closed if any override path did not match an inherited parent entry.
    for path in override_map.keys() {
        if !matched_overrides.contains(path) {
            return Err(ChildAssemblyError::UnknownExternalOverridePath {
                path: (*path).to_owned(),
            });
        }
    }

    // 2. Add branch-specific scenario entries.
    if !parent_has_resolution_profile {
        let Some(rp_bytes) = scenario.resolution_profile_json else {
            return Err(ChildAssemblyError::InvalidScenarioArtifact {
                field: "resolutionProfile",
                detail: "resolutionProfile is required when parent baseline omits it".to_owned(),
            });
        };
        let path = acc.allocate_unique_path("profiles/resolution.json");
        acc.push_embedded(
            BundleRoleV2::ResolutionProfile,
            path,
            rp_bytes,
            ChildDependencyDisposition::BranchSpecific,
        )?;
    }

    if let Some(ts_bytes) = scenario.trust_snapshot_json
        && (!parent_has_trust_snapshot || scenario_replaces_parent_trust_snapshot)
    {
        let path = acc.allocate_unique_path("evidence/branch-trust.snapshot.json");
        acc.push_embedded(
            BundleRoleV2::TrustSnapshot,
            path,
            ts_bytes,
            ChildDependencyDisposition::BranchSpecific,
        )?;
    }

    if let Some(cov_dec_bytes) = scenario.coverage_decision_json {
        let path = acc.allocate_unique_path("evidence/branch-coverage.decision.json");
        acc.push_embedded(
            BundleRoleV2::CoverageDecision,
            path,
            cov_dec_bytes,
            ChildDependencyDisposition::BranchSpecific,
        )?;
    }

    let expected_res_path = acc.allocate_unique_path("expected/branch-result.json");
    acc.push_embedded(
        BundleRoleV2::ExpectedResult,
        expected_res_path,
        scenario.expected_result_json,
        ChildDependencyDisposition::BranchSpecific,
    )?;

    let expected_lin_path = acc.allocate_unique_path("expected/branch-lineage.json");
    acc.push_embedded(
        BundleRoleV2::ExpectedLineage,
        expected_lin_path,
        scenario.expected_lineage_json,
        ChildDependencyDisposition::BranchSpecific,
    )?;

    if let Some(expl_bytes) = scenario.expected_explanation_json {
        let path = acc.allocate_unique_path("expected/branch-explanation.json");
        acc.push_embedded(
            BundleRoleV2::ExpectedExplanation,
            path,
            expl_bytes,
            ChildDependencyDisposition::BranchSpecific,
        )?;
    }

    let overlay_path = acc.allocate_unique_path("branch/assertion-overlay.json");
    acc.push_embedded(
        BundleRoleV2::AssertionOverlay,
        overlay_path,
        scenario.assertion_overlay_json,
        ChildDependencyDisposition::BranchSpecific,
    )?;

    let baseline_rcpt_path = acc.allocate_unique_path("branch/baseline-receipt.json");
    acc.push_embedded(
        BundleRoleV2::BaselineReceipt,
        baseline_rcpt_path,
        scenario.baseline_receipt_json,
        ChildDependencyDisposition::BranchSpecific,
    )?;

    let branch_rcpt_path = acc.allocate_unique_path("branch/branch-receipt.json");
    acc.push_embedded(
        BundleRoleV2::BranchReceipt,
        branch_rcpt_path,
        scenario.branch_receipt_json,
        ChildDependencyDisposition::BranchSpecific,
    )?;

    // 3. Include ParentManifest and deduplicated parent-only BaselineInput blobs when requested.
    match policy.parent_inclusion {
        ParentInclusionMode::FullOfflineReplay => {
            let parent_manifest_bytes = encode_manifest_v2_jcs(&parent.manifest)?;
            let parent_manifest_path = acc.allocate_unique_path(CHILD_PARENT_MANIFEST_PATH);
            acc.push_embedded(
                BundleRoleV2::ParentManifest,
                parent_manifest_path,
                parent_manifest_bytes,
                ChildDependencyDisposition::BranchSpecific,
            )?;

            // Add parent-only semantic commitments not already satisfied by an identical embedded
            // blob under `BundleRoleV2::Auxiliary` (withheld from PR05 isolated replay evaluators
            // so parent expected answers can never leak into evaluator input roles).
            for entry in &parent.manifest.entries {
                if !is_parent_only_commitment_role(entry.role) {
                    continue;
                }
                let digest_key = (entry.sha256.clone(), entry.size_bytes);
                if acc.embedded_digests.contains(&digest_key) {
                    // Content already stored once in child (e.g. E19 identical expected result!).
                    deduplicated_shared_count = deduplicated_shared_count.saturating_add(1);
                    let saved = usize::try_from(entry.size_bytes).unwrap_or(0);
                    deduplicated_bytes_saved = deduplicated_bytes_saved.saturating_add(saved);
                    continue;
                }
                if let Some(EntryResolutionV2::Embedded { bytes, .. }) =
                    parent.resolve_path(&entry.path)
                {
                    let baseline_path =
                        acc.allocate_unique_path(&format!("parent/baseline/{}", entry.path));
                    acc.push_embedded(
                        BundleRoleV2::Auxiliary,
                        baseline_path,
                        bytes.to_vec(),
                        ChildDependencyDisposition::InheritedParentBaselineOnly,
                    )?;
                }
            }

            // Preserve any replaced parent TrustSnapshot blob if its digest is not already embedded.
            for (entry, bytes) in parent_replaced_entries {
                let digest_key = (entry.sha256.clone(), entry.size_bytes);
                if !acc.embedded_digests.contains(&digest_key) {
                    let baseline_path =
                        acc.allocate_unique_path(&format!("parent/baseline/{}", entry.path));
                    acc.push_embedded(
                        BundleRoleV2::Auxiliary,
                        baseline_path,
                        bytes.to_vec(),
                        ChildDependencyDisposition::InheritedParentBaselineOnly,
                    )?;
                }
            }
        }
        ParentInclusionMode::DigestReferenceOnly => {
            for entry in &parent.manifest.entries {
                if is_parent_only_commitment_role(entry.role) {
                    excluded_parent_entries.push(ExcludedParentEntry {
                        role: entry.role,
                        path: entry.path.clone(),
                        size_bytes: entry.size_bytes,
                        sha256: entry.sha256.clone(),
                        reason: ParentExclusionReason::OmittedByDigestReferenceOnlyPolicy,
                    });
                }
            }
        }
    }

    Ok(CollectedChildEntries {
        inputs: acc.inputs,
        dispositions_by_path: acc.dispositions_by_path,
        excluded_parent_entries,
        child_embedded_bytes: acc.child_embedded_bytes,
        deduplicated_shared_count,
        deduplicated_bytes_saved,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_dependency_inventory(
    child_bundle: &PortableBundleV2,
    parent_artifact_digest: &str,
    validated: &ValidatedScenario,
    parent_embedded_bytes: usize,
    child_embedded_bytes: usize,
    deduplicated_shared_entry_count: usize,
    deduplicated_bytes_saved: usize,
    dispositions_by_path: &BTreeMap<String, ChildDependencyDisposition>,
    excluded_parent_entries: Vec<ExcludedParentEntry>,
) -> Result<ChildDependencyInventory, ChildAssemblyError> {
    let combined_generation_bytes = parent_embedded_bytes
        .checked_add(child_embedded_bytes)
        .ok_or(ChildAssemblyError::LimitExceeded {
            kind: "combined_generation_bytes",
            limit: usize::MAX,
            actual: usize::MAX,
        })?;
    let mut entries = Vec::with_capacity(child_bundle.manifest.entries.len());
    for entry in &child_bundle.manifest.entries {
        let disposition = dispositions_by_path
            .get(&entry.path)
            .copied()
            .unwrap_or(ChildDependencyDisposition::BranchSpecific);
        entries.push(ChildDependencyEntry {
            role: entry.role,
            path: entry.path.clone(),
            size_bytes: entry.size_bytes,
            sha256: entry.sha256.clone(),
            disposition,
        });
    }
    Ok(ChildDependencyInventory {
        child_artifact_digest: child_bundle.artifact_digest().to_owned(),
        parent_artifact_digest: parent_artifact_digest.to_owned(),
        scenario_id: validated.overlay.scenario_id().to_owned(),
        scenario_digest: validated.branch_receipt.scenario_digest.clone(),
        parent_embedded_bytes,
        child_embedded_bytes,
        combined_generation_bytes,
        deduplicated_shared_entry_count,
        deduplicated_bytes_saved,
        entries,
        excluded_parent_entries,
    })
}

fn classify_initial_completeness_claim(
    inclusion_mode: ParentInclusionMode,
    parent_caps: &CarrierCapabilitiesV2,
    child_caps: &CarrierCapabilitiesV2,
) -> ChildOfflineCompletenessClaim {
    let mut reasons = Vec::new();
    if inclusion_mode == ParentInclusionMode::DigestReferenceOnly {
        reasons.push(ChildIncompleteReason::ParentManifestOmitted);
    }
    if !parent_caps.offline_complete {
        reasons.push(ChildIncompleteReason::ParentNotOfflineComplete);
    }
    for ext in &child_caps.external_dependencies {
        reasons.push(ChildIncompleteReason::ExternalDependencyPresent {
            path: ext.path.clone(),
            locator: ext.locator.clone(),
        });
    }
    if !child_caps.parent_replay_available && reasons.is_empty() {
        reasons.push(ChildIncompleteReason::ParentReplayMaterialMissing);
    }

    if reasons.is_empty() && child_caps.offline_complete && child_caps.parent_replay_available {
        ChildOfflineCompletenessClaim::PendingRelocatedReplayCheck
    } else {
        ChildOfflineCompletenessClaim::NotOfflineComplete { reasons }
    }
}

fn ensure_hypothetical_title(title: &str) -> String {
    let trimmed = title.trim();
    if trimmed.starts_with(HYPOTHETICAL_TITLE_PREFIX) {
        trimmed.to_owned()
    } else if trimmed.is_empty() {
        format!("{HYPOTHETICAL_TITLE_PREFIX} Counterfactual Investigation")
    } else {
        format!("{HYPOTHETICAL_TITLE_PREFIX} {trimmed}")
    }
}

fn ensure_hypothetical_summary(
    summary: &str,
    scenario_id: &str,
    parent_artifact_digest: &str,
) -> String {
    let short_parent = parent_artifact_digest
        .get(..16)
        .unwrap_or(parent_artifact_digest);
    let trimmed = summary.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("hypothetical") && trimmed.contains(scenario_id) {
        trimmed.to_owned()
    } else if trimmed.is_empty() {
        format!(
            "Hypothetical counterfactual scenario {scenario_id} (parent {short_parent}..., observed baseline unchanged)."
        )
    } else {
        format!(
            "Hypothetical counterfactual scenario {scenario_id} (parent {short_parent}...): {trimmed}"
        )
    }
}

fn sum_embedded_bytes(
    files: &[(String, Vec<u8>)],
    max_total: usize,
) -> Result<usize, ChildAssemblyError> {
    let mut total: usize = 0;
    for (_, bytes) in files {
        total = total
            .checked_add(bytes.len())
            .ok_or(ChildAssemblyError::LimitExceeded {
                kind: "total_bytes",
                limit: max_total,
                actual: usize::MAX,
            })?;
    }
    Ok(total)
}

fn index_embedded_blobs_by_digest(child: &PortableBundleV2) -> BTreeMap<(&str, u64), &[u8]> {
    let mut files_by_path: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for (p, b) in &child.files {
        files_by_path.insert(p.as_str(), b.as_slice());
    }
    let mut by_digest = BTreeMap::new();
    for entry in &child.manifest.entries {
        if matches!(entry.availability, EntryAvailabilityV2::Embedded)
            && let Some(&bytes) = files_by_path.get(entry.path.as_str())
        {
            by_digest.insert((entry.sha256.as_str(), entry.size_bytes), bytes);
        }
    }
    by_digest
}

fn assert_paths_disjoint(
    staging_dir: &Path,
    relocated_dir: &Path,
) -> Result<(), ChildAssemblyError> {
    if staging_dir == relocated_dir {
        return Err(ChildAssemblyError::InvalidStagingDirectory {
            detail: "staging_dir and relocated_dir must be distinct directories".to_owned(),
        });
    }
    if staging_dir.starts_with(relocated_dir) || relocated_dir.starts_with(staging_dir) {
        return Err(ChildAssemblyError::InvalidStagingDirectory {
            detail: "staging_dir and relocated_dir must not overlap as ancestor/descendant"
                .to_owned(),
        });
    }
    Ok(())
}

fn reject_symlink_or_non_dir(
    path: &Path,
    label: &'static str,
    allow_missing: bool,
) -> Result<(), ChildAssemblyError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ChildAssemblyError::InvalidStagingDirectory {
                    detail: format!("{label} must not be a symbolic link"),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(ChildAssemblyError::InvalidStagingDirectory {
                    detail: format!("{label} exists and is not a directory"),
                });
            }
            Ok(())
        }
        Err(err) if allow_missing && err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ChildAssemblyError::Io(err.to_string())),
    }
}

fn normalize_staging_path(path: &Path, label: &'static str) -> Result<PathBuf, ChildAssemblyError> {
    if path.as_os_str().is_empty() {
        return Err(ChildAssemblyError::InvalidStagingDirectory {
            detail: format!("{label} must not be empty"),
        });
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(ChildAssemblyError::InvalidStagingDirectory {
                    detail: format!("{label} must not contain parent-directory (`..`) components"),
                });
            }
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.as_os_str().is_empty() {
        normalized.push(".");
    }
    Ok(normalized)
}

fn resolve_existing_prefix(
    normalized: &Path,
    label: &'static str,
) -> Result<PathBuf, ChildAssemblyError> {
    let mut cursor = normalized;
    let mut missing_suffix = Vec::new();
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(_) => {
                let mut resolved = fs::canonicalize(cursor).map_err(|err| {
                    ChildAssemblyError::InvalidStagingDirectory {
                        detail: format!("{label} contains an unresolvable path ancestor: {err}"),
                    }
                })?;
                for part in missing_suffix.into_iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(file_name) = cursor.file_name() else {
                    return Err(ChildAssemblyError::InvalidStagingDirectory {
                        detail: format!("{label} has no resolvable ancestor directory"),
                    });
                };
                missing_suffix.push(file_name.to_os_string());
                match cursor.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
                    _ => {
                        let mut resolved = fs::canonicalize(Path::new(".")).map_err(|e| {
                            ChildAssemblyError::InvalidStagingDirectory {
                                detail: format!("failed to canonicalize working directory: {e}"),
                            }
                        })?;
                        for part in missing_suffix.into_iter().rev() {
                            resolved.push(part);
                        }
                        return Ok(resolved);
                    }
                }
            }
            Err(err) => return Err(ChildAssemblyError::Io(err.to_string())),
        }
    }
}

fn reject_non_empty_dir(
    path: &Path,
    label: &'static str,
    allow_missing: bool,
) -> Result<(), ChildAssemblyError> {
    match fs::read_dir(path) {
        Ok(mut entries) => {
            if let Some(entry_res) = entries.next() {
                entry_res.map_err(|err| ChildAssemblyError::Io(err.to_string()))?;
                return Err(ChildAssemblyError::InvalidStagingDirectory {
                    detail: format!("{label} already exists and is not empty"),
                });
            }
            Ok(())
        }
        Err(err) if allow_missing && err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ChildAssemblyError::Io(err.to_string())),
    }
}

fn validate_disjoint_staging_dirs(
    staging_dir: &Path,
    relocated_dir: &Path,
) -> Result<(), ChildAssemblyError> {
    let norm_stage = normalize_staging_path(staging_dir, "staging_dir")?;
    let norm_reloc = normalize_staging_path(relocated_dir, "relocated_dir")?;
    reject_symlink_or_non_dir(&norm_stage, "staging_dir", true)?;
    reject_symlink_or_non_dir(&norm_reloc, "relocated_dir", true)?;
    reject_non_empty_dir(&norm_stage, "staging_dir", true)?;
    reject_non_empty_dir(&norm_reloc, "relocated_dir", true)?;
    assert_paths_disjoint(&norm_stage, &norm_reloc)?;

    let resolved_stage = resolve_existing_prefix(&norm_stage, "staging_dir")?;
    let resolved_reloc = resolve_existing_prefix(&norm_reloc, "relocated_dir")?;
    assert_paths_disjoint(&resolved_stage, &resolved_reloc)?;
    Ok(())
}

fn prepare_canonical_disjoint_staging_dirs(
    staging_dir: &Path,
    relocated_dir: &Path,
) -> Result<(PathBuf, PathBuf), ChildAssemblyError> {
    validate_disjoint_staging_dirs(staging_dir, relocated_dir)?;
    fs::create_dir_all(staging_dir).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
    fs::create_dir_all(relocated_dir).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
    reject_symlink_or_non_dir(staging_dir, "staging_dir", false)?;
    reject_symlink_or_non_dir(relocated_dir, "relocated_dir", false)?;
    let canon_stage =
        fs::canonicalize(staging_dir).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
    let canon_reloc =
        fs::canonicalize(relocated_dir).map_err(|e| ChildAssemblyError::Io(e.to_string()))?;
    assert_paths_disjoint(&canon_stage, &canon_reloc)?;
    reject_non_empty_dir(&canon_stage, "staging_dir", false)?;
    reject_non_empty_dir(&canon_reloc, "relocated_dir", false)?;
    Ok((canon_stage, canon_reloc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hypothetical_shell_helpers_always_prefix_title_and_mark_summary() {
        let shell = build_hypothetical_html_shell(
            "Quarterly Totals",
            "Total is 10.",
            "ken.shell-inert/v1",
            "sc-1",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        );
        assert_eq!(shell.title, "[HYPOTHETICAL] Quarterly Totals");
        assert!(shell.static_summary.contains("Hypothetical"));
        assert!(shell.static_summary.contains("sc-1"));
        assert!(shell.static_summary.contains("abcdef0123456789"));

        // Already-prefixed title is not double-prefixed.
        let already = build_hypothetical_offline_reader_shell(
            "[HYPOTHETICAL] Already Tagged",
            "Hypothetical counterfactual scenario sc-1: Total is 10.",
            HTML_OFFLINE_READER_SHELL_VERSION,
            "sc-1",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            true,
        );
        assert_eq!(already.title, "[HYPOTHETICAL] Already Tagged");
        assert_eq!(
            already.static_summary,
            "Hypothetical counterfactual scenario sc-1: Total is 10."
        );
    }

    #[test]
    fn overlapping_staging_and_relocated_dirs_are_rejected() {
        let base = Path::new("/tmp/ken-child-stage-check");
        let nested = Path::new("/tmp/ken-child-stage-check/sub");
        assert!(matches!(
            validate_disjoint_staging_dirs(base, base),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));
        assert!(matches!(
            validate_disjoint_staging_dirs(base, nested),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));
        assert!(matches!(
            validate_disjoint_staging_dirs(nested, base),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));
    }

    #[test]
    fn parent_dir_traversal_aliasing_staging_dirs_are_rejected() {
        let stage = Path::new("/tmp/ken-child-f6/stage");
        let aliased = Path::new("/tmp/ken-child-f6/other/../stage");
        let nested_aliased = Path::new("/tmp/ken-child-f6/other/../stage/sub");
        let rel_stage = Path::new("stage");
        let rel_aliased = Path::new("other/../stage");
        let dot_aliased = Path::new("/tmp/ken-child-f6/./stage");

        for (lhs, rhs) in [
            (stage, aliased),
            (aliased, stage),
            (stage, nested_aliased),
            (rel_stage, rel_aliased),
            (rel_aliased, rel_stage),
            (stage, dot_aliased),
            (Path::new(""), stage),
            (stage, Path::new("")),
        ] {
            assert!(
                matches!(
                    validate_disjoint_staging_dirs(lhs, rhs),
                    Err(ChildAssemblyError::InvalidStagingDirectory { .. })
                ),
                "expected InvalidStagingDirectory for ({}, {})",
                lhs.display(),
                rhs.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_aliasing_staging_dirs_are_rejected() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("ken-child-f6-symlink-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let stage_real = root.join("stage_real");
        let reloc_real = root.join("reloc_real");
        let unrelated_real = root.join("unrelated_real");
        fs::create_dir_all(&stage_real).expect("create stage_real");
        fs::create_dir_all(&reloc_real).expect("create reloc_real");
        fs::create_dir_all(&unrelated_real).expect("create unrelated_real");

        let link_to_reloc = root.join("link_to_reloc");
        let link_to_stage = root.join("link_to_stage");
        let link_to_unrelated = root.join("link_to_unrelated");
        let dangling_link = root.join("dangling_link");
        symlink(&reloc_real, &link_to_reloc).expect("symlink to reloc");
        symlink(&stage_real, &link_to_stage).expect("symlink to stage");
        symlink(&unrelated_real, &link_to_unrelated).expect("symlink to unrelated");
        symlink(root.join("does_not_exist"), &dangling_link).expect("dangling symlink");

        // Direct symlink aliasing and non-directory symlink targets must be rejected.
        for (lhs, rhs) in [
            (link_to_reloc.as_path(), reloc_real.as_path()),
            (stage_real.as_path(), link_to_stage.as_path()),
            (link_to_unrelated.as_path(), reloc_real.as_path()),
            (stage_real.as_path(), link_to_unrelated.as_path()),
            (dangling_link.as_path(), reloc_real.as_path()),
        ] {
            assert!(
                matches!(
                    validate_disjoint_staging_dirs(lhs, rhs),
                    Err(ChildAssemblyError::InvalidStagingDirectory { .. })
                ),
                "expected symlink rejection for ({}, {})",
                lhs.display(),
                rhs.display()
            );
        }

        // Non-existent descendant through a symlink pointing into relocated_dir must be rejected.
        let nested_via_symlink = link_to_reloc.join("nested_child");
        assert!(
            matches!(
                validate_disjoint_staging_dirs(&nested_via_symlink, &reloc_real),
                Err(ChildAssemblyError::InvalidStagingDirectory { .. })
            ),
            "expected symlink-ancestor overlap rejection"
        );
        assert!(
            matches!(
                validate_disjoint_staging_dirs(&reloc_real, &nested_via_symlink),
                Err(ChildAssemblyError::InvalidStagingDirectory { .. })
            ),
            "expected reverse symlink-ancestor overlap rejection"
        );

        // Truly disjoint real directories (even under macOS /var -> /private/var) succeed.
        assert!(
            validate_disjoint_staging_dirs(&stage_real, &reloc_real).is_ok(),
            "disjoint real directories must be accepted"
        );
        assert!(
            validate_disjoint_staging_dirs(&root.join("fresh_stage"), &root.join("fresh_reloc"))
                .is_ok(),
            "disjoint non-existent directories under real parent must be accepted"
        );

        // Post-create canonical preparation creates and returns canonical disjoint paths.
        let fresh_stage = root.join("prep_stage");
        let fresh_reloc = root.join("prep_reloc");
        let (canon_stage, canon_reloc) =
            prepare_canonical_disjoint_staging_dirs(&fresh_stage, &fresh_reloc)
                .expect("disjoint fresh dirs prepare cleanly");
        assert_ne!(canon_stage, canon_reloc);
        assert!(!canon_stage.starts_with(&canon_reloc));
        assert!(!canon_reloc.starts_with(&canon_stage));
        assert!(canon_stage.is_dir());
        assert!(canon_reloc.is_dir());

        // Non-directory existing path is also rejected.
        let regular_file = root.join("not_a_dir.txt");
        fs::write(&regular_file, b"hello").expect("write regular file");
        assert!(matches!(
            validate_disjoint_staging_dirs(&regular_file, &reloc_real),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));

        let _ = fs::remove_dir_all(&root);
    }

    fn build_minimal_parent_bundle(
        query_path: &str,
        res_profile_bytes: Vec<u8>,
        extra_parent_entries: Vec<BundleEntryInputV2>,
    ) -> PortableBundleV2 {
        let mut parent_entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: query_path.to_owned(),
                bytes: br#"{"query":"minimal"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.json".to_owned(),
                bytes: br#"{"catalog":"base"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.json".to_owned(),
                bytes: br#"{"catalog":"evidence"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: br#"{"profile":"exact"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: br#"{"profile":"ken.exec/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: res_profile_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage-manifest.json".to_owned(),
                bytes: br#"{"manifest":"minimal"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/data.jsonl".to_owned(),
                bytes: b"{\"row\":1}\n".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: br#"{"rows":[]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: br#"{"rows":[]}"#.to_vec(),
            },
        ];
        parent_entries.extend(extra_parent_entries);

        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            parent_entries,
            BundleLimitsV2::default(),
        )
        .expect("export minimal parent baseline")
    }

    fn build_minimal_branch_receipt_json(
        parent_artifact_digest: &str,
        overlay_digest: &str,
        res_profile_digest: &str,
        lineage_digest: &str,
    ) -> Vec<u8> {
        use ken_delta::{BRANCH_RECEIPT_VERSION, BranchDeltaStatus, canonical_branch_receipt_jcs};

        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        let digest_c = "c".repeat(64);
        let digest_d = "d".repeat(64);
        let digest_e = "e".repeat(64);
        let digest_f = "f".repeat(64);
        let scenario_identity = ScenarioIdentity::new(
            digest_a.clone(),
            overlay_digest.to_owned(),
            res_profile_digest.to_owned(),
        )
        .expect("scenario identity");
        let scenario_digest = compute_scenario_digest(&scenario_identity)
            .expect("scenario digest")
            .into_inner();

        let branch_receipt = BranchReceipt {
            version: BRANCH_RECEIPT_VERSION.to_owned(),
            is_counterfactual: true,
            scenario_id: "sc-unit".to_owned(),
            scenario_digest,
            overlay_digest: overlay_digest.to_owned(),
            parent_artifact_digest: parent_artifact_digest.to_owned(),
            base_cut_digest: digest_a,
            baseline_derivation_digest: digest_c,
            baseline_result_digest: digest_d,
            query_ir_digest: digest_e.clone(),
            catalog_digest: digest_f.clone(),
            evidence_catalog_digest: digest_f.clone(),
            numeric_profile_digest: digest_e,
            execution_profile: "ken.exec/v1".to_owned(),
            resolution_profile_digest: res_profile_digest.to_owned(),
            scope_digest: digest_b,
            footprint_digest: digest_f.clone(),
            coverage_decision_digest: digest_f.clone(),
            resolution_trace_digest: digest_f.clone(),
            lineage_digest: lineage_digest.to_owned(),
            result_digest: digest_f,
            delta_status: BranchDeltaStatus::UnsupportedDecomposition,
            delta_digest: None,
        };
        canonical_branch_receipt_jcs(&branch_receipt)
            .expect("encode branch receipt")
            .into_bytes()
    }

    fn build_minimal_parent_and_scenario(
        query_path: &str,
        extra_parent_entries: Vec<BundleEntryInputV2>,
        trust_snapshot_json: Option<Vec<u8>>,
    ) -> (PortableBundleV2, ChildScenarioSpec) {
        use ken_delta::{BranchLineageRecord, canonical_branch_lineage_jcs, verify_branch_lineage};
        use ken_exec::{DERIVATION_RECEIPT_VERSION, DerivationReceipt, ExecutionMetadata};
        use ken_history::{
            AssertionOverlay, AssertionOverlayTarget, OverlayBinding,
            compute_assertion_overlay_digest, serialize_assertion_overlay_jcs,
        };

        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        let digest_c = "c".repeat(64);
        let digest_d = "d".repeat(64);
        let digest_e = "e".repeat(64);
        let digest_f = "f".repeat(64);
        let res_profile_bytes = br#"{"version":"ken.resolution-profile/v1"}"#.to_vec();
        let res_profile_digest = sha256_hex(&res_profile_bytes);
        let parent =
            build_minimal_parent_bundle(query_path, res_profile_bytes, extra_parent_entries);

        let overlay = AssertionOverlay::new(
            "sc-unit".to_owned(),
            OverlayBinding {
                base_cut_digest: digest_a.clone(),
                provider: "parley".to_owned(),
                namespace: "ns".to_owned(),
                relation: "rel".to_owned(),
                scope_digest: digest_b,
            },
            vec![AssertionOverlayTarget::new("f1".to_owned(), "run-1".to_owned(), 1).unwrap()],
        )
        .expect("build overlay");
        let overlay_digest = compute_assertion_overlay_digest(&overlay).expect("overlay digest");
        let overlay_json = serialize_assertion_overlay_jcs(&overlay)
            .expect("overlay jcs")
            .into_bytes();

        let baseline_receipt = DerivationReceipt {
            version: DERIVATION_RECEIPT_VERSION.to_owned(),
            derivation_digest: digest_c,
            result_digest: digest_d,
            query_ir_digest: digest_e.clone(),
            cut_digest: digest_a,
            catalog_digest: digest_f,
            numeric_profile_id: "bunny.exact/v1".to_owned(),
            numeric_profile_digest: digest_e,
            execution_profile: "ken.exec/v1".to_owned(),
            authorized_scope: vec!["rel".to_owned()],
            lineage_refs: Vec::new(),
            row_count: 0,
            metadata: ExecutionMetadata {
                invocation_id: "unit-inv".to_owned(),
                physical_plan_id: "unit-plan".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        };
        let baseline_receipt_json =
            serde_json::to_vec(&baseline_receipt).expect("encode baseline receipt");

        let lineage = BranchLineageRecord::from_rows(&[]).expect("empty lineage");
        let lineage_digest = verify_branch_lineage(&lineage).expect("lineage digest");
        let expected_lineage_json = canonical_branch_lineage_jcs(&lineage)
            .expect("encode branch lineage")
            .into_bytes();
        let branch_receipt_json = build_minimal_branch_receipt_json(
            parent.artifact_digest(),
            &overlay_digest,
            &res_profile_digest,
            &lineage_digest,
        );

        let scenario = ChildScenarioSpec {
            assertion_overlay_json: overlay_json,
            baseline_receipt_json,
            branch_receipt_json,
            expected_result_json: br#"{"rows":[]}"#.to_vec(),
            expected_lineage_json,
            expected_explanation_json: None,
            coverage_decision_json: None,
            resolution_profile_json: None,
            trust_snapshot_json,
        };

        (parent, scenario)
    }

    #[test]
    fn parent_query_at_branch_path_assembles_without_path_prefix_conflict() {
        // CR-1: Parent stores Query at "branch", which is an ancestor of
        // "branch/assertion-overlay.json", "branch/baseline-receipt.json", etc.
        let (parent, scenario) = build_minimal_parent_and_scenario("branch", Vec::new(), None);
        let staged = assemble_staged_child_investigation(
            &parent,
            scenario,
            &ChildAssemblyPolicy::default(),
            &ChildPresentationSpec::default(),
            ChildAssemblyLimits::default(),
        )
        .expect("child assembly must allocate conflict-free paths when parent uses \"branch\"");

        assert!(staged.bundle().resolve_path("branch").is_some());
        assert!(
            staged
                .bundle()
                .resolve_singleton_role(BundleRoleV2::AssertionOverlay)
                .is_some()
        );
    }

    #[test]
    fn allocate_unique_path_rejects_ancestor_descendant_and_suffixed_prefix_conflicts() {
        let limits = ChildAssemblyLimits::default();
        let mut acc = ChildEntryAccumulator::new(0, &limits);
        acc.used_paths.insert("branch".to_owned());
        acc.used_paths.insert("parent/dedup-1".to_owned());
        acc.used_paths
            .insert("parent/dedup-2/branch/assertion-overlay.json/nested".to_owned());
        acc.used_paths.insert("dir/existing.json".to_owned());

        // Ancestor conflict on preferred ("branch") + ancestor conflict on dedup-1 +
        // descendant conflict on dedup-2 -> must advance to dedup-3.
        let overlay = acc.allocate_unique_path("branch/assertion-overlay.json");
        assert_eq!(overlay, "parent/dedup-3/branch/assertion-overlay.json");

        // Descendant conflict on preferred ("dir" vs "dir/existing.json").
        let dir_path = acc.allocate_unique_path("dir");
        assert_eq!(dir_path, "parent/dedup-2/dir");

        // Parent path occupied at "parent" must still terminate cleanly without ancestor conflict.
        acc.used_paths.insert("parent".to_owned());
        let manifest = acc.allocate_unique_path(CHILD_PARENT_MANIFEST_PATH);
        assert!(
            !manifest.starts_with("parent/"),
            "must not allocate under occupied \"parent\" path, got {manifest:?}"
        );
    }

    #[test]
    fn external_parent_trust_snapshot_retains_supplied_branch_trust_snapshot() {
        // CR-2: Parent has an EXTERNAL TrustSnapshot; scenario supplies branch TrustSnapshot bytes.
        let parent_ext_bytes = br#"{"snapshot":"external-parent"}"#;
        let branch_ts_bytes = br#"{"snapshot":"branch-replacement"}"#.to_vec();
        let (parent, scenario) = build_minimal_parent_and_scenario(
            "query/query.json",
            vec![BundleEntryInputV2::External {
                role: BundleRoleV2::TrustSnapshot,
                path: "evidence/parent-trust.snapshot.json".to_owned(),
                locator: "urn:ken:external:parent-trust".to_owned(),
                size_bytes: u64::try_from(parent_ext_bytes.len()).expect("len"),
                sha256: sha256_hex(parent_ext_bytes),
            }],
            Some(branch_ts_bytes.clone()),
        );

        let staged = assemble_staged_child_investigation(
            &parent,
            scenario,
            &ChildAssemblyPolicy::default(),
            &ChildPresentationSpec::default(),
            ChildAssemblyLimits::default(),
        )
        .expect("child assembly succeeds for external-parent with branch TrustSnapshot");

        let resolved = staged
            .bundle()
            .resolve_singleton_role(BundleRoleV2::TrustSnapshot);
        match resolved {
            Some(EntryResolutionV2::Embedded { bytes, .. }) => {
                assert_eq!(
                    bytes,
                    branch_ts_bytes.as_slice(),
                    "supplied branch TrustSnapshot must be retained in assembled child"
                );
            }
            other => panic!(
                "expected supplied branch TrustSnapshot to be embedded in child, got {other:?}"
            ),
        }

        // Also verify when parent's external TrustSnapshot shares the same digest as supplied bytes.
        let (parent_same, scenario_same) = build_minimal_parent_and_scenario(
            "query/query.json",
            vec![BundleEntryInputV2::External {
                role: BundleRoleV2::TrustSnapshot,
                path: "evidence/parent-trust.snapshot.json".to_owned(),
                locator: "urn:ken:external:parent-trust-same".to_owned(),
                size_bytes: u64::try_from(branch_ts_bytes.len()).expect("len"),
                sha256: sha256_hex(&branch_ts_bytes),
            }],
            Some(branch_ts_bytes.clone()),
        );
        let staged_same = assemble_staged_child_investigation(
            &parent_same,
            scenario_same,
            &ChildAssemblyPolicy::default(),
            &ChildPresentationSpec::default(),
            ChildAssemblyLimits::default(),
        )
        .expect("child assembly retains supplied TrustSnapshot even when matching external parent");
        assert!(matches!(
            staged_same
                .bundle()
                .resolve_singleton_role(BundleRoleV2::TrustSnapshot),
            Some(EntryResolutionV2::Embedded { bytes, .. }) if bytes == branch_ts_bytes.as_slice()
        ));
    }

    #[test]
    fn non_empty_staging_and_relocated_dirs_are_rejected_without_touching_files() {
        // CR-3: Reject non-empty staging_dir or relocated_dir BEFORE writing or deleting anything.
        let root = std::env::temp_dir().join(format!(
            "ken-child-cr3-non-empty-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let (parent, scenario) =
            build_minimal_parent_and_scenario("query/query.json", Vec::new(), None);
        let mut staged = assemble_staged_child_investigation(
            &parent,
            scenario,
            &ChildAssemblyPolicy::default(),
            &ChildPresentationSpec::default(),
            ChildAssemblyLimits::default(),
        )
        .expect("assemble minimal staged child");

        // 1. Non-empty staging_dir is rejected with its sentinel file untouched.
        let dirty_stage = root.join("dirty_stage");
        let fresh_reloc = root.join("fresh_reloc_for_dirty_stage");
        fs::create_dir_all(&dirty_stage).expect("create dirty_stage");
        let stage_sentinel = dirty_stage.join("unrelated.txt");
        fs::write(&stage_sentinel, b"do-not-delete-me").expect("write stage sentinel");

        assert!(matches!(
            prepare_canonical_disjoint_staging_dirs(&dirty_stage, &fresh_reloc),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));
        assert!(matches!(
            staged.verify_relocated_replay(&dirty_stage, &fresh_reloc, |_, _, _| {
                Ok::<(), String>(())
            }),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));
        assert_eq!(
            fs::read(&stage_sentinel).expect("stage sentinel must remain intact"),
            b"do-not-delete-me"
        );
        assert!(
            !dirty_stage.join("child.ken").exists(),
            "no carrier file may be written into non-empty staging_dir"
        );
        assert!(
            !fresh_reloc.exists(),
            "relocated_dir must not be created when staging_dir validation fails"
        );

        // 2. Non-empty relocated_dir is rejected with its existing files untouched.
        let fresh_stage = root.join("fresh_stage_for_dirty_reloc");
        let dirty_reloc = root.join("dirty_reloc");
        fs::create_dir_all(&dirty_reloc).expect("create dirty_reloc");
        let reloc_existing_carrier = dirty_reloc.join("child.ken");
        let reloc_sentinel = dirty_reloc.join("keep.txt");
        fs::write(&reloc_existing_carrier, b"existing-carrier-bytes")
            .expect("write existing carrier");
        fs::write(&reloc_sentinel, b"keep-me").expect("write reloc sentinel");

        assert!(matches!(
            prepare_canonical_disjoint_staging_dirs(&fresh_stage, &dirty_reloc),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));
        assert!(matches!(
            staged.verify_relocated_replay(&fresh_stage, &dirty_reloc, |_, _, _| {
                Ok::<(), String>(())
            }),
            Err(ChildAssemblyError::InvalidStagingDirectory { .. })
        ));
        assert_eq!(
            fs::read(&reloc_existing_carrier).expect("existing carrier must remain untouched"),
            b"existing-carrier-bytes"
        );
        assert_eq!(
            fs::read(&reloc_sentinel).expect("reloc sentinel must remain untouched"),
            b"keep-me"
        );
        assert!(
            !fresh_stage.exists(),
            "staging_dir must not be created when relocated_dir validation fails"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pre_existing_empty_staging_and_relocated_dirs_succeed() {
        let root = std::env::temp_dir().join(format!(
            "ken-child-cr3-empty-dirs-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let (parent, scenario) =
            build_minimal_parent_and_scenario("query/query.json", Vec::new(), None);
        let mut staged = assemble_staged_child_investigation(
            &parent,
            scenario,
            &ChildAssemblyPolicy::default(),
            &ChildPresentationSpec::default(),
            ChildAssemblyLimits::default(),
        )
        .expect("assemble minimal staged child");

        let empty_stage = root.join("empty_stage");
        let empty_reloc = root.join("empty_reloc");
        fs::create_dir_all(&empty_stage).expect("create empty_stage");
        fs::create_dir_all(&empty_reloc).expect("create empty_reloc");

        let (canon_stage, canon_reloc) =
            prepare_canonical_disjoint_staging_dirs(&empty_stage, &empty_reloc)
                .expect("pre-existing empty dirs must be accepted");
        assert!(canon_stage.is_dir());
        assert!(canon_reloc.is_dir());

        let receipt = staged
            .verify_relocated_replay(&empty_stage, &empty_reloc, |rel_ken, rel_html, _| {
                assert!(rel_ken.is_file());
                assert!(rel_html.is_file());
                Ok::<(), String>(())
            })
            .expect("verify_relocated_replay succeeds with pre-existing empty dirs");
        assert!(receipt.original_staging_removed);
        assert!(staged.can_advertise_offline_completeness());

        let _ = fs::remove_dir_all(&root);
    }
}
