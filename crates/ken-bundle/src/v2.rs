//! Role-bound portable investigation bundle v2 (`ken.investigation-bundle/v2`, `RFC 13` §4, `PR04`).
//!
//! This module owns:
//! - Canonical `ken.investigation-bundle/v2` manifests binding logical role,
//!   safe relative POSIX path, byte length, SHA-256 digest, and explicit
//!   `embedded` vs `external` availability in deterministic order.
//! - Unambiguous `roleMap` validation ensuring mandatory semantic dependencies
//!   exist and singleton roles appear at most once.
//! - Cycle detection across parent artifact references, embedded parent
//!   manifests, and relocated directory trees.
//! - Bounded directory export/import preserving exact entry bytes and artifact
//!   identity across relocation without conflating external references with
//!   missing local entries.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use ken_canon::{
    CanonError, MAX_SAFE_INT, canonicalize_value_jcs, decode_strict_json, domain_digest_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::bundle::BundleError;

/// Wire version tag for v2 role-bound investigation bundles (`RFC 13` §4).
pub const BUNDLE_V2_FORMAT_VERSION: &str = "ken.investigation-bundle/v2";

/// Domain separator for canonical v2 `artifactDigest` commitments (`RFC 13` §4).
pub const BUNDLE_V2_MANIFEST_DOMAIN: &str = "ken.investigation-bundle/v2";

/// Bounded resource limits enforced before allocation across v2 export,
/// verification, `.ken` carrier decoding, and directory relocation (`RFC 13` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleLimitsV2 {
    /// Maximum total byte size of an encoded `.ken` carrier.
    pub max_carrier_bytes: usize,
    /// Maximum byte size of an encoded JSON manifest.
    pub max_manifest_bytes: usize,
    /// Maximum number of entries declared in a manifest (embedded + external).
    pub max_entries: usize,
    /// Maximum byte length of any single relative entry path or external locator.
    pub max_path_bytes: usize,
    /// Maximum byte size of any single embedded entry payload.
    pub max_entry_bytes: usize,
    /// Maximum combined byte size across all embedded entry payloads.
    pub max_total_bytes: usize,
    /// Maximum recursion depth when verifying embedded `parentManifest` chains.
    pub max_parent_depth: usize,
}

impl Default for BundleLimitsV2 {
    fn default() -> Self {
        Self {
            max_carrier_bytes: 68 * 1024 * 1024,
            max_manifest_bytes: 1024 * 1024,
            max_entries: 64,
            max_path_bytes: 512,
            max_entry_bytes: 16 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_parent_depth: 4,
        }
    }
}

/// Investigation artifact kind carried by a v2 manifest (`RFC 13` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BundleKindV2 {
    /// Observed baseline investigation.
    Baseline,
    /// Counterfactual branch investigation referencing a completed parent artifact.
    Branch,
}

/// Logical dependency role bound to every entry in a v2 manifest (`RFC 13` §4, `PR04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BundleRoleV2 {
    /// Typed logical query IR (mandatory singleton).
    Query,
    /// Base catalog (`wesley-data-catalog/v2`, mandatory singleton).
    BaseCatalog,
    /// Companion evidence catalog (`ken.evidence-catalog/v1`, mandatory singleton).
    EvidenceCatalog,
    /// Pinned numeric profile (`bunny.exact/v1` or `ken.binary64.finite/v1`, mandatory singleton).
    NumericProfile,
    /// Pinned execution profile (`ken.exec/v1`, mandatory singleton).
    ExecutionProfile,
    /// Pinned Parley-vous resolution profile (optional for baseline, mandatory singleton for branch).
    ResolutionProfile,
    /// Pinned `ken.coverage-manifest/v1` (mandatory singleton).
    CoverageManifest,
    /// Optional `ken.coverage-decision/v1` claim (singleton).
    CoverageDecision,
    /// Optional pinned trust snapshot for historical coverage checks (singleton).
    TrustSnapshot,
    /// Pinned source/cut input data (mandatory multi-entry; at least one required).
    PinnedInput,
    /// Claimed canonical result commitment (mandatory singleton; withheld from evaluator).
    ExpectedResult,
    /// Claimed canonical lineage commitment (mandatory singleton; withheld from evaluator).
    ExpectedLineage,
    /// Optional claimed delta/explanation commitment (singleton; withheld from evaluator).
    ExpectedExplanation,
    /// Hypothetical `ken.assertion-overlay/v1` (branch-only mandatory singleton).
    AssertionOverlay,
    /// Baseline replay receipt commitment (branch-only mandatory singleton).
    BaselineReceipt,
    /// Hypothetical `ken.branch-receipt/v1` commitment (branch-only mandatory singleton).
    BranchReceipt,
    /// Completed parent `ken.investigation-bundle/v2` manifest (branch-only optional singleton).
    ParentManifest,
    /// Additional baseline replay material needed for parent replay (branch-only multi-entry).
    BaselineInput,
    /// Additional non-semantic auxiliary payload (optional multi-entry).
    Auxiliary,
}

impl BundleRoleV2 {
    /// Returns the exact camelCase wire name used for canonical ordering and serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::BaseCatalog => "baseCatalog",
            Self::EvidenceCatalog => "evidenceCatalog",
            Self::NumericProfile => "numericProfile",
            Self::ExecutionProfile => "executionProfile",
            Self::ResolutionProfile => "resolutionProfile",
            Self::CoverageManifest => "coverageManifest",
            Self::CoverageDecision => "coverageDecision",
            Self::TrustSnapshot => "trustSnapshot",
            Self::PinnedInput => "pinnedInput",
            Self::ExpectedResult => "expectedResult",
            Self::ExpectedLineage => "expectedLineage",
            Self::ExpectedExplanation => "expectedExplanation",
            Self::AssertionOverlay => "assertionOverlay",
            Self::BaselineReceipt => "baselineReceipt",
            Self::BranchReceipt => "branchReceipt",
            Self::ParentManifest => "parentManifest",
            Self::BaselineInput => "baselineInput",
            Self::Auxiliary => "auxiliary",
        }
    }

    /// Returns `true` when at most one entry with this role may appear in a manifest.
    #[must_use]
    pub const fn is_singleton(self) -> bool {
        !matches!(
            self,
            Self::PinnedInput | Self::BaselineInput | Self::Auxiliary
        )
    }

    /// Returns `true` when this role is permitted only on [`BundleKindV2::Branch`] manifests.
    #[must_use]
    pub const fn is_branch_only(self) -> bool {
        matches!(
            self,
            Self::AssertionOverlay
                | Self::BaselineReceipt
                | Self::BranchReceipt
                | Self::ParentManifest
                | Self::BaselineInput
        )
    }

    /// Returns `true` when this role holds claimed/expected outputs that an independent
    /// verifier (`PR05`) must withhold from the evaluator until comparison.
    #[must_use]
    pub const fn is_expected_commitment(self) -> bool {
        matches!(
            self,
            Self::ExpectedResult
                | Self::ExpectedLineage
                | Self::ExpectedExplanation
                | Self::BaselineReceipt
                | Self::BranchReceipt
                | Self::CoverageDecision
        )
    }

    /// Returns `true` when this role supplies replay inputs to an evaluator.
    #[must_use]
    pub const fn is_evaluator_input(self) -> bool {
        matches!(
            self,
            Self::Query
                | Self::BaseCatalog
                | Self::EvidenceCatalog
                | Self::NumericProfile
                | Self::ExecutionProfile
                | Self::ResolutionProfile
                | Self::CoverageManifest
                | Self::TrustSnapshot
                | Self::PinnedInput
                | Self::AssertionOverlay
                | Self::BaselineInput
        )
    }

    /// Returns `true` when this role is a semantic dependency required to reproduce
    /// a parent investigation offline (excludes non-semantic [`Self::Auxiliary`] blobs).
    #[must_use]
    pub const fn is_required_for_parent_replay(self) -> bool {
        !matches!(self, Self::Auxiliary)
    }
}

/// Availability state of a v2 manifest entry (`RFC 13` §4, `PR04`).
///
/// Explicitly distinguishes locally embedded bytes from intentionally external
/// references. External references never confer permission to fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum EntryAvailabilityV2 {
    /// Entry bytes are embedded locally inside the carrier.
    #[serde(rename_all = "camelCase")]
    Embedded,
    /// Entry is intentionally external and omitted from the carrier.
    #[serde(rename_all = "camelCase")]
    External {
        /// Opaque non-empty reference locator (declarative only; never fetched).
        locator: String,
    },
}

/// Canonical manifest entry committing role, safe path, byte length, digest, and availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleEntryV2 {
    /// Logical dependency role.
    pub role: BundleRoleV2,
    /// Safe relative POSIX path within the bundle.
    pub path: String,
    /// Exact byte length of the entry content (`<= MAX_SAFE_INT`).
    pub size_bytes: u64,
    /// Lowercase 64-hex SHA-256 digest of the raw entry bytes.
    pub sha256: String,
    /// Whether bytes are embedded locally or intentionally external.
    pub availability: EntryAvailabilityV2,
}

/// Reference binding a counterfactual branch bundle to its completed parent artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParentRefV2 {
    /// Domain-framed `artifactDigest` (64 lowercase hex) of the completed parent v2 manifest.
    pub parent_artifact_digest: String,
}

/// Unambiguous role-to-path index committing every semantic dependency (`RFC 13` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleMapV2 {
    /// Path of the singleton [`BundleRoleV2::Query`] entry.
    pub query: String,
    /// Path of the singleton [`BundleRoleV2::BaseCatalog`] entry.
    pub base_catalog: String,
    /// Path of the singleton [`BundleRoleV2::EvidenceCatalog`] entry.
    pub evidence_catalog: String,
    /// Path of the singleton [`BundleRoleV2::NumericProfile`] entry.
    pub numeric_profile: String,
    /// Path of the singleton [`BundleRoleV2::ExecutionProfile`] entry.
    pub execution_profile: String,
    /// Path of the singleton [`BundleRoleV2::CoverageManifest`] entry.
    pub coverage_manifest: String,
    /// Sorted, non-empty, unique paths of [`BundleRoleV2::PinnedInput`] entries.
    pub pinned_inputs: Vec<String>,
    /// Path of the singleton [`BundleRoleV2::ExpectedResult`] entry.
    pub expected_result: String,
    /// Path of the singleton [`BundleRoleV2::ExpectedLineage`] entry.
    pub expected_lineage: String,
    /// Optional path of [`BundleRoleV2::ResolutionProfile`] (required for [`BundleKindV2::Branch`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_profile: Option<String>,
    /// Optional path of [`BundleRoleV2::CoverageDecision`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_decision: Option<String>,
    /// Optional path of [`BundleRoleV2::TrustSnapshot`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_snapshot: Option<String>,
    /// Optional path of [`BundleRoleV2::ExpectedExplanation`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_explanation: Option<String>,
    /// Path of [`BundleRoleV2::AssertionOverlay`] (required for branch, forbidden for baseline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion_overlay: Option<String>,
    /// Path of [`BundleRoleV2::BaselineReceipt`] (required for branch, forbidden for baseline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_receipt: Option<String>,
    /// Path of [`BundleRoleV2::BranchReceipt`] (required for branch, forbidden for baseline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_receipt: Option<String>,
    /// Optional path of [`BundleRoleV2::ParentManifest`] (forbidden for baseline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_manifest: Option<String>,
    /// Sorted unique paths of [`BundleRoleV2::BaselineInput`] entries (forbidden for baseline).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baseline_inputs: Vec<String>,
}

/// Canonical `ken.investigation-bundle/v2` manifest (`RFC 13` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleManifestV2 {
    /// Bundle format version (`ken.investigation-bundle/v2`).
    pub version: String,
    /// Domain-framed SHA-256 hex digest of this canonical manifest excluding `artifactDigest`.
    pub artifact_digest: String,
    /// Investigation kind (`baseline` or `branch`).
    pub kind: BundleKindV2,
    /// Parent artifact reference (present iff `kind == BundleKindV2::Branch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentRefV2>,
    /// True iff all required dependencies (and parent replay material for branches) are embedded locally.
    pub offline_complete: bool,
    /// Unambiguous semantic role-to-path mapping.
    pub role_map: RoleMapV2,
    /// Entries sorted canonically by `(role.as_str(), path)`.
    pub entries: Vec<BundleEntryV2>,
}

/// Input specification for constructing a v2 investigation bundle via [`export_bundle_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleEntryInputV2 {
    /// Entry whose raw bytes are embedded inside the carrier.
    Embedded {
        /// Logical role of this entry.
        role: BundleRoleV2,
        /// Safe relative POSIX path.
        path: String,
        /// Raw entry bytes.
        bytes: Vec<u8>,
    },
    /// Entry declared as intentionally external (never fetched).
    External {
        /// Logical role of this entry.
        role: BundleRoleV2,
        /// Safe relative POSIX path reserved for this dependency.
        path: String,
        /// Non-empty declarative external locator.
        locator: String,
        /// Declared exact byte length (`<= MAX_SAFE_INT`).
        size_bytes: u64,
        /// Declared lowercase 64-hex SHA-256 digest of the external content.
        sha256: String,
    },
}

/// Resolved state of a declared entry inside a [`PortableBundleV2`].
///
/// Explicitly separates embedded bytes from intentionally external references
/// so readers can never conflate an external dependency with a missing local entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryResolutionV2<'a> {
    /// Entry bytes are embedded locally and verified.
    Embedded {
        /// Manifest descriptor for this entry.
        entry: &'a BundleEntryV2,
        /// Exact verified entry bytes.
        bytes: &'a [u8],
    },
    /// Entry is intentionally external (not fetched).
    External {
        /// Manifest descriptor for this entry.
        entry: &'a BundleEntryV2,
        /// Opaque declarative locator.
        locator: &'a str,
    },
}

/// Summary of an explicitly external dependency recorded in a v2 manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalDependencyV2 {
    /// Logical role of the external entry.
    pub role: BundleRoleV2,
    /// Safe relative path assigned to this entry.
    pub path: String,
    /// Declarative external locator (never fetched).
    pub locator: String,
    /// Declared exact byte length.
    pub size_bytes: u64,
    /// Declared lowercase 64-hex SHA-256 digest.
    pub sha256: String,
}

/// Observed offline transport and replay readiness capabilities of a verified v2 carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierCapabilitiesV2 {
    /// True iff every declared entry in the manifest has `availability == Embedded`.
    pub all_declared_entries_embedded: bool,
    /// True for a `Branch` iff `parentManifest` is embedded, `parentManifest.offline_complete`
    /// holds, every ancestor in the parent chain is recursively replay-ready, and every
    /// ancestor entry is satisfied locally in the bundle's embedded bytes. Always `false` for
    /// `Baseline`.
    pub parent_replay_available: bool,
    /// Overall offline completeness matching `manifest.offline_complete`.
    pub offline_complete: bool,
    /// Ordered list of all declared external dependencies (never fetched).
    pub external_dependencies: Vec<ExternalDependencyV2>,
}

/// Self-contained v2 portable investigation bundle containing canonical manifest
/// and exact embedded entry bytes in canonical order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableBundleV2 {
    /// Verified canonical v2 manifest.
    pub manifest: BundleManifestV2,
    /// Embedded `(relative_path, raw_bytes)` entries in canonical manifest order.
    pub files: Vec<(String, Vec<u8>)>,
}

impl PortableBundleV2 {
    /// Returns the canonical domain-framed `artifactDigest` of this v2 bundle.
    #[must_use]
    pub fn artifact_digest(&self) -> &str {
        &self.manifest.artifact_digest
    }

    /// Resolves a declared entry by its safe relative path without performing any I/O.
    ///
    /// Returns `None` if `path` is not declared in the manifest.
    #[must_use]
    pub fn resolve_path(&self, path: &str) -> Option<EntryResolutionV2<'_>> {
        let entry = self.manifest.entries.iter().find(|e| e.path == path)?;
        self.resolve_entry(entry)
    }

    /// Resolves a singleton role entry without performing any I/O.
    ///
    /// Returns `None` if the role is not present (or is not a singleton).
    #[must_use]
    pub fn resolve_singleton_role(&self, role: BundleRoleV2) -> Option<EntryResolutionV2<'_>> {
        if !role.is_singleton() {
            return None;
        }
        let entry = self.manifest.entries.iter().find(|e| e.role == role)?;
        self.resolve_entry(entry)
    }

    /// Resolves all declared entries carrying `role` in canonical manifest order.
    #[must_use]
    pub fn resolve_role(&self, role: BundleRoleV2) -> Vec<EntryResolutionV2<'_>> {
        self.manifest
            .entries
            .iter()
            .filter(|e| e.role == role)
            .filter_map(|e| self.resolve_entry(e))
            .collect()
    }

    fn resolve_entry<'a>(&'a self, entry: &'a BundleEntryV2) -> Option<EntryResolutionV2<'a>> {
        match &entry.availability {
            EntryAvailabilityV2::Embedded => {
                let (_, bytes) = self.files.iter().find(|(p, _)| p == &entry.path)?;
                Some(EntryResolutionV2::Embedded { entry, bytes })
            }
            EntryAvailabilityV2::External { locator } => {
                Some(EntryResolutionV2::External { entry, locator })
            }
        }
    }
}

/// Errors produced by v2 bundle export, verification, `.ken` codec, directory
/// relocation, or version dispatch.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BundleV2Error {
    /// Bundle manifest version tag is unsupported.
    #[error("unsupported bundle manifest version {found:?}")]
    UnsupportedVersion {
        /// Version string encountered.
        found: String,
    },
    /// `.ken` carrier header wire version is unsupported.
    #[error("unsupported .ken carrier wire version {found}")]
    UnsupportedCarrierVersion {
        /// Wire version integer encountered.
        found: u16,
    },
    /// `.ken` carrier header contained unsupported non-zero flags.
    #[error("unsupported .ken carrier header flags 0x{flags:04x}")]
    UnsupportedCarrierFlags {
        /// Raw flags field encountered.
        flags: u16,
    },
    /// `.ken` carrier header did not start with [`crate::CARRIER_MAGIC`].
    #[error("invalid .ken carrier magic bytes")]
    InvalidCarrierMagic,
    /// `.ken` carrier ended before the expected number of bytes were available.
    #[error(
        "truncated .ken carrier while reading {context}: expected {expected} bytes, available {available}"
    )]
    TruncatedCarrier {
        /// Parsing phase that encountered EOF.
        context: &'static str,
        /// Minimum bytes required.
        expected: usize,
        /// Actual remaining bytes.
        available: usize,
    },
    /// `.ken` carrier structure violated framing invariants.
    #[error("malformed .ken carrier: {detail}")]
    MalformedCarrier {
        /// Specific framing violation.
        detail: String,
    },
    /// `.ken` carrier contained undeclared trailing bytes after the final payload.
    #[error("undeclared trailing bytes at end of .ken carrier: {extra_bytes} bytes")]
    TrailingCarrierBytes {
        /// Count of trailing bytes past EOF.
        extra_bytes: usize,
    },
    /// Manifest bytes inside `.ken` carrier were not exact RFC 8785 JCS bytes.
    #[error("manifest bytes inside .ken carrier are not canonical JCS")]
    NonCanonicalManifestBytes,
    /// Archive path attempted traversal, absolute addressing, non-canonical segments, or forbidden characters.
    #[error("unsafe v2 bundle path {path:?}: {reason}")]
    UnsafePath {
        /// Rejected path string.
        path: String,
        /// Rejection reason.
        reason: &'static str,
    },
    /// External reference locator was empty, overlong, or contained forbidden characters.
    #[error("invalid external locator for {path:?}: {reason}")]
    InvalidExternalLocator {
        /// Entry path owning the external locator.
        path: String,
        /// Validation failure reason.
        reason: &'static str,
    },
    /// Digest string was not 64 lowercase ASCII hex characters.
    #[error("invalid SHA-256 hex digest for {field}: {value:?}")]
    InvalidDigest {
        /// Field name containing the invalid digest.
        field: &'static str,
        /// Invalid digest value.
        value: String,
    },
    /// Duplicate entry path appeared in manifest or payloads.
    #[error("duplicate v2 bundle path {path:?}")]
    DuplicatePath {
        /// Duplicated path string.
        path: String,
    },
    /// Two manifest entry paths conflict as a file and a descendant directory entry.
    #[error("conflicting v2 bundle path {path:?} is a directory prefix of {descendant:?}")]
    PathPrefixConflict {
        /// Shorter entry path that conflicts as a file/directory prefix.
        path: String,
        /// Longer entry path nested underneath `path`.
        descendant: String,
    },
    /// A singleton semantic role appeared more than once.
    #[error("duplicate singleton bundle role {role:?}")]
    DuplicateSingletonRole {
        /// Duplicated singleton role.
        role: BundleRoleV2,
    },
    /// A mandatory semantic role was missing from the manifest.
    #[error("missing required bundle role {role:?}")]
    MissingRequiredRole {
        /// Missing mandatory role.
        role: BundleRoleV2,
    },
    /// A branch-only role appeared in a baseline bundle.
    #[error("role {role:?} is forbidden for bundle kind {kind:?}")]
    ForbiddenRoleForKind {
        /// Bundle kind being validated.
        kind: BundleKindV2,
        /// Disallowed role.
        role: BundleRoleV2,
    },
    /// Branch bundle omitted required `parent` artifact reference.
    #[error("branch bundle requires a parent artifact reference")]
    MissingParentRef,
    /// Baseline bundle illegally included a `parent` artifact reference.
    #[error("baseline bundle must not carry a parent artifact reference")]
    UnexpectedParentRef,
    /// Embedded `parentManifest` `artifactDigest` disagreed with `parent.parentArtifactDigest`.
    #[error("embedded parent manifest digest mismatch: expected {expected}, actual {actual}")]
    ParentDigestMismatch {
        /// Digest declared in `parent.parentArtifactDigest`.
        expected: String,
        /// Actual `artifactDigest` of embedded `parentManifest`.
        actual: String,
    },
    /// Manifest `roleMap` disagreed with the declared `entries` list.
    #[error("bundle roleMap mismatch: {detail}")]
    RoleMapMismatch {
        /// Specific discrepancy between `roleMap` and `entries`.
        detail: String,
    },
    /// Entries or payloads were not in canonical deterministic order.
    #[error("non-canonical bundle order: {detail}")]
    NonCanonicalOrder {
        /// Ordering violation detail.
        detail: String,
    },
    /// Manifest `offlineComplete` flag disagreed with actual entry and parent availability.
    #[error("offlineComplete mismatch: expected {expected}, declared {declared}")]
    OfflineCompletenessMismatch {
        /// Computed offline completeness.
        expected: bool,
        /// Flag declared in the manifest.
        declared: bool,
    },
    /// Cycle detected in parent references, embedded manifests, or directory symlinks.
    #[error("bundle dependency cycle detected: {detail}")]
    CycleDetected {
        /// Specific cycle description.
        detail: String,
    },
    /// Configured resource limit was exceeded before allocation.
    #[error("v2 bundle limit exceeded for {kind}: limit {limit}, actual {actual}")]
    LimitExceeded {
        /// Limit dimension (`carrier_bytes`, `manifest_bytes`, `entries`, `path_bytes`, `entry_bytes`, `total_bytes`, `parent_depth`).
        kind: &'static str,
        /// Configured upper bound.
        limit: usize,
        /// Observed value.
        actual: usize,
    },
    /// An embedded entry declared in the manifest was missing its local bytes.
    #[error("missing embedded dependency {path:?} for role {role:?}")]
    MissingDependency {
        /// Logical role of the missing entry.
        role: BundleRoleV2,
        /// Missing safe relative path.
        path: String,
    },
    /// Local bytes were present for a path not declared in the manifest.
    #[error("unexpected undeclared v2 bundle entry {path:?}")]
    UnexpectedEntry {
        /// Undeclared path.
        path: String,
    },
    /// Local bytes were supplied for an entry explicitly declared as `external`.
    #[error("external bundle entry {path:?} must not carry local payload bytes")]
    ExternalEntryHasPayload {
        /// External entry path that had smuggled bytes.
        path: String,
    },
    /// Embedded entry byte length disagreed with the manifest.
    #[error("v2 bundle size mismatch for {path:?}: expected {expected}, actual {actual}")]
    SizeMismatch {
        /// Entry path.
        path: String,
        /// Expected byte length from manifest.
        expected: u64,
        /// Actual byte length observed.
        actual: u64,
    },
    /// Embedded entry bytes disagreed with the manifest SHA-256 digest.
    #[error("tampered v2 bundle entry {path:?}: expected sha256 {expected}, actual {actual}")]
    TamperedContent {
        /// Tampered entry path.
        path: String,
        /// Expected SHA-256 hex digest.
        expected: String,
        /// Actual recomputed SHA-256 hex digest.
        actual: String,
    },
    /// Recomputed `artifactDigest` disagreed with `manifest.artifact_digest`.
    #[error("v2 artifact digest mismatch: expected {expected}, actual {actual}")]
    ArtifactDigestMismatch {
        /// Digest declared in the manifest.
        expected: String,
        /// Recomputed canonical digest.
        actual: String,
    },
    /// Manifest JSON failed schema deserialization.
    #[error("v2 manifest parse error: {0}")]
    ManifestParse(String),
    /// Delegated v1 verification or I/O error during version dispatch.
    #[error("v1 bundle error: {0}")]
    V1(#[from] BundleError),
    /// Filesystem I/O error during import or reload.
    #[error("v2 bundle I/O error: {0}")]
    Io(String),
    /// Canonical JCS decoding or hashing failure.
    #[error("canonical v2 bundle encoding failed: {0}")]
    Canon(#[from] CanonError),
}

/// Exports a canonical [`PortableBundleV2`] binding roles, safe paths, lengths,
/// SHA-256 digests, availability, `roleMap`, and `artifactDigest`.
///
/// Inputs may arrive in any order and are sorted into canonical `(role, path)`
/// order before computing `artifactDigest`.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on missing mandatory roles, duplicate singleton roles,
/// duplicate paths, path prefix conflicts, unsafe paths, forbidden roles, cycles,
/// digest/parent mismatches, exceeded limits, or canonical encoding errors.
pub fn export_bundle_v2(
    kind: BundleKindV2,
    parent: Option<ParentRefV2>,
    inputs: Vec<BundleEntryInputV2>,
    limits: BundleLimitsV2,
) -> Result<PortableBundleV2, BundleV2Error> {
    validate_parent_presence(kind, parent.as_ref())?;
    let CollectedExportInputs {
        mut entries,
        mut embedded_by_path,
    } = collect_export_inputs(inputs, limits)?;

    entries.sort_by(cmp_entries_canonical);
    let role_map = build_and_validate_role_map(kind, &entries)?;

    let mut files = Vec::with_capacity(embedded_by_path.len());
    for entry in &entries {
        if matches!(entry.availability, EntryAvailabilityV2::Embedded)
            && let Some(bytes) = embedded_by_path.remove(&entry.path)
        {
            files.push((entry.path.clone(), bytes));
        }
    }

    let parent_replay_available = compute_parent_replay_readiness(
        kind,
        parent.as_ref(),
        &role_map,
        &entries,
        &files,
        limits,
    )?;
    let all_embedded = entries
        .iter()
        .all(|e| matches!(e.availability, EntryAvailabilityV2::Embedded));
    let offline_complete = match kind {
        BundleKindV2::Baseline => all_embedded,
        BundleKindV2::Branch => all_embedded && parent_replay_available,
    };

    let artifact_digest =
        compute_artifact_digest_v2(kind, parent.as_ref(), offline_complete, &role_map, &entries)?;

    let manifest = BundleManifestV2 {
        version: BUNDLE_V2_FORMAT_VERSION.to_owned(),
        artifact_digest,
        kind,
        parent,
        offline_complete,
        role_map,
        entries,
    };

    let bundle = PortableBundleV2 { manifest, files };
    verify_bundle_v2(&bundle, limits)?;
    Ok(bundle)
}

/// Collected validated entries and embedded bytes ready for canonical v2 export.
struct CollectedExportInputs {
    /// Validated entries (before canonical sorting).
    entries: Vec<BundleEntryV2>,
    /// Embedded bytes indexed by safe relative path.
    embedded_by_path: BTreeMap<String, Vec<u8>>,
}

fn collect_export_inputs(
    inputs: Vec<BundleEntryInputV2>,
    limits: BundleLimitsV2,
) -> Result<CollectedExportInputs, BundleV2Error> {
    if inputs.len() > limits.max_entries {
        return Err(BundleV2Error::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: inputs.len(),
        });
    }

    let mut seen_paths = BTreeSet::new();
    let mut entries = Vec::with_capacity(inputs.len());
    let mut embedded_by_path: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_embedded: usize = 0;

    for input in inputs {
        match input {
            BundleEntryInputV2::Embedded { role, path, bytes } => {
                validate_safe_path_v2(&path, limits.max_path_bytes)?;
                if !seen_paths.insert(path.clone()) {
                    return Err(BundleV2Error::DuplicatePath { path });
                }
                if bytes.len() > limits.max_entry_bytes {
                    return Err(BundleV2Error::LimitExceeded {
                        kind: "entry_bytes",
                        limit: limits.max_entry_bytes,
                        actual: bytes.len(),
                    });
                }
                total_embedded = total_embedded.checked_add(bytes.len()).ok_or(
                    BundleV2Error::LimitExceeded {
                        kind: "total_bytes",
                        limit: limits.max_total_bytes,
                        actual: usize::MAX,
                    },
                )?;
                if total_embedded > limits.max_total_bytes {
                    return Err(BundleV2Error::LimitExceeded {
                        kind: "total_bytes",
                        limit: limits.max_total_bytes,
                        actual: total_embedded,
                    });
                }
                let size_bytes = checked_safe_len_u64(bytes.len())?;
                let sha256 = sha256_hex(&bytes);
                entries.push(BundleEntryV2 {
                    role,
                    path: path.clone(),
                    size_bytes,
                    sha256,
                    availability: EntryAvailabilityV2::Embedded,
                });
                embedded_by_path.insert(path, bytes);
            }
            BundleEntryInputV2::External {
                role,
                path,
                locator,
                size_bytes,
                sha256,
            } => {
                validate_safe_path_v2(&path, limits.max_path_bytes)?;
                validate_external_locator(&path, &locator, limits.max_path_bytes)?;
                validate_safe_u64(size_bytes, "sizeBytes")?;
                validate_digest_hex("entry.sha256", &sha256)?;
                if !seen_paths.insert(path.clone()) {
                    return Err(BundleV2Error::DuplicatePath { path });
                }
                entries.push(BundleEntryV2 {
                    role,
                    path,
                    size_bytes,
                    sha256,
                    availability: EntryAvailabilityV2::External { locator },
                });
            }
        }
    }

    validate_no_path_prefix_conflicts(&seen_paths)?;

    Ok(CollectedExportInputs {
        entries,
        embedded_by_path,
    })
}

/// Parses and validates a `ken.investigation-bundle/v2` manifest from raw JSON bytes
/// with strict JCS/JSON checks enforced before allocation (`RFC 13` §4).
///
/// # Errors
///
/// Returns [`BundleV2Error`] if the input exceeds `limits.max_manifest_bytes`,
/// fails strict JSON decoding, or violates any v2 manifest invariant.
pub fn parse_manifest_v2_bytes(
    bytes: &[u8],
    limits: BundleLimitsV2,
) -> Result<BundleManifestV2, BundleV2Error> {
    if bytes.len() > limits.max_manifest_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "manifest_bytes",
            limit: limits.max_manifest_bytes,
            actual: bytes.len(),
        });
    }
    let value = decode_strict_json(bytes)?;
    let manifest: BundleManifestV2 =
        serde_json::from_value(value).map_err(|e| BundleV2Error::ManifestParse(e.to_string()))?;
    validate_manifest_v2_standalone(&manifest, limits)?;
    Ok(manifest)
}

/// Encodes a [`BundleManifestV2`] to exact RFC 8785 JCS canonical UTF-8 bytes.
///
/// # Errors
///
/// Returns [`BundleV2Error`] if serialization or canonicalization fails.
pub fn encode_manifest_v2_jcs(manifest: &BundleManifestV2) -> Result<Vec<u8>, BundleV2Error> {
    let value =
        serde_json::to_value(manifest).map_err(|e| BundleV2Error::ManifestParse(e.to_string()))?;
    Ok(canonicalize_value_jcs(&value)?)
}

/// Verifies a [`PortableBundleV2`] completely — manifest schema, `roleMap`,
/// canonical ordering, `artifactDigest`, bounded limits, exact embedded entry
/// lengths and SHA-256 digests, absence of undeclared or external-smuggled bytes,
/// and parent-manifest integrity / cycle freedom (`RFC 13` §4, `PR04`).
///
/// Never performs network or filesystem I/O for external references.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on any integrity, role, path, limit, or cycle failure.
pub fn verify_bundle_v2(
    bundle: &PortableBundleV2,
    limits: BundleLimitsV2,
) -> Result<CarrierCapabilitiesV2, BundleV2Error> {
    let m = &bundle.manifest;
    validate_manifest_v2_standalone(m, limits)?;

    let manifest_by_path: BTreeMap<&str, &BundleEntryV2> = m
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let files_by_path = index_and_check_embedded_files(&bundle.files, &manifest_by_path, limits)?;
    let external_dependencies = verify_entries_against_files(&m.entries, &files_by_path)?;

    let parent_replay_available = verify_parent_chain(m, &files_by_path, limits)?;

    let all_declared_entries_embedded = external_dependencies.is_empty();
    let expected_offline = match m.kind {
        BundleKindV2::Baseline => all_declared_entries_embedded,
        BundleKindV2::Branch => all_declared_entries_embedded && parent_replay_available,
    };
    if m.offline_complete != expected_offline {
        return Err(BundleV2Error::OfflineCompletenessMismatch {
            expected: expected_offline,
            declared: m.offline_complete,
        });
    }

    Ok(CarrierCapabilitiesV2 {
        all_declared_entries_embedded,
        parent_replay_available,
        offline_complete: m.offline_complete,
        external_dependencies,
    })
}

fn index_and_check_embedded_files<'a>(
    files: &'a [(String, Vec<u8>)],
    manifest_by_path: &BTreeMap<&str, &BundleEntryV2>,
    limits: BundleLimitsV2,
) -> Result<BTreeMap<&'a str, &'a [u8]>, BundleV2Error> {
    let mut files_by_path: BTreeMap<&'a str, &'a [u8]> = BTreeMap::new();
    let mut total_bytes: usize = 0;
    let mut prev_order: Option<(&str, &str)> = None;

    for (path, bytes) in files {
        validate_safe_path_v2(path, limits.max_path_bytes)?;
        if files_by_path
            .insert(path.as_str(), bytes.as_slice())
            .is_some()
        {
            return Err(BundleV2Error::DuplicatePath { path: path.clone() });
        }
        if bytes.len() > limits.max_entry_bytes {
            return Err(BundleV2Error::LimitExceeded {
                kind: "entry_bytes",
                limit: limits.max_entry_bytes,
                actual: bytes.len(),
            });
        }
        total_bytes = total_bytes
            .checked_add(bytes.len())
            .ok_or(BundleV2Error::LimitExceeded {
                kind: "total_bytes",
                limit: limits.max_total_bytes,
                actual: usize::MAX,
            })?;
        if total_bytes > limits.max_total_bytes {
            return Err(BundleV2Error::LimitExceeded {
                kind: "total_bytes",
                limit: limits.max_total_bytes,
                actual: total_bytes,
            });
        }
        let Some(entry) = manifest_by_path.get(path.as_str()) else {
            return Err(BundleV2Error::UnexpectedEntry { path: path.clone() });
        };
        if matches!(entry.availability, EntryAvailabilityV2::External { .. }) {
            return Err(BundleV2Error::ExternalEntryHasPayload { path: path.clone() });
        }
        let order_key = (entry.role.as_str(), entry.path.as_str());
        if let Some(prev) = prev_order
            && order_key <= prev
        {
            return Err(BundleV2Error::NonCanonicalOrder {
                detail: format!(
                    "embedded file {:?} appears out of canonical manifest order",
                    entry.path
                ),
            });
        }
        prev_order = Some(order_key);
    }

    Ok(files_by_path)
}

fn verify_entries_against_files(
    entries: &[BundleEntryV2],
    files_by_path: &BTreeMap<&str, &[u8]>,
) -> Result<Vec<ExternalDependencyV2>, BundleV2Error> {
    let mut external_dependencies = Vec::new();
    for entry in entries {
        match &entry.availability {
            EntryAvailabilityV2::Embedded => {
                let Some(bytes) = files_by_path.get(entry.path.as_str()) else {
                    return Err(BundleV2Error::MissingDependency {
                        role: entry.role,
                        path: entry.path.clone(),
                    });
                };
                let actual_len = checked_safe_len_u64(bytes.len())?;
                if actual_len != entry.size_bytes {
                    return Err(BundleV2Error::SizeMismatch {
                        path: entry.path.clone(),
                        expected: entry.size_bytes,
                        actual: actual_len,
                    });
                }
                let actual_sha = sha256_hex(bytes);
                if actual_sha != entry.sha256 {
                    return Err(BundleV2Error::TamperedContent {
                        path: entry.path.clone(),
                        expected: entry.sha256.clone(),
                        actual: actual_sha,
                    });
                }
            }
            EntryAvailabilityV2::External { locator } => {
                external_dependencies.push(ExternalDependencyV2 {
                    role: entry.role,
                    path: entry.path.clone(),
                    locator: locator.clone(),
                    size_bytes: entry.size_bytes,
                    sha256: entry.sha256.clone(),
                });
            }
        }
    }
    Ok(external_dependencies)
}

/// Verifies `bundle` and safely extracts its embedded entries into `dest_dir`.
///
/// Nothing is written unless [`verify_bundle_v2`] succeeds completely. External
/// entries are never fetched or materialized.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on any verification, symlink, or filesystem I/O failure.
pub fn import_bundle_v2_to_dir(
    bundle: &PortableBundleV2,
    dest_dir: &Path,
    limits: BundleLimitsV2,
) -> Result<BundleManifestV2, BundleV2Error> {
    verify_bundle_v2(bundle, limits)?;
    fs::create_dir_all(dest_dir).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    for (rel, bytes) in &bundle.files {
        ensure_no_symlink_components(dest_dir, rel)?;
        let target = dest_dir.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| BundleV2Error::Io(e.to_string()))?;
        }
        fs::write(&target, bytes).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    }
    Ok(bundle.manifest.clone())
}

/// Loads embedded entries from a relocated directory `src_dir` against `manifest`
/// and runs full [`verify_bundle_v2`] verification (`RFC 13` §4, `PR04`).
///
/// Rejects symlinks (including `src_dir` itself, preventing directory cycles
/// and escapes), undeclared files inside `src_dir`, local files present at
/// `external` paths, missing embedded entries, and byte/count overruns before
/// allocation.
///
/// # Errors
///
/// Returns [`BundleV2Error`] on any structural, path, limit, cycle, or I/O failure.
pub fn load_and_verify_v2_from_dir(
    src_dir: &Path,
    manifest: &BundleManifestV2,
    limits: BundleLimitsV2,
) -> Result<PortableBundleV2, BundleV2Error> {
    let src_meta = fs::symlink_metadata(src_dir).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    if src_meta.file_type().is_symlink() {
        return Err(BundleV2Error::CycleDetected {
            detail: format!(
                "bundle directory {} must not be a symlink",
                src_dir.display()
            ),
        });
    }

    validate_manifest_v2_standalone(manifest, limits)?;

    let mut discovered_paths = BTreeSet::new();
    walk_dir_checked(src_dir, src_dir, "", limits, &mut discovered_paths)?;

    let mut manifest_by_path: BTreeMap<&str, &BundleEntryV2> = BTreeMap::new();
    for entry in &manifest.entries {
        manifest_by_path.insert(entry.path.as_str(), entry);
    }

    for rel in &discovered_paths {
        let Some(entry) = manifest_by_path.get(rel.as_str()) else {
            return Err(BundleV2Error::UnexpectedEntry { path: rel.clone() });
        };
        if matches!(entry.availability, EntryAvailabilityV2::External { .. }) {
            return Err(BundleV2Error::ExternalEntryHasPayload { path: rel.clone() });
        }
    }

    let mut files = Vec::new();
    let mut total_bytes: usize = 0;

    for entry in &manifest.entries {
        if matches!(entry.availability, EntryAvailabilityV2::External { .. }) {
            continue;
        }
        ensure_no_symlink_components(src_dir, &entry.path)?;
        let target = src_dir.join(&entry.path);
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(BundleV2Error::MissingDependency {
                    role: entry.role,
                    path: entry.path.clone(),
                });
            }
            Err(e) => return Err(BundleV2Error::Io(e.to_string())),
        };
        if meta.file_type().is_symlink() {
            return Err(BundleV2Error::CycleDetected {
                detail: format!("symlink not allowed at {:?}", entry.path),
            });
        }
        let disk_len = usize::try_from(meta.len()).map_err(|_| BundleV2Error::LimitExceeded {
            kind: "entry_bytes",
            limit: limits.max_entry_bytes,
            actual: usize::MAX,
        })?;
        if disk_len > limits.max_entry_bytes {
            return Err(BundleV2Error::LimitExceeded {
                kind: "entry_bytes",
                limit: limits.max_entry_bytes,
                actual: disk_len,
            });
        }
        total_bytes = total_bytes
            .checked_add(disk_len)
            .ok_or(BundleV2Error::LimitExceeded {
                kind: "total_bytes",
                limit: limits.max_total_bytes,
                actual: usize::MAX,
            })?;
        if total_bytes > limits.max_total_bytes {
            return Err(BundleV2Error::LimitExceeded {
                kind: "total_bytes",
                limit: limits.max_total_bytes,
                actual: total_bytes,
            });
        }

        let bytes = read_bounded_file(&target, limits.max_entry_bytes)?;
        files.push((entry.path.clone(), bytes));
    }

    let bundle = PortableBundleV2 {
        manifest: manifest.clone(),
        files,
    };
    verify_bundle_v2(&bundle, limits)?;
    Ok(bundle)
}

/// Validates a v2 manifest standalone (without embedded payload bytes).
pub(crate) fn validate_manifest_v2_standalone(
    manifest: &BundleManifestV2,
    limits: BundleLimitsV2,
) -> Result<(), BundleV2Error> {
    if manifest.version != BUNDLE_V2_FORMAT_VERSION {
        return Err(BundleV2Error::UnsupportedVersion {
            found: manifest.version.clone(),
        });
    }
    if manifest.entries.len() > limits.max_entries {
        return Err(BundleV2Error::LimitExceeded {
            kind: "entries",
            limit: limits.max_entries,
            actual: manifest.entries.len(),
        });
    }
    validate_parent_presence(manifest.kind, manifest.parent.as_ref())?;
    validate_digest_hex("artifactDigest", &manifest.artifact_digest)?;

    if let Some(parent) = &manifest.parent
        && parent.parent_artifact_digest == manifest.artifact_digest
    {
        return Err(BundleV2Error::CycleDetected {
            detail: format!(
                "manifest {} references itself as parent",
                manifest.artifact_digest
            ),
        });
    }

    validate_manifest_entries(&manifest.entries, limits)?;

    let expected_role_map = build_and_validate_role_map(manifest.kind, &manifest.entries)?;
    if manifest.role_map != expected_role_map {
        return Err(BundleV2Error::RoleMapMismatch {
            detail: "declared roleMap does not match canonical entries".to_owned(),
        });
    }

    validate_offline_flag_consistency(manifest)?;

    let recomputed = compute_artifact_digest_v2(
        manifest.kind,
        manifest.parent.as_ref(),
        manifest.offline_complete,
        &manifest.role_map,
        &manifest.entries,
    )?;
    if let Some(parent) = &manifest.parent
        && parent.parent_artifact_digest == recomputed
    {
        return Err(BundleV2Error::CycleDetected {
            detail: format!("manifest {recomputed} references its own computed digest as parent"),
        });
    }
    if manifest.artifact_digest != recomputed {
        return Err(BundleV2Error::ArtifactDigestMismatch {
            expected: manifest.artifact_digest.clone(),
            actual: recomputed,
        });
    }

    Ok(())
}

fn validate_manifest_entries(
    entries: &[BundleEntryV2],
    limits: BundleLimitsV2,
) -> Result<(), BundleV2Error> {
    let mut seen_paths = BTreeSet::new();
    let mut prev_key: Option<(&str, &str)> = None;
    let mut total_embedded: usize = 0;

    for entry in entries {
        validate_safe_path_v2(&entry.path, limits.max_path_bytes)?;
        if !seen_paths.insert(entry.path.as_str()) {
            return Err(BundleV2Error::DuplicatePath {
                path: entry.path.clone(),
            });
        }
        validate_safe_u64(entry.size_bytes, "entry.sizeBytes")?;
        validate_digest_hex("entry.sha256", &entry.sha256)?;

        match &entry.availability {
            EntryAvailabilityV2::Embedded => {
                let len = usize::try_from(entry.size_bytes).map_err(|_| {
                    BundleV2Error::LimitExceeded {
                        kind: "entry_bytes",
                        limit: limits.max_entry_bytes,
                        actual: usize::MAX,
                    }
                })?;
                if len > limits.max_entry_bytes {
                    return Err(BundleV2Error::LimitExceeded {
                        kind: "entry_bytes",
                        limit: limits.max_entry_bytes,
                        actual: len,
                    });
                }
                total_embedded =
                    total_embedded
                        .checked_add(len)
                        .ok_or(BundleV2Error::LimitExceeded {
                            kind: "total_bytes",
                            limit: limits.max_total_bytes,
                            actual: usize::MAX,
                        })?;
                if total_embedded > limits.max_total_bytes {
                    return Err(BundleV2Error::LimitExceeded {
                        kind: "total_bytes",
                        limit: limits.max_total_bytes,
                        actual: total_embedded,
                    });
                }
            }
            EntryAvailabilityV2::External { locator } => {
                validate_external_locator(&entry.path, locator, limits.max_path_bytes)?;
            }
        }

        let order_key = (entry.role.as_str(), entry.path.as_str());
        if let Some(prev) = prev_key
            && order_key <= prev
        {
            return Err(BundleV2Error::NonCanonicalOrder {
                detail: format!(
                    "manifest entry ({}, {:?}) is out of canonical order",
                    entry.role.as_str(),
                    entry.path
                ),
            });
        }
        prev_key = Some(order_key);
    }

    validate_no_path_prefix_conflicts(&seen_paths)?;

    Ok(())
}

fn validate_no_path_prefix_conflicts<S>(paths: &BTreeSet<S>) -> Result<(), BundleV2Error>
where
    S: Borrow<str> + Ord,
{
    for entry in paths {
        let path = entry.borrow();
        for (slash_idx, _) in path.match_indices('/') {
            if let Some(prefix) = path.get(..slash_idx)
                && paths.contains(prefix)
            {
                return Err(BundleV2Error::PathPrefixConflict {
                    path: prefix.to_owned(),
                    descendant: path.to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn validate_offline_flag_consistency(manifest: &BundleManifestV2) -> Result<(), BundleV2Error> {
    let all_embedded = manifest
        .entries
        .iter()
        .all(|e| matches!(e.availability, EntryAvailabilityV2::Embedded));
    if !all_embedded && manifest.offline_complete {
        return Err(BundleV2Error::OfflineCompletenessMismatch {
            expected: false,
            declared: true,
        });
    }
    if manifest.kind == BundleKindV2::Baseline && all_embedded && !manifest.offline_complete {
        return Err(BundleV2Error::OfflineCompletenessMismatch {
            expected: true,
            declared: false,
        });
    }
    if manifest.kind == BundleKindV2::Branch
        && manifest.role_map.parent_manifest.is_none()
        && manifest.offline_complete
    {
        return Err(BundleV2Error::OfflineCompletenessMismatch {
            expected: false,
            declared: true,
        });
    }
    Ok(())
}

/// Validates a safe POSIX relative path strictly (no empty, leading/trailing `/`,
/// `//`, `.`, `..`, `\`, NUL, control chars, or Windows drive prefixes).
pub(crate) fn validate_safe_path_v2(
    path: &str,
    max_path_bytes: usize,
) -> Result<(), BundleV2Error> {
    if path.is_empty() {
        return Err(BundleV2Error::UnsafePath {
            path: path.to_owned(),
            reason: "path must not be empty",
        });
    }
    if path.len() > max_path_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "path_bytes",
            limit: max_path_bytes,
            actual: path.len(),
        });
    }
    if path.starts_with('/') {
        return Err(BundleV2Error::UnsafePath {
            path: path.to_owned(),
            reason: "absolute paths are forbidden",
        });
    }
    if path.ends_with('/') {
        return Err(BundleV2Error::UnsafePath {
            path: path.to_owned(),
            reason: "trailing slash is forbidden",
        });
    }
    if path.contains('\\') {
        return Err(BundleV2Error::UnsafePath {
            path: path.to_owned(),
            reason: "backslash separators are forbidden",
        });
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(BundleV2Error::UnsafePath {
            path: path.to_owned(),
            reason: "NUL and ASCII control characters are forbidden",
        });
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(BundleV2Error::UnsafePath {
            path: path.to_owned(),
            reason: "Windows drive prefixes are forbidden",
        });
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(BundleV2Error::UnsafePath {
                path: path.to_owned(),
                reason: "empty path segments ('//') are forbidden",
            });
        }
        if segment == "." || segment == ".." {
            return Err(BundleV2Error::UnsafePath {
                path: path.to_owned(),
                reason: "dot and parent traversal segments are forbidden",
            });
        }
    }
    Ok(())
}

fn validate_external_locator(
    path: &str,
    locator: &str,
    max_path_bytes: usize,
) -> Result<(), BundleV2Error> {
    if locator.is_empty() {
        return Err(BundleV2Error::InvalidExternalLocator {
            path: path.to_owned(),
            reason: "external locator must not be empty",
        });
    }
    if locator.len() > max_path_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "path_bytes",
            limit: max_path_bytes,
            actual: locator.len(),
        });
    }
    if locator.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(BundleV2Error::InvalidExternalLocator {
            path: path.to_owned(),
            reason: "external locator must not contain NUL or control characters",
        });
    }
    Ok(())
}

fn validate_parent_presence(
    kind: BundleKindV2,
    parent: Option<&ParentRefV2>,
) -> Result<(), BundleV2Error> {
    match (kind, parent) {
        (BundleKindV2::Baseline, None) => Ok(()),
        (BundleKindV2::Baseline, Some(_)) => Err(BundleV2Error::UnexpectedParentRef),
        (BundleKindV2::Branch, None) => Err(BundleV2Error::MissingParentRef),
        (BundleKindV2::Branch, Some(p)) => {
            validate_digest_hex("parent.parentArtifactDigest", &p.parent_artifact_digest)
        }
    }
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), BundleV2Error> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(BundleV2Error::InvalidDigest {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_safe_u64(value: u64, field: &'static str) -> Result<(), BundleV2Error> {
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    if value > max_safe {
        return Err(BundleV2Error::MalformedCarrier {
            detail: format!("{field} value {value} exceeds MAX_SAFE_INT ({max_safe})"),
        });
    }
    Ok(())
}

fn checked_safe_len_u64(len: usize) -> Result<u64, BundleV2Error> {
    let v = u64::try_from(len).map_err(|_| BundleV2Error::MalformedCarrier {
        detail: "entry length exceeds u64".to_owned(),
    })?;
    validate_safe_u64(v, "sizeBytes")?;
    Ok(v)
}

fn cmp_entries_canonical(a: &BundleEntryV2, b: &BundleEntryV2) -> std::cmp::Ordering {
    (a.role.as_str(), a.path.as_str()).cmp(&(b.role.as_str(), b.path.as_str()))
}

fn build_and_validate_role_map(
    kind: BundleKindV2,
    entries: &[BundleEntryV2],
) -> Result<RoleMapV2, BundleV2Error> {
    let mut singletons: BTreeMap<BundleRoleV2, String> = BTreeMap::new();
    let mut pinned_inputs = Vec::new();
    let mut baseline_inputs = Vec::new();

    for entry in entries {
        if kind == BundleKindV2::Baseline && entry.role.is_branch_only() {
            return Err(BundleV2Error::ForbiddenRoleForKind {
                kind,
                role: entry.role,
            });
        }
        if entry.role.is_singleton() {
            if singletons.insert(entry.role, entry.path.clone()).is_some() {
                return Err(BundleV2Error::DuplicateSingletonRole { role: entry.role });
            }
        } else {
            match entry.role {
                BundleRoleV2::PinnedInput => pinned_inputs.push(entry.path.clone()),
                BundleRoleV2::BaselineInput => baseline_inputs.push(entry.path.clone()),
                _ => {}
            }
        }
    }

    let require = |role: BundleRoleV2| -> Result<String, BundleV2Error> {
        singletons
            .get(&role)
            .cloned()
            .ok_or(BundleV2Error::MissingRequiredRole { role })
    };

    let query = require(BundleRoleV2::Query)?;
    let base_catalog = require(BundleRoleV2::BaseCatalog)?;
    let evidence_catalog = require(BundleRoleV2::EvidenceCatalog)?;
    let numeric_profile = require(BundleRoleV2::NumericProfile)?;
    let execution_profile = require(BundleRoleV2::ExecutionProfile)?;
    let coverage_manifest = require(BundleRoleV2::CoverageManifest)?;
    if pinned_inputs.is_empty() {
        return Err(BundleV2Error::MissingRequiredRole {
            role: BundleRoleV2::PinnedInput,
        });
    }
    let expected_result = require(BundleRoleV2::ExpectedResult)?;
    let expected_lineage = require(BundleRoleV2::ExpectedLineage)?;

    let resolution_profile = if kind == BundleKindV2::Branch {
        Some(require(BundleRoleV2::ResolutionProfile)?)
    } else {
        singletons.get(&BundleRoleV2::ResolutionProfile).cloned()
    };
    let assertion_overlay = if kind == BundleKindV2::Branch {
        Some(require(BundleRoleV2::AssertionOverlay)?)
    } else {
        None
    };
    let baseline_receipt = if kind == BundleKindV2::Branch {
        Some(require(BundleRoleV2::BaselineReceipt)?)
    } else {
        None
    };
    let branch_receipt = if kind == BundleKindV2::Branch {
        Some(require(BundleRoleV2::BranchReceipt)?)
    } else {
        None
    };

    Ok(RoleMapV2 {
        query,
        base_catalog,
        evidence_catalog,
        numeric_profile,
        execution_profile,
        coverage_manifest,
        pinned_inputs,
        expected_result,
        expected_lineage,
        resolution_profile,
        coverage_decision: singletons.get(&BundleRoleV2::CoverageDecision).cloned(),
        trust_snapshot: singletons.get(&BundleRoleV2::TrustSnapshot).cloned(),
        expected_explanation: singletons.get(&BundleRoleV2::ExpectedExplanation).cloned(),
        assertion_overlay,
        baseline_receipt,
        branch_receipt,
        parent_manifest: singletons.get(&BundleRoleV2::ParentManifest).cloned(),
        baseline_inputs,
    })
}

/// Immutable root-bundle context used while recursively verifying a parent chain.
struct ParentChainContext<'a> {
    /// Manifest entries of the root bundle being exported or verified.
    root_entries: &'a [BundleEntryV2],
    /// Embedded file payloads of the root bundle indexed by safe relative path.
    files_by_path: &'a BTreeMap<&'a str, &'a [u8]>,
    /// Resource and recursion bounds.
    limits: BundleLimitsV2,
}

/// Mutable traversal state enforcing cycle freedom across ancestor manifests.
struct ParentChainState {
    /// Artifact digests already observed along the active parent chain.
    visited_digests: BTreeSet<String>,
    /// Resolved root-bundle entry paths already traversed along the active parent chain.
    visited_root_paths: BTreeSet<String>,
}

/// Borrowed parent-link view of a manifest (or in-progress export) for chain verification.
#[derive(Clone, Copy)]
struct ParentLinkView<'a> {
    /// Investigation kind of this bundle node.
    kind: BundleKindV2,
    /// Optional parent artifact reference.
    parent: Option<&'a ParentRefV2>,
    /// Canonical role map of this bundle node.
    role_map: &'a RoleMapV2,
    /// Canonical manifest entries of this bundle node.
    entries: &'a [BundleEntryV2],
}

fn compute_parent_replay_readiness(
    kind: BundleKindV2,
    parent: Option<&ParentRefV2>,
    role_map: &RoleMapV2,
    entries: &[BundleEntryV2],
    files: &[(String, Vec<u8>)],
    limits: BundleLimitsV2,
) -> Result<bool, BundleV2Error> {
    let files_by_path: BTreeMap<&str, &[u8]> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let ctx = ParentChainContext {
        root_entries: entries,
        files_by_path: &files_by_path,
        limits,
    };
    let mut state = ParentChainState {
        visited_digests: BTreeSet::new(),
        visited_root_paths: BTreeSet::new(),
    };
    verify_parent_link(
        ParentLinkView {
            kind,
            parent,
            role_map,
            entries,
        },
        &ctx,
        &mut state,
        0,
    )
}

fn verify_parent_chain(
    manifest: &BundleManifestV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
    limits: BundleLimitsV2,
) -> Result<bool, BundleV2Error> {
    let ctx = ParentChainContext {
        root_entries: &manifest.entries,
        files_by_path,
        limits,
    };
    let mut state = ParentChainState {
        visited_digests: BTreeSet::from([manifest.artifact_digest.clone()]),
        visited_root_paths: BTreeSet::new(),
    };
    verify_parent_link(
        ParentLinkView {
            kind: manifest.kind,
            parent: manifest.parent.as_ref(),
            role_map: &manifest.role_map,
            entries: &manifest.entries,
        },
        &ctx,
        &mut state,
        0,
    )
}

fn resolve_parent_manifest_bytes<'a>(
    parent_path: &str,
    parent_entry: &BundleEntryV2,
    ctx: &ParentChainContext<'a>,
    depth: usize,
) -> Result<Option<(&'a str, &'a [u8])>, BundleV2Error> {
    if depth == 0 {
        let Some((&resolved_path, &bytes)) = ctx.files_by_path.get_key_value(parent_path) else {
            return Err(BundleV2Error::MissingDependency {
                role: BundleRoleV2::ParentManifest,
                path: parent_path.to_owned(),
            });
        };
        return Ok(Some((resolved_path, bytes)));
    }

    // At depth >= 1, `parent_path` is in the ancestor manifest's namespace rather
    // than the root bundle's. Prefer a root embedded entry at `parent_path` only
    // when it matches `(sha256, size_bytes)`; otherwise locate the embedded blob
    // across `ctx.root_entries` by `(sha256, size_bytes)`.
    let matches_parent = |entry: &&BundleEntryV2| {
        matches!(entry.availability, EntryAvailabilityV2::Embedded)
            && entry.sha256 == parent_entry.sha256
            && entry.size_bytes == parent_entry.size_bytes
    };
    if let Some(matched) = ctx
        .root_entries
        .iter()
        .find(|entry| entry.path == parent_path && matches_parent(entry))
        && let Some(&bytes) = ctx.files_by_path.get(matched.path.as_str())
    {
        return Ok(Some((matched.path.as_str(), bytes)));
    }
    if let Some(matched) = ctx.root_entries.iter().find(matches_parent)
        && let Some(&bytes) = ctx.files_by_path.get(matched.path.as_str())
    {
        return Ok(Some((matched.path.as_str(), bytes)));
    }
    Ok(None)
}

fn parse_and_check_parent_manifest(
    parent_bytes: &[u8],
    parent_ref: &ParentRefV2,
    limits: BundleLimitsV2,
    state: &mut ParentChainState,
) -> Result<BundleManifestV2, BundleV2Error> {
    let parent_manifest = parse_manifest_v2_bytes(parent_bytes, limits)?;
    if parent_manifest.artifact_digest != parent_ref.parent_artifact_digest {
        return Err(BundleV2Error::ParentDigestMismatch {
            expected: parent_ref.parent_artifact_digest.clone(),
            actual: parent_manifest.artifact_digest,
        });
    }
    if !state
        .visited_digests
        .insert(parent_manifest.artifact_digest.clone())
    {
        return Err(BundleV2Error::CycleDetected {
            detail: format!(
                "cyclic parent artifact digest {}",
                parent_manifest.artifact_digest
            ),
        });
    }
    if let Some(grandparent_ref) = &parent_manifest.parent
        && state
            .visited_digests
            .contains(&grandparent_ref.parent_artifact_digest)
    {
        return Err(BundleV2Error::CycleDetected {
            detail: format!(
                "parent manifest references ancestor digest {}",
                grandparent_ref.parent_artifact_digest
            ),
        });
    }
    Ok(parent_manifest)
}

fn enter_parent_step(
    resolved_path: &str,
    depth: usize,
    max_parent_depth: usize,
    state: &mut ParentChainState,
) -> Result<usize, BundleV2Error> {
    let next_depth = depth.checked_add(1).ok_or(BundleV2Error::LimitExceeded {
        kind: "parent_depth",
        limit: max_parent_depth,
        actual: usize::MAX,
    })?;
    if next_depth > max_parent_depth {
        return Err(BundleV2Error::LimitExceeded {
            kind: "parent_depth",
            limit: max_parent_depth,
            actual: next_depth,
        });
    }
    if !state.visited_root_paths.insert(resolved_path.to_owned()) {
        return Err(BundleV2Error::CycleDetected {
            detail: format!("cyclic resolved parentManifest path {resolved_path:?}"),
        });
    }
    Ok(next_depth)
}

fn verify_parent_link(
    link: ParentLinkView<'_>,
    ctx: &ParentChainContext<'_>,
    state: &mut ParentChainState,
    depth: usize,
) -> Result<bool, BundleV2Error> {
    if link.kind != BundleKindV2::Branch {
        return Ok(false);
    }
    let Some(parent_ref) = link.parent else {
        return Err(BundleV2Error::MissingParentRef);
    };
    let Some(parent_path) = link.role_map.parent_manifest.as_deref() else {
        return Ok(false);
    };
    let Some(parent_entry) = link.entries.iter().find(|e| e.path == parent_path) else {
        return Err(BundleV2Error::RoleMapMismatch {
            detail: format!("parentManifest path {parent_path:?} missing from entries"),
        });
    };
    if matches!(
        parent_entry.availability,
        EntryAvailabilityV2::External { .. }
    ) {
        return Ok(false);
    }
    let Some((resolved_path, parent_bytes)) =
        resolve_parent_manifest_bytes(parent_path, parent_entry, ctx, depth)?
    else {
        return Ok(false);
    };
    let next_depth = enter_parent_step(resolved_path, depth, ctx.limits.max_parent_depth, state)?;
    let parent_manifest =
        parse_and_check_parent_manifest(parent_bytes, parent_ref, ctx.limits, state)?;
    let ancestors_ready = if parent_manifest.kind == BundleKindV2::Branch {
        verify_parent_link(
            ParentLinkView {
                kind: parent_manifest.kind,
                parent: parent_manifest.parent.as_ref(),
                role_map: &parent_manifest.role_map,
                entries: &parent_manifest.entries,
            },
            ctx,
            state,
            next_depth,
        )?
    } else {
        true
    };
    let parent_satisfied = all_parent_entries_satisfied(&parent_manifest, ctx.root_entries)
        && (depth == 0 || all_parent_entries_satisfied(&parent_manifest, link.entries));
    Ok(ancestors_ready && parent_manifest.offline_complete && parent_satisfied)
}

fn all_parent_entries_satisfied(
    parent_manifest: &BundleManifestV2,
    candidate_entries: &[BundleEntryV2],
) -> bool {
    let embedded_blobs: BTreeSet<(&str, u64)> = candidate_entries
        .iter()
        .filter(|e| matches!(e.availability, EntryAvailabilityV2::Embedded))
        .map(|e| (e.sha256.as_str(), e.size_bytes))
        .collect();
    parent_manifest
        .entries
        .iter()
        .filter(|pe| pe.role.is_required_for_parent_replay())
        .all(|pe| {
            matches!(pe.availability, EntryAvailabilityV2::Embedded)
                && embedded_blobs.contains(&(pe.sha256.as_str(), pe.size_bytes))
        })
}

fn compute_artifact_digest_v2(
    kind: BundleKindV2,
    parent: Option<&ParentRefV2>,
    offline_complete: bool,
    role_map: &RoleMapV2,
    entries: &[BundleEntryV2],
) -> Result<String, BundleV2Error> {
    let mut obj = Map::new();
    obj.insert("version".to_owned(), json!(BUNDLE_V2_FORMAT_VERSION));
    obj.insert(
        "kind".to_owned(),
        serde_json::to_value(kind).map_err(|e| BundleV2Error::ManifestParse(e.to_string()))?,
    );
    if let Some(p) = parent {
        obj.insert(
            "parent".to_owned(),
            serde_json::to_value(p).map_err(|e| BundleV2Error::ManifestParse(e.to_string()))?,
        );
    }
    obj.insert("offlineComplete".to_owned(), Value::Bool(offline_complete));
    obj.insert(
        "roleMap".to_owned(),
        serde_json::to_value(role_map).map_err(|e| BundleV2Error::ManifestParse(e.to_string()))?,
    );
    obj.insert(
        "entries".to_owned(),
        serde_json::to_value(entries).map_err(|e| BundleV2Error::ManifestParse(e.to_string()))?,
    );
    Ok(domain_digest_hex(
        BUNDLE_V2_MANIFEST_DOMAIN,
        &Value::Object(obj),
    )?)
}

fn ensure_no_symlink_components(root: &Path, rel: &str) -> Result<(), BundleV2Error> {
    let mut cur = root.to_path_buf();
    for segment in rel.split('/') {
        cur.push(segment);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(BundleV2Error::CycleDetected {
                    detail: format!("symlink encountered at path segment {segment:?} in {rel:?}"),
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(BundleV2Error::Io(e.to_string())),
        }
    }
    Ok(())
}

fn walk_dir_checked(
    root: &Path,
    current: &Path,
    prefix: &str,
    limits: BundleLimitsV2,
    out: &mut BTreeSet<String>,
) -> Result<(), BundleV2Error> {
    let read_dir = fs::read_dir(current).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    for entry_res in read_dir {
        let entry = entry_res.map_err(|e| BundleV2Error::Io(e.to_string()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| BundleV2Error::UnsafePath {
                path: entry.path().display().to_string(),
                reason: "non-UTF-8 filename in bundle directory",
            })?;
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        validate_safe_path_v2(&rel, limits.max_path_bytes)?;
        let full = root.join(&rel);
        let meta = fs::symlink_metadata(&full).map_err(|e| BundleV2Error::Io(e.to_string()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(BundleV2Error::CycleDetected {
                detail: format!("symlink not allowed inside bundle directory: {rel:?}"),
            });
        }
        if ft.is_dir() {
            walk_dir_checked(root, &full, &rel, limits, out)?;
        } else if ft.is_file() {
            if out.len() >= limits.max_entries {
                return Err(BundleV2Error::LimitExceeded {
                    kind: "entries",
                    limit: limits.max_entries,
                    actual: out.len().saturating_add(1),
                });
            }
            out.insert(rel);
        } else {
            return Err(BundleV2Error::UnsafePath {
                path: rel,
                reason: "special non-regular file is forbidden in bundle directory",
            });
        }
    }
    Ok(())
}

pub(crate) fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, BundleV2Error> {
    let file = File::open(path).map_err(|e| BundleV2Error::Io(e.to_string()))?;
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| BundleV2Error::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(BundleV2Error::LimitExceeded {
            kind: "entry_bytes",
            limit: max_bytes,
            actual: buf.len(),
        });
    }
    Ok(buf)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
