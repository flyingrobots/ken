//! Private staged byte-inventory records, pinned renderer/template approvals,
//! immutable private candidate handles, and canonical `ken.staged-byte-inventory/v1`
//! digesting (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`, `U07`).
//!
//! **Safe intermediate state:** [`StagedByteInventory`] and
//! [`StagedPublicationCandidate`] intentionally omit `serde::Serialize` so private
//! inventories (which may record sensitive locations or findings) and uncommitted
//! staged candidates cannot accidentally serialize into a public carrier or sink.

use std::collections::BTreeSet;

use ken_canon::{CanonError, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use thiserror::Error;

use crate::html::{
    HTML_OFFLINE_READER_SHELL_VERSION, HtmlCarrierError, HtmlCarrierLimits, OfflineReaderLimits,
    offline_reader_asset_digests,
};
use crate::v2::{BundleLimitsV2, BundleRoleV2, BundleV2Error};

use super::super::authority::{PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseVerdict};
use super::super::policy::FieldClassification;

/// Wire version tag for private staged byte inventories (`U07`).
pub const STAGED_BYTE_INVENTORY_VERSION: &str = "ken.staged-byte-inventory/v1";

/// Canonical domain separator for [`StagedByteInventory`] SHA-256 digests (`U07`).
pub const STAGED_BYTE_INVENTORY_DOMAIN: &str = "ken.staged-byte-inventory/v1";

/// Canonical domain separator for immutable [`StagedPublicationCandidate`] digests (`U07`).
pub const STAGED_CANDIDATE_DOMAIN: &str = "ken.staged-candidate/v1";

/// Canonical domain separator for pinned [`RendererApproval`] digests (`U07`).
pub const STAGED_RENDERER_BINDING_DOMAIN: &str = "ken.staged-renderer-binding/v1";

/// Carrier format family governed by private staging (`RFC 12` §3, `U07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagedCarrierKind {
    /// Binary `.ken` v2 investigation carrier (`T05`).
    KenBinaryV2,
    /// Inert non-executing HTML investigation carrier (`T06`, `ken.html-carrier/v1`).
    HtmlInertV1,
    /// Offline executable HTML investigation reader (`T08`, `ken.shell-offline-reader/v1`).
    HtmlOfflineReaderV1,
}

impl StagedCarrierKind {
    /// Canonical lowercase identifier for domain-separated commitments.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KenBinaryV2 => "ken_binary_v2",
            Self::HtmlInertV1 => "html_inert_v1",
            Self::HtmlOfflineReaderV1 => "html_offline_reader_v1",
        }
    }
}

/// Alternate or primary surface category audited during execution-free staging inspection (`DC02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceCategory {
    /// HTML fallback markup (`<title>`, `<h1>`, `<noscript>`, `#ken-static-summary`, status text).
    Fallback,
    /// Tooltip or hover card (`title`, `data-tooltip`, `data-hover`, `aria-description`, JSON hover fields).
    Tooltip,
    /// Entry archive path, external locator, or JSON path coordinate.
    Path,
    /// Query literal embedded inside a `QueryIr` entry.
    QueryLiteral,
    /// Counterfactual branch note, rationale, comment, or scenario note.
    BranchNote,
    /// Nested `.ken` carrier, nested HTML carrier, `ParentManifest`, or nested base64/JSON file.
    NestedFile,
    /// Metadata fields (author, scenario labels, counts, error details, IDs, `<meta>` tags).
    Metadata,
    /// Embedded bootstrap script or Web Worker script.
    Script,
    /// Embedded stylesheet.
    Style,
    /// Embedded compiled WebAssembly binary.
    Wasm,
    /// HTML comment (`<!-- ... -->`).
    HtmlComment,
    /// HTML element attribute outside approved shell markup.
    HtmlAttribute,
    /// Embedded `.ken` bundle entry payload.
    BundlePayload,
    /// External entry locator.
    ExternalLocator,
    /// Trailing bytes beyond canonical carrier or `</html>` end.
    TrailingContent,
    /// Unreferenced or disallowed blob attachment.
    UnusedBlob,
}

/// Specific violation observed on an inspected surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceViolationKind {
    /// Explicit synthetic or policy-protected marker was observed.
    SyntheticProtectedMarker,
    /// Private digest, lineage reference, scenario ID, or branch note from `U06` leaked.
    PrivateDerivationLeak,
    /// Access token, API key, secret material, or private key header was observed.
    CredentialOrAccessToken,
    /// Private or external URL was observed (forbidden in every mode).
    PrivateOrExternalUrl,
}

/// Exact structural role of one accounted byte region inside a staged publication (`U07`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StagedEntryKind {
    /// 20-byte `.ken` v2 binary carrier header (`KENBUND\0` + version + flags + counts).
    CarrierHeader,
    /// Exact canonical RFC 8785 JCS `ken.investigation-bundle/v2` manifest bytes.
    CanonicalManifest,
    /// Framed embedded bundle entry inside a `.ken` v2 carrier bound to a [`BundleRoleV2`].
    EmbeddedBundleEntry {
        /// Bound v2 manifest role for this entry.
        role: BundleRoleV2,
        /// Safe relative POSIX path inside the bundle.
        path: String,
    },
    /// Decoded manifest inside a nested carrier (`nesting_depth >= 1`).
    NestedManifest {
        /// Logical container path holding the nested carrier.
        parent_path: String,
    },
    /// Decoded entry inside a nested carrier (`nesting_depth >= 1`).
    NestedCarrierEntry {
        /// Logical container path holding the nested carrier.
        parent_path: String,
        /// Bound v2 manifest role inside the nested carrier.
        role: BundleRoleV2,
        /// Safe relative POSIX path inside the nested carrier.
        path: String,
    },
    /// HTML `<head>` and `<meta>` section (DOCTYPE, charset, CSP, profile, shell version, title).
    HtmlHeadAndMeta,
    /// Inlined `<style>` stylesheet section (offline reader).
    HtmlInlineStyle,
    /// HTML header, replay badge, and toolbar controls section (offline reader).
    HtmlHeaderAndControls,
    /// HTML `<noscript>` fallback notice (offline reader).
    HtmlNoscriptNotice,
    /// HTML static fallback summary section (`<main>` or `#ken-static-summary`).
    HtmlStaticFallback,
    /// HTML recomputed results table and identity facts shell (offline reader).
    HtmlResultsAndFactsShell,
    /// Opening tag of the single designated `#ken-investigation-payload` `<script>` element.
    HtmlInertPayloadOpenTag,
    /// Base64 text body of `#ken-investigation-payload`.
    HtmlInertCarrierPayload,
    /// Opening tag of `#ken-wasm-engine` (offline reader).
    HtmlWasmEngineOpenTag,
    /// Base64 text body of `#ken-wasm-engine` (offline reader).
    HtmlWasmEnginePayload,
    /// Decoded raw WebAssembly v1 binary bytes (`nesting_depth = 1`).
    DecodedWasmBinary,
    /// Opening tag of `#ken-worker-source` (offline reader).
    HtmlWorkerScriptOpenTag,
    /// Inlined Web Worker JavaScript body (offline reader).
    HtmlWorkerScriptPayload,
    /// Opening tag of the inlined bootstrap `<script>` element (offline reader).
    HtmlBootstrapScriptOpenTag,
    /// Inlined bootstrap JavaScript body (offline reader).
    HtmlBootstrapScriptPayload,
    /// Closing `</script>\n</body>\n</html>\n` shell suffix.
    HtmlClosingShell,
}

/// Complete accounting record for one byte region or decoded nested entry inside a staged
/// publication (`RFC 12` §3, `U07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StagedByteRegion {
    /// Deterministic logical location inside the staged artifact.
    pub logical_location: String,
    /// Exact structural role / entry type of this region.
    pub entry_kind: StagedEntryKind,
    /// MIME / logical content type (e.g. `"application/json"`, `"text/html; charset=utf-8"`).
    pub content_type: String,
    /// Deterministic transformations applied to materialize these bytes.
    pub transformations: BTreeSet<String>,
    /// Upstream source or template dependencies bound to these bytes.
    pub source_dependencies: BTreeSet<String>,
    /// Effective trusted classification bound to this region.
    pub classification: FieldClassification,
    /// Exact inclusive start offset within the top-level staged file when this region
    /// partitions the top-level carrier bytes (`None` for decoded nested sub-regions).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<usize>,
    /// Exact byte length of this region.
    pub byte_len: usize,
    /// Lowercase 64-hex SHA-256 digest of this region's exact bytes.
    pub sha256: String,
    /// Nesting depth (`0` for top-level file bytes, `>= 1` for decoded inner/nested carriers).
    pub nesting_depth: usize,
}

/// Pinned digests of the compiled-in `T08` offline executable HTML reader assets (`U07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedOfflineReaderAssets {
    /// Compiled-in `ken.shell-offline-reader/v1` shell version string.
    pub shell_version: String,
    /// Exact CSP SHA-256 pin (`sha256-...`) of the inlined `reader.css` stylesheet.
    pub style_sha256_integrity: String,
    /// Exact CSP SHA-256 pin (`sha256-...`) of the inlined `reader.js` bootstrap script.
    pub script_sha256_integrity: String,
    /// Lowercase 64-hex SHA-256 digest of the inlined `worker.js` Web Worker script.
    pub worker_sha256: String,
}

/// Returns the exact pinned digests of the compiled-in `T08` offline reader assets.
#[must_use]
pub fn approved_offline_reader_assets() -> ApprovedOfflineReaderAssets {
    let digests = offline_reader_asset_digests();
    ApprovedOfflineReaderAssets {
        shell_version: digests.shell_version.to_owned(),
        style_sha256_integrity: digests.style_sha256_integrity,
        script_sha256_integrity: digests.script_sha256_integrity,
        worker_sha256: digests.worker_sha256,
    }
}

/// Pinned renderer, template, asset, and bundle-role approval governing private staging (`U07`).
///
/// Any change to template, output shape, shell version, embedded WASM build, reader
/// script/worker/style hashes, or permitted [`BundleRoleV2`] set changes
/// [`RendererApproval::binding_digest`] and invalidates prior byte approvals (`RFC 12` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendererApproval {
    /// Approved policy template identifier (must be permitted by `ReleasePolicy`).
    pub template_id: String,
    /// Approved policy output shape identifier (must be permitted by `ReleasePolicy`).
    pub output_shape: String,
    /// Target carrier format family.
    pub carrier_kind: StagedCarrierKind,
    /// Approved HTML shell version string (required for HTML targets, `None` for `.ken`).
    pub approved_shell_version: Option<String>,
    /// Approved lowercase 64-hex SHA-256 of the embedded WASM binary (required for `HtmlOfflineReaderV1`).
    pub approved_wasm_sha256: Option<String>,
    /// Approved CSP SHA-256 pin (`sha256-...`) of the bootstrap script (required for `HtmlOfflineReaderV1`).
    pub approved_script_sha256_integrity: Option<String>,
    /// Approved CSP SHA-256 pin (`sha256-...`) of the inlined stylesheet (required for `HtmlOfflineReaderV1`).
    pub approved_style_sha256_integrity: Option<String>,
    /// Approved lowercase 64-hex SHA-256 of the Web Worker script (required for `HtmlOfflineReaderV1`).
    pub approved_worker_sha256: Option<String>,
    /// Positive allowlist of [`BundleRoleV2`] permitted in this publication.
    ///
    /// By default [`BundleRoleV2::Auxiliary`] is excluded so unused blobs fail closed.
    pub allowed_bundle_roles: BTreeSet<BundleRoleV2>,
    /// Whether nested `.ken` / HTML carriers inside embedded entries are permitted.
    pub allow_nested_carriers: bool,
    /// Whether `EntryAvailabilityV2::External` entries are permitted (default `false`).
    pub allow_external_entries: bool,
}

impl RendererApproval {
    /// Standard allowlist of mandatory baseline [`BundleRoleV2`] roles (zero `Auxiliary` blobs).
    #[must_use]
    pub fn standard_baseline_roles() -> BTreeSet<BundleRoleV2> {
        BTreeSet::from([
            BundleRoleV2::Query,
            BundleRoleV2::BaseCatalog,
            BundleRoleV2::EvidenceCatalog,
            BundleRoleV2::NumericProfile,
            BundleRoleV2::ExecutionProfile,
            BundleRoleV2::CoverageManifest,
            BundleRoleV2::PinnedInput,
            BundleRoleV2::ExpectedResult,
            BundleRoleV2::ExpectedLineage,
        ])
    }

    /// Standard allowlist of baseline + branch [`BundleRoleV2`] roles (zero `Auxiliary` blobs).
    #[must_use]
    pub fn standard_branch_roles() -> BTreeSet<BundleRoleV2> {
        let mut roles = Self::standard_baseline_roles();
        roles.extend([
            BundleRoleV2::ResolutionProfile,
            BundleRoleV2::CoverageDecision,
            BundleRoleV2::TrustSnapshot,
            BundleRoleV2::ExpectedExplanation,
            BundleRoleV2::AssertionOverlay,
            BundleRoleV2::BaselineReceipt,
            BundleRoleV2::BranchReceipt,
            BundleRoleV2::ParentManifest,
            BundleRoleV2::BaselineInput,
        ]);
        roles
    }

    /// Convenience constructor pinning the compiled-in `T08` offline executable HTML reader
    /// and a specific compiled `wasm_sha256`.
    #[must_use]
    pub fn for_current_offline_reader(
        template_id: impl Into<String>,
        output_shape: impl Into<String>,
        wasm_sha256: impl Into<String>,
        allowed_bundle_roles: BTreeSet<BundleRoleV2>,
    ) -> Self {
        let assets = approved_offline_reader_assets();
        Self {
            template_id: template_id.into(),
            output_shape: output_shape.into(),
            carrier_kind: StagedCarrierKind::HtmlOfflineReaderV1,
            approved_shell_version: Some(assets.shell_version),
            approved_wasm_sha256: Some(wasm_sha256.into()),
            approved_script_sha256_integrity: Some(assets.script_sha256_integrity),
            approved_style_sha256_integrity: Some(assets.style_sha256_integrity),
            approved_worker_sha256: Some(assets.worker_sha256),
            allowed_bundle_roles,
            allow_nested_carriers: false,
            allow_external_entries: false,
        }
    }

    /// Computes the canonical domain-separated SHA-256 digest binding this renderer,
    /// template, asset pins, and allowed file-role set.
    ///
    /// # Errors
    ///
    /// Returns [`StagingError::Canon`] if canonical JCS framing fails.
    pub fn binding_digest(&self) -> Result<String, StagingError> {
        let roles: Vec<&str> = self
            .allowed_bundle_roles
            .iter()
            .map(|r| r.as_str())
            .collect();
        let payload = json!({
            "allowExternalEntries": self.allow_external_entries,
            "allowNestedCarriers": self.allow_nested_carriers,
            "allowedBundleRoles": roles,
            "approvedScriptSha256Integrity": self.approved_script_sha256_integrity,
            "approvedShellVersion": self.approved_shell_version,
            "approvedStyleSha256Integrity": self.approved_style_sha256_integrity,
            "approvedWasmSha256": self.approved_wasm_sha256,
            "approvedWorkerSha256": self.approved_worker_sha256,
            "carrierKind": self.carrier_kind.as_str(),
            "outputShape": self.output_shape,
            "templateId": self.template_id,
            "version": STAGED_RENDERER_BINDING_DOMAIN,
        });
        Ok(domain_digest_hex(STAGED_RENDERER_BINDING_DOMAIN, &payload)?)
    }
}

/// Bounded resource limits enforced before allocation during private staging and
/// execution-free reparsing (`RFC 12` §3, `U07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagingLimits {
    /// Underlying `.ken` v2 binary bundle limits (`T05`).
    pub bundle: BundleLimitsV2,
    /// Underlying inert HTML carrier limits (`T06`).
    pub html: HtmlCarrierLimits,
    /// Underlying offline executable HTML reader limits (`T08`).
    pub offline_reader: OfflineReaderLimits,
    /// Maximum total byte size of the top-level staged file.
    pub max_staged_bytes: usize,
    /// Maximum cumulative decoded bytes across the outer carrier, base64 payloads,
    /// WASM binary, and all nested carriers combined (checked before allocation).
    pub max_total_decoded_bytes: usize,
    /// Maximum nested carrier recursion depth (`0` = outer carrier only; `2` = outer + 2 nested levels).
    pub max_nesting_depth: usize,
    /// Maximum JSON structural recursion depth when inspecting embedded JSON entries.
    pub max_json_depth: usize,
    /// Maximum total accounted inventory regions emitted in [`StagedByteInventory`].
    pub max_inventory_regions: usize,
    /// Maximum bounded analysis work steps before yielding `Review`.
    pub max_work_steps: u64,
}

impl Default for StagingLimits {
    fn default() -> Self {
        Self {
            bundle: BundleLimitsV2::default(),
            html: HtmlCarrierLimits::default(),
            offline_reader: OfflineReaderLimits::default(),
            max_staged_bytes: 128 * 1024 * 1024,
            max_total_decoded_bytes: 128 * 1024 * 1024,
            max_nesting_depth: 2,
            max_json_depth: 32,
            max_inventory_regions: 512,
            max_work_steps: 100_000,
        }
    }
}

/// Structural or configuration error preventing staging evaluation (`U07`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StagingError {
    /// Canonical JCS framing or hashing failed.
    #[error("canonical staging inventory encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Underlying `.ken` v2 bundle verification or encoding error.
    #[error("bundle v2 staging error: {0}")]
    BundleV2(#[from] BundleV2Error),
    /// Underlying HTML carrier rendering or parsing error.
    #[error("html carrier staging error: {0}")]
    HtmlCarrier(#[from] HtmlCarrierError),
    /// Invalid staging configuration or identifier supplied by the caller.
    #[error("invalid staging configuration ({field}): {detail}")]
    InvalidConfiguration {
        /// Field or configuration coordinate that failed validation.
        field: &'static str,
        /// Explanation of the configuration failure.
        detail: String,
    },
}

/// Privileged internal audit reason explaining why private staging was blocked (`RFC 12` §6).
///
/// Unprivileged callers receive only [`PublicReleaseStatus::Blocked`] with
/// [`RELEASE_BLOCKED_CODE`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StagingBlockReason {
    /// Bound `U02` disclosure decision did not yield `Allow`.
    DisclosureBlocked {
        /// Blocking verdict returned by `U02`.
        verdict: ReleaseVerdict,
    },
    /// Supplied `ReleasePolicy` did not match the policy bound in `DisclosureDecision`.
    PolicyBindingMismatch {
        /// Specific policy binding discrepancy.
        detail: String,
    },
    /// Bound `U06` `StagedProjection` disagreed with the disclosure decision, policy, or bundle.
    ProjectionBindingMismatch {
        /// Specific projection binding discrepancy.
        detail: String,
    },
    /// Requested template or output shape is not permitted by policy or active grant.
    UnapprovedTemplateOrShape {
        /// Specific template/shape mismatch detail.
        detail: String,
    },
    /// Renderer, shell version, embedded WASM binary, script, worker, style, or CSP changed
    /// relative to the pinned [`RendererApproval`].
    ChangedOrUnapprovedReader {
        /// Specific reader/asset discrepancy.
        detail: String,
    },
    /// A bundle entry carried a [`BundleRoleV2`] outside [`RendererApproval::allowed_bundle_roles`].
    DisallowedBundleRole {
        /// Disallowed role wire name.
        role: String,
        /// Entry path carrying the disallowed role.
        path: String,
    },
    /// An unreferenced, auxiliary, or unused blob was found in the carrier or HTML shell.
    UnusedBlob {
        /// Location where the unused blob was observed.
        location: String,
        /// Explanation of why the blob is unused/unaccounted.
        detail: String,
    },
    /// Trailing content appeared after the canonical `.ken` payload stream or `</html>` end.
    TrailingContent {
        /// Location of the trailing content.
        location: String,
        /// Number of unexpected trailing bytes.
        extra_bytes: usize,
    },
    /// External entry availability appeared where self-contained offline bytes are required.
    DisallowedExternalEntry {
        /// Entry path marked external.
        path: String,
    },
    /// Nested `.ken` or HTML carrier appeared when nested carriers are disallowed.
    DisallowedNestedCarrier {
        /// Entry path containing the nested carrier.
        path: String,
    },
    /// Staged bytes contained a hidden comment, extra element, or alternate representation.
    HiddenAlternateRepresentation {
        /// Location where the hidden representation was detected.
        location: String,
        /// Structural detail.
        detail: String,
    },
    /// Staged bytes failed execution-free parsing or structural carrier verification.
    MalformedStagedCarrier {
        /// Structural parse/verification failure detail.
        detail: String,
    },
    /// Staged bytes did not match the deterministic rebuild from allowlisted typed inputs.
    DeterministicRebuildMismatch {
        /// Expected deterministic byte length.
        expected_len: usize,
        /// Observed staged byte length.
        actual_len: usize,
        /// First differing byte offset, if known.
        first_diff_offset: Option<usize>,
    },
    /// A synthetic protected marker, leaked private derivation field, credential, or private URL
    /// was detected on an inspected surface (`DC02`).
    ProtectedMarkerDetected {
        /// Audited surface category where the violation occurred.
        surface: SurfaceCategory,
        /// Logical location of the offending surface.
        location: String,
        /// Violation category (marker, private leak, credential, or private URL).
        violation: SurfaceViolationKind,
    },
    /// Nested carrier or JSON inspection exceeded the configured depth limit (`Review`).
    NestingDepthExceeded {
        /// Limit dimension (`carrier_nesting_depth` or `json_depth`).
        limit_kind: &'static str,
        /// Configured maximum depth.
        limit: usize,
        /// Observed depth.
        actual: usize,
    },
    /// Staged or cumulative decoded byte count exceeded configured limits (`Review`).
    DecodedSizeLimitExceeded {
        /// Limit dimension (`staged_bytes`, `total_decoded_bytes`, `encoded_payload_bytes`, `wasm_bytes`).
        limit_kind: &'static str,
        /// Configured byte limit.
        limit: usize,
        /// Observed byte count.
        actual: usize,
    },
    /// Bounded analysis work steps or inventory region cap was exhausted (`Review`).
    WorkBudgetExhausted {
        /// Exhausted dimension (`work_steps` or `inventory_regions`).
        limit_kind: &'static str,
        /// Configured limit.
        limit: u64,
        /// Observed usage.
        actual: u64,
    },
}

/// Private bounded content inventory accounting for every byte of a staged `.ken` or HTML
/// publication (`ken.staged-byte-inventory/v1`, `RFC 12` §3, `DC02`, `U07`).
///
/// Intentionally omits `serde::Serialize`: the inventory itself can contain PII or
/// privileged publisher metadata and remains strictly inside the trusted publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct StagedByteInventory {
    version: String,
    inventory_digest: String,
    carrier_kind: StagedCarrierKind,
    template_id: String,
    output_shape: String,
    renderer_binding_digest: String,
    final_byte_len: usize,
    final_file_sha256: String,
    distribution_digest: String,
    artifact_digest: String,
    carrier_sha256: String,
    shell_digest: Option<String>,
    wasm_build_sha256: Option<String>,
    projected_claim_digest: Option<String>,
    projected_bytes_digest: Option<String>,
    projection_inventory_digest: Option<String>,
    entries: Vec<StagedByteRegion>,
    total_accounted_top_level_bytes: usize,
    work_steps: u64,
}

pub(crate) struct StagedByteInventoryParts {
    pub carrier_kind: StagedCarrierKind,
    pub template_id: String,
    pub output_shape: String,
    pub renderer_binding_digest: String,
    pub final_byte_len: usize,
    pub final_file_sha256: String,
    pub distribution_digest: String,
    pub artifact_digest: String,
    pub carrier_sha256: String,
    pub shell_digest: Option<String>,
    pub wasm_build_sha256: Option<String>,
    pub projected_claim_digest: Option<String>,
    pub projected_bytes_digest: Option<String>,
    pub projection_inventory_digest: Option<String>,
    pub entries: Vec<StagedByteRegion>,
    pub total_accounted_top_level_bytes: usize,
    pub work_steps: u64,
}

impl StagedByteInventory {
    pub(crate) fn build(parts: StagedByteInventoryParts) -> Result<Self, StagingError> {
        let payload = json!({
            "artifactDigest": parts.artifact_digest,
            "carrierKind": parts.carrier_kind.as_str(),
            "carrierSha256": parts.carrier_sha256,
            "distributionDigest": parts.distribution_digest,
            "entries": parts.entries,
            "finalByteLen": parts.final_byte_len,
            "finalFileSha256": parts.final_file_sha256,
            "outputShape": parts.output_shape,
            "projectedBytesDigest": parts.projected_bytes_digest,
            "projectedClaimDigest": parts.projected_claim_digest,
            "projectionInventoryDigest": parts.projection_inventory_digest,
            "rendererBindingDigest": parts.renderer_binding_digest,
            "shellDigest": parts.shell_digest,
            "templateId": parts.template_id,
            "totalAccountedTopLevelBytes": parts.total_accounted_top_level_bytes,
            "version": STAGED_BYTE_INVENTORY_VERSION,
            "wasmBuildSha256": parts.wasm_build_sha256,
            "workSteps": parts.work_steps,
        });
        let inventory_digest = domain_digest_hex(STAGED_BYTE_INVENTORY_DOMAIN, &payload)?;
        Ok(Self {
            version: STAGED_BYTE_INVENTORY_VERSION.to_owned(),
            inventory_digest,
            carrier_kind: parts.carrier_kind,
            template_id: parts.template_id,
            output_shape: parts.output_shape,
            renderer_binding_digest: parts.renderer_binding_digest,
            final_byte_len: parts.final_byte_len,
            final_file_sha256: parts.final_file_sha256,
            distribution_digest: parts.distribution_digest,
            artifact_digest: parts.artifact_digest,
            carrier_sha256: parts.carrier_sha256,
            shell_digest: parts.shell_digest,
            wasm_build_sha256: parts.wasm_build_sha256,
            projected_claim_digest: parts.projected_claim_digest,
            projected_bytes_digest: parts.projected_bytes_digest,
            projection_inventory_digest: parts.projection_inventory_digest,
            entries: parts.entries,
            total_accounted_top_level_bytes: parts.total_accounted_top_level_bytes,
            work_steps: parts.work_steps,
        })
    }

    /// Wire format version (`ken.staged-byte-inventory/v1`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Canonical domain-separated SHA-256 hex digest of this private inventory.
    #[must_use]
    pub fn inventory_digest(&self) -> &str {
        &self.inventory_digest
    }

    /// Carrier format family (`.ken`, inert HTML, or offline reader HTML).
    #[must_use]
    pub const fn carrier_kind(&self) -> StagedCarrierKind {
        self.carrier_kind
    }

    /// Approved policy template identifier bound to this staged artifact.
    #[must_use]
    pub fn template_id(&self) -> &str {
        &self.template_id
    }

    /// Approved policy output shape identifier bound to this staged artifact.
    #[must_use]
    pub fn output_shape(&self) -> &str {
        &self.output_shape
    }

    /// Canonical SHA-256 digest binding the approved renderer, assets, and allowed file roles.
    #[must_use]
    pub fn renderer_binding_digest(&self) -> &str {
        &self.renderer_binding_digest
    }

    /// Exact byte length of the complete staged file.
    #[must_use]
    pub const fn final_byte_len(&self) -> usize {
        self.final_byte_len
    }

    /// Exact lowercase 64-hex SHA-256 digest of the complete staged file bytes.
    #[must_use]
    pub fn final_file_sha256(&self) -> &str {
        &self.final_file_sha256
    }

    /// Canonical distribution digest (`ken.html-distribution/v1` for HTML; carrier SHA-256 for `.ken`).
    #[must_use]
    pub fn distribution_digest(&self) -> &str {
        &self.distribution_digest
    }

    /// Canonical v2 investigation `artifactDigest` (preserved unchanged across carriers).
    #[must_use]
    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }

    /// Exact lowercase 64-hex SHA-256 digest of the canonical `.ken` v2 carrier bytes.
    #[must_use]
    pub fn carrier_sha256(&self) -> &str {
        &self.carrier_sha256
    }

    /// Optional HTML shell digest (`ken.html-shell/v1`) for HTML carriers.
    #[must_use]
    pub fn shell_digest(&self) -> Option<&str> {
        self.shell_digest.as_deref()
    }

    /// Optional embedded compiled WASM SHA-256 digest for `HtmlOfflineReaderV1`.
    #[must_use]
    pub fn wasm_build_sha256(&self) -> Option<&str> {
        self.wasm_build_sha256.as_deref()
    }

    /// Optional bound `U06` projected claim digest.
    #[must_use]
    pub fn projected_claim_digest(&self) -> Option<&str> {
        self.projected_claim_digest.as_deref()
    }

    /// Optional bound `U06` projected bytes SHA-256 digest.
    #[must_use]
    pub fn projected_bytes_digest(&self) -> Option<&str> {
        self.projected_bytes_digest.as_deref()
    }

    /// Optional bound `U06` projection byte inventory digest.
    #[must_use]
    pub fn projection_inventory_digest(&self) -> Option<&str> {
        self.projection_inventory_digest.as_deref()
    }

    /// Complete ordered list of accounted top-level byte regions and decoded inner entries.
    #[must_use]
    pub fn entries(&self) -> &[StagedByteRegion] {
        &self.entries
    }

    /// Sum of top-level contiguous byte region lengths (always equals [`Self::final_byte_len`]).
    #[must_use]
    pub const fn total_accounted_top_level_bytes(&self) -> usize {
        self.total_accounted_top_level_bytes
    }

    /// Bounded work steps consumed during staging inspection.
    #[must_use]
    pub const fn work_steps(&self) -> u64 {
        self.work_steps
    }

    /// Returns a privileged audit JSON snapshot of this private inventory.
    #[must_use]
    pub fn to_audit_json(&self) -> JsonValue {
        json!({
            "version": self.version,
            "inventoryDigest": self.inventory_digest,
            "carrierKind": self.carrier_kind,
            "templateId": self.template_id,
            "outputShape": self.output_shape,
            "rendererBindingDigest": self.renderer_binding_digest,
            "finalByteLen": self.final_byte_len,
            "finalFileSha256": self.final_file_sha256,
            "distributionDigest": self.distribution_digest,
            "artifactDigest": self.artifact_digest,
            "carrierSha256": self.carrier_sha256,
            "shellDigest": self.shell_digest,
            "wasmBuildSha256": self.wasm_build_sha256,
            "projectedClaimDigest": self.projected_claim_digest,
            "projectedBytesDigest": self.projected_bytes_digest,
            "projectionInventoryDigest": self.projection_inventory_digest,
            "entries": self.entries,
            "totalAccountedTopLevelBytes": self.total_accounted_top_level_bytes,
            "workSteps": self.work_steps,
        })
    }
}

/// Immutable private-staging publication candidate handle returned exclusively when `U07`
/// byte accounting, execution-free reparsing, and deterministic rebuild checks succeed
/// (`RFC 12` §3, §5, `U07`).
///
/// Confers **no** delivery authority on its own (`U08` + `U09` evaluate and commit before
/// handoff). Intentionally omits `serde::Serialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct StagedPublicationCandidate {
    candidate_digest: String,
    staged_bytes: Vec<u8>,
    inventory: StagedByteInventory,
    policy_id: String,
    policy_revision: u64,
    policy_digest: String,
    authority_subject_digest: String,
    disclosure_inventory_digest: String,
    query_ir_digest: String,
    private_derivation_mapping_digest: Option<String>,
}

pub(crate) struct StagedCandidateParts {
    pub staged_bytes: Vec<u8>,
    pub inventory: StagedByteInventory,
    pub policy_id: String,
    pub policy_revision: u64,
    pub policy_digest: String,
    pub authority_subject_digest: String,
    pub disclosure_inventory_digest: String,
    pub query_ir_digest: String,
    pub private_derivation_mapping_digest: Option<String>,
}

impl StagedPublicationCandidate {
    pub(crate) fn build(parts: StagedCandidateParts) -> Result<Self, StagingError> {
        let payload = json!({
            "artifactDigest": parts.inventory.artifact_digest(),
            "authoritySubjectDigest": parts.authority_subject_digest,
            "carrierKind": parts.inventory.carrier_kind().as_str(),
            "carrierSha256": parts.inventory.carrier_sha256(),
            "disclosureInventoryDigest": parts.disclosure_inventory_digest,
            "distributionDigest": parts.inventory.distribution_digest(),
            "finalByteLen": parts.inventory.final_byte_len(),
            "finalFileSha256": parts.inventory.final_file_sha256(),
            "inventoryDigest": parts.inventory.inventory_digest(),
            "policyDigest": parts.policy_digest,
            "policyId": parts.policy_id,
            "policyRevision": parts.policy_revision,
            "privateDerivationMappingDigest": parts.private_derivation_mapping_digest,
            "queryIrDigest": parts.query_ir_digest,
            "rendererBindingDigest": parts.inventory.renderer_binding_digest(),
            "version": STAGED_CANDIDATE_DOMAIN,
        });
        let candidate_digest = domain_digest_hex(STAGED_CANDIDATE_DOMAIN, &payload)?;
        Ok(Self {
            candidate_digest,
            staged_bytes: parts.staged_bytes,
            inventory: parts.inventory,
            policy_id: parts.policy_id,
            policy_revision: parts.policy_revision,
            policy_digest: parts.policy_digest,
            authority_subject_digest: parts.authority_subject_digest,
            disclosure_inventory_digest: parts.disclosure_inventory_digest,
            query_ir_digest: parts.query_ir_digest,
            private_derivation_mapping_digest: parts.private_derivation_mapping_digest,
        })
    }

    /// Canonical domain-separated SHA-256 hex digest identifying this immutable private candidate.
    #[must_use]
    pub fn candidate_digest(&self) -> &str {
        &self.candidate_digest
    }

    /// Exact immutable staged bytes held in private memory (never delivered without `U08`/`U09`).
    #[must_use]
    pub fn staged_bytes(&self) -> &[u8] {
        &self.staged_bytes
    }

    /// Exact byte length of [`Self::staged_bytes`].
    #[must_use]
    pub const fn final_byte_len(&self) -> usize {
        self.inventory.final_byte_len()
    }

    /// Exact lowercase 64-hex SHA-256 digest of [`Self::staged_bytes`].
    #[must_use]
    pub fn final_file_sha256(&self) -> &str {
        self.inventory.final_file_sha256()
    }

    /// Complete private [`StagedByteInventory`] accounting for every byte of this candidate.
    #[must_use]
    pub const fn inventory(&self) -> &StagedByteInventory {
        &self.inventory
    }

    /// Carrier format family of this candidate.
    #[must_use]
    pub const fn carrier_kind(&self) -> StagedCarrierKind {
        self.inventory.carrier_kind()
    }

    /// Bound policy identifier.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Bound policy revision.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Bound canonical `ken.release-policy/v1` digest.
    #[must_use]
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    /// Bound `U01` authorization subject digest.
    #[must_use]
    pub fn authority_subject_digest(&self) -> &str {
        &self.authority_subject_digest
    }

    /// Bound `U02` disclosure inventory digest.
    #[must_use]
    pub fn disclosure_inventory_digest(&self) -> &str {
        &self.disclosure_inventory_digest
    }

    /// Bound `U02` canonical query IR digest (or multi-query batch digest).
    #[must_use]
    pub fn query_ir_digest(&self) -> &str {
        &self.query_ir_digest
    }

    /// Optional bound `U06` trusted-side private derivation mapping digest.
    #[must_use]
    pub fn private_derivation_mapping_digest(&self) -> Option<&str> {
        self.private_derivation_mapping_digest.as_deref()
    }
}

/// Outcome of private publication staging and execution-free byte accounting (`U07`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum StagingOutcome {
    /// All bytes accounted for, rebuilt deterministically, and free of blocked markers/blobs.
    Staged(Box<StagedPublicationCandidate>),
    /// Staging blocked (`Deny` takes precedence over `Review`); zero candidate bytes emitted.
    Blocked {
        /// Blocking verdict (`Deny` or `Review`).
        verdict: ReleaseVerdict,
        /// Sorted privileged internal denial reasons.
        deny_reasons: Vec<StagingBlockReason>,
        /// Sorted privileged internal review reasons.
        review_reasons: Vec<StagingBlockReason>,
    },
}

impl StagingOutcome {
    /// Uniform unprivileged external status (`RFC 12` §6, `DC08`).
    pub const fn public_status(&self) -> PublicReleaseStatus {
        match self {
            Self::Staged(_) => PublicReleaseStatus::Allowed,
            Self::Blocked { .. } => PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
        }
    }

    /// Returns the immutable staged candidate if staging succeeded.
    #[must_use]
    pub fn staged(&self) -> Option<&StagedPublicationCandidate> {
        match self {
            Self::Staged(candidate) => Some(candidate),
            Self::Blocked { .. } => None,
        }
    }

    /// Returns the effective [`ReleaseVerdict`] (`Allow`, `Review`, or `Deny`).
    pub const fn verdict(&self) -> ReleaseVerdict {
        match self {
            Self::Staged(_) => ReleaseVerdict::Allow,
            Self::Blocked { verdict, .. } => *verdict,
        }
    }

    /// Sorted privileged internal denial reasons (empty when staged).
    #[must_use]
    pub fn deny_reasons(&self) -> &[StagingBlockReason] {
        match self {
            Self::Staged(_) => &[],
            Self::Blocked { deny_reasons, .. } => deny_reasons,
        }
    }

    /// Sorted privileged internal review reasons (empty when staged).
    #[must_use]
    pub fn review_reasons(&self) -> &[StagingBlockReason] {
        match self {
            Self::Staged(_) => &[],
            Self::Blocked { review_reasons, .. } => review_reasons,
        }
    }
}

/// Validates that `digest` is a 64-character lowercase SHA-256 hex digest.
pub(crate) fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns the default `ken.shell-inert/v1` or `ken.shell-offline-reader/v1` version string.
#[must_use]
pub(crate) const fn default_shell_version_for(kind: StagedCarrierKind) -> Option<&'static str> {
    match kind {
        StagedCarrierKind::KenBinaryV2 => None,
        StagedCarrierKind::HtmlInertV1 => Some("ken.shell-inert/v1"),
        StagedCarrierKind::HtmlOfflineReaderV1 => Some(HTML_OFFLINE_READER_SHELL_VERSION),
    }
}
