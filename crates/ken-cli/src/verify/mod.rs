//! Recipient-controlled native investigation carrier verifier (`RFC 13` §4, `PR05`, `T09`).
//!
//! This module owns:
//! - Bounded, symlink-safe (`O_NOFOLLOW | O_NONBLOCK`) carrier loading for both `.ken`
//!   v2 binary carriers and `.html` (`ken.html-carrier/v1`) documents without executing
//!   scripts or WASM.
//! - Structural isolation between evaluator input roles and withheld expected-output
//!   commitments via [`IsolatedEvaluatorInputStore`] and [`InstrumentedInputReader`].
//! - Current-authority coverage admission under the recipient's own trust policy,
//!   isolated native baseline and counterfactual branch replay, and independent
//!   post-evaluation comparison of results, lineage, receipts, and explanations.
//! - Separate historical coverage verification under an authorized pinned historical
//!   trust snapshot, withholding any historical claim when trust material is missing
//!   or unauthorized.

pub mod comparator;
pub mod evaluator;
pub mod io;
pub mod isolated_store;
pub(crate) mod predicate;
pub mod wire;

use std::collections::BTreeSet;
use std::path::Path;

use ken_bundle::{
    BundleKindV2, BundleLimitsV2, BundleRoleV2, BundleV2Error, HtmlCarrierError, HtmlCarrierLimits,
    PortableBundleV2, verify_bundle_v2,
};
use ken_compiler::DiagnosticDisclosurePolicy;
use ken_compiler::evidence::ObservationKind;
use ken_compiler::trust::{TrustSnapshot, UtcTimestamp};
use ken_history::ScenarioResolutionBudget;
use ken_numeric::ExactBudget;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use isolated_store::{
    EvaluatorAccessTrace, EvaluatorReadEvent, InstrumentedInputReader, IsolatedEvaluatorInputStore,
};
pub use wire::{
    COVERAGE_CLAIM_PROOFS_FORMAT, CoverageClaimProofEntry, CoverageClaimProofsEntry,
    EXPECTED_RESULT_VERSION, ExecutionProfileEntry, ExpectedResultEntry, ExpectedRowEntry,
    NumericProfileEntry, PINNED_PARLEY_CUT_FORMAT, PinnedParleyCutEntry, ResolutionProfileEntry,
    WireWitnessProof, decode_expected_result_json, decode_expected_result_json_for_profile,
    encode_rows_to_expected_result, parse_verify_policy_json,
};

/// Wire version tag for canonical native verification reports (`PR05`, `T09`).
pub const VERIFICATION_REPORT_VERSION: &str = "ken.verification-report/v1";

/// Wire version tag for recipient verification policy configuration files.
pub const VERIFY_POLICY_VERSION: &str = "ken.verify-policy/v1";

/// Default canonical 64-hex admission policy digest when not overridden by recipient policy.
pub const DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST: &str =
    "6666666666666666666666666666666666666666666666666666666666666666";

/// Default maximum cumulative rows retained across all verified segments in
/// [`ken_compiler::containment::CutBoundSegmentStore`] during native verification.
pub const DEFAULT_MAX_VERIFY_SEGMENT_ROWS: usize = 100_000;

/// Generic diagnostic message substituted for raw internal failure details under
/// [`DiagnosticDisclosurePolicy::RedactedGeneric`].
pub const REDACTED_FAILURE_DETAIL: &str =
    "verification failed (internal details redacted under diagnostic disclosure policy)";

/// Redacts internal failure details in-place when `disclosure_policy` is
/// [`DiagnosticDisclosurePolicy::RedactedGeneric`], preserving only the safe
/// machine-readable `section` and `code`.
pub(crate) fn redact_failures_for_policy(
    disclosure_policy: DiagnosticDisclosurePolicy,
    failures: &mut [VerificationFailure],
) {
    if disclosure_policy == DiagnosticDisclosurePolicy::RedactedGeneric {
        for failure in failures {
            REDACTED_FAILURE_DETAIL.clone_into(&mut failure.detail);
        }
    }
}

/// Computes the component-wise minimum of two `usize` values.
#[must_use]
const fn min_usize(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// Computes the component-wise minimum of `a` and `b` across every [`BundleLimitsV2`] field.
#[must_use]
pub const fn intersect_bundle_limits(a: BundleLimitsV2, b: BundleLimitsV2) -> BundleLimitsV2 {
    BundleLimitsV2 {
        max_carrier_bytes: min_usize(a.max_carrier_bytes, b.max_carrier_bytes),
        max_manifest_bytes: min_usize(a.max_manifest_bytes, b.max_manifest_bytes),
        max_entries: min_usize(a.max_entries, b.max_entries),
        max_path_bytes: min_usize(a.max_path_bytes, b.max_path_bytes),
        max_entry_bytes: min_usize(a.max_entry_bytes, b.max_entry_bytes),
        max_total_bytes: min_usize(a.max_total_bytes, b.max_total_bytes),
        max_parent_depth: min_usize(a.max_parent_depth, b.max_parent_depth),
    }
}

/// Builds effective [`HtmlCarrierLimits`] enforcing the component-wise minimum of
/// `limits.bundle` and `limits.html.bundle` across every bundle limit field (as well as
/// bounding `max_decoded_bytes` by the effective `max_carrier_bytes`).
#[must_use]
pub const fn effective_html_limits(limits: VerifyLimits) -> HtmlCarrierLimits {
    let effective_bundle = intersect_bundle_limits(limits.bundle, limits.html.bundle);
    HtmlCarrierLimits {
        bundle: effective_bundle,
        max_decoded_bytes: min_usize(
            limits.html.max_decoded_bytes,
            effective_bundle.max_carrier_bytes,
        ),
        ..limits.html
    }
}

/// Carrier format selector passed to [`verify_carrier_bytes`] or [`verify_carrier_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CarrierFormat {
    /// Detect `.ken` binary magic (`KENBUND\0`), otherwise extract `.html` (`ken.html-carrier/v1`).
    Auto,
    /// Require a raw `.ken` binary v2 carrier.
    Ken,
    /// Require a bounded inert `.html` (`ken.html-carrier/v1`) carrier document.
    Html,
}

/// Concrete carrier container kind verified at the transport boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CarrierKind {
    /// Binary `.ken` v2 carrier.
    Ken,
    /// Inert `.html` (`ken.html-carrier/v1`) carrier.
    Html,
}

/// Transport-specific carrier envelope metadata kept strictly separate from
/// carrier-invariant investigation [`VerificationFacts`] (`ADR 0004`, `PR05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierEnvelope {
    /// Concrete container format that carried the investigation bundle.
    pub carrier_kind: CarrierKind,
    /// HTML presentation shell digest (`Some` for `.html`, `None` for `.ken`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_digest: Option<String>,
    /// Full HTML distribution byte digest (`Some` for `.html`, `None` for `.ken`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution_digest: Option<String>,
}

/// Verification status for byte integrity, current coverage, or replay comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionStatus {
    /// Section checks completed and succeeded.
    Verified,
    /// One or more checks in this section failed closed.
    Failed,
    /// Section did not run because an earlier mandatory gate refused.
    Skipped,
}

/// Verification status for the separate historical coverage recheck (`RFC 13` §4, `PR05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalTrustStatus {
    /// Historical coverage was independently re-admitted under an authorized pinned
    /// historical trust snapshot and matched the claimed historical coverage decision.
    Verified,
    /// Historical trust snapshot material was absent; historical verification claim withheld.
    WithheldMissingTrustMaterial,
    /// A historical trust snapshot was present but not authorized by recipient policy;
    /// historical verification claim withheld.
    WithheldUnauthorizedTrustSnapshot,
    /// Historical trust snapshot was authorized, but no historical coverage decision
    /// claim was present to verify; historical verification claim withheld.
    WithheldMissingHistoricalDecision,
    /// Historical coverage recheck ran under an authorized trust snapshot and failed
    /// admission or disagreed with the claimed historical decision.
    Failed,
    /// Historical trust check did not run because earlier transport or input decoding failed.
    Skipped,
}

/// Overall verification verdict summarizing all four separated fact sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallVerificationStatus {
    /// Byte integrity, current coverage, isolated replay comparison, and historical trust
    /// all passed.
    Verified,
    /// Byte integrity, current coverage, and isolated replay comparison passed under
    /// current recipient authority, while historical trust verification was withheld
    /// (no historical claim made).
    VerifiedWithoutHistoricalTrust,
    /// One or more verification checks failed.
    Failed,
}

/// Structured machine-readable failure record emitted by a verification section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationFailure {
    /// Verification section that recorded the failure.
    pub section: String,
    /// Stable machine-readable failure code.
    pub code: String,
    /// Diagnostic detail (redacted when `RedactedGeneric` is configured).
    pub detail: String,
}

/// Section 1: Transport & byte integrity facts (carrier-envelope-independent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ByteIntegrityFacts {
    /// Byte integrity verdict.
    pub status: SectionStatus,
    /// Canonical `ken.investigation-bundle/v2` `artifactDigest`.
    pub artifact_digest: String,
    /// SHA-256 hex digest of the canonical `.ken` v2 carrier bytes (identical across `.ken` and `.html`).
    pub carrier_sha256: String,
    /// Bundle kind (`baseline` or `branch`).
    pub bundle_kind: BundleKindV2,
    /// Whether all required dependencies (and parent replay material for branches) are embedded locally.
    pub offline_complete: bool,
    /// Whether parent replay material is locally satisfied (branches only).
    pub parent_replay_available: bool,
    /// Parent `artifactDigest` (present iff `bundle_kind == Branch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_digest: Option<String>,
    /// Number of declared manifest entries.
    pub entry_count: usize,
    /// Number of explicitly external dependencies (never fetched).
    pub external_dependency_count: usize,
}

/// Section 2: Current recipient-authority coverage admission facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageFacts {
    /// Current coverage admission verdict.
    pub status: SectionStatus,
    /// Digest of the recipient's active current `ken.trust-snapshot/v1`.
    pub current_trust_snapshot_digest: String,
    /// Recomputed `ken.coverage-decision/v1` digest under current recipient authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_decision_digest: Option<String>,
    /// Recomputed baseline query `ken.coverage-decision/v1` digest (branches only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_decision_digest: Option<String>,
    /// Recomputed `ken.evidence-footprint/v1` digest for the verified operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footprint_digest: Option<String>,
    /// Digest of the verified `ken.coverage-manifest/v1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    /// Admitted operation kind label (`query` or `source_rehearsal`).
    pub operation_kind: String,
    /// `true` when recipient-controlled local reconstruction was used under current authority.
    pub used_local_reconstruction: bool,
    /// Structured failures if current coverage admission refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<VerificationFailure>,
}

/// Section 3: Isolated replay and independent commitment comparison facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayFacts {
    /// Replay and comparison verdict.
    pub status: SectionStatus,
    /// Canonical `ken.derivation-result/v1` digest of independently replayed rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_result_digest: Option<String>,
    /// Canonical result digest claimed by the bundle's `expectedResult` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_result_digest: Option<String>,
    /// Canonical `ken.branch-lineage/v1` digest of independently replayed rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_lineage_digest: Option<String>,
    /// Canonical lineage digest claimed by the bundle's `expectedLineage` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_lineage_digest: Option<String>,
    /// Number of independently replayed output rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_row_count: Option<usize>,
    /// Independently replayed baseline `ken.derivation-receipt/v1` derivation digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_derivation_digest: Option<String>,
    /// Independently computed `ken.scenario/v1` digest (branches only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_scenario_digest: Option<String>,
    /// Independently computed `ken.branch-trace/v1` digest (branches only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_trace_digest: Option<String>,
    /// Independently verified `ken.branch-receipt/v1` digest (branches only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_receipt_digest: Option<String>,
    /// Independently recomputed `ken.branch-delta/v1` explanation digest (when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation_digest: Option<String>,
    /// Verified branch delta status label (branches only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_delta_status: Option<String>,
    /// Whether the branch receipt's `coverageDecisionDigest` was matched against a verified decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_receipt_decision_verified: Option<bool>,
    /// Structured failures recorded during isolated replay or commitment comparison.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<VerificationFailure>,
}

/// Section 4: Separate historical coverage verification facts (`RFC 13` §4, `PR05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoricalTrustFacts {
    /// Separate historical trust verification verdict.
    pub status: HistoricalTrustStatus,
    /// Explicit boolean invariant: `true` iff `status == HistoricalTrustStatus::Verified`.
    pub historical_verified: bool,
    /// Digest of the historical `ken.trust-snapshot/v1` (present iff supplied in bundle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_trust_snapshot_digest: Option<String>,
    /// Digest of the claimed historical `ken.coverage-decision/v1` (when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_decision_digest: Option<String>,
    /// Independently recomputed historical `ken.coverage-decision/v1` digest (when rechecked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recomputed_decision_digest: Option<String>,
    /// Concise factual summary of what historical check ran or why it was withheld.
    pub reason: String,
    /// Structured failures if historical verification ran and failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<VerificationFailure>,
}

/// Carrier-invariant verification facts separated into the four PR05 dimensions.
///
/// `.ken` and `.html` carriers carrying the same v2 investigation bundle MUST
/// produce identical [`VerificationFacts`] regardless of HTML shell changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationFacts {
    /// Section 1: Transport & byte integrity facts.
    pub byte_integrity: ByteIntegrityFacts,
    /// Section 2: Current recipient-authority coverage facts.
    pub coverage: CoverageFacts,
    /// Section 3: Isolated replay and commitment comparison facts.
    pub replay: ReplayFacts,
    /// Section 4: Separate historical trust verification facts.
    pub historical_trust: HistoricalTrustFacts,
    /// Combined verdict across all four sections.
    pub overall_status: OverallVerificationStatus,
}

/// Complete native verification report produced for either a `.ken` or `.html` carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationReport {
    /// Wire version tag (`ken.verification-report/v1`).
    pub version: String,
    /// Container-specific transport envelope metadata (separate from `facts`).
    pub carrier_envelope: CarrierEnvelope,
    /// Carrier-invariant verification facts across byte integrity, coverage, replay, and historical trust.
    pub facts: VerificationFacts,
    /// Instrumented evaluator input-role access trace proving zero expected-output reads.
    pub evaluator_access_trace: EvaluatorAccessTrace,
}

impl VerificationReport {
    /// Returns `true` when the report passes under the caller's historical-trust requirement.
    #[must_use]
    pub const fn passed(&self, require_historical_trust: bool) -> bool {
        match self.facts.overall_status {
            OverallVerificationStatus::Verified => true,
            OverallVerificationStatus::VerifiedWithoutHistoricalTrust => !require_historical_trust,
            OverallVerificationStatus::Failed => false,
        }
    }
}

/// Pinned offline verification key configured by the recipient (never taken from an untrusted carrier).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinnedKeyMaterial {
    /// Key identifier matching `TrustedKey::key_id`.
    pub key_id: String,
    /// Verification algorithm identifier (e.g. `"ken-hmac-sha256/v1"`).
    pub algorithm: String,
    /// Lowercase 64-hex verification secret material.
    pub secret_hex: String,
}

impl std::fmt::Debug for PinnedKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedKeyMaterial")
            .field("key_id", &self.key_id)
            .field("algorithm", &self.algorithm)
            .field("secret_hex", &"<redacted>")
            .finish()
    }
}

/// Optional recipient-controlled local reconstruction identity authorized under the
/// recipient's current [`TrustSnapshot`] for re-admitting rotated historical bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalReconstructorPolicy {
    /// Trusted issuer ID registered in `current_trust_snapshot` with `AuthorityKind::Reconstructed`.
    pub issuer_id: String,
    /// Allowed verifier profile ID matching `current_trust_snapshot`.
    pub verifier_profile_id: String,
}

/// Recipient policy mode governing whether embedded historical trust snapshots may be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HistoricalTrustMode {
    /// Never authorize embedded historical trust snapshots (always withhold historical claim).
    Deny,
    /// Authorize only historical trust snapshots whose canonical digest is in `authorized_snapshot_digests`.
    AllowPinned,
}

/// Recipient-controlled policy governing separate historical coverage verification (`RFC 13` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalTrustPolicy {
    /// Whether historical trust snapshots are denied or allowlisted by canonical digest.
    pub mode: HistoricalTrustMode,
    /// Lowercase 64-hex digests of authorized historical `ken.trust-snapshot/v1` records.
    pub authorized_snapshot_digests: BTreeSet<String>,
    /// Explicit injected UTC evaluation timestamp used when checking historical coverage.
    pub evaluation_time: UtcTimestamp,
    /// Pinned historical verification keys held by the recipient for historical attestation checks.
    pub pinned_keys: Vec<PinnedKeyMaterial>,
}

/// Recipient-controlled current authority, trust policy, clock, and budgets for native verification.
#[derive(Debug, Clone)]
pub struct RecipientVerifyPolicy {
    /// Recipient audience identifier bound to access grants and witness proofs.
    pub audience: String,
    /// Recipient authorization scope string.
    pub authorization_scope: String,
    /// Allowed catalog relations permitted under current recipient authority.
    pub allowed_relations: BTreeSet<String>,
    /// Allowed observation kinds permitted under current recipient authority.
    pub allowed_observations: BTreeSet<ObservationKind>,
    /// Explicit injected UTC evaluation timestamp for current admission (zero ambient clock).
    pub evaluation_time: UtcTimestamp,
    /// Recipient's own pinned current `ken.trust-snapshot/v1`.
    pub current_trust_snapshot: TrustSnapshot,
    /// Lowercase 64-hex admission policy digest used for current coverage admission.
    pub admission_policy_digest: String,
    /// Recipient's own pinned verification keys for current admission.
    pub pinned_keys: Vec<PinnedKeyMaterial>,
    /// Lowercase 64-hex digests of recipient-trusted authoritative cut inventories
    /// (`AuthoritativeInventory::digest`) permitted for keyless `LocalReconstruction`
    /// proof verification and rotated-trust local reconstruction.
    ///
    /// Defaults to empty (fail-closed) when omitted in `ken.verify-policy/v1`:
    /// untrusted carrier inventories are never registered into `OfflineTrustVerifier`.
    pub authorized_inventory_digests: BTreeSet<String>,
    /// Optional recipient local reconstructor identity authorized in `current_trust_snapshot`.
    pub local_reconstructor: Option<LocalReconstructorPolicy>,
    /// Separate policy governing historical coverage verification.
    pub historical_trust: HistoricalTrustPolicy,
    /// Consumer diagnostic disclosure policy (`RedactedGeneric` or `FullInternal`).
    pub disclosure_policy: DiagnosticDisclosurePolicy,
    /// Bounded exact arithmetic budget enforced during replay and attribution.
    pub exact_budget: ExactBudget,
    /// Bounded scenario resolution budget enforced during branch replay.
    pub scenario_budget: ScenarioResolutionBudget,
}

/// Resource limits enforced before decoding or allocation during native verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyLimits {
    /// Underlying v2 bundle and `.ken` binary carrier limits.
    pub bundle: BundleLimitsV2,
    /// Underlying HTML carrier extraction limits.
    pub html: HtmlCarrierLimits,
    /// Maximum byte size of a recipient policy JSON file loaded from disk.
    pub max_policy_bytes: usize,
    /// Maximum cumulative rows retained across all verified segments in
    /// [`ken_compiler::containment::CutBoundSegmentStore`].
    pub max_rows: usize,
}

impl Default for VerifyLimits {
    fn default() -> Self {
        let html = HtmlCarrierLimits::default();
        Self {
            bundle: html.bundle,
            html,
            max_policy_bytes: 2 * 1024 * 1024,
            max_rows: DEFAULT_MAX_VERIFY_SEGMENT_ROWS,
        }
    }
}

/// Typed fail-closed errors returned when transport loading, policy parsing, or
/// isolated-store invariants reject an input before a verification report can be emitted.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// Filesystem or stream I/O failure.
    #[error("verify i/o error: {0}")]
    Io(String),
    /// Path was a symlink or non-regular file (`O_NOFOLLOW` / `O_NONBLOCK` guard).
    #[error("unsafe verification file path {path}: {reason}")]
    UnsafeFilePath {
        /// Rejected filesystem path.
        path: String,
        /// Specific refusal reason.
        reason: &'static str,
    },
    /// Resource limit exceeded before allocation.
    #[error("verification limit exceeded for {kind}: limit {limit}, actual {actual}")]
    LimitExceeded {
        /// Limit dimension.
        kind: &'static str,
        /// Configured upper bound.
        limit: usize,
        /// Observed value.
        actual: usize,
    },
    /// Binary `.ken` v2 carrier decoding or byte-integrity verification failed.
    #[error("ken carrier verification failed: {0}")]
    Carrier(#[from] BundleV2Error),
    /// HTML (`ken.html-carrier/v1`) extraction or byte-integrity verification failed.
    #[error("html carrier verification failed: {0}")]
    HtmlCarrier(#[from] HtmlCarrierError),
    /// Recipient verification policy failed strict JSON decoding or validation.
    #[error("invalid recipient verification policy: {detail}")]
    InvalidPolicy {
        /// Specific validation error.
        detail: String,
    },
    /// An evaluator attempted to read a withheld expected-output role.
    #[error("forbidden evaluator read of withheld expected-output role {role:?}")]
    ForbiddenEvaluatorRoleRead {
        /// Withheld role that was requested.
        role: BundleRoleV2,
    },
    /// An expected commitment payload was smuggled inside an evaluator input role.
    #[error("circular expected-answer smuggling detected in {role:?} entry {path:?}: {detail}")]
    CircularInputSmuggling {
        /// Input role carrying the smuggled expected commitment.
        role: BundleRoleV2,
        /// Entry path inside the bundle.
        path: String,
        /// Specific detection reason.
        detail: String,
    },
}

/// Verifies either a `.ken` binary carrier or an `.html` (`ken.html-carrier/v1`) document
/// from raw bytes using the recipient-controlled native engine (`RFC 13` §4, `PR05`, `T09`).
///
/// # Errors
///
/// Returns [`VerifyError`] on limit overrun, invalid recipient policy, or carrier
/// transport/byte-integrity failure.
pub fn verify_carrier_bytes(
    bytes: &[u8],
    format: CarrierFormat,
    policy: &RecipientVerifyPolicy,
    limits: VerifyLimits,
) -> Result<VerificationReport, VerifyError> {
    let (bundle, envelope, carrier_sha256) = io::extract_carrier_bytes(bytes, format, limits)?;
    verify_bundle_v2_native(&bundle, envelope, carrier_sha256, policy, limits)
}

/// Reads and verifies either a `.ken` or `.html` carrier file from `path` under
/// `O_NOFOLLOW | O_NONBLOCK` and bounded byte limits (`RFC 13` §4, `PR05`, `T09`).
///
/// # Errors
///
/// Returns [`VerifyError`] on symlink/non-regular file rejection, limit overrun,
/// I/O error, invalid policy, or carrier transport/byte-integrity failure.
pub fn verify_carrier_path(
    path: &Path,
    format: CarrierFormat,
    policy: &RecipientVerifyPolicy,
    limits: VerifyLimits,
) -> Result<VerificationReport, VerifyError> {
    let max_bytes = match format {
        CarrierFormat::Ken => limits.bundle.max_carrier_bytes,
        CarrierFormat::Html | CarrierFormat::Auto => limits
            .html
            .max_document_bytes
            .max(limits.bundle.max_carrier_bytes),
    };
    let bytes = io::read_regular_file_bounded(path, max_bytes, "carrier_file_bytes")?;
    verify_carrier_bytes(&bytes, format, policy, limits)
}

/// Loads and validates a recipient verification policy JSON file from `path` under
/// `O_NOFOLLOW | O_NONBLOCK` and bounded size limits.
///
/// # Errors
///
/// Returns [`VerifyError`] on unsafe path, limit overrun, I/O error, or schema validation failure.
pub fn load_verify_policy_path(
    path: &Path,
    limits: VerifyLimits,
) -> Result<RecipientVerifyPolicy, VerifyError> {
    let bytes = io::read_regular_file_bounded(path, limits.max_policy_bytes, "policy_file_bytes")?;
    parse_verify_policy_json(&bytes, limits)
}

/// Runs the recipient-controlled native verification pipeline on an already byte-verified
/// [`PortableBundleV2`] (`RFC 13` §4, `PR05`, `T09`).
///
/// # Errors
///
/// Returns [`VerifyError`] on invalid recipient policy, circular expected-input smuggling,
/// or forbidden evaluator access.
pub fn verify_bundle_v2_native(
    bundle: &PortableBundleV2,
    envelope: CarrierEnvelope,
    carrier_sha256: String,
    policy: &RecipientVerifyPolicy,
    limits: VerifyLimits,
) -> Result<VerificationReport, VerifyError> {
    let (report, _) =
        verify_bundle_v2_native_with_output(bundle, envelope, carrier_sha256, policy, limits)?;
    Ok(report)
}

/// Internal helper exposing both the canonical [`VerificationReport`] and the
/// verified [`evaluator::IsolatedEvaluationOutput`] plus extracted [`PortableBundleV2`]
/// for the separately launched trusted connected reader (`PR08`, `T13`).
///
/// Performs strictly offline, data-only carrier extraction with zero script or WASM
/// execution and zero live source access.
///
/// # Errors
///
/// Returns [`VerifyError`] on limit overrun, invalid policy, or transport/isolation failure.
pub(crate) fn verify_carrier_bytes_with_output(
    bytes: &[u8],
    format: CarrierFormat,
    policy: &RecipientVerifyPolicy,
    limits: VerifyLimits,
) -> Result<
    (
        VerificationReport,
        evaluator::IsolatedEvaluationOutput,
        PortableBundleV2,
    ),
    VerifyError,
> {
    let (bundle, envelope, carrier_sha256) = io::extract_carrier_bytes(bytes, format, limits)?;
    let (report, eval) =
        verify_bundle_v2_native_with_output(&bundle, envelope, carrier_sha256, policy, limits)?;
    Ok((report, eval, bundle))
}

fn verify_bundle_v2_native_with_output(
    bundle: &PortableBundleV2,
    envelope: CarrierEnvelope,
    carrier_sha256: String,
    policy: &RecipientVerifyPolicy,
    limits: VerifyLimits,
) -> Result<(VerificationReport, evaluator::IsolatedEvaluationOutput), VerifyError> {
    let caps = verify_bundle_v2(bundle, limits.bundle)?;
    let byte_integrity = ByteIntegrityFacts {
        status: SectionStatus::Verified,
        artifact_digest: bundle.artifact_digest().to_owned(),
        carrier_sha256,
        bundle_kind: bundle.manifest.kind,
        offline_complete: caps.offline_complete,
        parent_replay_available: caps.parent_replay_available,
        parent_artifact_digest: bundle
            .manifest
            .parent
            .as_ref()
            .map(|p| p.parent_artifact_digest.clone()),
        entry_count: bundle.manifest.entries.len(),
        external_dependency_count: caps.external_dependencies.len(),
    };

    // Stage B: Construct physically isolated input store (zero expected commitments).
    let isolated_store = IsolatedEvaluatorInputStore::from_verified_bundle(bundle)?;
    let mut reader = isolated_store.reader();

    // Stage C: Current-authority coverage admission + isolated native replay.
    let mut eval = evaluator::evaluate_isolated(
        &mut reader,
        bundle.manifest.kind,
        policy,
        caps.offline_complete,
        limits,
    )?;
    let evaluator_access_trace = reader.into_trace();

    // Stage D & E: Post-evaluation commitment comparison + separate historical trust check.
    let (mut replay, mut historical_trust) =
        comparator::compare_and_verify_historical(bundle, &eval, policy, limits.bundle);

    redact_failures_for_policy(policy.disclosure_policy, &mut eval.coverage_facts.failures);
    redact_failures_for_policy(policy.disclosure_policy, &mut replay.failures);
    redact_failures_for_policy(policy.disclosure_policy, &mut historical_trust.failures);

    let overall_status = compute_overall_status(
        byte_integrity.status,
        eval.coverage_facts.status,
        replay.status,
        historical_trust.status,
    );

    let report = VerificationReport {
        version: VERIFICATION_REPORT_VERSION.to_owned(),
        carrier_envelope: envelope,
        facts: VerificationFacts {
            byte_integrity,
            coverage: eval.coverage_facts.clone(),
            replay,
            historical_trust,
            overall_status,
        },
        evaluator_access_trace,
    };
    Ok((report, eval))
}

const fn compute_overall_status(
    byte_integrity: SectionStatus,
    coverage: SectionStatus,
    replay: SectionStatus,
    historical: HistoricalTrustStatus,
) -> OverallVerificationStatus {
    if !matches!(byte_integrity, SectionStatus::Verified)
        || !matches!(coverage, SectionStatus::Verified)
        || !matches!(replay, SectionStatus::Verified)
        || matches!(historical, HistoricalTrustStatus::Failed)
    {
        return OverallVerificationStatus::Failed;
    }
    match historical {
        HistoricalTrustStatus::Verified => OverallVerificationStatus::Verified,
        HistoricalTrustStatus::WithheldMissingTrustMaterial
        | HistoricalTrustStatus::WithheldUnauthorizedTrustSnapshot
        | HistoricalTrustStatus::WithheldMissingHistoricalDecision
        | HistoricalTrustStatus::Skipped => {
            OverallVerificationStatus::VerifiedWithoutHistoricalTrust
        }
        HistoricalTrustStatus::Failed => OverallVerificationStatus::Failed,
    }
}
