//! Typed errors for authoritative inventory pinning and coverage reconstruction (`F04`).

use ken_compiler::Layer;
use ken_compiler::evidence::{EvidenceError, WitnessCheckResult};
use thiserror::Error;

use crate::manifest::{CutFileSource, CutManifestError};
use crate::resolve::ResolveError;
use crate::scan::ScanError;

/// Typed errors emitted while pinning an authoritative source inventory,
/// verifying a cut against that inventory, or reconstructing a coverage witness.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoverageError {
    /// Authoritative inventory format tag is unsupported.
    #[error("unsupported authoritative inventory format `{found}` (expected `{expected}`)")]
    UnsupportedInventoryFormat {
        /// Format string found in the inventory.
        found: String,
        /// Expected canonical format tag.
        expected: &'static str,
    },

    /// Authoritative inventory provider kind is unsupported.
    #[error("unsupported inventory provider kind `{found}` (expected `{expected}`)")]
    UnsupportedInventoryProvider {
        /// Provider kind found in the inventory.
        found: String,
        /// Expected provider kind.
        expected: &'static str,
    },

    /// Authoritative inventory authority identifier was empty or invalid.
    #[error("authoritative inventory authority_id must be non-empty and free of NUL")]
    InvalidAuthorityId,

    /// Authoritative inventory entries were not strictly sorted by `logical_name`.
    #[error("authoritative inventory entries must be strictly sorted by logical_name")]
    UnsortedInventoryEntries,

    /// Stored inventory digest did not match the recomputed canonical digest.
    #[error("authoritative inventory digest mismatch: expected `{expected}`, got `{actual}`")]
    InventoryDigestMismatch {
        /// Stored digest in the inventory.
        expected: String,
        /// Recomputed canonical digest.
        actual: String,
    },

    /// Cut manifest namespace did not match the authoritative inventory namespace.
    #[error("namespace mismatch: authoritative inventory `{expected}`, cut manifest `{actual}`")]
    NamespaceMismatch {
        /// Namespace pinned by the authoritative inventory.
        expected: String,
        /// Namespace declared by the cut manifest.
        actual: String,
    },

    /// A required prefix from the authoritative inventory was omitted from the cut manifest.
    #[error("cut manifest omits required inventory entry `{logical_name}`")]
    OmittedInventoryEntry {
        /// Required logical name missing from the cut manifest.
        logical_name: String,
    },

    /// The cut manifest contained an extra file not authorized by the inventory.
    #[error("cut manifest contains unexpected unscoped entry `{logical_name}`")]
    UnexpectedCutEntry {
        /// Logical name present in the cut manifest but absent from the inventory.
        logical_name: String,
    },

    /// Cut manifest source kind disagreed with the authoritative inventory.
    #[error(
        "inventory source mismatch for `{logical_name}`: expected {expected:?}, got {actual:?}"
    )]
    InventorySourceMismatch {
        /// Entry logical name.
        logical_name: String,
        /// Expected source kind from the authoritative inventory.
        expected: CutFileSource,
        /// Source kind found in the cut manifest.
        actual: CutFileSource,
    },

    /// Cut manifest committed only a shorter partial prefix than required by the inventory.
    #[error(
        "partial prefix for `{logical_name}`: inventory requires {expected_bytes} bytes, cut manifest committed only {actual_bytes}"
    )]
    PartialPrefix {
        /// Entry logical name.
        logical_name: String,
        /// Committed byte length required by the authoritative inventory.
        expected_bytes: u64,
        /// Shorter committed byte length in the cut manifest.
        actual_bytes: u64,
    },

    /// Cut manifest committed more bytes than pinned by the authoritative inventory.
    #[error(
        "prefix boundary mismatch for `{logical_name}`: inventory pins {expected_bytes} bytes, cut manifest committed {actual_bytes}"
    )]
    PrefixBoundaryMismatch {
        /// Entry logical name.
        logical_name: String,
        /// Committed byte length pinned by the authoritative inventory.
        expected_bytes: u64,
        /// Different committed byte length in the cut manifest.
        actual_bytes: u64,
    },

    /// Cut manifest line count disagreed with the authoritative inventory.
    #[error(
        "prefix line count mismatch for `{logical_name}`: expected {expected_lines}, got {actual_lines}"
    )]
    PrefixLineCountMismatch {
        /// Entry logical name.
        logical_name: String,
        /// Expected line count pinned by the inventory.
        expected_lines: u64,
        /// Line count found in the cut manifest.
        actual_lines: u64,
    },

    /// Cut manifest SHA-256 digest disagreed with the authoritative inventory.
    #[error(
        "prefix sha256 mismatch for `{logical_name}`: expected `{expected_sha256}`, got `{actual_sha256}`"
    )]
    PrefixDigestMismatch {
        /// Entry logical name.
        logical_name: String,
        /// Expected SHA-256 pinned by the inventory.
        expected_sha256: String,
        /// SHA-256 found in the cut manifest.
        actual_sha256: String,
    },

    /// Requested analytical layer is not supported by resolved Silver segment reconstruction.
    #[error("resolved coverage reconstruction requires silver layer, found {layer:?}")]
    UnsupportedLayer {
        /// Unsupported layer requested.
        layer: Layer,
    },

    /// Segment specification, field binding, or domain predicate was invalid.
    #[error("invalid segment specification: {reason}")]
    InvalidSegmentSpec {
        /// Failure explanation.
        reason: String,
    },

    /// A resolved Silver row payload was not a JSON object or carried an invalid discriminator.
    #[error("invalid resolved row payload for fact `{fact_id}`: {reason}")]
    InvalidRowPayload {
        /// Fact identifier of the malformed Silver row.
        fact_id: String,
        /// Failure explanation.
        reason: String,
    },

    /// A required field was missing from a resolved Silver row payload.
    #[error("resolved row `{fact_id}` missing required field `{field_id}`")]
    MissingField {
        /// Fact identifier of the row.
        fact_id: String,
        /// Missing field identifier.
        field_id: String,
    },

    /// A grain field in a resolved Silver row was `NULL`.
    #[error("resolved row `{fact_id}` has NULL value for grain field `{field_id}`")]
    NullGrainField {
        /// Fact identifier of the row.
        fact_id: String,
        /// Grain field identifier.
        field_id: String,
    },

    /// A field value in a resolved Silver row did not match its declared semantic type.
    #[error("resolved row `{fact_id}` field `{field_id}` type mismatch: {reason}")]
    FieldTypeMismatch {
        /// Fact identifier of the row.
        fact_id: String,
        /// Field identifier.
        field_id: String,
        /// Failure explanation.
        reason: String,
    },

    /// Witness uses delegated attestation, which is outside local reconstruction scope (`#87`).
    #[error("expected reconstructed witness authority; delegated attestation is out of scope")]
    UnsupportedAuthorityKind,

    /// Witness did not record a verified check result.
    #[error("expected verified coverage witness check result, found {result:?}")]
    UnverifiedWitness {
        /// Observed non-verified check result.
        result: WitnessCheckResult,
    },

    /// Candidate witness did not match the freshly reconstructed authoritative segment or bindings.
    #[error(
        "stale or mismatched coverage witness ({reason}): candidate `{candidate_digest}`, reconstructed `{reconstructed_digest}`"
    )]
    StaleWitness {
        /// Human-readable mismatch reason.
        reason: String,
        /// Canonical digest of the candidate witness.
        candidate_digest: String,
        /// Canonical digest of the freshly reconstructed witness.
        reconstructed_digest: String,
    },

    /// Reconstructed segments passed to manifest assembly were empty or disagreed on subject.
    #[error("cannot assemble coverage manifest: {reason}")]
    ManifestAssembly {
        /// Failure explanation.
        reason: String,
    },

    /// Cut manifest capture or verification error.
    #[error(transparent)]
    Manifest(#[from] CutManifestError),

    /// Deterministic JSONL scanning error.
    #[error(transparent)]
    Scan(#[from] ScanError),

    /// Bronze-to-Silver resolution replay error.
    #[error(transparent)]
    Resolve(#[from] ResolveError),

    /// RFC 10 evidence record validation or digest error.
    #[error(transparent)]
    Evidence(#[from] EvidenceError),

    /// Canonical JSON decoding or JCS framing error.
    #[error(transparent)]
    Canonical(#[from] ken_canon::CanonError),

    /// JSON serialization error.
    #[error("coverage serialization failed: {0}")]
    Serialize(String),
}
