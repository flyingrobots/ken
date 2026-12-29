//! Coverage witness authority verification, pinned offline trust snapshots, and
//! private checked-witness tokens (`F05`: `EF04`, `RFC 10 §2`).
//!
//! Distinguishes authenticated coverage claims from unverified declarations:
//! - [`TrustSnapshot`] (`ken.trust-snapshot/v1`) pins offline authorities, deny-by-default
//!   issuer scopes, pinned verification key commitments, revocation lists, freshness policy,
//!   and half-open `[validFrom, validUntil)` validity horizons.
//! - [`EvidenceVerifier`] defines the adapter port for cryptographic attestation and
//!   authoritative local reconstruction, with [`OfflineTrustVerifier`] providing a
//!   deterministic zero-network offline implementation.
//! - [`CheckedWitness`] has private fields and no public constructor or `Deserialize` impl;
//!   it can only be produced by [`verify_coverage_witness`] or [`verify_manifest_witness`].
//! - Legacy S05 [`crate::ObligationEvidence`] strings are never promoted to coverage evidence.
//!
//! # Examples
//!
//! ```
//! use ken_compiler::trust::{PinnedCatalogPair, ScopeBinding, UtcTimestamp, ValidityWindow, WindowStatus};
//!
//! let pair = PinnedCatalogPair::new("1".repeat(64), "2".repeat(64))?;
//! assert_eq!(pair.base_catalog_digest().len(), 64);
//!
//! let scope = ScopeBinding::new("audience:internal", "repo=flyingrobots/ken")?;
//! assert_eq!(scope.scope_digest().len(), 64);
//!
//! let window = ValidityWindow::new(
//!     UtcTimestamp::parse("2026-01-01T00:00:00Z")?,
//!     UtcTimestamp::parse("2026-12-31T23:59:59Z")?,
//!     "example",
//! )?;
//! assert_eq!(
//!     window.status_at(UtcTimestamp::parse("2026-06-15T12:00:00Z")?),
//!     WindowStatus::Active
//! );
//! # Ok::<(), ken_compiler::trust::TrustError>(())
//! ```

pub mod checked;
pub mod error;
pub mod snapshot;
pub mod timestamp;
pub mod verifier;

pub use checked::{
    CheckedWitness, ExpectedWitnessBinding, ManifestVerificationRequest, VerificationRequest,
    WitnessGapReason, WitnessRejectionReason, WitnessVerificationOutcome, verify_coverage_witness,
    verify_manifest_witness,
};
pub use error::TrustError;
pub use snapshot::{
    AuthorityScope, EVIDENCE_SCOPE_DOMAIN, FreshnessPolicy, KeyStatus, PinnedCatalogPair,
    ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey,
    canonical_trust_snapshot_json, decode_trust_snapshot_json,
    decode_trust_snapshot_json_with_limits, trust_snapshot_digest_hex, validate_trust_snapshot,
};
pub use timestamp::{UtcTimestamp, ValidityWindow, WindowStatus};
pub use verifier::{
    ATTESTATION_PAYLOAD_DOMAIN, ATTESTATION_TAG_DOMAIN, AdapterVerdict, AttestationContext,
    AttestationProof, AuthoritativeInventoryRecord, EvidenceVerifier, KEN_HMAC_SHA256_ALG,
    LOCAL_RECONSTRUCTION_DOMAIN, OfflineTrustVerifier, ReconstructionContext, ReconstructionProof,
    TRUST_KEY_DOMAIN, WitnessProof,
};
