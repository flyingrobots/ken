//! Hexagonal source port for locally authorized Parley-vous live cut inspection
//! (`RFC 13` §5, `PR08`, `T13`).

use std::collections::BTreeMap;

use ken_history::{CutManifest, VerifiedCut};
use thiserror::Error;

use crate::reader::ConnectedReadLimits;

/// Snapshot of verified live Parley-vous source files read through a locally
/// authorized provider adapter (`RFC 13` §5, `PR08`, `T13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParleyLiveSnapshot {
    /// Captured cut manifest over the live source's configured files.
    pub live_manifest: CutManifest,
    /// Verified pinned-prefix check proving the pinned cut is an intact prefix of the live store.
    pub pinned_prefix_check: VerifiedCut,
    /// Exact raw bytes of every live file in `live_manifest`, keyed by `logical_name`.
    pub live_files: BTreeMap<String, Vec<u8>>,
    /// Total bytes appended across pinned files beyond their committed prefixes.
    pub appended_bytes_on_pinned_files: u64,
    /// Number of newly added live files not present in the pinned manifest.
    pub new_file_count: usize,
}

/// Typed provider-boundary errors emitted by [`ParleySourcePort`].
///
/// Internal diagnostic fields are never forwarded verbatim to redacted reader outputs
/// so private local coordinates cannot leak.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParleySourceError {
    /// Configured local source is unreachable or disconnected.
    #[error("local source disconnected")]
    Disconnected {
        /// Internal-only diagnostic detail (never emitted verbatim to redacted outputs).
        internal_detail: String,
    },
    /// Live source contradicted the pinned prefix or integrity rules.
    #[error("live source diverged from pinned cut: {code}")]
    Diverged {
        /// Stable machine-readable divergence code.
        code: &'static str,
        /// Internal-only diagnostic detail.
        internal_detail: String,
    },
    /// Resource limit exceeded before reading or allocating source bytes.
    #[error("source limit exceeded for {kind}: limit {limit}, actual {actual}")]
    LimitExceeded {
        /// Limit dimension.
        kind: &'static str,
        /// Configured upper bound.
        limit: usize,
        /// Observed size.
        actual: usize,
    },
}

/// Hexagonal port for reading and comparing a locally configured Parley-vous source
/// against a pinned investigation's verified [`CutManifest`] (`PR08`, `T13`).
pub trait ParleySourcePort {
    /// Verifies `pinned_manifest` against the configured live Parley-vous source and
    /// captures the current live cut snapshot strictly within `limits`.
    ///
    /// Implementations MUST be strictly read-only and MUST verify the pinned prefix
    /// BEFORE capturing or returning any advanced live cut.
    ///
    /// # Errors
    ///
    /// Returns [`ParleySourceError::Disconnected`], [`ParleySourceError::Diverged`], or
    /// [`ParleySourceError::LimitExceeded`].
    fn inspect_against_pinned(
        &self,
        pinned_manifest: &CutManifest,
        limits: ConnectedReadLimits,
    ) -> Result<ParleyLiveSnapshot, ParleySourceError>;
}
