//! Committed Parley-vous cut manifest capture, verification, deterministic scanning,
//! conflict detection, relocation-invariant cut hashing, and cut-bound resolution replay
//! (`G2B-1`–`G2B-3`: `L01`–`L06`, `E01`–`E07`).
//!
//! Uses the published `parley-vous-core` crate from crates.io (no sibling path/git
//! dependencies) for path normalisation, location discovery, line splitting, line
//! scanning, SHA-256 digesting, and filesystem/environment port access.

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod manifest;
pub mod resolve;
pub mod scan;

pub use manifest::{
    CUT_MANIFEST_DOMAIN, CUT_MANIFEST_FORMAT, CaptureInput, CutFileEntry, CutFileSource,
    CutManifest, CutManifestError, PARLEY_PROVIDER_KIND, VerifiedCut, VerifiedCutEntry,
    capture_manifest, capture_manifest_from_located, parse_manifest_json, serialize_manifest_jcs,
    verify_manifest,
};
pub use resolve::{
    Assertion, AssertionId, AssertionKind, ResolutionDisposition, ResolutionEvidence, ResolveError,
    ResolvedCut, SilverRow, parse_assertion, resolve_assertions, resolve_verified_cut,
};
pub use scan::{
    CUT_IDENTITY_DOMAIN, ScanError, ScannedCut, ScannedRecord, compute_cut_identity,
    scan_jsonl_slice, scan_verified_cut,
};
