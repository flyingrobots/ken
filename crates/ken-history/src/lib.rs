//! Committed Parley-vous cut manifest capture and verification (`G2B-1`: `L01`–`L03`).
//!
//! Uses the published `parley-vous-core` crate from crates.io (no sibling path/git
//! dependencies) for path normalisation, location discovery, line splitting, SHA-256
//! digesting, and filesystem/environment port access.

#![forbid(unsafe_code)]

pub mod manifest;

pub use manifest::{
    CUT_MANIFEST_DOMAIN, CUT_MANIFEST_FORMAT, CaptureInput, CutFileEntry, CutFileSource,
    CutManifest, CutManifestError, PARLEY_PROVIDER_KIND, VerifiedCut, VerifiedCutEntry,
    capture_manifest, capture_manifest_from_located, parse_manifest_json, serialize_manifest_jcs,
    verify_manifest,
};
