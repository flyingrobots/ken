//! Committed Parley-vous cut manifest capture, verification, deterministic scanning,
//! conflict detection, relocation-invariant cut hashing, cut-bound resolution replay,
//! typed source-assertion overlays, and counterfactual scenario resolution
//! (`G2B-1`–`G2B-3`: `L01`–`L06`, `E01`–`E07`; `RFC 13`: `PR01`–`PR02`).
//!
//! Uses the published `parley-vous-core` crate from crates.io (no sibling path/git
//! dependencies) for path normalisation, location discovery, line splitting, line
//! scanning, SHA-256 digesting, and filesystem/environment port access.
//!
//! # Examples
//!
//! ```
//! use ken_history::{CaptureInput, CutFileSource, capture_manifest, verify_manifest};
//! use parley_vous_core::memory::MemoryFilesystem;
//! use parley_vous_core::port::{Access, Filesystem, UnixNanos};
//!
//! let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
//! fs.create_dir_all("/cut", Access::Default)?;
//! fs.create_new("/cut/events.jsonl", b"{\"run\":\"r1\",\"seq\":0}\n", Access::Default)?;
//!
//! let manifest = capture_manifest(
//!     &fs,
//!     "gh-profile",
//!     &[CaptureInput {
//!         logical_name: "events.jsonl".to_owned(),
//!         path: "/cut/events.jsonl".to_owned(),
//!         source: CutFileSource::History,
//!     }],
//! )?;
//! let verified = verify_manifest(&fs, "/cut", &manifest)?;
//! assert_eq!(verified.entries.len(), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod coverage;
pub mod manifest;
pub mod overlay;
pub mod resolve;
pub mod scan;
pub mod scenario;

pub use coverage::{
    AUTHORITATIVE_INVENTORY_DOMAIN, AuthoritativeInventory, CoverageError,
    DEFAULT_VERIFIER_PROFILE_ID, INVENTORY_SCOPE_DOMAIN, InventoryEntry, PARLEY_ADAPTER_ISSUER_ID,
    PARLEY_RESOLVER_VERSION, RECONSTRUCTED_SEGMENT_DOMAIN, ReconstructedCoverage,
    ReconstructedSilverRow, ReconstructionAuthority, ReconstructionRequest, SegmentSpec,
    SubjectBinding, build_reconstructed_coverage_manifest, compute_inventory_scope_digest,
    parse_authoritative_inventory_json, pin_authoritative_inventory,
    pin_authoritative_inventory_from_manifest, reconstruct_segment_coverage,
    serialize_authoritative_inventory_jcs, validate_authoritative_inventory,
    verify_cut_against_inventory, verify_reconstructed_witness,
};

pub use manifest::{
    CUT_MANIFEST_DOMAIN, CUT_MANIFEST_FORMAT, CaptureInput, CutFileEntry, CutFileSource,
    CutManifest, CutManifestError, PARLEY_PROVIDER_KIND, VerifiedCut, VerifiedCutEntry,
    capture_manifest, capture_manifest_from_located, parse_manifest_json, serialize_manifest_jcs,
    validate_manifest_integrity, verify_manifest,
};
pub use overlay::{
    ASSERTION_OVERLAY_DOMAIN, ASSERTION_OVERLAY_VERSION, AssertionOverlay, AssertionOverlayTarget,
    FILTER_RESULT_ROWS_LABEL, OverlayBinding, OverlayError, OverlayOperationKind,
    RETRACT_SOURCE_ASSERTION_LABEL, compute_assertion_overlay_digest, parse_assertion_overlay_json,
    parse_canonical_seq, serialize_assertion_overlay_jcs,
};
pub use resolve::{
    Assertion, AssertionId, AssertionKind, BranchFactTrace, ResolutionDisposition,
    ResolutionEvidence, ResolveError, ResolvedCut, SilverRow, parse_assertion, resolve_assertions,
    resolve_verified_cut,
};
pub use scan::{
    CUT_IDENTITY_DOMAIN, ScanError, ScannedCut, ScannedRecord, compute_cut_identity,
    scan_jsonl_slice, scan_verified_cut, scan_verified_cut_with_limit,
    verify_and_scan_cut_with_limit, verify_and_scan_cut_with_limit_cancellable,
};
pub use scenario::{
    BranchResolutionTrace, DEFAULT_MAX_SCENARIO_ASSERTIONS, DEFAULT_MAX_SCENARIO_FACTS,
    DEFAULT_MAX_SCENARIO_TARGETS, RESOLVED_SCENARIO_PROVENANCE_DOMAIN, ResolvedScenario,
    ScenarioCancelled, ScenarioRefusalReason, ScenarioResolutionBudget, ScenarioResolutionOutcome,
    ScenarioResolutionRequest, build_source_history_inventory_from_assertions,
    build_source_history_inventory_from_cut, resolve_parley_scenario,
    resolve_parley_scenario_cancellable,
};
