//! Portable investigation bundle export and verified offline import (`G6a`: `W02`, `E24`).
//!
//! Exports self-contained investigation bundles with canonical SHA-256 manifest
//! commitments, verifies every embedded dependency before extraction, bounds
//! entry counts and byte sizes, and rejects tampered content (`E24`), missing
//! dependencies, duplicate entries, and unsafe archive paths (absolute paths,
//! `..` traversal, backslashes, and NUL bytes).
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_bundle::{BundleLimits, export_bundle, verify_bundle};
//!
//! let limits = BundleLimits::default();
//! let files = BTreeMap::from([("cut/events.jsonl".to_owned(), b"{\"id\":1}\n".to_vec())]);
//! let bundle = export_bundle(
//!     "cut-1",
//!     "cat-1",
//!     "ir-1",
//!     "bunny.exact/v1",
//!     "ken.exec/v1",
//!     "res-1",
//!     "lin-1",
//!     files,
//!     &[],
//!     limits,
//! )?;
//! verify_bundle(&bundle, limits)?;
//! assert!(bundle.manifest.offline_complete);
//! # Ok::<(), ken_bundle::BundleError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod bundle;
pub mod carrier;
pub mod child;
pub mod html;
pub mod publisher;
pub mod v2;

pub use bundle::{
    BUNDLE_FORMAT_VERSION, BUNDLE_MANIFEST_DOMAIN, BundleEntrySpec, BundleError, BundleLimits,
    BundleManifest, BundleVersion, PortableBundle, VersionedBundle, VersionedManifest,
    export_bundle, import_bundle_to_dir, inspect_manifest_version, load_and_verify_from_dir,
    load_and_verify_versioned_from_dir, parse_versioned_manifest, verify_bundle,
    verify_versioned_bundle,
};
pub use carrier::{
    CARRIER_HEADER_LEN, CARRIER_MAGIC, CARRIER_WIRE_VERSION_V2, decode_carrier_v2,
    decode_carrier_v2_reader, encode_carrier_v2, inspect_carrier_version,
    read_carrier_v2_from_path, write_carrier_v2_to_path,
};
pub use child::{
    ChildAssemblyError, ChildAssemblyLimits, ChildAssemblyPolicy, ChildDependencyDisposition,
    ChildDependencyEntry, ChildDependencyInventory, ChildIncompleteReason,
    ChildOfflineCompletenessClaim, ChildPresentationSpec, ChildReleaseStatus, ChildScenarioSpec,
    DEFAULT_MAX_COMBINED_GENERATION_BYTES, ExcludedParentEntry, ExternalDependencyOverride,
    HYPOTHETICAL_TITLE_PREFIX, ParentExclusionReason, ParentInclusionMode, RelocatedChildReceipt,
    StagedChildInvestigation, assemble_staged_child_investigation, build_hypothetical_html_shell,
    build_hypothetical_offline_reader_shell, reconstruct_parent_bundle_from_child,
};
pub use html::{
    DecodedHtmlBundleV2, ExtractedHtmlCarrier, HTML_CARRIER_PROFILE_V1, HTML_DISTRIBUTION_DOMAIN,
    HTML_OFFLINE_READER_SHELL_VERSION, HTML_PAYLOAD_ELEMENT_ID, HTML_PAYLOAD_ENCODING_ATTR,
    HTML_PAYLOAD_ENCODING_BASE64, HTML_PAYLOAD_MIME_TYPE, HTML_PAYLOAD_PROFILE_ATTR,
    HTML_SHELL_DOMAIN, HTML_WASM_ELEMENT_ID, HTML_WASM_MIME_TYPE, HTML_WASM_SHA256_ATTR,
    HTML_WORKER_SOURCE_ELEMENT_ID, HTML_WORKER_SOURCE_MIME_TYPE, HtmlCarrierDocument,
    HtmlCarrierError, HtmlCarrierLimits, HtmlCarrierProfile, HtmlShellSpec, OfflineReaderDocument,
    OfflineReaderLimits, OfflineReaderShellSpec, compute_html_distribution_digest,
    compute_html_shell_digest, decode_html_carrier_v2, decode_html_carrier_v2_reader,
    extract_carrier_bytes_from_html, read_html_carrier_v2_from_path, render_html_carrier_v2,
    render_offline_html_reader_v2, write_html_carrier_v2_to_path,
    write_offline_html_reader_v2_to_path,
};
pub use v2::{
    BUNDLE_V2_FORMAT_VERSION, BUNDLE_V2_MANIFEST_DOMAIN, BundleEntryInputV2, BundleEntryV2,
    BundleKindV2, BundleLimitsV2, BundleManifestV2, BundleRoleV2, BundleV2Error,
    CarrierCapabilitiesV2, EntryAvailabilityV2, EntryResolutionV2, ExternalDependencyV2,
    ParentRefV2, PortableBundleV2, RoleMapV2, encode_manifest_v2_jcs, export_bundle_v2,
    import_bundle_v2_to_dir, load_and_verify_v2_from_dir, parse_manifest_v2_bytes,
    verify_bundle_v2,
};
