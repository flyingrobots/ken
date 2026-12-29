//! Portable investigation bundle export and verified offline import (`G6a`: `W02`, `E24`).
//!
//! Exports self-contained investigation bundles with canonical SHA-256 manifest
//! commitments, verifies every embedded dependency before extraction, bounds
//! entry counts and byte sizes, and rejects tampered content (`E24`), missing
//! dependencies, duplicate entries, and unsafe archive paths (absolute paths,
//! `..` traversal, backslashes, and NUL bytes).

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod bundle;

pub use bundle::{
    BUNDLE_FORMAT_VERSION, BUNDLE_MANIFEST_DOMAIN, BundleEntrySpec, BundleError, BundleLimits,
    BundleManifest, PortableBundle, export_bundle, import_bundle_to_dir, load_and_verify_from_dir,
    verify_bundle,
};
