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
pub mod publisher;

pub use bundle::{
    BUNDLE_FORMAT_VERSION, BUNDLE_MANIFEST_DOMAIN, BundleEntrySpec, BundleError, BundleLimits,
    BundleManifest, PortableBundle, export_bundle, import_bundle_to_dir, load_and_verify_from_dir,
    verify_bundle,
};
