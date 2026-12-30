//! WebAssembly reference execution target and tracked C-ABI linear-memory boundary
//! for KEN (`T07`, `RFC 13 §5`, `PR06`).
//!
//! All domain logic lives in the 100% `#![forbid(unsafe_code)]` [`ken_wasm_core`]
//! crate and is re-exported here. This crate isolates only the minimal `cdylib`
//! C-ABI linear-memory exports in [`abi`] with explicit allocation ownership and
//! zero undeclared host imports.
//!
//! # Examples
//!
//! ```
//! use ken_wasm::{WASM_REQUEST_VERSION, safe_abi_roundtrip};
//!
//! let req = format!(
//!     r#"{{"version":"{WASM_REQUEST_VERSION}","operation":{{"kind":"listProfiles"}}}}"#
//! );
//! let resp = safe_abi_roundtrip(req.as_bytes(), false).expect("ABI roundtrip");
//! let text = std::str::from_utf8(&resp).expect("UTF-8 JCS");
//! assert!(text.contains("bunny.exact/v1"));
//! assert!(text.contains("ken.binary64.finite/v1"));
//! ```

#![deny(
    unsafe_code,
    unsafe_op_in_unsafe_fn,
    missing_docs,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::exit
)]

pub mod abi;

pub use abi::{
    ABI_ERR_LENGTH_MISMATCH, ABI_ERR_UNKNOWN_BUFFER, ABI_OK, MAX_ABI_BUFFER_BYTES,
    MAX_ABI_LIVE_ALLOCATIONS, MAX_ABI_LIVE_BYTES, WASM_ABI_VERSION, ken_wasm_abi_version,
    ken_wasm_alloc, ken_wasm_dealloc, ken_wasm_execute, ken_wasm_is_cancelled,
    ken_wasm_live_allocations, ken_wasm_live_bytes, ken_wasm_peak_live_bytes,
    ken_wasm_reset_peak_live_bytes, ken_wasm_response_free, ken_wasm_response_len,
    ken_wasm_response_ptr, ken_wasm_set_cancelled, safe_abi_roundtrip,
};
pub use ken_wasm_core::*;
