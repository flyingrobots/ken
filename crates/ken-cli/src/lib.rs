//! Library surface for `ken-cli`, exposing the recipient-controlled native
//! investigation carrier verifier (`RFC 13` §4, `PR05`, `T09`).
//!
//! All verification executes strictly offline with zero live source access,
//! zero publication access, and zero HTML script or WASM execution.

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod verify;
