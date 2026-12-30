//! Library surface for `ken-cli`, exposing the recipient-controlled native
//! investigation carrier verifier (`RFC 13` §4, `PR05`, `T09`), the separately
//! launched trusted connected reader (`RFC 13` §5, `PR08`, `T13`), the offline
//! follow-up question request adapter (`RFC 10`, `EF02`, `EF07`, `Z01`), and the
//! private offline two-investigation local comparator (`RFC 13` §4–§5, `PR05` /
//! `PR08`, `Z02`).
//!
//! `verify`, `ask`, and `compare` execute strictly offline with zero live source
//! access, zero publication access, and zero HTML script or WASM execution. `reader`
//! imports checked carriers strictly as data and optionally compares against a
//! single locally configured and locally authorized Parley-vous source without
//! mutating the pinned investigation.

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod ask;
pub mod compare;
pub mod publish;
pub mod reader;
pub mod verify;
