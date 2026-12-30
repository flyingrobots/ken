//! Test-only multi-process crash-recovery harness for `U12` (`RFC 12` §5, `DC07`, `flyingrobots/ken#117`).
//!
//! Contains zero production control flags. Spawns real separate OS child processes
//! against restartable on-disk [`ken_bundle::publisher::PublisherStore`] storage and
//! a private file-backed recording sink that cannot access a real recipient.

pub mod fixture;
pub mod matrix;
pub mod sink;
pub mod worker_proc;
