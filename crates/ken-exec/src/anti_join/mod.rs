//! Bounded anti-join evaluator and typed absence reasons (`RFC-11` §J06; `ADR-0002`; `V05`).
//!
//! This module owns:
//! - Typed absence justification records ([`AbsenceBasis`], [`WitnessedAbsence`],
//!   [`NullKeyAbsence`], [`AntiJoinRowBasis`], [`AntiJoinOutputRow`], [`AntiJoinOutcome`])
//!   retaining an absence witness or genuine SQL `NULL`-key reason per emitted left grain
//!   without exposing any right-side payloads or right-side lineage references.
//! - The explicit direction-by-multiplicity decision table
//!   ([`ANTI_JOIN_DIRECTION_MULTIPLICITY_TABLE`]) covering forward and reverse anti-joins.
//! - The fail-closed, budgeted anti-join evaluator ([`execute_anti_join`]) consuming only
//!   a private `V03` [`ken_compiler::CheckedJoinExecutionContext`] paired with its verified
//!   [`ken_compiler::JoinMatchWitness`], revalidating all dispatch contracts before scanning,
//!   rejecting forward `MANY_TO_ONE` multiplicity violations, refusing withheld/redacted key
//!   fields and incomplete or tampered right bags, and preserving each qualifying left grain
//!   once across post-join `Filter`, `Project`, `Group`, `Sort`, and `Limit` operators.
//!
//! **Safe intermediate state:** Only the opt-in `data-query-ir/v2` / `ken.exec/v2` profile
//! can invoke anti-join execution, and missing or unverified evidence never produces a
//! negative claim. Full join receipt serialization belongs to `V06` (`#125`), and
//! branch-dependent absence belongs to `V07` (`#126`).

pub mod basis;
pub mod error;
pub mod eval;
mod like;
mod memory;
mod post_ops;

pub use basis::{
    ANTI_JOIN_DIRECTION_MULTIPLICITY_TABLE, ANTI_JOIN_RESULT_DOMAIN, AbsenceBasis, AntiJoinBudget,
    AntiJoinExecutionStats, AntiJoinGrainField, AntiJoinMultiplicityAction,
    AntiJoinMultiplicityBucket, AntiJoinMultiplicityRule, AntiJoinOutcome, AntiJoinOutputRow,
    AntiJoinRowBasis, DEFAULT_MAX_ANTI_JOIN_COMPARISONS, DEFAULT_MAX_ANTI_JOIN_EMITTED_ROWS,
    DEFAULT_MAX_ANTI_JOIN_WORKING_MEMORY_BYTES, NullKeyAbsence, WitnessedAbsence,
    canonical_anti_join_rows_digest_hex,
};
pub use error::AntiJoinError;
pub use eval::{AntiJoinDispatchRequest, execute_anti_join};
