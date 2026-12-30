//! Isolated bounded forward `Inner` and `Left` Silver equijoin operator (`V04`: `RFC-11` §J05, §J08).
//!
//! Executes **only** `data-query-ir/v2` forward `MANY_TO_ONE` `Inner` and `Left` joins
//! authorized by a private [`CheckedJoinExecutionContext`] minted by `ken_compiler::admit_join_checked`.
//!
//! Guarantees:
//! - Revalidates every identity bound in [`CheckedJoinExecutionContext`] via
//!   [`ken_compiler::revalidate_join_dispatch`] and `ExecContext` scope checks **before**
//!   any [`CutProvider::scan`] call (zero scans on refusal, cancellation, or anti-join/reverse mode).
//! - Builds a budgeted right-side index **after** local right filtering, rejecting duplicate
//!   right target keys (`DuplicateRightKey`) before probing or aggregation.
//! - Preserves left multiplicity and hidden left relation grain even across equal projections
//!   and post-join grouping/aggregation.
//! - Tracks explicit [`JoinMatchState`] independently from right-side payload `NULL` values,
//!   carrying paired lineage (`left_evidence_refs` + `right_evidence_refs`) or the explicit
//!   [`JoinUnmatchedReason`] (`NullJoinKey` vs `VerifiedAbsence`) through projection, ordering,
//!   and grouping.
//! - Produces deterministic canonical output ordering tied by `(left_grain, match_state)` so
//!   all input permutations yield identical outputs.
//! - Enforces scan, distinct-key, working-memory, comparison, output-row, and exact numeric
//!   budgets alongside cooperative cancellation across every phase (emitting zero complete
//!   result on any error or cancellation).
//!
//! **Out of scope:** Anti-joins belong to `V05` (`flyingrobots/ken#124`), and
//! `ken.join-receipt/v1` receipt commitments belong to `V06` (`flyingrobots/ken#125`).

mod eval;
mod index;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ken_catalog::CheckedCatalogPair;
use ken_compiler::containment::canonical_segment_rows_digest_hex;
use ken_compiler::join_coverage::{
    CheckedJoinDispatchContracts, CheckedJoinExecutionContext, JoinCoverageBudget,
    JoinCoverageError, JoinDispatchError, JoinKeyTuple, JoinMatchCoverageMode, JoinMatchWitness,
    join_match_witness_digest_hex, revalidate_join_dispatch, validate_join_match_witness,
};
use ken_compiler::{
    ConsumerDiagnostic, DiagnosticDisclosurePolicy, JoinDirection, JoinKind, JoinSide, Layer,
    QueryIrV2, RelationRef,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::exec::{CutProvider, ExecContext, ExecError, Row, Value};
use crate::forward_join::eval::eval_post_join_node;
use crate::forward_join::index::{
    BudgetTracker, LeftScanAccumulator, RightIndexBuilder, estimate_row_bytes,
    execute_forward_probe,
};

/// Default maximum left Silver rows scanned by the forward join executor.
pub const DEFAULT_MAX_FORWARD_LEFT_SCAN_ROWS: usize = 100_000;

/// Default maximum right Silver rows scanned by the forward join executor.
pub const DEFAULT_MAX_FORWARD_RIGHT_SCAN_ROWS: usize = 100_000;

/// Default maximum distinct non-null right join keys retained in the right index.
pub const DEFAULT_MAX_FORWARD_DISTINCT_KEYS: usize = 100_000;

/// Default maximum estimated working memory in bytes retained during forward join execution (64 MiB).
pub const DEFAULT_MAX_FORWARD_WORKING_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum key/predicate comparisons performed during forward join execution.
pub const DEFAULT_MAX_FORWARD_COMPARISONS: u64 = 10_000_000;

/// Default maximum output rows emitted by the join or post-join operators.
pub const DEFAULT_MAX_FORWARD_OUTPUT_ROWS: usize = 100_000;

/// Explicit resource bounds enforced during bounded forward join execution (`RFC-11` §J08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardJoinBudget {
    /// Maximum left Silver rows permitted from the provider scan.
    pub max_left_scan_rows: usize,
    /// Maximum right Silver rows permitted from the provider scan.
    pub max_right_scan_rows: usize,
    /// Maximum distinct non-null right keys permitted in the right index.
    pub max_distinct_keys: usize,
    /// Maximum estimated working memory in bytes across index and row buffers.
    pub max_working_memory_bytes: usize,
    /// Maximum predicate and key comparisons permitted across filtering, indexing, and probing.
    pub max_comparisons: u64,
    /// Maximum output rows permitted at join emission and post-join stages.
    pub max_output_rows: usize,
    /// Exact numeric arithmetic budget enforced on literals and aggregations.
    pub exact_budget: ExactBudget,
}

impl ForwardJoinBudget {
    /// Frozen default resource budget for bounded forward join execution.
    pub const DEFAULT: Self = Self {
        max_left_scan_rows: DEFAULT_MAX_FORWARD_LEFT_SCAN_ROWS,
        max_right_scan_rows: DEFAULT_MAX_FORWARD_RIGHT_SCAN_ROWS,
        max_distinct_keys: DEFAULT_MAX_FORWARD_DISTINCT_KEYS,
        max_working_memory_bytes: DEFAULT_MAX_FORWARD_WORKING_MEMORY_BYTES,
        max_comparisons: DEFAULT_MAX_FORWARD_COMPARISONS,
        max_output_rows: DEFAULT_MAX_FORWARD_OUTPUT_ROWS,
        exact_budget: ExactBudget {
            max_int_bits: 4_096,
            max_rational_bits: 4_096,
            max_ops: 1_000_000,
            max_retained_values: 100_000,
        },
    };
}

impl Default for ForwardJoinBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Complete checked dispatch request for bounded forward `Inner` or `Left` join execution (`V04`).
#[derive(Debug, Clone)]
pub struct ForwardJoinDispatchRequest<'a> {
    /// Unforgeable `V03` admission token proving left completeness and aligned right match coverage.
    pub checked: &'a CheckedJoinExecutionContext,
    /// Verified `ken.join-match-witness/v1` whose canonical digest must match
    /// `checked.match_witness_digest()`, carrying raw left and right content commitments.
    pub match_witness: &'a JoinMatchWitness,
    /// Validated `(wesley-data-catalog/v2, ken.evidence-catalog/v1)` catalog pair whose
    /// digests must match `checked.catalog_pair()`, supplying the checked right-column inventory.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// `data-query-ir/v2` plan to execute (revalidated against `checked.query_ir_digest()`).
    pub ir: &'a QueryIrV2,
    /// Live dispatch contracts, ordered subjects, policies, clock, and cancellation flag.
    pub contracts: &'a CheckedJoinDispatchContracts<'a>,
    /// Execution authorization scopes and cooperative cancellation flag.
    pub exec_ctx: &'a ExecContext,
    /// Enforced scan, key, memory, comparison, output, and numeric resource bounds.
    pub budget: ForwardJoinBudget,
}

/// Byte- and row-bounded streaming scan interface for bounded forward join execution
/// (`RFC-11` §J08).
///
/// Unlike [`CutProvider::scan`], which materializes a complete `Vec<Row>` before the
/// executor inspects its size, [`Self::scan_bounded`] streams rows one at a time through
/// `on_row` so row-count, working-memory, and cancellation checks halt scanning before
/// excessive allocation occurs.
pub trait BoundedCutProvider {
    /// Streams witnessed rows for `relation` at `cut_digest`, passing each row to `on_row`
    /// and halting immediately if `on_row` returns an error.
    ///
    /// `max_rows` and `max_bytes` communicate the remaining row and byte caps so the
    /// provider can enforce early cutoffs alongside the executor's accounting checks.
    ///
    /// # Errors
    ///
    /// Returns [`ForwardJoinError`] on cancellation, unauthorized scope, unavailable
    /// history, budget exhaustion, or any error returned by `on_row`.
    fn scan_bounded(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
        max_rows: usize,
        max_bytes: usize,
        on_row: &mut dyn FnMut(Row) -> Result<(), ForwardJoinError>,
    ) -> Result<(), ForwardJoinError>;
}

/// Canonical non-null scalar component of a relation grain key (`RFC-11` §J05).
///
/// Orders [`GrainScalar::ExactInt`] values by exact mathematical integer value
/// rather than decimal string length, and [`GrainScalar::String`] values by exact
/// UTF-8 byte order.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum GrainScalar {
    /// Exact arbitrary-precision canonical integer string.
    ExactInt(String),
    /// Exact UTF-8 string value.
    String(String),
    /// Boolean scalar value.
    Bool(bool),
    /// Exact reduced rational `(num, den)`.
    ExactRational {
        /// Numerator string.
        num: String,
        /// Positive denominator string.
        den: String,
    },
    /// Normalized finite binary64 representation.
    Binary64Finite(String),
}

impl GrainScalar {
    const fn variant_rank(&self) -> u8 {
        match self {
            Self::ExactInt(_) => 0,
            Self::String(_) => 1,
            Self::Bool(_) => 2,
            Self::ExactRational { .. } => 3,
            Self::Binary64Finite(_) => 4,
        }
    }
}

impl Ord for GrainScalar {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::ExactInt(a), Self::ExactInt(b)) => compare_canonical_int_strs(a, b),
            (Self::String(a), Self::String(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (
                Self::ExactRational { num: an, den: ad },
                Self::ExactRational { num: bn, den: bd },
            ) => {
                compare_canonical_int_strs(an, bn).then_with(|| compare_canonical_int_strs(ad, bd))
            }
            (Self::Binary64Finite(a), Self::Binary64Finite(b)) => {
                match (a.parse::<f64>(), b.parse::<f64>()) {
                    (Ok(fa), Ok(fb)) => fa.total_cmp(&fb),
                    _ => a.as_bytes().cmp(b.as_bytes()),
                }
            }
            (a, b) => a.variant_rank().cmp(&b.variant_rank()),
        }
    }
}

impl PartialOrd for GrainScalar {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_canonical_int_strs(a: &str, b: &str) -> std::cmp::Ordering {
    let a_neg = a.starts_with('-');
    let b_neg = b.starts_with('-');
    match (a_neg, b_neg) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
        (true, true) => b.len().cmp(&a.len()).then_with(|| b.cmp(a)),
    }
}

/// Ordered non-null grain tuple identifying a resolved Silver row (`RFC-11` §J05).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrainKey {
    /// Ordered catalog grain field identifiers.
    pub fields: Vec<String>,
    /// Ordered non-null canonical scalar values corresponding 1:1 with `fields`.
    pub values: Vec<GrainScalar>,
}

/// Explicit cause of non-match on a forward `LEFT` join row (`RFC-11` §J05).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum JoinUnmatchedReason {
    /// At least one left join key component was an explicit SQL `NULL`.
    NullJoinKey {
        /// Ordered left join key field IDs carrying SQL `NULL`.
        null_fields: Vec<String>,
    },
    /// Left row had a complete non-null join key whose zero right matches were
    /// positively established by the verified `ken.join-match-witness/v1`.
    VerifiedAbsence {
        /// Non-null demanded key tuple `k in K`.
        demanded_key: JoinKeyTuple,
        /// Canonical SHA-256 hex digest of the verified `ken.join-match-witness/v1`.
        match_witness_digest: String,
    },
}

/// Explicit match state tracked separately from right-side payload `NULL`s (`RFC-11` §J05).
///
/// A matched right row carrying a `NULL` payload column remains [`JoinMatchState::Matched`],
/// keeping it unambiguously distinct from an unmatched null-extended left row.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum JoinMatchState {
    /// Left row matched exactly one qualifying right row at the aligned cut.
    Matched {
        /// Canonical grain of the matched right row.
        right_grain: GrainKey,
    },
    /// Left row had no matching right row (emitted only by `LEFT` joins).
    Unmatched {
        /// Explicit cause of non-match (`NullJoinKey` or `VerifiedAbsence`).
        reason: JoinUnmatchedReason,
    },
}

/// Per-contributing-row lineage entry carried through projection, ordering, and grouping (`RFC-11` §J05).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinRowLineage {
    /// Preserved hidden left relation grain (retained even when unprojected).
    pub left_grain: GrainKey,
    /// Sorted, deduplicated native `evidence_refs` from the left Silver row.
    pub left_evidence_refs: Vec<String>,
    /// Explicit match state for this contributing left row.
    pub match_state: JoinMatchState,
    /// Sorted, deduplicated native `evidence_refs` from the matched right Silver row
    /// (empty when `match_state` is `Unmatched`).
    pub right_evidence_refs: Vec<String>,
}

/// Canonical output row produced by bounded forward join execution (`V04`).
#[derive(Debug, Clone, PartialEq)]
pub struct ForwardJoinOutputRow {
    /// Projected or grouped column values (or side-qualified `left.<col>` / `right.<col>` for raw joins).
    pub fields: BTreeMap<String, Value>,
    /// Preserved surviving hidden left grains in canonical order (length 1 for ungrouped rows).
    pub preserved_left_grains: Vec<GrainKey>,
    /// Explicit match state for ungrouped rows (`None` for multi-row aggregate groups where each
    /// contributing row's match state is preserved inside `lineage`).
    pub match_state: Option<JoinMatchState>,
    /// Complete ordered contributing-row lineage entries.
    pub lineage: Vec<JoinRowLineage>,
    /// Flat sorted, deduplicated native `evidence_refs` compatible with legacy v1 [`Row`].
    pub evidence_refs: Vec<String>,
}

impl ForwardJoinOutputRow {
    /// Projects this forward join row to a legacy v1-compatible [`Row`] carrying the
    /// same output fields and flat merged `evidence_refs`.
    #[must_use]
    pub fn to_v1_row(&self) -> Row {
        Row::with_evidence(self.fields.clone(), self.evidence_refs.clone())
    }
}

/// Observed resource consumption recorded during a completed forward join execution.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForwardJoinUsage {
    /// Number of left provider scans executed (must be 1).
    pub left_scans: usize,
    /// Number of right provider scans executed (0 for `EmptyLeftNoScan`, 1 otherwise).
    pub right_scans: usize,
    /// Raw left rows returned by the provider scan.
    pub left_rows_scanned: usize,
    /// Raw right rows returned by the provider scan.
    pub right_rows_scanned: usize,
    /// Left rows surviving local left operand filters.
    pub left_rows_after_local_filter: usize,
    /// Right rows surviving local right operand filters.
    pub right_rows_after_local_filter: usize,
    /// Distinct non-null keys stored in the right-side index.
    pub right_index_distinct_keys: usize,
    /// Peak estimated working memory in bytes retained during execution.
    pub working_memory_bytes: usize,
    /// Total predicate and key comparisons performed.
    pub comparisons: u64,
    /// Number of rows emitted by the join operator before post-join stages.
    pub join_output_rows: usize,
    /// Number of rows emitted by the final post-join root operator.
    pub final_output_rows: usize,
}

/// Complete deterministic result returned exclusively when forward join execution finishes
/// without error, refusal, budget exhaustion, or cancellation (`V04`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct ForwardJoinResult {
    /// Canonically ordered output rows with preserved hidden grains, match states, and lineage.
    pub rows: Vec<ForwardJoinOutputRow>,
    /// Observed scan, key, memory, comparison, and row usage.
    pub usage: ForwardJoinUsage,
    /// Declared relationship name executed.
    pub relationship: String,
    /// Executed join kind (`Inner` or `Left`).
    pub kind: JoinKind,
    /// Executed join direction (always `Forward` in `V04`).
    pub direction: JoinDirection,
    /// Canonical `data-query-ir/v2` digest executed.
    pub query_ir_digest: String,
    /// Canonical `ken.join-checked-context/v1` binding digest verified at dispatch.
    pub context_binding_digest: String,
    /// Canonical `ken.coverage-witness/v1` digest for complete left coverage.
    pub left_witness_digest: String,
    /// Canonical `ken.join-match-witness/v1` digest for aligned right match coverage.
    pub match_witness_digest: String,
}

/// Execution pipeline phase tagged in cancellation errors, budget errors, and trace logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardJoinPhase {
    /// Pre-scan revalidation of `CheckedJoinExecutionContext`, scopes, and join mode.
    PreScanRevalidation,
    /// Left Silver relation scan.
    LeftScan,
    /// Local left operand filtering and grain/key extraction.
    LeftLocalFilter,
    /// Right Silver relation scan.
    RightScan,
    /// Local right operand filtering.
    RightLocalFilter,
    /// Budgeted right-side index construction and duplicate-key enforcement.
    RightIndexBuild,
    /// Forward probing of filtered left rows against the right index.
    Probe,
    /// Post-join `Filter`, `Project`, `Group`, `Sort`, and `Limit` evaluation.
    PostJoinEval,
    /// Execution finished cleanly.
    Completed,
}

/// Deterministic cooperative cancellation injection point for [`ForwardJoinTracer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForwardJoinTraceFault {
    /// Normal pass-through execution with zero injected faults.
    #[default]
    None,
    /// Requests cancellation on `ExecContext` immediately before scanning the left relation.
    CancelBeforeLeftScan,
    /// Requests cancellation on `ExecContext` immediately before scanning the right relation.
    CancelBeforeRightScan,
    /// Requests cancellation on `ExecContext` during right index build after `after_inserts` inserts.
    CancelDuringIndexBuild {
        /// Number of right index insertions after which cooperative cancellation triggers.
        after_inserts: usize,
    },
    /// Requests cancellation on `ExecContext` during probing after `after_rows` left rows.
    CancelDuringProbe {
        /// Number of probed left rows after which cooperative cancellation triggers.
        after_rows: usize,
    },
    /// Requests cancellation on `ExecContext` immediately before post-join evaluation.
    CancelBeforePostJoin,
}

/// Single recorded execution trace event captured by [`ForwardJoinTracer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForwardJoinTraceEvent {
    /// 1-based monotonic trace sequence number.
    pub sequence: usize,
    /// Execution phase at which this event was recorded.
    pub phase: ForwardJoinPhase,
    /// Structured phase detail.
    pub detail: String,
    /// Whether cooperative cancellation was observed active at this event.
    pub cancelled: bool,
}

/// Auditable execution tracer and deterministic cancellation fault injector for
/// [`execute_forward_join_traced`] (`RFC-11` §J08).
#[derive(Debug)]
pub struct ForwardJoinTracer {
    fault: ForwardJoinTraceFault,
    sequence: AtomicUsize,
    events: Mutex<Vec<ForwardJoinTraceEvent>>,
}

impl ForwardJoinTracer {
    /// Creates a zero-fault tracer recording every execution phase.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_fault(ForwardJoinTraceFault::None)
    }

    /// Creates a tracer configured with a deterministic [`ForwardJoinTraceFault`].
    #[must_use]
    pub const fn with_fault(fault: ForwardJoinTraceFault) -> Self {
        Self {
            fault,
            sequence: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
        }
    }

    /// Returns a cloned snapshot of all recorded trace events in order.
    #[must_use]
    pub fn events(&self) -> Vec<ForwardJoinTraceEvent> {
        let guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    pub(crate) fn record(
        &self,
        phase: ForwardJoinPhase,
        detail: impl Into<String>,
        cancelled: bool,
    ) {
        let sequence = self
            .sequence
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let event = ForwardJoinTraceEvent {
            sequence,
            phase,
            detail: detail.into(),
            cancelled,
        };
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push(event);
    }

    pub(crate) fn maybe_inject_cancel(
        &self,
        phase: ForwardJoinPhase,
        count: usize,
        exec_ctx: &ExecContext,
    ) {
        let trigger = match (self.fault, phase) {
            (ForwardJoinTraceFault::CancelBeforeLeftScan, ForwardJoinPhase::LeftScan)
            | (ForwardJoinTraceFault::CancelBeforeRightScan, ForwardJoinPhase::RightScan)
            | (ForwardJoinTraceFault::CancelBeforePostJoin, ForwardJoinPhase::PostJoinEval) => true,
            (
                ForwardJoinTraceFault::CancelDuringIndexBuild { after_inserts },
                ForwardJoinPhase::RightIndexBuild,
            ) => count >= after_inserts,
            (ForwardJoinTraceFault::CancelDuringProbe { after_rows }, ForwardJoinPhase::Probe) => {
                count >= after_rows
            }
            _ => false,
        };
        if trigger {
            exec_ctx.cancel();
            self.record(phase, "injected cooperative cancellation", true);
        }
    }
}

impl Default for ForwardJoinTracer {
    fn default() -> Self {
        Self::new()
    }
}

/// Typed errors returned by the bounded forward join executor (`V04`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ForwardJoinError {
    /// Cooperative cancellation interrupted execution; no complete result is emitted.
    #[error("forward join execution cancelled during {phase:?}")]
    Cancelled {
        /// Phase during which cancellation was observed.
        phase: ForwardJoinPhase,
    },
    /// Plan requested a join kind or direction outside `V04` scope (e.g., `Anti` or `Reverse`).
    #[error(
        "unsupported forward join mode ({kind:?}, {direction:?}); V04 executes only forward inner and left joins"
    )]
    UnsupportedJoinMode {
        /// Join kind present on the plan.
        kind: JoinKind,
        /// Traversal direction present on the plan.
        direction: JoinDirection,
    },
    /// Pre-scan `V03` dispatch revalidation failed (zero scans performed).
    #[error("checked join dispatch refused: {0}")]
    Dispatch(#[from] JoinDispatchError),
    /// `ExecContext` authorization scopes disagreed with the admitted join context.
    #[error("execution scope mismatch: {detail}")]
    ScopeMismatch {
        /// Diagnostic detail.
        detail: String,
    },
    /// Forward `MANY_TO_ONE` join encountered more than one qualifying right row for a key.
    #[error(
        "duplicate right join key {key:?} (observed {observed_count} qualifying rows); forward MANY_TO_ONE join refused"
    )]
    DuplicateRightKey {
        /// Violating key tuple.
        key: JoinKeyTuple,
        /// Observed qualifying right row count (`>= 2`).
        observed_count: u64,
    },
    /// A join key column was absent from a runtime row (redaction is unavailable evidence, never SQL NULL).
    #[error("withheld or missing join key field {side}.{relation}.{field_id} at row {row_index}")]
    WithheldKeyField {
        /// Join side where the key column was absent.
        side: JoinSide,
        /// Silver relation name.
        relation: String,
        /// Missing key field ID.
        field_id: String,
        /// Zero-based row index in the filtered or scanned batch.
        row_index: usize,
    },
    /// A join key component had an incompatible runtime scalar type or invalid encoding.
    #[error("invalid join key type at {side}.{relation}.{field_id}: {detail}")]
    InvalidKeyType {
        /// Join side.
        side: JoinSide,
        /// Silver relation name.
        relation: String,
        /// Field ID.
        field_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// A required non-null relation grain component was missing, NULL, or invalid.
    #[error("invalid grain field {side}.{relation}.{field_id}: {detail}")]
    InvalidGrain {
        /// Join side.
        side: JoinSide,
        /// Silver relation name.
        relation: String,
        /// Grain field ID.
        field_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Runtime left scan demanded a non-null key not covered by the admitted match witness.
    #[error("runtime demanded key {key:?} is not covered by admitted match witness")]
    UncoveredDemandedKey {
        /// Uncovered key tuple.
        key: JoinKeyTuple,
    },
    /// Runtime provider data diverged from the admitted coverage witness or scan invariants.
    #[error("runtime divergence from admitted join coverage: {detail}")]
    RuntimeDivergence {
        /// Diagnostic detail.
        detail: String,
    },
    /// Explicit execution resource budget was exceeded; no complete result is emitted.
    #[error("{limit} budget exceeded during {phase:?}: observed {observed}, max {max}")]
    BudgetExceeded {
        /// Machine-readable budget limit name.
        limit: &'static str,
        /// Execution phase where the cap was hit.
        phase: ForwardJoinPhase,
        /// Observed size or count.
        observed: usize,
        /// Configured cap.
        max: usize,
    },
    /// Referenced field or alias was absent from a post-join or local-filter row.
    #[error("missing field {field_id:?} (side {side:?})")]
    MissingField {
        /// Join side if side-qualified, or `None` for alias lookup.
        side: Option<JoinSide>,
        /// Missing field or alias name.
        field_id: String,
    },
    /// Unsupported expression construct encountered at runtime (e.g., locale-folding `ILIKE` or right rollup).
    #[error("unsupported join expression: {detail}")]
    UnsupportedExpression {
        /// Diagnostic detail.
        detail: String,
    },
    /// Underlying executor or numeric arithmetic error (budget exhaustion, binary64 error, etc.).
    #[error("execution error: {0}")]
    Exec(#[from] ExecError),
}

impl ForwardJoinError {
    /// Returns the stable machine-readable error code for this refusal or failure.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Cancelled { .. } => "CANCELLED",
            Self::UnsupportedJoinMode { .. } => "UNSUPPORTED_JOIN_MODE",
            Self::Dispatch(_) => "DISPATCH_REFUSED",
            Self::ScopeMismatch { .. } => "SCOPE_MISMATCH",
            Self::DuplicateRightKey { .. } => "DUPLICATE_RIGHT_KEY",
            Self::WithheldKeyField { .. } => "WITHHELD_KEY_FIELD",
            Self::InvalidKeyType { .. } => "INVALID_KEY_TYPE",
            Self::InvalidGrain { .. } => "INVALID_GRAIN",
            Self::UncoveredDemandedKey { .. } => "UNCOVERED_DEMANDED_KEY",
            Self::RuntimeDivergence { .. } => "RUNTIME_DIVERGENCE",
            Self::BudgetExceeded { .. } => "BUDGET_EXCEEDED",
            Self::MissingField { .. } => "MISSING_FIELD",
            Self::UnsupportedExpression { .. } => "UNSUPPORTED_EXPRESSION",
            Self::Exec(_) => "EXEC_ERROR",
        }
    }

    /// Formats a consumer-facing diagnostic respecting `policy`.
    #[must_use]
    pub fn consumer_diagnostic(&self, policy: DiagnosticDisclosurePolicy) -> ConsumerDiagnostic {
        match policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => {
                ConsumerDiagnostic::redacted_unavailable()
            }
            DiagnosticDisclosurePolicy::FullInternal => {
                ConsumerDiagnostic::internal(self.error_code(), self.to_string())
            }
        }
    }
}

/// Pre-scan verified content commitments and right-relation column inventory extracted
/// from `request.match_witness` and `request.catalog_pair`.
pub(crate) struct VerifiedWitnessCommitments {
    pub(crate) empty_bag_digest: String,
    pub(crate) left_input_content_digest: String,
    pub(crate) right_full_content_digest: Option<String>,
    pub(crate) right_total_row_count: Option<u64>,
    pub(crate) key_bag_digests: BTreeMap<JoinKeyTuple, (u64, String)>,
    pub(crate) right_columns: BTreeSet<String>,
}

/// Executes an admitted bounded forward `Inner` or `Left` Silver equijoin plan (`V04`).
///
/// Revalidates every identity bound in `request.checked` before invoking any
/// [`CutProvider::scan`], enforces all budgets (including live raw scan buffers) and
/// cooperative cancellation, verifies runtime row content against the admitted witness
/// commitments, rejects duplicate right keys before probing or aggregation, preserves
/// surviving hidden left grains and match state independently from payload `NULL`s, and
/// returns canonically ordered output rows with complete lineage.
///
/// # Errors
///
/// Returns [`ForwardJoinError`] on unsupported join mode, dispatch refusal, scope mismatch,
/// cancellation, duplicate right key, withheld key/grain, runtime divergence, budget
/// exhaustion, or expression/numeric errors. No partial or incomplete result is ever returned.
pub fn execute_forward_join(
    request: &ForwardJoinDispatchRequest<'_>,
    provider: &dyn CutProvider,
) -> Result<ForwardJoinResult, ForwardJoinError> {
    execute_forward_join_internal(request, ForwardJoinScanSource::Materialized(provider), None)
}

/// Executes an admitted bounded forward `Inner` or `Left` join while recording every
/// pipeline phase into `tracer` (and honoring deterministic cancellation fault injection
/// configured on `tracer`).
///
/// # Errors
///
/// Returns [`ForwardJoinError`] under the same fail-closed conditions as [`execute_forward_join`].
pub fn execute_forward_join_traced(
    request: &ForwardJoinDispatchRequest<'_>,
    provider: &dyn CutProvider,
    tracer: &ForwardJoinTracer,
) -> Result<ForwardJoinResult, ForwardJoinError> {
    execute_forward_join_internal(
        request,
        ForwardJoinScanSource::Materialized(provider),
        Some(tracer),
    )
}

/// Executes an admitted bounded forward `Inner` or `Left` join against a byte- and
/// row-bounded streaming [`BoundedCutProvider`], halting scans mid-stream before
/// excessive allocation can occur (`RFC-11` §J08).
///
/// # Errors
///
/// Returns [`ForwardJoinError`] under the same fail-closed conditions as [`execute_forward_join`].
pub fn execute_forward_join_bounded(
    request: &ForwardJoinDispatchRequest<'_>,
    provider: &dyn BoundedCutProvider,
) -> Result<ForwardJoinResult, ForwardJoinError> {
    execute_forward_join_internal(request, ForwardJoinScanSource::Bounded(provider), None)
}

/// Executes an admitted bounded forward `Inner` or `Left` join against a streaming
/// [`BoundedCutProvider`] while recording trace events and honoring fault injection on `tracer`.
///
/// # Errors
///
/// Returns [`ForwardJoinError`] under the same fail-closed conditions as [`execute_forward_join`].
pub fn execute_forward_join_bounded_traced(
    request: &ForwardJoinDispatchRequest<'_>,
    provider: &dyn BoundedCutProvider,
    tracer: &ForwardJoinTracer,
) -> Result<ForwardJoinResult, ForwardJoinError> {
    execute_forward_join_internal(
        request,
        ForwardJoinScanSource::Bounded(provider),
        Some(tracer),
    )
}

fn execute_forward_join_internal(
    request: &ForwardJoinDispatchRequest<'_>,
    source: ForwardJoinScanSource<'_>,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<ForwardJoinResult, ForwardJoinError> {
    let commitments = revalidate_forward_dispatch(request, tracer)?;

    let plan = request.checked.typed_plan();
    let cut_digest = &request.checked.left_subject().native_cut_digest;
    let guarded = ForwardJoinBoundaryProvider {
        source,
        expected_cut_digest: cut_digest,
        expected_left_relation: plan.left_relation(),
        expected_right_relation: plan.right_relation(),
        allow_right_scan: request.checked.coverage_mode() != JoinMatchCoverageMode::EmptyLeftNoScan,
        left_scans: AtomicUsize::new(0),
        right_scans: AtomicUsize::new(0),
    };

    let mut exact_tracker = ExactTracker::new(request.budget.exact_budget);
    let mut accounting = BudgetTracker::new(request.budget);

    let (left_rows_scanned, prepared_left) = scan_and_prepare_left(
        request,
        &guarded,
        cut_digest,
        &commitments,
        &mut exact_tracker,
        &mut accounting,
        tracer,
    )?;
    let left_rows_after_local_filter = prepared_left.rows.len();

    let (right_rows_scanned, right_rows_after_local_filter, right_index) =
        scan_and_build_right_index(
            request,
            &guarded,
            cut_digest,
            &commitments,
            prepared_left.rows.is_empty(),
            &mut exact_tracker,
            &mut accounting,
            tracer,
        )?;
    let right_index_distinct_keys = right_index.len();

    let joined_rows = execute_forward_probe(
        request,
        prepared_left,
        &right_index,
        &commitments.right_columns,
        &mut accounting,
        tracer,
    )?;
    let join_output_rows = joined_rows.len();

    if let Some(t) = tracer {
        t.maybe_inject_cancel(ForwardJoinPhase::PostJoinEval, 0, request.exec_ctx);
    }
    check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
    let final_pipeline_rows = eval_post_join_node(
        &request.ir.root,
        joined_rows,
        request,
        &mut exact_tracker,
        &mut accounting,
        tracer,
    )?;

    finalize_forward_result(
        request,
        &guarded,
        final_pipeline_rows,
        ForwardJoinCounts {
            left_rows_scanned,
            right_rows_scanned,
            left_rows_after_local_filter,
            right_rows_after_local_filter,
            right_index_distinct_keys,
            join_output_rows,
        },
        &accounting,
        tracer,
    )
}

#[derive(Clone, Copy)]
struct ForwardJoinCounts {
    left_rows_scanned: usize,
    right_rows_scanned: usize,
    left_rows_after_local_filter: usize,
    right_rows_after_local_filter: usize,
    right_index_distinct_keys: usize,
    join_output_rows: usize,
}

fn scan_and_prepare_left(
    request: &ForwardJoinDispatchRequest<'_>,
    guarded: &ForwardJoinBoundaryProvider<'_>,
    cut_digest: &str,
    commitments: &VerifiedWitnessCommitments,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<(usize, index::PreparedLeftBatch), ForwardJoinError> {
    if let Some(t) = tracer {
        t.maybe_inject_cancel(ForwardJoinPhase::LeftScan, 0, request.exec_ctx);
    }
    check_cancelled(request, ForwardJoinPhase::LeftScan, tracer)?;
    let left_rel_ref = request.ir.join_node().left.scan_relation();
    let mut acc = LeftScanAccumulator::new(request);
    let left_rows_scanned = match guarded.source {
        ForwardJoinScanSource::Materialized(_) => {
            let left_raw_rows = scan_checked_side(
                guarded,
                JoinSide::Left,
                left_rel_ref,
                cut_digest,
                request.exec_ctx,
                ForwardJoinPhase::LeftScan,
                tracer,
            )?;
            if left_raw_rows.len() > request.budget.max_left_scan_rows {
                return Err(ForwardJoinError::BudgetExceeded {
                    limit: "maxLeftScanRows",
                    phase: ForwardJoinPhase::LeftScan,
                    observed: left_raw_rows.len(),
                    max: request.budget.max_left_scan_rows,
                });
            }
            let scanned = left_raw_rows.len();
            let mut row_sizes = Vec::with_capacity(scanned);
            for row in &left_raw_rows {
                check_cancelled(request, ForwardJoinPhase::LeftScan, tracer)?;
                let row_bytes = estimate_row_bytes(row);
                accounting.charge_memory(row_bytes, ForwardJoinPhase::LeftScan)?;
                row_sizes.push(row_bytes);
            }
            if let Some(t) = tracer {
                t.record(
                    ForwardJoinPhase::LeftScan,
                    format!("scanned {scanned} left rows"),
                    false,
                );
            }
            for (row, row_bytes) in left_raw_rows.into_iter().zip(row_sizes) {
                acc.push_row(row, row_bytes, request, exact_tracker, accounting, tracer)?;
            }
            scanned
        }
        ForwardJoinScanSource::Bounded(_) => {
            let mut scanned = 0usize;
            let max_rows = request.budget.max_left_scan_rows;
            let max_bytes = accounting.remaining_memory_bytes();
            guarded.scan_bounded_side(
                JoinSide::Left,
                left_rel_ref,
                cut_digest,
                request.exec_ctx,
                ForwardJoinPhase::LeftScan,
                max_rows,
                max_bytes,
                tracer,
                &mut |row| {
                    check_cancelled(request, ForwardJoinPhase::LeftScan, tracer)?;
                    let next_scanned = scanned.saturating_add(1);
                    if next_scanned > max_rows {
                        return Err(ForwardJoinError::BudgetExceeded {
                            limit: "maxLeftScanRows",
                            phase: ForwardJoinPhase::LeftScan,
                            observed: next_scanned,
                            max: max_rows,
                        });
                    }
                    scanned = next_scanned;
                    let row_bytes = estimate_row_bytes(&row);
                    accounting.charge_memory(row_bytes, ForwardJoinPhase::LeftScan)?;
                    acc.push_row(row, row_bytes, request, exact_tracker, accounting, tracer)
                },
            )?;
            if let Some(t) = tracer {
                t.record(
                    ForwardJoinPhase::LeftScan,
                    format!("scanned {scanned} left rows"),
                    false,
                );
            }
            scanned
        }
    };
    let prepared = acc.finish(request, commitments, accounting, tracer)?;
    Ok((left_rows_scanned, prepared))
}

#[allow(clippy::too_many_arguments)]
fn scan_and_build_right_index(
    request: &ForwardJoinDispatchRequest<'_>,
    guarded: &ForwardJoinBoundaryProvider<'_>,
    cut_digest: &str,
    commitments: &VerifiedWitnessCommitments,
    left_is_empty: bool,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<(usize, usize, index::RightIndex), ForwardJoinError> {
    if request.checked.coverage_mode() == JoinMatchCoverageMode::EmptyLeftNoScan {
        if !left_is_empty {
            return Err(ForwardJoinError::RuntimeDivergence {
                detail: "EmptyLeftNoScan admitted context observed non-empty runtime filtered left"
                    .to_owned(),
            });
        }
        return Ok((0, 0, index::RightIndex::empty()));
    }

    if let Some(t) = tracer {
        t.maybe_inject_cancel(ForwardJoinPhase::RightScan, 0, request.exec_ctx);
    }
    check_cancelled(request, ForwardJoinPhase::RightScan, tracer)?;
    let right_rel_ref = request.ir.join_node().right.scan_relation();
    let (scanned, builder) = match guarded.source {
        ForwardJoinScanSource::Materialized(_) => {
            let right_raw_rows = scan_checked_side(
                guarded,
                JoinSide::Right,
                right_rel_ref,
                cut_digest,
                request.exec_ctx,
                ForwardJoinPhase::RightScan,
                tracer,
            )?;
            if right_raw_rows.len() > request.budget.max_right_scan_rows {
                return Err(ForwardJoinError::BudgetExceeded {
                    limit: "maxRightScanRows",
                    phase: ForwardJoinPhase::RightScan,
                    observed: right_raw_rows.len(),
                    max: request.budget.max_right_scan_rows,
                });
            }
            let scanned = right_raw_rows.len();
            let mut row_sizes = Vec::with_capacity(scanned);
            for row in &right_raw_rows {
                check_cancelled(request, ForwardJoinPhase::RightScan, tracer)?;
                let row_bytes = estimate_row_bytes(row);
                accounting.charge_memory(row_bytes, ForwardJoinPhase::RightScan)?;
                row_sizes.push(row_bytes);
            }
            if let Some(t) = tracer {
                t.record(
                    ForwardJoinPhase::RightScan,
                    format!("scanned {scanned} right rows"),
                    false,
                );
            }
            let mut builder = RightIndexBuilder::new(request, false);
            for (row, row_bytes) in right_raw_rows.into_iter().zip(row_sizes) {
                builder.push_row(row, row_bytes, request, exact_tracker, accounting, tracer)?;
            }
            (scanned, builder)
        }
        ForwardJoinScanSource::Bounded(_) => {
            let mut scanned = 0usize;
            let max_rows = request.budget.max_right_scan_rows;
            let max_bytes = accounting.remaining_memory_bytes();
            let mut builder = RightIndexBuilder::new(request, true);
            guarded.scan_bounded_side(
                JoinSide::Right,
                right_rel_ref,
                cut_digest,
                request.exec_ctx,
                ForwardJoinPhase::RightScan,
                max_rows,
                max_bytes,
                tracer,
                &mut |row| {
                    check_cancelled(request, ForwardJoinPhase::RightScan, tracer)?;
                    let next_scanned = scanned.saturating_add(1);
                    if next_scanned > max_rows {
                        return Err(ForwardJoinError::BudgetExceeded {
                            limit: "maxRightScanRows",
                            phase: ForwardJoinPhase::RightScan,
                            observed: next_scanned,
                            max: max_rows,
                        });
                    }
                    scanned = next_scanned;
                    let row_bytes = estimate_row_bytes(&row);
                    accounting.charge_memory(row_bytes, ForwardJoinPhase::RightScan)?;
                    builder.push_row(row, row_bytes, request, exact_tracker, accounting, tracer)
                },
            )?;
            if let Some(t) = tracer {
                t.record(
                    ForwardJoinPhase::RightScan,
                    format!("scanned {scanned} right rows"),
                    false,
                );
            }
            (scanned, builder)
        }
    };
    let built = builder.finish(request, commitments, accounting, tracer)?;
    let filtered = built.filtered_row_count;
    Ok((scanned, filtered, built))
}

fn finalize_forward_result(
    request: &ForwardJoinDispatchRequest<'_>,
    guarded: &ForwardJoinBoundaryProvider<'_>,
    final_pipeline_rows: Vec<index::PipelineRow>,
    counts: ForwardJoinCounts,
    accounting: &BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<ForwardJoinResult, ForwardJoinError> {
    check_cancelled(request, ForwardJoinPhase::Completed, tracer)?;

    let left_scans = guarded.left_scans.load(Ordering::SeqCst);
    let right_scans = guarded.right_scans.load(Ordering::SeqCst);
    let expected_right_scans =
        usize::from(request.checked.coverage_mode() != JoinMatchCoverageMode::EmptyLeftNoScan);
    if left_scans != 1 || right_scans != expected_right_scans {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: format!(
                "unexpected provider scan counts: left={left_scans} (expected 1), right={right_scans} (expected {expected_right_scans})"
            ),
        });
    }

    let output_rows: Vec<ForwardJoinOutputRow> = final_pipeline_rows
        .into_iter()
        .map(index::PipelineRow::into_output_row)
        .collect();
    let final_output_rows = output_rows.len();

    if let Some(t) = tracer {
        t.record(
            ForwardJoinPhase::Completed,
            format!("emitted {final_output_rows} canonical rows"),
            false,
        );
    }

    let plan = request.checked.typed_plan();
    Ok(ForwardJoinResult {
        rows: output_rows,
        usage: ForwardJoinUsage {
            left_scans,
            right_scans,
            left_rows_scanned: counts.left_rows_scanned,
            right_rows_scanned: counts.right_rows_scanned,
            left_rows_after_local_filter: counts.left_rows_after_local_filter,
            right_rows_after_local_filter: counts.right_rows_after_local_filter,
            right_index_distinct_keys: counts.right_index_distinct_keys,
            working_memory_bytes: accounting.peak_memory_bytes(),
            comparisons: accounting.comparisons(),
            join_output_rows: counts.join_output_rows,
            final_output_rows,
        },
        relationship: plan.relationship().to_owned(),
        kind: plan.kind(),
        direction: plan.direction(),
        query_ir_digest: request.checked.query_ir_digest().to_owned(),
        context_binding_digest: request.checked.binding_digest().to_owned(),
        left_witness_digest: request.checked.left_witness_digest().to_owned(),
        match_witness_digest: request.checked.match_witness_digest().to_owned(),
    })
}

fn revalidate_forward_dispatch(
    request: &ForwardJoinDispatchRequest<'_>,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<VerifiedWitnessCommitments, ForwardJoinError> {
    let join = request.ir.join_node();
    if join.direction != JoinDirection::Forward
        || !matches!(join.kind, JoinKind::Inner | JoinKind::Left)
    {
        return Err(ForwardJoinError::UnsupportedJoinMode {
            kind: join.kind,
            direction: join.direction,
        });
    }

    let plan = request.checked.typed_plan();
    if plan.direction() != JoinDirection::Forward
        || !matches!(plan.kind(), JoinKind::Inner | JoinKind::Left)
    {
        return Err(ForwardJoinError::UnsupportedJoinMode {
            kind: plan.kind(),
            direction: plan.direction(),
        });
    }

    check_cancelled(request, ForwardJoinPhase::PreScanRevalidation, tracer)?;

    if let Err(err) = revalidate_join_dispatch(request.checked, request.ir, request.contracts) {
        return match err {
            JoinDispatchError::Cancelled => Err(ForwardJoinError::Cancelled {
                phase: ForwardJoinPhase::PreScanRevalidation,
            }),
            other => Err(ForwardJoinError::Dispatch(other)),
        };
    }

    if request.exec_ctx.authorized_scopes != *request.checked.authorized_relations() {
        return Err(ForwardJoinError::ScopeMismatch {
            detail: "ExecContext authorized scopes disagreed with admitted join relations"
                .to_owned(),
        });
    }
    if !request
        .exec_ctx
        .authorized_scopes
        .contains(plan.left_relation())
        || !request
            .exec_ctx
            .authorized_scopes
            .contains(plan.right_relation())
    {
        return Err(ForwardJoinError::ScopeMismatch {
            detail: "ExecContext lacks authorized scope for one or both join relations".to_owned(),
        });
    }

    if request.ir.numeric_profile != EXACT_PROFILE_ID
        && request.ir.numeric_profile != KEN_BINARY64_PROFILE_ID
    {
        return Err(ForwardJoinError::Exec(
            ExecError::UnsupportedNumericProfile {
                found: request.ir.numeric_profile.clone(),
            },
        ));
    }

    let right_columns = verify_catalog_pair_and_right_schema(request)?;
    let commitments = verify_bound_match_witness(request, right_columns)?;

    if let Some(t) = tracer {
        t.record(
            ForwardJoinPhase::PreScanRevalidation,
            "revalidated checked join context, catalog schema, and match witness commitments",
            false,
        );
    }
    Ok(commitments)
}

fn verify_catalog_pair_and_right_schema(
    request: &ForwardJoinDispatchRequest<'_>,
) -> Result<BTreeSet<String>, ForwardJoinError> {
    let expected_pair = request.checked.catalog_pair();
    if request.catalog_pair.base_digest() != expected_pair.base_catalog_digest() {
        return Err(ForwardJoinError::Dispatch(
            JoinDispatchError::ContractMismatch {
                field: "baseCatalogDigest",
                expected: expected_pair.base_catalog_digest().to_owned(),
                observed: request.catalog_pair.base_digest().to_owned(),
            },
        ));
    }
    if request.catalog_pair.companion_digest() != expected_pair.evidence_catalog_digest() {
        return Err(ForwardJoinError::Dispatch(
            JoinDispatchError::ContractMismatch {
                field: "evidenceCatalogDigest",
                expected: expected_pair.evidence_catalog_digest().to_owned(),
                observed: request.catalog_pair.companion_digest().to_owned(),
            },
        ));
    }
    let right_relation = request.checked.typed_plan().right_relation();
    let Some(rel_evidence) = request.catalog_pair.relation_evidence(right_relation) else {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: format!(
                "checked catalog pair missing right relation schema for {right_relation:?}"
            ),
        });
    };
    Ok(rel_evidence.fields.keys().cloned().collect())
}

fn verify_bound_match_witness(
    request: &ForwardJoinDispatchRequest<'_>,
    right_columns: BTreeSet<String>,
) -> Result<VerifiedWitnessCommitments, ForwardJoinError> {
    let cov_budget = JoinCoverageBudget {
        max_distinct_keys: request.budget.max_distinct_keys,
        max_witness_bytes: JoinCoverageBudget::DEFAULT.max_witness_bytes,
        max_left_rows: request.budget.max_left_scan_rows,
        max_right_rows: request.budget.max_right_scan_rows,
        evidence_limits: JoinCoverageBudget::DEFAULT.evidence_limits,
    };
    let normalized =
        validate_join_match_witness(request.match_witness, &cov_budget).map_err(map_cov_err)?;
    let observed_digest =
        join_match_witness_digest_hex(&normalized, &cov_budget).map_err(map_cov_err)?;

    if observed_digest != request.checked.match_witness_digest() {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: format!(
                "match witness digest mismatch: admitted {}, observed {observed_digest}",
                request.checked.match_witness_digest()
            ),
        });
    }

    if normalized.coverage_mode != request.checked.coverage_mode()
        || normalized.demanded_keys_digest != request.checked.demanded_keys_digest()
        || normalized.left_filtered_row_count != request.checked.left_filtered_row_count()
        || normalized.left_predicates_digest != request.checked.left_predicates_digest()
        || normalized.right_predicates_digest != request.checked.right_predicates_digest()
    {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: "match witness metadata disagreed with admitted context".to_owned(),
        });
    }

    let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[]).map_err(|err| {
        ForwardJoinError::RuntimeDivergence {
            detail: format!("failed to compute canonical empty bag digest: {err}"),
        }
    })?;

    let mut key_bag_digests = BTreeMap::new();
    for entry in &normalized.key_multiplicities {
        if entry.right_match_count == 0 && entry.right_bag_digest != empty_bag_digest {
            return Err(ForwardJoinError::RuntimeDivergence {
                detail: format!(
                    "zero-match key {:?} carried non-empty right bag digest {}",
                    entry.key, entry.right_bag_digest
                ),
            });
        }
        if entry.right_match_count > 1 {
            return Err(ForwardJoinError::DuplicateRightKey {
                key: entry.key.clone(),
                observed_count: entry.right_match_count,
            });
        }
        key_bag_digests.insert(
            entry.key.clone(),
            (entry.right_match_count, entry.right_bag_digest.clone()),
        );
    }

    if key_bag_digests.len() != request.checked.key_multiplicities().len() {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: "match witness key multiplicity cardinality disagreed with admitted context"
                .to_owned(),
        });
    }
    for (key, &admitted_count) in request.checked.key_multiplicities() {
        match key_bag_digests.get(key) {
            Some((count, _)) if *count == admitted_count => {}
            _ => {
                return Err(ForwardJoinError::RuntimeDivergence {
                    detail: format!(
                        "match witness key multiplicity disagreed with admitted context for {key:?}"
                    ),
                });
            }
        }
    }

    if normalized.coverage_mode == JoinMatchCoverageMode::FullRightRelation
        && (normalized.right_full_content_digest.is_none()
            || normalized.right_total_row_count.is_none())
    {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: "FullRightRelation witness missing full right content commitment".to_owned(),
        });
    }

    Ok(VerifiedWitnessCommitments {
        empty_bag_digest,
        left_input_content_digest: normalized.left_input_content_digest,
        right_full_content_digest: normalized.right_full_content_digest,
        right_total_row_count: normalized.right_total_row_count,
        key_bag_digests,
        right_columns,
    })
}

fn map_cov_err(err: JoinCoverageError) -> ForwardJoinError {
    match err {
        JoinCoverageError::LimitExceeded {
            limit,
            observed,
            max,
            ..
        } => ForwardJoinError::BudgetExceeded {
            limit,
            phase: ForwardJoinPhase::PreScanRevalidation,
            observed,
            max,
        },
        other => ForwardJoinError::RuntimeDivergence {
            detail: format!("match witness validation failed: {other}"),
        },
    }
}

pub(crate) fn check_cancelled_flags(
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
    phase: ForwardJoinPhase,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<(), ForwardJoinError> {
    if exec_ctx.is_cancelled() || dispatch_cancelled.load(Ordering::SeqCst) {
        if let Some(t) = tracer {
            t.record(phase, "cooperative cancellation observed", true);
        }
        return Err(ForwardJoinError::Cancelled { phase });
    }
    Ok(())
}

pub(crate) fn check_cancelled(
    request: &ForwardJoinDispatchRequest<'_>,
    phase: ForwardJoinPhase,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<(), ForwardJoinError> {
    check_cancelled_flags(request.exec_ctx, request.contracts.cancelled, phase, tracer)
}

fn scan_checked_side(
    provider: &ForwardJoinBoundaryProvider<'_>,
    side: JoinSide,
    relation: &RelationRef,
    cut_digest: &str,
    exec_ctx: &ExecContext,
    phase: ForwardJoinPhase,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<Row>, ForwardJoinError> {
    match provider.scan_side(side, relation, cut_digest, exec_ctx) {
        Ok(rows) => Ok(rows),
        Err(ExecError::Cancelled) => {
            if let Some(t) = tracer {
                t.record(phase, "provider scan cancelled", true);
            }
            Err(ForwardJoinError::Cancelled { phase })
        }
        Err(other) => Err(ForwardJoinError::Exec(other)),
    }
}

enum ForwardJoinScanSource<'a> {
    Materialized(&'a dyn CutProvider),
    Bounded(&'a dyn BoundedCutProvider),
}

struct ForwardJoinBoundaryProvider<'a> {
    source: ForwardJoinScanSource<'a>,
    expected_cut_digest: &'a str,
    expected_left_relation: &'a str,
    expected_right_relation: &'a str,
    allow_right_scan: bool,
    left_scans: AtomicUsize,
    right_scans: AtomicUsize,
}

impl ForwardJoinBoundaryProvider<'_> {
    fn validate_and_claim_scan(
        &self,
        side: JoinSide,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<(), ExecError> {
        ctx.check_cancelled()?;
        ctx.require_scope(&relation.name)?;
        if relation.layer != Layer::Silver {
            return Err(ExecError::TypeMismatch {
                detail: format!(
                    "v2 forward join requires silver layer, got {:?}",
                    relation.layer
                ),
            });
        }
        if cut_digest != self.expected_cut_digest {
            return Err(ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            });
        }
        match side {
            JoinSide::Left => {
                if relation.name != self.expected_left_relation {
                    return Err(ExecError::ScopeDenied {
                        relation: relation.name.clone(),
                    });
                }
                let prior = self.left_scans.fetch_add(1, Ordering::SeqCst);
                if prior >= 1 {
                    return Err(ExecError::TypeMismatch {
                        detail: "forward join refused duplicate left scan".to_owned(),
                    });
                }
            }
            JoinSide::Right => {
                if relation.name != self.expected_right_relation {
                    return Err(ExecError::ScopeDenied {
                        relation: relation.name.clone(),
                    });
                }
                if !self.allow_right_scan {
                    return Err(ExecError::TypeMismatch {
                        detail: "forward join refused right scan under EmptyLeftNoScan".to_owned(),
                    });
                }
                let prior = self.right_scans.fetch_add(1, Ordering::SeqCst);
                if prior >= 1 {
                    return Err(ExecError::TypeMismatch {
                        detail: "forward join refused duplicate right scan".to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    fn scan_side(
        &self,
        side: JoinSide,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        self.validate_and_claim_scan(side, relation, cut_digest, ctx)?;
        match self.source {
            ForwardJoinScanSource::Materialized(inner) => inner.scan(relation, cut_digest, ctx),
            ForwardJoinScanSource::Bounded(_) => Err(ExecError::TypeMismatch {
                detail: "materialized scan invoked on bounded streaming source".to_owned(),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_bounded_side(
        &self,
        side: JoinSide,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
        phase: ForwardJoinPhase,
        max_rows: usize,
        max_bytes: usize,
        tracer: Option<&ForwardJoinTracer>,
        on_row: &mut dyn FnMut(Row) -> Result<(), ForwardJoinError>,
    ) -> Result<(), ForwardJoinError> {
        if let Err(err) = self.validate_and_claim_scan(side, relation, cut_digest, ctx) {
            return match err {
                ExecError::Cancelled => {
                    if let Some(t) = tracer {
                        t.record(phase, "provider scan cancelled", true);
                    }
                    Err(ForwardJoinError::Cancelled { phase })
                }
                other => Err(ForwardJoinError::Exec(other)),
            };
        }
        match self.source {
            ForwardJoinScanSource::Bounded(inner) => {
                match inner.scan_bounded(relation, cut_digest, ctx, max_rows, max_bytes, on_row) {
                    Ok(()) => Ok(()),
                    Err(ForwardJoinError::Exec(ExecError::Cancelled)) => {
                        if let Some(t) = tracer {
                            t.record(phase, "provider scan cancelled", true);
                        }
                        Err(ForwardJoinError::Cancelled { phase })
                    }
                    Err(err) => Err(err),
                }
            }
            ForwardJoinScanSource::Materialized(_) => {
                Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: "bounded scan invoked on materialized source".to_owned(),
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::exec::{InMemoryCutProvider, Value};

    fn employee_rel() -> RelationRef {
        RelationRef {
            layer: Layer::Silver,
            name: "Employee".to_owned(),
            schema_digest: None,
        }
    }

    fn make_employee_provider() -> InMemoryCutProvider {
        let mut provider = InMemoryCutProvider::new();
        let mut fields = BTreeMap::new();
        fields.insert("id".to_owned(), Value::String("e1".to_owned()));
        provider.insert("cut-self", "Employee", vec![Row::new(fields)]);
        provider
    }

    #[test]
    fn g11_self_join_boundary_provider_allows_independent_left_and_right_scans()
    -> Result<(), Box<dyn std::error::Error>> {
        let inner = make_employee_provider();
        let guarded = ForwardJoinBoundaryProvider {
            source: ForwardJoinScanSource::Materialized(&inner),
            expected_cut_digest: "cut-self",
            expected_left_relation: "Employee",
            expected_right_relation: "Employee",
            allow_right_scan: true,
            left_scans: AtomicUsize::new(0),
            right_scans: AtomicUsize::new(0),
        };
        let ctx = ExecContext::with_scopes(["Employee"]);
        let rel = employee_rel();

        let left_rows = scan_checked_side(
            &guarded,
            JoinSide::Left,
            &rel,
            "cut-self",
            &ctx,
            ForwardJoinPhase::LeftScan,
            None,
        )?;
        assert_eq!(left_rows.len(), 1);
        assert_eq!(guarded.left_scans.load(Ordering::SeqCst), 1);
        assert_eq!(guarded.right_scans.load(Ordering::SeqCst), 0);

        let right_rows = scan_checked_side(
            &guarded,
            JoinSide::Right,
            &rel,
            "cut-self",
            &ctx,
            ForwardJoinPhase::RightScan,
            None,
        )?;
        assert_eq!(right_rows.len(), 1);
        assert_eq!(guarded.left_scans.load(Ordering::SeqCst), 1);
        assert_eq!(guarded.right_scans.load(Ordering::SeqCst), 1);

        let dup_left = scan_checked_side(
            &guarded,
            JoinSide::Left,
            &rel,
            "cut-self",
            &ctx,
            ForwardJoinPhase::LeftScan,
            None,
        );
        assert!(matches!(
            dup_left,
            Err(ForwardJoinError::Exec(ExecError::TypeMismatch { .. }))
        ));

        let dup_right = scan_checked_side(
            &guarded,
            JoinSide::Right,
            &rel,
            "cut-self",
            &ctx,
            ForwardJoinPhase::RightScan,
            None,
        );
        assert!(matches!(
            dup_right,
            Err(ForwardJoinError::Exec(ExecError::TypeMismatch { .. }))
        ));

        Ok(())
    }

    #[test]
    fn g11_self_join_empty_left_no_scan_refuses_right_scan()
    -> Result<(), Box<dyn std::error::Error>> {
        let inner = make_employee_provider();
        let guarded = ForwardJoinBoundaryProvider {
            source: ForwardJoinScanSource::Materialized(&inner),
            expected_cut_digest: "cut-self",
            expected_left_relation: "Employee",
            expected_right_relation: "Employee",
            allow_right_scan: false,
            left_scans: AtomicUsize::new(0),
            right_scans: AtomicUsize::new(0),
        };
        let ctx = ExecContext::with_scopes(["Employee"]);
        let rel = employee_rel();

        let left_rows = scan_checked_side(
            &guarded,
            JoinSide::Left,
            &rel,
            "cut-self",
            &ctx,
            ForwardJoinPhase::LeftScan,
            None,
        )?;
        assert_eq!(left_rows.len(), 1);

        let right_err = scan_checked_side(
            &guarded,
            JoinSide::Right,
            &rel,
            "cut-self",
            &ctx,
            ForwardJoinPhase::RightScan,
            None,
        );
        assert!(
            matches!(
                right_err,
                Err(ForwardJoinError::Exec(ExecError::TypeMismatch { ref detail }))
                    if detail.contains("EmptyLeftNoScan")
            ),
            "expected EmptyLeftNoScan refusal on self-join right scan, got {right_err:?}"
        );

        let wrong_rel = RelationRef {
            layer: Layer::Silver,
            name: "Other".to_owned(),
            schema_digest: None,
        };
        let wrong_ctx = ExecContext::with_scopes(["Employee", "Other"]);
        let wrong_right = scan_checked_side(
            &guarded,
            JoinSide::Right,
            &wrong_rel,
            "cut-self",
            &wrong_ctx,
            ForwardJoinPhase::RightScan,
            None,
        );
        assert!(matches!(
            wrong_right,
            Err(ForwardJoinError::Exec(ExecError::ScopeDenied { .. }))
        ));
        Ok(())
    }
}
