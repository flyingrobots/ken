//! Cut-bound resolution replay from Bronze testimony to resolved Silver rows
//! (`G2B-3`: `E01`–`E07`, `RFC 13`: `PR02`).
//!
//! Given a verified, scanned Parley-vous cut, [`resolve_verified_cut`] parses each
//! Bronze assertion (`assert`, `tombstone`, `retract`), validates retraction targets
//! and `(run, seq)` uniqueness, applies retractions, and picks the deterministic
//! winner per `fact_id` ordered by `(observed_at, effective_at, run, seq)`.
//!
//! Resolution evidence is retained for every `fact_id` seen in the cut, including
//! tombstoned (`E03`) and fully retracted facts. Internal branch resolution helpers
//! factor native and hypothetical exclusion sets while keeping public baseline APIs
//! immutable and preserving native cut identity.

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::operations::{
    MAX_SOURCE_ROLES_ENTRIES, NativeAssertionRef, OperationError, SourceHistoryInventory,
    SourceHistoryRole, SourceRoleCoverageState, SourceRoleEntry,
};
use parley_vous_core::port::Filesystem;
use serde_json::Value;
use thiserror::Error;

use crate::manifest::CutManifest;
use crate::scan::{ScanError, ScannedRecord, scan_verified_cut};

/// Unique immutable identity of a Bronze assertion record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssertionId {
    /// Run identifier from the Parley-vous envelope.
    pub run: String,
    /// Sequence number within the run.
    pub seq: u64,
}

impl AssertionId {
    /// Constructs a new [`AssertionId`].
    #[must_use]
    pub fn new(run: impl Into<String>, seq: u64) -> Self {
        Self {
            run: run.into(),
            seq,
        }
    }
}

/// Kind of Bronze testimony event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssertionKind {
    /// Asserts a fact payload.
    Assert {
        /// The asserted fact payload.
        payload: Value,
    },
    /// Tombstones (logically deletes) the fact if this assertion wins.
    Tombstone,
    /// Retracts a prior assertion or tombstone for the same `fact_id`.
    Retract {
        /// The `(run, seq)` identity of the retracted assertion or tombstone.
        target: AssertionId,
    },
}

/// One typed Bronze assertion parsed from a scanned Parley-vous record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// Unique `(run, seq)` identity.
    pub id: AssertionId,
    /// Logical fact identifier whose history this assertion belongs to.
    pub fact_id: String,
    /// Assertion kind (`assert`, `tombstone`, or `retract`).
    pub kind: AssertionKind,
    /// Event/effective timestamp or logical coordinate.
    pub effective_at: i64,
    /// Observation timestamp (primary ordering key for corrections).
    pub observed_at: i64,
    /// Canonical SHA-256 of the source Bronze record.
    pub evidence_sha256: String,
}

/// Resolution outcome for a single `fact_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionDisposition {
    /// A winning `Assert` produced an active [`SilverRow`].
    Asserted,
    /// A winning `Tombstone` suppressed the active row while retaining evidence (`E03`).
    Tombstoned,
    /// All assertions for this fact were retracted; no active row remains.
    Empty,
}

/// Retained resolution evidence for one `fact_id` in a resolved cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionEvidence {
    /// Logical fact identifier.
    pub fact_id: String,
    /// Final disposition (`Asserted`, `Tombstoned`, or `Empty`).
    pub disposition: ResolutionDisposition,
    /// Winning assertion ID, if any non-retracted assertion or tombstone remained.
    pub winner: Option<AssertionId>,
    /// Canonical SHA-256 of the winning assertion, if any.
    pub winning_evidence_sha256: Option<String>,
    /// Eligible (non-retracted) assertions ordered from lowest to highest precedence.
    pub considered: Vec<AssertionId>,
    /// Assertions/tombstones excluded by active retractions, sorted by [`AssertionId`].
    pub retracted: Vec<AssertionId>,
}

/// Retained per-fact resolution trace for a counterfactual scenario branch (`RFC 13`, `PR02`).
///
/// Unions native and hypothetical exclusions during winner selection while preserving
/// their distinct origins in [`Self::native_retracted`] and [`Self::hypothetical_retracted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchFactTrace {
    /// Logical fact identifier.
    pub fact_id: String,
    /// Final disposition (`Asserted`, `Tombstoned`, or `Empty`).
    pub disposition: ResolutionDisposition,
    /// Winning assertion or tombstone ID in the branch, if any remained eligible.
    pub winner: Option<AssertionId>,
    /// Canonical SHA-256 of the winning assertion or tombstone, if any.
    pub winning_evidence_sha256: Option<String>,
    /// Eligible (non-excluded) assertions ordered from lowest to highest precedence:
    /// `(observed_at, effective_at, run, seq)`.
    pub considered: Vec<AssertionId>,
    /// Assertions/tombstones excluded by validated native Parley-vous retractions,
    /// strictly sorted by [`AssertionId`].
    pub native_retracted: Vec<AssertionId>,
    /// Assertions/tombstones excluded by the hypothetical overlay target set,
    /// strictly sorted by [`AssertionId`].
    pub hypothetical_retracted: Vec<AssertionId>,
}

impl BranchFactTrace {
    /// Returns the sorted union of native and hypothetical excluded assertion IDs.
    #[must_use]
    pub fn all_excluded(&self) -> Vec<AssertionId> {
        let mut union: BTreeSet<AssertionId> = self.native_retracted.iter().cloned().collect();
        union.extend(self.hypothetical_retracted.iter().cloned());
        union.into_iter().collect()
    }

    /// Projects this trace into a baseline [`ResolutionEvidence`] when no hypothetical
    /// exclusions were applied.
    #[must_use]
    pub(crate) fn into_baseline_evidence(self) -> ResolutionEvidence {
        ResolutionEvidence {
            fact_id: self.fact_id,
            disposition: self.disposition,
            winner: self.winner,
            winning_evidence_sha256: self.winning_evidence_sha256,
            considered: self.considered,
            retracted: self.native_retracted,
        }
    }
}

/// An active resolved Silver row emitted from a cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilverRow {
    /// Logical fact identifier.
    pub fact_id: String,
    /// Winning payload value.
    pub payload: Value,
    /// Winning Bronze assertion ID.
    pub winner: AssertionId,
    /// Canonical SHA-256 of the winning Bronze assertion.
    pub evidence_sha256: String,
    /// Effective timestamp of the winning assertion.
    pub effective_at: i64,
    /// Observation timestamp of the winning assertion.
    pub observed_at: i64,
}

/// Complete deterministic resolution output bound to a verified cut identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCut {
    /// Relocation-invariant cut identity digest.
    pub cut_id: String,
    /// Active Silver rows strictly sorted by `fact_id`.
    pub rows: Vec<SilverRow>,
    /// Resolution evidence for every `fact_id` seen in the cut (including tombstoned and empty).
    pub evidence: Vec<ResolutionEvidence>,
}

/// Typed errors emitted during Bronze-to-Silver resolution replay.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ResolveError {
    /// Duplicate `(run, seq)` assertion identity with conflicting contents (`E05`).
    #[error("conflicting assertion identity ({}, {})", id.run, id.seq)]
    ConflictingAssertion {
        /// Conflicting assertion ID.
        id: AssertionId,
    },

    /// A retraction references a target `(run, seq)` that does not exist in the cut.
    #[error(
        "retraction ({}, {}) references unknown target ({}, {})",
        retraction.run,
        retraction.seq,
        target.run,
        target.seq
    )]
    UnknownRetractionTarget {
        /// The retraction assertion ID.
        retraction: AssertionId,
        /// The missing target assertion ID.
        target: AssertionId,
    },

    /// A retraction attempts to retract an assertion for a different `fact_id`.
    #[error(
        "retraction ({}, {}) for fact `{fact_id}` targets ({}, {}) belonging to fact `{target_fact_id}`",
        retraction.run,
        retraction.seq,
        target.run,
        target.seq
    )]
    MismatchedFactRetraction {
        /// The retraction assertion ID.
        retraction: AssertionId,
        /// The retraction's `fact_id`.
        fact_id: String,
        /// The target assertion ID.
        target: AssertionId,
        /// The target assertion's `fact_id`.
        target_fact_id: String,
    },

    /// A retraction targets itself.
    #[error("retraction ({}, {}) cannot target itself", id.run, id.seq)]
    SelfRetraction {
        /// The self-referential retraction ID.
        id: AssertionId,
    },

    /// A Bronze record could not be parsed into a valid [`Assertion`].
    #[error("invalid assertion ({run}, {seq}): {reason}")]
    InvalidAssertion {
        /// Run identifier.
        run: String,
        /// Sequence number.
        seq: u64,
        /// Failure explanation.
        reason: String,
    },

    /// Cut verification or JSONL scanning failed before resolution.
    #[error(transparent)]
    Scan(#[from] ScanError),

    /// Source-history inventory validation or format limit check failed (`F08`).
    #[error(transparent)]
    SourceHistoryInventory(#[from] OperationError),
}

/// Validated, deduplicated native Parley-vous Bronze history indexed for single-pass
/// baseline and counterfactual resolution (`PR02`).
///
/// Native `(run, seq)` conflicts and retraction edges are validated exactly once when
/// constructing this index.
pub(crate) struct ValidatedNativeHistory<'a> {
    /// All deduplicated assertions indexed by native `(run, seq)`.
    pub(crate) by_id: BTreeMap<AssertionId, &'a Assertion>,
    /// All assertion IDs excluded by validated native `retract` edges.
    pub(crate) native_retracted_ids: BTreeSet<AssertionId>,
    /// Non-retraction assertions grouped by UTF-8 `fact_id`.
    pub(crate) by_fact: BTreeMap<String, Vec<&'a Assertion>>,
}

impl ValidatedNativeHistory<'_> {
    /// Number of distinct logical facts seen in the validated history.
    #[must_use]
    pub(crate) fn fact_count(&self) -> usize {
        self.by_fact.len()
    }
}

/// Validates `(run, seq)` uniqueness and all native retraction edges once, returning
/// an immutable [`ValidatedNativeHistory`] suitable for both baseline and scenario replay.
///
/// # Errors
///
/// Returns [`ResolveError`] on conflicting `(run, seq)` identities, self-retractions,
/// unknown retraction targets, or cross-fact retractions.
pub(crate) fn validate_native_history(
    assertions: &[Assertion],
) -> Result<ValidatedNativeHistory<'_>, ResolveError> {
    let mut by_id: BTreeMap<AssertionId, &Assertion> = BTreeMap::new();
    for assertion in assertions {
        if let Some(existing) = by_id.get(&assertion.id) {
            if *existing != assertion {
                return Err(ResolveError::ConflictingAssertion {
                    id: assertion.id.clone(),
                });
            }
            continue;
        }
        by_id.insert(assertion.id.clone(), assertion);
    }

    let mut native_retracted_ids: BTreeSet<AssertionId> = BTreeSet::new();
    for assertion in by_id.values() {
        if let AssertionKind::Retract { target } = &assertion.kind {
            if target == &assertion.id {
                return Err(ResolveError::SelfRetraction {
                    id: assertion.id.clone(),
                });
            }
            let Some(target_assertion) = by_id.get(target) else {
                return Err(ResolveError::UnknownRetractionTarget {
                    retraction: assertion.id.clone(),
                    target: target.clone(),
                });
            };
            if target_assertion.fact_id != assertion.fact_id {
                return Err(ResolveError::MismatchedFactRetraction {
                    retraction: assertion.id.clone(),
                    fact_id: assertion.fact_id.clone(),
                    target: target.clone(),
                    target_fact_id: target_assertion.fact_id.clone(),
                });
            }
            native_retracted_ids.insert(target.clone());
        }
    }

    let mut by_fact: BTreeMap<String, Vec<&Assertion>> = BTreeMap::new();
    for assertion in by_id.values() {
        if matches!(assertion.kind, AssertionKind::Retract { .. }) {
            by_fact.entry(assertion.fact_id.clone()).or_default();
        } else {
            by_fact
                .entry(assertion.fact_id.clone())
                .or_default()
                .push(assertion);
        }
    }

    Ok(ValidatedNativeHistory {
        by_id,
        native_retracted_ids,
        by_fact,
    })
}

/// Internal-only branch resolver entry point accepting validated hypothetical exclusions
/// alongside a once-validated [`ValidatedNativeHistory`] (`RFC 13`, `PR02`).
///
/// Only facts in `included_facts` (when `Some`) are resolved; `None` resolves every fact
/// in the validated history.
pub(crate) fn resolve_validated_history_with_exclusions(
    history: &ValidatedNativeHistory<'_>,
    hypothetical_retracted_ids: &BTreeSet<AssertionId>,
    included_facts: Option<&BTreeSet<String>>,
) -> (Vec<SilverRow>, Vec<BranchFactTrace>) {
    let mut rows = Vec::new();
    let mut traces = Vec::with_capacity(history.by_fact.len());

    for (fact_id, group) in &history.by_fact {
        if let Some(allowed) = included_facts
            && !allowed.contains(fact_id)
        {
            continue;
        }
        let (row, trace) = resolve_fact_group(
            fact_id.clone(),
            group,
            &history.native_retracted_ids,
            hypothetical_retracted_ids,
        );
        if let Some(silver_row) = row {
            rows.push(silver_row);
        }
        traces.push(trace);
    }

    (rows, traces)
}

/// Builds and canonicalizes a complete F08 [`SourceHistoryInventory`] across all five
/// [`SourceHistoryRole`] slots from a validated native Bronze history (`EF07`, `PR02`).
///
/// Checks the destination [`MAX_SOURCE_ROLES_ENTRIES`] format bound before allocating role
/// entries and validates all canonical format invariants before returning `Ok`.
///
/// # Errors
///
/// Returns [`OperationError`] if the resulting entry count exceeds [`MAX_SOURCE_ROLES_ENTRIES`]
/// or any [`SourceHistoryInventory::canonicalize`] invariant fails.
pub(crate) fn build_source_history_inventory_from_validated(
    relation: &str,
    cut_id: &str,
    history: &ValidatedNativeHistory<'_>,
    included_facts: Option<&BTreeSet<String>>,
) -> Result<SourceHistoryInventory, OperationError> {
    let fact_count = match included_facts {
        Some(allowed) => history
            .by_fact
            .keys()
            .filter(|fid| allowed.contains(*fid))
            .count(),
        None => history.by_fact.len(),
    };
    let entry_count = fact_count.saturating_mul(SourceHistoryRole::ALL.len());
    if entry_count > MAX_SOURCE_ROLES_ENTRIES {
        return Err(OperationError::LimitExceeded {
            limit: "maxSourceRolesEntries",
            observed: entry_count,
            max: MAX_SOURCE_ROLES_ENTRIES,
        });
    }

    let empty_hyp = BTreeSet::new();
    let (_, traces) =
        resolve_validated_history_with_exclusions(history, &empty_hyp, included_facts);
    let mut entries = Vec::with_capacity(traces.len().saturating_mul(SourceHistoryRole::ALL.len()));

    for trace in traces {
        let fact_id = trace.fact_id;
        let to_ref = |id: &AssertionId| NativeAssertionRef {
            run: id.run.clone(),
            seq: id.seq,
        };

        let winning_ids: Vec<NativeAssertionRef> =
            if trace.disposition == ResolutionDisposition::Asserted {
                trace.winner.iter().map(to_ref).collect()
            } else {
                Vec::new()
            };
        let considered_ids: Vec<NativeAssertionRef> = trace.considered.iter().map(to_ref).collect();
        let excluded_ids: Vec<NativeAssertionRef> = trace
            .considered
            .iter()
            .filter(|id| trace.winner.as_ref() != Some(*id))
            .map(to_ref)
            .collect();
        let retracted_ids: Vec<NativeAssertionRef> =
            trace.native_retracted.iter().map(to_ref).collect();
        let tombstoned_ids: Vec<NativeAssertionRef> = history
            .by_fact
            .get(&fact_id)
            .into_iter()
            .flatten()
            .filter(|a| {
                matches!(a.kind, AssertionKind::Tombstone)
                    && !history.native_retracted_ids.contains(&a.id)
            })
            .map(|a| to_ref(&a.id))
            .collect();

        for (role, assertion_ids) in [
            (SourceHistoryRole::Winning, winning_ids),
            (SourceHistoryRole::Considered, considered_ids),
            (SourceHistoryRole::Excluded, excluded_ids),
            (SourceHistoryRole::Retracted, retracted_ids),
            (SourceHistoryRole::Tombstoned, tombstoned_ids),
        ] {
            entries.push(SourceRoleEntry {
                fact_id: fact_id.clone(),
                role,
                state: SourceRoleCoverageState::Complete,
                assertion_ids,
            });
        }
    }

    let inventory = SourceHistoryInventory {
        relation: relation.to_owned(),
        cut_digest: cut_id.to_owned(),
        entries,
    };
    inventory.canonicalize()
}

/// Parses a [`ScannedRecord`] into a typed Bronze [`Assertion`].
///
/// Expected JSON fields on the record object:
/// - `fact_id`: non-empty string
/// - `kind`: `"assert"` | `"tombstone"` | `"retract"`
/// - `effective_at`: optional signed integer (defaults to `0`)
/// - `observed_at`: optional signed integer (defaults to `effective_at`)
/// - `payload`: required when `kind == "assert"`
/// - `target`: required `{ "run": string, "seq": u64 }` when `kind == "retract"`
///
/// # Errors
///
/// Returns [`ResolveError::InvalidAssertion`] if the record does not conform to this shape.
pub fn parse_assertion(record: &ScannedRecord) -> Result<Assertion, ResolveError> {
    let err = |reason: &str| ResolveError::InvalidAssertion {
        run: record.run.clone(),
        seq: record.seq,
        reason: reason.to_owned(),
    };

    let obj = record
        .value
        .as_object()
        .ok_or_else(|| err("record must be a JSON object"))?;

    let fact_id = obj
        .get("fact_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("missing or empty string `fact_id`"))?
        .to_owned();

    let effective_at = match obj.get("effective_at") {
        None => 0,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| err("`effective_at` must be an integer"))?,
    };

    let observed_at = match obj.get("observed_at") {
        None => effective_at,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| err("`observed_at` must be an integer"))?,
    };

    let kind_str = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| err("missing string `kind`"))?;

    let kind = match kind_str {
        "assert" => {
            let payload = obj
                .get("payload")
                .cloned()
                .ok_or_else(|| err("`assert` record missing `payload`"))?;
            AssertionKind::Assert { payload }
        }
        "tombstone" => AssertionKind::Tombstone,
        "retract" => {
            let target_obj = obj
                .get("target")
                .and_then(Value::as_object)
                .ok_or_else(|| err("`retract` record missing object `target`"))?;
            let target_run = target_obj
                .get("run")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| err("`target.run` must be a non-empty string"))?
                .to_owned();
            let target_seq = target_obj
                .get("seq")
                .and_then(Value::as_u64)
                .ok_or_else(|| err("`target.seq` must be an unsigned integer"))?;
            AssertionKind::Retract {
                target: AssertionId::new(target_run, target_seq),
            }
        }
        other => {
            return Err(ResolveError::InvalidAssertion {
                run: record.run.clone(),
                seq: record.seq,
                reason: format!("unsupported assertion kind `{other}`"),
            });
        }
    };

    Ok(Assertion {
        id: AssertionId::new(record.run.clone(), record.seq),
        fact_id,
        kind,
        effective_at,
        observed_at,
        evidence_sha256: record.canonical_sha256.clone(),
    })
}

/// Deterministically replays a slice of Bronze [`Assertion`]s into resolved Silver rows
/// and retained [`ResolutionEvidence`] bound to `cut_id`.
///
/// Precedence among eligible (non-retracted) assertions for a `fact_id` is:
/// `(observed_at, effective_at, id.run, id.seq)` — highest wins.
///
/// # Errors
///
/// Returns [`ResolveError`] on conflicting `(run, seq)` identities, self-retractions,
/// unknown retraction targets, or cross-fact retractions.
pub fn resolve_assertions(
    cut_id: &str,
    assertions: &[Assertion],
) -> Result<ResolvedCut, ResolveError> {
    let history = validate_native_history(assertions)?;
    let no_hypothetical = BTreeSet::new();
    let (rows, traces) =
        resolve_validated_history_with_exclusions(&history, &no_hypothetical, None);
    let evidence = traces
        .into_iter()
        .map(BranchFactTrace::into_baseline_evidence)
        .collect();

    Ok(ResolvedCut {
        cut_id: cut_id.to_owned(),
        rows,
        evidence,
    })
}

fn resolve_fact_group(
    fact_id: String,
    group: &[&Assertion],
    native_retracted_ids: &BTreeSet<AssertionId>,
    hypothetical_retracted_ids: &BTreeSet<AssertionId>,
) -> (Option<SilverRow>, BranchFactTrace) {
    let mut eligible: Vec<&Assertion> = Vec::new();
    let mut native_retracted: Vec<AssertionId> = Vec::new();
    let mut hypothetical_retracted: Vec<AssertionId> = Vec::new();

    for &assertion in group {
        let is_native = native_retracted_ids.contains(&assertion.id);
        let is_hypothetical = hypothetical_retracted_ids.contains(&assertion.id);
        if is_native {
            native_retracted.push(assertion.id.clone());
        }
        if is_hypothetical {
            hypothetical_retracted.push(assertion.id.clone());
        }
        if !is_native && !is_hypothetical {
            eligible.push(assertion);
        }
    }

    native_retracted.sort();
    hypothetical_retracted.sort();
    eligible.sort_by(|a, b| {
        (a.observed_at, a.effective_at, &a.id.run, a.id.seq).cmp(&(
            b.observed_at,
            b.effective_at,
            &b.id.run,
            b.id.seq,
        ))
    });

    let considered: Vec<AssertionId> = eligible.iter().map(|a| a.id.clone()).collect();
    let winner = eligible.last().copied();

    match winner {
        Some(win) => match &win.kind {
            AssertionKind::Assert { payload } => (
                Some(SilverRow {
                    fact_id: fact_id.clone(),
                    payload: payload.clone(),
                    winner: win.id.clone(),
                    evidence_sha256: win.evidence_sha256.clone(),
                    effective_at: win.effective_at,
                    observed_at: win.observed_at,
                }),
                BranchFactTrace {
                    fact_id,
                    disposition: ResolutionDisposition::Asserted,
                    winner: Some(win.id.clone()),
                    winning_evidence_sha256: Some(win.evidence_sha256.clone()),
                    considered,
                    native_retracted,
                    hypothetical_retracted,
                },
            ),
            AssertionKind::Tombstone => (
                None,
                BranchFactTrace {
                    fact_id,
                    disposition: ResolutionDisposition::Tombstoned,
                    winner: Some(win.id.clone()),
                    winning_evidence_sha256: Some(win.evidence_sha256.clone()),
                    considered,
                    native_retracted,
                    hypothetical_retracted,
                },
            ),
            AssertionKind::Retract { .. } => (
                None,
                BranchFactTrace {
                    fact_id,
                    disposition: ResolutionDisposition::Empty,
                    winner: None,
                    winning_evidence_sha256: None,
                    considered,
                    native_retracted,
                    hypothetical_retracted,
                },
            ),
        },
        None => (
            None,
            BranchFactTrace {
                fact_id,
                disposition: ResolutionDisposition::Empty,
                winner: None,
                winning_evidence_sha256: None,
                considered,
                native_retracted,
                hypothetical_retracted,
            },
        ),
    }
}

/// Verifies a [`CutManifest`] against `root`, scans its committed prefix deterministically,
/// and replays Bronze testimony into resolved Silver rows bound to the cut identity.
///
/// # Errors
///
/// Returns [`ResolveError`] if cut verification, scanning, assertion parsing, or
/// resolution validation fails.
pub fn resolve_verified_cut(
    fs: &impl Filesystem,
    root: &str,
    manifest: &CutManifest,
) -> Result<ResolvedCut, ResolveError> {
    let scanned = scan_verified_cut(fs, root, manifest)?;
    let mut assertions = Vec::with_capacity(scanned.records.len());
    for record in &scanned.records {
        assertions.push(parse_assertion(record)?);
    }
    resolve_assertions(&scanned.cut_id, &assertions)
}
