//! Counterfactual scenario attribution, canonical trace and lineage encoding, and
//! private `ken.branch-receipt/v1` verification (`RFC 13 §3`, `PR03`, `ADR 0004`, `T04`).
//!
//! This module owns five domain-separated G0 canonical contracts (each with no
//! self-digest in its payload, excluding invocation metadata, timing, physical plan,
//! viewer build, and release decision):
//! - [`SCENARIO_VERSION`] (`ken.scenario/v1`): typed scenario identity over
//!   `(baseCutDigest, overlayDigest, resolutionProfileDigest)`, kept strictly separate
//!   from observed provider cut IDs via [`ScenarioDigest`].
//! - [`BRANCH_TRACE_VERSION`] (`ken.branch-trace/v1`): UTF-8 fact-ordered resolution
//!   trace preserving disposition, winner, precedence-ordered candidates, and separate
//!   sorted native and hypothetical exclusions.
//! - [`BRANCH_LINEAGE_VERSION`] (`ken.branch-lineage/v1`): output-ordinal-indexed
//!   sorted unique native evidence references.
//! - [`BRANCH_DELTA_VERSION`] (`ken.branch-delta/v1`): compatible attribution
//!   explanation bound to both outcomes and the explanation version, strictly excluding
//!   the branch receipt's own digest to prevent identity cycles.
//! - [`BRANCH_RECEIPT_VERSION`] (`ken.branch-receipt/v1`): private-by-default
//!   counterfactual branch commitment binding Kind, Parent, Semantics, Evidence, and
//!   Outcome groups without modifying observed `ken.derivation-receipt/v1` receipts.

pub mod adapter;
pub mod codec;
pub mod error;
pub mod verify;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ken_canon::ExactInt;
use ken_compiler::evidence::CanonicalValue;
use ken_exec::{Row, Value};
use ken_history::{
    AssertionId, BranchFactTrace, BranchResolutionTrace, ResolutionDisposition, parse_canonical_seq,
};
use ken_numeric::{ExactBigInt, ExactBigRational};
use serde::{Deserialize, Serialize};

use crate::additive::{
    AdditiveDeltaReport, Contribution, ContributionKind, ContributionReason, GroupReconciliation,
};
use crate::diff::{DeltaError, GrainTransition, TransitionKind};
use crate::nonlinear::{
    AvgDelta, CODE_DECOMPOSITION_UNSUPPORTED, OrderStatDelta, OrderStatKind, RankBoundaryDelta,
};

pub use adapter::{BranchAttributionRequest, BranchDeltaStrategy, attribute_executed_branch};
pub use codec::{
    canonical_branch_delta_jcs, canonical_branch_lineage_jcs, canonical_branch_receipt_jcs,
    canonical_branch_trace_jcs, canonical_resolution_profile_digest_hex, canonical_scenario_jcs,
    compute_branch_delta_digest_hex, compute_branch_lineage_digest_hex,
    compute_branch_receipt_digest, compute_branch_receipt_digest_hex,
    compute_branch_trace_digest_hex, compute_scenario_digest, decode_branch_delta_json,
    decode_branch_lineage_json, decode_branch_receipt_json, decode_branch_trace_json,
    decode_scenario_json,
};
pub use error::BranchReceiptError;
pub use verify::{
    BranchExpectedBindings, BranchVerificationInputs, verify_branch_attribution,
    verify_branch_delta_explanation, verify_branch_lineage, verify_branch_receipt,
    verify_branch_receipt_against_artifacts, verify_branch_receipt_json,
    verify_branch_receipt_with_expected_digest, verify_branch_trace, verify_scenario_identity,
};

/// Wire version tag for canonical counterfactual scenario identities (`RFC 13 §3`).
pub const SCENARIO_VERSION: &str = "ken.scenario/v1";

/// G0 domain separator for canonical counterfactual scenario digests.
pub const SCENARIO_DOMAIN: &str = "ken.scenario/v1";

/// Wire version tag for canonical counterfactual branch resolution traces (`RFC 13 §3`).
pub const BRANCH_TRACE_VERSION: &str = "ken.branch-trace/v1";

/// G0 domain separator for canonical counterfactual branch resolution trace digests.
pub const BRANCH_TRACE_DOMAIN: &str = "ken.branch-trace/v1";

/// Wire version tag for canonical counterfactual branch lineage records (`RFC 13 §3`).
pub const BRANCH_LINEAGE_VERSION: &str = "ken.branch-lineage/v1";

/// G0 domain separator for canonical counterfactual branch lineage digests.
pub const BRANCH_LINEAGE_DOMAIN: &str = "ken.branch-lineage/v1";

/// Wire version tag for canonical counterfactual branch delta explanations (`RFC 13 §3`).
pub const BRANCH_DELTA_VERSION: &str = "ken.branch-delta/v1";

/// G0 domain separator for canonical counterfactual branch delta explanation digests.
pub const BRANCH_DELTA_DOMAIN: &str = "ken.branch-delta/v1";

/// Wire version tag for canonical private counterfactual branch receipts (`RFC 13 §3`).
pub const BRANCH_RECEIPT_VERSION: &str = "ken.branch-receipt/v1";

/// G0 domain separator for canonical private counterfactual branch receipt digests.
pub const BRANCH_RECEIPT_DOMAIN: &str = "ken.branch-receipt/v1";

/// G0 domain separator for canonical resolution profile identity digests.
pub const RESOLUTION_PROFILE_DOMAIN: &str = "ken.resolution-profile/v1";

/// Distinct newtype wrapping a canonical lowercase 64-hex `ken.scenario/v1` digest.
///
/// Typed separately from observed provider cut IDs so hypothetical scenarios can never
/// be mistaken for provider cuts (`RFC 13 §3`, `ADR 0004`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScenarioDigest(String);

impl ScenarioDigest {
    /// Validates and wraps a lowercase 64-hex `ken.scenario/v1` digest.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError::StructuralViolation`] if `hex` is not lowercase 64-hex.
    pub fn new(hex: impl Into<String>) -> Result<Self, BranchReceiptError> {
        let hex = hex.into();
        verify::validate_sha256_hex(&hex, "scenarioDigest")?;
        Ok(Self(hex))
    }

    /// Borrows the canonical lowercase 64-hex digest string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the newtype and returns the inner lowercase 64-hex digest string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for ScenarioDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ScenarioDigest {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Distinct newtype wrapping a canonical lowercase 64-hex `ken.branch-receipt/v1` digest.
///
/// Computed strictly over the 23 semantic fields of [`BranchReceipt`] (no self-digest,
/// no runtime metadata).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BranchReceiptDigest(String);

impl BranchReceiptDigest {
    /// Validates and wraps a lowercase 64-hex `ken.branch-receipt/v1` digest.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError::StructuralViolation`] if `hex` is not lowercase 64-hex.
    pub fn new(hex: impl Into<String>) -> Result<Self, BranchReceiptError> {
        let hex = hex.into();
        verify::validate_sha256_hex(&hex, "branchReceiptDigest")?;
        Ok(Self(hex))
    }

    /// Borrows the canonical lowercase 64-hex digest string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the newtype and returns the inner lowercase 64-hex digest string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for BranchReceiptDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for BranchReceiptDigest {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Canonical `ken.scenario/v1` payload (no self-digest) binding the base cut,
/// assertion overlay, and resolution profile digests (`RFC 13 §3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScenarioIdentity {
    /// Wire version tag (must equal [`SCENARIO_VERSION`]).
    pub version: String,
    /// Lowercase 64-hex digest of the immutable observed baseline provider cut.
    pub base_cut_digest: String,
    /// Lowercase 64-hex digest of the applied `ken.assertion-overlay/v1` payload.
    pub overlay_digest: String,
    /// Lowercase 64-hex digest of the pinned resolution profile.
    pub resolution_profile_digest: String,
}

impl ScenarioIdentity {
    /// Constructs a validated [`ScenarioIdentity`] for `(base_cut_digest, overlay_digest,
    /// resolution_profile_digest)`.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError::StructuralViolation`] if any digest is not lowercase 64-hex.
    pub fn new(
        base_cut_digest: impl Into<String>,
        overlay_digest: impl Into<String>,
        resolution_profile_digest: impl Into<String>,
    ) -> Result<Self, BranchReceiptError> {
        let identity = Self {
            version: SCENARIO_VERSION.to_owned(),
            base_cut_digest: base_cut_digest.into(),
            overlay_digest: overlay_digest.into(),
            resolution_profile_digest: resolution_profile_digest.into(),
        };
        let _ = verify_scenario_identity(&identity)?;
        Ok(identity)
    }
}

/// Wire disposition of a logical fact in [`BranchTraceFactRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchTraceDisposition {
    /// A winning `assert` produced an active Silver row.
    Asserted,
    /// A winning `tombstone` suppressed the active row while retaining evidence.
    Tombstoned,
    /// No eligible assertion remained after applying native and hypothetical exclusions.
    Empty,
}

impl From<ResolutionDisposition> for BranchTraceDisposition {
    fn from(value: ResolutionDisposition) -> Self {
        match value {
            ResolutionDisposition::Asserted => Self::Asserted,
            ResolutionDisposition::Tombstoned => Self::Tombstoned,
            ResolutionDisposition::Empty => Self::Empty,
        }
    }
}

/// Canonical wire representation of a native Parley-vous `(run, seq)` assertion identity
/// inside `ken.branch-trace/v1` (`seq` encoded as canonical decimal text for full `u64`
/// fidelity across JSON/WASM boundaries).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchTraceAssertionRef {
    /// Non-blank, NUL-free native run identifier.
    pub run: String,
    /// Canonical base-10 unsigned 64-bit sequence text (`"0"` or no leading zeros).
    pub seq: String,
}

impl BranchTraceAssertionRef {
    /// Converts a native [`AssertionId`] into a validated [`BranchTraceAssertionRef`].
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError::StructuralViolation`] if `run` is blank or contains NUL.
    pub fn from_assertion_id(id: &AssertionId) -> Result<Self, BranchReceiptError> {
        verify::validate_non_blank_no_nul(&id.run, "assertionRef.run")?;
        Ok(Self {
            run: id.run.clone(),
            seq: id.seq.to_string(),
        })
    }

    /// Parses and returns the canonical numeric `u64` sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError::Overlay`] if `seq` is not canonical decimal `u64` text.
    pub fn seq_u64(&self) -> Result<u64, BranchReceiptError> {
        Ok(parse_canonical_seq(&self.seq)?)
    }

    /// Converts back to a native [`AssertionId`] after validating `run` and `seq`.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError`] if `run` or `seq` is invalid.
    pub fn to_assertion_id(&self) -> Result<AssertionId, BranchReceiptError> {
        verify::validate_non_blank_no_nul(&self.run, "assertionRef.run")?;
        let seq = self.seq_u64()?;
        Ok(AssertionId::new(self.run.clone(), seq))
    }
}

/// Canonical per-fact resolution trace entry inside `ken.branch-trace/v1` (`RFC 13 §3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchTraceFactRecord {
    /// Non-blank, NUL-free UTF-8 logical fact identifier.
    pub fact_id: String,
    /// Final fact disposition (`asserted`, `tombstoned`, or `empty`).
    pub disposition: BranchTraceDisposition,
    /// Winning native assertion identity (`null` iff `disposition == Empty`).
    pub winner: Option<BranchTraceAssertionRef>,
    /// Lowercase 64-hex SHA-256 of the winning Bronze record (`null` iff `disposition == Empty`).
    pub winning_evidence_sha256: Option<String>,
    /// Eligible non-excluded assertions ordered from lowest to highest precedence.
    pub considered: Vec<BranchTraceAssertionRef>,
    /// Assertions excluded by validated native Parley-vous retractions, strictly sorted by
    /// `(UTF-8 run, numeric u64 seq)`.
    pub native_retracted: Vec<BranchTraceAssertionRef>,
    /// Assertions excluded by the hypothetical overlay target set, strictly sorted by
    /// `(UTF-8 run, numeric u64 seq)`.
    pub hypothetical_retracted: Vec<BranchTraceAssertionRef>,
}

/// Canonical `ken.branch-trace/v1` payload (no self-digest) committing to UTF-8
/// fact-ordered branch resolution decisions with separate native and hypothetical
/// exclusion lists (`RFC 13 §3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchTraceRecord {
    /// Wire version tag (must equal [`BRANCH_TRACE_VERSION`]).
    pub version: String,
    /// Non-blank, NUL-free scenario identifier from the applied overlay.
    pub scenario_id: String,
    /// Lowercase 64-hex `ken.assertion-overlay/v1` digest.
    pub overlay_digest: String,
    /// Lowercase 64-hex digest of the immutable observed baseline provider cut.
    pub base_cut_digest: String,
    /// Provider kind (e.g. `"parley-vous"`).
    pub provider: String,
    /// Provider namespace.
    pub namespace: String,
    /// Scoped Silver relation name.
    pub relation: String,
    /// Lowercase 64-hex verified scope digest.
    pub scope_digest: String,
    /// Per-fact trace entries strictly ordered by UTF-8 `factId`.
    pub facts: Vec<BranchTraceFactRecord>,
}

impl BranchTraceRecord {
    /// Encodes a `ken-history` [`BranchResolutionTrace`] into a validated canonical
    /// [`BranchTraceRecord`] (`ken.branch-trace/v1`).
    ///
    /// Sorts facts by UTF-8 `factId` and sorts both exclusion lists by `(UTF-8 run, numeric u64 seq)`
    /// while preserving precedence order in `considered`.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError`] if the trace violates any structural or semantic invariant.
    pub fn from_resolution_trace(
        trace: &BranchResolutionTrace,
    ) -> Result<Self, BranchReceiptError> {
        let mut facts = Vec::with_capacity(trace.facts.len());
        for fact in &trace.facts {
            facts.push(encode_trace_fact(fact)?);
        }
        facts.sort_by(|a, b| a.fact_id.cmp(&b.fact_id));

        let record = Self {
            version: BRANCH_TRACE_VERSION.to_owned(),
            scenario_id: trace.scenario_id.clone(),
            overlay_digest: trace.overlay_digest.clone(),
            base_cut_digest: trace.base_cut_id.clone(),
            provider: trace.provider.clone(),
            namespace: trace.namespace.clone(),
            relation: trace.relation.clone(),
            scope_digest: trace.scope_digest.clone(),
            facts,
        };
        let _ = verify_branch_trace(&record)?;
        Ok(record)
    }
}

fn encode_trace_fact(fact: &BranchFactTrace) -> Result<BranchTraceFactRecord, BranchReceiptError> {
    let winner = match &fact.winner {
        Some(id) => Some(BranchTraceAssertionRef::from_assertion_id(id)?),
        None => None,
    };
    let mut considered = Vec::with_capacity(fact.considered.len());
    for id in &fact.considered {
        considered.push(BranchTraceAssertionRef::from_assertion_id(id)?);
    }
    let mut native_sorted: Vec<AssertionId> = fact.native_retracted.clone();
    native_sorted.sort();
    let mut native_retracted = Vec::with_capacity(native_sorted.len());
    for id in &native_sorted {
        native_retracted.push(BranchTraceAssertionRef::from_assertion_id(id)?);
    }
    let mut hyp_sorted: Vec<AssertionId> = fact.hypothetical_retracted.clone();
    hyp_sorted.sort();
    let mut hypothetical_retracted = Vec::with_capacity(hyp_sorted.len());
    for id in &hyp_sorted {
        hypothetical_retracted.push(BranchTraceAssertionRef::from_assertion_id(id)?);
    }
    Ok(BranchTraceFactRecord {
        fact_id: fact.fact_id.clone(),
        disposition: BranchTraceDisposition::from(fact.disposition),
        winner,
        winning_evidence_sha256: fact.winning_evidence_sha256.clone(),
        considered,
        native_retracted,
        hypothetical_retracted,
    })
}

/// Single output-row lineage entry pairing an output ordinal with its sorted unique
/// native evidence references (`ken.branch-lineage/v1`, `RFC 13 §3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchLineageRowRecord {
    /// Zero-based output row ordinal (`0..rowCount`).
    pub ordinal: usize,
    /// Strictly sorted, deduplicated native evidence references backing this output row.
    pub evidence_refs: Vec<String>,
}

/// Canonical `ken.branch-lineage/v1` payload (no self-digest) pairing every output
/// ordinal with its sorted unique native references (`RFC 13 §3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchLineageRecord {
    /// Wire version tag (must equal [`BRANCH_LINEAGE_VERSION`]).
    pub version: String,
    /// Number of emitted output rows (must equal `rows.len()`).
    pub row_count: usize,
    /// Output row lineage entries strictly ordered by contiguous `ordinal` (`0..rowCount`).
    pub rows: Vec<BranchLineageRowRecord>,
}

impl BranchLineageRecord {
    /// Builds a validated canonical [`BranchLineageRecord`] from ordered output [`Row`]s.
    ///
    /// Sorts and deduplicates each row's native `evidence_refs` so input reference
    /// permutations produce identical canonical bytes and digests.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError`] if any evidence reference is blank or contains NUL.
    pub fn from_rows(rows: &[Row]) -> Result<Self, BranchReceiptError> {
        let mut out = Vec::with_capacity(rows.len());
        for (ordinal, row) in rows.iter().enumerate() {
            let mut refs = BTreeSet::new();
            for ev in &row.evidence_refs {
                verify::validate_non_blank_no_nul(ev, &format!("rows[{ordinal}].evidenceRefs"))?;
                refs.insert(ev.clone());
            }
            out.push(BranchLineageRowRecord {
                ordinal,
                evidence_refs: refs.into_iter().collect(),
            });
        }
        let record = Self {
            version: BRANCH_LINEAGE_VERSION.to_owned(),
            row_count: out.len(),
            rows: out,
        };
        let _ = verify_branch_lineage(&record)?;
        Ok(record)
    }
}

/// Explicit attribution status bound into [`BranchReceipt::delta_status`] (`RFC 13 §3`).
///
/// Governs the nullability of [`BranchReceipt::delta_digest`]: `deltaDigest` MUST be
/// `null` if and only if `deltaStatus == UnsupportedDecomposition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchDeltaStatus {
    /// Compatible attribution explanation produced with value and/or ranking changes.
    Explained,
    /// Compatible attribution retained evidence-only changes at zero numeric delta (`E19`).
    EvidenceOnly,
    /// Compatible attribution confirmed zero value and zero evidence transitions.
    ZeroDelta,
    /// Attribution decomposition is unsupported; both independently valid results are
    /// preserved and `deltaDigest` is `null`.
    UnsupportedDecomposition,
}

impl BranchDeltaStatus {
    /// Returns `true` iff this status requires a non-null `deltaDigest`.
    #[must_use]
    pub const fn requires_delta_digest(self) -> bool {
        !matches!(self, Self::UnsupportedDecomposition)
    }
}

/// Wire classification of a per-grain Silver transition in [`BranchDeltaExplanation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchTransitionKind {
    /// Grain absent on baseline cut, present on branch.
    AbsentToPresent,
    /// Grain present on baseline cut, absent on branch.
    PresentToAbsent,
    /// Grain present on both sides with changed winning fields/values.
    ChangedValue,
    /// Grain present on both sides with identical values and changed winning evidence (`E19`).
    ChangedEvidenceOnly,
}

impl From<TransitionKind> for BranchTransitionKind {
    fn from(value: TransitionKind) -> Self {
        match value {
            TransitionKind::AbsentToPresent => Self::AbsentToPresent,
            TransitionKind::PresentToAbsent => Self::PresentToAbsent,
            TransitionKind::ChangedValue => Self::ChangedValue,
            TransitionKind::ChangedEvidenceOnly => Self::ChangedEvidenceOnly,
        }
    }
}

/// Canonical per-grain Silver transition entry inside [`BranchDeltaExplanation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchSilverTransition {
    /// Canonical grain key string.
    pub grain_key: String,
    /// Transition classification.
    pub kind: BranchTransitionKind,
    /// Sorted, deduplicated baseline winning evidence references.
    pub before_evidence: Vec<String>,
    /// Sorted, deduplicated branch winning evidence references.
    pub after_evidence: Vec<String>,
}

impl From<&GrainTransition> for BranchSilverTransition {
    fn from(t: &GrainTransition) -> Self {
        Self {
            grain_key: t.grain_key.clone(),
            kind: BranchTransitionKind::from(t.kind),
            before_evidence: t.before_evidence.clone(),
            after_evidence: t.after_evidence.clone(),
        }
    }
}

/// G0 tagged exact integer wire encoding (`{"$type":"ken.int/v1","value":"..."}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaggedExactInt {
    /// Canonical G0 type discriminator (`"ken.int/v1"`).
    #[serde(rename = "$type")]
    pub type_tag: String,
    /// Canonical base-10 signed integer string.
    pub value: String,
}

impl TaggedExactInt {
    /// Encodes an [`ExactBigInt`] into its G0 tagged representation.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError::Canon`] if canonical integer validation fails.
    pub fn from_exact_int(value: &ExactBigInt) -> Result<Self, BranchReceiptError> {
        let canonical = ExactInt::parse(&value.to_canonical_string())?;
        Ok(Self {
            type_tag: ken_canon::EXACT_INT_TAG.to_owned(),
            value: canonical.as_str().to_owned(),
        })
    }
}

/// G0 tagged reduced exact rational wire encoding (`{"$type":"ken.rational/v1","num":"...","den":"..."}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaggedExactRational {
    /// Canonical G0 type discriminator (`"ken.rational/v1"`).
    #[serde(rename = "$type")]
    pub type_tag: String,
    /// Canonical reduced numerator string.
    pub num: String,
    /// Canonical positive reduced denominator string.
    pub den: String,
}

impl TaggedExactRational {
    /// Encodes an [`ExactBigRational`] into its G0 tagged representation.
    #[must_use]
    pub fn from_exact_rational(value: &ExactBigRational) -> Self {
        Self {
            type_tag: ken_canon::EXACT_RATIONAL_TAG.to_owned(),
            num: value.num_string(),
            den: value.den_string(),
        }
    }
}

/// Wire direction for an additive contribution inside [`CanonicalAdditiveDelta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalContributionKind {
    /// Positive contribution added to a group.
    Credit,
    /// Negative contribution removed from a group.
    Debit,
    /// Zero numeric delta with changed winning evidence (`E19`).
    EvidenceOnly,
}

impl From<ContributionKind> for CanonicalContributionKind {
    fn from(value: ContributionKind) -> Self {
        match value {
            ContributionKind::Credit => Self::Credit,
            ContributionKind::Debit => Self::Debit,
            ContributionKind::EvidenceOnly => Self::EvidenceOnly,
        }
    }
}

/// Wire semantic reason for an additive contribution inside [`CanonicalAdditiveDelta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalContributionReason {
    /// Grain absent on baseline, eligible on branch.
    NewArrival,
    /// Grain eligible on baseline, absent on branch.
    Removed,
    /// Grain present on both sides; failed `WHERE` on baseline, passed on branch (`E17`).
    WhereEntered,
    /// Grain present on both sides; passed `WHERE` on baseline, failed on branch (`E17`).
    WhereExited,
    /// Debit removed from old group during a group move (`E18`).
    GroupMoveDebit,
    /// Credit added to new group during a group move (`E18`).
    GroupMoveCredit,
    /// Debit of prior value during an in-group correction.
    ValueCorrectedDebit,
    /// Credit of updated value during an in-group correction.
    ValueCorrectedCredit,
    /// Value and group unchanged, winning evidence changed (`E19`).
    EvidenceChanged,
}

impl From<ContributionReason> for CanonicalContributionReason {
    fn from(value: ContributionReason) -> Self {
        match value {
            ContributionReason::NewArrival => Self::NewArrival,
            ContributionReason::Removed => Self::Removed,
            ContributionReason::WhereEntered => Self::WhereEntered,
            ContributionReason::WhereExited => Self::WhereExited,
            ContributionReason::GroupMoveDebit => Self::GroupMoveDebit,
            ContributionReason::GroupMoveCredit => Self::GroupMoveCredit,
            ContributionReason::ValueCorrectedDebit => Self::ValueCorrectedDebit,
            ContributionReason::ValueCorrectedCredit => Self::ValueCorrectedCredit,
            ContributionReason::EvidenceChanged => Self::EvidenceChanged,
        }
    }
}

/// Canonical wire entry for a single signed additive contribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalContribution {
    /// Canonical grain key string.
    pub grain_key: String,
    /// Group key receiving this contribution.
    pub group_key: String,
    /// Direction (`credit`, `debit`, or `evidence_only`).
    pub kind: CanonicalContributionKind,
    /// Semantic cause of the contribution.
    pub reason: CanonicalContributionReason,
    /// Exact signed delta encoded via G0 `ken.int/v1`.
    pub delta: TaggedExactInt,
    /// Strictly sorted, deduplicated native evidence references.
    pub evidence_refs: Vec<String>,
}

/// Canonical wire entry for per-group exact debit/credit reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalGroupReconciliation {
    /// Canonical group key string.
    pub group_key: String,
    /// Baseline group total (`null` when empty/`NULL`, distinct from `0`).
    pub before_total: Option<TaggedExactInt>,
    /// Branch group total (`null` when empty/`NULL`, distinct from `0`).
    pub after_total: Option<TaggedExactInt>,
    /// Exact `after - before` (treating `null` as `0`).
    pub expected_delta: TaggedExactInt,
    /// Exact sum of emitted contributions for this group.
    pub sum_of_contributions: TaggedExactInt,
    /// Must equal `true` when `sum_of_contributions == expected_delta`.
    pub reconciled: bool,
}

/// Canonical wire representation of an [`AdditiveDeltaReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalAdditiveDelta {
    /// Ordered signed contributions.
    pub contributions: Vec<CanonicalContribution>,
    /// Per-group reconciliations strictly sorted by `groupKey`.
    pub group_reconciliations: Vec<CanonicalGroupReconciliation>,
    /// Must equal `true` iff every group reconciled exactly.
    pub all_reconciled: bool,
}

impl CanonicalAdditiveDelta {
    /// Encodes an [`AdditiveDeltaReport`] into its G0 canonical wire structure.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError`] if integer encoding or evidence validation fails.
    pub fn from_report(report: &AdditiveDeltaReport) -> Result<Self, BranchReceiptError> {
        let mut contributions = Vec::with_capacity(report.contributions.len());
        for c in &report.contributions {
            contributions.push(encode_contribution(c)?);
        }
        let mut group_reconciliations = Vec::with_capacity(report.group_reconciliations.len());
        for g in &report.group_reconciliations {
            group_reconciliations.push(encode_group_reconciliation(g)?);
        }
        group_reconciliations.sort_by(|a, b| a.group_key.cmp(&b.group_key));
        Ok(Self {
            contributions,
            group_reconciliations,
            all_reconciled: report.all_reconciled,
        })
    }
}

fn encode_contribution(c: &Contribution) -> Result<CanonicalContribution, BranchReceiptError> {
    let refs: Vec<String> = c
        .evidence_refs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(CanonicalContribution {
        grain_key: c.grain_key.clone(),
        group_key: c.group_key.clone(),
        kind: CanonicalContributionKind::from(c.kind),
        reason: CanonicalContributionReason::from(c.reason),
        delta: TaggedExactInt::from_exact_int(&c.delta)?,
        evidence_refs: refs,
    })
}

fn encode_group_reconciliation(
    g: &GroupReconciliation,
) -> Result<CanonicalGroupReconciliation, BranchReceiptError> {
    let before_total = match &g.before_total {
        Some(v) => Some(TaggedExactInt::from_exact_int(v)?),
        None => None,
    };
    let after_total = match &g.after_total {
        Some(v) => Some(TaggedExactInt::from_exact_int(v)?),
        None => None,
    };
    Ok(CanonicalGroupReconciliation {
        group_key: g.group_key.clone(),
        before_total,
        after_total,
        expected_delta: TaggedExactInt::from_exact_int(&g.expected_delta)?,
        sum_of_contributions: TaggedExactInt::from_exact_int(&g.sum_of_contributions)?,
        reconciled: g.reconciled,
    })
}

/// Canonical wire representation of an [`AvgDelta`] (`AVG` numerator/denominator summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalAvgDelta {
    /// Exact baseline sum.
    pub before_numerator: TaggedExactInt,
    /// Exact baseline non-null count.
    pub before_denominator: TaggedExactInt,
    /// Exact branch sum.
    pub after_numerator: TaggedExactInt,
    /// Exact branch non-null count.
    pub after_denominator: TaggedExactInt,
    /// Exact `after_numerator - before_numerator`.
    pub numerator_delta: TaggedExactInt,
    /// Exact `after_denominator - before_denominator`.
    pub denominator_delta: TaggedExactInt,
    /// Recomputed baseline mean (`null` if denominator is zero).
    pub before_avg: Option<TaggedExactRational>,
    /// Recomputed branch mean (`null` if denominator is zero).
    pub after_avg: Option<TaggedExactRational>,
    /// Always `false`: no fabricated unique per-row attribution.
    pub has_unique_per_row_attribution: bool,
}

impl CanonicalAvgDelta {
    /// Encodes an [`AvgDelta`] into its G0 canonical wire structure.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError`] if integer encoding fails.
    pub fn from_avg_delta(delta: &AvgDelta) -> Result<Self, BranchReceiptError> {
        Ok(Self {
            before_numerator: TaggedExactInt::from_exact_int(&delta.before_numerator)?,
            before_denominator: TaggedExactInt::from_exact_int(&delta.before_denominator)?,
            after_numerator: TaggedExactInt::from_exact_int(&delta.after_numerator)?,
            after_denominator: TaggedExactInt::from_exact_int(&delta.after_denominator)?,
            numerator_delta: TaggedExactInt::from_exact_int(&delta.numerator_delta)?,
            denominator_delta: TaggedExactInt::from_exact_int(&delta.denominator_delta)?,
            before_avg: delta
                .before_avg
                .as_ref()
                .map(TaggedExactRational::from_exact_rational),
            after_avg: delta
                .after_avg
                .as_ref()
                .map(TaggedExactRational::from_exact_rational),
            has_unique_per_row_attribution: delta.has_unique_per_row_attribution,
        })
    }
}

/// Wire order-statistic measure kind (`median`, `min`, or `max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalOrderStatKind {
    /// Exact median.
    Median,
    /// Minimum non-null value.
    Min,
    /// Maximum non-null value.
    Max,
}

impl From<OrderStatKind> for CanonicalOrderStatKind {
    fn from(value: OrderStatKind) -> Self {
        match value {
            OrderStatKind::Median => Self::Median,
            OrderStatKind::Min => Self::Min,
            OrderStatKind::Max => Self::Max,
        }
    }
}

/// Canonical wire representation of an [`OrderStatDelta`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalOrderStatDelta {
    /// Order-statistic kind.
    pub stat: CanonicalOrderStatKind,
    /// Baseline statistic value (`null` when empty).
    pub before_value: Option<CanonicalValue>,
    /// Branch statistic value (`null` when empty).
    pub after_value: Option<CanonicalValue>,
    /// Sorted unique grain keys added to contributors.
    pub added_contributors: Vec<String>,
    /// Sorted unique grain keys removed from contributors.
    pub removed_contributors: Vec<String>,
    /// Sorted unique grain keys present on both sides with changed value.
    pub changed_contributors: Vec<String>,
    /// Always `false`: no fabricated unique per-row attribution (`E20`).
    pub has_unique_per_row_attribution: bool,
}

impl CanonicalOrderStatDelta {
    /// Encodes an [`OrderStatDelta`] into its G0 canonical wire structure.
    ///
    /// # Errors
    ///
    /// Returns [`BranchReceiptError`] if value conversion fails.
    pub fn from_order_stat_delta(delta: &OrderStatDelta) -> Result<Self, BranchReceiptError> {
        let before_value = match &delta.before_value {
            Some(v) => Some(value_to_canonical(v)?),
            None => None,
        };
        let after_value = match &delta.after_value {
            Some(v) => Some(value_to_canonical(v)?),
            None => None,
        };
        Ok(Self {
            stat: CanonicalOrderStatKind::from(delta.stat),
            before_value,
            after_value,
            added_contributors: sorted_unique(&delta.added_contributors),
            removed_contributors: sorted_unique(&delta.removed_contributors),
            changed_contributors: sorted_unique(&delta.changed_contributors),
            has_unique_per_row_attribution: delta.has_unique_per_row_attribution,
        })
    }
}

/// Canonical wire representation of a [`RankBoundaryDelta`] (`LIMIT` entrants/departures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanonicalRankBoundaryDelta {
    /// Configured `LIMIT` boundary.
    pub limit: usize,
    /// Sorted unique keys entering top-`limit`.
    pub entered: Vec<String>,
    /// Sorted unique keys exiting top-`limit`.
    pub exited: Vec<String>,
    /// Sorted unique keys staying in top-`limit` whose position changed.
    pub reordered: Vec<String>,
    /// Ordered baseline top-`limit` ranking.
    pub before_ranking: Vec<String>,
    /// Ordered branch top-`limit` ranking.
    pub after_ranking: Vec<String>,
}

impl From<&RankBoundaryDelta> for CanonicalRankBoundaryDelta {
    fn from(d: &RankBoundaryDelta) -> Self {
        Self {
            limit: d.limit,
            entered: sorted_unique(&d.entered),
            exited: sorted_unique(&d.exited),
            reordered: sorted_unique(&d.reordered),
            before_ranking: d.before_ranking.clone(),
            after_ranking: d.after_ranking.clone(),
        }
    }
}

/// Measure-specific attribution payload inside [`BranchDeltaExplanation`] reusing
/// `ken-delta`'s additive and nonlinear routines (`RFC 13 §3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BranchMeasureAttribution {
    /// Per-grain Silver transition diff only (no aggregate measure).
    SilverOnly,
    /// Exact additive `SUM` reconciliation (`reconcile_additive_sum`).
    AdditiveSum {
        /// Grouping field identifier.
        #[serde(rename = "groupField")]
        group_field: String,
        /// Additive measure field identifier.
        #[serde(rename = "measureField")]
        measure_field: String,
        /// Exact signed debit/credit reconciliation report.
        report: CanonicalAdditiveDelta,
    },
    /// Exact additive `COUNT(*)` reconciliation (`reconcile_additive_count`).
    AdditiveCount {
        /// Grouping field identifier.
        #[serde(rename = "groupField")]
        group_field: String,
        /// Exact signed debit/credit reconciliation report.
        report: CanonicalAdditiveDelta,
    },
    /// Exact `AVG` numerator/denominator summary (`explain_avg_delta`).
    Avg {
        /// Averaged measure field identifier.
        #[serde(rename = "measureField")]
        measure_field: String,
        /// Recomputed exact numerator/denominator and reduced rational means.
        avg: Box<CanonicalAvgDelta>,
    },
    /// Order-statistic (`MEDIAN`/`MIN`/`MAX`) contributor summary (`explain_order_stat_delta`).
    OrderStat {
        /// Measure field identifier.
        #[serde(rename = "measureField")]
        measure_field: String,
        /// Order-statistic summary with `hasUniquePerRowAttribution == false`.
        #[serde(rename = "orderStat")]
        order_stat: CanonicalOrderStatDelta,
    },
    /// `LIMIT` / rank boundary entrants, departures, and reordered items (`explain_rank_boundary_delta`).
    RankBoundary {
        /// Rank boundary membership and ordering diff.
        rank: CanonicalRankBoundaryDelta,
    },
    /// Combined additive `SUM` reconciliation and `LIMIT` / rank boundary delta (e.g. PR03
    /// 15 -> 10 dropping the leader and promoting runner-up 12).
    AdditiveWithRankBoundary {
        /// Grouping field identifier.
        #[serde(rename = "groupField")]
        group_field: String,
        /// Additive measure field identifier.
        #[serde(rename = "measureField")]
        measure_field: String,
        /// Exact signed debit/credit reconciliation report.
        additive: CanonicalAdditiveDelta,
        /// Rank boundary membership and ordering diff.
        rank: CanonicalRankBoundaryDelta,
    },
}

/// Canonical `ken.branch-delta/v1` explanation payload (no self-digest, strictly
/// excluding the branch receipt's own digest to prevent identity cycles; `RFC 13 §3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchDeltaExplanation {
    /// Explanation wire version (must equal [`BRANCH_DELTA_VERSION`]).
    pub version: String,
    /// Lowercase 64-hex `ken.scenario/v1` digest.
    pub scenario_digest: String,
    /// Lowercase 64-hex observed baseline derivation digest.
    pub baseline_derivation_digest: String,
    /// Lowercase 64-hex observed baseline result digest.
    pub baseline_result_digest: String,
    /// Lowercase 64-hex counterfactual branch result digest.
    pub branch_result_digest: String,
    /// Lowercase 64-hex `ken.branch-lineage/v1` digest.
    pub branch_lineage_digest: String,
    /// Per-grain Silver transitions strictly sorted by `grainKey`.
    pub silver_transitions: Vec<BranchSilverTransition>,
    /// Measure-specific additive, nonlinear, or rank boundary attribution.
    pub measure_attribution: BranchMeasureAttribution,
}

/// Structured refusal when attribution decomposition is unsupported for a counterfactual
/// branch (`RFC 13 §3`, `T04`).
///
/// Retains both independently valid baseline and branch outcome commitments without
/// fabricating causal attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchUnsupportedDecomposition {
    /// Stable refusal code (always [`CODE_DECOMPOSITION_UNSUPPORTED`]).
    pub code: String,
    /// Measure or plan construct whose decomposition is unsupported.
    pub measure: String,
    /// Lowercase 64-hex `ken.scenario/v1` digest.
    pub scenario_digest: String,
    /// Lowercase 64-hex observed baseline derivation digest.
    pub baseline_derivation_digest: String,
    /// Lowercase 64-hex observed baseline result digest.
    pub baseline_result_digest: String,
    /// Lowercase 64-hex counterfactual branch result digest.
    pub branch_result_digest: String,
    /// Human-readable explanation of why decomposition was withheld.
    pub reason: String,
}

impl BranchUnsupportedDecomposition {
    /// Constructs a structured unsupported-decomposition refusal retaining both valid outcomes.
    #[must_use]
    pub fn new(
        measure: impl Into<String>,
        scenario_digest: impl Into<String>,
        baseline_derivation_digest: impl Into<String>,
        baseline_result_digest: impl Into<String>,
        branch_result_digest: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
            measure: measure.into(),
            scenario_digest: scenario_digest.into(),
            baseline_derivation_digest: baseline_derivation_digest.into(),
            baseline_result_digest: baseline_result_digest.into(),
            branch_result_digest: branch_result_digest.into(),
            reason: reason.into(),
        }
    }
}

/// Private-by-default canonical `ken.branch-receipt/v1` wire commitment (`RFC 13 §3`,
/// `ADR 0004`, `T04`).
///
/// Contains **exactly** the 23 semantic fields specified by RFC 13 §3 — no self-digest,
/// no invocation metadata, no elapsed timing, no physical plan, no viewer build, and
/// no release decision. Its canonical digest [`BranchReceiptDigest`] is computed via
/// `SHA256("ken.branch-receipt/v1" || 0x00 || JCS(receipt))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BranchReceipt {
    /// Wire version tag (must equal [`BRANCH_RECEIPT_VERSION`]).
    pub version: String,
    /// Counterfactual marker (must equal `true`).
    pub is_counterfactual: bool,
    /// Non-blank, NUL-free scenario identifier from the applied overlay.
    pub scenario_id: String,
    /// Lowercase 64-hex `ken.scenario/v1` digest computed over `(baseCutDigest, overlayDigest,
    /// resolutionProfileDigest)`.
    pub scenario_digest: String,
    /// Lowercase 64-hex `ken.assertion-overlay/v1` digest.
    pub overlay_digest: String,
    /// Lowercase 64-hex `artifactDigest` of the parent bundle/artifact.
    pub parent_artifact_digest: String,
    /// Lowercase 64-hex digest of the immutable observed baseline provider cut.
    pub base_cut_digest: String,
    /// Lowercase 64-hex `derivationDigest` of the observed baseline receipt.
    pub baseline_derivation_digest: String,
    /// Lowercase 64-hex `resultDigest` of the observed baseline output.
    pub baseline_result_digest: String,
    /// Lowercase 64-hex `data-query-ir/v1` digest.
    pub query_ir_digest: String,
    /// Lowercase 64-hex `wesley-data-catalog/v2` base catalog digest.
    pub catalog_digest: String,
    /// Lowercase 64-hex `ken.evidence-catalog/v1` companion catalog digest.
    pub evidence_catalog_digest: String,
    /// Lowercase 64-hex ratified numeric profile digest (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_digest: String,
    /// Execution semantic profile identifier (must equal `"ken.exec/v1"`).
    pub execution_profile: String,
    /// Lowercase 64-hex pinned resolution profile digest.
    pub resolution_profile_digest: String,
    /// Lowercase 64-hex verified `ken.evidence-scope/v1` digest.
    pub scope_digest: String,
    /// Lowercase 64-hex RFC 10 `ken.evidence-footprint/v1` digest for the scenario.
    pub footprint_digest: String,
    /// Lowercase 64-hex RFC 10 `ken.coverage-decision/v1` digest for the scenario.
    pub coverage_decision_digest: String,
    /// Lowercase 64-hex `ken.branch-trace/v1` commitment digest.
    pub resolution_trace_digest: String,
    /// Lowercase 64-hex `ken.branch-lineage/v1` commitment digest.
    pub lineage_digest: String,
    /// Lowercase 64-hex `ken.derivation-result/v1` digest of the branch output rows
    /// (including per-row evidence references).
    pub result_digest: String,
    /// Explicit attribution status governing `deltaDigest` nullability.
    pub delta_status: BranchDeltaStatus,
    /// Lowercase 64-hex `ken.branch-delta/v1` digest, or `null` **if and only if**
    /// `deltaStatus == BranchDeltaStatus::UnsupportedDecomposition`.
    pub delta_digest: Option<String>,
}

impl BranchReceipt {
    /// Returns `true`: `ken.branch-receipt/v1` is private by default and requires an
    /// explicit RFC 12 governed release before external publication.
    #[must_use]
    pub const fn is_private_by_default(&self) -> bool {
        true
    }
}

/// Non-semantic runtime observability metadata attached alongside a [`BranchAttribution`].
///
/// Explicitly excluded from [`BranchReceipt`] and every G0 digest so changing
/// invocation ID, physical plan, elapsed time, cache state, or viewer build never
/// alters branch identity (`RFC 13 §3`, `T04`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BranchReceiptMetadata {
    /// Invocation identifier (excluded from all digests).
    pub invocation_id: String,
    /// Physical execution plan identifier (excluded from all digests).
    pub physical_plan_id: String,
    /// Wall-clock elapsed time in milliseconds (excluded from all digests).
    pub elapsed_ms: u64,
    /// Whether an internal cache was hit (excluded from all digests).
    pub cache_hit: bool,
    /// Optional viewer/engine build identifier (excluded from all digests).
    pub viewer_build: Option<String>,
}

/// Complete separately-typed counterfactual branch attribution returned by
/// [`attribute_executed_branch`] (`RFC 13 §3`, `T04`).
///
/// Never mints an observed `ken.derivation-receipt/v1` for the hypothetical rows.
/// Retains both independently valid `baseline_rows` and `branch_rows` even when
/// attribution decomposition is unsupported (`delta_status == UnsupportedDecomposition`).
#[derive(Debug, Clone, PartialEq)]
pub struct BranchAttribution {
    /// Canonical `ken.scenario/v1` payload.
    pub scenario: ScenarioIdentity,
    /// Typed `ken.scenario/v1` digest (distinct from provider cut IDs).
    pub scenario_digest: ScenarioDigest,
    /// Canonical `ken.branch-trace/v1` record.
    pub trace: BranchTraceRecord,
    /// Canonical `ken.branch-lineage/v1` record.
    pub lineage: BranchLineageRecord,
    /// Compatible `ken.branch-delta/v1` explanation (`None` iff `UnsupportedDecomposition`).
    pub explanation: Option<BranchDeltaExplanation>,
    /// Structured unsupported-decomposition refusal (`Some` iff `UnsupportedDecomposition`).
    pub unsupported: Option<BranchUnsupportedDecomposition>,
    /// Private-by-default `ken.branch-receipt/v1` commitment.
    pub receipt: BranchReceipt,
    /// Typed canonical digest of `receipt` under `ken.branch-receipt/v1`.
    pub receipt_digest: BranchReceiptDigest,
    /// Independently verified baseline output rows (always preserved).
    pub baseline_rows: Vec<Row>,
    /// Counterfactual branch output rows (always preserved).
    pub branch_rows: Vec<Row>,
    /// Non-semantic runtime observability metadata (excluded from all digests).
    pub metadata: BranchReceiptMetadata,
}

pub(crate) fn sorted_unique(items: &[String]) -> Vec<String> {
    items
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) fn value_to_canonical(value: &Value) -> Result<CanonicalValue, BranchReceiptError> {
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => Ok(CanonicalValue::String(s.clone())),
        Value::ExactInt(i) => {
            let exact = ExactInt::parse(&i.to_canonical_string())?;
            Ok(CanonicalValue::ExactInt(exact))
        }
        Value::ExactRational(r) => {
            let wire = serde_json::json!({
                "$type": ken_canon::EXACT_RATIONAL_TAG,
                "num": r.num_string(),
                "den": r.den_string(),
            });
            let rat = ken_canon::decode_exact_rational(&wire)?;
            Ok(CanonicalValue::ExactRational(rat))
        }
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(BranchReceiptError::StructuralViolation {
                    field: "orderStatValue".to_owned(),
                    reason: "non-finite binary64 value cannot be encoded canonically".to_owned(),
                });
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Ok(CanonicalValue::Binary64Finite(normalized))
        }
    }
}

/// Checks whether a map of per-group additive contributions sums to each group's expected delta.
pub(crate) fn aggregate_contribution_totals(
    contributions: &[CanonicalContribution],
    tracker: &mut ken_numeric::ExactTracker,
) -> Result<BTreeMap<String, ExactBigInt>, BranchReceiptError> {
    let mut totals: BTreeMap<String, ExactBigInt> = BTreeMap::new();
    for (idx, c) in contributions.iter().enumerate() {
        if c.delta.type_tag != ken_canon::EXACT_INT_TAG {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("contributions[{idx}].delta.$type"),
                reason: format!(
                    "expected {:?}, found {:?}",
                    ken_canon::EXACT_INT_TAG,
                    c.delta.type_tag
                ),
            });
        }
        let parsed = ExactBigInt::parse_str(&c.delta.value, tracker).map_err(DeltaError::from)?;
        let entry = totals
            .entry(c.group_key.clone())
            .or_insert_with(ExactBigInt::zero);
        *entry = entry.add(&parsed, tracker).map_err(DeltaError::from)?;
    }
    Ok(totals)
}
