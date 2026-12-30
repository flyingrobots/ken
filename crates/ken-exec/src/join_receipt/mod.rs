//! Versioned join derivation receipt codec and verifier (`ken.join-receipt/v1`; `RFC-11` §J05–§J07; `V06`).
//!
//! Binds matched and absent join evidence to ordered typed output rows under a
//! domain-separated `ken.join-receipt/v1` commitment, kept strictly separate from
//! legacy `ken.derivation-receipt/v1` ([`crate::DerivationReceipt`]).
//!
//! Commits to:
//! - `data-query-ir/v2` canonical query digest
//! - Ordered `[left, right]` input [`JoinSubjectBinding`]s
//! - Both pinned catalog identities (`baseCatalogDigest` and `evidenceCatalogDigest`)
//! - Ratified numeric profile (`numericProfileId` + `numericProfileDigest`) and `ken.exec/v2` profile
//! - Declared relationship, join kind, and traversal direction
//! - Audience, population scope, `scopeDigest`, and authorized relation scope
//! - Verified coverage decision, obligations, predicates, key domains, and contracts
//! - Reconstructible match membership (`K` + per-key multiplicities and bag digests)
//! - Explicit observed vs hypothetical scenario subject separation
//! - Ordered typed output rows (`resultDigest` under `ken.join-receipt-result/v1`)
//! - Matched and absent per-row lineage (`lineageDigest` under `ken.join-receipt-lineage/v1`)
//!
//! Explicitly excludes non-semantic [`ExecutionMetadata`] (`invocationId`,
//! `physicalPlanId`, `elapsedMs`, `cacheHit`) from all canonical digests.

pub mod codec;
pub mod error;
pub mod verify;

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{EXACT_RATIONAL_TAG, ExactInt, decode_exact_rational};
use ken_compiler::containment::canonical_segment_rows_digest_hex;
use ken_compiler::evidence::CanonicalValue;
use ken_compiler::{
    CheckedJoinExecutionContext, JOIN_EXECUTION_PROFILE_V2, JoinCoverageBudget, JoinDirection,
    JoinKeyDomainBinding, JoinKeyMultiplicity, JoinKeyTuple, JoinKind, JoinMatchCoverageMode,
    JoinMatchWitness, JoinObligationKind, JoinSubjectBinding, ObligationStatus, QueryIrV2,
    join_match_witness_digest_hex, query_ir_v2_digest_hex, validate_join_match_witness,
};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};
use serde::{Deserialize, Serialize};

use crate::anti_join::{AbsenceBasis, AntiJoinGrainField, AntiJoinOutcome, AntiJoinRowBasis};
use crate::exec::{ExecContext, Value};
use crate::forward_join::{
    ForwardJoinResult, GrainKey, GrainScalar, JoinMatchState, JoinUnmatchedReason,
};
use crate::join_branch::JOIN_BRANCH_ID_PREFIX;
use crate::receipt::ExecutionMetadata;

pub use codec::{
    canonical_join_lineage_digest_hex, canonical_join_receipt_payload_bytes,
    canonical_join_result_digest_hex, compute_join_receipt_digest_hex, decode_join_receipt_json,
    encode_join_receipt_json,
};
pub use error::JoinReceiptError;
pub use verify::{
    verify_join_receipt, verify_join_receipt_against_anti_outcome,
    verify_join_receipt_against_forward_result, verify_join_receipt_against_match_witness,
    verify_join_receipt_json,
};

/// Wire version tag for canonical v2 join receipts (`RFC-11` §J07).
pub const JOIN_RECEIPT_VERSION: &str = "ken.join-receipt/v1";

/// Domain separator for canonical `ken.join-receipt/v1` receipt digests.
pub const JOIN_RECEIPT_DOMAIN: &str = "ken.join-receipt/v1";

/// Domain separator for canonical typed join output value digests (excluding lineage).
pub const JOIN_RECEIPT_RESULT_DOMAIN: &str = "ken.join-receipt-result/v1";

/// Domain separator for canonical matched and absent join lineage digests.
pub const JOIN_RECEIPT_LINEAGE_DOMAIN: &str = "ken.join-receipt-lineage/v1";

/// Explicit subject classification separating actual observed testimony from
/// hypothetical scenario branches (`RFC-11` §J07; `ADR-0004`).
///
/// Only [`Self::Hypothetical`] carries a scenario identity, scenario digest, and
/// baseline join receipt identity; [`Self::Observed`] can never carry scenario fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum JoinReceiptSubjectKind {
    /// Observed testimony resolved directly at the committed provider cut.
    Observed,
    /// Hypothetical scenario branch derived from an immutable observed baseline.
    Hypothetical {
        /// Non-blank, NUL-free scenario identifier.
        #[serde(rename = "scenarioId")]
        scenario_id: String,
        /// Lowercase 64-hex SHA-256 digest of the canonical scenario overlay.
        #[serde(rename = "scenarioDigest")]
        scenario_digest: String,
        /// Lowercase 64-hex SHA-256 `receiptDigest` of the immutable observed baseline join receipt.
        #[serde(rename = "baselineReceiptDigest")]
        baseline_receipt_digest: String,
    },
}

/// Wire obligation status for [`JoinReceiptObligation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinReceiptObligationStatus {
    /// Obligation was positively discharged before execution.
    Established,
    /// Coverage evidence was insufficient (forbidden on a valid receipt).
    RequiresEvidence,
    /// Evidence contradicted the plan or catalog (forbidden on a valid receipt).
    Rejected,
}

/// Discharged join coverage obligation recorded in [`JoinReceiptCoverageBinding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinReceiptObligation {
    /// Exact obligation identifier from the typed v2 join plan.
    pub obligation_id: String,
    /// Obligation kind (`LeftPopulationCoverage` or `AlignedMatchCoverage`).
    pub kind: JoinObligationKind,
    /// Silver relation covered by this obligation.
    pub relation: String,
    /// Admission status (must be [`JoinReceiptObligationStatus::Established`]).
    pub status: JoinReceiptObligationStatus,
    /// Machine-readable reason code (e.g. `"OK_LEFT_COMPLETE"`, `"OK_ALIGNED_MATCH"`).
    pub reason_code: String,
    /// Strictly sorted unique lowercase 64-hex witness digests discharging this obligation.
    pub accepted_witness_digests: Vec<String>,
}

/// Verified coverage decision, contracts, predicates, key domains, and discharged
/// obligations bound into a [`JoinReceipt`] (`RFC-11` §J04, §J07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinReceiptCoverageBinding {
    /// Lowercase 64-hex `ken.join-checked-context/v1` binding digest.
    pub context_binding_digest: String,
    /// Lowercase 64-hex `ken.join-coverage-decision/v1` digest.
    pub decision_digest: String,
    /// Lowercase 64-hex `ken.coverage-witness/v1` digest proving complete left population `L`.
    pub left_witness_digest: String,
    /// Lowercase 64-hex `ken.join-match-witness/v1` digest proving aligned right match population.
    pub match_witness_digest: String,
    /// Lowercase 64-hex `ken.trust-snapshot/v1` digest.
    pub trust_snapshot_digest: String,
    /// Lowercase 64-hex admission policy digest.
    pub admission_policy_digest: String,
    /// Lowercase 64-hex `ken.join-predicate-binding/v1` digest for left local operand filters.
    pub left_predicates_digest: String,
    /// Lowercase 64-hex `ken.join-predicate-binding/v1` digest for right local operand filters.
    pub right_predicates_digest: String,
    /// Ordered key-field, physical-type, and identity-domain bindings.
    pub key_domains: Vec<JoinKeyDomainBinding>,
    /// Lowercase 64-hex `ken.join-key-demand/v1` digest over demanded distinct keys `K`.
    pub demanded_keys_digest: String,
    /// Coverage mode that discharged the right-side match obligation.
    pub coverage_mode: JoinMatchCoverageMode,
    /// Verified row count of the complete filtered left population `L`.
    pub left_filtered_row_count: u64,
    /// Discharged obligations strictly sorted and unique by `obligation_id`.
    pub obligations: Vec<JoinReceiptObligation>,
}

/// Reconstructible match population and per-key multiplicity evidence bound into
/// a [`JoinReceipt`] (`RFC-11` §J04, §J07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinReceiptMatchEvidence {
    /// Stable witness identifier from the verified `ken.join-match-witness/v1`.
    pub witness_id: String,
    /// Exact `AlignedMatchCoverage` obligation identifier discharged by the witness.
    pub obligation_id: String,
    /// Lowercase 64-hex `ken.segment-rows/v1` digest of the verified complete left bag.
    pub left_input_content_digest: String,
    /// Lowercase 64-hex `ken.segment-rows/v1` digest of the complete right relation
    /// (present iff `coverage_mode == FullRightRelation`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_full_content_digest: Option<String>,
    /// Total row count of the complete right relation
    /// (present iff `coverage_mode == FullRightRelation`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_total_row_count: Option<u64>,
    /// Strictly sorted unique per-key observed right multiplicities covering every `k in K`,
    /// including explicit `right_match_count == 0` entries with canonical empty-bag digests.
    pub key_multiplicities: Vec<JoinKeyMultiplicity>,
}

/// Single ordered typed output row committed by [`JoinReceipt::result_digest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinReceiptOutputRow {
    /// Output field values keyed by resolved field ID or unique alias, using G0
    /// canonical wire values (`ken.int/v1`, `ken.rational/v1`, normalized binary64,
    /// string, bool, null).
    pub fields: BTreeMap<String, CanonicalValue>,
}

/// Explicit matched or absent evidence state for a single contributing left row
/// inside a [`JoinReceipt`] (`RFC-11` §J05–§J07).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum JoinReceiptEvidenceState {
    /// Left row matched exactly one qualifying right row at the aligned cut.
    Matched {
        /// Canonical non-null grain of the matched right Silver row.
        #[serde(rename = "rightGrain")]
        right_grain: GrainKey,
    },
    /// Left row had a complete non-null join key whose zero qualifying right matches
    /// were positively established by the verified `ken.join-match-witness/v1`.
    VerifiedAbsence {
        /// Non-null demanded key tuple `k in K`.
        #[serde(rename = "demandedKey")]
        demanded_key: JoinKeyTuple,
        /// Lowercase 64-hex digest of the verified `ken.join-match-witness/v1`.
        #[serde(rename = "matchWitnessDigest")]
        match_witness_digest: String,
        /// Canonical `ken.segment-rows/v1` empty-bag SHA-256 digest for zero matches.
        #[serde(rename = "emptyRightBagDigest")]
        empty_right_bag_digest: String,
    },
    /// Left row had an explicit SQL `NULL` in at least one join key component (all
    /// key columns present; never used for redacted/withheld values).
    NullJoinKey {
        /// Ordered non-empty list of left join key field IDs carrying SQL `NULL`.
        #[serde(rename = "nullKeyFields")]
        null_key_fields: Vec<String>,
    },
}

/// Single contributing left-side grain and its matched or absent evidence state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinReceiptContributor {
    /// Preserved hidden left relation grain (retained even when unprojected).
    pub left_grain: GrainKey,
    /// Explicit matched, verified-absence, or null-key evidence state.
    pub evidence: JoinReceiptEvidenceState,
    /// Sorted, deduplicated native `evidence_refs` from this left Silver row.
    pub left_evidence_refs: Vec<String>,
    /// Sorted, deduplicated native `evidence_refs` from the matched right Silver row
    /// (always empty for `VerifiedAbsence`, `NullJoinKey`, and all `Anti` joins).
    pub right_evidence_refs: Vec<String>,
}

/// Per-output-row matched or absent lineage aligned 1:1 with [`JoinReceipt::rows`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinReceiptRowLineage {
    /// Whether this output row was produced by a grouping/aggregation operator (`Group`).
    pub grouped: bool,
    /// Ordered contributing left grains and their matched/absent evidence states.
    pub contributors: Vec<JoinReceiptContributor>,
    /// Sorted, deduplicated native `evidence_refs` backing this output row.
    pub evidence_refs: Vec<String>,
}

/// Canonical versioned join derivation receipt (`ken.join-receipt/v1`) binding
/// matched and absent join evidence to ordered output rows (`RFC-11` §J05–§J07; `V06`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinReceipt {
    /// Receipt wire version (must equal [`JOIN_RECEIPT_VERSION`]).
    pub version: String,
    /// Canonical SHA-256 hex digest under [`JOIN_RECEIPT_DOMAIN`] binding all semantic fields
    /// (explicitly excluding `metadata`).
    pub receipt_digest: String,
    /// Separate canonical SHA-256 hex digest under [`JOIN_RECEIPT_RESULT_DOMAIN`] committing
    /// to ordered typed output rows and row count (values only, no lineage).
    pub result_digest: String,
    /// Separate canonical SHA-256 hex digest under [`JOIN_RECEIPT_LINEAGE_DOMAIN`] committing
    /// to ordered per-row matched/absent lineage, merged lineage refs, and match evidence.
    pub lineage_digest: String,
    /// Explicit observed vs hypothetical scenario subject classification (`RFC-11` §J07).
    pub subject_kind: JoinReceiptSubjectKind,
    /// Canonical lowercase 64-hex `data-query-ir/v2` digest.
    pub query_ir_digest: String,
    /// Ordered `[left, right]` input subject bindings.
    pub ordered_subjects: [JoinSubjectBinding; 2],
    /// Lowercase 64-hex digest of the pinned `wesley-data-catalog/v2` base catalog.
    pub base_catalog_digest: String,
    /// Lowercase 64-hex digest of the pinned `ken.evidence-catalog/v1` companion catalog.
    pub evidence_catalog_digest: String,
    /// Ratified numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_id: String,
    /// Canonical lowercase 64-hex SHA-256 digest of the numeric profile semantics.
    pub numeric_profile_digest: String,
    /// Execution semantic profile identifier (must equal `"ken.exec/v2"`).
    pub execution_profile: String,
    /// Declared relationship name from `ken.evidence-catalog/v1`.
    pub relationship: String,
    /// Executed join kind (`inner`, `left`, or `anti`).
    pub join_kind: JoinKind,
    /// Executed traversal direction (`forward` or `reverse`).
    pub direction: JoinDirection,
    /// Entitled audience bound at admission.
    pub audience: String,
    /// Population scope descriptor hashed into `scope_digest`.
    pub population_scope: String,
    /// Canonical lowercase 64-hex `ken.evidence-scope/v1` digest.
    pub scope_digest: String,
    /// Sorted, deduplicated authorized Silver relation scopes.
    pub authorized_scope: Vec<String>,
    /// Verified v2 join coverage decision, obligations, predicates, key domains, and contracts.
    pub coverage: JoinReceiptCoverageBinding,
    /// Reconstructible match membership and per-key multiplicity evidence (`K` + bag digests).
    pub match_evidence: JoinReceiptMatchEvidence,
    /// Number of emitted output rows (must equal `rows.len()` and `row_lineages.len()`).
    pub row_count: usize,
    /// Ordered typed output rows in canonical G0 wire encoding.
    pub rows: Vec<JoinReceiptOutputRow>,
    /// Ordered per-row matched or absent lineage aligned 1:1 with `rows`.
    pub row_lineages: Vec<JoinReceiptRowLineage>,
    /// Sorted, deduplicated union of all native evidence references across `row_lineages`.
    pub lineage_refs: Vec<String>,
    /// Non-semantic invocation observability metadata (explicitly excluded from `receipt_digest`).
    pub metadata: ExecutionMetadata,
}

/// Explicit classification comparing two verified [`JoinReceipt`]s across output values,
/// matched/absent lineage, and full receipt identity (`RFC-11` §J07; `V06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JoinReceiptComparisonKind {
    /// Output values, matched/absent lineage, and full receipt identity are all identical.
    Identical,
    /// Ordered output values match (`result_digest` equal), but matched/absent lineage or
    /// evidence differs (`lineage_digest` or `receipt_digest` differs).
    EqualValuesDistinctEvidence,
    /// Ordered output values themselves differ (`result_digest` differs).
    ValuesDiffer,
}

/// Structured comparison verdict between two verified [`JoinReceipt`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinReceiptComparison {
    /// High-level semantic classification.
    pub kind: JoinReceiptComparisonKind,
    /// Whether `result_digest` matches (equal ordered typed output values).
    pub result_digests_equal: bool,
    /// Whether `lineage_digest` matches (equal matched/absent lineage and match evidence).
    pub lineage_digests_equal: bool,
    /// Whether `receipt_digest` matches (equal full join receipt commitment).
    pub receipt_digests_equal: bool,
    /// Left receipt canonical digest.
    pub left_receipt_digest: String,
    /// Right receipt canonical digest.
    pub right_receipt_digest: String,
}

/// Explicit hypothetical scenario binding paired with the immutable observed baseline
/// join receipt (`RFC-11` §J07; `V07`).
#[derive(Debug, Clone, Copy)]
pub struct HypotheticalJoinReceiptBinding<'a> {
    /// Non-blank, NUL-free scenario identifier from `ken.assertion-overlay/v1`.
    pub scenario_id: &'a str,
    /// Lowercase 64-hex SHA-256 `ken.scenario/v1` scenario identity digest.
    pub scenario_digest: &'a str,
    /// Immutable observed baseline `ken.join-receipt/v1` receipt this branch derives from.
    pub baseline_receipt: &'a JoinReceipt,
}

/// Emits a verified observed [`JoinReceipt`] (`ken.join-receipt/v1`) for a completed
/// bounded forward `Inner` or `Left` join execution (`V04` + `V06`).
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if admission context, match witness, query IR, scopes,
/// or forward join rows fail consistency or canonical encoding checks.
pub fn emit_forward_join_receipt(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    ir: &QueryIrV2,
    exec_ctx: &ExecContext,
    result: &ForwardJoinResult,
    metadata: ExecutionMetadata,
) -> Result<JoinReceipt, JoinReceiptError> {
    let validated = validate_forward_emission_inputs(checked, match_witness, ir, exec_ctx, result)?;
    let built = build_forward_receipt_rows(result, &validated.normalized_witness)?;
    seal_join_receipt(
        checked,
        &validated.normalized_witness,
        JoinReceiptSubjectKind::Observed,
        validated.numeric_profile_id,
        validated.numeric_profile_digest,
        built,
        metadata,
    )
}

/// Emits a verified hypothetical [`JoinReceipt`] (`ken.join-receipt/v1`) for a completed
/// bounded forward `Inner` or `Left` join scenario branch (`RFC-11` §J07; `V07`).
///
/// Binds [`JoinReceiptSubjectKind::Hypothetical`] to the scenario identity and immutable
/// observed baseline receipt while verifying that the baseline is observed, matches all
/// static/cut/catalog/scope contracts, and carries a distinct `branch_id`.
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if admission context, match witness, query IR, scopes,
/// baseline receipt, hypothetical scenario binding, or forward join rows fail checks.
pub fn emit_hypothetical_forward_join_receipt(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    ir: &QueryIrV2,
    exec_ctx: &ExecContext,
    result: &ForwardJoinResult,
    binding: HypotheticalJoinReceiptBinding<'_>,
    metadata: ExecutionMetadata,
) -> Result<JoinReceipt, JoinReceiptError> {
    let validated = validate_forward_emission_inputs(checked, match_witness, ir, exec_ctx, result)?;
    let subject_kind = validate_hypothetical_binding(
        checked,
        &validated.numeric_profile_id,
        &validated.numeric_profile_digest,
        binding,
    )?;
    let built = build_forward_receipt_rows(result, &validated.normalized_witness)?;
    seal_join_receipt(
        checked,
        &validated.normalized_witness,
        subject_kind,
        validated.numeric_profile_id,
        validated.numeric_profile_digest,
        built,
        metadata,
    )
}

/// Emits a verified observed [`JoinReceipt`] (`ken.join-receipt/v1`) for a completed
/// bounded `Anti` join execution (`V05` + `V06`).
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if admission context, match witness, query IR, scopes,
/// or anti-join output rows fail consistency or canonical encoding checks.
pub fn emit_anti_join_receipt(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    ir: &QueryIrV2,
    exec_ctx: &ExecContext,
    outcome: &AntiJoinOutcome,
    metadata: ExecutionMetadata,
) -> Result<JoinReceipt, JoinReceiptError> {
    let validated = validate_anti_emission_inputs(checked, match_witness, ir, exec_ctx, outcome)?;
    let built = build_anti_receipt_rows(checked, outcome, &validated.normalized_witness)?;
    seal_join_receipt(
        checked,
        &validated.normalized_witness,
        JoinReceiptSubjectKind::Observed,
        validated.numeric_profile_id,
        validated.numeric_profile_digest,
        built,
        metadata,
    )
}

/// Emits a verified hypothetical [`JoinReceipt`] (`ken.join-receipt/v1`) for a completed
/// bounded `Anti` join scenario branch (`RFC-11` §J07; `V07`).
///
/// Binds [`JoinReceiptSubjectKind::Hypothetical`] to the scenario identity and immutable
/// observed baseline receipt while verifying that the baseline is observed, matches all
/// static/cut/catalog/scope contracts, and carries a distinct `branch_id`.
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if admission context, match witness, query IR, scopes,
/// baseline receipt, hypothetical scenario binding, or anti-join rows fail checks.
pub fn emit_hypothetical_anti_join_receipt(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    ir: &QueryIrV2,
    exec_ctx: &ExecContext,
    outcome: &AntiJoinOutcome,
    binding: HypotheticalJoinReceiptBinding<'_>,
    metadata: ExecutionMetadata,
) -> Result<JoinReceipt, JoinReceiptError> {
    let validated = validate_anti_emission_inputs(checked, match_witness, ir, exec_ctx, outcome)?;
    let subject_kind = validate_hypothetical_binding(
        checked,
        &validated.numeric_profile_id,
        &validated.numeric_profile_digest,
        binding,
    )?;
    let built = build_anti_receipt_rows(checked, outcome, &validated.normalized_witness)?;
    seal_join_receipt(
        checked,
        &validated.normalized_witness,
        subject_kind,
        validated.numeric_profile_id,
        validated.numeric_profile_digest,
        built,
        metadata,
    )
}

/// Verifies both receipts fail-closed and compares their output values, lineage commitments,
/// and full receipt identities (`RFC-11` §J07; `V06`).
///
/// # Errors
///
/// Returns [`JoinReceiptError`] if either `left` or `right` fails [`verify_join_receipt`].
pub fn compare_join_receipts(
    left: &JoinReceipt,
    right: &JoinReceipt,
) -> Result<JoinReceiptComparison, JoinReceiptError> {
    verify_join_receipt(left)?;
    verify_join_receipt(right)?;

    let result_digests_equal = left.result_digest == right.result_digest;
    let lineage_digests_equal = left.lineage_digest == right.lineage_digest;
    let receipt_digests_equal = left.receipt_digest == right.receipt_digest;

    let kind = if !result_digests_equal {
        JoinReceiptComparisonKind::ValuesDiffer
    } else if lineage_digests_equal && receipt_digests_equal {
        JoinReceiptComparisonKind::Identical
    } else {
        JoinReceiptComparisonKind::EqualValuesDistinctEvidence
    };

    Ok(JoinReceiptComparison {
        kind,
        result_digests_equal,
        lineage_digests_equal,
        receipt_digests_equal,
        left_receipt_digest: left.receipt_digest.clone(),
        right_receipt_digest: right.receipt_digest.clone(),
    })
}

struct ValidatedEmissionInputs {
    normalized_witness: JoinMatchWitness,
    numeric_profile_id: String,
    numeric_profile_digest: String,
}

fn validate_common_emission_inputs(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    ir: &QueryIrV2,
    exec_ctx: &ExecContext,
) -> Result<ValidatedEmissionInputs, JoinReceiptError> {
    if ir.execution_profile != JOIN_EXECUTION_PROFILE_V2 {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: format!(
                "join receipt requires execution profile {:?}, found {:?}",
                JOIN_EXECUTION_PROFILE_V2, ir.execution_profile
            ),
        });
    }
    let observed_ir_digest =
        query_ir_v2_digest_hex(ir).map_err(|err| JoinReceiptError::EmissionMismatch {
            detail: format!("failed to digest QueryIrV2: {err}"),
        })?;
    if observed_ir_digest != checked.query_ir_digest() {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "QueryIrV2 digest disagreed with CheckedJoinExecutionContext".to_owned(),
        });
    }
    let normalized_witness =
        validate_join_match_witness(match_witness, &JoinCoverageBudget::DEFAULT).map_err(
            |err| JoinReceiptError::EmissionMismatch {
                detail: format!("match witness failed validation: {err}"),
            },
        )?;
    let witness_digest =
        join_match_witness_digest_hex(&normalized_witness, &JoinCoverageBudget::DEFAULT).map_err(
            |err| JoinReceiptError::Codec {
                detail: format!("failed to digest match witness: {err}"),
            },
        )?;
    if witness_digest != checked.match_witness_digest() {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "JoinMatchWitness digest disagreed with CheckedJoinExecutionContext".to_owned(),
        });
    }
    if exec_ctx.authorized_scopes != *checked.authorized_relations() {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "ExecContext authorized scopes disagreed with CheckedJoinExecutionContext"
                .to_owned(),
        });
    }
    let profile = match ir.numeric_profile.as_str() {
        EXACT_PROFILE_ID => NumericProfile::ExactV1,
        KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
        other => {
            return Err(JoinReceiptError::EmissionMismatch {
                detail: format!("unsupported numeric profile {other:?}"),
            });
        }
    };
    let profile_digest = profile_digest_hex(profile).map_err(|err| JoinReceiptError::Codec {
        detail: format!("failed to compute numeric profile digest: {err}"),
    })?;
    if normalized_witness.numeric_profile_id != profile.id()
        || normalized_witness.numeric_profile_digest != profile_digest
    {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "numeric profile disagreed with JoinMatchWitness".to_owned(),
        });
    }
    Ok(ValidatedEmissionInputs {
        normalized_witness,
        numeric_profile_id: profile.id().to_owned(),
        numeric_profile_digest: profile_digest,
    })
}

fn validate_forward_emission_inputs(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    ir: &QueryIrV2,
    exec_ctx: &ExecContext,
    result: &ForwardJoinResult,
) -> Result<ValidatedEmissionInputs, JoinReceiptError> {
    let validated = validate_common_emission_inputs(checked, match_witness, ir, exec_ctx)?;
    if !matches!(result.kind, JoinKind::Inner | JoinKind::Left)
        || result.direction != JoinDirection::Forward
    {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: format!(
                "forward join receipt requires Forward Inner or Left join, found {:?} {:?}",
                result.direction, result.kind
            ),
        });
    }
    if result.query_ir_digest != checked.query_ir_digest()
        || result.context_binding_digest != checked.binding_digest()
        || result.left_witness_digest != checked.left_witness_digest()
        || result.match_witness_digest != checked.match_witness_digest()
        || result.relationship != checked.typed_plan().relationship()
        || result.kind != checked.typed_plan().kind()
        || result.direction != checked.typed_plan().direction()
    {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "ForwardJoinResult bindings disagreed with CheckedJoinExecutionContext"
                .to_owned(),
        });
    }
    Ok(validated)
}

fn validate_anti_emission_inputs(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    ir: &QueryIrV2,
    exec_ctx: &ExecContext,
    outcome: &AntiJoinOutcome,
) -> Result<ValidatedEmissionInputs, JoinReceiptError> {
    let validated = validate_common_emission_inputs(checked, match_witness, ir, exec_ctx)?;
    if checked.typed_plan().kind() != JoinKind::Anti {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: format!(
                "anti-join receipt requires JoinKind::Anti, found {:?}",
                checked.typed_plan().kind()
            ),
        });
    }
    if outcome.query_ir_digest != checked.query_ir_digest()
        || outcome.context_binding_digest != checked.binding_digest()
        || outcome.match_witness_digest != checked.match_witness_digest()
        || outcome.relationship != checked.typed_plan().relationship()
        || outcome.direction != checked.typed_plan().direction()
    {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "AntiJoinOutcome bindings disagreed with CheckedJoinExecutionContext"
                .to_owned(),
        });
    }
    Ok(validated)
}

fn validate_hypothetical_binding(
    checked: &CheckedJoinExecutionContext,
    numeric_profile_id: &str,
    numeric_profile_digest: &str,
    binding: HypotheticalJoinReceiptBinding<'_>,
) -> Result<JoinReceiptSubjectKind, JoinReceiptError> {
    verify_join_receipt(binding.baseline_receipt)?;
    if binding.baseline_receipt.subject_kind != JoinReceiptSubjectKind::Observed {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "hypothetical join branch must derive from an observed baseline JoinReceipt"
                .to_owned(),
        });
    }
    if binding.scenario_id.trim().is_empty() || binding.scenario_id.contains('\0') {
        return Err(JoinReceiptError::StructuralViolation {
            field: "subjectKind.scenarioId".to_owned(),
            reason: "scenarioId must be non-blank and NUL-free".to_owned(),
        });
    }
    if binding.scenario_digest.len() != 64
        || !binding
            .scenario_digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(JoinReceiptError::StructuralViolation {
            field: "subjectKind.scenarioDigest".to_owned(),
            reason: "scenarioDigest must be lowercase 64-hex SHA-256".to_owned(),
        });
    }

    let base = binding.baseline_receipt;
    let expected_authorized_scope: Vec<String> =
        checked.authorized_relations().iter().cloned().collect();
    if base.query_ir_digest != checked.query_ir_digest()
        || base.base_catalog_digest != checked.catalog_pair().base_catalog_digest()
        || base.evidence_catalog_digest != checked.catalog_pair().evidence_catalog_digest()
        || base.numeric_profile_id != numeric_profile_id
        || base.numeric_profile_digest != numeric_profile_digest
        || base.execution_profile != JOIN_EXECUTION_PROFILE_V2
        || base.relationship != checked.typed_plan().relationship()
        || base.join_kind != checked.typed_plan().kind()
        || base.direction != checked.typed_plan().direction()
        || base.audience != checked.audience()
        || base.population_scope != checked.population_scope()
        || base.scope_digest != checked.scope_digest()
        || base.authorized_scope != expected_authorized_scope
    {
        return Err(JoinReceiptError::EmissionMismatch {
            detail: "baseline JoinReceipt contract headers disagreed with branch context"
                .to_owned(),
        });
    }

    let expected_branch_id = format!("{JOIN_BRANCH_ID_PREFIX}{}", binding.scenario_digest);
    for (base_subj, branch_subj) in [
        (&base.ordered_subjects[0], checked.left_subject()),
        (&base.ordered_subjects[1], checked.right_subject()),
    ] {
        if base_subj.relation != branch_subj.relation
            || base_subj.layer != branch_subj.layer
            || base_subj.provider_kind != branch_subj.provider_kind
            || base_subj.namespace != branch_subj.namespace
            || base_subj.native_cut_digest != branch_subj.native_cut_digest
            || base_subj.cut_timestamp != branch_subj.cut_timestamp
            || base_subj.resolver_version != branch_subj.resolver_version
        {
            return Err(JoinReceiptError::EmissionMismatch {
                detail: "baseline JoinReceipt ordered subjects disagreed with branch cut binding"
                    .to_owned(),
            });
        }
        if base_subj.branch_id == branch_subj.branch_id {
            return Err(JoinReceiptError::EmissionMismatch {
                detail:
                    "hypothetical join branch must carry a distinct branchId from observed baseline"
                        .to_owned(),
            });
        }
        if branch_subj.branch_id != expected_branch_id {
            return Err(JoinReceiptError::EmissionMismatch {
                detail: format!(
                    "hypothetical join branchId {:?} must equal {expected_branch_id:?}",
                    branch_subj.branch_id
                ),
            });
        }
        if binding.scenario_digest == branch_subj.native_cut_digest {
            return Err(JoinReceiptError::StructuralViolation {
                field: "subjectKind.scenarioDigest".to_owned(),
                reason: "hypothetical scenarioDigest must not equal nativeCutDigest".to_owned(),
            });
        }
    }

    Ok(JoinReceiptSubjectKind::Hypothetical {
        scenario_id: binding.scenario_id.to_owned(),
        scenario_digest: binding.scenario_digest.to_owned(),
        baseline_receipt_digest: base.receipt_digest.clone(),
    })
}

pub(crate) struct BuiltReceiptRows {
    pub(crate) rows: Vec<JoinReceiptOutputRow>,
    pub(crate) row_lineages: Vec<JoinReceiptRowLineage>,
    pub(crate) lineage_refs: Vec<String>,
}

fn seal_join_receipt(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    subject_kind: JoinReceiptSubjectKind,
    numeric_profile_id: String,
    numeric_profile_digest: String,
    built: BuiltReceiptRows,
    metadata: ExecutionMetadata,
) -> Result<JoinReceipt, JoinReceiptError> {
    let BuiltReceiptRows {
        rows,
        row_lineages,
        lineage_refs,
    } = built;
    let obligations = build_receipt_obligations(checked);
    let coverage = JoinReceiptCoverageBinding {
        context_binding_digest: checked.binding_digest().to_owned(),
        decision_digest: checked.decision_digest().to_owned(),
        left_witness_digest: checked.left_witness_digest().to_owned(),
        match_witness_digest: checked.match_witness_digest().to_owned(),
        trust_snapshot_digest: checked.trust_snapshot_digest().to_owned(),
        admission_policy_digest: checked.admission_policy_digest().to_owned(),
        left_predicates_digest: checked.left_predicates_digest().to_owned(),
        right_predicates_digest: checked.right_predicates_digest().to_owned(),
        key_domains: checked.key_domains().to_vec(),
        demanded_keys_digest: checked.demanded_keys_digest().to_owned(),
        coverage_mode: checked.coverage_mode(),
        left_filtered_row_count: checked.left_filtered_row_count(),
        obligations,
    };
    let match_evidence = JoinReceiptMatchEvidence {
        witness_id: match_witness.witness_id.clone(),
        obligation_id: match_witness.obligation_id.clone(),
        left_input_content_digest: match_witness.left_input_content_digest.clone(),
        right_full_content_digest: match_witness.right_full_content_digest.clone(),
        right_total_row_count: match_witness.right_total_row_count,
        key_multiplicities: match_witness.key_multiplicities.clone(),
    };

    let result_digest = canonical_join_result_digest_hex(&rows)?;
    let lineage_digest =
        canonical_join_lineage_digest_hex(&row_lineages, &lineage_refs, &match_evidence)?;
    let row_count = rows.len();

    let mut receipt = JoinReceipt {
        version: JOIN_RECEIPT_VERSION.to_owned(),
        receipt_digest: String::new(),
        result_digest,
        lineage_digest,
        subject_kind,
        query_ir_digest: checked.query_ir_digest().to_owned(),
        ordered_subjects: [
            checked.left_subject().clone(),
            checked.right_subject().clone(),
        ],
        base_catalog_digest: checked.catalog_pair().base_catalog_digest().to_owned(),
        evidence_catalog_digest: checked.catalog_pair().evidence_catalog_digest().to_owned(),
        numeric_profile_id,
        numeric_profile_digest,
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
        relationship: checked.typed_plan().relationship().to_owned(),
        join_kind: checked.typed_plan().kind(),
        direction: checked.typed_plan().direction(),
        audience: checked.audience().to_owned(),
        population_scope: checked.population_scope().to_owned(),
        scope_digest: checked.scope_digest().to_owned(),
        authorized_scope: checked.authorized_relations().iter().cloned().collect(),
        coverage,
        match_evidence,
        row_count,
        rows,
        row_lineages,
        lineage_refs,
        metadata,
    };
    receipt.receipt_digest = compute_join_receipt_digest_hex(&receipt)?;
    verify_join_receipt(&receipt)?;
    Ok(receipt)
}

pub(crate) fn build_receipt_obligations(
    checked: &CheckedJoinExecutionContext,
) -> Vec<JoinReceiptObligation> {
    let mut obligations = Vec::with_capacity(checked.obligations().len());
    for obl in checked.obligations() {
        let status = match obl.status {
            ObligationStatus::Established => JoinReceiptObligationStatus::Established,
            ObligationStatus::RequiresEvidence => JoinReceiptObligationStatus::RequiresEvidence,
            ObligationStatus::Rejected => JoinReceiptObligationStatus::Rejected,
        };
        let mut witnesses = obl.accepted_witness_digests.clone();
        witnesses.sort();
        witnesses.dedup();
        obligations.push(JoinReceiptObligation {
            obligation_id: obl.obligation_id.clone(),
            kind: obl.kind.clone(),
            relation: obl.relation.clone(),
            status,
            reason_code: obl.reason_code.clone(),
            accepted_witness_digests: witnesses,
        });
    }
    obligations.sort_by(|a, b| a.obligation_id.cmp(&b.obligation_id));
    obligations
}

pub(crate) fn build_forward_receipt_rows(
    result: &ForwardJoinResult,
    match_witness: &JoinMatchWitness,
) -> Result<BuiltReceiptRows, JoinReceiptError> {
    let (empty_bag_digest, _) =
        canonical_segment_rows_digest_hex(&[]).map_err(|err| JoinReceiptError::Codec {
            detail: format!("failed to compute empty-bag digest: {err}"),
        })?;
    let witness_keys: BTreeMap<&JoinKeyTuple, (u64, &str)> = match_witness
        .key_multiplicities
        .iter()
        .map(|m| (&m.key, (m.right_match_count, m.right_bag_digest.as_str())))
        .collect();

    let mut out_rows = Vec::with_capacity(result.rows.len());
    let mut out_lineages = Vec::with_capacity(result.rows.len());
    let mut all_refs = BTreeSet::new();

    for row in &result.rows {
        let fields = convert_row_fields(&row.fields)?;
        out_rows.push(JoinReceiptOutputRow { fields });

        let grouped = row.match_state.is_none();
        let mut contributors = Vec::with_capacity(row.lineage.len());
        let mut row_ref_set = BTreeSet::new();
        for entry in &row.lineage {
            let evidence = match &entry.match_state {
                JoinMatchState::Matched { right_grain } => JoinReceiptEvidenceState::Matched {
                    right_grain: right_grain.clone(),
                },
                JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::NullJoinKey { null_fields },
                } => JoinReceiptEvidenceState::NullJoinKey {
                    null_key_fields: null_fields.clone(),
                },
                JoinMatchState::Unmatched {
                    reason:
                        JoinUnmatchedReason::VerifiedAbsence {
                            demanded_key,
                            match_witness_digest,
                        },
                } => {
                    let Some(&(count, bag_digest)) = witness_keys.get(demanded_key) else {
                        return Err(JoinReceiptError::EvidenceMismatch {
                            field: "rowLineages.evidence.demandedKey".to_owned(),
                            reason:
                                "forward VerifiedAbsence key is absent from supplied JoinMatchWitness"
                                    .to_owned(),
                        });
                    };
                    if count != 0 || bag_digest != empty_bag_digest {
                        return Err(JoinReceiptError::EvidenceMismatch {
                            field: "rowLineages.evidence.demandedKey".to_owned(),
                            reason: "forward VerifiedAbsence key is not a witnessed zero-match"
                                .to_owned(),
                        });
                    }
                    JoinReceiptEvidenceState::VerifiedAbsence {
                        demanded_key: demanded_key.clone(),
                        match_witness_digest: match_witness_digest.clone(),
                        empty_right_bag_digest: bag_digest.to_owned(),
                    }
                }
            };
            let left_refs = sorted_unique(&entry.left_evidence_refs);
            let right_refs = sorted_unique(&entry.right_evidence_refs);
            row_ref_set.extend(left_refs.iter().cloned());
            row_ref_set.extend(right_refs.iter().cloned());
            contributors.push(JoinReceiptContributor {
                left_grain: entry.left_grain.clone(),
                evidence,
                left_evidence_refs: left_refs,
                right_evidence_refs: right_refs,
            });
        }
        contributors.sort_by(|a, b| a.left_grain.cmp(&b.left_grain));
        let evidence_refs: Vec<String> = row_ref_set.into_iter().collect();
        all_refs.extend(evidence_refs.iter().cloned());
        out_lineages.push(JoinReceiptRowLineage {
            grouped,
            contributors,
            evidence_refs,
        });
    }

    Ok(BuiltReceiptRows {
        rows: out_rows,
        row_lineages: out_lineages,
        lineage_refs: all_refs.into_iter().collect(),
    })
}

pub(crate) fn build_anti_receipt_rows(
    checked: &CheckedJoinExecutionContext,
    outcome: &AntiJoinOutcome,
    match_witness: &JoinMatchWitness,
) -> Result<BuiltReceiptRows, JoinReceiptError> {
    let (empty_bag_digest, _) =
        canonical_segment_rows_digest_hex(&[]).map_err(|err| JoinReceiptError::Codec {
            detail: format!("failed to compute empty-bag digest: {err}"),
        })?;
    let witness_keys: BTreeMap<&JoinKeyTuple, (u64, &str)> = match_witness
        .key_multiplicities
        .iter()
        .map(|m| (&m.key, (m.right_match_count, m.right_bag_digest.as_str())))
        .collect();

    let mut out_rows = Vec::with_capacity(outcome.rows.len());
    let mut out_lineages = Vec::with_capacity(outcome.rows.len());
    let mut all_refs = BTreeSet::new();

    for row in &outcome.rows {
        let fields = convert_row_fields(&row.fields)?;
        out_rows.push(JoinReceiptOutputRow { fields });

        let row_refs = sorted_unique(&row.evidence_refs);
        all_refs.extend(row_refs.iter().cloned());

        let (grouped, contributors) = match &row.absence {
            AntiJoinRowBasis::Row { left_grain, basis } => {
                let grain_key = anti_grain_to_grain_key(left_grain)?;
                let evidence = convert_anti_absence_basis(
                    checked,
                    match_witness,
                    basis,
                    &witness_keys,
                    &empty_bag_digest,
                )?;
                (
                    false,
                    vec![JoinReceiptContributor {
                        left_grain: grain_key,
                        evidence,
                        left_evidence_refs: row_refs.clone(),
                        right_evidence_refs: Vec::new(),
                    }],
                )
            }
            AntiJoinRowBasis::Grouped {
                contributing_grains,
                bases,
            } => {
                if contributing_grains.len() != bases.len() {
                    return Err(JoinReceiptError::EmissionMismatch {
                        detail:
                            "grouped anti-join row has mismatched contributing_grains and bases"
                                .to_owned(),
                    });
                }
                let mut contributors = Vec::with_capacity(contributing_grains.len());
                for (grain, basis) in contributing_grains.iter().zip(bases) {
                    let grain_key = anti_grain_to_grain_key(grain)?;
                    let evidence = convert_anti_absence_basis(
                        checked,
                        match_witness,
                        basis,
                        &witness_keys,
                        &empty_bag_digest,
                    )?;
                    contributors.push(JoinReceiptContributor {
                        left_grain: grain_key,
                        evidence,
                        left_evidence_refs: Vec::new(),
                        right_evidence_refs: Vec::new(),
                    });
                }
                contributors.sort_by(|a, b| a.left_grain.cmp(&b.left_grain));
                (true, contributors)
            }
        };

        out_lineages.push(JoinReceiptRowLineage {
            grouped,
            contributors,
            evidence_refs: row_refs,
        });
    }

    Ok(BuiltReceiptRows {
        rows: out_rows,
        row_lineages: out_lineages,
        lineage_refs: all_refs.into_iter().collect(),
    })
}

fn convert_anti_absence_basis(
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    basis: &AbsenceBasis,
    witness_keys: &BTreeMap<&JoinKeyTuple, (u64, &str)>,
    empty_bag_digest: &str,
) -> Result<JoinReceiptEvidenceState, JoinReceiptError> {
    match basis {
        AbsenceBasis::WitnessedZeroMatch(w) => {
            if w.match_witness_digest != checked.match_witness_digest()
                || w.witness_id != match_witness.witness_id
                || w.obligation_id != match_witness.obligation_id
                || w.coverage_mode != checked.coverage_mode()
                || w.relationship != checked.typed_plan().relationship()
                || w.direction != checked.typed_plan().direction()
                || w.empty_right_bag_digest != empty_bag_digest
            {
                return Err(JoinReceiptError::EvidenceMismatch {
                    field: "rowLineages.evidence".to_owned(),
                    reason:
                        "anti-join WitnessedAbsence disagreed with CheckedJoinExecutionContext or JoinMatchWitness"
                            .to_owned(),
                });
            }
            let Some(&(count, bag_digest)) = witness_keys.get(&w.key) else {
                return Err(JoinReceiptError::EvidenceMismatch {
                    field: "rowLineages.evidence.demandedKey".to_owned(),
                    reason: "anti-join WitnessedAbsence key is absent from JoinMatchWitness"
                        .to_owned(),
                });
            };
            if count != 0 || bag_digest != w.empty_right_bag_digest {
                return Err(JoinReceiptError::EvidenceMismatch {
                    field: "rowLineages.evidence.demandedKey".to_owned(),
                    reason: "anti-join WitnessedAbsence key is not a witnessed zero-match"
                        .to_owned(),
                });
            }
            Ok(JoinReceiptEvidenceState::VerifiedAbsence {
                demanded_key: w.key.clone(),
                match_witness_digest: w.match_witness_digest.clone(),
                empty_right_bag_digest: w.empty_right_bag_digest.clone(),
            })
        }
        AbsenceBasis::NullKey(n) => {
            if n.relationship != checked.typed_plan().relationship()
                || n.direction != checked.typed_plan().direction()
            {
                return Err(JoinReceiptError::EvidenceMismatch {
                    field: "rowLineages.evidence".to_owned(),
                    reason: "anti-join NullKeyAbsence disagreed with relationship or direction"
                        .to_owned(),
                });
            }
            Ok(JoinReceiptEvidenceState::NullJoinKey {
                null_key_fields: n.null_key_fields.clone(),
            })
        }
    }
}

fn anti_grain_to_grain_key(grain: &[AntiJoinGrainField]) -> Result<GrainKey, JoinReceiptError> {
    let mut fields = Vec::with_capacity(grain.len());
    let mut values = Vec::with_capacity(grain.len());
    for item in grain {
        fields.push(item.field_id.clone());
        values.push(value_to_grain_scalar(&item.value)?);
    }
    Ok(GrainKey { fields, values })
}

fn value_to_grain_scalar(value: &Value) -> Result<GrainScalar, JoinReceiptError> {
    match value {
        Value::Null => Err(JoinReceiptError::StructuralViolation {
            field: "leftGrain".to_owned(),
            reason: "grain component cannot be NULL".to_owned(),
        }),
        Value::Bool(b) => Ok(GrainScalar::Bool(*b)),
        Value::String(s) => Ok(GrainScalar::String(s.clone())),
        Value::ExactInt(i) => Ok(GrainScalar::ExactInt(i.to_canonical_string())),
        Value::ExactRational(r) => Ok(GrainScalar::ExactRational {
            num: r.num_string(),
            den: r.den_string(),
        }),
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(JoinReceiptError::StructuralViolation {
                    field: "leftGrain".to_owned(),
                    reason: "non-finite binary64 grain component".to_owned(),
                });
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Ok(GrainScalar::Binary64Finite(format!("{normalized}")))
        }
    }
}

fn convert_row_fields(
    fields: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, CanonicalValue>, JoinReceiptError> {
    let mut out = BTreeMap::new();
    for (k, v) in fields {
        out.insert(k.clone(), value_to_canonical_value(v)?);
    }
    Ok(out)
}

fn value_to_canonical_value(value: &Value) -> Result<CanonicalValue, JoinReceiptError> {
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => {
            if s.contains('\0') {
                return Err(JoinReceiptError::Codec {
                    detail: "string value must not contain NUL".to_owned(),
                });
            }
            Ok(CanonicalValue::String(s.clone()))
        }
        Value::ExactInt(i) => {
            let parsed = ExactInt::parse(&i.to_canonical_string()).map_err(|err| {
                JoinReceiptError::Codec {
                    detail: format!("invalid exact integer: {err}"),
                }
            })?;
            Ok(CanonicalValue::ExactInt(parsed))
        }
        Value::ExactRational(r) => {
            let wire = serde_json::json!({
                "$type": EXACT_RATIONAL_TAG,
                "num": r.num_string(),
                "den": r.den_string(),
            });
            let rat = decode_exact_rational(&wire).map_err(|err| JoinReceiptError::Codec {
                detail: format!("invalid exact rational: {err}"),
            })?;
            Ok(CanonicalValue::ExactRational(rat))
        }
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(JoinReceiptError::Codec {
                    detail: "non-finite binary64 value is forbidden".to_owned(),
                });
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Ok(CanonicalValue::Binary64Finite(normalized))
        }
    }
}

fn sorted_unique(items: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = items.iter().cloned().collect();
    set.into_iter().collect()
}
