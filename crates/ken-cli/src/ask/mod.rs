//! Native offline follow-up question adapter and isolated query history session
//! (`Z01`, `RFC 10`, `EF02`, `EF07`, `flyingrobots/ken#129`).
//!
//! This module owns:
//! - Importing either a `.ken` v2 binary carrier or an inert `.html` (`ken.html-carrier/v1`)
//!   offline reader document strictly as data (zero script or WASM execution, symlink-safe
//!   `O_NOFOLLOW | O_NONBLOCK` reads).
//! - Pinning the immutable parent investigation identity (`parent_artifact_digest`,
//!   `parent_carrier_sha256`, `source_cut_id`, `source_query_ir_digest`, `source_result_digest`)
//!   separately from every derived follow-up question commitment (`ken.offline-question/v1`).
//! - Lowering the supported SQL subset and typed `$name` parameters to the exact same
//!   `data-query-ir/v1` IR and F06 multi-segment coverage solver used by the WASM target,
//!   recomputing coverage fresh on every request without memoizing admission on raw SQL.
//! - Maintaining a strictly local, isolated in-memory query history that never mutates
//!   the parent carrier, manifest, or receipts and never leaks unauthorized raw fact IDs.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use ken_bundle::{
    CARRIER_MAGIC, HtmlCarrierProfile, decode_carrier_v2, extract_carrier_bytes_from_html,
};
use ken_canon::decode_strict_json;
use ken_compiler::LiteralValue;
use ken_wasm_core::{
    EvaluateReaderOperationRequest, ReaderActionRequest, ReaderCoverageStatus, ReplayMatchStatus,
    WasmAdapterError, WasmLimits, WireRowOutput, encode_base64,
    evaluate_reader_operation_from_carrier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::verify::io::read_regular_file_bounded;
use crate::verify::{
    CarrierEnvelope, CarrierFormat, CarrierKind, VerifyError, VerifyLimits, effective_html_limits,
};

/// Wire version tag for canonical native offline question reports (`Z01`, `EF02`, `EF07`).
pub const OFFLINE_QUESTION_REPORT_VERSION: &str = "ken.offline-question-report/v1";

/// Default maximum isolated query history entries retained in a single [`OfflineQuestionSession`].
pub const DEFAULT_MAX_QUESTION_HISTORY_ENTRIES: usize = 1024;

/// Default maximum byte size of a JSON parameter file or inline JSON parameter string.
pub const DEFAULT_MAX_PARAMS_JSON_BYTES: usize = 64 * 1024;

/// Bounded resource limits governing [`OfflineQuestionSession`] carrier loading,
/// evaluation, and local query history retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineQuestionLimits {
    /// Carrier and HTML extraction limits.
    pub verify: VerifyLimits,
    /// In-memory evaluation and exact arithmetic budgets.
    pub wasm: WasmLimits,
    /// Maximum local query history entries retained per session.
    pub max_history_entries: usize,
}

impl Default for OfflineQuestionLimits {
    fn default() -> Self {
        Self {
            verify: VerifyLimits::default(),
            wasm: WasmLimits::default(),
            max_history_entries: DEFAULT_MAX_QUESTION_HISTORY_ENTRIES,
        }
    }
}

/// Typed errors emitted by the native offline follow-up question adapter.
#[derive(Debug, Error)]
pub enum AskError {
    /// Carrier I/O, symlink, or transport limit check failed.
    #[error("carrier I/O failed: {0}")]
    Verify(#[from] VerifyError),
    /// Inert HTML carrier extraction failed.
    #[error("HTML carrier extraction failed: {0}")]
    Html(#[from] ken_bundle::HtmlCarrierError),
    /// In-memory carrier verification or question evaluation failed.
    #[error("offline question evaluation failed: {0}")]
    Eval(#[from] WasmAdapterError),
    /// Embedded baseline commitment disagreed with replayed carrier baseline execution.
    #[error(
        "baseline replay mismatch: carrier expected commitments disagreed with replayed output"
    )]
    BaselineReplayMismatch,
    /// Typed parameter JSON failed strict parsing or validation.
    #[error("invalid typed parameters JSON: {0}")]
    InvalidParameters(String),
    /// Session query history exceeded its configured bound.
    #[error("question history limit exceeded (max {limit})")]
    HistoryLimitExceeded {
        /// Configured maximum entry count.
        limit: usize,
    },
    /// Parent carrier identity unexpectedly disagreed across evaluations.
    #[error("parent carrier identity invariant violated")]
    ParentIdentityMismatch,
    /// Derived question commitment digest was unexpectedly absent from evaluation output.
    #[error("derived question commitment digest missing from evaluation result")]
    MissingDerivedQuestionDigest,
}

/// Opt-in offline follow-up question submitted against a portable carrier (`Z01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfflineQuestionRequest {
    /// Raw SQL query text in the supported KEN subset (may reference `$name` parameters).
    pub sql: String,
    /// Explicit typed parameters bound into `$name` placeholders and hashed into `QueryIr`.
    #[serde(default)]
    pub parameters: BTreeMap<String, LiteralValue>,
    /// Explicit opt-in preview over already-released Silver rows only (never claims completeness).
    #[serde(default)]
    pub preview: bool,
    /// Optional explicit fact-selector IDs (unauthorized or unembedded selectors refuse
    /// fail-closed with zero raw ID disclosure).
    #[serde(default)]
    pub fact_selector: Vec<String>,
}

impl OfflineQuestionRequest {
    /// Constructs a new complete-coverage follow-up question with empty parameters.
    #[must_use]
    pub fn new(sql: impl Into<String>) -> Self {
        Self {
            sql: sql.into(),
            parameters: BTreeMap::new(),
            preview: false,
            fact_selector: Vec::new(),
        }
    }

    /// Attaches one typed named parameter binding (`$name`) to this question.
    #[must_use]
    pub fn with_parameter(mut self, name: impl Into<String>, value: LiteralValue) -> Self {
        self.parameters.insert(name.into(), value);
        self
    }

    /// Sets explicit preview-only mode (never establishes source completeness).
    #[must_use]
    pub const fn with_preview(mut self, preview: bool) -> Self {
        self.preview = preview;
        self
    }

    /// Sets explicit fact-selector IDs for provenance/selector authorization checks.
    #[must_use]
    pub fn with_fact_selector(mut self, fact_selector: Vec<String>) -> Self {
        self.fact_selector = fact_selector;
        self
    }
}

/// Canonical isolated local result record for one offline follow-up question (`Z01`).
///
/// Preserves source/parent commitments separately from the derived question commitment
/// and remains strictly local (`local_only == true`, `parent_preserved == true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfflineQuestionRecord {
    /// Canonical wire version tag (`ken.offline-question-report/v1`).
    pub version: String,
    /// 1-based monotonic sequence number inside the local session history.
    pub sequence: u64,
    /// Transport envelope describing whether the parent was `.ken` or `.html`.
    pub carrier_envelope: CarrierEnvelope,
    /// Always `true` — derived answers remain local until publication is separately approved.
    pub local_only: bool,
    /// Always `true` — parent carrier bytes, manifest, and receipts remain untouched.
    pub parent_preserved: bool,
    /// Immutable canonical v2 `artifactDigest` of the parent carrier.
    pub parent_artifact_digest: String,
    /// Immutable SHA-256 hex digest of the parent `.ken` carrier bytes.
    pub parent_carrier_sha256: String,
    /// Source Parley-vous cut identity pinned by the parent carrier.
    pub source_cut_id: String,
    /// Source baseline `data-query-ir/v1` digest pinned by the parent carrier.
    pub source_query_ir_digest: String,
    /// Source baseline canonical result digest pinned by the parent carrier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_result_digest: Option<String>,
    /// Fresh derived `ken.offline-question/v1` commitment for this question + typed parameters.
    pub derived_question_digest: String,
    /// Fresh `data-query-ir/v1` digest for the lowered question (`None` if parse/auth/typecheck failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_ir_digest: Option<String>,
    /// Fresh per-request footprint binding digest (`None` if static refusal occurred before derivation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_footprint_digest: Option<String>,
    /// Independent coverage verdict for this exact question (`established`, `requiresEvidence`, `rejected`).
    pub evidence_coverage_status: ReaderCoverageStatus,
    /// Disclosure-safe coverage explanation (zero unauthorized raw IDs).
    pub evidence_coverage_summary: String,
    /// Disclosure-safe refusal reason when coverage is not established (zero unauthorized raw IDs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_reason: Option<String>,
    /// `true` iff this record was evaluated in explicit preview-only mode (completeness unverified).
    pub is_preview: bool,
    /// Canonical UTF-8 sorted segment IDs that discharged this question (empty on refusal/preview).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covering_segment_ids: Vec<String>,
    /// Active ratified numeric profile identifier.
    pub numeric_profile_id: String,
    /// Canonical `ken.numeric-profile/v1` digest.
    pub numeric_profile_digest: String,
    /// Active execution profile identifier (`ken.exec/v1`).
    pub execution_profile: String,
    /// Canonical tagged output rows (strictly empty when refused).
    pub rows: Vec<WireRowOutput>,
    /// Canonical `ken.derivation-result/v1` digest (`None` when refused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_digest: Option<String>,
    /// Sorted deduplicated native lineage references (empty when refused).
    pub lineage_refs: Vec<String>,
}

/// Stateful offline question session pinned to one immutable `.ken` or `.html` parent
/// carrier, maintaining an isolated local query history with zero admission memoization.
#[derive(Debug, Clone)]
pub struct OfflineQuestionSession {
    carrier_envelope: CarrierEnvelope,
    parent_carrier_bytes: Vec<u8>,
    parent_carrier_base64: String,
    parent_carrier_sha256: String,
    parent_artifact_digest: String,
    source_cut_id: String,
    source_query_ir_digest: String,
    source_result_digest: Option<String>,
    limits: OfflineQuestionLimits,
    history: Vec<OfflineQuestionRecord>,
}

impl OfflineQuestionSession {
    /// Opens an offline question session from raw `.ken` or `.html` carrier bytes.
    ///
    /// Imports `.html` carriers strictly as data (zero script or WASM execution),
    /// verifies the embedded `.ken` v2 carrier offline, and pins the immutable parent
    /// baseline facts separately from all future follow-up questions.
    ///
    /// # Errors
    ///
    /// Returns [`AskError`] if carrier extraction, verification, or baseline replay fails.
    pub fn from_carrier_bytes(
        bytes: &[u8],
        format: CarrierFormat,
        limits: OfflineQuestionLimits,
    ) -> Result<Self, AskError> {
        let resolved_kind = match format {
            CarrierFormat::Ken => CarrierKind::Ken,
            CarrierFormat::Html => CarrierKind::Html,
            CarrierFormat::Auto => {
                if bytes.get(..CARRIER_MAGIC.len()) == Some(CARRIER_MAGIC.as_slice()) {
                    CarrierKind::Ken
                } else {
                    CarrierKind::Html
                }
            }
        };

        let (carrier_bytes, carrier_envelope, parent_carrier_sha256) = match resolved_kind {
            CarrierKind::Ken => {
                let _bundle =
                    decode_carrier_v2(bytes, limits.verify.bundle).map_err(VerifyError::from)?;
                let sha = hex::encode(Sha256::digest(bytes));
                let env = CarrierEnvelope {
                    carrier_kind: CarrierKind::Ken,
                    shell_digest: None,
                    distribution_digest: None,
                };
                (bytes.to_vec(), env, sha)
            }
            CarrierKind::Html => {
                let html_limits = effective_html_limits(limits.verify);
                let extracted =
                    extract_carrier_bytes_from_html(bytes, HtmlCarrierProfile::V1, html_limits)?;
                let env = CarrierEnvelope {
                    carrier_kind: CarrierKind::Html,
                    shell_digest: Some(extracted.shell_digest),
                    distribution_digest: Some(extracted.distribution_digest),
                };
                (extracted.carrier_bytes, env, extracted.carrier_sha256)
            }
        };

        let parent_carrier_base64 = encode_base64(&carrier_bytes);
        let baseline = evaluate_reader_operation_from_carrier(
            &EvaluateReaderOperationRequest {
                carrier_base64: parent_carrier_base64.clone(),
                request: ReaderActionRequest::Baseline,
            },
            &limits.wasm,
            &AtomicBool::new(false),
        )?;
        if baseline.replay_match == ReplayMatchStatus::Mismatch {
            return Err(AskError::BaselineReplayMismatch);
        }

        let source_query_ir_digest = baseline.query_ir_digest.unwrap_or_default();
        Ok(Self {
            carrier_envelope,
            parent_carrier_bytes: carrier_bytes,
            parent_carrier_base64,
            parent_carrier_sha256,
            parent_artifact_digest: baseline.carrier_artifact_digest,
            source_cut_id: baseline.cut_id,
            source_query_ir_digest,
            source_result_digest: baseline.result_digest,
            limits,
            history: Vec::new(),
        })
    }

    /// Opens an offline question session from a regular `.ken` or `.html` file path using
    /// symlink-safe (`O_NOFOLLOW | O_NONBLOCK`) bounded I/O.
    ///
    /// # Errors
    ///
    /// Returns [`AskError`] on symlink/non-regular file rejection, size limit overrun,
    /// or carrier verification failure.
    pub fn from_carrier_path(
        path: &Path,
        format: CarrierFormat,
        limits: OfflineQuestionLimits,
    ) -> Result<Self, AskError> {
        let max_bytes = match format {
            CarrierFormat::Ken => limits.verify.bundle.max_carrier_bytes,
            CarrierFormat::Html | CarrierFormat::Auto => limits
                .verify
                .bundle
                .max_carrier_bytes
                .max(limits.verify.html.max_document_bytes),
        };
        let bytes = read_regular_file_bounded(path, max_bytes, "carrier_file_bytes")?;
        Self::from_carrier_bytes(&bytes, format, limits)
    }

    /// Evaluates a new opt-in follow-up question fresh against the immutable parent carrier,
    /// never memoizing admission on raw SQL or reusing earlier question answers, and appends
    /// an isolated local record to this session's query history.
    ///
    /// # Errors
    ///
    /// Returns [`AskError`] on history bound exhaustion, cancellation, resource limit overrun,
    /// or parent identity mismatch.
    pub fn ask(
        &mut self,
        request: &OfflineQuestionRequest,
    ) -> Result<OfflineQuestionRecord, AskError> {
        if self.history.len() >= self.limits.max_history_entries {
            return Err(AskError::HistoryLimitExceeded {
                limit: self.limits.max_history_entries,
            });
        }

        let eval = evaluate_reader_operation_from_carrier(
            &EvaluateReaderOperationRequest {
                carrier_base64: self.parent_carrier_base64.clone(),
                request: ReaderActionRequest::AskPortableQuestion {
                    sql: request.sql.clone(),
                    parameters: request.parameters.clone(),
                    preview: request.preview,
                    fact_selector: request.fact_selector.clone(),
                },
            },
            &self.limits.wasm,
            &AtomicBool::new(false),
        )?;

        if eval.carrier_artifact_digest != self.parent_artifact_digest
            || !eval.baseline_preserved
            || hex::encode(Sha256::digest(&self.parent_carrier_bytes)) != self.parent_carrier_sha256
        {
            return Err(AskError::ParentIdentityMismatch);
        }

        let sequence = u64::try_from(self.history.len().saturating_add(1)).unwrap_or(u64::MAX);
        let derived_question_digest =
            require_derived_question_digest(eval.derived_question_digest)?;

        let record = OfflineQuestionRecord {
            version: OFFLINE_QUESTION_REPORT_VERSION.to_owned(),
            sequence,
            carrier_envelope: self.carrier_envelope.clone(),
            local_only: true,
            parent_preserved: true,
            parent_artifact_digest: self.parent_artifact_digest.clone(),
            parent_carrier_sha256: self.parent_carrier_sha256.clone(),
            source_cut_id: self.source_cut_id.clone(),
            source_query_ir_digest: self.source_query_ir_digest.clone(),
            source_result_digest: self.source_result_digest.clone(),
            derived_question_digest,
            query_ir_digest: eval.query_ir_digest,
            request_footprint_digest: eval.request_footprint_digest,
            evidence_coverage_status: eval.evidence_coverage_status,
            evidence_coverage_summary: eval.evidence_coverage_summary,
            safe_reason: eval.safe_reason,
            is_preview: eval.is_preview,
            covering_segment_ids: eval.covering_segment_ids,
            numeric_profile_id: eval.numeric_profile_id,
            numeric_profile_digest: eval.numeric_profile_digest,
            execution_profile: eval.execution_profile,
            rows: eval.rows,
            result_digest: eval.result_digest,
            lineage_refs: eval.lineage_refs,
        };

        self.history.push(record.clone());
        Ok(record)
    }

    /// Borrows the isolated local query history accumulated in this session.
    #[must_use]
    pub fn history(&self) -> &[OfflineQuestionRecord] {
        &self.history
    }

    /// Borrows the carrier transport envelope (`.ken` vs `.html`).
    #[must_use]
    pub const fn carrier_envelope(&self) -> &CarrierEnvelope {
        &self.carrier_envelope
    }

    /// Returns the immutable parent carrier `artifactDigest`.
    #[must_use]
    pub fn parent_artifact_digest(&self) -> &str {
        &self.parent_artifact_digest
    }

    /// Returns the immutable SHA-256 hex digest of the parent `.ken` carrier bytes.
    #[must_use]
    pub fn parent_carrier_sha256(&self) -> &str {
        &self.parent_carrier_sha256
    }

    /// Borrows the immutable parent `.ken` carrier bytes.
    #[must_use]
    pub fn parent_carrier_bytes(&self) -> &[u8] {
        &self.parent_carrier_bytes
    }

    /// Returns the source Parley-vous cut identity pinned by the parent carrier.
    #[must_use]
    pub fn source_cut_id(&self) -> &str {
        &self.source_cut_id
    }

    /// Returns the source baseline `data-query-ir/v1` digest pinned by the parent carrier.
    #[must_use]
    pub fn source_query_ir_digest(&self) -> &str {
        &self.source_query_ir_digest
    }

    /// Returns the source baseline canonical result digest pinned by the parent carrier.
    #[must_use]
    pub fn source_result_digest(&self) -> Option<&str> {
        self.source_result_digest.as_deref()
    }
}

/// Strictly decodes a JSON object mapping parameter names to tagged `data-query-ir/v1`
/// [`LiteralValue`] entries (e.g. `{"day_end":{"kind":"string","value":"2026-01-03"}}`).
///
/// # Errors
///
/// Returns [`AskError::InvalidParameters`] on oversized input, duplicate keys, unknown
/// tags, or invalid literal shapes.
pub fn parse_typed_parameters_json(raw: &str) -> Result<BTreeMap<String, LiteralValue>, AskError> {
    if raw.len() > DEFAULT_MAX_PARAMS_JSON_BYTES {
        return Err(AskError::InvalidParameters(format!(
            "parameters JSON exceeds maximum byte size {DEFAULT_MAX_PARAMS_JSON_BYTES}"
        )));
    }
    let val = decode_strict_json(raw.as_bytes())
        .map_err(|e| AskError::InvalidParameters(e.to_string()))?;
    serde_json::from_value(val).map_err(|e| AskError::InvalidParameters(e.to_string()))
}

/// Convenience one-shot helper evaluating a single offline question against raw `.ken`
/// or `.html` carrier bytes.
///
/// # Errors
///
/// Returns [`AskError`] on carrier verification or evaluation failure.
pub fn ask_carrier_bytes(
    bytes: &[u8],
    format: CarrierFormat,
    request: &OfflineQuestionRequest,
    limits: OfflineQuestionLimits,
) -> Result<OfflineQuestionRecord, AskError> {
    let mut session = OfflineQuestionSession::from_carrier_bytes(bytes, format, limits)?;
    session.ask(request)
}

/// Convenience one-shot helper evaluating a single offline question against a regular
/// `.ken` or `.html` file path.
///
/// # Errors
///
/// Returns [`AskError`] on I/O, symlink, carrier verification, or evaluation failure.
pub fn ask_carrier_path(
    path: &Path,
    format: CarrierFormat,
    request: &OfflineQuestionRequest,
    limits: OfflineQuestionLimits,
) -> Result<OfflineQuestionRecord, AskError> {
    let mut session = OfflineQuestionSession::from_carrier_path(path, format, limits)?;
    session.ask(request)
}

fn require_derived_question_digest(
    derived_question_digest: Option<String>,
) -> Result<String, AskError> {
    derived_question_digest
        .filter(|digest| !digest.is_empty())
        .ok_or(AskError::MissingDerivedQuestionDigest)
}

#[cfg(test)]
mod tests {
    use super::{AskError, require_derived_question_digest};

    #[test]
    fn missing_derived_question_digest_returns_error_instead_of_parent_digest() {
        let missing = require_derived_question_digest(None);
        assert!(matches!(
            missing,
            Err(AskError::MissingDerivedQuestionDigest)
        ));

        let empty = require_derived_question_digest(Some(String::new()));
        assert!(matches!(empty, Err(AskError::MissingDerivedQuestionDigest)));

        let digest = "a".repeat(64);
        let present = require_derived_question_digest(Some(digest.clone()));
        assert!(matches!(present, Ok(ref found) if found == &digest));
    }
}
