//! Versioned WebAssembly request/response envelopes, bounded limits, and typed errors
//! (`ken.wasm-request/v1`, `ken.wasm-response/v1`, `RFC 13 §5`, `PR06`, `T07`).

use std::collections::BTreeMap;

use ken_bundle::{BundleKindV2, BundleLimitsV2};
use ken_compiler::evidence::TypedFieldRef;
use ken_compiler::trust::{AttestationProof, ReconstructionProof, WitnessProof};
use ken_compiler::{
    AdmittedPlan, DiagnosticDisclosurePolicy, FieldMeta, MeasureLaw, QueryIr, RelationMeta,
    SemanticType, TemporalRole,
};
use ken_delta::{BranchDeltaStatus, BranchReceipt, OrderStatKind};
use ken_exec::{BranchRelationSchema, DerivationReceipt, ExecError, RehearsalReceipt};
use ken_history::ScenarioResolutionBudget;
use ken_numeric::{ExactBudget, ExactError};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::profiles::NumericProfileEntry;
use crate::value_codec::{WireRowInput, WireRowOutput};

/// Wire version tag for versioned WASM byte requests (`T07`).
pub const WASM_REQUEST_VERSION: &str = "ken.wasm-request/v1";

/// Wire version tag for versioned WASM byte responses (`T07`).
pub const WASM_RESPONSE_VERSION: &str = "ken.wasm-response/v1";

/// Canonical G0 digest domain for WASM requests.
pub const WASM_REQUEST_DOMAIN: &str = "ken.wasm-request/v1";

/// Canonical G0 digest domain for WASM responses.
pub const WASM_RESPONSE_DOMAIN: &str = "ken.wasm-response/v1";

/// Default maximum encoded request byte length accepted across the WASM boundary (16 MiB).
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum encoded response byte length emitted across the WASM boundary (16 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum inline rows accepted in a single `ExecuteQuery` request.
pub const DEFAULT_MAX_INLINE_ROWS: usize = 100_000;

/// Default maximum embedded cut files mounted into the in-memory Parley-vous filesystem.
pub const DEFAULT_MAX_CUT_FILES: usize = 64;

/// Bounded execution and memory limits enforced by the WASM byte adapter (`PR06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmLimits {
    /// Maximum UTF-8 byte length of an incoming request envelope.
    pub max_request_bytes: usize,
    /// Maximum UTF-8 byte length of an outgoing canonical JCS response envelope.
    pub max_response_bytes: usize,
    /// Maximum inline rows accepted in `ExecuteQuery`.
    pub max_rows: usize,
    /// Maximum cut files mounted into the in-memory Parley-vous filesystem.
    pub max_cut_files: usize,
    /// Bounded `.ken` v2 bundle and carrier decoding limits.
    pub bundle_limits: BundleLimitsV2,
    /// Bounded Parley-vous scenario resolution limits.
    pub scenario_budget: ScenarioResolutionBudget,
    /// Bounded exact arithmetic operations, bit-length, and retained value limits.
    pub exact_budget: ExactBudget,
}

impl Default for WasmLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_rows: DEFAULT_MAX_INLINE_ROWS,
            max_cut_files: DEFAULT_MAX_CUT_FILES,
            bundle_limits: BundleLimitsV2::default(),
            scenario_budget: ScenarioResolutionBudget::DEFAULT,
            exact_budget: ExactBudget::default(),
        }
    }
}

/// Optional per-request budget tightening overrides (callers may only tighten, never
/// exceed the host [`WasmLimits`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmRequestBudgetOverrides {
    /// Tightens `exact_budget.max_ops`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_exact_ops: Option<u64>,
    /// Tightens `exact_budget.max_int_bits` and `exact_budget.max_rational_bits`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_exact_bits: Option<u64>,
    /// Tightens `exact_budget.max_retained_values`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_exact_retained: Option<u64>,
    /// Tightens `scenario_budget.max_targets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_scenario_targets: Option<usize>,
    /// Tightens `scenario_budget.max_assertions`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_scenario_assertions: Option<usize>,
    /// Tightens `scenario_budget.max_facts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_scenario_facts: Option<usize>,
    /// Tightens `bundle_limits.max_carrier_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_carrier_bytes: Option<usize>,
    /// Tightens `bundle_limits.max_entries`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
    /// Optional cooperative cancellation flag propagated directly inside the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancelled: Option<bool>,
}

impl WasmRequestBudgetOverrides {
    /// Applies tighten-only overrides onto `base`, returning the bounded effective limits.
    #[must_use]
    pub fn apply_tightening(&self, base: WasmLimits) -> WasmLimits {
        let mut out = base;
        if let Some(v) = self.max_exact_ops {
            out.exact_budget.max_ops = out.exact_budget.max_ops.min(v);
        }
        if let Some(v) = self.max_exact_bits {
            out.exact_budget.max_int_bits = out.exact_budget.max_int_bits.min(v);
            out.exact_budget.max_rational_bits = out.exact_budget.max_rational_bits.min(v);
        }
        if let Some(v) = self.max_exact_retained {
            out.exact_budget.max_retained_values = out.exact_budget.max_retained_values.min(v);
        }
        if let Some(v) = self.max_scenario_targets {
            out.scenario_budget.max_targets = out.scenario_budget.max_targets.min(v);
        }
        if let Some(v) = self.max_scenario_assertions {
            out.scenario_budget.max_assertions = out.scenario_budget.max_assertions.min(v);
        }
        if let Some(v) = self.max_scenario_facts {
            out.scenario_budget.max_facts = out.scenario_budget.max_facts.min(v);
        }
        if let Some(v) = self.max_carrier_bytes {
            out.bundle_limits.max_carrier_bytes = out.bundle_limits.max_carrier_bytes.min(v);
        }
        if let Some(v) = self.max_entries {
            out.bundle_limits.max_entries = out.bundle_limits.max_entries.min(v);
        }
        out
    }
}

/// Stable machine-readable error codes emitted in canonical `ken.wasm-response/v1` errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum WasmErrorCode {
    /// Request JSON syntax, schema, or value encoding violated strict rules.
    InvalidRequest,
    /// Request `version` did not match `ken.wasm-request/v1`.
    UnsupportedRequestVersion,
    /// Numeric profile identifier is not in the native KEN registry.
    UnsupportedNumericProfile,
    /// Declared numeric profile ID or digest disagreed across request, query, or carrier.
    NumericProfileMismatch,
    /// Supplied `.ken` v2 binary carrier failed framing, SHA-256, role, or limit checks.
    MalformedCarrier,
    /// Carrier relies on external dependencies that cannot be resolved offline in memory.
    CarrierNotOfflineComplete,
    /// Checked F08 operation admission refused the request.
    AdmissionRefused,
    /// Required historical evidence or coverage was missing (`RequiresEvidence`).
    RequiresEvidence,
    /// Scenario target validation or baseline verification rejected the replay.
    ScenarioRejected,
    /// Exact arithmetic, resolution, or carrier resource budget was exhausted.
    BudgetExhausted,
    /// Non-finite IEEE-754 binary64 value (`NaN`, `±Infinity`, or overflow) was rejected.
    NonFiniteValue,
    /// Execution was cooperatively cancelled before completion.
    Cancelled,
    /// Reference query executor returned a runtime error.
    ExecutionError,
    /// Counterfactual branch attribution or receipt verification failed.
    AttributionError,
    /// Request or response byte size or row count exceeded configured bounds.
    LimitExceeded,
}

/// Typed internal error converted deterministically into a canonical [`WasmResponseError`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct WasmAdapterError {
    /// Stable machine-readable error code.
    pub code: WasmErrorCode,
    /// Lowercase diagnostic message without secrets.
    pub message: String,
    /// Optional underlying refusal code (for admission/branch refusals).
    pub refusal_code: Option<String>,
}

impl WasmAdapterError {
    /// Creates an error with `code` and `message`.
    #[must_use]
    pub fn new(code: WasmErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            refusal_code: None,
        }
    }

    /// Creates an error carrying an explicit underlying `refusal_code`.
    #[must_use]
    pub fn with_refusal(
        code: WasmErrorCode,
        refusal_code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            refusal_code: Some(refusal_code.into()),
        }
    }

    /// Maps a `ken_numeric::ExactError` deterministically to a [`WasmAdapterError`].
    #[must_use]
    pub fn from_exact(err: &ExactError) -> Self {
        let code = match err {
            ExactError::BudgetExceeded { .. } => WasmErrorCode::BudgetExhausted,
            _ => WasmErrorCode::ExecutionError,
        };
        Self::new(code, err.to_string())
    }

    /// Maps a `ken_exec::ExecError` deterministically to a [`WasmAdapterError`].
    #[must_use]
    pub fn from_exec(err: ExecError) -> Self {
        match err {
            ExecError::Cancelled => Self::new(WasmErrorCode::Cancelled, "execution cancelled"),
            ExecError::UnsupportedNumericProfile { found } => Self::new(
                WasmErrorCode::UnsupportedNumericProfile,
                format!("unsupported numeric profile {found:?}"),
            ),
            ExecError::NonFinite | ExecError::Binary64(_) => {
                Self::new(WasmErrorCode::NonFiniteValue, err.to_string())
            }
            ExecError::Exact(exact_err) => Self::from_exact(&exact_err),
            other => Self::new(WasmErrorCode::ExecutionError, other.to_string()),
        }
    }
}

/// Top-level versioned WebAssembly request envelope (`ken.wasm-request/v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmRequest {
    /// Wire version tag (must equal [`WASM_REQUEST_VERSION`]).
    pub version: String,
    /// Optional tighten-only budget overrides and cooperative cancellation flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<WasmRequestBudgetOverrides>,
    /// Requested operation dispatched in memory.
    pub operation: WasmOperation,
}

/// Operations supported by the versioned WebAssembly byte adapter (`T07`, `PR06`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum WasmOperation {
    /// Returns the ratified native numeric profiles (`bunny.exact/v1`, `ken.binary64.finite/v1`).
    ListProfiles,
    /// Decodes and verifies a `.ken` v2 binary carrier in memory without executing queries.
    InspectCarrier {
        /// Strict RFC 4648 base64 encoding of the `.ken` v2 binary carrier.
        carrier_base64: String,
    },
    /// Executes an admitted query over an in-memory provider under an explicit numeric profile.
    ExecuteQuery(Box<ExecuteQueryRequest>),
    /// Runs full admission, history replay, baseline verification, counterfactual branch
    /// execution, and private `ken.branch-receipt/v1` attribution over a `.ken` v2 carrier
    /// strictly in memory.
    ReplayScenario(Box<ReplayScenarioRequest>),
    /// Replays an offline `.ken` v2 investigation carrier strictly in memory with zero
    /// source credentials, recomputing Parley-vous history resolution and the full
    /// admitted query plan before independently comparing against any embedded expected
    /// commitment (`T08`, `RFC 13 §5`, `PR06`).
    ReplayInvestigation(Box<ReplayInvestigationRequest>),
    /// Evaluates an operation-specific offline reader request over a `.ken` v2 carrier
    /// strictly in memory, deriving a fresh footprint and independent coverage verdict
    /// for each request without falling back across operations (`T10`, `RFC 13 §1 & §5`,
    /// `PR01`, `EF07`).
    EvaluateReaderOperation(Box<EvaluateReaderOperationRequest>),
}

/// Wire DTO for [`AdmittedPlan`] passed across the WASM byte boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmAdmittedPlan {
    /// Canonical `data-query-ir/v1` digest.
    pub query_ir_digest: String,
    /// Pinned provider cut digest.
    pub cut_digest: String,
    /// Pinned catalog digest.
    pub catalog_digest: String,
}

impl From<&WasmAdmittedPlan> for AdmittedPlan {
    fn from(v: &WasmAdmittedPlan) -> Self {
        Self {
            query_ir_digest: v.query_ir_digest.clone(),
            cut_digest: v.cut_digest.clone(),
            catalog_digest: v.catalog_digest.clone(),
            obligations: Vec::new(),
        }
    }
}

/// In-memory query execution request (`PR06`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecuteQueryRequest {
    /// Explicit numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile: String,
    /// Optional expected `ken.numeric-profile/v1` digest verified against the native registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numeric_profile_digest: Option<String>,
    /// Typed `data-query-ir/v1` logical query plan.
    pub query_ir: QueryIr,
    /// Admitted plan pinning query IR, cut, and catalog digests.
    pub plan: WasmAdmittedPlan,
    /// Authorized relation names permitted for scanning.
    pub authorized_scopes: Vec<String>,
    /// Target relation served by the in-memory provider.
    pub relation: String,
    /// Optional explicit column semantic types governing strict input decoding.
    #[serde(default)]
    pub column_types: BTreeMap<String, SemanticType>,
    /// In-memory witnessed rows encoded with strict exact value tags.
    pub rows: Vec<WireRowInput>,
    /// Optional `.ken` v2 carrier verified in memory prior to execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_base64: Option<String>,
}

/// Wire DTO for recipient-supplied offline HMAC verification key registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmVerifierKey {
    /// Key identifier pinned in the `TrustSnapshot`.
    pub key_id: String,
    /// Authentication algorithm (e.g. `ken-hmac-sha256/v1`).
    pub algorithm: String,
    /// Lowercase hex verification secret held by the recipient's local trust store.
    pub secret_hex: String,
}

/// Wire DTO for [`WitnessProof`] embedded in carrier evidence claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum WasmWitnessProof {
    /// No cryptographic attestation or local reconstruction proof supplied.
    None,
    /// Authenticated attestation proof.
    Attestation {
        /// Signed attestation payload.
        proof: AttestationProof,
    },
    /// Local source-inventory reconstruction proof.
    LocalReconstruction {
        /// Local reconstruction receipt.
        proof: ReconstructionProof,
    },
    /// Required local history unavailable offline.
    HistoryUnavailable {
        /// Diagnostic detail.
        detail: String,
    },
}

impl From<WasmWitnessProof> for WitnessProof {
    fn from(value: WasmWitnessProof) -> Self {
        match value {
            WasmWitnessProof::None => Self::None,
            WasmWitnessProof::Attestation { proof } => Self::Attestation(proof),
            WasmWitnessProof::LocalReconstruction { proof } => Self::LocalReconstruction(proof),
            WasmWitnessProof::HistoryUnavailable { detail } => Self::HistoryUnavailable { detail },
        }
    }
}

/// Wire DTO for one coverage claim witness + proof pair stored in a `.ken` carrier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmClaimVerificationInput {
    /// Claimed `ken.coverage-witness/v1` record.
    pub witness: ken_compiler::evidence::CoverageWitness,
    /// Associated attestation or reconstruction proof.
    pub proof: WasmWitnessProof,
}

/// Wire DTO for [`MeasureLaw`] inside a carrier's `BaseCatalog` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WasmMeasureLaw {
    /// Additive under `SUM` across declared `additive_across` dimensions.
    Sum,
    /// Not additive under `SUM`.
    NonAdditive,
    /// Derived ratio defined by numerator/denominator sufficient statistics.
    Ratio,
}

impl From<WasmMeasureLaw> for MeasureLaw {
    fn from(v: WasmMeasureLaw) -> Self {
        match v {
            WasmMeasureLaw::Sum => Self::Sum,
            WasmMeasureLaw::NonAdditive => Self::NonAdditive,
            WasmMeasureLaw::Ratio => Self::Ratio,
        }
    }
}

/// Wire DTO for `FieldMeta` inside a carrier's `BaseCatalog` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmFieldMeta {
    /// Stable field identifier.
    pub field_id: String,
    /// Semantic quantity kind.
    pub quantity_kind: String,
    /// Measurement unit.
    pub unit: String,
    /// Optional currency code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    /// Optional temporal role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporal_role: Option<TemporalRole>,
    /// Aggregation law (`sum`, `nonAdditive`, or `ratio`).
    pub law: WasmMeasureLaw,
    /// Dimensions across which aggregation is lawful.
    #[serde(default)]
    pub additive_across: Vec<String>,
}

impl From<WasmFieldMeta> for FieldMeta {
    fn from(v: WasmFieldMeta) -> Self {
        Self {
            field_id: v.field_id,
            quantity_kind: v.quantity_kind,
            unit: v.unit,
            currency: v.currency,
            temporal_role: v.temporal_role,
            law: v.law.into(),
            additive_across: v.additive_across.into_iter().collect(),
        }
    }
}

/// Wire DTO for `RelationMeta` inside a carrier's `BaseCatalog` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmRelationMeta {
    /// Relation name.
    pub name: String,
    /// Ordered grain field identifiers.
    pub grain: Vec<String>,
    /// Field metadata keyed by field ID.
    pub fields: BTreeMap<String, WasmFieldMeta>,
}

impl From<WasmRelationMeta> for RelationMeta {
    fn from(v: WasmRelationMeta) -> Self {
        Self {
            name: v.name,
            grain: v.grain,
            fields: v
                .fields
                .into_iter()
                .map(|(k, meta)| (k, meta.into()))
                .collect(),
        }
    }
}

/// Wire DTO for [`BranchRelationSchema`] inside a carrier's `BaseCatalog` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmBranchRelationSchema {
    /// Scoped relation name.
    pub relation: String,
    /// Optional fact ID column populated from `SilverRow::fact_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact_id_field: Option<String>,
    /// Declared typed fields decoded from `SilverRow::payload`.
    pub fields: Vec<TypedFieldRef>,
}

impl From<WasmBranchRelationSchema> for BranchRelationSchema {
    fn from(v: WasmBranchRelationSchema) -> Self {
        Self {
            relation: v.relation,
            fact_id_field: v.fact_id_field,
            fields: v.fields,
        }
    }
}

/// Checked local base-catalog payload stored at `BundleRoleV2::BaseCatalog` for WASM replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmBaseCatalogSpec {
    /// Catalog digest pinned in receipts and admission.
    pub catalog_digest: String,
    /// Evidence catalog digest paired with `catalog_digest`.
    pub evidence_catalog_digest: String,
    /// Semantic relation catalog keyed by relation name.
    pub relations: BTreeMap<String, WasmRelationMeta>,
    /// Typed Silver row decoding schema for the replayed relation.
    pub branch_schema: WasmBranchRelationSchema,
}

/// Wire selector for [`ken_delta::BranchDeltaStrategy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum WasmDeltaStrategy {
    /// Per-grain Silver diff only.
    SilverDiffOnly {
        /// Ordered Silver grain fields.
        grain_fields: Vec<String>,
    },
    /// Exact additive `SUM` debit/credit reconciliation.
    AdditiveSum {
        /// Ordered Silver grain fields.
        grain_fields: Vec<String>,
        /// Grouping dimension field ID.
        group_field: String,
        /// Additive exact-integer measure field ID.
        measure_field: String,
    },
    /// Exact additive `COUNT(*)` reconciliation.
    AdditiveCount {
        /// Ordered Silver grain fields.
        grain_fields: Vec<String>,
        /// Grouping dimension field ID.
        group_field: String,
    },
    /// Exact numerator/denominator `AVG` reconciliation.
    Avg {
        /// Ordered Silver grain fields.
        grain_fields: Vec<String>,
        /// Averaged measure field ID.
        measure_field: String,
    },
    /// Order-statistic (`MEDIAN`, `MIN`, `MAX`) attribution.
    OrderStat {
        /// Order statistic kind (`median`, `min`, or `max`).
        stat: WasmOrderStatKind,
        /// Ordered Silver grain fields.
        grain_fields: Vec<String>,
        /// Measure field ID.
        measure_field: String,
    },
    /// Rank boundary entrants/departures attribution.
    RankBoundary {
        /// Ordered Silver grain fields.
        grain_fields: Vec<String>,
        /// Ranked output field ID.
        rank_field: String,
        /// Configured `LIMIT` boundary.
        limit: usize,
    },
    /// Combined additive `SUM` and `LIMIT` rank boundary attribution.
    AdditiveWithRankBoundary {
        /// Ordered Silver grain fields.
        grain_fields: Vec<String>,
        /// Grouping dimension field ID.
        group_field: String,
        /// Additive measure field ID.
        measure_field: String,
        /// Ranked output field ID.
        rank_field: String,
        /// Configured `LIMIT` boundary.
        limit: usize,
    },
    /// Explicitly unsupported decomposition (retains both results, null delta digest).
    Unsupported {
        /// Unsupported measure or construct name.
        measure: String,
        /// Human-readable refusal reason.
        reason: String,
    },
}

/// Wire order-statistic selector mapping to [`OrderStatKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WasmOrderStatKind {
    /// Exact median.
    Median,
    /// Minimum.
    Min,
    /// Maximum.
    Max,
}

impl From<WasmOrderStatKind> for OrderStatKind {
    fn from(v: WasmOrderStatKind) -> Self {
        match v {
            WasmOrderStatKind::Median => Self::Median,
            WasmOrderStatKind::Min => Self::Min,
            WasmOrderStatKind::Max => Self::Max,
        }
    }
}

/// Wire disclosure policy selector mapping to [`DiagnosticDisclosurePolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WasmDisclosurePolicy {
    /// Redacted generic consumer diagnostics (fail-closed default).
    #[default]
    RedactedGeneric,
    /// Full internal diagnostics for trusted operators and test harnesses.
    FullInternal,
}

impl From<WasmDisclosurePolicy> for DiagnosticDisclosurePolicy {
    fn from(v: WasmDisclosurePolicy) -> Self {
        match v {
            WasmDisclosurePolicy::RedactedGeneric => Self::RedactedGeneric,
            WasmDisclosurePolicy::FullInternal => Self::FullInternal,
        }
    }
}

/// End-to-end scenario replay request over a `.ken` v2 carrier strictly in memory (`T07`, `PR06`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplayScenarioRequest {
    /// Strict RFC 4648 base64 encoding of the `.ken` v2 binary carrier supplying all
    /// checked local inputs (query, catalogs, profiles, coverage manifest, trust snapshot,
    /// pinned Parley-vous cut files, assertion overlay, and expected baseline receipt).
    pub carrier_base64: String,
    /// Recipient audience identifier evaluated against the carrier's trust snapshot.
    pub audience: String,
    /// Authorization / population scope label.
    pub authorization_scope: String,
    /// Fixed deterministic UTC evaluation timestamp (RFC 3339, e.g. `2026-06-01T00:00:00Z`).
    pub evaluation_time: String,
    /// Recipient-held offline verification keys registered with `OfflineTrustVerifier`.
    #[serde(default)]
    pub verifier_keys: Vec<WasmVerifierKey>,
    /// Attribution strategy comparing baseline and counterfactual branch grains.
    pub delta_strategy: WasmDeltaStrategy,
    /// Diagnostic disclosure policy (`redactedGeneric` by default).
    #[serde(default)]
    pub disclosure_policy: WasmDisclosurePolicy,
}

/// Structured error body inside [`WasmResponse`] (present iff `status == "error"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WasmResponseError {
    /// Machine-readable error code.
    pub code: WasmErrorCode,
    /// Human-readable error detail (disclosure-safe).
    pub message: String,
    /// Optional underlying admission or branch refusal code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_code: Option<String>,
}

/// Successful payload returned for [`WasmOperation::ListProfiles`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListProfilesResult {
    /// Ratified numeric profiles matching the native `ken-numeric` registry.
    pub profiles: Vec<NumericProfileEntry>,
}

/// Successful payload returned for [`WasmOperation::InspectCarrier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectCarrierResult {
    /// Canonical v2 `artifactDigest`.
    pub artifact_digest: String,
    /// Bundle kind (`baseline` or `branch`).
    pub kind: BundleKindV2,
    /// Whether every manifest entry is embedded locally (`true` required for offline replay).
    pub offline_complete: bool,
    /// Number of embedded entries verified inside the carrier.
    pub embedded_entry_count: usize,
    /// Number of intentionally external entries declared in the manifest.
    pub external_entry_count: usize,
    /// Optional parent artifact digest when `kind == Branch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_digest: Option<String>,
}

/// Successful payload returned for [`WasmOperation::ExecuteQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecuteQueryResult {
    /// Active numeric profile identifier.
    pub numeric_profile_id: String,
    /// Canonical `ken.numeric-profile/v1` digest.
    pub numeric_profile_digest: String,
    /// Canonical output rows with exact values strictly tagged.
    pub rows: Vec<WireRowOutput>,
    /// Canonical `ken.derivation-result/v1` SHA-256 hex digest of `rows`.
    pub result_digest: String,
    /// Sorted deduplicated native lineage references.
    pub lineage_refs: Vec<String>,
    /// Verified canonical `ken.derivation-receipt/v1` (with deterministic zeroed runtime metadata).
    pub receipt: DerivationReceipt,
    /// Optional verified carrier `artifactDigest` when `carrier_base64` was provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_artifact_digest: Option<String>,
}

/// Successful payload returned for [`WasmOperation::ReplayScenario`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplayScenarioResult {
    /// Always `true` — scenario output is strictly counterfactual.
    pub is_counterfactual: bool,
    /// Canonical v2 `artifactDigest` of the verified `.ken` input carrier.
    pub carrier_artifact_digest: String,
    /// Active numeric profile identifier matching the native registry.
    pub numeric_profile_id: String,
    /// Canonical `ken.numeric-profile/v1` digest.
    pub numeric_profile_digest: String,
    /// Independently verified observed baseline receipt.
    pub baseline_receipt: DerivationReceipt,
    /// Independently replayed observed baseline rows (strictly tagged).
    pub baseline_rows: Vec<WireRowOutput>,
    /// Counterfactual branch output rows (strictly tagged).
    pub branch_rows: Vec<WireRowOutput>,
    /// Canonical `ken.derivation-result/v1` digest of `branch_rows`.
    pub branch_result_digest: String,
    /// Sorted deduplicated native lineage references backing `branch_rows`.
    pub branch_lineage_refs: Vec<String>,
    /// Canonical `ken.scenario/v1` digest (separate from observed provider cut IDs).
    pub scenario_digest: String,
    /// Canonical `ken.branch-trace/v1` digest.
    pub branch_trace_digest: String,
    /// Canonical `ken.branch-lineage/v1` digest.
    pub branch_lineage_digest: String,
    /// Canonical `ken.branch-delta/v1` status (`reconciled`, `evidence_only`, or `unsupported_decomposition`).
    pub delta_status: BranchDeltaStatus,
    /// Canonical `ken.branch-delta/v1` digest (`None` iff no explanation was produced).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_delta_digest: Option<String>,
    /// Canonical `ken.branch-receipt/v1` digest over the 23 semantic fields.
    pub branch_receipt_digest: String,
    /// Verified private counterfactual `ken.branch-receipt/v1`.
    pub branch_receipt: BranchReceipt,
}

/// Offline investigation replay request over a `.ken` v2 carrier with zero source
/// credentials (`T08`, `RFC 13 §5`, `PR06`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplayInvestigationRequest {
    /// Strict RFC 4648 base64 encoding of the `.ken` v2 binary carrier extracted from
    /// the inert HTML data element or standalone `.ken` file.
    pub carrier_base64: String,
}

/// Independent post-execution comparison verdict against embedded expected commitments
/// (`RFC 13 §4–§5`, `PR05`, `PR06`, `T08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ReplayMatchStatus {
    /// Recomputed canonical result and receipt matched the embedded expected commitment.
    Matched,
    /// Recomputed canonical result or lineage disagreed with the embedded expected commitment.
    Mismatch,
    /// Carrier embedded no expected receipt/result digest to compare against.
    NotProvided,
}

/// Successful payload returned for [`WasmOperation::ReplayInvestigation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplayInvestigationResult {
    /// Canonical v2 `artifactDigest` of the verified `.ken` carrier.
    pub carrier_artifact_digest: String,
    /// Verified bundle kind (`baseline` or `branch`).
    pub bundle_kind: BundleKindV2,
    /// Always `true` — every manifest entry was embedded locally and verified offline.
    pub offline_complete: bool,
    /// Verified Parley-vous cut identity derived from embedded cut files.
    pub cut_id: String,
    /// Target relation resolved from the embedded Parley-vous cut.
    pub relation: String,
    /// Canonical `data-query-ir/v1` SHA-256 digest of the embedded query plan.
    pub query_ir_digest: String,
    /// Active ratified numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_id: String,
    /// Canonical `ken.numeric-profile/v1` SHA-256 digest.
    pub numeric_profile_digest: String,
    /// Active execution profile identifier (`ken.exec/v1`).
    pub execution_profile: String,
    /// Number of resolved Silver rows produced from the embedded Parley-vous cut.
    pub resolved_row_count: usize,
    /// Recomputed canonical output rows with exact values strictly tagged.
    pub rows: Vec<WireRowOutput>,
    /// Canonical `ken.derivation-result/v1` SHA-256 hex digest of `rows`.
    pub result_digest: String,
    /// Sorted deduplicated native lineage references backing `rows`.
    pub lineage_refs: Vec<String>,
    /// Recomputed canonical `ken.derivation-receipt/v1` (zeroed deterministic runtime metadata).
    pub receipt: DerivationReceipt,
    /// Independent post-execution match verdict against withheld expected commitments.
    pub replay_match: ReplayMatchStatus,
    /// Explicit separate trust fact stating offline local verification only (no live source auth).
    pub source_authentication: String,
    /// Explicit scenario status (`observed-baseline` or `observed-baseline-from-branch`).
    pub scenario_status: String,
}

/// Wire target identifying one Bronze source assertion for [`ReaderActionRequest::RetractSourceAssertion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReaderRetractionTarget {
    /// Logical fact identifier.
    pub fact_id: String,
    /// Native Parley-vous run identifier.
    pub run: String,
    /// Canonical decimal string encoding of unsigned 64-bit sequence number.
    pub seq: String,
}

/// Specific operation requested by the offline HTML reader (`T10`, `RFC 13 §1 & §5`, `PR01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ReaderActionRequest {
    /// Replay and verify the observed baseline investigation (`Reset` / initial load).
    Baseline,
    /// Apply v1 result-row filtering (`ken.rehearsal-receipt/v1`, `"Filter result rows"`).
    /// Drops whole baseline result rows without mutating source history.
    FilterResultRows {
        /// Explicit counterfactual scenario identifier.
        scenario_id: String,
        /// Optional declarative field-equality row exclusions (e.g. `{"group": "g1"}`).
        #[serde(default)]
        exclude_field_equals: BTreeMap<String, String>,
        /// Optional native evidence references whose matching result rows are hidden.
        #[serde(default)]
        retract_evidence_refs: Vec<String>,
    },
    /// Apply counterfactual source-assertion retraction (`ken.assertion-overlay/v1`,
    /// `"Retract source assertion"`). Requires complete verified Bronze history and
    /// never falls back to result-row filtering.
    RetractSourceAssertion {
        /// Explicit counterfactual scenario identifier.
        scenario_id: String,
        /// Simultaneous Bronze source assertion targets to retract.
        targets: Vec<ReaderRetractionTarget>,
    },
    /// Evaluate a new ad-hoc SQL question using the native bounded SQL parser, typed IR,
    /// fresh footprint derivation, and fresh coverage admission.
    AskQuestion {
        /// Raw SQL query text submitted by the reader.
        sql: String,
    },
}

/// Request envelope for [`WasmOperation::EvaluateReaderOperation`] (`T10`, `PR01`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluateReaderOperationRequest {
    /// Strict RFC 4648 base64 encoding of the `.ken` v2 binary carrier.
    pub carrier_base64: String,
    /// Operation-specific reader request evaluated with fresh admission.
    pub request: ReaderActionRequest,
}

/// Independent coverage verdict reported per operation in the offline reader (`T10`, `EF07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ReaderCoverageStatus {
    /// Required coverage for this specific operation was established locally.
    Established,
    /// Operation requires additional evidence not embedded in this carrier (e.g. history).
    RequiresEvidence,
    /// Operation is unsupported, invalid, or unauthorized under this carrier's profile.
    Rejected,
}

/// Per-operation capability and safe explanation displayed independently in the reader (`T10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReaderOperationCapability {
    /// Stable machine key (`baseline`, `filterResultRows`, `retractSourceAssertion`, `askQuestion`).
    pub operation_kind: String,
    /// Human-readable operation label (`"Filter result rows"`, `"Retract source assertion"`, etc.).
    pub operation_label: String,
    /// Independent coverage status for this specific operation.
    pub status: ReaderCoverageStatus,
    /// Disclosure-safe summary explaining what is available or why it is unavailable.
    pub summary: String,
}

/// Publicly visible winning Bronze assertion candidate exposed ONLY when complete
/// source history is established (`T10`, `PR01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReaderVisibleTarget {
    /// Human-friendly label for keyboard controls (e.g. `"r1 (run-a, 2) · group g1"`).
    pub label: String,
    /// Logical fact identifier.
    pub fact_id: String,
    /// Native Parley-vous run identifier.
    pub run: String,
    /// Canonical decimal string encoding of unsigned 64-bit sequence number.
    pub seq: String,
}

/// Exact canonical group comparison computed in Rust (zero JavaScript arithmetic, `PR01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReaderGroupDelta {
    /// Group key label.
    pub group: String,
    /// Canonical exact baseline total string (`None` when group was absent in baseline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
    /// Canonical exact current total string (`None` when group is absent after operation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    /// Canonical exact signed delta string (e.g. `"-5"`, `"0"`, or `None` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<String>,
    /// Short human-readable status (`"unchanged"`, `"changed"`, `"absent"`, `"added"`).
    pub status: String,
}

/// Structured offline reader evaluation response with separate trust facts, per-operation
/// coverage, fresh request footprint, and hypothetical labeling (`T10`, `RFC 13 §1 & §5`, `PR01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluateReaderOperationResult {
    /// Stable operation discriminant (`baseline`, `filterResultRows`, `retractSourceAssertion`, `askQuestion`).
    pub operation_kind: String,
    /// Canonical operation label (`"Filter result rows"`, `"Retract source assertion"`, etc.).
    pub operation_label: String,
    /// Always `true` for counterfactual operations (`Filter result rows`, `Retract source assertion`).
    pub is_counterfactual: bool,
    /// Visible hypothetical label when `is_counterfactual == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hypothetical_label: Option<String>,
    /// Fresh canonical SHA-256 footprint/binding digest derived specifically for this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_footprint_digest: Option<String>,
    /// Canonical v2 `artifactDigest` of the verified `.ken` carrier (never mutated).
    pub carrier_artifact_digest: String,
    /// Verified bundle kind (`baseline` or `branch`).
    pub bundle_kind: BundleKindV2,
    /// Always `true` — every manifest entry was embedded locally and verified offline.
    pub offline_complete: bool,
    /// Verified Parley-vous cut identity derived from embedded cut files.
    pub cut_id: String,
    /// Target relation of the embedded investigation.
    pub relation: String,
    /// Canonical `data-query-ir/v1` SHA-256 digest of the active query plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_ir_digest: Option<String>,
    /// Active ratified numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_id: String,
    /// Canonical `ken.numeric-profile/v1` SHA-256 digest.
    pub numeric_profile_digest: String,
    /// Active execution profile identifier (`ken.exec/v1`).
    pub execution_profile: String,
    /// Separate transport integrity fact (`RFC 13 §5`).
    pub transport_integrity: String,
    /// Independent coverage verdict for this specific request (`Established`, `RequiresEvidence`, `Rejected`).
    pub evidence_coverage_status: ReaderCoverageStatus,
    /// Disclosure-safe coverage summary for this specific request.
    pub evidence_coverage_summary: String,
    /// Disclosure-safe refusal reason when `evidence_coverage_status != Established` (never leaks restricted IDs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_reason: Option<String>,
    /// Independent post-execution commitment match verdict (baseline only; `notProvided` for branches/ad-hoc).
    pub replay_match: ReplayMatchStatus,
    /// Separate source authentication fact (`"offline-local-only"`).
    pub source_authentication: String,
    /// Separate scenario status (`"observed-baseline"`, `"hypothetical-filter-result-rows"`,
    /// `"hypothetical-source-retraction"`, `"ad-hoc-question"`, `"unavailable-requires-evidence"`,
    /// `"unavailable-rejected"`).
    pub scenario_status: String,
    /// Independent per-operation coverage capabilities for the loaded carrier.
    pub available_operations: Vec<ReaderOperationCapability>,
    /// Visible baseline group keys available for `Filter result rows`.
    pub filterable_groups: Vec<String>,
    /// Publicly visible winning assertions available for `Retract source assertion`
    /// (strictly empty when complete Bronze history is unavailable).
    pub retractable_targets: Vec<ReaderVisibleTarget>,
    /// Recomputed output rows with exact values strictly tagged (strictly empty when refused).
    pub rows: Vec<WireRowOutput>,
    /// Canonical `ken.derivation-result/v1` SHA-256 hex digest of `rows` (`None` when refused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_digest: Option<String>,
    /// Sorted deduplicated native lineage references backing `rows` (empty when refused).
    pub lineage_refs: Vec<String>,
    /// Exact Rust-computed group deltas comparing baseline vs current counterfactual branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delta_summary: Vec<ReaderGroupDelta>,
    /// Preserved v1 `ken.rehearsal-receipt/v1` emitted exclusively by `Filter result rows`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rehearsal_receipt: Option<RehearsalReceipt>,
    /// Canonical `ken.scenario/v1` digest emitted exclusively by admitted `Retract source assertion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_digest: Option<String>,
    /// Always `true` — original baseline carrier bytes are preserved unchanged.
    pub baseline_preserved: bool,
}

/// Top-level versioned WebAssembly response envelope (`ken.wasm-response/v1`).
///
/// Mutually exclusive success vs failure: an error response never carries a `result`
/// field, guaranteeing malformed carriers, unknown profiles, cancellation, and budget
/// exhaustion yield zero successful output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase", deny_unknown_fields)]
pub enum WasmResponse {
    /// Operation completed and passed all verification checks.
    Ok {
        /// Wire version tag (`ken.wasm-response/v1`).
        version: String,
        /// Canonical operation result payload.
        result: JsonValue,
    },
    /// Operation failed closed; zero partial or successful output is returned.
    Error {
        /// Wire version tag (`ken.wasm-response/v1`).
        version: String,
        /// Deterministic structured error payload.
        error: WasmResponseError,
    },
}

impl WasmResponse {
    /// Constructs a canonical success response.
    #[must_use]
    pub fn ok(result: JsonValue) -> Self {
        Self::Ok {
            version: WASM_RESPONSE_VERSION.to_owned(),
            result,
        }
    }

    /// Constructs a canonical error response from `err`.
    #[must_use]
    pub fn error(err: &WasmAdapterError) -> Self {
        Self::Error {
            version: WASM_RESPONSE_VERSION.to_owned(),
            error: WasmResponseError {
                code: err.code,
                message: err.message.clone(),
                refusal_code: err.refusal_code.clone(),
            },
        }
    }
}
