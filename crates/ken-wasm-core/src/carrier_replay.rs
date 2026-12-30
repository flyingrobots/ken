//! In-memory `.ken` v2 carrier loader and end-to-end scenario replay orchestrator
//! (`RFC 13 §2–§5`, `PR06`, `T07`).
//!
//! Resolves every dependency strictly from decoded in-memory carrier bytes — zero
//! host filesystem I/O, zero network I/O, and zero wall-clock reads. Wires F08
//! checked operation admission, Parley-vous history resolution over
//! [`parley_vous_core::memory::MemoryFilesystem`], baseline replay with expected
//! outputs withheld, gated counterfactual branch execution, and private
//! `ken.branch-receipt/v1` attribution.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ken_bundle::{
    BundleEntryInputV2, BundleKindV2, BundleRoleV2, EntryAvailabilityV2, ParentRefV2,
    PortableBundleV2, decode_carrier_v2, encode_carrier_v2, encode_manifest_v2_jcs,
    export_bundle_v2, verify_bundle_v2,
};
use ken_canon::{decode_strict_json, domain_digest_hex};
use ken_catalog::{
    CatalogV2, MeasureLaw as CatalogMeasureLaw, RelationLayer, TemporalRole as CatalogTemporalRole,
    load_checked_catalog_pair_json,
};
use ken_compiler::containment::{
    ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
};
use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{
    CanonicalValue, CoverageManifest, EvidenceLimits, EvidenceSubject, ObservationKind,
    TypedFieldRef,
};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::operations::{
    DEFAULT_SOURCE_REHEARSAL_VERSION, OperationAdmissionOutcome, OperationAdmissionRequest,
    OperationAdmissionToken, OperationEvidenceBundle, OperationFootprintVariant,
    SourceHistoryInventory, SourceRehearsalSpec, SourceRetractionTarget, admit_operation,
};
use ken_compiler::trust::{
    OfflineTrustVerifier, PinnedCatalogPair, ScopeBinding, TrustSnapshot, UtcTimestamp,
    trust_snapshot_digest_hex,
};
use ken_compiler::{
    AdmissionOutcome, AdmittedPlan, AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_VERSION,
    DEFAULT_EXECUTION_PROFILE, Expr, FieldMeta, Layer, MeasureLaw, QueryIr, QueryNode,
    RelationMeta, RelationRef, SemanticType, TemporalRole, admit_query, query_ir_digest_hex,
};
use ken_delta::{
    BranchAttributionRequest, BranchDeltaStrategy, BranchLineageRecord, BranchReceiptMetadata,
    attribute_executed_branch, canonical_resolution_profile_digest_hex,
    compute_branch_delta_digest_hex, compute_branch_lineage_digest_hex,
    compute_branch_trace_digest_hex, verify_branch_lineage,
};
use ken_exec::{
    BranchCutProvider, BranchExecError, BranchExecutionOutcome, BranchRefusalReason,
    BranchRelationSchema, DERIVATION_RESULT_DOMAIN, DerivationReceipt, ExecContext,
    ExecutionMetadata, InMemoryCutProvider, ParleyBranchRequest, Row, Value,
    canonical_result_digest_hex, decode_silver_rows, emit_derivation_receipt, execute_with_budget,
    orchestrate_parley_scenario_branch, verify_derivation_receipt,
};
use ken_history::{
    Assertion, AssertionKind, AssertionOverlay, AuthoritativeInventory, CutManifest,
    PARLEY_PROVIDER_KIND, PARLEY_RESOLVER_VERSION, ScanError, ScenarioRefusalReason,
    build_source_history_inventory_from_cut, compute_assertion_overlay_digest, parse_assertion,
    parse_assertion_overlay_json, parse_authoritative_inventory_json, parse_manifest_json,
    resolve_assertions, resolve_verified_cut, scan_verified_cut,
    verify_and_scan_cut_with_limit_cancellable,
};
use ken_numeric::{ExactTracker, NumericProfile};
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, UnixNanos};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue, json};

use crate::adapter::CancelSignal;
use crate::base64::{decode_base64_bounded, encode_base64};
use crate::expected_result_json::decode_expected_result_strict_binary64;
use crate::profiles::verify_numeric_profile_binding;
use crate::protocol::{
    InspectCarrierResult, ReplayInvestigationRequest, ReplayInvestigationResult, ReplayMatchStatus,
    ReplayScenarioRequest, ReplayScenarioResult, WasmAdapterError, WasmClaimVerificationInput,
    WasmDeltaStrategy, WasmErrorCode, WasmLimits,
};
use crate::value_codec::encode_rows_to_wire;

/// Standard relative path for the Parley-vous `CutManifest` inside a carrier's `PinnedInput` set.
pub const CARRIER_CUT_MANIFEST_PATH: &str = "inputs/cut/manifest.json";

/// Standard relative path for the Parley-vous `AuthoritativeInventory` inside `PinnedInput`.
pub const CARRIER_CUT_INVENTORY_PATH: &str = "inputs/cut/inventory.json";

/// Standard relative path for the signed coverage claims inside `PinnedInput`.
pub const CARRIER_CLAIMS_PATH: &str = "inputs/evidence/claims.json";

/// Standard relative path prefix for raw Parley-vous cut JSONL files inside `PinnedInput`.
pub const CARRIER_CUT_FILES_PREFIX: &str = "inputs/cut/files/";

/// Standard relative path for the optional in-memory segment rows snapshot inside `PinnedInput`.
pub const CARRIER_SEGMENTS_PATH: &str = "inputs/evidence/segments.json";

/// Standard relative path for the optional Bronze `SourceHistoryInventory` inside `PinnedInput`.
pub const CARRIER_SOURCE_HISTORY_PATH: &str = "inputs/evidence/source_history.json";

pub(crate) const IN_MEMORY_CUT_ROOT: &str = "/ken-wasm-cut";

/// Wire DTO for the `NumericProfile` entry inside a `.ken` v2 carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CarrierNumericProfileDoc {
    /// Ratified profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub profile: String,
    /// Optional canonical `ken.numeric-profile/v1` digest verified against the native registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// Wire DTO for the `ExecutionProfile` entry inside a `.ken` v2 carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CarrierExecutionProfileDoc {
    /// Execution semantic profile identifier (must equal `ken.exec/v1`).
    pub profile: String,
}

/// Wire DTO for the `ResolutionProfile` entry inside a `.ken` v2 carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CarrierResolutionProfileDoc {
    /// Parley-vous resolver version string (must equal `ken.resolver/v1`).
    pub resolver_version: String,
}

/// Wire DTO for `inputs/evidence/segments.json` registering in-memory Silver segment rows
/// for `CutBoundSegmentStore` verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CarrierSegmentRowsDoc {
    /// Segment rows keyed by segment identifier.
    pub segments: BTreeMap<String, Vec<BTreeMap<String, CanonicalValue>>>,
}

/// Decodes and verifies a base64-encoded `.ken` v2 binary carrier under `limits`.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] with [`WasmErrorCode::LimitExceeded`] or
/// [`WasmErrorCode::MalformedCarrier`] on any decode, framing, digest, role, or bound failure.
pub fn decode_base64_carrier_v2(
    carrier_base64: &str,
    limits: &WasmLimits,
) -> Result<PortableBundleV2, WasmAdapterError> {
    let raw_bytes = decode_base64_bounded(carrier_base64, limits.bundle_limits.max_carrier_bytes)?;
    decode_carrier_v2(&raw_bytes, limits.bundle_limits).map_err(|e| {
        let code = match e {
            ken_bundle::BundleV2Error::LimitExceeded { .. } => WasmErrorCode::LimitExceeded,
            _ => WasmErrorCode::MalformedCarrier,
        };
        WasmAdapterError::new(code, format!("carrier verification failed: {e}"))
    })
}

/// Inspects a base64-encoded `.ken` v2 binary carrier in memory and summarizes its verified
/// identity and offline completeness.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if base64 decoding or `.ken` v2 verification fails.
pub fn inspect_carrier_in_memory(
    carrier_base64: &str,
    limits: &WasmLimits,
) -> Result<InspectCarrierResult, WasmAdapterError> {
    let bundle = decode_base64_carrier_v2(carrier_base64, limits)?;
    let caps = verify_bundle_v2(&bundle, limits.bundle_limits).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("carrier verification failed: {e}"),
        )
    })?;
    let embedded_entry_count = bundle
        .manifest
        .entries
        .iter()
        .filter(|e| matches!(e.availability, EntryAvailabilityV2::Embedded))
        .count();
    let external_entry_count = bundle
        .manifest
        .entries
        .len()
        .saturating_sub(embedded_entry_count);

    Ok(InspectCarrierResult {
        artifact_digest: bundle.manifest.artifact_digest,
        kind: bundle.manifest.kind,
        offline_complete: caps.offline_complete,
        embedded_entry_count,
        external_entry_count,
        parent_artifact_digest: bundle
            .manifest
            .parent
            .as_ref()
            .map(|p| p.parent_artifact_digest.clone()),
    })
}

/// Executes a full counterfactual scenario replay from a `.ken` v2 carrier purely in memory:
/// carrier verification → numeric profile verification → Parley-vous `MemoryFilesystem` mount →
/// F08 checked operation admission → baseline replay (expected withheld) & comparison →
/// counterfactual resolution & execution → `ken.branch-receipt/v1` attribution (`PR06`, `T07`).
///
/// # Errors
///
/// Returns [`WasmAdapterError`] fail-closed on cancellation, malformed carrier, non-offline
/// carrier, unknown or mismatched numeric profile, admission refusal, missing history,
/// baseline mismatch, budget exhaustion, or attribution failure.
pub fn replay_scenario_from_carrier(
    request: &ReplayScenarioRequest,
    limits: &WasmLimits,
    cancelled: &AtomicBool,
) -> Result<ReplayScenarioResult, WasmAdapterError> {
    let signal = CancelSignal::Borrowed(cancelled);
    replay_scenario_from_carrier_with_signal(request, limits, &signal)
}

/// Executes a full counterfactual scenario replay from a `.ken` v2 carrier purely in memory
/// with a shared [`Arc<AtomicBool>`] cancellation flag wired directly into [`ExecContext`],
/// enabling live mid-execution cancellation across history replay and query execution.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] fail-closed on cancellation, malformed carrier, non-offline
/// carrier, unknown or mismatched numeric profile, admission refusal, missing history,
/// baseline mismatch, budget exhaustion, or attribution failure.
pub fn replay_scenario_from_carrier_with_cancel_arc(
    request: &ReplayScenarioRequest,
    limits: &WasmLimits,
    cancelled: Arc<AtomicBool>,
) -> Result<ReplayScenarioResult, WasmAdapterError> {
    let signal = CancelSignal::Shared(cancelled);
    replay_scenario_from_carrier_with_signal(request, limits, &signal)
}

fn verify_branch_carrier_envelope(
    bundle: &PortableBundleV2,
    limits: &WasmLimits,
) -> Result<String, WasmAdapterError> {
    let caps = verify_bundle_v2(bundle, limits.bundle_limits).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("carrier verification failed: {e}"),
        )
    })?;
    if !caps.offline_complete {
        return Err(WasmAdapterError::new(
            WasmErrorCode::CarrierNotOfflineComplete,
            "carrier declares external dependencies; WASM execution resolves embedded in-memory inputs only",
        ));
    }
    if bundle.manifest.kind != BundleKindV2::Branch {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "scenario replay requires a branch v2 carrier",
        ));
    }
    bundle
        .manifest
        .parent
        .as_ref()
        .map(|p| p.parent_artifact_digest.clone())
        .ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                "branch carrier missing parent artifact digest",
            )
        })
}

pub(crate) fn replay_scenario_from_carrier_with_signal(
    request: &ReplayScenarioRequest,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<ReplayScenarioResult, WasmAdapterError> {
    cancel.check()?;

    let bundle = decode_base64_carrier_v2(&request.carrier_base64, limits)?;
    let parent_artifact_digest = verify_branch_carrier_envelope(&bundle, limits)?;

    cancel.check()?;
    let loaded = load_carrier_inputs(&bundle, limits)?;
    cancel.check()?;

    let source_token = run_in_memory_admission(&loaded, request, limits)?;
    cancel.check()?;

    let exec_ctx = cancel.to_exec_context([loaded.overlay.relation().to_owned()]);
    let plan = AdmittedPlan {
        query_ir_digest: loaded.query_ir_digest.clone(),
        cut_digest: loaded.cut_id.clone(),
        catalog_digest: loaded.base_catalog_digest.clone(),
        obligations: Vec::new(),
    };

    let branch_req = ParleyBranchRequest {
        inventory: &loaded.inventory,
        manifest: &loaded.cut_manifest,
        overlay: &loaded.overlay,
        relation: loaded.overlay.relation(),
        authorization_scope: &request.authorization_scope,
        source_history: Some(&loaded.source_history),
        admission_token: &source_token,
        plan: &plan,
        ir: &loaded.query_ir,
        schema: &loaded.branch_schema,
        expected_baseline_receipt: &loaded.expected_baseline_receipt,
        exec_ctx: &exec_ctx,
        disclosure_policy: request.disclosure_policy.into(),
        scenario_budget: limits.scenario_budget,
        exec_budget: limits.exact_budget,
    };

    let outcome = orchestrate_parley_scenario_branch(&loaded.fs, IN_MEMORY_CUT_ROOT, &branch_req);
    let executed = unwrap_branch_outcome(outcome)?;
    cancel.check()?;

    let attribution = run_branch_attribution(
        &executed,
        &loaded,
        &source_token,
        &parent_artifact_digest,
        &request.delta_strategy,
        &exec_ctx,
        limits,
    )?;

    let branch_trace_digest = compute_branch_trace_digest_hex(&attribution.trace)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::AttributionError, e.to_string()))?;
    let branch_lineage_digest = compute_branch_lineage_digest_hex(&attribution.lineage)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::AttributionError, e.to_string()))?;
    let branch_delta_digest =
        match &attribution.explanation {
            Some(exp) => Some(compute_branch_delta_digest_hex(exp).map_err(|e| {
                WasmAdapterError::new(WasmErrorCode::AttributionError, e.to_string())
            })?),
            None => None,
        };

    Ok(ReplayScenarioResult {
        is_counterfactual: true,
        carrier_artifact_digest: bundle.manifest.artifact_digest,
        numeric_profile_id: loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: loaded.numeric_profile_digest,
        baseline_receipt: executed.baseline_receipt,
        baseline_rows: encode_rows_to_wire(&executed.baseline_rows)?,
        branch_rows: encode_rows_to_wire(&executed.branch_rows)?,
        branch_result_digest: executed.branch_result_digest,
        branch_lineage_refs: executed.branch_lineage_refs,
        scenario_digest: attribution.scenario_digest.into_inner(),
        branch_trace_digest,
        branch_lineage_digest,
        delta_status: attribution.receipt.delta_status,
        branch_delta_digest,
        branch_receipt_digest: attribution.receipt_digest.into_inner(),
        branch_receipt: attribution.receipt,
    })
}

struct LoadedCarrierInputs {
    query_ir: QueryIr,
    query_ir_digest: String,
    base_catalog_digest: String,
    evidence_catalog_digest: String,
    relation_catalog: BTreeMap<String, RelationMeta>,
    branch_schema: BranchRelationSchema,
    numeric_profile: NumericProfile,
    numeric_profile_digest: String,
    resolution_profile_digest: String,
    coverage_manifest: CoverageManifest,
    trust_snapshot: TrustSnapshot,
    claims: BTreeMap<String, ClaimVerificationInput>,
    segment_rows: CarrierSegmentRowsDoc,
    overlay: AssertionOverlay,
    expected_baseline_receipt: DerivationReceipt,
    fs: MemoryFilesystem,
    cut_manifest: CutManifest,
    inventory: AuthoritativeInventory,
    cut_id: String,
    source_history: SourceHistoryInventory,
}

struct ValidatedCarrierProfiles {
    numeric_profile: NumericProfile,
    numeric_profile_digest: String,
    resolver_version: String,
    resolution_profile_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NumericProfileCompatDoc {
    profile: String,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    profile_digest: Option<String>,
}

fn validate_carrier_profiles(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
    query_ir: &QueryIr,
) -> Result<ValidatedCarrierProfiles, WasmAdapterError> {
    let num_doc: NumericProfileCompatDoc =
        parse_singleton_role_json(bundle, files_by_path, BundleRoleV2::NumericProfile)?;
    let declared_digest = match (num_doc.digest.as_deref(), num_doc.profile_digest.as_deref()) {
        (Some(a), Some(b)) if a != b => {
            return Err(WasmAdapterError::new(
                WasmErrorCode::NumericProfileMismatch,
                format!("numericProfile digest {a:?} disagrees with profileDigest {b:?}"),
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let (numeric_profile, numeric_profile_digest) =
        verify_numeric_profile_binding(&num_doc.profile, declared_digest)?;
    if query_ir.numeric_profile != numeric_profile.id() {
        return Err(WasmAdapterError::new(
            WasmErrorCode::NumericProfileMismatch,
            format!(
                "query IR numericProfile {:?} disagrees with carrier numericProfile {:?}",
                query_ir.numeric_profile,
                numeric_profile.id()
            ),
        ));
    }

    let exec_doc: CarrierExecutionProfileDoc =
        parse_singleton_role_json(bundle, files_by_path, BundleRoleV2::ExecutionProfile)?;
    if exec_doc.profile != DEFAULT_EXECUTION_PROFILE
        || query_ir.execution_profile != DEFAULT_EXECUTION_PROFILE
    {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("unsupported execution profile {:?}", exec_doc.profile),
        ));
    }

    let res_doc: CarrierResolutionProfileDoc =
        parse_singleton_role_json(bundle, files_by_path, BundleRoleV2::ResolutionProfile)?;
    if res_doc.resolver_version != PARLEY_RESOLVER_VERSION {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!(
                "unsupported resolver version {:?}; expected {PARLEY_RESOLVER_VERSION:?}",
                res_doc.resolver_version
            ),
        ));
    }
    let resolution_profile_digest =
        canonical_resolution_profile_digest_hex(&res_doc.resolver_version)
            .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;

    Ok(ValidatedCarrierProfiles {
        numeric_profile,
        numeric_profile_digest,
        resolver_version: res_doc.resolver_version,
        resolution_profile_digest,
    })
}

pub(crate) fn load_verified_catalog_pair(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
    numeric_profile: NumericProfile,
    relation: &str,
) -> Result<
    (
        String,
        String,
        BTreeMap<String, RelationMeta>,
        BranchRelationSchema,
    ),
    WasmAdapterError,
> {
    let base_bytes = get_singleton_role_bytes(bundle, files_by_path, BundleRoleV2::BaseCatalog)?;
    let base_str = std::str::from_utf8(base_bytes).map_err(|_| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "baseCatalog entry is not valid UTF-8",
        )
    })?;
    let ev_bytes = get_singleton_role_bytes(bundle, files_by_path, BundleRoleV2::EvidenceCatalog)?;
    let ev_str = std::str::from_utf8(ev_bytes).map_err(|_| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "evidenceCatalog entry is not valid UTF-8",
        )
    })?;

    let checked_pair = load_checked_catalog_pair_json(base_str, ev_str).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("catalog pair verification failed: {e}"),
        )
    })?;
    let base_catalog = checked_pair.base();
    if !base_catalog
        .numeric_profiles
        .iter()
        .any(|p| p == numeric_profile.id())
    {
        return Err(WasmAdapterError::new(
            WasmErrorCode::NumericProfileMismatch,
            format!(
                "base catalog does not enable numeric profile {:?}",
                numeric_profile.id()
            ),
        ));
    }

    let base_catalog_digest = checked_pair.base_digest().to_owned();
    let evidence_catalog_digest = checked_pair.companion_digest().to_owned();
    let relation_catalog = catalog_v2_to_relation_meta(base_catalog);
    let branch_schema = relation_schema_from_catalog(base_catalog, relation)?;

    Ok((
        base_catalog_digest,
        evidence_catalog_digest,
        relation_catalog,
        branch_schema,
    ))
}

fn catalog_v2_to_relation_meta(catalog: &CatalogV2) -> BTreeMap<String, RelationMeta> {
    let mut out = BTreeMap::new();
    for rel in &catalog.relations {
        let mut fields = BTreeMap::new();
        for f in &rel.fields {
            let law = match f.semantic_type.law {
                CatalogMeasureLaw::Sum => MeasureLaw::Sum,
                CatalogMeasureLaw::NonAdditive => MeasureLaw::NonAdditive,
                CatalogMeasureLaw::Ratio => MeasureLaw::Ratio,
            };
            let temporal_role = f.semantic_type.temporal_role.map(|t| match t {
                CatalogTemporalRole::EventTime => TemporalRole::EventTime,
                CatalogTemporalRole::ObservationTime => TemporalRole::ObservationTime,
            });
            fields.insert(
                f.id.clone(),
                FieldMeta {
                    field_id: f.id.clone(),
                    quantity_kind: f.semantic_type.quantity_kind.clone(),
                    unit: f.semantic_type.unit.clone(),
                    currency: f.semantic_type.currency.clone(),
                    temporal_role,
                    law,
                    additive_across: f.semantic_type.additive_across.iter().cloned().collect(),
                },
            );
        }
        out.insert(
            rel.name.clone(),
            RelationMeta {
                name: rel.name.clone(),
                grain: rel.grain.clone(),
                fields,
            },
        );
    }
    out
}

fn relation_schema_from_catalog(
    catalog: &CatalogV2,
    relation: &str,
) -> Result<BranchRelationSchema, WasmAdapterError> {
    let rel = catalog
        .relations
        .iter()
        .find(|r| r.name == relation)
        .ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("relation {relation:?} not found in baseCatalog"),
            )
        })?;
    if rel.layer != RelationLayer::Silver {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!(
                "relation {relation:?} must have Silver layer, found {:?}",
                rel.layer
            ),
        ));
    }
    let mut fields = Vec::with_capacity(rel.fields.len());
    let mut fact_id_field = None;
    for f in &rel.fields {
        let semantic_type = parse_physical_type(&f.physical_type)?;
        if f.id == "fact_id" && semantic_type == SemanticType::String {
            fact_id_field = Some("fact_id".to_owned());
        }
        let temporal_role = f.semantic_type.temporal_role.map(|t| match t {
            CatalogTemporalRole::EventTime => TemporalRole::EventTime,
            CatalogTemporalRole::ObservationTime => TemporalRole::ObservationTime,
        });
        fields.push(TypedFieldRef {
            field_id: f.id.clone(),
            semantic_type,
            unit: Some(f.semantic_type.unit.clone()),
            currency: f.semantic_type.currency.clone(),
            temporal_role,
        });
    }
    Ok(BranchRelationSchema {
        relation: rel.name.clone(),
        fact_id_field,
        fields,
    })
}

fn parse_physical_type(raw: &str) -> Result<SemanticType, WasmAdapterError> {
    match raw {
        "String" | "Text" | "Date" => Ok(SemanticType::String),
        "Int64" | "ExactInt" | "Integer" => Ok(SemanticType::ExactInt),
        "Rational" | "ExactRational" => Ok(SemanticType::ExactRational),
        "Float64" | "Binary64Finite" | "Float" => Ok(SemanticType::Binary64Finite),
        "Bool" | "Boolean" => Ok(SemanticType::Bool),
        "Timestamp" => Ok(SemanticType::Timestamp),
        other => Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("unsupported catalog physicalType {other:?}"),
        )),
    }
}

fn parse_verified_coverage_manifest(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
    base_catalog_digest: &str,
    evidence_catalog_digest: &str,
    expected_resolver_version: &str,
) -> Result<CoverageManifest, WasmAdapterError> {
    let coverage_manifest: CoverageManifest =
        parse_singleton_role_json(bundle, files_by_path, BundleRoleV2::CoverageManifest)?;
    if coverage_manifest.subject.catalog_digest != base_catalog_digest {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!(
                "coverage manifest catalogDigest {:?} disagrees with computed base catalog digest {base_catalog_digest:?}",
                coverage_manifest.subject.catalog_digest
            ),
        ));
    }
    if coverage_manifest.subject.evidence_catalog_digest.as_deref() != Some(evidence_catalog_digest)
    {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!(
                "coverage manifest evidenceCatalogDigest {:?} disagrees with computed evidence catalog digest {evidence_catalog_digest:?}",
                coverage_manifest.subject.evidence_catalog_digest
            ),
        ));
    }
    if coverage_manifest.subject.resolver_version != expected_resolver_version {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!(
                "coverage manifest resolverVersion {:?} disagrees with carrier resolution profile {expected_resolver_version:?}",
                coverage_manifest.subject.resolver_version
            ),
        ));
    }
    Ok(coverage_manifest)
}

fn parse_carrier_overlay(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
) -> Result<AssertionOverlay, WasmAdapterError> {
    let overlay_bytes =
        get_singleton_role_bytes(bundle, files_by_path, BundleRoleV2::AssertionOverlay)?;
    let overlay_str = std::str::from_utf8(overlay_bytes).map_err(|_| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "assertionOverlay entry is not valid UTF-8",
        )
    })?;
    parse_assertion_overlay_json(overlay_str).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("invalid assertion overlay in carrier: {e}"),
        )
    })
}

fn load_carrier_inputs(
    bundle: &PortableBundleV2,
    limits: &WasmLimits,
) -> Result<LoadedCarrierInputs, WasmAdapterError> {
    let files_by_path: BTreeMap<&str, &[u8]> = bundle
        .files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();

    let query_ir: QueryIr = parse_singleton_role_json(bundle, &files_by_path, BundleRoleV2::Query)?;
    let query_ir_digest = query_ir_digest_hex(&query_ir).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("invalid query IR in carrier: {e}"),
        )
    })?;
    let profiles = validate_carrier_profiles(bundle, &files_by_path, &query_ir)?;
    let overlay = parse_carrier_overlay(bundle, &files_by_path)?;
    let (base_catalog_digest, evidence_catalog_digest, relation_catalog, branch_schema) =
        load_verified_catalog_pair(
            bundle,
            &files_by_path,
            profiles.numeric_profile,
            overlay.relation(),
        )?;
    let coverage_manifest = parse_verified_coverage_manifest(
        bundle,
        &files_by_path,
        &base_catalog_digest,
        &evidence_catalog_digest,
        &profiles.resolver_version,
    )?;
    let trust_snapshot: TrustSnapshot =
        parse_singleton_role_json(bundle, &files_by_path, BundleRoleV2::TrustSnapshot)?;
    let expected_baseline_receipt: DerivationReceipt =
        parse_singleton_role_json(bundle, &files_by_path, BundleRoleV2::BaselineReceipt)?;

    let pinned_entries: BTreeMap<&str, &[u8]> = bundle
        .manifest
        .entries
        .iter()
        .filter(|e| e.role == BundleRoleV2::PinnedInput)
        .filter_map(|e| {
            files_by_path
                .get(e.path.as_str())
                .map(|b| (e.path.as_str(), *b))
        })
        .collect();

    let cut_manifest = parse_pinned_cut_manifest(&pinned_entries)?;
    let inventory = parse_pinned_inventory(&pinned_entries)?;
    let claims = parse_pinned_claims(&pinned_entries)?.ok_or_else(|| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("carrier missing pinned input {CARRIER_CLAIMS_PATH:?}"),
        )
    })?;
    let segment_rows = parse_pinned_segments(&pinned_entries)?;
    let fs = mount_in_memory_cut_fs(&pinned_entries, limits.max_cut_files)?;

    let scanned = scan_verified_cut(&fs, IN_MEMORY_CUT_ROOT, &cut_manifest).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("in-memory cut verification failed: {e}"),
        )
    })?;
    let source_history = build_source_history_inventory_from_cut(
        &fs,
        IN_MEMORY_CUT_ROOT,
        &inventory,
        &cut_manifest,
        overlay.relation(),
    )
    .map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::RequiresEvidence,
            format!("source history inventory reconstruction failed: {e}"),
        )
    })?;

    Ok(LoadedCarrierInputs {
        query_ir,
        query_ir_digest,
        base_catalog_digest,
        evidence_catalog_digest,
        relation_catalog,
        branch_schema,
        numeric_profile: profiles.numeric_profile,
        numeric_profile_digest: profiles.numeric_profile_digest,
        resolution_profile_digest: profiles.resolution_profile_digest,
        coverage_manifest,
        trust_snapshot,
        claims,
        segment_rows,
        overlay,
        expected_baseline_receipt,
        fs,
        cut_manifest,
        inventory,
        cut_id: scanned.cut_id,
        source_history,
    })
}

/// Fixed, architecture-independent per-row accounting overhead for in-memory
/// segment store budget checks (avoids 32-bit WASM vs 64-bit native divergence).
const SEGMENT_ROW_OVERHEAD_BYTES: usize = 32;

/// Fixed, architecture-independent per-field accounting overhead (`String` key +
/// `CanonicalValue` enum header + `BTreeMap` node overhead).
const SEGMENT_FIELD_OVERHEAD_BYTES: usize = 64;

fn estimate_canonical_value_bytes(value: &CanonicalValue) -> Option<usize> {
    let payload = match value {
        CanonicalValue::Null | CanonicalValue::Bool(_) | CanonicalValue::Binary64Finite(_) => 8,
        CanonicalValue::String(s) => s.len(),
        CanonicalValue::ExactInt(i) => i.as_str().len(),
        CanonicalValue::ExactRational(r) => r.num().len().checked_add(r.den().len())?,
    };
    SEGMENT_FIELD_OVERHEAD_BYTES.checked_add(payload)
}

fn estimate_segment_rows_bytes(rows: &[BTreeMap<String, CanonicalValue>]) -> Option<usize> {
    let mut total: usize = 0;
    for row in rows {
        total = total.checked_add(SEGMENT_ROW_OVERHEAD_BYTES)?;
        for (k, v) in row {
            let entry_bytes = k.len().checked_add(estimate_canonical_value_bytes(v)?)?;
            total = total.checked_add(entry_bytes)?;
        }
    }
    Some(total)
}

struct SegmentRetentionTracker {
    retained_rows: usize,
    retained_bytes: usize,
    max_rows: usize,
    max_bytes: usize,
}

impl SegmentRetentionTracker {
    fn new(limits: &WasmLimits) -> Self {
        Self {
            retained_rows: 0,
            retained_bytes: 0,
            max_rows: limits.max_rows,
            max_bytes: limits
                .bundle_limits
                .max_carrier_bytes
                .min(limits.max_request_bytes),
        }
    }

    fn reserve(&mut self, add_rows: usize, add_bytes: usize) -> Result<(), WasmAdapterError> {
        let next_rows = self.retained_rows.checked_add(add_rows).ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::BudgetExhausted,
                format!(
                    "segment store retained row count overflows max_rows ({})",
                    self.max_rows
                ),
            )
        })?;
        if next_rows > self.max_rows {
            return Err(WasmAdapterError::new(
                WasmErrorCode::BudgetExhausted,
                format!(
                    "segment store retained row count {next_rows} exceeds max_rows ({})",
                    self.max_rows
                ),
            ));
        }
        let next_bytes = self.retained_bytes.checked_add(add_bytes).ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::BudgetExhausted,
                format!(
                    "segment store retained byte footprint overflows cap ({})",
                    self.max_bytes
                ),
            )
        })?;
        if next_bytes > self.max_bytes {
            return Err(WasmAdapterError::new(
                WasmErrorCode::BudgetExhausted,
                format!(
                    "segment store retained byte footprint {next_bytes} exceeds cap ({})",
                    self.max_bytes
                ),
            ));
        }
        self.retained_rows = next_rows;
        self.retained_bytes = next_bytes;
        Ok(())
    }
}

fn register_bronze_segments(
    store: &mut CutBoundSegmentStore,
    loaded: &LoadedCarrierInputs,
    first_non_empty_rows: Option<(&[BTreeMap<String, CanonicalValue>], usize)>,
    tracker: &mut SegmentRetentionTracker,
) -> Result<(), WasmAdapterError> {
    let bronze_count = loaded
        .coverage_manifest
        .segments
        .iter()
        .filter(|seg| seg.layer == Layer::Bronze)
        .count();
    if bronze_count == 0 {
        return Err(WasmAdapterError::new(
            WasmErrorCode::RequiresEvidence,
            "coverage manifest declares no Bronze segment for source history",
        ));
    }

    if let Some((template_rows, template_bytes)) = first_non_empty_rows {
        let total_bronze_rows = template_rows
            .len()
            .checked_mul(bronze_count)
            .ok_or_else(|| {
                WasmAdapterError::new(
                    WasmErrorCode::BudgetExhausted,
                    format!(
                        "Bronze segment clone row count overflows max_rows ({})",
                        tracker.max_rows
                    ),
                )
            })?;
        let total_bronze_bytes = template_bytes.checked_mul(bronze_count).ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::BudgetExhausted,
                format!(
                    "Bronze segment clone byte footprint overflows cap ({})",
                    tracker.max_bytes
                ),
            )
        })?;
        tracker.reserve(total_bronze_rows, total_bronze_bytes)?;
    }

    let bronze_digest = loaded
        .source_history
        .canonical_digest_hex()
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::AdmissionRefused, e.to_string()))?;
    for seg in &loaded.coverage_manifest.segments {
        if seg.layer == Layer::Bronze {
            let bronze_rows: Vec<SegmentRow> = first_non_empty_rows
                .map(|(rows, _)| {
                    rows.iter()
                        .map(|values| SegmentRow {
                            values: values.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            store
                .register_verified_segment(&seg.segment_id, &bronze_digest, bronze_rows)
                .map_err(|e| {
                    WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string())
                })?;
        }
    }
    Ok(())
}

fn build_in_memory_segment_store(
    loaded: &LoadedCarrierInputs,
    limits: &WasmLimits,
) -> Result<CutBoundSegmentStore, WasmAdapterError> {
    let mut store = CutBoundSegmentStore::new(
        PARLEY_PROVIDER_KIND,
        loaded.overlay.namespace(),
        &loaded.cut_id,
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::AdmissionRefused, e.to_string()))?;
    let mut tracker = SegmentRetentionTracker::new(limits);
    let mut first_non_empty_rows: Option<(&[BTreeMap<String, CanonicalValue>], usize)> = None;

    for (seg_id, rows) in &loaded.segment_rows.segments {
        let seg_bytes = estimate_segment_rows_bytes(rows).ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::BudgetExhausted,
                format!(
                    "segment {seg_id:?} byte footprint overflows cap ({})",
                    tracker.max_bytes
                ),
            )
        })?;
        tracker.reserve(rows.len(), seg_bytes)?;
        if first_non_empty_rows.is_none() && !rows.is_empty() {
            first_non_empty_rows = Some((rows.as_slice(), seg_bytes));
        }
        let seg_rows: Vec<SegmentRow> = rows
            .iter()
            .map(|values| SegmentRow {
                values: values.clone(),
            })
            .collect();
        let _ = store
            .register_segment_rows(seg_id, seg_rows)
            .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    }

    register_bronze_segments(&mut store, loaded, first_non_empty_rows, &mut tracker)?;
    Ok(store)
}

fn build_source_rehearsal_variant(
    loaded: &LoadedCarrierInputs,
    scope_digest: &str,
) -> Result<OperationFootprintVariant, WasmAdapterError> {
    let overlay_digest = compute_assertion_overlay_digest(&loaded.overlay)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let subject = EvidenceSubject {
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: loaded.overlay.namespace().to_owned(),
        native_cut_digest: loaded.cut_id.clone(),
        resolver_version: loaded.coverage_manifest.subject.resolver_version.clone(),
        catalog_digest: loaded.base_catalog_digest.clone(),
        evidence_catalog_digest: Some(loaded.evidence_catalog_digest.clone()),
        numeric_profile_id: loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        scope_digest: scope_digest.to_owned(),
    };
    let resolved_baseline =
        resolve_verified_cut(&loaded.fs, IN_MEMORY_CUT_ROOT, &loaded.cut_manifest).map_err(
            |e| {
                WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    format!("in-memory baseline resolution failed: {e}"),
                )
            },
        )?;
    let competing_fact_ids = resolved_baseline
        .rows
        .iter()
        .map(|r| r.fact_id.clone())
        .collect();
    let targets = loaded
        .overlay
        .targets()
        .iter()
        .map(|t| SourceRetractionTarget {
            fact_id: t.fact_id().to_owned(),
            run: t.run().to_owned(),
            seq: t.seq(),
        })
        .collect();
    Ok(OperationFootprintVariant::SourceRehearsal {
        spec: SourceRehearsalSpec {
            baseline_subject: subject,
            scenario_id: loaded.overlay.scenario_id().to_owned(),
            scenario_digest: overlay_digest,
            explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
            targets,
            competing_fact_ids,
        },
    })
}

fn build_offline_verifier(
    keys: &[crate::protocol::WasmVerifierKey],
) -> Result<OfflineTrustVerifier, WasmAdapterError> {
    let mut verifier = OfflineTrustVerifier::new();
    for key in keys {
        let _ = verifier
            .register_key(&key.key_id, &key.algorithm, &key.secret_hex)
            .map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::AdmissionRefused,
                    format!("invalid verifier key {:?}: {e}", key.key_id),
                )
            })?;
    }
    Ok(verifier)
}

fn run_in_memory_admission(
    loaded: &LoadedCarrierInputs,
    request: &ReplayScenarioRequest,
    limits: &WasmLimits,
) -> Result<OperationAdmissionToken, WasmAdapterError> {
    let verifier = build_offline_verifier(&request.verifier_keys)?;

    let catalog_pair =
        PinnedCatalogPair::new(&loaded.base_catalog_digest, &loaded.evidence_catalog_digest)
            .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let scope_binding = ScopeBinding::new(&request.audience, &request.authorization_scope)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::AdmissionRefused, e.to_string()))?;
    let eval_time = UtcTimestamp::parse(&request.evaluation_time)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::InvalidRequest, e.to_string()))?;
    let store = build_in_memory_segment_store(loaded, limits)?;
    let variant = build_source_rehearsal_variant(loaded, scope_binding.scope_digest())?;

    let authorization = CheckedAuthorization {
        audience: request.audience.clone(),
        grant: AudienceGrant::Entitled,
        population_scope: request.authorization_scope.clone(),
        authorized_relations: BTreeSet::from([loaded.overlay.relation().to_owned()]),
        permitted_observations: BTreeSet::from([
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
            ObservationKind::ResolutionHistory,
        ]),
        disclosure_policy: request.disclosure_policy.into(),
    };

    let field_types: BTreeMap<(String, String), ken_compiler::SemanticType> = loaded
        .branch_schema
        .fields
        .iter()
        .map(|f| {
            (
                (loaded.overlay.relation().to_owned(), f.field_id.clone()),
                f.semantic_type,
            )
        })
        .collect();
    let empty_disjoint = BTreeSet::new();
    let trust_digest = trust_snapshot_digest_hex(&loaded.trust_snapshot)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::AdmissionRefused, e.to_string()))?;
    let solver_config = CoverageSolverConfig {
        admission_policy_digest: "6".repeat(64),
        trust_profile_digest: trust_digest,
        proof_budget: ProofBudget::DEFAULT,
        evidence_limits: EvidenceLimits::DEFAULT,
    };
    let req = OperationAdmissionRequest {
        ir: &loaded.query_ir,
        variant: &variant,
        catalog: &loaded.relation_catalog,
        catalog_pair: &catalog_pair,
        field_types: &field_types,
        evidence: OperationEvidenceBundle::SingleSubject {
            manifest: &loaded.coverage_manifest,
            claim_inputs: &loaded.claims,
            content_adapter: &store,
            source_history: Some(&loaded.source_history),
        },
        trust_snapshot: &loaded.trust_snapshot,
        authorization: &authorization,
        evaluation_time: eval_time,
        live_revocation_verified: false,
        disjointness_evidence: &[],
        required_disjointness_fields: &empty_disjoint,
        footprint_limits: FootprintLimits::DEFAULT,
        domain_budget: DomainBudget::DEFAULT,
        solver_config: &solver_config,
    };

    match admit_operation(&req, &verifier) {
        OperationAdmissionOutcome::Admitted(token) => Ok(*token),
        OperationAdmissionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
            ..
        } => {
            let diag = reason.to_consumer_diagnostic(disclosure_policy);
            Err(WasmAdapterError::with_refusal(
                WasmErrorCode::RequiresEvidence,
                "REQUIRES_EVIDENCE",
                diag.message,
            ))
        }
        OperationAdmissionOutcome::Rejected {
            reason,
            disclosure_policy,
            ..
        } => {
            let diag = reason.to_consumer_diagnostic(disclosure_policy);
            Err(WasmAdapterError::with_refusal(
                WasmErrorCode::AdmissionRefused,
                "ADMISSION_REJECTED",
                diag.message,
            ))
        }
    }
}

fn unwrap_branch_outcome(
    outcome: BranchExecutionOutcome,
) -> Result<ken_exec::ExecutedBranch, WasmAdapterError> {
    match outcome {
        BranchExecutionOutcome::Executed(executed) => Ok(*executed),
        BranchExecutionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
            ..
        } => {
            let diag = reason.to_consumer_diagnostic(disclosure_policy);
            Err(WasmAdapterError::with_refusal(
                WasmErrorCode::RequiresEvidence,
                reason.code(),
                diag.message,
            ))
        }
        BranchExecutionOutcome::Rejected {
            reason,
            disclosure_policy,
            ..
        } => {
            let code = match &reason {
                BranchRefusalReason::ScenarioResolution(
                    ScenarioRefusalReason::BudgetExceeded { .. },
                ) => WasmErrorCode::BudgetExhausted,
                other if other.code() == "BUDGET_EXCEEDED" => WasmErrorCode::BudgetExhausted,
                _ => WasmErrorCode::ScenarioRejected,
            };
            let diag = reason.to_consumer_diagnostic(disclosure_policy);
            Err(WasmAdapterError::with_refusal(
                code,
                reason.code(),
                diag.message,
            ))
        }
        BranchExecutionOutcome::Failed {
            error,
            disclosure_policy,
            ..
        } => {
            let code = match &error {
                BranchExecError::Cancelled => WasmErrorCode::Cancelled,
                BranchExecError::Exec(exec_err) => {
                    WasmAdapterError::from_exec(exec_err.clone()).code
                }
                BranchExecError::InvalidSchema { .. } | BranchExecError::RowDecode { .. } | _ => {
                    WasmErrorCode::ExecutionError
                }
            };
            let diag = error.to_consumer_diagnostic(disclosure_policy);
            Err(WasmAdapterError::with_refusal(
                code,
                error.code(),
                diag.message,
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonicalFieldValueKey {
    Null,
    Bool(bool),
    String(String),
    ExactInt(String),
    ExactRational(String, String),
    Binary64Finite(u64),
}

type RowFieldKey = BTreeMap<String, CanonicalFieldValueKey>;

fn row_field_key(row: &Row) -> RowFieldKey {
    row.fields
        .iter()
        .map(|(k, v)| {
            let key = match v {
                Value::Null => CanonicalFieldValueKey::Null,
                Value::Bool(b) => CanonicalFieldValueKey::Bool(*b),
                Value::String(s) => CanonicalFieldValueKey::String(s.clone()),
                Value::ExactInt(i) => CanonicalFieldValueKey::ExactInt(i.to_canonical_string()),
                Value::ExactRational(r) => {
                    CanonicalFieldValueKey::ExactRational(r.num_string(), r.den_string())
                }
                Value::Binary64Finite(f) => {
                    let normalized = if *f == 0.0 { 0.0 } else { *f };
                    CanonicalFieldValueKey::Binary64Finite(normalized.to_bits())
                }
            };
            (k.clone(), key)
        })
        .collect()
}

fn contains_group(node: &QueryNode) -> bool {
    match node {
        QueryNode::Scan { .. } => false,
        QueryNode::Group { .. } => true,
        QueryNode::Filter { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => contains_group(input),
    }
}

fn contains_group_or_project(node: &QueryNode) -> bool {
    match node {
        QueryNode::Scan { .. } => false,
        QueryNode::Group { .. } | QueryNode::Project { .. } => true,
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => contains_group_or_project(input),
    }
}

#[derive(Default)]
struct QueryAttributionShape {
    pre_group_filters: Vec<Expr>,
    has_post_filter: bool,
    has_inner_limit: bool,
}

fn inspect_query_attribution_shape(
    node: &QueryNode,
    below_group: bool,
    shape: &mut QueryAttributionShape,
) {
    match node {
        QueryNode::Scan { .. } => {}
        QueryNode::Filter { input, predicate } => {
            inspect_query_attribution_shape(input, below_group, shape);
            if below_group && !contains_group_or_project(input) {
                shape.pre_group_filters.push(predicate.clone());
            } else if contains_group_or_project(input) {
                shape.has_post_filter = true;
            } else {
                shape.pre_group_filters.push(predicate.clone());
            }
        }
        QueryNode::Group { input, .. } => {
            inspect_query_attribution_shape(input, true, shape);
        }
        QueryNode::Limit { input, .. } => {
            // A Limit below Group (or a Limit with no Group below it when Silver-row
            // additive/AVG/order-stat decomposition runs over all rows) changes the
            // population seen by aggregation. Outer Limit strictly above Group stays
            // valid for RankBoundary / AdditiveWithRankBoundary.
            if below_group || !contains_group(input) {
                shape.has_inner_limit = true;
            }
            inspect_query_attribution_shape(input, below_group, shape);
        }
        QueryNode::Project { input, .. } | QueryNode::Sort { input, .. } => {
            inspect_query_attribution_shape(input, below_group, shape);
        }
    }
}

fn strategy_accepts_silver_predicate(strategy: &WasmDeltaStrategy) -> bool {
    matches!(
        strategy,
        WasmDeltaStrategy::AdditiveSum { .. }
            | WasmDeltaStrategy::AdditiveCount { .. }
            | WasmDeltaStrategy::Avg { .. }
            | WasmDeltaStrategy::OrderStat { .. }
            | WasmDeltaStrategy::AdditiveWithRankBoundary { .. }
    )
}

fn evaluate_silver_filter_keys(
    loaded: &LoadedCarrierInputs,
    executed: &ken_exec::ExecutedBranch,
    pre_group_filters: &[Expr],
    exec_ctx: &ExecContext,
    limits: &WasmLimits,
) -> Result<BTreeSet<RowFieldKey>, WasmAdapterError> {
    let relation = loaded.overlay.relation();
    let mut root = QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: relation.to_owned(),
            schema_digest: None,
        },
    };
    for pred in pre_group_filters {
        root = QueryNode::Filter {
            input: Box::new(root),
            predicate: pred.clone(),
        };
    }
    let filter_ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        root,
        parameters: loaded.query_ir.parameters.clone(),
        numeric_profile: loaded.query_ir.numeric_profile.clone(),
        execution_profile: loaded.query_ir.execution_profile.clone(),
    };
    let filter_ir_digest = query_ir_digest_hex(&filter_ir).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::AttributionError,
            format!("invalid WHERE filter predicate for branch delta attribution: {e}"),
        )
    })?;
    let filter_plan = AdmittedPlan {
        query_ir_digest: filter_ir_digest,
        cut_digest: loaded.cut_id.clone(),
        catalog_digest: loaded.base_catalog_digest.clone(),
        obligations: Vec::new(),
    };

    let mut combined_rows = Vec::with_capacity(
        executed
            .baseline_silver_rows
            .len()
            .saturating_add(executed.branch_silver_rows.len()),
    );
    combined_rows.extend(executed.baseline_silver_rows.iter().cloned());
    combined_rows.extend(executed.branch_silver_rows.iter().cloned());

    let mut provider = InMemoryCutProvider::new();
    provider.insert(&loaded.cut_id, relation, combined_rows);

    let matched = execute_with_budget(
        &filter_plan,
        &filter_ir,
        &provider,
        exec_ctx,
        limits.exact_budget,
    )
    .map_err(WasmAdapterError::from_exec)?;

    Ok(matched.iter().map(row_field_key).collect())
}

fn build_delta_strategy<'a>(
    strategy_wire: &'a WasmDeltaStrategy,
    grain_refs: &'a [&'a str],
    predicate: Option<&'a dyn Fn(&Row) -> bool>,
) -> BranchDeltaStrategy<'a> {
    match strategy_wire {
        WasmDeltaStrategy::SilverDiffOnly { .. } => BranchDeltaStrategy::SilverDiffOnly {
            grain_fields: grain_refs,
        },
        WasmDeltaStrategy::AdditiveSum {
            group_field,
            measure_field,
            ..
        } => BranchDeltaStrategy::AdditiveSum {
            grain_fields: grain_refs,
            group_field: group_field.as_str(),
            measure_field: measure_field.as_str(),
            predicate,
        },
        WasmDeltaStrategy::AdditiveCount { group_field, .. } => {
            BranchDeltaStrategy::AdditiveCount {
                grain_fields: grain_refs,
                group_field: group_field.as_str(),
                predicate,
            }
        }
        WasmDeltaStrategy::Avg { measure_field, .. } => BranchDeltaStrategy::Avg {
            grain_fields: grain_refs,
            measure_field: measure_field.as_str(),
            predicate,
        },
        WasmDeltaStrategy::OrderStat {
            stat,
            measure_field,
            ..
        } => BranchDeltaStrategy::OrderStat {
            stat: (*stat).into(),
            grain_fields: grain_refs,
            measure_field: measure_field.as_str(),
            predicate,
        },
        WasmDeltaStrategy::RankBoundary {
            rank_field, limit, ..
        } => BranchDeltaStrategy::RankBoundary {
            grain_fields: grain_refs,
            rank_field: rank_field.as_str(),
            limit: *limit,
        },
        WasmDeltaStrategy::AdditiveWithRankBoundary {
            group_field,
            measure_field,
            rank_field,
            limit,
            ..
        } => BranchDeltaStrategy::AdditiveWithRankBoundary {
            grain_fields: grain_refs,
            group_field: group_field.as_str(),
            measure_field: measure_field.as_str(),
            rank_field: rank_field.as_str(),
            limit: *limit,
            predicate,
        },
        WasmDeltaStrategy::Unsupported { measure, reason } => BranchDeltaStrategy::Unsupported {
            measure: measure.as_str(),
            reason: reason.as_str(),
        },
    }
}

fn run_branch_attribution(
    executed: &ken_exec::ExecutedBranch,
    loaded: &LoadedCarrierInputs,
    source_token: &OperationAdmissionToken,
    parent_artifact_digest: &str,
    strategy_wire: &WasmDeltaStrategy,
    exec_ctx: &ExecContext,
    limits: &WasmLimits,
) -> Result<ken_delta::BranchAttribution, WasmAdapterError> {
    let grain_refs_storage: Vec<&str> = match strategy_wire {
        WasmDeltaStrategy::SilverDiffOnly { grain_fields }
        | WasmDeltaStrategy::AdditiveSum { grain_fields, .. }
        | WasmDeltaStrategy::AdditiveCount { grain_fields, .. }
        | WasmDeltaStrategy::Avg { grain_fields, .. }
        | WasmDeltaStrategy::OrderStat { grain_fields, .. }
        | WasmDeltaStrategy::RankBoundary { grain_fields, .. }
        | WasmDeltaStrategy::AdditiveWithRankBoundary { grain_fields, .. } => {
            grain_fields.iter().map(String::as_str).collect()
        }
        WasmDeltaStrategy::Unsupported { .. } => Vec::new(),
    };

    let mut shape = QueryAttributionShape::default();
    inspect_query_attribution_shape(&loaded.query_ir.root, false, &mut shape);
    if shape.has_post_filter
        && !matches!(
            strategy_wire,
            WasmDeltaStrategy::SilverDiffOnly { .. } | WasmDeltaStrategy::Unsupported { .. }
        )
    {
        return Err(WasmAdapterError::new(
            WasmErrorCode::AttributionError,
            "post-group or post-projection filter predicate is unsupported for Silver-row delta decomposition",
        ));
    }
    if shape.has_inner_limit && strategy_accepts_silver_predicate(strategy_wire) {
        return Err(WasmAdapterError::new(
            WasmErrorCode::AttributionError,
            "inner or pre-group LIMIT is unsupported for Silver-row delta decomposition",
        ));
    }

    let matching_keys = if !shape.pre_group_filters.is_empty()
        && strategy_accepts_silver_predicate(strategy_wire)
    {
        Some(evaluate_silver_filter_keys(
            loaded,
            executed,
            &shape.pre_group_filters,
            exec_ctx,
            limits,
        )?)
    } else {
        None
    };

    let pred_closure = matching_keys
        .as_ref()
        .map(|keys| move |row: &Row| keys.contains(&row_field_key(row)));
    let predicate_ref: Option<&dyn Fn(&Row) -> bool> =
        pred_closure.as_ref().map(|f| f as &dyn Fn(&Row) -> bool);

    let strategy = build_delta_strategy(strategy_wire, &grain_refs_storage, predicate_ref);

    let metadata = BranchReceiptMetadata {
        invocation_id: "ken-wasm-deterministic".to_owned(),
        physical_plan_id: "ken-wasm-in-memory".to_owned(),
        elapsed_ms: 0,
        cache_hit: false,
        viewer_build: None,
    };

    let req = BranchAttributionRequest {
        executed,
        overlay: &loaded.overlay,
        admission_token: source_token,
        parent_artifact_digest,
        evidence_catalog_digest: &loaded.evidence_catalog_digest,
        resolution_profile_digest: &loaded.resolution_profile_digest,
        strategy,
        budget: limits.exact_budget,
        metadata: &metadata,
    };
    attribute_executed_branch(&req).map_err(|e| {
        let code = match &e {
            ken_delta::BranchReceiptError::Delta(ken_delta::DeltaError::Exact(exact_err)) => {
                WasmAdapterError::from_exact(exact_err).code
            }
            _ => WasmErrorCode::AttributionError,
        };
        WasmAdapterError::new(code, e.to_string())
    })
}

fn get_singleton_role_bytes<'a>(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&'a str, &'a [u8]>,
    role: BundleRoleV2,
) -> Result<&'a [u8], WasmAdapterError> {
    let entry = bundle
        .manifest
        .entries
        .iter()
        .find(|e| e.role == role)
        .ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("carrier missing required role {:?}", role.as_str()),
            )
        })?;
    files_by_path
        .get(entry.path.as_str())
        .copied()
        .ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::CarrierNotOfflineComplete,
                format!("carrier entry {:?} is not embedded locally", entry.path),
            )
        })
}

pub(crate) fn parse_singleton_role_json<T: serde::de::DeserializeOwned>(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
    role: BundleRoleV2,
) -> Result<T, WasmAdapterError> {
    let bytes = get_singleton_role_bytes(bundle, files_by_path, role)?;
    let raw = std::str::from_utf8(bytes).map_err(|_| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("carrier entry for role {:?} is not UTF-8", role.as_str()),
        )
    })?;
    let strict_val = decode_strict_json(raw.as_bytes()).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("strict JSON error in role {:?}: {e}", role.as_str()),
        )
    })?;
    serde_json::from_value(strict_val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("schema decode error in role {:?}: {e}", role.as_str()),
        )
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinnedParleyCutCompatDoc {
    format: String,
    inventory: AuthoritativeInventory,
    manifest: CutManifest,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum CompatWitnessProof {
    None,
    Attestation {
        #[serde(alias = "proof")]
        attestation: ken_compiler::trust::AttestationProof,
    },
    LocalReconstruction {
        #[serde(alias = "proof")]
        reconstruction: ken_compiler::trust::ReconstructionProof,
    },
    HistoryUnavailable {
        detail: String,
    },
}

impl From<CompatWitnessProof> for ken_compiler::trust::WitnessProof {
    fn from(value: CompatWitnessProof) -> Self {
        match value {
            CompatWitnessProof::None => Self::None,
            CompatWitnessProof::Attestation { attestation } => Self::Attestation(attestation),
            CompatWitnessProof::LocalReconstruction { reconstruction } => {
                Self::LocalReconstruction(reconstruction)
            }
            CompatWitnessProof::HistoryUnavailable { detail } => {
                Self::HistoryUnavailable { detail }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoverageClaimProofCompatEntry {
    claim_id: String,
    witness: ken_compiler::evidence::CoverageWitness,
    proof: CompatWitnessProof,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoverageClaimProofsCompatDoc {
    format: String,
    claims: Vec<CoverageClaimProofCompatEntry>,
}

fn find_pinned_parley_cut_compat(
    pinned: &BTreeMap<&str, &[u8]>,
) -> Result<Option<PinnedParleyCutCompatDoc>, WasmAdapterError> {
    let mut found: Option<PinnedParleyCutCompatDoc> = None;
    for bytes in pinned.values() {
        let Ok(JsonValue::Object(obj)) = decode_strict_json(bytes) else {
            continue;
        };
        if obj.get("format").and_then(JsonValue::as_str) == Some("ken.pinned-parley-cut/v1") {
            if found.is_some() {
                return Err(WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    "multiple ken.pinned-parley-cut/v1 entries in pinnedInput",
                ));
            }
            let parsed: PinnedParleyCutCompatDoc = serde_json::from_value(JsonValue::Object(obj))
                .map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    format!("invalid ken.pinned-parley-cut/v1 entry: {e}"),
                )
            })?;
            if parsed.format != "ken.pinned-parley-cut/v1" {
                return Err(WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    "unexpected format in pinned parley cut entry",
                ));
            }
            found = Some(parsed);
        }
    }
    Ok(found)
}

pub(crate) fn parse_pinned_cut_manifest(
    pinned: &BTreeMap<&str, &[u8]>,
) -> Result<CutManifest, WasmAdapterError> {
    let compat = find_pinned_parley_cut_compat(pinned)?;
    if let Some(bytes) = pinned.get(CARRIER_CUT_MANIFEST_PATH).copied() {
        if compat.is_some() {
            return Err(WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!(
                    "carrier contains both {CARRIER_CUT_MANIFEST_PATH:?} and ken.pinned-parley-cut/v1 entries"
                ),
            ));
        }
        let s = std::str::from_utf8(bytes).map_err(|_| {
            WasmAdapterError::new(WasmErrorCode::MalformedCarrier, "cut manifest not UTF-8")
        })?;
        return parse_manifest_json(s).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("invalid cut manifest: {e}"),
            )
        });
    }
    if let Some(compat) = compat {
        return Ok(compat.manifest);
    }
    Err(WasmAdapterError::new(
        WasmErrorCode::MalformedCarrier,
        format!("carrier missing pinned input {CARRIER_CUT_MANIFEST_PATH:?}"),
    ))
}

pub(crate) fn parse_pinned_inventory(
    pinned: &BTreeMap<&str, &[u8]>,
) -> Result<AuthoritativeInventory, WasmAdapterError> {
    let compat = find_pinned_parley_cut_compat(pinned)?;
    if let Some(bytes) = pinned.get(CARRIER_CUT_INVENTORY_PATH).copied() {
        if compat.is_some() {
            return Err(WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!(
                    "carrier contains both {CARRIER_CUT_INVENTORY_PATH:?} and ken.pinned-parley-cut/v1 entries"
                ),
            ));
        }
        let s = std::str::from_utf8(bytes).map_err(|_| {
            WasmAdapterError::new(WasmErrorCode::MalformedCarrier, "inventory not UTF-8")
        })?;
        return parse_authoritative_inventory_json(s).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("invalid authoritative inventory: {e}"),
            )
        });
    }
    if let Some(compat) = compat {
        return Ok(compat.inventory);
    }
    Err(WasmAdapterError::new(
        WasmErrorCode::MalformedCarrier,
        format!("carrier missing pinned input {CARRIER_CUT_INVENTORY_PATH:?}"),
    ))
}

fn parse_coverage_claim_proofs_compat(
    val: JsonValue,
) -> Result<BTreeMap<String, ClaimVerificationInput>, WasmAdapterError> {
    let parsed: CoverageClaimProofsCompatDoc = serde_json::from_value(val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("invalid ken.coverage-claim-proofs/v1 entry: {e}"),
        )
    })?;
    if parsed.format != "ken.coverage-claim-proofs/v1" {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "unexpected format in coverage claim proofs entry",
        ));
    }
    let mut claim_map = BTreeMap::new();
    for c in parsed.claims {
        if claim_map
            .insert(
                c.claim_id.clone(),
                ClaimVerificationInput {
                    witness: c.witness,
                    proof: c.proof.into(),
                },
            )
            .is_some()
        {
            return Err(WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!(
                    "duplicate claimId {:?} in ken.coverage-claim-proofs/v1 entry",
                    c.claim_id
                ),
            ));
        }
    }
    Ok(claim_map)
}

fn parse_legacy_claims_map(
    strict_val: JsonValue,
) -> Result<BTreeMap<String, ClaimVerificationInput>, WasmAdapterError> {
    let wire_map: BTreeMap<String, WasmClaimVerificationInput> = serde_json::from_value(strict_val)
        .map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("invalid claims map: {e}"),
            )
        })?;
    Ok(wire_map
        .into_iter()
        .map(|(k, v)| {
            (
                k,
                ClaimVerificationInput {
                    witness: v.witness,
                    proof: v.proof.into(),
                },
            )
        })
        .collect())
}

pub(crate) fn parse_pinned_claims(
    pinned: &BTreeMap<&str, &[u8]>,
) -> Result<Option<BTreeMap<String, ClaimVerificationInput>>, WasmAdapterError> {
    let mut legacy_claims: Option<BTreeMap<String, ClaimVerificationInput>> = None;
    let mut compat_claims: Option<BTreeMap<String, ClaimVerificationInput>> = None;

    for (&path, &bytes) in pinned {
        if path == CARRIER_CLAIMS_PATH {
            let s = std::str::from_utf8(bytes).map_err(|_| {
                WasmAdapterError::new(WasmErrorCode::MalformedCarrier, "claims JSON not UTF-8")
            })?;
            let strict_val = decode_strict_json(s.as_bytes()).map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    format!("strict JSON error in claims: {e}"),
                )
            })?;
            if strict_val
                .as_object()
                .and_then(|obj| obj.get("format"))
                .and_then(JsonValue::as_str)
                == Some("ken.coverage-claim-proofs/v1")
            {
                if compat_claims.is_some() {
                    return Err(WasmAdapterError::new(
                        WasmErrorCode::MalformedCarrier,
                        "multiple ken.coverage-claim-proofs/v1 entries in pinnedInput",
                    ));
                }
                compat_claims = Some(parse_coverage_claim_proofs_compat(strict_val)?);
            } else {
                legacy_claims = Some(parse_legacy_claims_map(strict_val)?);
            }
            continue;
        }

        let Ok(JsonValue::Object(obj)) = decode_strict_json(bytes) else {
            continue;
        };
        if obj.get("format").and_then(JsonValue::as_str) == Some("ken.coverage-claim-proofs/v1") {
            if compat_claims.is_some() {
                return Err(WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    "multiple ken.coverage-claim-proofs/v1 entries in pinnedInput",
                ));
            }
            compat_claims = Some(parse_coverage_claim_proofs_compat(JsonValue::Object(obj))?);
        }
    }

    match (legacy_claims, compat_claims) {
        (Some(_), Some(_)) => Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!(
                "carrier contains both {CARRIER_CLAIMS_PATH:?} and ken.coverage-claim-proofs/v1 entries"
            ),
        )),
        (Some(map), None) | (None, Some(map)) => Ok(Some(map)),
        (None, None) => Ok(None),
    }
}

fn parse_pinned_segments(
    pinned: &BTreeMap<&str, &[u8]>,
) -> Result<CarrierSegmentRowsDoc, WasmAdapterError> {
    let Some(bytes) = pinned.get(CARRIER_SEGMENTS_PATH).copied() else {
        return Ok(CarrierSegmentRowsDoc {
            segments: BTreeMap::new(),
        });
    };
    let s = std::str::from_utf8(bytes).map_err(|_| {
        WasmAdapterError::new(WasmErrorCode::MalformedCarrier, "segments JSON not UTF-8")
    })?;
    let strict_val = decode_strict_json(s.as_bytes()).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("strict JSON error in segments: {e}"),
        )
    })?;
    serde_json::from_value(strict_val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("invalid segments doc: {e}"),
        )
    })
}

pub(crate) fn mount_in_memory_cut_fs(
    pinned: &BTreeMap<&str, &[u8]>,
    max_cut_files: usize,
) -> Result<MemoryFilesystem, WasmAdapterError> {
    let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
    let mut file_count: usize = 0;

    for (path, bytes) in pinned {
        let Some(logical_rel) = path.strip_prefix(CARRIER_CUT_FILES_PREFIX) else {
            continue;
        };
        file_count = file_count.saturating_add(1);
        if file_count > max_cut_files {
            return Err(WasmAdapterError::new(
                WasmErrorCode::LimitExceeded,
                format!("cut file count {file_count} exceeds max_cut_files {max_cut_files}"),
            ));
        }
        let full_path = format!("{IN_MEMORY_CUT_ROOT}/{logical_rel}");
        if let Some((parent, _)) = full_path.rsplit_once('/')
            && !parent.is_empty()
        {
            fs.create_dir_all(parent, Access::Default).map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    format!("failed to create in-memory dir {parent:?}: {e}"),
                )
            })?;
        }
        fs.create_new(&full_path, bytes, Access::Default)
            .map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    format!("failed to mount in-memory cut file {logical_rel:?}: {e}"),
                )
            })?;
    }

    Ok(fs)
}

/// Inputs used by [`build_scenario_carrier_v2_base64`] to construct a self-contained,
/// offline-complete branch `.ken` v2 binary carrier containing both the completed parent
/// baseline manifest (stored with shared blobs once) and all checked local inputs for
/// offline WASM replay.
pub struct ScenarioCarrierInputs {
    /// Query IR JSON bytes.
    pub query_ir_json: Vec<u8>,
    /// Base catalog JSON bytes (`wesley-data-catalog/v2`).
    pub base_catalog_json: Vec<u8>,
    /// Evidence catalog JSON bytes (`ken.evidence-catalog/v1` bound to `base_catalog_json`).
    pub evidence_catalog_json: Vec<u8>,
    /// Numeric profile JSON bytes ([`CarrierNumericProfileDoc`]).
    pub numeric_profile_json: Vec<u8>,
    /// Execution profile JSON bytes ([`CarrierExecutionProfileDoc`]).
    pub execution_profile_json: Vec<u8>,
    /// Resolution profile JSON bytes ([`CarrierResolutionProfileDoc`]).
    pub resolution_profile_json: Vec<u8>,
    /// Coverage manifest JSON bytes.
    pub coverage_manifest_json: Vec<u8>,
    /// Trust snapshot JSON bytes.
    pub trust_snapshot_json: Vec<u8>,
    /// Parley-vous cut manifest JSON bytes.
    pub cut_manifest_json: Vec<u8>,
    /// Parley-vous authoritative inventory JSON bytes.
    pub inventory_json: Vec<u8>,
    /// Signed claims map JSON bytes (`BTreeMap<String, WasmClaimVerificationInput>`).
    pub claims_json: Vec<u8>,
    /// Optional segment rows JSON bytes ([`CarrierSegmentRowsDoc`]).
    pub segments_json: Option<Vec<u8>>,
    /// Raw Parley-vous cut files keyed by logical name (mounted under `inputs/cut/files/`).
    pub cut_files: BTreeMap<String, Vec<u8>>,
    /// Canonical `ken.assertion-overlay/v1` JSON bytes.
    pub overlay_json: Vec<u8>,
    /// Expected baseline `DerivationReceipt` JSON bytes.
    pub baseline_receipt_json: Vec<u8>,
    /// Placeholder or expected branch receipt commitment JSON bytes (withheld from evaluator).
    pub branch_receipt_commitment_json: Vec<u8>,
    /// Expected result commitment JSON bytes (withheld from evaluator).
    pub expected_result_json: Vec<u8>,
    /// Expected lineage commitment JSON bytes (withheld from evaluator).
    pub expected_lineage_json: Vec<u8>,
}

fn embedded_entry(role: BundleRoleV2, path: &str, bytes: Vec<u8>) -> BundleEntryInputV2 {
    BundleEntryInputV2::Embedded {
        role,
        path: path.to_owned(),
        bytes,
    }
}

fn collect_shared_carrier_entries(inputs: &mut ScenarioCarrierInputs) -> Vec<BundleEntryInputV2> {
    let mut entries = vec![
        embedded_entry(
            BundleRoleV2::Query,
            "query/query.ir.json",
            std::mem::take(&mut inputs.query_ir_json),
        ),
        embedded_entry(
            BundleRoleV2::BaseCatalog,
            "catalog/base.catalog.json",
            std::mem::take(&mut inputs.base_catalog_json),
        ),
        embedded_entry(
            BundleRoleV2::EvidenceCatalog,
            "catalog/evidence.catalog.json",
            std::mem::take(&mut inputs.evidence_catalog_json),
        ),
        embedded_entry(
            BundleRoleV2::NumericProfile,
            "profiles/numeric.json",
            std::mem::take(&mut inputs.numeric_profile_json),
        ),
        embedded_entry(
            BundleRoleV2::ExecutionProfile,
            "profiles/execution.json",
            std::mem::take(&mut inputs.execution_profile_json),
        ),
        embedded_entry(
            BundleRoleV2::ResolutionProfile,
            "profiles/resolution.json",
            std::mem::take(&mut inputs.resolution_profile_json),
        ),
        embedded_entry(
            BundleRoleV2::CoverageManifest,
            "evidence/coverage.manifest.json",
            std::mem::take(&mut inputs.coverage_manifest_json),
        ),
        embedded_entry(
            BundleRoleV2::TrustSnapshot,
            "evidence/trust.snapshot.json",
            std::mem::take(&mut inputs.trust_snapshot_json),
        ),
        embedded_entry(
            BundleRoleV2::PinnedInput,
            CARRIER_CUT_MANIFEST_PATH,
            std::mem::take(&mut inputs.cut_manifest_json),
        ),
        embedded_entry(
            BundleRoleV2::PinnedInput,
            CARRIER_CUT_INVENTORY_PATH,
            std::mem::take(&mut inputs.inventory_json),
        ),
        embedded_entry(
            BundleRoleV2::PinnedInput,
            CARRIER_CLAIMS_PATH,
            std::mem::take(&mut inputs.claims_json),
        ),
        embedded_entry(
            BundleRoleV2::ExpectedResult,
            "expected/result.json",
            std::mem::take(&mut inputs.expected_result_json),
        ),
        embedded_entry(
            BundleRoleV2::ExpectedLineage,
            "expected/lineage.json",
            std::mem::take(&mut inputs.expected_lineage_json),
        ),
    ];
    if let Some(seg_bytes) = inputs.segments_json.take() {
        entries.push(embedded_entry(
            BundleRoleV2::PinnedInput,
            CARRIER_SEGMENTS_PATH,
            seg_bytes,
        ));
    }
    for (logical_name, bytes) in std::mem::take(&mut inputs.cut_files) {
        entries.push(BundleEntryInputV2::Embedded {
            role: BundleRoleV2::PinnedInput,
            path: format!("{CARRIER_CUT_FILES_PREFIX}{logical_name}"),
            bytes,
        });
    }
    entries
}

/// Packages checked local scenario inputs into a self-contained, offline-complete branch
/// `.ken` v2 binary carrier (automatically synthesizing and embedding the completed parent
/// baseline manifest with shared blobs stored once) and returns
/// `(artifact_digest, carrier_bytes, carrier_base64)`.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if carrier construction or encoding violates `limits`.
pub fn build_scenario_carrier_v2_base64(
    mut inputs: ScenarioCarrierInputs,
    limits: &WasmLimits,
) -> Result<(String, Vec<u8>, String), WasmAdapterError> {
    let shared_entries = collect_shared_carrier_entries(&mut inputs);
    let parent_bundle = export_bundle_v2(
        BundleKindV2::Baseline,
        None,
        shared_entries.clone(),
        limits.bundle_limits,
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let parent_manifest_bytes = encode_manifest_v2_jcs(&parent_bundle.manifest)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;

    let mut branch_entries = shared_entries;
    branch_entries.push(embedded_entry(
        BundleRoleV2::AssertionOverlay,
        "branch/overlay.json",
        inputs.overlay_json,
    ));
    branch_entries.push(embedded_entry(
        BundleRoleV2::BaselineReceipt,
        "branch/baseline.receipt.json",
        inputs.baseline_receipt_json,
    ));
    branch_entries.push(embedded_entry(
        BundleRoleV2::BranchReceipt,
        "branch/branch.receipt.json",
        inputs.branch_receipt_commitment_json,
    ));
    branch_entries.push(embedded_entry(
        BundleRoleV2::ParentManifest,
        "parent/manifest.json",
        parent_manifest_bytes,
    ));

    let parent = Some(ParentRefV2 {
        parent_artifact_digest: parent_bundle.manifest.artifact_digest,
    });
    let bundle = export_bundle_v2(
        BundleKindV2::Branch,
        parent,
        branch_entries,
        limits.bundle_limits,
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let _caps = verify_bundle_v2(&bundle, limits.bundle_limits)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let carrier_bytes = encode_carrier_v2(&bundle, limits.bundle_limits)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let carrier_b64 = encode_base64(&carrier_bytes);
    Ok((bundle.manifest.artifact_digest, carrier_bytes, carrier_b64))
}

const EXPECTED_RESULT_VERSION: &str = "ken.expected-result/v1";

/// Optional lightweight expected-result digest commitment checked strictly *after*
/// offline evaluation.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExpectedResultDigestDoc {
    #[serde(default)]
    result_digest: Option<String>,
    #[serde(default)]
    derivation_digest: Option<String>,
}

/// Single output row inside a canonical `ken.expected-result/v1` document.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CanonicalExpectedRowDoc {
    fields: BTreeMap<String, JsonValue>,
    evidence_refs: Vec<String>,
}

/// Canonical `ken.expected-result/v1` commitment checked strictly *after* offline evaluation.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CanonicalExpectedResultDoc {
    version: String,
    result_digest: String,
    row_count: usize,
    rows: Vec<CanonicalExpectedRowDoc>,
}

/// Optional lightweight expected-lineage commitment checked strictly *after* offline evaluation.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExpectedLineageRefsDoc {
    #[serde(default)]
    lineage_refs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitmentComparison {
    NotProvided,
    Matched,
    Mismatch,
}

pub(crate) struct LoadedInvestigationInputs {
    pub(crate) query_ir: QueryIr,
    pub(crate) query_ir_digest: String,
    pub(crate) base_catalog_digest: String,
    pub(crate) evidence_catalog_digest: String,
    pub(crate) relation_catalog: BTreeMap<String, RelationMeta>,
    pub(crate) branch_schema: BranchRelationSchema,
    pub(crate) numeric_profile: NumericProfile,
    pub(crate) numeric_profile_digest: String,
    pub(crate) resolution_profile_digest: String,
    pub(crate) resolver_version: String,
    pub(crate) fs: MemoryFilesystem,
    pub(crate) cut_manifest: CutManifest,
}

fn collect_scanned_relations(node: &QueryNode, out: &mut BTreeSet<String>) {
    match node {
        QueryNode::Scan { relation } => {
            out.insert(relation.name.clone());
        }
        QueryNode::Filter { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => collect_scanned_relations(input, out),
    }
}

fn extract_single_scan_relation(node: &QueryNode) -> Result<String, WasmAdapterError> {
    let mut relations = BTreeSet::new();
    collect_scanned_relations(node, &mut relations);
    if relations.len() != 1 {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!(
                "offline investigation query must scan exactly one relation, found {}",
                relations.len()
            ),
        ));
    }
    relations.into_iter().next().ok_or_else(|| {
        WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            "offline investigation query scans no relation",
        )
    })
}

pub(crate) fn load_investigation_evaluator_inputs(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
    limits: &WasmLimits,
) -> Result<LoadedInvestigationInputs, WasmAdapterError> {
    let query_ir: QueryIr = parse_singleton_role_json(bundle, files_by_path, BundleRoleV2::Query)?;
    if query_ir.version != DATA_QUERY_IR_VERSION {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!(
                "unsupported query IR version {:?}; expected {DATA_QUERY_IR_VERSION:?}",
                query_ir.version
            ),
        ));
    }
    let query_ir_digest = query_ir_digest_hex(&query_ir).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("invalid query IR in carrier: {e}"),
        )
    })?;

    let profiles = validate_carrier_profiles(bundle, files_by_path, &query_ir)?;

    let relation = extract_single_scan_relation(&query_ir.root)?;
    let (base_catalog_digest, evidence_catalog_digest, relation_catalog, branch_schema) =
        load_verified_catalog_pair(bundle, files_by_path, profiles.numeric_profile, &relation)?;

    let pinned_entries: BTreeMap<&str, &[u8]> = bundle
        .manifest
        .entries
        .iter()
        .filter(|e| e.role == BundleRoleV2::PinnedInput)
        .filter_map(|e| {
            files_by_path
                .get(e.path.as_str())
                .map(|b| (e.path.as_str(), *b))
        })
        .collect();
    let cut_manifest = parse_pinned_cut_manifest(&pinned_entries)?;
    let fs = mount_in_memory_cut_fs(&pinned_entries, limits.max_cut_files)?;

    Ok(LoadedInvestigationInputs {
        query_ir,
        query_ir_digest,
        base_catalog_digest,
        evidence_catalog_digest,
        relation_catalog,
        branch_schema,
        numeric_profile: profiles.numeric_profile,
        numeric_profile_digest: profiles.numeric_profile_digest,
        resolution_profile_digest: profiles.resolution_profile_digest,
        resolver_version: profiles.resolver_version,
        fs,
        cut_manifest,
    })
}

fn extract_strict_fact_relations(
    assertions: &[Assertion],
) -> Result<BTreeMap<String, String>, WasmAdapterError> {
    let mut relations: BTreeMap<String, String> = BTreeMap::new();
    for assertion in assertions {
        let AssertionKind::Assert { payload } = &assertion.kind else {
            continue;
        };
        let Some(rel_val) = payload.as_object().and_then(|obj| obj.get("relation")) else {
            continue;
        };
        let Some(rel_name) = rel_val
            .as_str()
            .filter(|s| !s.trim().is_empty() && !s.as_bytes().contains(&0))
        else {
            return Err(WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!(
                    "fact `{}` has invalid `relation` discriminator",
                    assertion.fact_id
                ),
            ));
        };
        if let Some(prev) = relations.get(&assertion.fact_id) {
            if prev != rel_name {
                return Err(WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    format!(
                        "fact `{}` declares conflicting relations `{prev}` and `{rel_name}`",
                        assertion.fact_id
                    ),
                ));
            }
        } else {
            relations.insert(assertion.fact_id.clone(), rel_name.to_owned());
        }
    }
    Ok(relations)
}

pub(crate) fn resolve_investigation_cut_cancellable(
    loaded: &LoadedInvestigationInputs,
    relation: &str,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<ken_history::ResolvedCut, WasmAdapterError> {
    let (_verified_cut, scanned) = verify_and_scan_cut_with_limit_cancellable(
        &loaded.fs,
        IN_MEMORY_CUT_ROOT,
        &loaded.cut_manifest,
        limits.scenario_budget.max_assertions,
        || cancel.is_cancelled(),
    )
    .map_err(|e| match e {
        ScanError::Cancelled => {
            WasmAdapterError::new(WasmErrorCode::Cancelled, "execution cancelled")
        }
        ScanError::RecordLimitExceeded { .. } => {
            WasmAdapterError::new(WasmErrorCode::BudgetExhausted, e.to_string())
        }
        other => WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("in-memory cut verification failed: {other}"),
        ),
    })?;

    let mut assertions = Vec::with_capacity(scanned.records.len());
    let mut distinct_facts: BTreeSet<String> = BTreeSet::new();
    for record in &scanned.records {
        cancel.check()?;
        let assertion = parse_assertion(record).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("invalid assertion in embedded cut: {e}"),
            )
        })?;
        if !distinct_facts.contains(&assertion.fact_id) {
            let next_count = distinct_facts.len().saturating_add(1);
            if next_count > limits.scenario_budget.max_facts {
                return Err(WasmAdapterError::new(
                    WasmErrorCode::BudgetExhausted,
                    format!(
                        "distinct fact count exceeds max_facts limit ({})",
                        limits.scenario_budget.max_facts
                    ),
                ));
            }
            distinct_facts.insert(assertion.fact_id.clone());
        }
        assertions.push(assertion);
    }
    cancel.check()?;
    let mut resolved = resolve_assertions(&scanned.cut_id, &assertions).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("in-memory history resolution failed: {e}"),
        )
    })?;
    // Scope resolved baseline rows and evidence using the exact same relation
    // discriminator rule as `ken_history::scenario::collect_scoped_facts` so the
    // offline baseline, ad-hoc questions, retractable targets, and counterfactual
    // retraction branch always operate on the identical fact population (`CR-8`).
    let fact_relations = extract_strict_fact_relations(&assertions)?;
    resolved.rows.retain(|row| {
        fact_relations
            .get(&row.fact_id)
            .is_none_or(|rel| rel == relation)
    });
    resolved.evidence.retain(|ev| {
        fact_relations
            .get(&ev.fact_id)
            .is_none_or(|rel| rel == relation)
    });
    if resolved.rows.len() > limits.max_rows {
        return Err(WasmAdapterError::new(
            WasmErrorCode::BudgetExhausted,
            format!(
                "resolved row count {} exceeds max_rows limit ({})",
                resolved.rows.len(),
                limits.max_rows
            ),
        ));
    }
    Ok(resolved)
}

pub(crate) struct ExecutedInvestigation {
    pub(crate) rows: Vec<ken_exec::Row>,
    pub(crate) result_digest: String,
    pub(crate) lineage_refs: Vec<String>,
    pub(crate) receipt: DerivationReceipt,
}

pub(crate) fn execute_resolved_investigation(
    loaded: &LoadedInvestigationInputs,
    resolved: &ken_history::ResolvedCut,
    relation: &str,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<ExecutedInvestigation, WasmAdapterError> {
    let admitted_plan = match admit_query(
        &loaded.query_ir,
        &loaded.relation_catalog,
        &resolved.cut_id,
        &loaded.base_catalog_digest,
        &[],
        &BTreeSet::new(),
    ) {
        Ok(AdmissionOutcome::Admitted(plan)) => plan,
        Ok(AdmissionOutcome::Refused { reason, .. }) => {
            return Err(WasmAdapterError::new(
                WasmErrorCode::AdmissionRefused,
                reason,
            ));
        }
        Err(err) => {
            return Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("query admission failed: {err}"),
            ));
        }
    };
    cancel.check()?;

    let exec_ctx = cancel.to_exec_context([relation.to_owned()]);

    let mut decode_tracker = ExactTracker::new(limits.exact_budget);
    let silver_rows = decode_silver_rows(
        &resolved.rows,
        &loaded.branch_schema,
        &mut decode_tracker,
        &exec_ctx,
    )
    .map_err(|e| match e {
        BranchExecError::Cancelled => {
            WasmAdapterError::new(WasmErrorCode::Cancelled, "execution cancelled")
        }
        BranchExecError::Exec(exec_err) => WasmAdapterError::from_exec(exec_err),
        other => WasmAdapterError::new(WasmErrorCode::ExecutionError, other.to_string()),
    })?;
    cancel.check()?;

    let provider = BranchCutProvider::for_baseline(&resolved.cut_id, relation, silver_rows);
    let output_rows = execute_with_budget(
        &admitted_plan,
        &loaded.query_ir,
        &provider,
        &exec_ctx,
        limits.exact_budget,
    )
    .map_err(WasmAdapterError::from_exec)?;
    cancel.check()?;

    let result_digest =
        canonical_result_digest_hex(&output_rows).map_err(WasmAdapterError::from_exec)?;
    let lineage_refs: Vec<String> = output_rows
        .iter()
        .flat_map(|r| r.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let metadata = ExecutionMetadata {
        invocation_id: "ken-wasm-deterministic".to_owned(),
        physical_plan_id: "ken-wasm-in-memory".to_owned(),
        elapsed_ms: 0,
        cache_hit: false,
    };
    let receipt = emit_derivation_receipt(
        &admitted_plan,
        &loaded.query_ir,
        &exec_ctx,
        &output_rows,
        metadata,
    )
    .map_err(WasmAdapterError::from_exec)?;

    Ok(ExecutedInvestigation {
        rows: output_rows,
        result_digest,
        lineage_refs,
        receipt,
    })
}

/// Evaluates an offline `.ken` v2 investigation carrier strictly in memory with zero
/// source credentials (`T08`, `RFC 13 §4–§5`, `PR06`):
/// 1. Verifies `.ken` v2 framing, SHA-256 digests, and `offline_complete == true`.
/// 2. Verifies the canonical `wesley-data-catalog/v2` + `ken.evidence-catalog/v1` pair
///    and extracts ONLY evaluator inputs (withholding expected outputs and receipts).
/// 3. Resolves Parley-vous history with cooperative cancellation support.
/// 4. Decodes Silver rows and executes the full admitted `QueryIr` (including grouping
///    and sorting) under the verified native numeric profile and exact budget.
/// 5. Independently compares the recomputed canonical result and receipt against any
///    embedded expected commitment strictly after evaluation completes.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] fail-closed on cancellation, malformed carrier,
/// non-offline carrier, unknown/mismatched profile, budget exhaustion, or execution error.
pub fn replay_investigation_from_carrier(
    request: &ReplayInvestigationRequest,
    limits: &WasmLimits,
    cancelled: &AtomicBool,
) -> Result<ReplayInvestigationResult, WasmAdapterError> {
    let signal = CancelSignal::Borrowed(cancelled);
    replay_investigation_from_carrier_with_signal(request, limits, &signal)
}

/// Evaluates an offline `.ken` v2 investigation carrier strictly in memory with a shared
/// [`Arc<AtomicBool>`] cancellation flag wired directly into [`ExecContext`], enabling live
/// mid-execution cancellation during history resolution, Silver decoding, and query sorting.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] on cancellation, carrier/catalog verification failure,
/// profile mismatch, budget exhaustion, or execution failure.
pub fn replay_investigation_from_carrier_with_cancel_arc(
    request: &ReplayInvestigationRequest,
    limits: &WasmLimits,
    cancelled: Arc<AtomicBool>,
) -> Result<ReplayInvestigationResult, WasmAdapterError> {
    let signal = CancelSignal::Shared(cancelled);
    replay_investigation_from_carrier_with_signal(request, limits, &signal)
}

pub(crate) fn replay_investigation_from_carrier_with_signal(
    request: &ReplayInvestigationRequest,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<ReplayInvestigationResult, WasmAdapterError> {
    cancel.check()?;

    let bundle = decode_base64_carrier_v2(&request.carrier_base64, limits)?;
    let caps = verify_bundle_v2(&bundle, limits.bundle_limits).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("carrier verification failed: {e}"),
        )
    })?;
    if !caps.offline_complete {
        return Err(WasmAdapterError::new(
            WasmErrorCode::CarrierNotOfflineComplete,
            "carrier declares external dependencies; offline reader resolves embedded in-memory inputs only",
        ));
    }

    let files_by_path: BTreeMap<&str, &[u8]> = bundle
        .files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let loaded = load_investigation_evaluator_inputs(&bundle, &files_by_path, limits)?;
    let relation = loaded.branch_schema.relation.clone();
    cancel.check()?;

    let resolved = resolve_investigation_cut_cancellable(&loaded, &relation, limits, cancel)?;
    cancel.check()?;

    let executed = execute_resolved_investigation(&loaded, &resolved, &relation, limits, cancel)?;

    // Independent post-execution comparison: expected outputs were withheld during evaluation.
    let replay_match = compare_withheld_expected_commitments(
        &bundle,
        &files_by_path,
        &executed,
        loaded.numeric_profile,
    )?;
    let scenario_status = match bundle.manifest.kind {
        BundleKindV2::Baseline => "observed-baseline".to_owned(),
        BundleKindV2::Branch => "observed-baseline-from-branch".to_owned(),
    };

    Ok(ReplayInvestigationResult {
        carrier_artifact_digest: bundle.manifest.artifact_digest,
        bundle_kind: bundle.manifest.kind,
        offline_complete: caps.offline_complete,
        cut_id: resolved.cut_id,
        relation,
        query_ir_digest: loaded.query_ir_digest,
        numeric_profile_id: loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: loaded.numeric_profile_digest,
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        resolved_row_count: resolved.rows.len(),
        rows: encode_rows_to_wire(&executed.rows)?,
        result_digest: executed.result_digest,
        lineage_refs: executed.lineage_refs,
        receipt: executed.receipt,
        replay_match,
        source_authentication: "offline-local-only".to_owned(),
        scenario_status,
    })
}

fn find_singleton_role_bytes<'a>(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&'a str, &'a [u8]>,
    role: BundleRoleV2,
) -> Result<Option<&'a [u8]>, WasmAdapterError> {
    let Some(entry) = bundle.manifest.entries.iter().find(|e| e.role == role) else {
        return Ok(None);
    };
    let bytes = files_by_path
        .get(entry.path.as_str())
        .copied()
        .ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::CarrierNotOfflineComplete,
                format!("carrier entry {:?} is not embedded locally", entry.path),
            )
        })?;
    Ok(Some(bytes))
}

fn decode_strict_role_json_value(
    bytes: &[u8],
    role: BundleRoleV2,
) -> Result<JsonValue, WasmAdapterError> {
    let raw = std::str::from_utf8(bytes).map_err(|_| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("carrier entry for role {:?} is not UTF-8", role.as_str()),
        )
    })?;
    decode_strict_json(raw.as_bytes()).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("strict JSON error in role {:?}: {e}", role.as_str()),
        )
    })
}

fn compare_baseline_receipt_bytes(
    bytes: &[u8],
    executed: &ExecutedInvestigation,
) -> Result<bool, WasmAdapterError> {
    let strict_val = decode_strict_role_json_value(bytes, BundleRoleV2::BaselineReceipt)?;
    let expected: DerivationReceipt = serde_json::from_value(strict_val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!(
                "schema decode error in role {:?}: {e}",
                BundleRoleV2::BaselineReceipt.as_str()
            ),
        )
    })?;
    if verify_derivation_receipt(&expected, &executed.rows).is_err() {
        return Ok(false);
    }
    let recomputed = &executed.receipt;
    Ok(expected.version == recomputed.version
        && expected.derivation_digest == recomputed.derivation_digest
        && expected.result_digest == recomputed.result_digest
        && expected.query_ir_digest == recomputed.query_ir_digest
        && expected.cut_digest == recomputed.cut_digest
        && expected.catalog_digest == recomputed.catalog_digest
        && expected.numeric_profile_id == recomputed.numeric_profile_id
        && expected.numeric_profile_digest == recomputed.numeric_profile_digest
        && expected.execution_profile == recomputed.execution_profile
        && expected.authorized_scope == recomputed.authorized_scope
        && expected.lineage_refs == recomputed.lineage_refs
        && expected.row_count == recomputed.row_count)
}

fn canonical_expected_rows_digest_hex(
    rows: &[CanonicalExpectedRowDoc],
) -> Result<String, WasmAdapterError> {
    let mut encoded_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = Map::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), v.clone());
        }
        let evidence: BTreeSet<&str> = row.evidence_refs.iter().map(String::as_str).collect();
        let evidence_vec: Vec<&str> = evidence.into_iter().collect();
        encoded_rows.push(json!({
            "evidenceRefs": evidence_vec,
            "fields": JsonValue::Object(fields),
        }));
    }
    let payload = json!({
        "rowCount": rows.len(),
        "rows": encoded_rows,
    });
    domain_digest_hex(DERIVATION_RESULT_DOMAIN, &payload).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("canonical expectedResult digest failed: {e}"),
        )
    })
}

pub(crate) fn compare_expected_result_bytes(
    bytes: &[u8],
    executed: &ExecutedInvestigation,
    numeric_profile: NumericProfile,
) -> Result<CommitmentComparison, WasmAdapterError> {
    let strict_val = match numeric_profile {
        NumericProfile::ExactV1 => {
            decode_strict_role_json_value(bytes, BundleRoleV2::ExpectedResult)?
        }
        NumericProfile::Binary64FiniteV1 => {
            decode_expected_result_strict_binary64(bytes).map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::MalformedCarrier,
                    format!(
                        "strict JSON error in role {:?}: {e}",
                        BundleRoleV2::ExpectedResult.as_str()
                    ),
                )
            })?
        }
    };
    let Some(obj) = strict_val.as_object() else {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "expectedResult entry must be a JSON object",
        ));
    };
    if obj.is_empty() {
        return Ok(CommitmentComparison::NotProvided);
    }
    if obj.contains_key("version") {
        let doc: CanonicalExpectedResultDoc = serde_json::from_value(strict_val).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("schema decode error in role \"expectedResult\": {e}"),
            )
        })?;
        if doc.version != EXPECTED_RESULT_VERSION {
            return Err(WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!(
                    "unsupported expectedResult version {:?}; expected {EXPECTED_RESULT_VERSION:?}",
                    doc.version
                ),
            ));
        }
        if doc.row_count != doc.rows.len() {
            return Err(WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!(
                    "expectedResult rowCount {} disagreed with rows.len() {}",
                    doc.row_count,
                    doc.rows.len()
                ),
            ));
        }
        let recomputed_doc_digest = canonical_expected_rows_digest_hex(&doc.rows)?;
        let matches = doc.result_digest == recomputed_doc_digest
            && doc.result_digest == executed.result_digest
            && doc.row_count == executed.rows.len();
        return Ok(if matches {
            CommitmentComparison::Matched
        } else {
            CommitmentComparison::Mismatch
        });
    }

    let doc: ExpectedResultDigestDoc = serde_json::from_value(strict_val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("schema decode error in role \"expectedResult\": {e}"),
        )
    })?;
    if doc.result_digest.is_none() && doc.derivation_digest.is_none() {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "non-empty expectedResult must declare resultDigest or derivationDigest",
        ));
    }
    let result_ok = doc
        .result_digest
        .as_deref()
        .is_none_or(|d| d == executed.result_digest);
    let deriv_ok = doc
        .derivation_digest
        .as_deref()
        .is_none_or(|d| d == executed.receipt.derivation_digest);
    Ok(if result_ok && deriv_ok {
        CommitmentComparison::Matched
    } else {
        CommitmentComparison::Mismatch
    })
}

pub(crate) fn compare_expected_lineage_bytes(
    bytes: &[u8],
    executed: &ExecutedInvestigation,
) -> Result<CommitmentComparison, WasmAdapterError> {
    let strict_val = decode_strict_role_json_value(bytes, BundleRoleV2::ExpectedLineage)?;
    let Some(obj) = strict_val.as_object() else {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "expectedLineage entry must be a JSON object",
        ));
    };
    if obj.is_empty() {
        return Ok(CommitmentComparison::NotProvided);
    }
    if obj.contains_key("version") {
        let record: BranchLineageRecord = serde_json::from_value(strict_val).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("schema decode error in role \"expectedLineage\": {e}"),
            )
        })?;
        let _digest = verify_branch_lineage(&record).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::MalformedCarrier,
                format!("invalid expectedLineage ken.branch-lineage/v1 record: {e}"),
            )
        })?;
        let recomputed_lineage = BranchLineageRecord::from_rows(&executed.rows).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::ExecutionError,
                format!("failed to build recomputed branch lineage: {e}"),
            )
        })?;
        return Ok(if record == recomputed_lineage {
            CommitmentComparison::Matched
        } else {
            CommitmentComparison::Mismatch
        });
    }

    let doc: ExpectedLineageRefsDoc = serde_json::from_value(strict_val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("schema decode error in role \"expectedLineage\": {e}"),
        )
    })?;
    let Some(mut expected_refs) = doc.lineage_refs else {
        return Err(WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "non-empty expectedLineage must declare lineageRefs or ken.branch-lineage/v1",
        ));
    };
    expected_refs.sort();
    expected_refs.dedup();
    Ok(if expected_refs == executed.lineage_refs {
        CommitmentComparison::Matched
    } else {
        CommitmentComparison::Mismatch
    })
}

pub(crate) fn compare_withheld_expected_commitments(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
    executed: &ExecutedInvestigation,
    numeric_profile: NumericProfile,
) -> Result<ReplayMatchStatus, WasmAdapterError> {
    let mut compared_result = false;
    let mut mismatched = false;

    if let Some(receipt_bytes) =
        find_singleton_role_bytes(bundle, files_by_path, BundleRoleV2::BaselineReceipt)?
    {
        compared_result = true;
        if !compare_baseline_receipt_bytes(receipt_bytes, executed)? {
            mismatched = true;
        }
    }

    // For `BundleKindV2::Branch`, `ReplayInvestigation` evaluates ONLY the observed baseline
    // (`observed-baseline-from-branch`), whereas `ExpectedResult` and `ExpectedLineage` are
    // scoped to the counterfactual branch outcome; compare only `BaselineReceipt` for branches.
    if bundle.manifest.kind == BundleKindV2::Baseline {
        if let Some(result_bytes) =
            find_singleton_role_bytes(bundle, files_by_path, BundleRoleV2::ExpectedResult)?
        {
            match compare_expected_result_bytes(result_bytes, executed, numeric_profile)? {
                CommitmentComparison::NotProvided => {}
                CommitmentComparison::Matched => compared_result = true,
                CommitmentComparison::Mismatch => {
                    mismatched = true;
                }
            }
        }

        if let Some(lineage_bytes) =
            find_singleton_role_bytes(bundle, files_by_path, BundleRoleV2::ExpectedLineage)?
        {
            match compare_expected_lineage_bytes(lineage_bytes, executed)? {
                CommitmentComparison::NotProvided | CommitmentComparison::Matched => {}
                CommitmentComparison::Mismatch => {
                    mismatched = true;
                }
            }
        }
    }

    if mismatched {
        Ok(ReplayMatchStatus::Mismatch)
    } else if compared_result {
        Ok(ReplayMatchStatus::Matched)
    } else {
        Ok(ReplayMatchStatus::NotProvided)
    }
}

/// Checked local inputs for constructing an offline-complete baseline `.ken` v2
/// investigation carrier with zero source credentials (`T08`, `PR06`).
pub struct BaselineCarrierInputs {
    /// Query IR JSON bytes.
    pub query_ir_json: Vec<u8>,
    /// Base catalog JSON bytes (`wesley-data-catalog/v2`).
    pub base_catalog_json: Vec<u8>,
    /// Evidence catalog JSON bytes (`ken.evidence-catalog/v1` bound to `base_catalog_json`).
    pub evidence_catalog_json: Vec<u8>,
    /// Numeric profile JSON bytes ([`CarrierNumericProfileDoc`]).
    pub numeric_profile_json: Vec<u8>,
    /// Execution profile JSON bytes ([`CarrierExecutionProfileDoc`]).
    pub execution_profile_json: Vec<u8>,
    /// Resolution profile JSON bytes ([`CarrierResolutionProfileDoc`]).
    pub resolution_profile_json: Vec<u8>,
    /// Coverage manifest JSON bytes.
    pub coverage_manifest_json: Vec<u8>,
    /// Parley-vous cut manifest JSON bytes.
    pub cut_manifest_json: Vec<u8>,
    /// Raw Parley-vous cut files keyed by logical name (mounted under `inputs/cut/files/`).
    pub cut_files: BTreeMap<String, Vec<u8>>,
    /// Expected result commitment JSON bytes (withheld during evaluation).
    pub expected_result_json: Vec<u8>,
    /// Expected lineage commitment JSON bytes (withheld during evaluation).
    pub expected_lineage_json: Vec<u8>,
}

/// Packages checked local baseline inputs (zero source credentials) into a self-contained,
/// offline-complete baseline `.ken` v2 binary carrier and returns
/// `(artifact_digest, carrier_bytes, carrier_base64)`.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if carrier construction or encoding violates `limits`.
pub fn build_baseline_investigation_carrier_v2_base64(
    inputs: BaselineCarrierInputs,
    limits: &WasmLimits,
) -> Result<(String, Vec<u8>, String), WasmAdapterError> {
    build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
        inputs,
        BTreeMap::new(),
        limits,
    )
}

/// Packages checked local baseline inputs plus additional `PinnedInput` entries (such as
/// [`CARRIER_CUT_INVENTORY_PATH`] or [`CARRIER_SOURCE_HISTORY_PATH`]) into a self-contained,
/// offline-complete baseline `.ken` v2 binary carrier (`T10`, `PR01`).
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if carrier construction or encoding violates `limits`.
pub fn build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
    inputs: BaselineCarrierInputs,
    extra_pinned_inputs: BTreeMap<String, Vec<u8>>,
    limits: &WasmLimits,
) -> Result<(String, Vec<u8>, String), WasmAdapterError> {
    let mut entries = vec![
        embedded_entry(
            BundleRoleV2::Query,
            "query/query.ir.json",
            inputs.query_ir_json,
        ),
        embedded_entry(
            BundleRoleV2::BaseCatalog,
            "catalog/base.catalog.json",
            inputs.base_catalog_json,
        ),
        embedded_entry(
            BundleRoleV2::EvidenceCatalog,
            "catalog/evidence.catalog.json",
            inputs.evidence_catalog_json,
        ),
        embedded_entry(
            BundleRoleV2::NumericProfile,
            "profiles/numeric.json",
            inputs.numeric_profile_json,
        ),
        embedded_entry(
            BundleRoleV2::ExecutionProfile,
            "profiles/execution.json",
            inputs.execution_profile_json,
        ),
        embedded_entry(
            BundleRoleV2::ResolutionProfile,
            "profiles/resolution.json",
            inputs.resolution_profile_json,
        ),
        embedded_entry(
            BundleRoleV2::CoverageManifest,
            "evidence/coverage.manifest.json",
            inputs.coverage_manifest_json,
        ),
        embedded_entry(
            BundleRoleV2::PinnedInput,
            CARRIER_CUT_MANIFEST_PATH,
            inputs.cut_manifest_json,
        ),
        embedded_entry(
            BundleRoleV2::ExpectedResult,
            "expected/result.json",
            inputs.expected_result_json,
        ),
        embedded_entry(
            BundleRoleV2::ExpectedLineage,
            "expected/lineage.json",
            inputs.expected_lineage_json,
        ),
    ];
    for (logical_name, bytes) in inputs.cut_files {
        entries.push(BundleEntryInputV2::Embedded {
            role: BundleRoleV2::PinnedInput,
            path: format!("{CARRIER_CUT_FILES_PREFIX}{logical_name}"),
            bytes,
        });
    }
    for (path, bytes) in extra_pinned_inputs {
        entries.push(BundleEntryInputV2::Embedded {
            role: BundleRoleV2::PinnedInput,
            path,
            bytes,
        });
    }

    let bundle = export_bundle_v2(BundleKindV2::Baseline, None, entries, limits.bundle_limits)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let _caps = verify_bundle_v2(&bundle, limits.bundle_limits)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let carrier_bytes = encode_carrier_v2(&bundle, limits.bundle_limits)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?;
    let carrier_b64 = encode_base64(&carrier_bytes);
    Ok((bundle.manifest.artifact_digest, carrier_bytes, carrier_b64))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ken_compiler::evidence::{
        CompletenessKind, ContentRef, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION,
        PopulationDomain,
    };
    use ken_history::{
        CaptureInput, CutFileSource, DEFAULT_VERIFIER_PROFILE_ID, PARLEY_ADAPTER_ISSUER_ID,
        ReconstructionAuthority, ReconstructionRequest, SegmentSpec, SubjectBinding,
        capture_manifest, pin_authoritative_inventory_from_manifest, reconstruct_segment_coverage,
        serialize_authoritative_inventory_jcs, serialize_manifest_jcs,
    };
    use ken_numeric::profile_digest_hex;

    use crate::protocol::WasmWitnessProof;

    fn sample_cut_and_inventory() -> (MemoryFilesystem, CutManifest, AuthoritativeInventory) {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        fs.create_dir_all("/cut", Access::Default)
            .expect("mkdir /cut");
        let line = r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","observed_at":1000,"effective_at":1000,"payload":{"day":"2026-01-01","views":10}}"#;
        let content = format!("{line}\n");
        fs.create_new("/cut/events.jsonl", content.as_bytes(), Access::Default)
            .expect("write events.jsonl");
        let manifest = capture_manifest(
            &fs,
            "ns/test",
            &[CaptureInput {
                logical_name: "events.jsonl".to_owned(),
                path: "/cut/events.jsonl".to_owned(),
                source: CutFileSource::History,
            }],
        )
        .expect("capture manifest");
        let inventory =
            pin_authoritative_inventory_from_manifest("ken.test-authority/v1", &manifest)
                .expect("pin inventory");
        (fs, manifest, inventory)
    }

    fn sample_pinned_cut_compat_bytes(
        manifest: &CutManifest,
        inventory: &AuthoritativeInventory,
    ) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "format": "ken.pinned-parley-cut/v1",
            "inventory": inventory,
            "manifest": manifest,
        }))
        .expect("serialize pinned parley cut compat")
    }

    fn sample_witness(
        fs: &MemoryFilesystem,
        manifest: &CutManifest,
        inventory: &AuthoritativeInventory,
    ) -> CoverageWitness {
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("numeric digest");
        let recon = reconstruct_segment_coverage(
            fs,
            "/cut",
            inventory,
            manifest,
            &ReconstructionRequest {
                segment_spec: SegmentSpec {
                    segment_id: "seg-silver".to_owned(),
                    witness_id: "wit-silver".to_owned(),
                    layer: Layer::Silver,
                    relation: "metrics".to_owned(),
                    grain: vec!["day".to_owned()],
                    fields: vec![
                        TypedFieldRef {
                            field_id: "day".to_owned(),
                            semantic_type: SemanticType::String,
                            unit: Some("day".to_owned()),
                            currency: None,
                            temporal_role: Some(TemporalRole::EventTime),
                        },
                        TypedFieldRef {
                            field_id: "views".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                            unit: Some("count".to_owned()),
                            currency: None,
                            temporal_role: None,
                        },
                    ],
                    domain: PopulationDomain {
                        unrestricted: true,
                        equalities: Vec::new(),
                        key_sets: Vec::new(),
                        intervals: Vec::new(),
                        null_constraints: Vec::new(),
                        temporal_role: None,
                    },
                    temporal_axis: None,
                },
                subject_binding: SubjectBinding {
                    resolver_version: PARLEY_RESOLVER_VERSION.to_owned(),
                    catalog_digest: "a".repeat(64),
                    evidence_catalog_digest: Some("b".repeat(64)),
                    numeric_profile_id: NumericProfile::ExactV1.id().to_owned(),
                    numeric_profile_digest: num_digest,
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    authorization_scope: "offline-reader:local".to_owned(),
                },
                authority: ReconstructionAuthority {
                    issuer_id: PARLEY_ADAPTER_ISSUER_ID.to_owned(),
                    verifier_profile_id: DEFAULT_VERIFIER_PROFILE_ID.to_owned(),
                    trust_snapshot_digest: None,
                    valid_from: None,
                    valid_until: None,
                    check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                },
            },
        )
        .expect("reconstruct witness");
        assert_eq!(
            recon.segment.completeness_kind,
            CompletenessKind::CompleteRelation
        );
        assert!(matches!(
            recon.segment.content_ref,
            ContentRef::Local { .. }
        ));
        recon.witness
    }

    #[test]
    fn parse_pinned_cut_manifest_and_inventory_reject_duplicate_parley_cut_compat_entries() {
        let (_, manifest, inventory) = sample_cut_and_inventory();
        let bytes_a = sample_pinned_cut_compat_bytes(&manifest, &inventory);
        let bytes_b = sample_pinned_cut_compat_bytes(&manifest, &inventory);
        let pinned = BTreeMap::from([
            ("inputs/parley-cut-1.json", bytes_a.as_slice()),
            ("inputs/parley-cut-2.json", bytes_b.as_slice()),
        ]);

        let manifest_err = parse_pinned_cut_manifest(&pinned)
            .expect_err("duplicate ken.pinned-parley-cut/v1 entries must fail closed");
        assert_eq!(manifest_err.code, WasmErrorCode::MalformedCarrier);

        let inv_err = parse_pinned_inventory(&pinned)
            .expect_err("duplicate ken.pinned-parley-cut/v1 entries must fail closed");
        assert_eq!(inv_err.code, WasmErrorCode::MalformedCarrier);
    }

    #[test]
    fn parse_pinned_cut_manifest_and_inventory_reject_coexistence_with_legacy_paths() {
        let (_, manifest, inventory) = sample_cut_and_inventory();
        let compat_bytes = sample_pinned_cut_compat_bytes(&manifest, &inventory);
        let manifest_bytes = serialize_manifest_jcs(&manifest)
            .expect("manifest jcs")
            .into_bytes();
        let inv_bytes = serialize_authoritative_inventory_jcs(&inventory)
            .expect("inventory jcs")
            .into_bytes();

        let pinned_manifest_both = BTreeMap::from([
            (CARRIER_CUT_MANIFEST_PATH, manifest_bytes.as_slice()),
            ("inputs/parley-cut.json", compat_bytes.as_slice()),
        ]);
        let err = parse_pinned_cut_manifest(&pinned_manifest_both)
            .expect_err("coexisting cut manifest and ken.pinned-parley-cut/v1 must fail closed");
        assert_eq!(err.code, WasmErrorCode::MalformedCarrier);

        let pinned_inv_both = BTreeMap::from([
            (CARRIER_CUT_INVENTORY_PATH, inv_bytes.as_slice()),
            ("inputs/parley-cut.json", compat_bytes.as_slice()),
        ]);
        let inv_err = parse_pinned_inventory(&pinned_inv_both)
            .expect_err("coexisting inventory and ken.pinned-parley-cut/v1 must fail closed");
        assert_eq!(inv_err.code, WasmErrorCode::MalformedCarrier);
    }

    #[test]
    fn parse_pinned_claims_rejects_duplicate_compat_entries() {
        let (fs, manifest, inventory) = sample_cut_and_inventory();
        let witness = sample_witness(&fs, &manifest, &inventory);
        let doc_a = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [{
                "claimId": "claim-1",
                "witness": witness,
                "proof": WasmWitnessProof::None,
            }]
        }))
        .expect("claims compat doc a");
        let doc_b = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [{
                "claimId": "claim-2",
                "witness": witness,
                "proof": WasmWitnessProof::None,
            }]
        }))
        .expect("claims compat doc b");
        let pinned = BTreeMap::from([
            ("inputs/claims-1.json", doc_a.as_slice()),
            ("inputs/claims-2.json", doc_b.as_slice()),
        ]);

        let err = parse_pinned_claims(&pinned)
            .expect_err("duplicate ken.coverage-claim-proofs/v1 entries must fail closed");
        assert_eq!(err.code, WasmErrorCode::MalformedCarrier);
    }

    #[test]
    fn parse_pinned_claims_rejects_duplicate_claim_id_within_compat_doc() {
        let (fs, manifest, inventory) = sample_cut_and_inventory();
        let witness = sample_witness(&fs, &manifest, &inventory);
        let dup_doc = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [
                {
                    "claimId": "claim-dup",
                    "witness": witness,
                    "proof": WasmWitnessProof::None,
                },
                {
                    "claimId": "claim-dup",
                    "witness": witness,
                    "proof": WasmWitnessProof::None,
                }
            ]
        }))
        .expect("duplicate claimId compat doc");
        let pinned = BTreeMap::from([("inputs/coverage-claims.json", dup_doc.as_slice())]);

        let err = parse_pinned_claims(&pinned)
            .expect_err("duplicate claimId inside ken.coverage-claim-proofs/v1 must fail closed");
        assert_eq!(err.code, WasmErrorCode::MalformedCarrier);
    }

    #[test]
    fn parse_pinned_claims_rejects_coexistence_with_legacy_claims_path() {
        let (fs, manifest, inventory) = sample_cut_and_inventory();
        let witness = sample_witness(&fs, &manifest, &inventory);
        let legacy_map = BTreeMap::from([(
            "claim-legacy".to_owned(),
            WasmClaimVerificationInput {
                witness: witness.clone(),
                proof: WasmWitnessProof::None,
            },
        )]);
        let legacy_bytes = serde_json::to_vec(&legacy_map).expect("legacy claims json");
        let compat_bytes = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [{
                "claimId": "claim-compat",
                "witness": witness,
                "proof": WasmWitnessProof::None,
            }]
        }))
        .expect("compat claims json");
        let pinned = BTreeMap::from([
            (CARRIER_CLAIMS_PATH, legacy_bytes.as_slice()),
            ("inputs/coverage-claims.json", compat_bytes.as_slice()),
        ]);

        let err = parse_pinned_claims(&pinned)
            .expect_err("coexisting legacy claims and compat claims must fail closed");
        assert_eq!(err.code, WasmErrorCode::MalformedCarrier);
    }

    #[test]
    fn parse_pinned_claims_decodes_native_compat_attestation_and_reconstruction_proofs() {
        use ken_compiler::trust::{AttestationProof, WitnessProof};

        let (fs, manifest, inventory) = sample_cut_and_inventory();
        let witness = sample_witness(&fs, &manifest, &inventory);
        let trust_snapshot_digest = "c".repeat(64);
        let prefix_digests: Vec<String> =
            manifest.entries.iter().map(|e| e.sha256.clone()).collect();
        let resolved_digests = witness.covered_content_digests.clone();

        let expected_att = AttestationProof {
            key_id: "key-1".to_owned(),
            algorithm: "ken-hmac-sha256/v1".to_owned(),
            signature: "d".repeat(64),
            bound_audience: "offline-reader:local".to_owned(),
            embedded_key_material: None,
        };
        let expected_recon = OfflineTrustVerifier::build_reconstruction_proof(
            &witness,
            &trust_snapshot_digest,
            "offline-reader:local",
            &inventory.digest,
            &prefix_digests,
            &resolved_digests,
        )
        .expect("build reconstruction proof");

        let native_doc = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [
                {
                    "claimId": "claim-att",
                    "witness": witness,
                    "proof": {
                        "kind": "attestation",
                        "attestation": expected_att,
                    },
                },
                {
                    "claimId": "claim-recon",
                    "witness": witness,
                    "proof": {
                        "kind": "localReconstruction",
                        "reconstruction": expected_recon,
                    },
                },
            ]
        }))
        .expect("serialize native ken.coverage-claim-proofs/v1");
        let pinned = BTreeMap::from([("inputs/coverage-claims.json", native_doc.as_slice())]);

        let parsed = parse_pinned_claims(&pinned)
            .expect(
                "native ken.coverage-claim-proofs/v1 with attestation/reconstruction must decode",
            )
            .expect("claims map must be Some");
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed.get("claim-att").map(|c| &c.proof),
            Some(&WitnessProof::Attestation(expected_att))
        );
        assert_eq!(
            parsed.get("claim-recon").map(|c| &c.proof),
            Some(&WitnessProof::LocalReconstruction(expected_recon))
        );
    }
}
