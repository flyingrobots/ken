//! Operation-specific offline reader evaluator (`T10`, `RFC 13 §1 & §5`, `PR01`, `EF07`).
//!
//! This module owns evaluating individual offline reader actions (`Baseline`,
//! `FilterResultRows`, `RetractSourceAssertion`, `AskQuestion`) strictly in memory
//! over a verified `.ken` v2 carrier:
//! - Derives a fresh `ken.evidence-footprint/v1` / operation-binding digest per request.
//! - Separates `Filter result rows` (`ken.rehearsal-receipt/v1`) from
//!   `Retract source assertion` (`ken.assertion-overlay/v1`) without ever falling back
//!   from an unavailable source retraction to row filtering.
//! - Distinguishes complete-history carriers from winners-only carriers fail-closed
//!   and emits disclosure-safe reasons with zero restricted IDs, hidden counts, or
//!   private diagnostics.
//! - Computes exact group deltas in Rust (zero JavaScript arithmetic) and returns zero
//!   rows / no total whenever a request is refused (`RequiresEvidence` or `Rejected`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ken_bundle::{BundleKindV2, BundleRoleV2, PortableBundleV2, verify_bundle_v2};
use ken_canon::{ExactInt, ExactRational, decode_strict_json, domain_digest_hex};
use ken_compiler::containment::{
    ClaimVerificationInput, DEFAULT_MAX_ENDPOINTS_PER_AXIS, DEFAULT_MAX_PARTITION_CELLS,
    DEFAULT_MAX_PROOF_STEPS, MultiSegmentDischarge, PartitionBudget,
    discharge_demand_over_segments,
};
use ken_compiler::domain::{DomainBudget, evaluate_population_domain, solve_query_demand};
use ken_compiler::evidence::{
    CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageWitness,
    DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceSubject, ObservationKind,
    SegmentDescriptor,
};
use ken_compiler::footprint::{FootprintLimits, FootprintRequest};
use ken_compiler::operations::{
    DEFAULT_SOURCE_REHEARSAL_VERSION, OperationFootprintVariant, SourceHistoryInventory,
    SourceRehearsalSpec, SourceRetractionTarget, SourceRoleCoverageState,
    derive_operation_footprint,
};
use ken_compiler::trust::{OfflineTrustVerifier, ReconstructionProof, WitnessProof};
use ken_compiler::{
    AdmittedPlan, DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, Layer, LiteralValue,
    QueryIr, QueryNode, RelationRef, SemanticType, parse_sql_to_ir_with_params,
    query_ir_digest_hex, typecheck_query_ir,
};
use ken_delta::{
    BranchLineageRecord, ScenarioIdentity, compute_branch_lineage_digest_hex,
    compute_scenario_digest, decode_branch_receipt_json,
};
use ken_exec::{
    BranchCutProvider, BranchExecError, CounterfactualOverlay, ExecutionMetadata,
    RESULT_FILTER_OPERATION_LABEL, Row, Value, canonical_result_digest_hex, compute_overlay_digest,
    decode_silver_rows, execute_with_budget, rehearse_counterfactual,
};
use ken_history::{
    AssertionOverlay, AssertionOverlayTarget, AuthoritativeInventory, DEFAULT_VERIFIER_PROFILE_ID,
    OverlayBinding, PARLEY_ADAPTER_ISSUER_ID, PARLEY_PROVIDER_KIND, RETRACT_SOURCE_ASSERTION_LABEL,
    ReconstructionAuthority, ReconstructionRequest, ResolvedCut, ScenarioResolutionOutcome,
    ScenarioResolutionRequest, SegmentSpec, SubjectBinding,
    build_source_history_inventory_from_cut, compute_assertion_overlay_digest,
    compute_inventory_scope_digest, parse_assertion_overlay_json,
    resolve_parley_scenario_cancellable, verify_cut_against_inventory,
    verify_reconstructed_witness,
};
use ken_numeric::ExactTracker;
use serde::Deserialize;
use serde_json::json;

use crate::adapter::CancelSignal;
use crate::carrier_replay::{
    CARRIER_SOURCE_HISTORY_PATH, CommitmentComparison, ExecutedInvestigation, IN_MEMORY_CUT_ROOT,
    LoadedInvestigationInputs, compare_expected_lineage_bytes, compare_expected_result_bytes,
    compare_withheld_expected_commitments, decode_base64_carrier_v2,
    execute_resolved_investigation, load_investigation_evaluator_inputs, parse_pinned_claims,
    parse_pinned_inventory, parse_singleton_role_json, resolve_investigation_cut_cancellable,
};
use crate::protocol::{
    EvaluateReaderOperationRequest, EvaluateReaderOperationResult, OFFLINE_QUESTION_DOMAIN,
    ReaderActionRequest, ReaderCoverageStatus, ReaderGroupDelta, ReaderOperationCapability,
    ReaderRetractionTarget, ReaderVisibleTarget, ReplayMatchStatus, WasmAdapterError,
    WasmErrorCode, WasmLimits,
};
use crate::value_codec::encode_rows_to_wire;

const BASELINE_OPERATION_LABEL: &str = "Published baseline query";
const ASK_QUESTION_OPERATION_LABEL: &str = "New SQL question";
const FILTER_FOOTPRINT_DOMAIN: &str = "ken.reader-filter-footprint/v1";
const REFUSAL_FOOTPRINT_DOMAIN: &str = "ken.reader-refusal-footprint/v1";
const PREVIEW_FOOTPRINT_DOMAIN: &str = "ken.reader-preview-footprint/v1";
const FACT_SELECTOR_REF_DOMAIN: &str = "ken.reader-fact-selector-ref/v1";
const OFFLINE_SCOPE_DOMAIN: &str = "ken.offline-reader-scope/v1";
const OFFLINE_SCOPE_LABEL: &str = "offline-reader:local";
const MAX_SQL_BYTES: usize = 8 * 1024;
const MAX_QUESTION_PARAMS: usize = 64;
const MAX_FACT_SELECTOR_IDS: usize = 256;

const SAFE_MSG_HISTORY_REQUIRED: &str = "Source retraction unavailable · history required";
const SAFE_MSG_RETRACTION_REJECTED: &str =
    "Source retraction rejected · target is not valid for this cut";
const SAFE_MSG_QUESTION_UNSUPPORTED: &str = "Question unsupported · outside admitted query profile";
const SAFE_MSG_QUESTION_UNAUTHORIZED: &str =
    "Question unavailable · requested source is not authorized or embedded";
const SAFE_MSG_FACT_SELECTOR_UNAUTHORIZED: &str =
    "Question unavailable · requested fact selector is not authorized";
const SAFE_MSG_QUESTION_HISTORY_REQUIRED: &str =
    "Question unavailable · complete source history required";
const SAFE_MSG_QUESTION_COVERAGE_MISSING: &str =
    "Question unavailable · required population coverage not embedded";
const SAFE_MSG_QUESTION_COVERAGE_CONFLICT: &str =
    "Question rejected · embedded coverage manifest is inconsistent with carrier cut or rows";
const SAFE_MSG_QUESTION_SCHEMA_MISMATCH: &str =
    "Question unsupported · incompatible fields or aggregation law";
const SAFE_MSG_QUESTION_PREVIEW_ONLY: &str =
    "Preview over released rows only · source completeness not established";

/// Minimal deserialization view of `evidence/coverage.manifest.json` supporting both
/// full RFC 10 manifests and compact offline investigation manifests.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReaderCoverageManifestSubjectView {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    native_cut_digest: Option<String>,
    #[serde(default)]
    catalog_digest: Option<String>,
    #[serde(default, rename = "evidenceCatalogDigest")]
    evidence_catalog_digest: Option<String>,
    #[serde(default)]
    numeric_profile_id: Option<String>,
    #[serde(default)]
    numeric_profile_digest: Option<String>,
    #[serde(default)]
    execution_profile: Option<String>,
    #[serde(default)]
    resolver_version: Option<String>,
    #[serde(default)]
    scope_digest: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReaderCoverageManifestView {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    cut_digest: Option<String>,
    #[serde(default)]
    subject: Option<ReaderCoverageManifestSubjectView>,
    #[serde(default)]
    segments: Vec<SegmentDescriptor>,
    #[serde(default)]
    coverage_claims: Vec<CoverageClaim>,
}

/// Embedded child-branch scenario payload and withheld commitments retained strictly for
/// post-evaluation comparison on [`BundleKindV2::Branch`] carriers (`T11`, `PR04`).
struct EmbeddedBranchCarrierData {
    parent_artifact_digest: Option<String>,
    overlay_bytes: Vec<u8>,
    withheld_expected_result: Option<Vec<u8>>,
    withheld_expected_lineage: Option<Vec<u8>>,
    withheld_branch_receipt: Option<Vec<u8>>,
}

/// Verified in-memory context shared across all offline reader operations on a carrier.
struct ReaderCarrierContext {
    artifact_digest: String,
    bundle_kind: BundleKindV2,
    offline_complete: bool,
    loaded: LoadedInvestigationInputs,
    relation: String,
    resolved: ResolvedCut,
    baseline: ExecutedInvestigation,
    baseline_match: ReplayMatchStatus,
    segments: Vec<SegmentDescriptor>,
    coverage_claims: Vec<CoverageClaim>,
    claim_inputs: BTreeMap<String, ClaimVerificationInput>,
    coverage_manifest_valid: bool,
    coverage_manifest_scope_digest: Option<String>,
    inventory: Option<AuthoritativeInventory>,
    source_history: Option<SourceHistoryInventory>,
    has_complete_bronze_history: bool,
    scope_digest: String,
    field_types: BTreeMap<(String, String), SemanticType>,
    subject: EvidenceSubject,
    available_operations: Vec<ReaderOperationCapability>,
    filterable_groups: Vec<String>,
    retractable_targets: Vec<ReaderVisibleTarget>,
    embedded_branch: Option<EmbeddedBranchCarrierData>,
}

/// Evaluates an operation-specific offline reader request strictly in memory (`T10`, `PR01`).
///
/// # Errors
///
/// Returns [`WasmAdapterError`] on cancellation, malformed carrier, non-offline carrier,
/// profile mismatch, or budget exhaustion.
pub fn evaluate_reader_operation_from_carrier(
    request: &EvaluateReaderOperationRequest,
    limits: &WasmLimits,
    cancelled: &AtomicBool,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    let signal = CancelSignal::Borrowed(cancelled);
    evaluate_reader_operation_from_carrier_with_signal(request, limits, &signal)
}

/// Evaluates an operation-specific offline reader request strictly in memory with a
/// shared [`Arc<AtomicBool>`] cancellation flag (`T10`, `PR01`).
///
/// # Errors
///
/// Returns [`WasmAdapterError`] on cancellation, malformed carrier, non-offline carrier,
/// profile mismatch, or budget exhaustion.
pub fn evaluate_reader_operation_from_carrier_with_cancel_arc(
    request: &EvaluateReaderOperationRequest,
    limits: &WasmLimits,
    cancelled: Arc<AtomicBool>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    let signal = CancelSignal::Shared(cancelled);
    evaluate_reader_operation_from_carrier_with_signal(request, limits, &signal)
}

pub(crate) fn evaluate_reader_operation_from_carrier_with_signal(
    request: &EvaluateReaderOperationRequest,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    cancel.check()?;
    let ctx = load_reader_carrier_context(&request.carrier_base64, limits, cancel)?;
    cancel.check()?;

    match &request.request {
        ReaderActionRequest::Baseline => evaluate_baseline_action(&ctx, limits, cancel),
        ReaderActionRequest::FilterResultRows {
            scenario_id,
            exclude_field_equals,
            retract_evidence_refs,
        } => evaluate_filter_action(
            &ctx,
            scenario_id,
            exclude_field_equals,
            retract_evidence_refs,
            limits,
        ),
        ReaderActionRequest::RetractSourceAssertion {
            scenario_id,
            targets,
        } => evaluate_retract_action(&ctx, scenario_id, targets, limits, cancel),
        ReaderActionRequest::AskQuestion { sql } => {
            let empty_params = BTreeMap::new();
            let input = QuestionEvalInput {
                sql,
                parameters: &empty_params,
                preview: false,
                fact_selector: &[],
            };
            evaluate_question_action(&ctx, &input, limits, cancel)
        }
        ReaderActionRequest::AskPortableQuestion {
            sql,
            parameters,
            preview,
            fact_selector,
        } => {
            let input = QuestionEvalInput {
                sql,
                parameters,
                preview: *preview,
                fact_selector,
            };
            evaluate_question_action(&ctx, &input, limits, cancel)
        }
    }
}

fn load_reader_carrier_context(
    carrier_base64: &str,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<ReaderCarrierContext, WasmAdapterError> {
    let bundle = decode_base64_carrier_v2(carrier_base64, limits)?;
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
    let baseline = execute_resolved_investigation(&loaded, &resolved, &relation, limits, cancel)?;
    let baseline_match = compare_withheld_expected_commitments(
        &bundle,
        &files_by_path,
        &baseline,
        loaded.numeric_profile,
    )?;

    let manifest_view = parse_coverage_manifest_view(&bundle, &files_by_path);
    let (segments, coverage_claims, manifest_valid, coverage_manifest_scope_digest) =
        validate_reader_coverage_manifest(&manifest_view, &loaded, &resolved.cut_id);
    let pinned_entries = collect_pinned_entries(&bundle, &files_by_path);
    let (claim_inputs, claim_inputs_valid) = parse_optional_claim_inputs(&pinned_entries);
    let coverage_manifest_valid = manifest_valid && claim_inputs_valid;
    let (inventory, source_history, has_complete_bronze_history) =
        inspect_bronze_history_coverage(&loaded, &relation, &segments, &pinned_entries);

    let scope_digest = derive_reader_scope_digest(inventory.as_ref(), &resolved.cut_id)?;
    let subject_scope = coverage_manifest_scope_digest
        .as_deref()
        .unwrap_or(&scope_digest);
    let field_types: BTreeMap<(String, String), SemanticType> = loaded
        .branch_schema
        .fields
        .iter()
        .map(|f| ((relation.clone(), f.field_id.clone()), f.semantic_type))
        .collect();
    let subject = build_reader_subject(&loaded, &resolved.cut_id, subject_scope);
    let available_operations = build_operation_capabilities(has_complete_bronze_history);
    let filterable_groups = extract_filterable_groups(&baseline.rows);
    let retractable_targets = if has_complete_bronze_history {
        extract_public_retractable_targets(&resolved)
    } else {
        Vec::new()
    };
    let embedded_branch = extract_embedded_branch_data(&bundle, &files_by_path);

    Ok(ReaderCarrierContext {
        artifact_digest: bundle.manifest.artifact_digest,
        bundle_kind: bundle.manifest.kind,
        offline_complete: caps.offline_complete,
        loaded,
        relation,
        resolved,
        baseline,
        baseline_match,
        segments,
        coverage_claims,
        claim_inputs,
        coverage_manifest_valid,
        coverage_manifest_scope_digest,
        inventory,
        source_history,
        has_complete_bronze_history,
        scope_digest,
        field_types,
        subject,
        available_operations,
        filterable_groups,
        retractable_targets,
        embedded_branch,
    })
}

fn extract_embedded_branch_data(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
) -> Option<EmbeddedBranchCarrierData> {
    if bundle.manifest.kind != BundleKindV2::Branch {
        return None;
    }
    let find_bytes = |role: BundleRoleV2| -> Option<Vec<u8>> {
        let entry = bundle.manifest.entries.iter().find(|e| e.role == role)?;
        files_by_path
            .get(entry.path.as_str())
            .map(|b| (*b).to_vec())
    };
    let overlay_bytes = find_bytes(BundleRoleV2::AssertionOverlay)?;
    Some(EmbeddedBranchCarrierData {
        parent_artifact_digest: bundle
            .manifest
            .parent
            .as_ref()
            .map(|p| p.parent_artifact_digest.clone()),
        overlay_bytes,
        withheld_expected_result: find_bytes(BundleRoleV2::ExpectedResult),
        withheld_expected_lineage: find_bytes(BundleRoleV2::ExpectedLineage),
        withheld_branch_receipt: find_bytes(BundleRoleV2::BranchReceipt),
    })
}

fn collect_pinned_entries<'a>(
    bundle: &'a PortableBundleV2,
    files_by_path: &BTreeMap<&'a str, &'a [u8]>,
) -> BTreeMap<&'a str, &'a [u8]> {
    bundle
        .manifest
        .entries
        .iter()
        .filter(|e| e.role == BundleRoleV2::PinnedInput)
        .filter_map(|e| {
            files_by_path
                .get(e.path.as_str())
                .map(|b| (e.path.as_str(), *b))
        })
        .collect()
}

enum ParsedCoverageManifest {
    Absent,
    Present(Box<ReaderCoverageManifestView>),
    Corrupt,
}

fn parse_coverage_manifest_view(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
) -> ParsedCoverageManifest {
    let manifest_entries = bundle
        .manifest
        .entries
        .iter()
        .filter(|e| e.role == BundleRoleV2::CoverageManifest)
        .count();
    if manifest_entries == 0 {
        return ParsedCoverageManifest::Absent;
    }
    if manifest_entries > 1 {
        return ParsedCoverageManifest::Corrupt;
    }
    match parse_singleton_role_json::<ReaderCoverageManifestView>(
        bundle,
        files_by_path,
        BundleRoleV2::CoverageManifest,
    ) {
        Ok(view) => ParsedCoverageManifest::Present(Box::new(view)),
        Err(_) => ParsedCoverageManifest::Corrupt,
    }
}

fn validate_reader_coverage_manifest(
    parsed: &ParsedCoverageManifest,
    loaded: &LoadedInvestigationInputs,
    cut_id: &str,
) -> (
    Vec<SegmentDescriptor>,
    Vec<CoverageClaim>,
    bool,
    Option<String>,
) {
    let view = match parsed {
        ParsedCoverageManifest::Absent => return (Vec::new(), Vec::new(), true, None),
        ParsedCoverageManifest::Corrupt => return (Vec::new(), Vec::new(), false, None),
        ParsedCoverageManifest::Present(view) => view.as_ref(),
    };
    if let Some(ns) = &view.namespace
        && ns != &loaded.cut_manifest.namespace
    {
        return (Vec::new(), Vec::new(), false, None);
    }
    if let Some(cd) = &view.cut_digest
        && cd != cut_id
    {
        return (Vec::new(), Vec::new(), false, None);
    }
    let mut scope_override = None;
    if let Some(subj) = &view.subject {
        let matches = subj
            .namespace
            .as_deref()
            .is_none_or(|v| v == loaded.cut_manifest.namespace)
            && subj
                .native_cut_digest
                .as_deref()
                .is_none_or(|v| v == cut_id)
            && subj
                .catalog_digest
                .as_deref()
                .is_none_or(|v| v == loaded.base_catalog_digest)
            && subj
                .evidence_catalog_digest
                .as_deref()
                .is_none_or(|v| v == loaded.evidence_catalog_digest)
            && subj
                .numeric_profile_id
                .as_deref()
                .is_none_or(|v| v == loaded.numeric_profile.id())
            && subj
                .numeric_profile_digest
                .as_deref()
                .is_none_or(|v| v == loaded.numeric_profile_digest)
            && subj
                .execution_profile
                .as_deref()
                .is_none_or(|v| v == DEFAULT_EXECUTION_PROFILE)
            && subj
                .resolver_version
                .as_deref()
                .is_none_or(|v| v == loaded.resolver_version);
        if !matches {
            return (Vec::new(), Vec::new(), false, None);
        }
        scope_override.clone_from(&subj.scope_digest);
    }

    (
        view.segments.clone(),
        view.coverage_claims.clone(),
        true,
        scope_override,
    )
}

fn parse_optional_claim_inputs(
    pinned_entries: &BTreeMap<&str, &[u8]>,
) -> (BTreeMap<String, ClaimVerificationInput>, bool) {
    match parse_pinned_claims(pinned_entries) {
        Ok(Some(claims)) => (claims, true),
        Ok(None) => (BTreeMap::new(), true),
        Err(_) => (BTreeMap::new(), false),
    }
}

fn parse_optional_source_history(
    pinned_entries: &BTreeMap<&str, &[u8]>,
) -> Option<SourceHistoryInventory> {
    let bytes = pinned_entries.get(CARRIER_SOURCE_HISTORY_PATH).copied()?;
    let raw = std::str::from_utf8(bytes).ok()?;
    let val = decode_strict_json(raw.as_bytes()).ok()?;
    serde_json::from_value(val).ok()
}

fn parse_verified_inventory(
    loaded: &LoadedInvestigationInputs,
    pinned_entries: &BTreeMap<&str, &[u8]>,
) -> Option<AuthoritativeInventory> {
    let inventory = parse_pinned_inventory(pinned_entries).ok()?;
    verify_cut_against_inventory(&inventory, &loaded.cut_manifest).ok()?;
    Some(inventory)
}

fn inspect_bronze_history_coverage(
    loaded: &LoadedInvestigationInputs,
    relation: &str,
    segments: &[SegmentDescriptor],
    pinned_entries: &BTreeMap<&str, &[u8]>,
) -> (
    Option<AuthoritativeInventory>,
    Option<SourceHistoryInventory>,
    bool,
) {
    let inventory = parse_verified_inventory(loaded, pinned_entries);
    let has_bronze_segment = segments.iter().any(|s| {
        s.layer == Layer::Bronze
            && s.relation == relation
            && matches!(
                s.completeness_kind,
                CompletenessKind::CompleteRange
                    | CompletenessKind::CompleteRelation
                    | CompletenessKind::CompleteKeySet
                    | CompletenessKind::ResolutionHistory
                    | CompletenessKind::EmptyCompleteRange
            )
    });

    let embedded_history = parse_optional_source_history(pinned_entries);
    if let Some(hist) = &embedded_history {
        let has_incomplete_role = hist
            .entries
            .iter()
            .any(|e| e.state != SourceRoleCoverageState::Complete);
        if has_incomplete_role {
            return (inventory, embedded_history, false);
        }
    }

    if !has_bronze_segment {
        return (inventory, embedded_history, false);
    }

    let Some(inventory) = inventory else {
        return (None, embedded_history, false);
    };

    let Ok(reconstructed) = build_source_history_inventory_from_cut(
        &loaded.fs,
        IN_MEMORY_CUT_ROOT,
        &inventory,
        &loaded.cut_manifest,
        relation,
    ) else {
        return (Some(inventory), embedded_history, false);
    };

    let all_roles_complete = !reconstructed.entries.is_empty()
        && reconstructed
            .entries
            .iter()
            .all(|e| e.state == SourceRoleCoverageState::Complete);
    if !all_roles_complete {
        return (Some(inventory), Some(reconstructed), false);
    }

    if let Some(declared) = &embedded_history {
        let matching = declared
            .canonical_digest_hex()
            .ok()
            .zip(reconstructed.canonical_digest_hex().ok())
            .is_some_and(|(a, b)| a == b);
        if !matching {
            return (Some(inventory), Some(reconstructed), false);
        }
    }

    (Some(inventory), Some(reconstructed), true)
}

fn derive_reader_scope_digest(
    inventory: Option<&AuthoritativeInventory>,
    cut_id: &str,
) -> Result<String, WasmAdapterError> {
    if let Some(inv) = inventory {
        return compute_inventory_scope_digest(&inv.digest, OFFLINE_SCOPE_LABEL)
            .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()));
    }
    domain_digest_hex(
        OFFLINE_SCOPE_DOMAIN,
        &json!({
            "cutId": cut_id,
            "scope": OFFLINE_SCOPE_LABEL,
        }),
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))
}

fn build_reader_subject(
    loaded: &LoadedInvestigationInputs,
    cut_id: &str,
    scope_digest: &str,
) -> EvidenceSubject {
    EvidenceSubject {
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: loaded.cut_manifest.namespace.clone(),
        native_cut_digest: cut_id.to_owned(),
        resolver_version: loaded.resolver_version.clone(),
        catalog_digest: loaded.base_catalog_digest.clone(),
        evidence_catalog_digest: Some(loaded.evidence_catalog_digest.clone()),
        numeric_profile_id: loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        scope_digest: scope_digest.to_owned(),
    }
}

fn build_operation_capabilities(
    has_complete_bronze_history: bool,
) -> Vec<ReaderOperationCapability> {
    let baseline_summary = if has_complete_bronze_history {
        "Published total · replayed from complete history"
    } else {
        "Published total · replayed from resolved inputs"
    };
    let (retract_status, retract_summary) = if has_complete_bronze_history {
        (
            ReaderCoverageStatus::Established,
            "Retract source assertion · complete history available",
        )
    } else {
        (
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_HISTORY_REQUIRED,
        )
    };
    vec![
        ReaderOperationCapability {
            operation_kind: "baseline".to_owned(),
            operation_label: BASELINE_OPERATION_LABEL.to_owned(),
            status: ReaderCoverageStatus::Established,
            summary: baseline_summary.to_owned(),
        },
        ReaderOperationCapability {
            operation_kind: "filterResultRows".to_owned(),
            operation_label: RESULT_FILTER_OPERATION_LABEL.to_owned(),
            status: ReaderCoverageStatus::Established,
            summary: "Filter result rows · available on verified baseline rows".to_owned(),
        },
        ReaderOperationCapability {
            operation_kind: "retractSourceAssertion".to_owned(),
            operation_label: RETRACT_SOURCE_ASSERTION_LABEL.to_owned(),
            status: retract_status,
            summary: retract_summary.to_owned(),
        },
        ReaderOperationCapability {
            operation_kind: "askQuestion".to_owned(),
            operation_label: ASK_QUESTION_OPERATION_LABEL.to_owned(),
            status: ReaderCoverageStatus::RequiresEvidence,
            summary: "New SQL question · requires fresh footprint and coverage admission"
                .to_owned(),
        },
    ]
}

fn extract_filterable_groups(rows: &[Row]) -> Vec<String> {
    let mut groups = BTreeSet::new();
    for row in rows {
        if let Some(Value::String(g)) = row.fields.get("group") {
            groups.insert(g.clone());
        }
    }
    groups.into_iter().collect()
}

fn extract_public_retractable_targets(resolved: &ResolvedCut) -> Vec<ReaderVisibleTarget> {
    let mut targets = Vec::new();
    for row in &resolved.rows {
        let group_suffix = row
            .payload
            .get("group")
            .and_then(|v| v.as_str())
            .map_or_else(String::new, |g| format!(" · group {g}"));
        let label = format!(
            "{} ({}, {}){group_suffix}",
            row.fact_id, row.winner.run, row.winner.seq
        );
        targets.push(ReaderVisibleTarget {
            label,
            fact_id: row.fact_id.clone(),
            run: row.winner.run.clone(),
            seq: row.winner.seq.to_string(),
        });
    }
    targets
}

fn derive_value_footprint_digest(
    ctx: &ReaderCarrierContext,
    ir: &QueryIr,
) -> Result<String, WasmAdapterError> {
    let variant = OperationFootprintVariant::ValueQuery {
        subject: ctx.subject.clone(),
        requested_observations: vec![
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ],
    };
    let analysis = derive_operation_footprint(
        ir,
        &variant,
        &ctx.loaded.relation_catalog,
        &ctx.field_types,
        FootprintLimits::DEFAULT,
        DomainBudget::DEFAULT,
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::AdmissionRefused, e.to_string()))?;
    Ok(analysis.operation_binding_digest)
}

fn evaluate_baseline_action(
    ctx: &ReaderCarrierContext,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    if ctx.bundle_kind == BundleKindV2::Branch
        && let Some(branch_data) = ctx.embedded_branch.as_ref()
    {
        return evaluate_embedded_child_branch_action(ctx, branch_data, limits, cancel);
    }
    let footprint_digest = derive_value_footprint_digest(ctx, &ctx.loaded.query_ir)?;
    let coverage_summary = if ctx.has_complete_bronze_history {
        "Published total · replayed from complete history"
    } else {
        "Published total · replayed from resolved inputs"
    };
    let scenario_status = match ctx.bundle_kind {
        BundleKindV2::Baseline => "observed-baseline",
        BundleKindV2::Branch => "observed-baseline-from-branch",
    };

    Ok(EvaluateReaderOperationResult {
        operation_kind: "baseline".to_owned(),
        operation_label: BASELINE_OPERATION_LABEL.to_owned(),
        is_counterfactual: false,
        hypothetical_label: None,
        request_footprint_digest: Some(footprint_digest),
        derived_question_digest: None,
        covering_segment_ids: Vec::new(),
        is_preview: false,
        carrier_artifact_digest: ctx.artifact_digest.clone(),
        bundle_kind: ctx.bundle_kind,
        offline_complete: ctx.offline_complete,
        cut_id: ctx.resolved.cut_id.clone(),
        relation: ctx.relation.clone(),
        query_ir_digest: Some(ctx.loaded.query_ir_digest.clone()),
        numeric_profile_id: ctx.loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        transport_integrity: "Verified .ken v2 carrier (offline complete)".to_owned(),
        evidence_coverage_status: ReaderCoverageStatus::Established,
        evidence_coverage_summary: coverage_summary.to_owned(),
        safe_reason: None,
        replay_match: ctx.baseline_match,
        source_authentication: "offline-local-only".to_owned(),
        scenario_status: scenario_status.to_owned(),
        available_operations: ctx.available_operations.clone(),
        filterable_groups: ctx.filterable_groups.clone(),
        retractable_targets: ctx.retractable_targets.clone(),
        rows: encode_rows_to_wire(&ctx.baseline.rows)?,
        result_digest: Some(ctx.baseline.result_digest.clone()),
        lineage_refs: ctx.baseline.lineage_refs.clone(),
        delta_summary: Vec::new(),
        rehearsal_receipt: None,
        scenario_digest: None,
        baseline_preserved: true,
    })
}

struct PreparedEmbeddedBranch {
    embedded_overlay: AssertionOverlay,
    embedded_overlay_digest: String,
    local_overlay: AssertionOverlay,
    footprint_digest: String,
}

enum EmbeddedBranchPrep {
    Ready(Box<PreparedEmbeddedBranch>),
    Refused(Box<EvaluateReaderOperationResult>),
}

fn derive_rehearsal_footprint_digest(
    ctx: &ReaderCarrierContext,
    overlay: &AssertionOverlay,
    overlay_digest: &str,
) -> Result<String, WasmAdapterError> {
    let competing_fact_ids: Vec<String> = ctx
        .resolved
        .rows
        .iter()
        .map(|r| r.fact_id.clone())
        .collect();
    let variant = OperationFootprintVariant::SourceRehearsal {
        spec: SourceRehearsalSpec {
            baseline_subject: ctx.subject.clone(),
            scenario_id: overlay.scenario_id().to_owned(),
            scenario_digest: overlay_digest.to_owned(),
            explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
            targets: overlay
                .targets()
                .iter()
                .map(|t| SourceRetractionTarget {
                    fact_id: t.fact_id().to_owned(),
                    run: t.run().to_owned(),
                    seq: t.seq(),
                })
                .collect(),
            competing_fact_ids,
        },
    };
    let footprint = derive_operation_footprint(
        &ctx.loaded.query_ir,
        &variant,
        &ctx.loaded.relation_catalog,
        &ctx.field_types,
        FootprintLimits::DEFAULT,
        DomainBudget::DEFAULT,
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::AdmissionRefused, e.to_string()))?;
    Ok(footprint.operation_binding_digest)
}

fn prepare_embedded_branch_resolution(
    ctx: &ReaderCarrierContext,
    branch_data: &EmbeddedBranchCarrierData,
) -> Result<EmbeddedBranchPrep, WasmAdapterError> {
    let overlay_str = std::str::from_utf8(&branch_data.overlay_bytes).map_err(|_| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            "child branch assertionOverlay is not valid UTF-8",
        )
    })?;
    let embedded_overlay = parse_assertion_overlay_json(overlay_str).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("invalid child branch assertionOverlay: {e}"),
        )
    })?;
    let embedded_overlay_digest = compute_assertion_overlay_digest(&embedded_overlay)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))?;

    if !ctx.has_complete_bronze_history || ctx.inventory.is_none() || ctx.source_history.is_none() {
        let fp = build_retract_refusal_footprint(ctx, embedded_overlay.scenario_id());
        return Ok(EmbeddedBranchPrep::Refused(Box::new(build_refusal_result(
            ctx,
            "retractSourceAssertion",
            RETRACT_SOURCE_ASSERTION_LABEL,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_HISTORY_REQUIRED,
            fp,
        ))));
    }

    let scope_matches_manifest = ctx
        .coverage_manifest_scope_digest
        .as_deref()
        .is_some_and(|d| d == embedded_overlay.scope_digest());
    let scope_matches_offline = embedded_overlay.scope_digest() == ctx.scope_digest;
    if embedded_overlay.base_cut_digest() != ctx.resolved.cut_id
        || embedded_overlay.provider() != PARLEY_PROVIDER_KIND
        || embedded_overlay.namespace() != ctx.loaded.cut_manifest.namespace
        || embedded_overlay.relation() != ctx.relation
        || (!scope_matches_manifest && !scope_matches_offline)
    {
        let fp = build_retract_refusal_footprint(ctx, embedded_overlay.scenario_id());
        return Ok(EmbeddedBranchPrep::Refused(Box::new(build_refusal_result(
            ctx,
            "retractSourceAssertion",
            RETRACT_SOURCE_ASSERTION_LABEL,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_RETRACTION_REJECTED,
            fp,
        ))));
    }

    let local_overlay = if scope_matches_offline {
        embedded_overlay.clone()
    } else {
        AssertionOverlay::new(
            embedded_overlay.scenario_id().to_owned(),
            OverlayBinding {
                base_cut_digest: ctx.resolved.cut_id.clone(),
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: ctx.loaded.cut_manifest.namespace.clone(),
                relation: ctx.relation.clone(),
                scope_digest: ctx.scope_digest.clone(),
            },
            embedded_overlay.targets().to_vec(),
        )
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::MalformedCarrier, e.to_string()))?
    };

    let footprint_digest =
        derive_rehearsal_footprint_digest(ctx, &embedded_overlay, &embedded_overlay_digest)?;

    Ok(EmbeddedBranchPrep::Ready(Box::new(
        PreparedEmbeddedBranch {
            embedded_overlay,
            embedded_overlay_digest,
            local_overlay,
            footprint_digest,
        },
    )))
}

fn evaluate_embedded_child_branch_action(
    ctx: &ReaderCarrierContext,
    branch_data: &EmbeddedBranchCarrierData,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    let PreparedEmbeddedBranch {
        embedded_overlay,
        embedded_overlay_digest,
        local_overlay,
        footprint_digest,
    } = match prepare_embedded_branch_resolution(ctx, branch_data)? {
        EmbeddedBranchPrep::Ready(prep) => *prep,
        EmbeddedBranchPrep::Refused(refusal) => return Ok(*refusal),
    };

    let (Some(inventory), Some(source_history)) =
        (ctx.inventory.as_ref(), ctx.source_history.as_ref())
    else {
        return Ok(build_refusal_result(
            ctx,
            "retractSourceAssertion",
            RETRACT_SOURCE_ASSERTION_LABEL,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_HISTORY_REQUIRED,
            Some(footprint_digest),
        ));
    };

    let scenario_req = ScenarioResolutionRequest {
        inventory,
        manifest: &ctx.loaded.cut_manifest,
        overlay: &local_overlay,
        relation: &ctx.relation,
        authorization_scope: OFFLINE_SCOPE_LABEL,
        source_history: Some(source_history),
        admission_token: None,
        disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
        budget: limits.scenario_budget,
    };
    let outcome = resolve_parley_scenario_cancellable(
        &ctx.loaded.fs,
        IN_MEMORY_CUT_ROOT,
        &scenario_req,
        || cancel.is_cancelled(),
    )
    .map_err(|_| WasmAdapterError::new(WasmErrorCode::Cancelled, "execution cancelled"))?;
    let resolved_scenario = match outcome {
        ScenarioResolutionOutcome::Resolved(r) => *r,
        ScenarioResolutionOutcome::RequiresEvidence { .. } => {
            return Ok(build_refusal_result(
                ctx,
                "retractSourceAssertion",
                RETRACT_SOURCE_ASSERTION_LABEL,
                ReaderCoverageStatus::RequiresEvidence,
                SAFE_MSG_HISTORY_REQUIRED,
                Some(footprint_digest),
            ));
        }
        ScenarioResolutionOutcome::Rejected { .. } => {
            return Ok(build_refusal_result(
                ctx,
                "retractSourceAssertion",
                RETRACT_SOURCE_ASSERTION_LABEL,
                ReaderCoverageStatus::Rejected,
                SAFE_MSG_RETRACTION_REJECTED,
                Some(footprint_digest),
            ));
        }
    };
    cancel.check()?;

    let mut result = execute_retracted_branch(
        ctx,
        embedded_overlay.scenario_id(),
        &embedded_overlay_digest,
        footprint_digest,
        &resolved_scenario.branch_rows,
        limits,
        cancel,
    )?;

    let replayed_branch_rows = reexecute_branch_rows_for_compare(
        ctx,
        embedded_overlay.scenario_id(),
        &embedded_overlay_digest,
        &resolved_scenario.branch_rows,
        limits,
        cancel,
    )?;
    let branch_replay_match = compare_child_branch_withheld_commitments(
        ctx,
        branch_data,
        &embedded_overlay,
        &embedded_overlay_digest,
        result.scenario_digest.as_deref().unwrap_or_default(),
        &replayed_branch_rows,
    )?;

    result.replay_match = branch_replay_match;
    "hypothetical-child-branch".clone_into(&mut result.scenario_status);
    result.hypothetical_label = Some(format!(
        "Hypothetical child branch · {RETRACT_SOURCE_ASSERTION_LABEL} ({})",
        embedded_overlay.scenario_id()
    ));
    Ok(result)
}

fn reexecute_branch_rows_for_compare(
    ctx: &ReaderCarrierContext,
    scenario_id: &str,
    overlay_digest: &str,
    branch_silver: &[ken_history::SilverRow],
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<ExecutedInvestigation, WasmAdapterError> {
    let exec_ctx = cancel.to_exec_context([ctx.relation.clone()]);
    let mut decode_tracker = ExactTracker::new(limits.exact_budget);
    let branch_silver_rows = decode_silver_rows(
        branch_silver,
        &ctx.loaded.branch_schema,
        &mut decode_tracker,
        &exec_ctx,
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))?;
    let admitted_plan = AdmittedPlan {
        query_ir_digest: ctx.loaded.query_ir_digest.clone(),
        cut_digest: ctx.resolved.cut_id.clone(),
        catalog_digest: ctx.loaded.base_catalog_digest.clone(),
        obligations: Vec::new(),
    };
    let branch_provider = BranchCutProvider::for_counterfactual_branch(
        &ctx.resolved.cut_id,
        scenario_id,
        overlay_digest,
        &ctx.relation,
        branch_silver_rows,
    );
    let branch_rows = execute_with_budget(
        &admitted_plan,
        &ctx.loaded.query_ir,
        &branch_provider,
        &exec_ctx,
        limits.exact_budget,
    )
    .map_err(WasmAdapterError::from_exec)?;
    let result_digest =
        canonical_result_digest_hex(&branch_rows).map_err(WasmAdapterError::from_exec)?;
    let lineage_refs: Vec<String> = branch_rows
        .iter()
        .flat_map(|r| r.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(ExecutedInvestigation {
        rows: branch_rows,
        result_digest,
        lineage_refs,
        receipt: ctx.baseline.receipt.clone(),
    })
}

fn compare_child_branch_withheld_commitments(
    ctx: &ReaderCarrierContext,
    branch_data: &EmbeddedBranchCarrierData,
    embedded_overlay: &AssertionOverlay,
    embedded_overlay_digest: &str,
    recomputed_scenario_digest: &str,
    branch_exec: &ExecutedInvestigation,
) -> Result<ReplayMatchStatus, WasmAdapterError> {
    let mut compared_result = ctx.baseline_match == ReplayMatchStatus::Matched;
    let mut mismatched = ctx.baseline_match == ReplayMatchStatus::Mismatch;

    if let Some(res_bytes) = branch_data.withheld_expected_result.as_deref() {
        match compare_expected_result_bytes(res_bytes, branch_exec, ctx.loaded.numeric_profile)? {
            CommitmentComparison::NotProvided => {}
            CommitmentComparison::Matched => compared_result = true,
            CommitmentComparison::Mismatch => {
                mismatched = true;
            }
        }
    }

    if let Some(lin_bytes) = branch_data.withheld_expected_lineage.as_deref() {
        match compare_expected_lineage_bytes(lin_bytes, branch_exec)? {
            CommitmentComparison::NotProvided | CommitmentComparison::Matched => {}
            CommitmentComparison::Mismatch => {
                mismatched = true;
            }
        }
    }

    if let Some(rcpt_bytes) = branch_data.withheld_branch_receipt.as_deref() {
        compared_result = true;
        let Ok(rcpt) = decode_branch_receipt_json(rcpt_bytes) else {
            return Ok(ReplayMatchStatus::Mismatch);
        };
        let branch_lineage = BranchLineageRecord::from_rows(&branch_exec.rows)
            .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))?;
        let branch_lineage_digest = compute_branch_lineage_digest_hex(&branch_lineage)
            .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))?;
        let parent_ok = branch_data
            .parent_artifact_digest
            .as_deref()
            .is_none_or(|p| rcpt.parent_artifact_digest == p);
        let receipt_ok = rcpt.is_counterfactual
            && parent_ok
            && rcpt.scenario_id == embedded_overlay.scenario_id()
            && rcpt.scenario_digest == recomputed_scenario_digest
            && rcpt.overlay_digest == embedded_overlay_digest
            && rcpt.base_cut_digest == ctx.resolved.cut_id
            && rcpt.baseline_derivation_digest == ctx.baseline.receipt.derivation_digest
            && rcpt.baseline_result_digest == ctx.baseline.result_digest
            && rcpt.query_ir_digest == ctx.loaded.query_ir_digest
            && rcpt.catalog_digest == ctx.loaded.base_catalog_digest
            && rcpt.evidence_catalog_digest == ctx.loaded.evidence_catalog_digest
            && rcpt.numeric_profile_digest == ctx.loaded.numeric_profile_digest
            && rcpt.execution_profile == DEFAULT_EXECUTION_PROFILE
            && rcpt.resolution_profile_digest == ctx.loaded.resolution_profile_digest
            && rcpt.result_digest == branch_exec.result_digest
            && rcpt.lineage_digest == branch_lineage_digest;
        if !receipt_ok {
            mismatched = true;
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

fn evaluate_filter_action(
    ctx: &ReaderCarrierContext,
    scenario_id: &str,
    exclude_field_equals: &BTreeMap<String, String>,
    retract_evidence_refs: &[String],
    limits: &WasmLimits,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    if scenario_id.trim().is_empty() {
        return Ok(build_refusal_result(
            ctx,
            "filterResultRows",
            RESULT_FILTER_OPERATION_LABEL,
            ReaderCoverageStatus::Rejected,
            "Filter result rows rejected · scenario identifier is required",
            None,
        ));
    }

    let mut overlay = CounterfactualOverlay::new(scenario_id);
    for (field, val) in exclude_field_equals {
        overlay = overlay.with_exclude_field_equals(field.clone(), val.clone());
    }
    for ev in retract_evidence_refs {
        overlay = overlay.with_retraction(ev.clone());
    }
    let overlay_digest = compute_overlay_digest(&overlay)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::InvalidRequest, e.to_string()))?;
    let base_fp = derive_value_footprint_digest(ctx, &ctx.loaded.query_ir)?;
    let filter_fp = domain_digest_hex(
        FILTER_FOOTPRINT_DOMAIN,
        &json!({
            "baselineFootprintDigest": base_fp,
            "operation": RESULT_FILTER_OPERATION_LABEL,
            "overlayDigest": overlay_digest,
        }),
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))?;

    let metadata = ExecutionMetadata {
        invocation_id: "ken-wasm-deterministic".to_owned(),
        physical_plan_id: "ken-wasm-in-memory".to_owned(),
        elapsed_ms: 0,
        cache_hit: false,
    };
    let outcome = rehearse_counterfactual(
        &ctx.baseline.receipt,
        &ctx.baseline.rows,
        &overlay,
        metadata,
    )
    .map_err(WasmAdapterError::from_exec)?;

    let delta_summary =
        compute_exact_group_deltas(&ctx.baseline.rows, &outcome.rehearsed_rows, limits)?;
    let hypothetical_label =
        format!("Hypothetical · {RESULT_FILTER_OPERATION_LABEL} ({scenario_id})");

    Ok(EvaluateReaderOperationResult {
        operation_kind: "filterResultRows".to_owned(),
        operation_label: RESULT_FILTER_OPERATION_LABEL.to_owned(),
        is_counterfactual: true,
        hypothetical_label: Some(hypothetical_label),
        request_footprint_digest: Some(filter_fp),
        derived_question_digest: None,
        covering_segment_ids: Vec::new(),
        is_preview: false,
        carrier_artifact_digest: ctx.artifact_digest.clone(),
        bundle_kind: ctx.bundle_kind,
        offline_complete: ctx.offline_complete,
        cut_id: ctx.resolved.cut_id.clone(),
        relation: ctx.relation.clone(),
        query_ir_digest: Some(ctx.loaded.query_ir_digest.clone()),
        numeric_profile_id: ctx.loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        transport_integrity: "Verified .ken v2 carrier (offline complete)".to_owned(),
        evidence_coverage_status: ReaderCoverageStatus::Established,
        evidence_coverage_summary:
            "Filter result rows admitted · operating on verified baseline rows".to_owned(),
        safe_reason: None,
        replay_match: ReplayMatchStatus::NotProvided,
        source_authentication: "offline-local-only".to_owned(),
        scenario_status: "hypothetical-filter-result-rows".to_owned(),
        available_operations: ctx.available_operations.clone(),
        filterable_groups: ctx.filterable_groups.clone(),
        retractable_targets: ctx.retractable_targets.clone(),
        rows: encode_rows_to_wire(&outcome.rehearsed_rows)?,
        result_digest: Some(outcome.receipt.rehearsed_result_digest.clone()),
        lineage_refs: outcome.receipt.lineage_refs.clone(),
        delta_summary,
        rehearsal_receipt: Some(outcome.receipt),
        scenario_digest: None,
        baseline_preserved: true,
    })
}

fn build_retract_refusal_footprint(
    ctx: &ReaderCarrierContext,
    scenario_id: &str,
) -> Option<String> {
    domain_digest_hex(
        REFUSAL_FOOTPRINT_DOMAIN,
        &json!({
            "cutId": ctx.resolved.cut_id,
            "operation": RETRACT_SOURCE_ASSERTION_LABEL,
            "queryIrDigest": ctx.loaded.query_ir_digest,
            "scenarioId": scenario_id,
        }),
    )
    .ok()
}

fn parse_overlay_targets(
    targets: &[ReaderRetractionTarget],
) -> Result<Vec<AssertionOverlayTarget>, ()> {
    if targets.is_empty() {
        return Err(());
    }
    let mut parsed = Vec::with_capacity(targets.len());
    for t in targets {
        if t.seq.is_empty()
            || (t.seq.len() > 1 && t.seq.starts_with('0'))
            || !t.seq.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(());
        }
        let seq = t.seq.parse::<u64>().map_err(|_| ())?;
        let target =
            AssertionOverlayTarget::new(t.fact_id.clone(), t.run.clone(), seq).map_err(|_| ())?;
        parsed.push(target);
    }
    Ok(parsed)
}

struct PreparedRetractionInput {
    overlay: AssertionOverlay,
    overlay_digest: String,
    request_fp: String,
}

enum PreparedRetraction {
    Ready(Box<PreparedRetractionInput>),
    Refused(Box<EvaluateReaderOperationResult>),
}

fn prepare_retract_overlay_and_footprint(
    ctx: &ReaderCarrierContext,
    scenario_id: &str,
    targets: &[ReaderRetractionTarget],
) -> Result<PreparedRetraction, WasmAdapterError> {
    let Ok(parsed_targets) = parse_overlay_targets(targets) else {
        let fp = build_retract_refusal_footprint(ctx, scenario_id);
        return Ok(PreparedRetraction::Refused(Box::new(build_refusal_result(
            ctx,
            "retractSourceAssertion",
            RETRACT_SOURCE_ASSERTION_LABEL,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_RETRACTION_REJECTED,
            fp,
        ))));
    };
    let binding = OverlayBinding {
        base_cut_digest: ctx.resolved.cut_id.clone(),
        provider: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: ctx.loaded.cut_manifest.namespace.clone(),
        relation: ctx.relation.clone(),
        scope_digest: ctx.scope_digest.clone(),
    };
    let Ok(overlay) = AssertionOverlay::new(scenario_id.to_owned(), binding, parsed_targets) else {
        let fp = build_retract_refusal_footprint(ctx, scenario_id);
        return Ok(PreparedRetraction::Refused(Box::new(build_refusal_result(
            ctx,
            "retractSourceAssertion",
            RETRACT_SOURCE_ASSERTION_LABEL,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_RETRACTION_REJECTED,
            fp,
        ))));
    };
    let overlay_digest = compute_assertion_overlay_digest(&overlay)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))?;
    let competing_fact_ids: Vec<String> = ctx
        .resolved
        .rows
        .iter()
        .map(|r| r.fact_id.clone())
        .collect();
    let spec_targets: Vec<SourceRetractionTarget> = overlay
        .targets()
        .iter()
        .map(|t| SourceRetractionTarget {
            fact_id: t.fact_id().to_owned(),
            run: t.run().to_owned(),
            seq: t.seq(),
        })
        .collect();
    let variant = OperationFootprintVariant::SourceRehearsal {
        spec: SourceRehearsalSpec {
            baseline_subject: ctx.subject.clone(),
            scenario_id: overlay.scenario_id().to_owned(),
            scenario_digest: overlay_digest.clone(),
            explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
            targets: spec_targets,
            competing_fact_ids,
        },
    };
    let footprint = derive_operation_footprint(
        &ctx.loaded.query_ir,
        &variant,
        &ctx.loaded.relation_catalog,
        &ctx.field_types,
        FootprintLimits::DEFAULT,
        DomainBudget::DEFAULT,
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::AdmissionRefused, e.to_string()))?;
    Ok(PreparedRetraction::Ready(Box::new(
        PreparedRetractionInput {
            overlay,
            overlay_digest,
            request_fp: footprint.operation_binding_digest,
        },
    )))
}

fn execute_retracted_branch(
    ctx: &ReaderCarrierContext,
    scenario_id: &str,
    overlay_digest: &str,
    request_fp: String,
    branch_silver: &[ken_history::SilverRow],
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    let exec_ctx = cancel.to_exec_context([ctx.relation.clone()]);
    let mut decode_tracker = ExactTracker::new(limits.exact_budget);
    let branch_silver_rows = decode_silver_rows(
        branch_silver,
        &ctx.loaded.branch_schema,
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

    let scenario_identity = ScenarioIdentity::new(
        ctx.resolved.cut_id.clone(),
        overlay_digest.to_owned(),
        ctx.loaded.resolution_profile_digest.clone(),
    )
    .map_err(|e| WasmAdapterError::new(WasmErrorCode::AttributionError, e.to_string()))?;
    let scenario_digest = compute_scenario_digest(&scenario_identity)
        .map_err(|e| WasmAdapterError::new(WasmErrorCode::AttributionError, e.to_string()))?
        .into_inner();

    let admitted_plan = AdmittedPlan {
        query_ir_digest: ctx.loaded.query_ir_digest.clone(),
        cut_digest: ctx.resolved.cut_id.clone(),
        catalog_digest: ctx.loaded.base_catalog_digest.clone(),
        obligations: Vec::new(),
    };
    let branch_provider = BranchCutProvider::for_counterfactual_branch(
        &ctx.resolved.cut_id,
        scenario_id,
        overlay_digest,
        &ctx.relation,
        branch_silver_rows,
    );
    let branch_rows = execute_with_budget(
        &admitted_plan,
        &ctx.loaded.query_ir,
        &branch_provider,
        &exec_ctx,
        limits.exact_budget,
    )
    .map_err(WasmAdapterError::from_exec)?;
    cancel.check()?;

    let branch_result_digest =
        canonical_result_digest_hex(&branch_rows).map_err(WasmAdapterError::from_exec)?;
    let branch_lineage: Vec<String> = branch_rows
        .iter()
        .flat_map(|r| r.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let delta_summary = compute_exact_group_deltas(&ctx.baseline.rows, &branch_rows, limits)?;
    let hypothetical_label =
        format!("Hypothetical · {RETRACT_SOURCE_ASSERTION_LABEL} ({scenario_id})");

    Ok(EvaluateReaderOperationResult {
        operation_kind: "retractSourceAssertion".to_owned(),
        operation_label: RETRACT_SOURCE_ASSERTION_LABEL.to_owned(),
        is_counterfactual: true,
        hypothetical_label: Some(hypothetical_label),
        request_footprint_digest: Some(request_fp),
        derived_question_digest: None,
        covering_segment_ids: Vec::new(),
        is_preview: false,
        carrier_artifact_digest: ctx.artifact_digest.clone(),
        bundle_kind: ctx.bundle_kind,
        offline_complete: ctx.offline_complete,
        cut_id: ctx.resolved.cut_id.clone(),
        relation: ctx.relation.clone(),
        query_ir_digest: Some(ctx.loaded.query_ir_digest.clone()),
        numeric_profile_id: ctx.loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        transport_integrity: "Verified .ken v2 carrier (offline complete)".to_owned(),
        evidence_coverage_status: ReaderCoverageStatus::Established,
        evidence_coverage_summary: "Source retraction admitted · replayed from complete history"
            .to_owned(),
        safe_reason: None,
        replay_match: ReplayMatchStatus::NotProvided,
        source_authentication: "offline-local-only".to_owned(),
        scenario_status: "hypothetical-source-retraction".to_owned(),
        available_operations: ctx.available_operations.clone(),
        filterable_groups: ctx.filterable_groups.clone(),
        retractable_targets: ctx.retractable_targets.clone(),
        rows: encode_rows_to_wire(&branch_rows)?,
        result_digest: Some(branch_result_digest),
        lineage_refs: branch_lineage,
        delta_summary,
        rehearsal_receipt: None,
        scenario_digest: Some(scenario_digest),
        baseline_preserved: true,
    })
}

fn evaluate_retract_action(
    ctx: &ReaderCarrierContext,
    scenario_id: &str,
    targets: &[ReaderRetractionTarget],
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    // Authority and history coverage check FIRST — never disclose whether any target exists
    // when complete Bronze source history is unavailable (RFC 13 §2.1, PR01).
    let (Some(inventory), Some(source_history)) = (
        ctx.has_complete_bronze_history
            .then_some(ctx.inventory.as_ref())
            .flatten(),
        ctx.source_history.as_ref(),
    ) else {
        let fp = build_retract_refusal_footprint(ctx, scenario_id);
        return Ok(build_refusal_result(
            ctx,
            "retractSourceAssertion",
            RETRACT_SOURCE_ASSERTION_LABEL,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_HISTORY_REQUIRED,
            fp,
        ));
    };

    let PreparedRetractionInput {
        overlay,
        overlay_digest,
        request_fp,
    } = match prepare_retract_overlay_and_footprint(ctx, scenario_id, targets)? {
        PreparedRetraction::Ready(prepared) => *prepared,
        PreparedRetraction::Refused(refusal) => return Ok(*refusal),
    };

    let scenario_req = ScenarioResolutionRequest {
        inventory,
        manifest: &ctx.loaded.cut_manifest,
        overlay: &overlay,
        relation: &ctx.relation,
        authorization_scope: OFFLINE_SCOPE_LABEL,
        source_history: Some(source_history),
        admission_token: None,
        disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
        budget: limits.scenario_budget,
    };

    let outcome = resolve_parley_scenario_cancellable(
        &ctx.loaded.fs,
        IN_MEMORY_CUT_ROOT,
        &scenario_req,
        || cancel.is_cancelled(),
    )
    .map_err(|_| WasmAdapterError::new(WasmErrorCode::Cancelled, "execution cancelled"))?;

    let resolved_scenario = match outcome {
        ScenarioResolutionOutcome::Resolved(r) => *r,
        ScenarioResolutionOutcome::RequiresEvidence { .. } => {
            return Ok(build_refusal_result(
                ctx,
                "retractSourceAssertion",
                RETRACT_SOURCE_ASSERTION_LABEL,
                ReaderCoverageStatus::RequiresEvidence,
                SAFE_MSG_HISTORY_REQUIRED,
                Some(request_fp),
            ));
        }
        ScenarioResolutionOutcome::Rejected { .. } => {
            return Ok(build_refusal_result(
                ctx,
                "retractSourceAssertion",
                RETRACT_SOURCE_ASSERTION_LABEL,
                ReaderCoverageStatus::Rejected,
                SAFE_MSG_RETRACTION_REJECTED,
                Some(request_fp),
            ));
        }
    };
    cancel.check()?;

    execute_retracted_branch(
        ctx,
        scenario_id,
        &overlay_digest,
        request_fp,
        &resolved_scenario.branch_rows,
        limits,
        cancel,
    )
}

fn collect_scan_refs<'a>(node: &'a QueryNode, out: &mut Vec<&'a RelationRef>) {
    match node {
        QueryNode::Scan { relation } => out.push(relation),
        QueryNode::Filter { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => collect_scan_refs(input, out),
    }
}

struct QuestionEvalInput<'a> {
    sql: &'a str,
    parameters: &'a BTreeMap<String, LiteralValue>,
    preview: bool,
    fact_selector: &'a [String],
}

fn compute_derived_question_digest(
    ctx: &ReaderCarrierContext,
    input: &QuestionEvalInput<'_>,
    query_ir_digest: Option<&str>,
    footprint_digest: Option<&str>,
) -> Option<String> {
    let fact_selector_digest = if input.fact_selector.is_empty() {
        None
    } else {
        domain_digest_hex(
            FACT_SELECTOR_REF_DOMAIN,
            &json!({ "factIds": input.fact_selector }),
        )
        .ok()
    };
    let params_val = serde_json::to_value(input.parameters).ok()?;
    let subject_val = serde_json::to_value(&ctx.subject).ok()?;
    domain_digest_hex(
        OFFLINE_QUESTION_DOMAIN,
        &json!({
            "parentArtifactDigest": ctx.artifact_digest,
            "cutId": ctx.resolved.cut_id,
            "subject": subject_val,
            "sql": input.sql,
            "parameters": params_val,
            "preview": input.preview,
            "factSelectorDigest": fact_selector_digest,
            "queryIrDigest": query_ir_digest,
            "requestFootprintDigest": footprint_digest,
        }),
    )
    .ok()
}

fn refuse_question(
    ctx: &ReaderCarrierContext,
    input: &QuestionEvalInput<'_>,
    status: ReaderCoverageStatus,
    reason: &str,
    query_ir_digest: Option<String>,
    footprint_digest: Option<String>,
) -> Box<EvaluateReaderOperationResult> {
    let derived_digest = compute_derived_question_digest(
        ctx,
        input,
        query_ir_digest.as_deref(),
        footprint_digest.as_deref(),
    );
    let mut res = build_refusal_result(
        ctx,
        "askQuestion",
        ASK_QUESTION_OPERATION_LABEL,
        status,
        reason,
        footprint_digest,
    );
    res.query_ir_digest = query_ir_digest;
    res.derived_question_digest = derived_digest;
    res.is_preview = false;
    Box::new(res)
}

fn check_fact_selector_authorization(
    ctx: &ReaderCarrierContext,
    input: &QuestionEvalInput<'_>,
) -> Result<(), Box<EvaluateReaderOperationResult>> {
    if input.fact_selector.is_empty() {
        return Ok(());
    }
    if input.fact_selector.len() > MAX_FACT_SELECTOR_IDS {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_FACT_SELECTOR_UNAUTHORIZED,
            None,
            None,
        ));
    }
    if !ctx.has_complete_bronze_history {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_QUESTION_HISTORY_REQUIRED,
            None,
            None,
        ));
    }
    let authorized_facts: BTreeSet<&str> = ctx
        .resolved
        .rows
        .iter()
        .map(|r| r.fact_id.as_str())
        .collect();
    let all_authorized = input
        .fact_selector
        .iter()
        .all(|fid| !fid.trim().is_empty() && authorized_facts.contains(fid.as_str()));
    if !all_authorized {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_FACT_SELECTOR_UNAUTHORIZED,
            None,
            None,
        ));
    }
    Ok(())
}

fn check_question_relation_and_layer(
    ctx: &ReaderCarrierContext,
    input: &QuestionEvalInput<'_>,
    new_ir: &QueryIr,
) -> Result<(), Box<EvaluateReaderOperationResult>> {
    let mut scans = Vec::new();
    collect_scan_refs(&new_ir.root, &mut scans);
    let Some(scan_ref) = (scans.len() == 1).then(|| scans.first().copied()).flatten() else {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
            None,
        ));
    };
    if scan_ref.name != ctx.relation || !ctx.loaded.relation_catalog.contains_key(&scan_ref.name) {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNAUTHORIZED,
            None,
            None,
        ));
    }
    if scan_ref.layer == Layer::Bronze {
        let (status, msg) = if ctx.has_complete_bronze_history {
            (
                ReaderCoverageStatus::Rejected,
                SAFE_MSG_QUESTION_UNSUPPORTED,
            )
        } else {
            (
                ReaderCoverageStatus::RequiresEvidence,
                SAFE_MSG_QUESTION_HISTORY_REQUIRED,
            )
        };
        return Err(refuse_question(ctx, input, status, msg, None, None));
    }
    if scan_ref.layer != Layer::Silver {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_QUESTION_COVERAGE_MISSING,
            None,
            None,
        ));
    }
    Ok(())
}

fn exec_value_to_canonical(val: &Value) -> Result<CanonicalValue, WasmAdapterError> {
    match val {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => Ok(CanonicalValue::String(s.clone())),
        Value::ExactInt(i) => ExactInt::parse(&i.to_canonical_string())
            .map(CanonicalValue::ExactInt)
            .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string())),
        Value::ExactRational(r) => {
            ExactRational::from_decimal_strings(&r.num_string(), &r.den_string())
                .map(CanonicalValue::ExactRational)
                .map_err(|e| WasmAdapterError::new(WasmErrorCode::ExecutionError, e.to_string()))
        }
        Value::Binary64Finite(f) => {
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Ok(CanonicalValue::Binary64Finite(normalized))
        }
    }
}

fn canonical_cut_prefix_digests(ctx: &ReaderCarrierContext) -> Vec<String> {
    ctx.loaded
        .cut_manifest
        .entries
        .iter()
        .map(|e| e.sha256.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn build_silver_reconstruction_request(
    ctx: &ReaderCarrierContext,
    seg: &SegmentDescriptor,
    witness_id: &str,
    trust_snapshot_digest: Option<String>,
) -> ReconstructionRequest {
    ReconstructionRequest {
        segment_spec: SegmentSpec {
            segment_id: seg.segment_id.clone(),
            witness_id: witness_id.to_owned(),
            layer: seg.layer,
            relation: seg.relation.clone(),
            grain: seg.grain.clone(),
            fields: seg.fields.clone(),
            domain: seg.domain.clone(),
            temporal_axis: seg.temporal_axis.clone(),
        },
        subject_binding: SubjectBinding {
            resolver_version: ctx.loaded.resolver_version.clone(),
            catalog_digest: ctx.loaded.base_catalog_digest.clone(),
            evidence_catalog_digest: Some(ctx.loaded.evidence_catalog_digest.clone()),
            numeric_profile_id: ctx.loaded.numeric_profile.id().to_owned(),
            numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            authorization_scope: OFFLINE_SCOPE_LABEL.to_owned(),
        },
        authority: ReconstructionAuthority {
            issuer_id: PARLEY_ADAPTER_ISSUER_ID.to_owned(),
            verifier_profile_id: DEFAULT_VERIFIER_PROFILE_ID.to_owned(),
            trust_snapshot_digest,
            valid_from: None,
            valid_until: None,
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
        },
    }
}

fn verify_local_reconstruction_proof(
    ctx: &ReaderCarrierContext,
    inventory: &AuthoritativeInventory,
    witness: &CoverageWitness,
    trust_snapshot_digest: &str,
    segment_content_digest: &str,
    recon_proof: &ReconstructionProof,
) -> bool {
    let prefix_digests = canonical_cut_prefix_digests(ctx);
    let resolved_digests = vec![segment_content_digest.to_owned()];
    OfflineTrustVerifier::build_reconstruction_proof(
        witness,
        trust_snapshot_digest,
        OFFLINE_SCOPE_LABEL,
        &inventory.digest,
        &prefix_digests,
        &resolved_digests,
    )
    .is_ok_and(|expected| expected == *recon_proof)
}

fn verify_single_silver_claim(
    ctx: &ReaderCarrierContext,
    seg: &SegmentDescriptor,
    inventory: &AuthoritativeInventory,
    claim: &CoverageClaim,
) -> bool {
    if claim.segment_id != seg.segment_id
        || claim.establishment_kind != EstablishmentKind::Reconstructed
    {
        return false;
    }
    let Some(claim_witness_digest) = claim.witness_digest.as_deref() else {
        return false;
    };
    let Some(claim_input) = ctx.claim_inputs.get(&claim.claim_id) else {
        return false;
    };

    let (expected_ts_digest, recon_proof_opt) = match &claim_input.proof {
        WitnessProof::None => {
            if claim_input
                .witness
                .authority_ref
                .trust_snapshot_digest
                .is_some()
            {
                return false;
            }
            (None, None)
        }
        WitnessProof::LocalReconstruction(proof) => {
            let Some(ts_digest) = claim_input
                .witness
                .authority_ref
                .trust_snapshot_digest
                .clone()
            else {
                return false;
            };
            (Some(ts_digest), Some(proof))
        }
        WitnessProof::Attestation(_) | WitnessProof::HistoryUnavailable { .. } => return false,
    };

    let recon_req = build_silver_reconstruction_request(
        ctx,
        seg,
        &claim_input.witness.witness_id,
        expected_ts_digest.clone(),
    );
    let Ok(reconstructed) = verify_reconstructed_witness(
        &ctx.loaded.fs,
        IN_MEMORY_CUT_ROOT,
        inventory,
        &ctx.loaded.cut_manifest,
        &recon_req,
        &claim_input.witness,
    ) else {
        return false;
    };

    if claim_witness_digest != reconstructed.witness_digest
        || reconstructed.witness.subject != ctx.subject
        || seg.completeness_kind != reconstructed.segment.completeness_kind
        || seg.temporal_axis != reconstructed.segment.temporal_axis
        || seg.content_ref != reconstructed.segment.content_ref
    {
        return false;
    }

    if let (Some(ts_digest), Some(recon_proof)) = (expected_ts_digest.as_deref(), recon_proof_opt) {
        return verify_local_reconstruction_proof(
            ctx,
            inventory,
            &claim_input.witness,
            ts_digest,
            &reconstructed.segment_content_digest,
            recon_proof,
        );
    }

    true
}

fn silver_claim_verified(ctx: &ReaderCarrierContext, seg: &SegmentDescriptor) -> bool {
    let Some(inventory) = ctx.inventory.as_ref() else {
        return false;
    };
    if ctx.coverage_claims.is_empty() {
        return false;
    }
    ctx.coverage_claims
        .iter()
        .any(|claim| verify_single_silver_claim(ctx, seg, inventory, claim))
}

fn has_contradictory_empty_segment(
    ctx: &ReaderCarrierContext,
    resolved_canonical_rows: &[BTreeMap<String, CanonicalValue>],
) -> bool {
    ctx.segments.iter().any(|seg| {
        seg.layer == Layer::Silver
            && seg.relation == ctx.relation
            && matches!(seg.content_ref, ContentRef::Local { .. })
            && seg.completeness_kind == CompletenessKind::EmptyCompleteRange
            && resolved_canonical_rows
                .iter()
                .any(|row| evaluate_population_domain(row, &seg.domain))
    })
}

fn collect_unestablished_silver_segments(ctx: &ReaderCarrierContext) -> BTreeSet<String> {
    ctx.segments
        .iter()
        .filter(|seg| {
            seg.layer == Layer::Silver
                && seg.relation == ctx.relation
                && !silver_claim_verified(ctx, seg)
        })
        .map(|seg| seg.segment_id.clone())
        .collect()
}

fn silver_rows_to_canonical(
    rows: &[Row],
) -> Result<Vec<BTreeMap<String, CanonicalValue>>, WasmAdapterError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut map = BTreeMap::new();
        for (k, v) in &row.fields {
            map.insert(k.clone(), exec_value_to_canonical(v)?);
        }
        out.push(map);
    }
    Ok(out)
}

struct AdmittedQuestion {
    ir: QueryIr,
    ir_digest: String,
    footprint_digest: String,
    derived_question_digest: Option<String>,
    covering_segment_ids: Vec<String>,
}

struct ParsedQuestionPlan {
    ir: QueryIr,
    ir_digest: String,
    footprint_digest: String,
}

fn parse_and_footprint_question(
    ctx: &ReaderCarrierContext,
    input: &QuestionEvalInput<'_>,
) -> Result<ParsedQuestionPlan, Box<EvaluateReaderOperationResult>> {
    check_fact_selector_authorization(ctx, input)?;

    if !ctx.coverage_manifest_valid {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_COVERAGE_CONFLICT,
            None,
            None,
        ));
    }

    if input.sql.len() > MAX_SQL_BYTES || input.parameters.len() > MAX_QUESTION_PARAMS {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
            None,
        ));
    }
    let Ok(new_ir) = parse_sql_to_ir_with_params(
        input.sql,
        input.parameters,
        ctx.loaded.numeric_profile.id(),
        DEFAULT_EXECUTION_PROFILE,
    ) else {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
            None,
        ));
    };
    check_question_relation_and_layer(ctx, input, &new_ir)?;

    if typecheck_query_ir(&new_ir, &ctx.loaded.relation_catalog).is_err() {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_SCHEMA_MISMATCH,
            None,
            None,
        ));
    }
    let Ok(ir_digest) = query_ir_digest_hex(&new_ir) else {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
            None,
        ));
    };
    let Ok(base_footprint_digest) = derive_value_footprint_digest(ctx, &new_ir) else {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            Some(ir_digest),
            None,
        ));
    };
    let footprint_digest = if input.preview {
        let Ok(preview_fp) = domain_digest_hex(
            PREVIEW_FOOTPRINT_DOMAIN,
            &json!({
                "baseFootprintDigest": base_footprint_digest,
                "preview": true,
            }),
        ) else {
            return Err(refuse_question(
                ctx,
                input,
                ReaderCoverageStatus::Rejected,
                SAFE_MSG_QUESTION_UNSUPPORTED,
                Some(ir_digest),
                None,
            ));
        };
        preview_fp
    } else {
        base_footprint_digest
    };

    Ok(ParsedQuestionPlan {
        ir: new_ir,
        ir_digest,
        footprint_digest,
    })
}

fn admit_question_ir(
    ctx: &ReaderCarrierContext,
    input: &QuestionEvalInput<'_>,
    resolved_canonical_rows: &[BTreeMap<String, CanonicalValue>],
) -> Result<AdmittedQuestion, Box<EvaluateReaderOperationResult>> {
    let ParsedQuestionPlan {
        ir: new_ir,
        ir_digest: new_ir_digest,
        footprint_digest,
    } = parse_and_footprint_question(ctx, input)?;

    let mut fp_req = FootprintRequest::query(
        &ctx.subject,
        &ctx.loaded.relation_catalog,
        vec![
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ],
    );
    fp_req.field_types.clone_from(&ctx.field_types);
    let Ok(demand_norm) = solve_query_demand(&new_ir, &fp_req, &DomainBudget::DEFAULT) else {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            Some(new_ir_digest),
            Some(footprint_digest),
        ));
    };

    if has_contradictory_empty_segment(ctx, resolved_canonical_rows) {
        return Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_COVERAGE_CONFLICT,
            Some(new_ir_digest),
            Some(footprint_digest),
        ));
    }

    let unestablished_segment_ids = collect_unestablished_silver_segments(ctx);
    let partition_budget = PartitionBudget {
        max_endpoints_per_axis: DEFAULT_MAX_ENDPOINTS_PER_AXIS,
        max_partition_cells: DEFAULT_MAX_PARTITION_CELLS,
        max_steps: DEFAULT_MAX_PROOF_STEPS,
    };
    let discharge = discharge_demand_over_segments(
        &demand_norm.scan_demand,
        &ctx.segments,
        &unestablished_segment_ids,
        resolved_canonical_rows,
        &ctx.loaded.relation_catalog,
        partition_budget,
    );

    let derived_question_digest =
        compute_derived_question_digest(ctx, input, Some(&new_ir_digest), Some(&footprint_digest));

    if input.preview {
        if matches!(discharge, MultiSegmentDischarge::Rejected { .. }) {
            return Err(refuse_question(
                ctx,
                input,
                ReaderCoverageStatus::Rejected,
                SAFE_MSG_QUESTION_COVERAGE_CONFLICT,
                Some(new_ir_digest),
                Some(footprint_digest),
            ));
        }
        return Ok(AdmittedQuestion {
            ir: new_ir,
            ir_digest: new_ir_digest,
            footprint_digest,
            derived_question_digest,
            covering_segment_ids: Vec::new(),
        });
    }

    match discharge {
        MultiSegmentDischarge::Discharged {
            covering_segment_ids,
        } => Ok(AdmittedQuestion {
            ir: new_ir,
            ir_digest: new_ir_digest,
            footprint_digest,
            derived_question_digest,
            covering_segment_ids,
        }),
        MultiSegmentDischarge::RequiresEvidence { .. } => Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_QUESTION_COVERAGE_MISSING,
            Some(new_ir_digest),
            Some(footprint_digest),
        )),
        MultiSegmentDischarge::Rejected { .. } => Err(refuse_question(
            ctx,
            input,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_COVERAGE_CONFLICT,
            Some(new_ir_digest),
            Some(footprint_digest),
        )),
    }
}

fn evaluate_question_action(
    ctx: &ReaderCarrierContext,
    input: &QuestionEvalInput<'_>,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    cancel.check()?;
    let exec_ctx = cancel.to_exec_context([ctx.relation.clone()]);
    let mut decode_tracker = ExactTracker::new(limits.exact_budget);
    let silver_rows = decode_silver_rows(
        &ctx.resolved.rows,
        &ctx.loaded.branch_schema,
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
    let resolved_canonical_rows = silver_rows_to_canonical(&silver_rows)?;

    let admitted = match admit_question_ir(ctx, input, &resolved_canonical_rows) {
        Ok(admitted) => admitted,
        Err(refusal) => return Ok(*refusal),
    };

    cancel.check()?;
    let admitted_plan = AdmittedPlan {
        query_ir_digest: admitted.ir_digest.clone(),
        cut_digest: ctx.resolved.cut_id.clone(),
        catalog_digest: ctx.loaded.base_catalog_digest.clone(),
        obligations: Vec::new(),
    };
    let provider =
        BranchCutProvider::for_baseline(&ctx.resolved.cut_id, &ctx.relation, silver_rows);
    let output_rows = execute_with_budget(
        &admitted_plan,
        &admitted.ir,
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

    let (cov_status, cov_summary, safe_reason, scenario_status) = if input.preview {
        (
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_QUESTION_PREVIEW_ONLY.to_owned(),
            Some(SAFE_MSG_QUESTION_PREVIEW_ONLY.to_owned()),
            "preview-released-rows-only".to_owned(),
        )
    } else {
        (
            ReaderCoverageStatus::Established,
            "New SQL question admitted · covered by embedded inputs".to_owned(),
            None,
            "ad-hoc-question".to_owned(),
        )
    };

    Ok(EvaluateReaderOperationResult {
        operation_kind: "askQuestion".to_owned(),
        operation_label: ASK_QUESTION_OPERATION_LABEL.to_owned(),
        is_counterfactual: false,
        hypothetical_label: None,
        request_footprint_digest: Some(admitted.footprint_digest),
        derived_question_digest: admitted.derived_question_digest,
        covering_segment_ids: admitted.covering_segment_ids,
        is_preview: input.preview,
        carrier_artifact_digest: ctx.artifact_digest.clone(),
        bundle_kind: ctx.bundle_kind,
        offline_complete: ctx.offline_complete,
        cut_id: ctx.resolved.cut_id.clone(),
        relation: ctx.relation.clone(),
        query_ir_digest: Some(admitted.ir_digest),
        numeric_profile_id: ctx.loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        transport_integrity: "Verified .ken v2 carrier (offline complete)".to_owned(),
        evidence_coverage_status: cov_status,
        evidence_coverage_summary: cov_summary,
        safe_reason,
        replay_match: ReplayMatchStatus::NotProvided,
        source_authentication: "offline-local-only".to_owned(),
        scenario_status,
        available_operations: ctx.available_operations.clone(),
        filterable_groups: ctx.filterable_groups.clone(),
        retractable_targets: ctx.retractable_targets.clone(),
        rows: encode_rows_to_wire(&output_rows)?,
        result_digest: Some(result_digest),
        lineage_refs,
        delta_summary: Vec::new(),
        rehearsal_receipt: None,
        scenario_digest: None,
        baseline_preserved: true,
    })
}

fn build_refusal_result(
    ctx: &ReaderCarrierContext,
    operation_kind: &str,
    operation_label: &str,
    status: ReaderCoverageStatus,
    safe_reason: &str,
    request_footprint_digest: Option<String>,
) -> EvaluateReaderOperationResult {
    let scenario_status = match status {
        ReaderCoverageStatus::RequiresEvidence => "unavailable-requires-evidence",
        ReaderCoverageStatus::Rejected => "unavailable-rejected",
        ReaderCoverageStatus::Established => "observed-baseline",
    };
    EvaluateReaderOperationResult {
        operation_kind: operation_kind.to_owned(),
        operation_label: operation_label.to_owned(),
        is_counterfactual: false,
        hypothetical_label: None,
        request_footprint_digest,
        derived_question_digest: None,
        covering_segment_ids: Vec::new(),
        is_preview: false,
        carrier_artifact_digest: ctx.artifact_digest.clone(),
        bundle_kind: ctx.bundle_kind,
        offline_complete: ctx.offline_complete,
        cut_id: ctx.resolved.cut_id.clone(),
        relation: ctx.relation.clone(),
        query_ir_digest: None,
        numeric_profile_id: ctx.loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        transport_integrity: "Verified .ken v2 carrier (offline complete)".to_owned(),
        evidence_coverage_status: status,
        evidence_coverage_summary: safe_reason.to_owned(),
        safe_reason: Some(safe_reason.to_owned()),
        replay_match: ReplayMatchStatus::NotProvided,
        source_authentication: "offline-local-only".to_owned(),
        scenario_status: scenario_status.to_owned(),
        available_operations: ctx.available_operations.clone(),
        filterable_groups: ctx.filterable_groups.clone(),
        retractable_targets: ctx.retractable_targets.clone(),
        rows: Vec::new(),
        result_digest: None,
        lineage_refs: Vec::new(),
        delta_summary: Vec::new(),
        rehearsal_receipt: None,
        scenario_digest: None,
        baseline_preserved: true,
    }
}

fn format_exact_value(val: &Value) -> String {
    match val {
        Value::Null => "NULL".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        Value::ExactInt(i) => i.to_canonical_string(),
        Value::ExactRational(r) => format!("{}/{}", r.num_string(), r.den_string()),
        Value::Binary64Finite(f) => {
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            normalized.to_string()
        }
    }
}

fn compute_exact_group_deltas(
    baseline_rows: &[Row],
    current_rows: &[Row],
    limits: &WasmLimits,
) -> Result<Vec<ReaderGroupDelta>, WasmAdapterError> {
    let mut tracker = ExactTracker::new(limits.exact_budget);
    let mut base_map: BTreeMap<String, &Value> = BTreeMap::new();
    for row in baseline_rows {
        if let (Some(Value::String(g)), Some(total)) =
            (row.fields.get("group"), row.fields.get("total"))
        {
            base_map.insert(g.clone(), total);
        }
    }
    let mut curr_map: BTreeMap<String, &Value> = BTreeMap::new();
    for row in current_rows {
        if let (Some(Value::String(g)), Some(total)) =
            (row.fields.get("group"), row.fields.get("total"))
        {
            curr_map.insert(g.clone(), total);
        }
    }

    let mut all_groups = BTreeSet::new();
    for g in base_map.keys() {
        all_groups.insert(g.clone());
    }
    for g in curr_map.keys() {
        all_groups.insert(g.clone());
    }

    let mut deltas = Vec::with_capacity(all_groups.len());
    for group in all_groups {
        let base_val = base_map.get(&group).copied();
        let curr_val = curr_map.get(&group).copied();
        match (base_val, curr_val) {
            (Some(b), Some(c)) => {
                let delta = match (b, c) {
                    (Value::ExactInt(bi), Value::ExactInt(ci)) => {
                        let diff = ci
                            .sub(bi, &mut tracker)
                            .map_err(|e| WasmAdapterError::from_exact(&e))?;
                        Some(diff.to_canonical_string())
                    }
                    (Value::ExactRational(br), Value::ExactRational(cr)) => {
                        let diff = cr
                            .sub(br, &mut tracker)
                            .map_err(|e| WasmAdapterError::from_exact(&e))?;
                        Some(format!("{}/{}", diff.num_string(), diff.den_string()))
                    }
                    _ => None,
                };
                let b_str = format_exact_value(b);
                let c_str = format_exact_value(c);
                let status = if b_str == c_str {
                    "unchanged"
                } else {
                    "changed"
                };
                deltas.push(ReaderGroupDelta {
                    group,
                    baseline: Some(b_str),
                    current: Some(c_str),
                    delta,
                    status: status.to_owned(),
                });
            }
            (Some(b), None) => {
                deltas.push(ReaderGroupDelta {
                    group,
                    baseline: Some(format_exact_value(b)),
                    current: None,
                    delta: None,
                    status: "absent".to_owned(),
                });
            }
            (None, Some(c)) => {
                deltas.push(ReaderGroupDelta {
                    group,
                    baseline: None,
                    current: Some(format_exact_value(c)),
                    delta: None,
                    status: "added".to_owned(),
                });
            }
            (None, None) => {}
        }
    }
    Ok(deltas)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ken_numeric::{ExactBigInt, ExactBigRational, ExactBudget};

    fn make_row(group: &str, total: Value) -> Row {
        let mut fields = BTreeMap::new();
        fields.insert("group".to_owned(), Value::String(group.to_owned()));
        fields.insert("total".to_owned(), total);
        Row {
            fields,
            evidence_refs: Vec::new(),
        }
    }

    #[test]
    fn compute_exact_group_deltas_propagates_int_budget_overflow() {
        let tracker = ExactTracker::new(ExactBudget::default());
        let base = vec![make_row(
            "g1",
            Value::ExactInt(ExactBigInt::from_i128(-8, &tracker).expect("-8")),
        )];
        let curr = vec![make_row(
            "g1",
            Value::ExactInt(ExactBigInt::from_i128(8, &tracker).expect("8")),
        )];
        let mut limits = WasmLimits::default();
        limits.exact_budget.max_int_bits = 4;

        let err = compute_exact_group_deltas(&base, &curr, &limits)
            .expect_err("5-bit delta 16 must fail under 4-bit int budget");
        assert_eq!(err.code, WasmErrorCode::BudgetExhausted);
    }

    #[test]
    fn compute_exact_group_deltas_computes_exact_rational_delta_and_enforces_budget() {
        let tracker = ExactTracker::new(ExactBudget::default());
        let fifteen = ExactBigInt::from_i128(15, &tracker).expect("15");
        let ten = ExactBigInt::from_i128(10, &tracker).expect("10");
        let two = ExactBigInt::from_i128(2, &tracker).expect("2");
        let one = ExactBigInt::from_i128(1, &tracker).expect("1");

        let r_base = ExactBigRational::from_ints(&fifteen, &two, &tracker).expect("15/2");
        let r_curr = ExactBigRational::from_ints(&ten, &one, &tracker).expect("10/1");
        let base = vec![make_row("g1", Value::ExactRational(r_base))];
        let curr = vec![make_row("g1", Value::ExactRational(r_curr))];

        let deltas = compute_exact_group_deltas(&base, &curr, &WasmLimits::default())
            .expect("rational delta succeeds under default budget");
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].baseline.as_deref(), Some("15/2"));
        assert_eq!(deltas[0].current.as_deref(), Some("10/1"));
        assert_eq!(deltas[0].delta.as_deref(), Some("5/2"));
        assert_eq!(deltas[0].status, "changed");

        let mut tight = WasmLimits::default();
        tight.exact_budget.max_ops = 0;
        let err = compute_exact_group_deltas(&base, &curr, &tight)
            .expect_err("0-op budget must reject rational delta subtraction");
        assert_eq!(err.code, WasmErrorCode::BudgetExhausted);

        let neg_eight = ExactBigInt::from_i128(-8, &tracker).expect("-8");
        let pos_eight = ExactBigInt::from_i128(8, &tracker).expect("8");
        let r_neg = ExactBigRational::from_ints(&neg_eight, &one, &tracker).expect("-8/1");
        let r_pos = ExactBigRational::from_ints(&pos_eight, &one, &tracker).expect("8/1");
        let mut bit_tight = WasmLimits::default();
        bit_tight.exact_budget.max_rational_bits = 4;
        let bit_err = compute_exact_group_deltas(
            &[make_row("g1", Value::ExactRational(r_neg))],
            &[make_row("g1", Value::ExactRational(r_pos))],
            &bit_tight,
        )
        .expect_err("5-bit rational delta 16/1 must fail under 4-bit rational budget");
        assert_eq!(bit_err.code, WasmErrorCode::BudgetExhausted);
    }

    use ken_bundle::{BundleEntryV2, BundleManifestV2, EntryAvailabilityV2, RoleMapV2};
    use ken_catalog::evidence_catalog_digest_hex;
    use ken_compiler::evidence::{PopulationDomain, TypedFieldRef};
    use ken_compiler::{TemporalRole, parse_sql_to_ir, query_ir_digest_hex};
    use ken_exec::{
        BranchCutProvider, BranchRelationSchema, ExecContext, canonical_result_digest_hex,
        decode_silver_rows, emit_derivation_receipt, execute_with_budget,
    };
    use ken_history::{
        CaptureInput, CutFileSource, capture_manifest, pin_authoritative_inventory_from_manifest,
        reconstruct_segment_coverage, resolve_verified_cut, serialize_authoritative_inventory_jcs,
        serialize_manifest_jcs,
    };
    use ken_numeric::{EXACT_PROFILE_ID, NumericProfile, profile_digest_hex};
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};

    use crate::carrier_replay::{
        BaselineCarrierInputs, CARRIER_CLAIMS_PATH, CARRIER_CUT_INVENTORY_PATH,
        CarrierExecutionProfileDoc, CarrierNumericProfileDoc, CarrierResolutionProfileDoc,
        build_baseline_investigation_carrier_v2_base64,
        build_baseline_investigation_carrier_v2_with_pinned_inputs_base64,
    };
    use crate::protocol::WasmWitnessProof;

    fn minimal_bundle_with_coverage_entries(entries: Vec<(String, Vec<u8>)>) -> PortableBundleV2 {
        let mut manifest_entries = Vec::new();
        let mut files = Vec::new();
        for (path, bytes) in entries {
            manifest_entries.push(BundleEntryV2 {
                path: path.clone(),
                role: BundleRoleV2::CoverageManifest,
                sha256: "a".repeat(64),
                size_bytes: u64::try_from(bytes.len()).unwrap_or(0),
                availability: EntryAvailabilityV2::Embedded,
            });
            files.push((path, bytes));
        }
        PortableBundleV2 {
            manifest: BundleManifestV2 {
                version: "ken.investigation-bundle/v2".to_owned(),
                kind: BundleKindV2::Baseline,
                artifact_digest: "b".repeat(64),
                parent: None,
                offline_complete: true,
                role_map: RoleMapV2 {
                    query: "query/query.ir.json".to_owned(),
                    base_catalog: "catalog/base.catalog.json".to_owned(),
                    evidence_catalog: "catalog/evidence.catalog.json".to_owned(),
                    numeric_profile: "profiles/numeric.json".to_owned(),
                    execution_profile: "profiles/execution.json".to_owned(),
                    coverage_manifest: "evidence/coverage.manifest.json".to_owned(),
                    pinned_inputs: vec!["inputs/cut.manifest.json".to_owned()],
                    expected_result: "expected/result.json".to_owned(),
                    expected_lineage: "expected/lineage.json".to_owned(),
                    resolution_profile: None,
                    coverage_decision: None,
                    trust_snapshot: None,
                    expected_explanation: None,
                    assertion_overlay: None,
                    baseline_receipt: None,
                    branch_receipt: None,
                    parent_manifest: None,
                    baseline_inputs: Vec::new(),
                },
                entries: manifest_entries,
            },
            files,
        }
    }

    #[test]
    fn parse_coverage_manifest_view_distinguishes_absent_present_and_corrupt() {
        let absent_bundle = minimal_bundle_with_coverage_entries(Vec::new());
        let absent_files: BTreeMap<&str, &[u8]> = BTreeMap::new();
        assert!(matches!(
            parse_coverage_manifest_view(&absent_bundle, &absent_files),
            ParsedCoverageManifest::Absent
        ));

        let valid_bundle = minimal_bundle_with_coverage_entries(vec![(
            "evidence/coverage.manifest.json".to_owned(),
            br#"{"format":"ken.coverage-manifest/v1","segments":[]}"#.to_vec(),
        )]);
        let valid_files: BTreeMap<&str, &[u8]> = valid_bundle
            .files
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        assert!(matches!(
            parse_coverage_manifest_view(&valid_bundle, &valid_files),
            ParsedCoverageManifest::Present(_)
        ));

        for corrupt_bytes in [
            b"{invalid json".to_vec(),
            br#"{"segments":"not-an-array"}"#.to_vec(),
            br#"{"cutDigest":"a","cutDigest":"b"}"#.to_vec(),
        ] {
            let corrupt_bundle = minimal_bundle_with_coverage_entries(vec![(
                "evidence/coverage.manifest.json".to_owned(),
                corrupt_bytes,
            )]);
            let corrupt_files: BTreeMap<&str, &[u8]> = corrupt_bundle
                .files
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice()))
                .collect();
            assert!(matches!(
                parse_coverage_manifest_view(&corrupt_bundle, &corrupt_files),
                ParsedCoverageManifest::Corrupt
            ));
        }

        let dup_bundle = minimal_bundle_with_coverage_entries(vec![
            (
                "evidence/coverage.manifest.1.json".to_owned(),
                br#"{"segments":[]}"#.to_vec(),
            ),
            (
                "evidence/coverage.manifest.2.json".to_owned(),
                br#"{"segments":[]}"#.to_vec(),
            ),
        ]);
        let dup_files: BTreeMap<&str, &[u8]> = dup_bundle
            .files
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        assert!(matches!(
            parse_coverage_manifest_view(&dup_bundle, &dup_files),
            ParsedCoverageManifest::Corrupt
        ));
    }

    fn minimal_test_catalog_bytes() -> (Vec<u8>, Vec<u8>, String) {
        let base_catalog_val = json!({
            "format": "wesley-data-catalog/v2",
            "semanticProfile": "ken.semantic/v1",
            "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
            "lawIds": ["D01", "D02"],
            "relations": [
                {
                    "name": "metrics",
                    "layer": "silver",
                    "grain": ["day"],
                    "fields": [
                        {
                            "id": "day",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "Day",
                                "unit": "day",
                                "currency": null,
                                "temporalRole": "EVENT_TIME",
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "views",
                            "physicalType": "ExactInt",
                            "semanticType": {
                                "quantityKind": "Count",
                                "unit": "count",
                                "currency": null,
                                "temporalRole": null,
                                "law": "SUM",
                                "additiveAcross": ["day"],
                                "zeroDenominator": null
                            }
                        }
                    ]
                }
            ]
        });
        let base_catalog_json = serde_json::to_vec(&base_catalog_val).expect("base catalog json");
        let base_digest = domain_digest_hex("wesley-data-catalog/v2", &base_catalog_val)
            .expect("base catalog digest");
        let evidence_catalog_json = serde_json::to_vec(&json!({
            "format": "ken.evidence-catalog/v1",
            "baseCatalogDigest": base_digest,
            "relations": {
                "metrics": {
                    "privacyUnit": null,
                    "fields": {
                        "day": { "nullable": false, "domain": null, "roles": ["public"] },
                        "views": { "nullable": false, "domain": null, "roles": ["public"] }
                    }
                }
            },
            "relationships": {}
        }))
        .expect("evidence catalog json");
        (base_catalog_json, evidence_catalog_json, base_digest)
    }

    fn execute_minimal_baseline(
        resolved: &ResolvedCut,
        ir: &QueryIr,
        base_digest: &str,
    ) -> (String, String, Vec<String>) {
        let ir_digest = query_ir_digest_hex(ir).expect("ir digest");
        let schema = BranchRelationSchema {
            relation: "metrics".to_owned(),
            fact_id_field: None,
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
        };
        let exec_ctx = ExecContext::with_scopes(["metrics".to_owned()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows = decode_silver_rows(&resolved.rows, &schema, &mut tracker, &exec_ctx)
            .expect("decode silver rows");
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: resolved.cut_id.clone(),
            catalog_digest: base_digest.to_owned(),
            obligations: Vec::new(),
        };
        let provider = BranchCutProvider::for_baseline(&resolved.cut_id, "metrics", silver_rows);
        let rows = execute_with_budget(&plan, ir, &provider, &exec_ctx, ExactBudget::default())
            .expect("execute baseline");
        let result_digest = canonical_result_digest_hex(&rows).expect("result digest");
        let receipt = emit_derivation_receipt(
            &plan,
            ir,
            &exec_ctx,
            &rows,
            ExecutionMetadata {
                invocation_id: "unit".to_owned(),
                physical_plan_id: "mem".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("emit derivation receipt");
        let lineage_refs: Vec<String> = rows
            .iter()
            .flat_map(|r| r.evidence_refs.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        (result_digest, receipt.derivation_digest, lineage_refs)
    }

    fn build_minimal_carrier_with_coverage_manifest(coverage_manifest_json: Vec<u8>) -> String {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        fs.create_dir_all("/cut", Access::Default)
            .expect("mkdir /cut");
        let line = r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","observed_at":1000,"effective_at":1000,"payload":{"day":"2026-01-01","views":10}}"#;
        let content = format!("{line}\n");
        fs.create_new("/cut/events.jsonl", content.as_bytes(), Access::Default)
            .expect("write events.jsonl");
        let cut_manifest = capture_manifest(
            &fs,
            "ns/test",
            &[CaptureInput {
                logical_name: "events.jsonl".to_owned(),
                path: "/cut/events.jsonl".to_owned(),
                source: CutFileSource::History,
            }],
        )
        .expect("capture manifest");
        let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve cut");
        let (base_catalog_json, evidence_catalog_json, base_digest) = minimal_test_catalog_bytes();
        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        let ir = parse_sql_to_ir(sql).expect("parse baseline sql");
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("numeric digest");
        let (result_digest, derivation_digest, lineage_refs) =
            execute_minimal_baseline(&resolved, &ir, &base_digest);

        let inputs = BaselineCarrierInputs {
            query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
            base_catalog_json,
            evidence_catalog_json,
            numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                profile: EXACT_PROFILE_ID.to_owned(),
                digest: Some(num_digest),
            })
            .expect("numeric profile json"),
            execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("execution profile json"),
            resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                resolver_version: "ken.resolver/v1".to_owned(),
            })
            .expect("resolution profile json"),
            coverage_manifest_json,
            cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                .expect("cut manifest jcs")
                .into_bytes(),
            cut_files: BTreeMap::from([("events.jsonl".to_owned(), content.into_bytes())]),
            expected_result_json: serde_json::to_vec(&json!({
                "resultDigest": result_digest,
                "derivationDigest": derivation_digest,
            }))
            .expect("expected result json"),
            expected_lineage_json: serde_json::to_vec(&json!({
                "lineageRefs": lineage_refs,
            }))
            .expect("expected lineage json"),
        };
        let (_, _, carrier_b64) =
            build_baseline_investigation_carrier_v2_base64(inputs, &WasmLimits::default())
                .expect("build carrier");
        carrier_b64
    }

    #[test]
    fn corrupt_coverage_manifest_fails_closed_for_preview_and_normal_questions() {
        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        for corrupt_bytes in [
            b"{not valid json".to_vec(),
            br#"{"segments":"not-an-array"}"#.to_vec(),
        ] {
            let carrier_b64 = build_minimal_carrier_with_coverage_manifest(corrupt_bytes);
            for preview in [false, true] {
                let out = evaluate_reader_operation_from_carrier(
                    &EvaluateReaderOperationRequest {
                        carrier_base64: carrier_b64.clone(),
                        request: ReaderActionRequest::AskPortableQuestion {
                            sql: sql.to_owned(),
                            parameters: BTreeMap::new(),
                            preview,
                            fact_selector: Vec::new(),
                        },
                    },
                    &WasmLimits::default(),
                    &AtomicBool::new(false),
                )
                .expect("reader operation must return structured refusal");
                assert_eq!(out.evidence_coverage_status, ReaderCoverageStatus::Rejected);
                assert_eq!(
                    out.safe_reason.as_deref(),
                    Some(SAFE_MSG_QUESTION_COVERAGE_CONFLICT)
                );
                assert_eq!(out.rows.len(), 0);
                assert!(out.result_digest.is_none());
                assert_eq!(out.lineage_refs.len(), 0);
            }
        }
    }

    #[test]
    fn preview_fact_selector_refusal_on_winners_only_carrier_sets_is_preview_false() {
        let carrier_b64 =
            build_minimal_carrier_with_coverage_manifest(br#"{"segments":[]}"#.to_vec());
        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        let preview_out = evaluate_reader_operation_from_carrier(
            &EvaluateReaderOperationRequest {
                carrier_base64: carrier_b64.clone(),
                request: ReaderActionRequest::AskPortableQuestion {
                    sql: sql.to_owned(),
                    parameters: BTreeMap::new(),
                    preview: true,
                    fact_selector: vec!["f1".to_owned()],
                },
            },
            &WasmLimits::default(),
            &AtomicBool::new(false),
        )
        .expect("refusal must return structured response");

        let non_preview_out = evaluate_reader_operation_from_carrier(
            &EvaluateReaderOperationRequest {
                carrier_base64: carrier_b64,
                request: ReaderActionRequest::AskPortableQuestion {
                    sql: sql.to_owned(),
                    parameters: BTreeMap::new(),
                    preview: false,
                    fact_selector: vec!["f1".to_owned()],
                },
            },
            &WasmLimits::default(),
            &AtomicBool::new(false),
        )
        .expect("refusal must return structured response");

        assert_eq!(
            preview_out.evidence_coverage_status,
            ReaderCoverageStatus::RequiresEvidence
        );
        assert!(
            !preview_out.is_preview,
            "refused preview fact_selector request must report is_preview == false"
        );
        assert_eq!(preview_out.rows.len(), 0);
        assert!(preview_out.result_digest.is_none());
        assert_ne!(
            preview_out.derived_question_digest, non_preview_out.derived_question_digest,
            "derived_question_digest must remain distinct for preview: true vs false"
        );
    }

    #[test]
    fn preview_unembedded_layer_refusal_sets_is_preview_false() {
        let carrier_b64 =
            build_minimal_carrier_with_coverage_manifest(br#"{"segments":[]}"#.to_vec());
        for sql in [
            "SELECT day, SUM(views) AS views FROM bronze.metrics GROUP BY day ORDER BY day ASC",
            "SELECT day, SUM(views) AS views FROM gold.metrics GROUP BY day ORDER BY day ASC",
        ] {
            let preview_out = evaluate_reader_operation_from_carrier(
                &EvaluateReaderOperationRequest {
                    carrier_base64: carrier_b64.clone(),
                    request: ReaderActionRequest::AskPortableQuestion {
                        sql: sql.to_owned(),
                        parameters: BTreeMap::new(),
                        preview: true,
                        fact_selector: Vec::new(),
                    },
                },
                &WasmLimits::default(),
                &AtomicBool::new(false),
            )
            .expect("layer refusal must return structured response");

            let non_preview_out = evaluate_reader_operation_from_carrier(
                &EvaluateReaderOperationRequest {
                    carrier_base64: carrier_b64.clone(),
                    request: ReaderActionRequest::AskPortableQuestion {
                        sql: sql.to_owned(),
                        parameters: BTreeMap::new(),
                        preview: false,
                        fact_selector: Vec::new(),
                    },
                },
                &WasmLimits::default(),
                &AtomicBool::new(false),
            )
            .expect("layer refusal must return structured response");

            assert_eq!(
                preview_out.evidence_coverage_status,
                ReaderCoverageStatus::RequiresEvidence,
                "unembedded layer SQL `{sql}` must return RequiresEvidence"
            );
            assert!(
                !preview_out.is_preview,
                "refused preview query on `{sql}` must report is_preview == false"
            );
            assert_eq!(preview_out.rows.len(), 0);
            assert!(preview_out.result_digest.is_none());
            assert_ne!(
                preview_out.derived_question_digest, non_preview_out.derived_question_digest,
                "derived_question_digest must remain distinct for `{sql}`"
            );
        }
    }

    #[test]
    fn mismatched_subject_evidence_catalog_digest_fails_closed_even_with_preview() {
        let (_, evidence_catalog_json, _) = minimal_test_catalog_bytes();
        let evidence_catalog: ken_catalog::EvidenceCatalogV1 =
            serde_json::from_slice(&evidence_catalog_json).expect("parse evidence catalog");
        let real_ev_digest =
            evidence_catalog_digest_hex(&evidence_catalog).expect("evidence catalog digest");
        let wrong_ev_digest = "0".repeat(64);
        assert_ne!(real_ev_digest, wrong_ev_digest);

        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        let mismatched_manifest = serde_json::to_vec(&json!({
            "subject": {
                "evidenceCatalogDigest": wrong_ev_digest,
            },
            "segments": [],
        }))
        .expect("mismatched manifest json");
        let mismatched_carrier = build_minimal_carrier_with_coverage_manifest(mismatched_manifest);

        for preview in [false, true] {
            let out = evaluate_reader_operation_from_carrier(
                &EvaluateReaderOperationRequest {
                    carrier_base64: mismatched_carrier.clone(),
                    request: ReaderActionRequest::AskPortableQuestion {
                        sql: sql.to_owned(),
                        parameters: BTreeMap::new(),
                        preview,
                        fact_selector: Vec::new(),
                    },
                },
                &WasmLimits::default(),
                &AtomicBool::new(false),
            )
            .expect("mismatched evidenceCatalogDigest must return structured refusal");
            assert_eq!(out.evidence_coverage_status, ReaderCoverageStatus::Rejected);
            assert_eq!(
                out.safe_reason.as_deref(),
                Some(SAFE_MSG_QUESTION_COVERAGE_CONFLICT)
            );
            assert!(!out.is_preview);
            assert_eq!(out.rows.len(), 0);
            assert!(out.result_digest.is_none());
        }

        let matching_manifest = serde_json::to_vec(&json!({
            "subject": {
                "evidenceCatalogDigest": real_ev_digest,
            },
            "segments": [],
        }))
        .expect("matching manifest json");
        let matching_carrier = build_minimal_carrier_with_coverage_manifest(matching_manifest);
        let matching_preview = evaluate_reader_operation_from_carrier(
            &EvaluateReaderOperationRequest {
                carrier_base64: matching_carrier,
                request: ReaderActionRequest::AskPortableQuestion {
                    sql: sql.to_owned(),
                    parameters: BTreeMap::new(),
                    preview: true,
                    fact_selector: Vec::new(),
                },
            },
            &WasmLimits::default(),
            &AtomicBool::new(false),
        )
        .expect("matching evidenceCatalogDigest preview succeeds");
        assert!(matching_preview.is_preview);
        assert_eq!(matching_preview.rows.len(), 1);
    }

    fn reconstruct_minimal_silver_witness(
        fs: &MemoryFilesystem,
        inventory: &AuthoritativeInventory,
        cut_manifest: &ken_history::CutManifest,
        base_digest: String,
        evidence_digest: String,
        num_digest: String,
        trust_snapshot_digest: Option<String>,
    ) -> ken_history::ReconstructedCoverage {
        reconstruct_segment_coverage(
            fs,
            "/cut",
            inventory,
            cut_manifest,
            &ReconstructionRequest {
                segment_spec: SegmentSpec {
                    segment_id: "seg-metrics-silver".to_owned(),
                    witness_id: "wit-metrics-silver".to_owned(),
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
                    resolver_version: "ken.resolver/v1".to_owned(),
                    catalog_digest: base_digest,
                    evidence_catalog_digest: Some(evidence_digest),
                    numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: num_digest,
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    authorization_scope: OFFLINE_SCOPE_LABEL.to_owned(),
                },
                authority: ReconstructionAuthority {
                    issuer_id: PARLEY_ADAPTER_ISSUER_ID.to_owned(),
                    verifier_profile_id: DEFAULT_VERIFIER_PROFILE_ID.to_owned(),
                    trust_snapshot_digest,
                    valid_from: None,
                    valid_until: None,
                    check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                },
            },
        )
        .expect("reconstruct silver witness")
    }

    fn build_verified_silver_carrier_with_claims_pinned(
        claims_pinned: BTreeMap<String, Vec<u8>>,
    ) -> (String, CoverageWitness) {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        fs.create_dir_all("/cut", Access::Default)
            .expect("mkdir /cut");
        let line = r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","observed_at":1000,"effective_at":1000,"payload":{"day":"2026-01-01","views":10}}"#;
        let content = format!("{line}\n");
        fs.create_new("/cut/events.jsonl", content.as_bytes(), Access::Default)
            .expect("write events.jsonl");
        let cut_manifest = capture_manifest(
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
            pin_authoritative_inventory_from_manifest("ken.test-authority/v1", &cut_manifest)
                .expect("pin inventory");
        let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve cut");
        let (base_catalog_json, evidence_catalog_json, base_digest) = minimal_test_catalog_bytes();
        let evidence_catalog: ken_catalog::EvidenceCatalogV1 =
            serde_json::from_slice(&evidence_catalog_json).expect("parse evidence catalog");
        let evidence_digest =
            evidence_catalog_digest_hex(&evidence_catalog).expect("evidence digest");
        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        let ir = parse_sql_to_ir(sql).expect("parse baseline sql");
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("numeric digest");
        let (result_digest, derivation_digest, lineage_refs) =
            execute_minimal_baseline(&resolved, &ir, &base_digest);

        let recon = reconstruct_minimal_silver_witness(
            &fs,
            &inventory,
            &cut_manifest,
            base_digest,
            evidence_digest,
            num_digest.clone(),
            None,
        );

        let coverage_manifest_json = serde_json::to_vec(&json!({
            "subject": recon.witness.subject,
            "segments": [recon.segment],
            "coverageClaims": [{
                "claimId": "claim-metrics-silver",
                "segmentId": "seg-metrics-silver",
                "witnessDigest": recon.witness_digest,
                "establishmentKind": "reconstructed",
            }],
        }))
        .expect("coverage manifest json");

        let mut extra_pinned = claims_pinned;
        extra_pinned.insert(
            CARRIER_CUT_INVENTORY_PATH.to_owned(),
            serialize_authoritative_inventory_jcs(&inventory)
                .expect("inventory jcs")
                .into_bytes(),
        );

        let inputs = BaselineCarrierInputs {
            query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
            base_catalog_json,
            evidence_catalog_json,
            numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                profile: EXACT_PROFILE_ID.to_owned(),
                digest: Some(num_digest),
            })
            .expect("numeric profile json"),
            execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("execution profile json"),
            resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                resolver_version: "ken.resolver/v1".to_owned(),
            })
            .expect("resolution profile json"),
            coverage_manifest_json,
            cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                .expect("cut manifest jcs")
                .into_bytes(),
            cut_files: BTreeMap::from([("events.jsonl".to_owned(), content.into_bytes())]),
            expected_result_json: serde_json::to_vec(&json!({
                "resultDigest": result_digest,
                "derivationDigest": derivation_digest,
            }))
            .expect("expected result json"),
            expected_lineage_json: serde_json::to_vec(&json!({
                "lineageRefs": lineage_refs,
            }))
            .expect("expected lineage json"),
        };
        let (_, _, carrier_b64) =
            build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
                inputs,
                extra_pinned,
                &WasmLimits::default(),
            )
            .expect("build verified silver carrier");
        (carrier_b64, recon.witness)
    }

    #[test]
    fn reader_ops_verifies_valid_coverage_claim_proofs_compat_carrier() {
        let (_, witness) = build_verified_silver_carrier_with_claims_pinned(BTreeMap::new());
        let compat_bytes = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [{
                "claimId": "claim-metrics-silver",
                "witness": witness,
                "proof": WasmWitnessProof::None,
            }]
        }))
        .expect("compat claims json");
        let (carrier_b64, _) =
            build_verified_silver_carrier_with_claims_pinned(BTreeMap::from([(
                "inputs/coverage-claims.json".to_owned(),
                compat_bytes,
            )]));

        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        let out = evaluate_reader_operation_from_carrier(
            &EvaluateReaderOperationRequest {
                carrier_base64: carrier_b64,
                request: ReaderActionRequest::AskPortableQuestion {
                    sql: sql.to_owned(),
                    parameters: BTreeMap::new(),
                    preview: false,
                    fact_selector: Vec::new(),
                },
            },
            &WasmLimits::default(),
            &AtomicBool::new(false),
        )
        .expect("reader operation over ken.coverage-claim-proofs/v1 carrier");
        assert_eq!(
            out.evidence_coverage_status,
            ReaderCoverageStatus::Established,
            "valid ken.coverage-claim-proofs/v1 carrier must establish coverage in reader_ops"
        );
        assert!(!out.is_preview);
        assert_eq!(out.rows.len(), 1);
        assert!(out.result_digest.is_some());
    }

    #[test]
    fn reader_ops_rejects_duplicate_or_malformed_claim_proofs_even_with_preview() {
        let (_, witness) = build_verified_silver_carrier_with_claims_pinned(BTreeMap::new());
        let valid_compat = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [{
                "claimId": "claim-metrics-silver",
                "witness": witness,
                "proof": WasmWitnessProof::None,
            }]
        }))
        .expect("valid compat claims json");
        let dup_claim_id_compat = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [
                {
                    "claimId": "claim-metrics-silver",
                    "witness": witness,
                    "proof": WasmWitnessProof::None,
                },
                {
                    "claimId": "claim-metrics-silver",
                    "witness": witness,
                    "proof": WasmWitnessProof::None,
                }
            ]
        }))
        .expect("dup claimId compat json");

        let cases = [
            (
                "duplicate-compat-entries",
                BTreeMap::from([
                    ("inputs/claims-1.json".to_owned(), valid_compat.clone()),
                    ("inputs/claims-2.json".to_owned(), valid_compat),
                ]),
            ),
            (
                "duplicate-claim-id",
                BTreeMap::from([(
                    "inputs/coverage-claims.json".to_owned(),
                    dup_claim_id_compat,
                )]),
            ),
            (
                "malformed-legacy-claims",
                BTreeMap::from([(CARRIER_CLAIMS_PATH.to_owned(), b"{not valid json".to_vec())]),
            ),
        ];

        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        for (label, extra_pinned) in cases {
            let (carrier_b64, _) = build_verified_silver_carrier_with_claims_pinned(extra_pinned);
            for preview in [false, true] {
                let out = evaluate_reader_operation_from_carrier(
                    &EvaluateReaderOperationRequest {
                        carrier_base64: carrier_b64.clone(),
                        request: ReaderActionRequest::AskPortableQuestion {
                            sql: sql.to_owned(),
                            parameters: BTreeMap::new(),
                            preview,
                            fact_selector: Vec::new(),
                        },
                    },
                    &WasmLimits::default(),
                    &AtomicBool::new(false),
                )
                .expect("invalid claims carrier must return structured refusal");
                assert_eq!(
                    out.evidence_coverage_status,
                    ReaderCoverageStatus::Rejected,
                    "{label} (preview={preview}) must fail closed as Rejected"
                );
                assert_eq!(
                    out.safe_reason.as_deref(),
                    Some(SAFE_MSG_QUESTION_COVERAGE_CONFLICT),
                    "{label} (preview={preview}) must report coverage conflict"
                );
                assert!(!out.is_preview);
                assert_eq!(out.rows.len(), 0);
                assert!(out.result_digest.is_none());
            }
        }
    }

    fn build_minimal_carrier_with_extra_pinned(
        coverage_manifest_json: Vec<u8>,
        extra_pinned: BTreeMap<String, Vec<u8>>,
    ) -> String {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        fs.create_dir_all("/cut", Access::Default)
            .expect("mkdir /cut");
        let line = r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","observed_at":1000,"effective_at":1000,"payload":{"day":"2026-01-01","views":10}}"#;
        let content = format!("{line}\n");
        fs.create_new("/cut/events.jsonl", content.as_bytes(), Access::Default)
            .expect("write events.jsonl");
        let cut_manifest = capture_manifest(
            &fs,
            "ns/test",
            &[CaptureInput {
                logical_name: "events.jsonl".to_owned(),
                path: "/cut/events.jsonl".to_owned(),
                source: CutFileSource::History,
            }],
        )
        .expect("capture manifest");
        let resolved = resolve_verified_cut(&fs, "/cut", &cut_manifest).expect("resolve cut");
        let (base_catalog_json, evidence_catalog_json, base_digest) = minimal_test_catalog_bytes();
        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        let ir = parse_sql_to_ir(sql).expect("parse baseline sql");
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("numeric digest");
        let (result_digest, derivation_digest, lineage_refs) =
            execute_minimal_baseline(&resolved, &ir, &base_digest);

        let inputs = BaselineCarrierInputs {
            query_ir_json: serde_json::to_vec(&ir).expect("ir json"),
            base_catalog_json,
            evidence_catalog_json,
            numeric_profile_json: serde_json::to_vec(&CarrierNumericProfileDoc {
                profile: EXACT_PROFILE_ID.to_owned(),
                digest: Some(num_digest),
            })
            .expect("numeric profile json"),
            execution_profile_json: serde_json::to_vec(&CarrierExecutionProfileDoc {
                profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            })
            .expect("execution profile json"),
            resolution_profile_json: serde_json::to_vec(&CarrierResolutionProfileDoc {
                resolver_version: "ken.resolver/v1".to_owned(),
            })
            .expect("resolution profile json"),
            coverage_manifest_json,
            cut_manifest_json: serialize_manifest_jcs(&cut_manifest)
                .expect("cut manifest jcs")
                .into_bytes(),
            cut_files: BTreeMap::from([("events.jsonl".to_owned(), content.into_bytes())]),
            expected_result_json: serde_json::to_vec(&json!({
                "resultDigest": result_digest,
                "derivationDigest": derivation_digest,
            }))
            .expect("expected result json"),
            expected_lineage_json: serde_json::to_vec(&json!({
                "lineageRefs": lineage_refs,
            }))
            .expect("expected lineage json"),
        };
        let (_, _, carrier_b64) =
            build_baseline_investigation_carrier_v2_with_pinned_inputs_base64(
                inputs,
                extra_pinned,
                &WasmLimits::default(),
            )
            .expect("build carrier with extra pinned");
        carrier_b64
    }

    fn build_native_compat_local_reconstruction_carrier() -> String {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(0));
        fs.create_dir_all("/cut", Access::Default)
            .expect("mkdir /cut");
        let line = r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","observed_at":1000,"effective_at":1000,"payload":{"day":"2026-01-01","views":10}}"#;
        let content = format!("{line}\n");
        fs.create_new("/cut/events.jsonl", content.as_bytes(), Access::Default)
            .expect("write events.jsonl");
        let cut_manifest = capture_manifest(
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
            pin_authoritative_inventory_from_manifest("ken.test-authority/v1", &cut_manifest)
                .expect("pin inventory");
        let (_, evidence_catalog_json, base_digest) = minimal_test_catalog_bytes();
        let evidence_catalog: ken_catalog::EvidenceCatalogV1 =
            serde_json::from_slice(&evidence_catalog_json).expect("parse evidence catalog");
        let evidence_digest =
            evidence_catalog_digest_hex(&evidence_catalog).expect("evidence digest");
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("numeric digest");
        let trust_snapshot_digest = "c".repeat(64);
        let recon = reconstruct_minimal_silver_witness(
            &fs,
            &inventory,
            &cut_manifest,
            base_digest,
            evidence_digest,
            num_digest,
            Some(trust_snapshot_digest.clone()),
        );
        let prefix_digests: Vec<String> = cut_manifest
            .entries
            .iter()
            .map(|e| e.sha256.clone())
            .collect();
        let recon_proof = OfflineTrustVerifier::build_reconstruction_proof(
            &recon.witness,
            &trust_snapshot_digest,
            OFFLINE_SCOPE_LABEL,
            &inventory.digest,
            &prefix_digests,
            &[recon.segment_content_digest],
        )
        .expect("build local reconstruction proof");

        let coverage_manifest_json = serde_json::to_vec(&json!({
            "subject": recon.witness.subject,
            "segments": [recon.segment],
            "coverageClaims": [{
                "claimId": "claim-metrics-silver",
                "segmentId": "seg-metrics-silver",
                "witnessDigest": recon.witness_digest,
                "establishmentKind": "reconstructed",
            }],
        }))
        .expect("coverage manifest json");
        let native_compat_claims = serde_json::to_vec(&json!({
            "format": "ken.coverage-claim-proofs/v1",
            "claims": [{
                "claimId": "claim-metrics-silver",
                "witness": recon.witness,
                "proof": {
                    "kind": "localReconstruction",
                    "reconstruction": recon_proof,
                },
            }],
        }))
        .expect("native compat claims json");
        let extra_pinned = BTreeMap::from([
            (
                CARRIER_CUT_INVENTORY_PATH.to_owned(),
                serialize_authoritative_inventory_jcs(&inventory)
                    .expect("inventory jcs")
                    .into_bytes(),
            ),
            (
                "inputs/coverage-claims.json".to_owned(),
                native_compat_claims,
            ),
        ]);
        build_minimal_carrier_with_extra_pinned(coverage_manifest_json, extra_pinned)
    }

    #[test]
    fn reader_ops_verifies_native_compat_local_reconstruction_proof_carrier() {
        let carrier_b64 = build_native_compat_local_reconstruction_carrier();
        let sql = "SELECT day, SUM(views) AS views FROM metrics GROUP BY day ORDER BY day ASC";
        let out = evaluate_reader_operation_from_carrier(
            &EvaluateReaderOperationRequest {
                carrier_base64: carrier_b64,
                request: ReaderActionRequest::AskPortableQuestion {
                    sql: sql.to_owned(),
                    parameters: BTreeMap::new(),
                    preview: false,
                    fact_selector: Vec::new(),
                },
            },
            &WasmLimits::default(),
            &AtomicBool::new(false),
        )
        .expect("reader op over native compat reconstruction proof");
        assert_eq!(
            out.evidence_coverage_status,
            ReaderCoverageStatus::Established,
            "native ken.coverage-claim-proofs/v1 localReconstruction proof must establish coverage"
        );
        assert!(!out.is_preview);
        assert_eq!(out.rows.len(), 1);
        assert!(out.result_digest.is_some());
    }

    fn build_valid_branch_receipt_fixture(
        ctx: &ReaderCarrierContext,
        parent_digest: &str,
    ) -> (AssertionOverlay, String, String, ken_delta::BranchReceipt) {
        use ken_delta::{BRANCH_RECEIPT_VERSION, BranchDeltaStatus, BranchReceipt};

        let overlay = AssertionOverlay::new(
            "scn-cr17".to_owned(),
            OverlayBinding {
                base_cut_digest: ctx.resolved.cut_id.clone(),
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: ctx.loaded.cut_manifest.namespace.clone(),
                relation: ctx.relation.clone(),
                scope_digest: ctx.scope_digest.clone(),
            },
            vec![
                AssertionOverlayTarget::new("f1".to_owned(), "r1".to_owned(), 1)
                    .expect("overlay target"),
            ],
        )
        .expect("construct overlay");
        let overlay_digest = compute_assertion_overlay_digest(&overlay).expect("overlay digest");
        let scenario_identity = ScenarioIdentity::new(
            ctx.resolved.cut_id.clone(),
            overlay_digest.clone(),
            ctx.loaded.resolution_profile_digest.clone(),
        )
        .expect("scenario identity");
        let scenario_digest = compute_scenario_digest(&scenario_identity).expect("scenario digest");
        let branch_lineage =
            BranchLineageRecord::from_rows(&ctx.baseline.rows).expect("branch lineage");
        let branch_lineage_digest =
            compute_branch_lineage_digest_hex(&branch_lineage).expect("branch lineage digest");

        let receipt = BranchReceipt {
            version: BRANCH_RECEIPT_VERSION.to_owned(),
            is_counterfactual: true,
            scenario_id: overlay.scenario_id().to_owned(),
            scenario_digest: scenario_digest.as_str().to_owned(),
            overlay_digest: overlay_digest.clone(),
            parent_artifact_digest: parent_digest.to_owned(),
            base_cut_digest: ctx.resolved.cut_id.clone(),
            baseline_derivation_digest: ctx.baseline.receipt.derivation_digest.clone(),
            baseline_result_digest: ctx.baseline.result_digest.clone(),
            query_ir_digest: ctx.loaded.query_ir_digest.clone(),
            catalog_digest: ctx.loaded.base_catalog_digest.clone(),
            evidence_catalog_digest: ctx.loaded.evidence_catalog_digest.clone(),
            numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            resolution_profile_digest: ctx.loaded.resolution_profile_digest.clone(),
            scope_digest: ctx.scope_digest.clone(),
            footprint_digest: "b".repeat(64),
            coverage_decision_digest: "c".repeat(64),
            resolution_trace_digest: "d".repeat(64),
            lineage_digest: branch_lineage_digest,
            result_digest: ctx.baseline.result_digest.clone(),
            delta_status: BranchDeltaStatus::UnsupportedDecomposition,
            delta_digest: None,
        };
        (
            overlay,
            overlay_digest,
            scenario_digest.as_str().to_owned(),
            receipt,
        )
    }

    #[test]
    fn branch_receipt_mismatched_query_catalog_or_profile_bindings_report_mismatch() {
        type ReceiptMutator = fn(&mut ken_delta::BranchReceipt, &str);

        let carrier_b64 =
            build_minimal_carrier_with_coverage_manifest(br#"{"segments":[]}"#.to_vec());
        let cancel_flag = AtomicBool::new(false);
        let cancel = CancelSignal::Borrowed(&cancel_flag);
        let ctx = load_reader_carrier_context(&carrier_b64, &WasmLimits::default(), &cancel)
            .expect("load carrier context");
        let parent_digest = "a".repeat(64);
        let (overlay, overlay_digest, scenario_digest, valid_receipt) =
            build_valid_branch_receipt_fixture(&ctx, &parent_digest);

        let run_compare = |rcpt: &ken_delta::BranchReceipt| -> ReplayMatchStatus {
            let branch_data = EmbeddedBranchCarrierData {
                parent_artifact_digest: Some(parent_digest.clone()),
                overlay_bytes: Vec::new(),
                withheld_expected_result: None,
                withheld_expected_lineage: None,
                withheld_branch_receipt: Some(
                    serde_json::to_vec(rcpt).expect("serialize branch receipt"),
                ),
            };
            compare_child_branch_withheld_commitments(
                &ctx,
                &branch_data,
                &overlay,
                &overlay_digest,
                &scenario_digest,
                &ctx.baseline,
            )
            .expect("compare child branch commitments")
        };

        assert_eq!(
            run_compare(&valid_receipt),
            ReplayMatchStatus::Matched,
            "unmutated matching branch receipt must report Matched"
        );

        let wrong_digest = "0".repeat(64);
        let mutations: [(&str, ReceiptMutator); 6] = [
            ("queryIrDigest", |r, d| d.clone_into(&mut r.query_ir_digest)),
            ("catalogDigest", |r, d| d.clone_into(&mut r.catalog_digest)),
            ("evidenceCatalogDigest", |r, d| {
                d.clone_into(&mut r.evidence_catalog_digest);
            }),
            ("numericProfileDigest", |r, d| {
                d.clone_into(&mut r.numeric_profile_digest);
            }),
            ("executionProfile", |r, _| {
                "ken.exec/v999".clone_into(&mut r.execution_profile);
            }),
            ("resolutionProfileDigest", |r, d| {
                d.clone_into(&mut r.resolution_profile_digest);
            }),
        ];
        for (field, mutate) in mutations {
            let mut mutated = valid_receipt.clone();
            mutate(&mut mutated, &wrong_digest);
            assert_eq!(
                run_compare(&mutated),
                ReplayMatchStatus::Mismatch,
                "mismatched {field} must report Mismatch"
            );
        }
    }
}
