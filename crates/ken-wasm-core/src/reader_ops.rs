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
use ken_canon::{decode_strict_json, domain_digest_hex};
use ken_compiler::containment::ClaimVerificationInput;
use ken_compiler::domain::{
    DischargeVerdict, DomainBudget, ScanDemand, SliceSpec, check_slice_discharge,
    solve_query_demand,
};
use ken_compiler::evidence::{
    CompletenessKind, ContentRef, CoverageClaim, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION,
    EstablishmentKind, EvidenceSubject, ObservationKind, SegmentDescriptor,
};
use ken_compiler::footprint::{FootprintLimits, FootprintRequest};
use ken_compiler::operations::{
    DEFAULT_SOURCE_REHEARSAL_VERSION, OperationFootprintVariant, SourceHistoryInventory,
    SourceRehearsalSpec, SourceRetractionTarget, SourceRoleCoverageState,
    derive_operation_footprint,
};
use ken_compiler::trust::{OfflineTrustVerifier, ReconstructionProof, WitnessProof};
use ken_compiler::{
    AdmittedPlan, DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, Layer, QueryIr, QueryNode,
    RelationRef, SemanticType, parse_sql_to_ir_with_profile, query_ir_digest_hex,
    typecheck_query_ir,
};
use ken_delta::{ScenarioIdentity, compute_scenario_digest};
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
    compute_inventory_scope_digest, resolve_parley_scenario_cancellable,
    verify_cut_against_inventory, verify_reconstructed_witness,
};
use ken_numeric::ExactTracker;
use serde::Deserialize;
use serde_json::json;

use crate::adapter::CancelSignal;
use crate::carrier_replay::{
    CARRIER_CLAIMS_PATH, CARRIER_CUT_INVENTORY_PATH, CARRIER_SOURCE_HISTORY_PATH,
    ExecutedInvestigation, IN_MEMORY_CUT_ROOT, LoadedInvestigationInputs,
    compare_withheld_expected_commitments, decode_base64_carrier_v2,
    execute_resolved_investigation, load_investigation_evaluator_inputs, parse_pinned_inventory,
    parse_singleton_role_json, resolve_investigation_cut_cancellable,
};
use crate::protocol::{
    EvaluateReaderOperationRequest, EvaluateReaderOperationResult, ReaderActionRequest,
    ReaderCoverageStatus, ReaderGroupDelta, ReaderOperationCapability, ReaderRetractionTarget,
    ReaderVisibleTarget, ReplayMatchStatus, WasmAdapterError, WasmClaimVerificationInput,
    WasmErrorCode, WasmLimits,
};
use crate::value_codec::encode_rows_to_wire;

const BASELINE_OPERATION_LABEL: &str = "Published baseline query";
const ASK_QUESTION_OPERATION_LABEL: &str = "New SQL question";
const FILTER_FOOTPRINT_DOMAIN: &str = "ken.reader-filter-footprint/v1";
const REFUSAL_FOOTPRINT_DOMAIN: &str = "ken.reader-refusal-footprint/v1";
const OFFLINE_SCOPE_DOMAIN: &str = "ken.offline-reader-scope/v1";
const OFFLINE_SCOPE_LABEL: &str = "offline-reader:local";
const MAX_SQL_BYTES: usize = 8 * 1024;

const SAFE_MSG_HISTORY_REQUIRED: &str = "Source retraction unavailable · history required";
const SAFE_MSG_RETRACTION_REJECTED: &str =
    "Source retraction rejected · target is not valid for this cut";
const SAFE_MSG_QUESTION_UNSUPPORTED: &str = "Question unsupported · outside admitted query profile";
const SAFE_MSG_QUESTION_UNAUTHORIZED: &str =
    "Question unavailable · requested source is not authorized or embedded";
const SAFE_MSG_QUESTION_HISTORY_REQUIRED: &str =
    "Question unavailable · complete source history required";
const SAFE_MSG_QUESTION_COVERAGE_MISSING: &str =
    "Question unavailable · required population coverage not embedded";
const SAFE_MSG_QUESTION_SCHEMA_MISMATCH: &str =
    "Question unsupported · incompatible fields or aggregation law";

/// Minimal deserialization view of `evidence/coverage.manifest.json` supporting both
/// full RFC 10 manifests and compact offline investigation manifests.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReaderCoverageManifestView {
    #[serde(default)]
    segments: Vec<SegmentDescriptor>,
    #[serde(default)]
    coverage_claims: Vec<CoverageClaim>,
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
    inventory: Option<AuthoritativeInventory>,
    source_history: Option<SourceHistoryInventory>,
    has_complete_bronze_history: bool,
    scope_digest: String,
    field_types: BTreeMap<(String, String), SemanticType>,
    subject: EvidenceSubject,
    available_operations: Vec<ReaderOperationCapability>,
    filterable_groups: Vec<String>,
    retractable_targets: Vec<ReaderVisibleTarget>,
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
        ReaderActionRequest::Baseline => evaluate_baseline_action(&ctx),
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
            evaluate_question_action(&ctx, sql, limits, cancel)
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

    let coverage_manifest = parse_coverage_manifest_view(&bundle, &files_by_path);
    let segments = coverage_manifest.segments;
    let coverage_claims = coverage_manifest.coverage_claims;
    let pinned_entries = collect_pinned_entries(&bundle, &files_by_path);
    let claim_inputs = parse_optional_claim_inputs(&pinned_entries);
    let (inventory, source_history, has_complete_bronze_history) =
        inspect_bronze_history_coverage(&loaded, &relation, &segments, &pinned_entries);

    let scope_digest = derive_reader_scope_digest(inventory.as_ref(), &resolved.cut_id)?;
    let field_types: BTreeMap<(String, String), SemanticType> = loaded
        .branch_schema
        .fields
        .iter()
        .map(|f| ((relation.clone(), f.field_id.clone()), f.semantic_type))
        .collect();
    let subject = build_reader_subject(&loaded, &resolved.cut_id, &scope_digest);
    let available_operations = build_operation_capabilities(has_complete_bronze_history);
    let filterable_groups = extract_filterable_groups(&baseline.rows);
    let retractable_targets = if has_complete_bronze_history {
        extract_public_retractable_targets(&resolved)
    } else {
        Vec::new()
    };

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
        inventory,
        source_history,
        has_complete_bronze_history,
        scope_digest,
        field_types,
        subject,
        available_operations,
        filterable_groups,
        retractable_targets,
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

fn parse_coverage_manifest_view(
    bundle: &PortableBundleV2,
    files_by_path: &BTreeMap<&str, &[u8]>,
) -> ReaderCoverageManifestView {
    parse_singleton_role_json::<ReaderCoverageManifestView>(
        bundle,
        files_by_path,
        BundleRoleV2::CoverageManifest,
    )
    .unwrap_or_default()
}

fn parse_optional_claim_inputs(
    pinned_entries: &BTreeMap<&str, &[u8]>,
) -> BTreeMap<String, ClaimVerificationInput> {
    let Some(bytes) = pinned_entries.get(CARRIER_CLAIMS_PATH).copied() else {
        return BTreeMap::new();
    };
    let Ok(raw) = std::str::from_utf8(bytes) else {
        return BTreeMap::new();
    };
    let Ok(val) = decode_strict_json(raw.as_bytes()) else {
        return BTreeMap::new();
    };
    let Ok(wire_map) = serde_json::from_value::<BTreeMap<String, WasmClaimVerificationInput>>(val)
    else {
        return BTreeMap::new();
    };
    wire_map
        .into_iter()
        .map(|(claim_id, input)| {
            (
                claim_id,
                ClaimVerificationInput {
                    witness: input.witness,
                    proof: input.proof.into(),
                },
            )
        })
        .collect()
}

fn parse_optional_source_history(
    pinned_entries: &BTreeMap<&str, &[u8]>,
) -> Option<SourceHistoryInventory> {
    let bytes = pinned_entries.get(CARRIER_SOURCE_HISTORY_PATH).copied()?;
    let raw = std::str::from_utf8(bytes).ok()?;
    let val = decode_strict_json(raw.as_bytes()).ok()?;
    serde_json::from_value(val).ok()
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
            return (None, embedded_history, false);
        }
    }

    if !has_bronze_segment || !pinned_entries.contains_key(CARRIER_CUT_INVENTORY_PATH) {
        return (None, embedded_history, false);
    }

    let Ok(inventory) = parse_pinned_inventory(pinned_entries) else {
        return (None, embedded_history, false);
    };
    if verify_cut_against_inventory(&inventory, &loaded.cut_manifest).is_err() {
        return (None, embedded_history, false);
    }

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
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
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

fn refuse_question(
    ctx: &ReaderCarrierContext,
    status: ReaderCoverageStatus,
    reason: &str,
    footprint_digest: Option<String>,
) -> Box<EvaluateReaderOperationResult> {
    Box::new(build_refusal_result(
        ctx,
        "askQuestion",
        ASK_QUESTION_OPERATION_LABEL,
        status,
        reason,
        footprint_digest,
    ))
}

fn check_question_relation_and_layer(
    ctx: &ReaderCarrierContext,
    new_ir: &QueryIr,
) -> Result<(), Box<EvaluateReaderOperationResult>> {
    let mut scans = Vec::new();
    collect_scan_refs(&new_ir.root, &mut scans);
    let Some(scan_ref) = (scans.len() == 1).then(|| scans.first().copied()).flatten() else {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
        ));
    };
    if scan_ref.name != ctx.relation || !ctx.loaded.relation_catalog.contains_key(&scan_ref.name) {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNAUTHORIZED,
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
        return Err(refuse_question(ctx, status, msg, None));
    }
    if scan_ref.layer != Layer::Silver {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_QUESTION_COVERAGE_MISSING,
            None,
        ));
    }
    Ok(())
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

fn silver_segment_discharges_demand(
    ctx: &ReaderCarrierContext,
    seg: &SegmentDescriptor,
    scan_demand: &ScanDemand,
) -> bool {
    if seg.layer != Layer::Silver || seg.relation != ctx.relation {
        return false;
    }
    if !matches!(
        seg.completeness_kind,
        CompletenessKind::CompleteRange
            | CompletenessKind::CompleteRelation
            | CompletenessKind::CompleteKeySet
            | CompletenessKind::EmptyCompleteRange
    ) {
        return false;
    }
    if !matches!(seg.content_ref, ContentRef::Local { .. }) {
        return false;
    }
    let fields_covered = scan_demand.fields.iter().all(|demanded| {
        seg.fields.iter().any(|provided| {
            provided.field_id == demanded.field_id
                && provided.semantic_type == demanded.semantic_type
        })
    });
    if !fields_covered {
        return false;
    }
    if !silver_claim_verified(ctx, seg) {
        return false;
    }
    matches!(
        check_slice_discharge(
            scan_demand,
            &SliceSpec {
                relation: seg.relation.clone(),
                layer: seg.layer,
                domain: seg.domain.clone(),
                temporal_axis: seg.temporal_axis.clone(),
            },
            &ctx.loaded.relation_catalog,
        ),
        Ok(DischargeVerdict::Discharged)
    )
}

fn admit_question_ir(
    ctx: &ReaderCarrierContext,
    sql: &str,
) -> Result<(QueryIr, String, String), Box<EvaluateReaderOperationResult>> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
        ));
    }
    let Ok(new_ir) = parse_sql_to_ir_with_profile(
        sql,
        ctx.loaded.numeric_profile.id(),
        DEFAULT_EXECUTION_PROFILE,
    ) else {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
        ));
    };
    check_question_relation_and_layer(ctx, &new_ir)?;

    if typecheck_query_ir(&new_ir, &ctx.loaded.relation_catalog).is_err() {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_SCHEMA_MISMATCH,
            None,
        ));
    }
    let Ok(new_ir_digest) = query_ir_digest_hex(&new_ir) else {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
        ));
    };
    let Ok(footprint_digest) = derive_value_footprint_digest(ctx, &new_ir) else {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            None,
        ));
    };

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
            ReaderCoverageStatus::Rejected,
            SAFE_MSG_QUESTION_UNSUPPORTED,
            Some(footprint_digest),
        ));
    };

    let discharged = ctx
        .segments
        .iter()
        .any(|seg| silver_segment_discharges_demand(ctx, seg, &demand_norm.scan_demand));
    if !discharged {
        return Err(refuse_question(
            ctx,
            ReaderCoverageStatus::RequiresEvidence,
            SAFE_MSG_QUESTION_COVERAGE_MISSING,
            Some(footprint_digest),
        ));
    }
    Ok((new_ir, new_ir_digest, footprint_digest))
}

fn evaluate_question_action(
    ctx: &ReaderCarrierContext,
    sql: &str,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<EvaluateReaderOperationResult, WasmAdapterError> {
    let (new_ir, new_ir_digest, footprint_digest) = match admit_question_ir(ctx, sql) {
        Ok(admitted) => admitted,
        Err(refusal) => return Ok(*refusal),
    };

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

    let admitted_plan = AdmittedPlan {
        query_ir_digest: new_ir_digest.clone(),
        cut_digest: ctx.resolved.cut_id.clone(),
        catalog_digest: ctx.loaded.base_catalog_digest.clone(),
        obligations: Vec::new(),
    };
    let provider =
        BranchCutProvider::for_baseline(&ctx.resolved.cut_id, &ctx.relation, silver_rows);
    let output_rows = execute_with_budget(
        &admitted_plan,
        &new_ir,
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

    Ok(EvaluateReaderOperationResult {
        operation_kind: "askQuestion".to_owned(),
        operation_label: ASK_QUESTION_OPERATION_LABEL.to_owned(),
        is_counterfactual: false,
        hypothetical_label: None,
        request_footprint_digest: Some(footprint_digest),
        carrier_artifact_digest: ctx.artifact_digest.clone(),
        bundle_kind: ctx.bundle_kind,
        offline_complete: ctx.offline_complete,
        cut_id: ctx.resolved.cut_id.clone(),
        relation: ctx.relation.clone(),
        query_ir_digest: Some(new_ir_digest),
        numeric_profile_id: ctx.loaded.numeric_profile.id().to_owned(),
        numeric_profile_digest: ctx.loaded.numeric_profile_digest.clone(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        transport_integrity: "Verified .ken v2 carrier (offline complete)".to_owned(),
        evidence_coverage_status: ReaderCoverageStatus::Established,
        evidence_coverage_summary: "New SQL question admitted · covered by embedded inputs"
            .to_owned(),
        safe_reason: None,
        replay_match: ReplayMatchStatus::NotProvided,
        source_authentication: "offline-local-only".to_owned(),
        scenario_status: "ad-hoc-question".to_owned(),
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
}
