//! Isolated replay evaluator that reads ONLY permitted input roles from
//! [`crate::verify::InstrumentedInputReader`] (`RFC 13` §4, `PR05`, `T09`).
//!
//! This module NEVER receives a [`ken_bundle::PortableBundleV2`] or any expected
//! output commitment (`ExpectedResult`, `ExpectedLineage`, `ExpectedExplanation`,
//! `BaselineReceipt`, `BranchReceipt`, `CoverageDecision`, `TrustSnapshot`).

use std::collections::{BTreeMap, BTreeSet};

use ken_bundle::{BundleKindV2, BundleRoleV2};
use ken_canon::decode_strict_json;
use ken_catalog::{
    CatalogV2, MeasureLaw as CatalogMeasureLaw, RelationLayer, TemporalRole as CatalogTemporalRole,
    load_checked_catalog_pair_json,
};
use ken_compiler::containment::{
    ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
};
use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{
    AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN, CanonicalValue,
    CompletenessKind, ContentRef, CoverageClaim, CoverageManifest, CoverageWitness,
    DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits, EvidenceSubject,
    ObservationKind, PopulationDomain, SegmentDescriptor, TypedFieldRef, WitnessCheckResult,
    decode_coverage_manifest_json, manifest_digest_hex, witness_digest_hex,
};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::operations::{
    DEFAULT_SOURCE_REHEARSAL_VERSION, OperationAdmissionOutcome, OperationAdmissionRequest,
    OperationAdmissionToken, OperationEvidenceBundle, OperationFootprintVariant,
    SourceHistoryInventory, SourceRehearsalSpec, SourceRetractionTarget, admit_operation,
};
use ken_compiler::trust::{
    AuthoritativeInventoryRecord, OfflineTrustVerifier, PinnedCatalogPair, ScopeBinding,
    WitnessProof, trust_snapshot_digest_hex, validate_trust_snapshot,
};
use ken_compiler::{
    AdmittedPlan, AudienceGrant, CheckedAuthorization, DEFAULT_EXECUTION_PROFILE, FieldMeta, Layer,
    MeasureLaw, QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType, TemporalRole,
    decode_query_ir_json, query_ir_digest_hex,
};
use ken_delta::{
    BranchLineageRecord, BranchTraceRecord, RESOLUTION_PROFILE_DOMAIN,
    canonical_resolution_profile_digest_hex, compute_branch_lineage_digest_hex,
    compute_branch_trace_digest_hex,
};
use ken_exec::{
    BranchCutProvider, BranchRelationSchema, DerivationReceipt, ExecContext, ExecutedBranch,
    ExecutionMetadata, Row, Value, canonical_result_digest_hex, decode_silver_rows,
    emit_derivation_receipt, execute_with_budget, replay_baseline_with_withheld_expected,
    trace_query_plan,
};
use ken_history::{
    AssertionOverlay, AuthoritativeInventory, CutManifest, PARLEY_PROVIDER_KIND,
    ScenarioResolutionOutcome, ScenarioResolutionRequest, build_source_history_inventory_from_cut,
    compute_assertion_overlay_digest, parse_assertion_overlay_json, resolve_parley_scenario,
    resolve_verified_cut, scan_verified_cut, verify_cut_against_inventory,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex,
};
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, UnixNanos};
use serde_json::Value as JsonValue;

use crate::verify::isolated_store::{InstrumentedInputReader, IsolatedInputEntry};
use crate::verify::wire::{
    COVERAGE_CLAIM_PROOFS_FORMAT, CoverageClaimProofsEntry, ExecutionProfileEntry,
    NumericProfileEntry, PINNED_PARLEY_CUT_FORMAT, PinnedParleyCutEntry, ResolutionProfileEntry,
};
use crate::verify::{
    CoverageFacts, LocalReconstructorPolicy, RecipientVerifyPolicy, SectionStatus,
    VerificationFailure, VerifyError,
};

/// In-memory virtual root used to mount verified Bronze JSONL blobs strictly offline.
const VIRTUAL_CUT_ROOT: &str = "/cut";

/// Verified, decoded evaluator inputs preserved for separate post-evaluation comparison
/// and historical coverage rechecks without re-reading the bundle.
pub struct EvaluatedInputs {
    /// Decoded canonical `data-query-ir/v1`.
    pub ir: QueryIr,
    /// Independently computed `data-query-ir/v1` digest.
    pub ir_digest: String,
    /// Decoded base catalog (`wesley-data-catalog/v2`).
    pub base_catalog: CatalogV2,
    /// Independently computed `wesley-data-catalog/v2` digest.
    pub base_catalog_digest: String,
    /// Independently computed `ken.evidence-catalog/v1` digest.
    pub evidence_catalog_digest: String,
    /// Compiler relation metadata derived strictly from `base_catalog`.
    pub catalog_meta: BTreeMap<String, RelationMeta>,
    /// Scanned relation name from the query IR.
    pub relation: String,
    /// Independently computed ratified numeric profile digest.
    pub numeric_profile_digest: String,
    /// Pinned resolver version string.
    pub resolver_version: String,
    /// Independently computed `ken.resolution-profile/v1` digest.
    pub resolution_profile_digest: String,
    /// Verified `ken.coverage-manifest/v1` from the bundle.
    pub bundle_coverage_manifest: CoverageManifest,
    /// Independently computed digest of `bundle_coverage_manifest`.
    pub bundle_manifest_digest: String,
    /// Verified claim witness/proof map decoded from `PinnedInput`.
    pub bundle_claim_inputs: BTreeMap<String, ClaimVerificationInput>,
    /// Cut-bound segment store built from independently verified Bronze/Silver data.
    pub segment_store: CutBoundSegmentStore,
    /// Authoritative cut inventory verified against embedded Bronze blobs.
    pub inventory: AuthoritativeInventory,
    /// Verified Bronze cut manifest.
    pub cut_manifest: CutManifest,
    /// Independently computed native cut digest (`scanned.cut_id`).
    pub cut_id: String,
    /// Authoritative Bronze source-history inventory reconstructed from verified blobs.
    pub source_history: SourceHistoryInventory,
    /// Authoritative inventory records for offline reconstruction verification.
    pub inventory_records: Vec<AuthoritativeInventoryRecord>,
    /// Competing fact IDs resolved at the observed baseline cut.
    pub competing_fact_ids: Vec<String>,
    /// Optional validated `ken.assertion-overlay/v1` (present iff `Branch`).
    pub overlay: Option<AssertionOverlay>,
    /// Optional computed overlay digest (present iff `Branch`).
    pub overlay_digest: Option<String>,
    /// Admitted plan binding `(ir_digest, cut_id, base_catalog_digest)`.
    pub plan: AdmittedPlan,
    /// Execution scope context.
    pub exec_ctx: ExecContext,
    /// Recipient's scope binding `(audience, authorization_scope)`.
    pub scope_binding: ScopeBinding,
    /// Pinned catalog digest pair.
    pub catalog_pair: PinnedCatalogPair,
}

/// Complete output of the isolated replay evaluator (produced with zero access to
/// any expected-output bundle role).
pub struct IsolatedEvaluationOutput {
    /// Section 2 facts covering current recipient-authority coverage admission.
    pub coverage_facts: CoverageFacts,
    /// Verified inputs retained for post-evaluation comparison and historical recheck.
    pub inputs: Option<EvaluatedInputs>,
    /// Current-authority primary admission token (`ValueQuery` for baseline; `SourceRehearsal` for branch).
    pub primary_token: Option<OperationAdmissionToken>,
    /// Replayed baseline Silver rows.
    pub baseline_silver_rows: Vec<Row>,
    /// Independently replayed baseline query output rows.
    pub replayed_baseline_rows: Vec<Row>,
    /// Independently computed baseline `ken.derivation-receipt/v1`.
    pub replayed_baseline_receipt: Option<DerivationReceipt>,
    /// Independently computed baseline `ken.branch-lineage/v1`.
    pub replayed_baseline_lineage: Option<BranchLineageRecord>,
    /// Independently computed baseline `ken.derivation-result/v1` digest.
    pub replayed_baseline_result_digest: Option<String>,
    /// Independently computed baseline `ken.branch-lineage/v1` digest.
    pub replayed_baseline_lineage_digest: Option<String>,
    /// Replayed branch artifacts (populated iff `Branch` and current coverage admitted).
    pub branch: Option<EvaluatedBranchOutput>,
    /// Replay-phase failure recorded if execution itself failed after admission.
    pub replay_failure: Option<VerificationFailure>,
}

/// Replayed counterfactual branch artifacts produced strictly from verified inputs.
pub struct EvaluatedBranchOutput {
    /// Complete [`ExecutedBranch`] carrying replayed baseline/branch rows and resolution trace.
    pub executed: ExecutedBranch,
    /// Independently encoded canonical `ken.branch-trace/v1`.
    pub trace: BranchTraceRecord,
    /// Independently computed `ken.branch-trace/v1` digest.
    pub trace_digest: String,
    /// Independently encoded canonical `ken.branch-lineage/v1`.
    pub lineage: BranchLineageRecord,
    /// Independently computed `ken.branch-lineage/v1` digest.
    pub lineage_digest: String,
    /// Independently computed branch `ken.derivation-result/v1` digest.
    pub result_digest: String,
}

/// Runs current-authority admission and full isolated native replay reading ONLY
/// from `reader` (zero expected-output visibility).
///
/// # Errors
///
/// Propagates [`VerifyError`] only on structural isolation violations or invalid policy.
#[allow(clippy::too_many_lines)]
pub fn evaluate_isolated(
    reader: &mut InstrumentedInputReader<'_>,
    kind: BundleKindV2,
    policy: &RecipientVerifyPolicy,
    offline_complete: bool,
) -> Result<IsolatedEvaluationOutput, VerifyError> {
    validate_trust_snapshot(&policy.current_trust_snapshot, &EvidenceLimits::DEFAULT).map_err(
        |e| VerifyError::InvalidPolicy {
            detail: format!("invalid currentTrustSnapshot: {e}"),
        },
    )?;
    let current_trust_digest =
        trust_snapshot_digest_hex(&policy.current_trust_snapshot).map_err(|e| {
            VerifyError::InvalidPolicy {
                detail: format!("failed to digest currentTrustSnapshot: {e}"),
            }
        })?;
    let op_label = match kind {
        BundleKindV2::Baseline => "query".to_owned(),
        BundleKindV2::Branch => "source_rehearsal".to_owned(),
    };

    if !offline_complete {
        return Ok(failed_coverage_output(
            current_trust_digest,
            op_label,
            "OFFLINE_INCOMPLETE",
            "carrier declares external dependencies and is not offline-complete; external dependencies are never fetched",
        ));
    }

    let loaded = match load_and_verify_inputs(reader, kind, policy) {
        Ok(v) => v,
        Err(LoadFailure::Fatal(err)) => return Err(err),
        Err(LoadFailure::Denied { code, detail }) => {
            return Ok(failed_coverage_output(
                current_trust_digest,
                op_label,
                code,
                &detail,
            ));
        }
    };

    let (inputs, fs_mem, baseline_silver_rows) = loaded;

    let mut current_verifier =
        build_offline_verifier(&policy.pinned_keys, &inputs.inventory_records)
            .map_err(|detail| VerifyError::InvalidPolicy { detail })?;
    let _ = &mut current_verifier;

    let auth = build_checked_authorization(policy);
    let current_solver_config = CoverageSolverConfig {
        admission_policy_digest: policy.admission_policy_digest.clone(),
        trust_profile_digest: current_trust_digest.clone(),
        proof_budget: ProofBudget::DEFAULT,
        evidence_limits: EvidenceLimits::DEFAULT,
    };

    let baseline_variant = OperationFootprintVariant::ValueQuery {
        subject: inputs.bundle_coverage_manifest.subject.clone(),
        requested_observations: vec![
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ],
    };

    let (baseline_token, used_local_for_baseline) = match admit_under_current_authority(
        &inputs,
        &baseline_variant,
        false,
        policy,
        &auth,
        &current_solver_config,
        &current_verifier,
        &current_trust_digest,
    ) {
        Ok(pair) => pair,
        Err((code, detail)) => {
            return Ok(IsolatedEvaluationOutput {
                coverage_facts: CoverageFacts {
                    status: SectionStatus::Failed,
                    current_trust_snapshot_digest: current_trust_digest,
                    current_decision_digest: None,
                    baseline_decision_digest: None,
                    footprint_digest: None,
                    manifest_digest: Some(inputs.bundle_manifest_digest.clone()),
                    operation_kind: op_label,
                    used_local_reconstruction: false,
                    failures: vec![VerificationFailure {
                        section: "coverage".to_owned(),
                        code: code.to_owned(),
                        detail,
                    }],
                },
                inputs: Some(inputs),
                primary_token: None,
                baseline_silver_rows: Vec::new(),
                replayed_baseline_rows: Vec::new(),
                replayed_baseline_receipt: None,
                replayed_baseline_lineage: None,
                replayed_baseline_result_digest: None,
                replayed_baseline_lineage_digest: None,
                branch: None,
                replay_failure: None,
            });
        }
    };

    let (primary_token, baseline_decision_digest, used_local) = match kind {
        BundleKindV2::Baseline => (baseline_token, None, used_local_for_baseline),
        BundleKindV2::Branch => {
            let Some(overlay) = inputs.overlay.as_ref() else {
                return Ok(failed_coverage_output(
                    current_trust_digest,
                    op_label,
                    "MISSING_OVERLAY",
                    "branch bundle missing validated assertionOverlay",
                ));
            };
            let Some(overlay_digest) = inputs.overlay_digest.as_ref() else {
                return Ok(failed_coverage_output(
                    current_trust_digest,
                    op_label,
                    "MISSING_OVERLAY",
                    "branch bundle missing overlay digest",
                ));
            };
            let branch_variant = build_source_rehearsal_variant(&inputs, overlay, overlay_digest);
            let (branch_token, used_local_branch) = match admit_under_current_authority(
                &inputs,
                &branch_variant,
                true,
                policy,
                &auth,
                &current_solver_config,
                &current_verifier,
                &current_trust_digest,
            ) {
                Ok(pair) => pair,
                Err((code, detail)) => {
                    return Ok(IsolatedEvaluationOutput {
                        coverage_facts: CoverageFacts {
                            status: SectionStatus::Failed,
                            current_trust_snapshot_digest: current_trust_digest,
                            current_decision_digest: None,
                            baseline_decision_digest: baseline_token
                                .decision_digests()
                                .first()
                                .cloned(),
                            footprint_digest: None,
                            manifest_digest: Some(inputs.bundle_manifest_digest.clone()),
                            operation_kind: op_label,
                            used_local_reconstruction: used_local_for_baseline,
                            failures: vec![VerificationFailure {
                                section: "coverage".to_owned(),
                                code: code.to_owned(),
                                detail,
                            }],
                        },
                        inputs: Some(inputs),
                        primary_token: None,
                        baseline_silver_rows: Vec::new(),
                        replayed_baseline_rows: Vec::new(),
                        replayed_baseline_receipt: None,
                        replayed_baseline_lineage: None,
                        replayed_baseline_result_digest: None,
                        replayed_baseline_lineage_digest: None,
                        branch: None,
                        replay_failure: None,
                    });
                }
            };
            let base_dec = baseline_token.decision_digests().first().cloned();
            (
                branch_token,
                base_dec,
                used_local_for_baseline || used_local_branch,
            )
        }
    };

    let coverage_facts = CoverageFacts {
        status: SectionStatus::Verified,
        current_trust_snapshot_digest: current_trust_digest,
        current_decision_digest: primary_token.decision_digests().first().cloned(),
        baseline_decision_digest,
        footprint_digest: Some(primary_token.footprint_digest().to_owned()),
        manifest_digest: Some(inputs.bundle_manifest_digest.clone()),
        operation_kind: op_label,
        used_local_reconstruction: used_local,
        failures: Vec::new(),
    };

    // Stage C.2: Replay baseline with expected outputs completely withheld.
    let baseline_provider = BranchCutProvider::for_baseline(
        &inputs.cut_id,
        &inputs.relation,
        baseline_silver_rows.clone(),
    );
    let replayed_baseline_rows = match replay_baseline_with_withheld_expected(
        &inputs.plan,
        &inputs.ir,
        &baseline_provider,
        &inputs.exec_ctx,
        policy.exact_budget,
    ) {
        Ok(rows) => rows,
        Err(err) => {
            return Ok(IsolatedEvaluationOutput {
                coverage_facts,
                inputs: Some(inputs),
                primary_token: Some(primary_token),
                baseline_silver_rows,
                replayed_baseline_rows: Vec::new(),
                replayed_baseline_receipt: None,
                replayed_baseline_lineage: None,
                replayed_baseline_result_digest: None,
                replayed_baseline_lineage_digest: None,
                branch: None,
                replay_failure: Some(VerificationFailure {
                    section: "replay".to_owned(),
                    code: "BASELINE_REPLAY_FAILED".to_owned(),
                    detail: err.to_string(),
                }),
            });
        }
    };

    let replayed_baseline_receipt = match emit_derivation_receipt(
        &inputs.plan,
        &inputs.ir,
        &inputs.exec_ctx,
        &replayed_baseline_rows,
        ExecutionMetadata {
            invocation_id: "ken-native-verifier/baseline".to_owned(),
            physical_plan_id: "ken-exec/native-verify/v1".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            return Ok(IsolatedEvaluationOutput {
                coverage_facts,
                inputs: Some(inputs),
                primary_token: Some(primary_token),
                baseline_silver_rows,
                replayed_baseline_rows,
                replayed_baseline_receipt: None,
                replayed_baseline_lineage: None,
                replayed_baseline_result_digest: None,
                replayed_baseline_lineage_digest: None,
                branch: None,
                replay_failure: Some(VerificationFailure {
                    section: "replay".to_owned(),
                    code: "BASELINE_RECEIPT_COMPUTE_FAILED".to_owned(),
                    detail: err.to_string(),
                }),
            });
        }
    };

    let replayed_baseline_lineage = match BranchLineageRecord::from_rows(&replayed_baseline_rows) {
        Ok(lin) => lin,
        Err(err) => {
            return Ok(IsolatedEvaluationOutput {
                coverage_facts,
                inputs: Some(inputs),
                primary_token: Some(primary_token),
                baseline_silver_rows,
                replayed_baseline_rows,
                replayed_baseline_receipt: Some(replayed_baseline_receipt),
                replayed_baseline_lineage: None,
                replayed_baseline_result_digest: None,
                replayed_baseline_lineage_digest: None,
                branch: None,
                replay_failure: Some(VerificationFailure {
                    section: "replay".to_owned(),
                    code: "BASELINE_LINEAGE_FAILED".to_owned(),
                    detail: err.to_string(),
                }),
            });
        }
    };
    let replayed_baseline_lineage_digest =
        match compute_branch_lineage_digest_hex(&replayed_baseline_lineage) {
            Ok(d) => d,
            Err(err) => {
                return Ok(IsolatedEvaluationOutput {
                    coverage_facts,
                    inputs: Some(inputs),
                    primary_token: Some(primary_token),
                    baseline_silver_rows,
                    replayed_baseline_rows,
                    replayed_baseline_receipt: Some(replayed_baseline_receipt),
                    replayed_baseline_lineage: Some(replayed_baseline_lineage),
                    replayed_baseline_result_digest: None,
                    replayed_baseline_lineage_digest: None,
                    branch: None,
                    replay_failure: Some(VerificationFailure {
                        section: "replay".to_owned(),
                        code: "BASELINE_LINEAGE_DIGEST_FAILED".to_owned(),
                        detail: err.to_string(),
                    }),
                });
            }
        };
    let replayed_baseline_result_digest = replayed_baseline_receipt.result_digest.clone();

    if kind == BundleKindV2::Baseline {
        return Ok(IsolatedEvaluationOutput {
            coverage_facts,
            inputs: Some(inputs),
            primary_token: Some(primary_token),
            baseline_silver_rows,
            replayed_baseline_rows,
            replayed_baseline_receipt: Some(replayed_baseline_receipt),
            replayed_baseline_lineage: Some(replayed_baseline_lineage),
            replayed_baseline_result_digest: Some(replayed_baseline_result_digest),
            replayed_baseline_lineage_digest: Some(replayed_baseline_lineage_digest),
            branch: None,
            replay_failure: None,
        });
    }

    // Stage C.3: Counterfactual branch resolution & full-query replay (zero expected-output access).
    let schema = match relation_schema_from_catalog(&inputs.base_catalog, &inputs.relation) {
        Ok(s) => s,
        Err(detail) => {
            return Ok(IsolatedEvaluationOutput {
                coverage_facts,
                inputs: Some(inputs),
                primary_token: Some(primary_token),
                baseline_silver_rows,
                replayed_baseline_rows,
                replayed_baseline_receipt: Some(replayed_baseline_receipt),
                replayed_baseline_lineage: Some(replayed_baseline_lineage),
                replayed_baseline_result_digest: Some(replayed_baseline_result_digest),
                replayed_baseline_lineage_digest: Some(replayed_baseline_lineage_digest),
                branch: None,
                replay_failure: Some(VerificationFailure {
                    section: "replay".to_owned(),
                    code: "SCHEMA_BUILD_FAILED".to_owned(),
                    detail,
                }),
            });
        }
    };

    let branch_result = replay_branch_isolated(
        &fs_mem,
        &inputs,
        &schema,
        &primary_token,
        &replayed_baseline_receipt,
        &baseline_silver_rows,
        &replayed_baseline_rows,
        policy,
    );

    match branch_result {
        Ok(branch_out) => Ok(IsolatedEvaluationOutput {
            coverage_facts,
            inputs: Some(inputs),
            primary_token: Some(primary_token),
            baseline_silver_rows,
            replayed_baseline_rows,
            replayed_baseline_receipt: Some(replayed_baseline_receipt),
            replayed_baseline_lineage: Some(replayed_baseline_lineage),
            replayed_baseline_result_digest: Some(replayed_baseline_result_digest),
            replayed_baseline_lineage_digest: Some(replayed_baseline_lineage_digest),
            branch: Some(branch_out),
            replay_failure: None,
        }),
        Err(failure) => Ok(IsolatedEvaluationOutput {
            coverage_facts,
            inputs: Some(inputs),
            primary_token: Some(primary_token),
            baseline_silver_rows,
            replayed_baseline_rows,
            replayed_baseline_receipt: Some(replayed_baseline_receipt),
            replayed_baseline_lineage: Some(replayed_baseline_lineage),
            replayed_baseline_result_digest: Some(replayed_baseline_result_digest),
            replayed_baseline_lineage_digest: Some(replayed_baseline_lineage_digest),
            branch: None,
            replay_failure: Some(failure),
        }),
    }
}

/// Builds a [`CheckedAuthorization`] strictly from the recipient's own policy.
#[must_use]
pub fn build_checked_authorization(policy: &RecipientVerifyPolicy) -> CheckedAuthorization {
    CheckedAuthorization {
        audience: policy.audience.clone(),
        grant: AudienceGrant::Entitled,
        population_scope: policy.authorization_scope.clone(),
        authorized_relations: policy.allowed_relations.clone(),
        permitted_observations: policy.allowed_observations.clone(),
        disclosure_policy: policy.disclosure_policy,
    }
}

/// Builds an [`OfflineTrustVerifier`] loaded with recipient-owned keys and verified
/// authoritative inventory records.
///
/// # Errors
///
/// Returns an error description string if any key or inventory record is invalid.
pub fn build_offline_verifier(
    keys: &[crate::verify::PinnedKeyMaterial],
    inventories: &[AuthoritativeInventoryRecord],
) -> Result<OfflineTrustVerifier, String> {
    let mut verifier = OfflineTrustVerifier::new();
    for k in keys {
        verifier
            .register_key(&k.key_id, &k.algorithm, &k.secret_hex)
            .map_err(|e| format!("failed to register pinned key {:?}: {e}", k.key_id))?;
    }
    for inv in inventories {
        verifier
            .register_inventory(inv.clone())
            .map_err(|e| format!("failed to register authoritative inventory: {e}"))?;
    }
    Ok(verifier)
}

/// Builds the canonical `SourceRehearsal` operation footprint variant for `overlay`.
#[must_use]
pub fn build_source_rehearsal_variant(
    inputs: &EvaluatedInputs,
    overlay: &AssertionOverlay,
    overlay_digest: &str,
) -> OperationFootprintVariant {
    OperationFootprintVariant::SourceRehearsal {
        spec: SourceRehearsalSpec {
            baseline_subject: inputs.bundle_coverage_manifest.subject.clone(),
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
            competing_fact_ids: inputs.competing_fact_ids.clone(),
        },
    }
}

/// Internal error classifying input-loading failures vs fatal isolation errors.
enum LoadFailure {
    /// Fatal structural/isolation error.
    Fatal(VerifyError),
    /// Input validation or semantic mismatch recorded in coverage facts.
    Denied {
        /// Stable machine-readable code.
        code: &'static str,
        /// Actionable diagnostic detail.
        detail: String,
    },
}

#[allow(clippy::too_many_lines)]
fn load_and_verify_inputs(
    reader: &mut InstrumentedInputReader<'_>,
    kind: BundleKindV2,
    policy: &RecipientVerifyPolicy,
) -> Result<(EvaluatedInputs, MemoryFilesystem, Vec<Row>), LoadFailure> {
    let query_entry = read_req_singleton(reader, BundleRoleV2::Query)?;
    let base_cat_entry = read_req_singleton(reader, BundleRoleV2::BaseCatalog)?;
    let ev_cat_entry = read_req_singleton(reader, BundleRoleV2::EvidenceCatalog)?;
    let num_prof_entry = read_req_singleton(reader, BundleRoleV2::NumericProfile)?;
    let exec_prof_entry = read_req_singleton(reader, BundleRoleV2::ExecutionProfile)?;
    let res_prof_entry = reader
        .read_singleton(BundleRoleV2::ResolutionProfile)
        .map_err(LoadFailure::Fatal)?;
    let cov_manifest_entry = read_req_singleton(reader, BundleRoleV2::CoverageManifest)?;
    let pinned_entries = reader
        .read_role(BundleRoleV2::PinnedInput)
        .map_err(LoadFailure::Fatal)?;
    let overlay_entry = if kind == BundleKindV2::Branch {
        Some(read_req_singleton(reader, BundleRoleV2::AssertionOverlay)?)
    } else {
        None
    };

    let query_str = std::str::from_utf8(&query_entry.bytes).map_err(|_| LoadFailure::Denied {
        code: "INVALID_QUERY_IR",
        detail: "query entry is not valid UTF-8".to_owned(),
    })?;
    let ir = decode_query_ir_json(query_str).map_err(|e| LoadFailure::Denied {
        code: "INVALID_QUERY_IR",
        detail: e.to_string(),
    })?;
    let ir_digest = query_ir_digest_hex(&ir).map_err(|e| LoadFailure::Denied {
        code: "INVALID_QUERY_IR",
        detail: e.to_string(),
    })?;

    let base_cat_str =
        std::str::from_utf8(&base_cat_entry.bytes).map_err(|_| LoadFailure::Denied {
            code: "INVALID_CATALOG",
            detail: "baseCatalog entry is not valid UTF-8".to_owned(),
        })?;
    let ev_cat_str = std::str::from_utf8(&ev_cat_entry.bytes).map_err(|_| LoadFailure::Denied {
        code: "INVALID_CATALOG",
        detail: "evidenceCatalog entry is not valid UTF-8".to_owned(),
    })?;
    let checked_pair = load_checked_catalog_pair_json(base_cat_str, ev_cat_str).map_err(|e| {
        LoadFailure::Denied {
            code: "INVALID_CATALOG_PAIR",
            detail: e.to_string(),
        }
    })?;
    let base_catalog_digest = checked_pair.base_digest().to_owned();
    let evidence_catalog_digest = checked_pair.companion_digest().to_owned();
    let base_catalog = checked_pair.base().clone();
    let catalog_pair = PinnedCatalogPair::new(&base_catalog_digest, &evidence_catalog_digest)
        .map_err(|e| LoadFailure::Denied {
            code: "INVALID_CATALOG_PAIR",
            detail: e.to_string(),
        })?;

    let numeric_profile_digest = verify_numeric_profile_entry(&num_prof_entry.bytes, &ir)?;
    verify_execution_profile_entry(&exec_prof_entry.bytes, &ir)?;

    let cov_manifest_str =
        std::str::from_utf8(&cov_manifest_entry.bytes).map_err(|_| LoadFailure::Denied {
            code: "INVALID_COVERAGE_MANIFEST",
            detail: "coverageManifest entry is not valid UTF-8".to_owned(),
        })?;
    let bundle_coverage_manifest =
        decode_coverage_manifest_json(cov_manifest_str).map_err(|e| LoadFailure::Denied {
            code: "INVALID_COVERAGE_MANIFEST",
            detail: e.to_string(),
        })?;
    let bundle_manifest_digest =
        manifest_digest_hex(&bundle_coverage_manifest).map_err(|e| LoadFailure::Denied {
            code: "INVALID_COVERAGE_MANIFEST",
            detail: e.to_string(),
        })?;

    let (resolver_version, resolution_profile_digest) = verify_resolution_profile_entry(
        res_prof_entry.map(|e| e.bytes.as_slice()),
        kind,
        &bundle_coverage_manifest.subject.resolver_version,
    )?;

    let scanned_rel = extract_scan_relation(&ir.root);
    if scanned_rel.layer != Layer::Silver {
        return Err(LoadFailure::Denied {
            code: "UNSUPPORTED_SCAN_LAYER",
            detail: format!("expected Silver scan, found {:?}", scanned_rel.layer),
        });
    }
    let relation = scanned_rel.name.clone();
    let catalog_meta = catalog_v2_to_relation_meta(&base_catalog);
    let schema = relation_schema_from_catalog(&base_catalog, &relation).map_err(|detail| {
        LoadFailure::Denied {
            code: "INVALID_RELATION_SCHEMA",
            detail,
        }
    })?;

    let (cut_entry, claim_inputs, raw_blobs_by_sha) = classify_pinned_inputs(&pinned_entries)?;
    let fs_mem = mount_and_verify_cut(&cut_entry, &raw_blobs_by_sha)?;
    let scanned =
        scan_verified_cut(&fs_mem, VIRTUAL_CUT_ROOT, &cut_entry.manifest).map_err(|e| {
            LoadFailure::Denied {
                code: "CUT_VERIFICATION_FAILED",
                detail: e.to_string(),
            }
        })?;
    let resolved_baseline = resolve_verified_cut(&fs_mem, VIRTUAL_CUT_ROOT, &cut_entry.manifest)
        .map_err(|e| LoadFailure::Denied {
            code: "BASELINE_RESOLUTION_FAILED",
            detail: e.to_string(),
        })?;
    let source_history = build_source_history_inventory_from_cut(
        &fs_mem,
        VIRTUAL_CUT_ROOT,
        &cut_entry.inventory,
        &cut_entry.manifest,
        &relation,
    )
    .map_err(|e| LoadFailure::Denied {
        code: "SOURCE_HISTORY_FAILED",
        detail: e.to_string(),
    })?;

    let scope_binding =
        ScopeBinding::new(&policy.audience, &policy.authorization_scope).map_err(|e| {
            LoadFailure::Fatal(VerifyError::InvalidPolicy {
                detail: format!("invalid scope binding: {e}"),
            })
        })?;

    verify_subject_bindings(
        &bundle_coverage_manifest.subject,
        &cut_entry.inventory.namespace,
        &scanned.cut_id,
        &resolver_version,
        &base_catalog_digest,
        &evidence_catalog_digest,
        &ir,
        &numeric_profile_digest,
        scope_binding.scope_digest(),
    )?;

    let exec_ctx = ExecContext::with_scopes([relation.as_str()]);
    let mut tracker = ExactTracker::new(policy.exact_budget);
    let baseline_silver_rows =
        decode_silver_rows(&resolved_baseline.rows, &schema, &mut tracker, &exec_ctx).map_err(
            |e| LoadFailure::Denied {
                code: "SILVER_DECODE_FAILED",
                detail: e.to_string(),
            },
        )?;

    let (segment_store, inventory_records) = build_verified_segment_store(
        &cut_entry.inventory,
        &cut_entry.manifest,
        &scanned.cut_id,
        &relation,
        &baseline_silver_rows,
        &source_history,
        &bundle_coverage_manifest,
    )?;

    let (overlay, overlay_digest) = match overlay_entry {
        Some(entry) => {
            let text = std::str::from_utf8(&entry.bytes).map_err(|_| LoadFailure::Denied {
                code: "INVALID_OVERLAY",
                detail: "assertionOverlay entry is not valid UTF-8".to_owned(),
            })?;
            let ov = parse_assertion_overlay_json(text).map_err(|e| LoadFailure::Denied {
                code: "INVALID_OVERLAY",
                detail: e.to_string(),
            })?;
            let digest =
                compute_assertion_overlay_digest(&ov).map_err(|e| LoadFailure::Denied {
                    code: "INVALID_OVERLAY",
                    detail: e.to_string(),
                })?;
            verify_overlay_bindings(
                &ov,
                &scanned.cut_id,
                &cut_entry.inventory.namespace,
                &relation,
                scope_binding.scope_digest(),
            )?;
            (Some(ov), Some(digest))
        }
        None => (None, None),
    };

    let competing_fact_ids: Vec<String> = resolved_baseline
        .rows
        .iter()
        .map(|r| r.fact_id.clone())
        .collect();
    let plan = AdmittedPlan {
        query_ir_digest: ir_digest.clone(),
        cut_digest: scanned.cut_id.clone(),
        catalog_digest: base_catalog_digest.clone(),
        obligations: Vec::new(),
    };

    Ok((
        EvaluatedInputs {
            ir,
            ir_digest,
            base_catalog,
            base_catalog_digest,
            evidence_catalog_digest,
            catalog_meta,
            relation,
            numeric_profile_digest,
            resolver_version,
            resolution_profile_digest,
            bundle_coverage_manifest,
            bundle_manifest_digest,
            bundle_claim_inputs: claim_inputs,
            segment_store,
            inventory: cut_entry.inventory,
            cut_manifest: cut_entry.manifest,
            cut_id: scanned.cut_id,
            source_history,
            inventory_records,
            competing_fact_ids,
            overlay,
            overlay_digest,
            plan,
            exec_ctx,
            scope_binding,
            catalog_pair,
        },
        fs_mem,
        baseline_silver_rows,
    ))
}

fn read_req_singleton<'a>(
    reader: &mut InstrumentedInputReader<'a>,
    role: BundleRoleV2,
) -> Result<&'a IsolatedInputEntry, LoadFailure> {
    reader
        .read_singleton(role)
        .map_err(LoadFailure::Fatal)?
        .ok_or_else(|| LoadFailure::Denied {
            code: "MISSING_INPUT_ROLE",
            detail: format!("missing required embedded input role {role:?}"),
        })
}

fn verify_numeric_profile_entry(bytes: &[u8], ir: &QueryIr) -> Result<String, LoadFailure> {
    let val = decode_strict_json(bytes).map_err(|e| LoadFailure::Denied {
        code: "INVALID_NUMERIC_PROFILE",
        detail: e.to_string(),
    })?;
    let entry: NumericProfileEntry =
        serde_json::from_value(val).map_err(|e| LoadFailure::Denied {
            code: "INVALID_NUMERIC_PROFILE",
            detail: e.to_string(),
        })?;
    let profile = match entry.profile.as_str() {
        EXACT_PROFILE_ID => NumericProfile::ExactV1,
        KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
        other => {
            return Err(LoadFailure::Denied {
                code: "UNSUPPORTED_NUMERIC_PROFILE",
                detail: format!("unsupported numeric profile {other:?}"),
            });
        }
    };
    if entry.profile != ir.numeric_profile {
        return Err(LoadFailure::Denied {
            code: "PROFILE_MISMATCH",
            detail: format!(
                "numericProfile {:?} disagreed with query IR {:?}",
                entry.profile, ir.numeric_profile
            ),
        });
    }
    let computed_digest = profile_digest_hex(profile).map_err(|e| LoadFailure::Denied {
        code: "INVALID_NUMERIC_PROFILE",
        detail: e.to_string(),
    })?;
    if let Some(declared) = entry.profile_digest.as_deref()
        && declared != computed_digest
    {
        return Err(LoadFailure::Denied {
            code: "NUMERIC_PROFILE_DIGEST_MISMATCH",
            detail: format!(
                "declared numeric profile digest {declared} disagreed with recomputed {computed_digest}"
            ),
        });
    }
    Ok(computed_digest)
}

fn verify_execution_profile_entry(bytes: &[u8], ir: &QueryIr) -> Result<(), LoadFailure> {
    let val = decode_strict_json(bytes).map_err(|e| LoadFailure::Denied {
        code: "INVALID_EXECUTION_PROFILE",
        detail: e.to_string(),
    })?;
    let entry: ExecutionProfileEntry =
        serde_json::from_value(val).map_err(|e| LoadFailure::Denied {
            code: "INVALID_EXECUTION_PROFILE",
            detail: e.to_string(),
        })?;
    if entry.profile != DEFAULT_EXECUTION_PROFILE || entry.profile != ir.execution_profile {
        return Err(LoadFailure::Denied {
            code: "EXECUTION_PROFILE_MISMATCH",
            detail: format!(
                "executionProfile {:?} disagreed with supported {:?} / query IR {:?}",
                entry.profile, DEFAULT_EXECUTION_PROFILE, ir.execution_profile
            ),
        });
    }
    Ok(())
}

fn verify_resolution_profile_entry(
    bytes_opt: Option<&[u8]>,
    kind: BundleKindV2,
    subject_resolver_version: &str,
) -> Result<(String, String), LoadFailure> {
    let resolver_version = match bytes_opt {
        Some(bytes) => {
            let val = decode_strict_json(bytes).map_err(|e| LoadFailure::Denied {
                code: "INVALID_RESOLUTION_PROFILE",
                detail: e.to_string(),
            })?;
            let entry: ResolutionProfileEntry =
                serde_json::from_value(val).map_err(|e| LoadFailure::Denied {
                    code: "INVALID_RESOLUTION_PROFILE",
                    detail: e.to_string(),
                })?;
            if let Some(v) = entry.version.as_deref()
                && v != RESOLUTION_PROFILE_DOMAIN
            {
                return Err(LoadFailure::Denied {
                    code: "INVALID_RESOLUTION_PROFILE",
                    detail: format!(
                        "unsupported resolution profile version {v:?}; expected {RESOLUTION_PROFILE_DOMAIN:?}"
                    ),
                });
            }
            if entry.resolver_version != subject_resolver_version {
                return Err(LoadFailure::Denied {
                    code: "RESOLUTION_PROFILE_MISMATCH",
                    detail: format!(
                        "resolutionProfile {:?} disagreed with coverage manifest subject {:?}",
                        entry.resolver_version, subject_resolver_version
                    ),
                });
            }
            entry.resolver_version
        }
        None if kind == BundleKindV2::Branch => {
            return Err(LoadFailure::Denied {
                code: "MISSING_RESOLUTION_PROFILE",
                detail: "branch bundle requires an embedded resolutionProfile".to_owned(),
            });
        }
        None => subject_resolver_version.to_owned(),
    };
    let digest = canonical_resolution_profile_digest_hex(&resolver_version).map_err(|e| {
        LoadFailure::Denied {
            code: "INVALID_RESOLUTION_PROFILE",
            detail: e.to_string(),
        }
    })?;
    Ok((resolver_version, digest))
}

#[allow(clippy::type_complexity)]
fn classify_pinned_inputs<'a>(
    entries: &[&'a IsolatedInputEntry],
) -> Result<
    (
        PinnedParleyCutEntry,
        BTreeMap<String, ClaimVerificationInput>,
        BTreeMap<&'a str, &'a [u8]>,
    ),
    LoadFailure,
> {
    let mut cut_entry: Option<PinnedParleyCutEntry> = None;
    let mut claim_proofs: Option<CoverageClaimProofsEntry> = None;
    let mut raw_blobs: BTreeMap<&'a str, &'a [u8]> = BTreeMap::new();

    for entry in entries {
        if let Ok(JsonValue::Object(ref obj)) = decode_strict_json(&entry.bytes)
            && let Some(fmt) = obj.get("format").and_then(JsonValue::as_str)
        {
            match fmt {
                PINNED_PARLEY_CUT_FORMAT => {
                    if cut_entry.is_some() {
                        return Err(LoadFailure::Denied {
                            code: "DUPLICATE_CUT_METADATA",
                            detail: "multiple ken.pinned-parley-cut/v1 entries in pinnedInput"
                                .to_owned(),
                        });
                    }
                    let parsed: PinnedParleyCutEntry =
                        serde_json::from_value(JsonValue::Object(obj.clone())).map_err(|e| {
                            LoadFailure::Denied {
                                code: "INVALID_CUT_METADATA",
                                detail: e.to_string(),
                            }
                        })?;
                    cut_entry = Some(parsed);
                    continue;
                }
                COVERAGE_CLAIM_PROOFS_FORMAT => {
                    if claim_proofs.is_some() {
                        return Err(LoadFailure::Denied {
                            code: "DUPLICATE_CLAIM_PROOFS",
                            detail: "multiple ken.coverage-claim-proofs/v1 entries in pinnedInput"
                                .to_owned(),
                        });
                    }
                    let parsed: CoverageClaimProofsEntry =
                        serde_json::from_value(JsonValue::Object(obj.clone())).map_err(|e| {
                            LoadFailure::Denied {
                                code: "INVALID_CLAIM_PROOFS",
                                detail: e.to_string(),
                            }
                        })?;
                    claim_proofs = Some(parsed);
                    continue;
                }
                _ => {}
            }
        }
        raw_blobs.insert(entry.sha256.as_str(), entry.bytes.as_slice());
    }

    let cut = cut_entry.ok_or_else(|| LoadFailure::Denied {
        code: "MISSING_CUT_METADATA",
        detail: "missing ken.pinned-parley-cut/v1 metadata in pinnedInput".to_owned(),
    })?;
    let mut claim_map = BTreeMap::new();
    if let Some(proofs) = claim_proofs {
        for c in proofs.claims {
            if claim_map
                .insert(
                    c.claim_id.clone(),
                    ClaimVerificationInput {
                        witness: c.witness,
                        proof: WitnessProof::from(c.proof),
                    },
                )
                .is_some()
            {
                return Err(LoadFailure::Denied {
                    code: "DUPLICATE_CLAIM_ID",
                    detail: format!(
                        "duplicate claimId {:?} in coverage claim proofs",
                        c.claim_id
                    ),
                });
            }
        }
    }
    Ok((cut, claim_map, raw_blobs))
}

fn mount_and_verify_cut(
    cut: &PinnedParleyCutEntry,
    raw_blobs_by_sha: &BTreeMap<&str, &[u8]>,
) -> Result<MemoryFilesystem, LoadFailure> {
    let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
    let mut used_shas = BTreeSet::new();
    for entry in &cut.manifest.entries {
        let Some(&blob) = raw_blobs_by_sha.get(entry.sha256.as_str()) else {
            return Err(LoadFailure::Denied {
                code: "MISSING_BRONZE_BLOB",
                detail: format!(
                    "cut manifest entry {:?} (sha256 {}) is missing from pinnedInput",
                    entry.logical_name, entry.sha256
                ),
            });
        };
        let actual_len = u64::try_from(blob.len()).unwrap_or(u64::MAX);
        if actual_len != entry.byte_len {
            return Err(LoadFailure::Denied {
                code: "BRONZE_SIZE_MISMATCH",
                detail: format!(
                    "cut entry {:?} size mismatch: expected {}, actual {}",
                    entry.logical_name, entry.byte_len, actual_len
                ),
            });
        }
        let full_path = format!("{VIRTUAL_CUT_ROOT}/{}", entry.logical_name);
        if let Some((parent, _)) = full_path.rsplit_once('/')
            && !parent.is_empty()
        {
            fs_mem
                .create_dir_all(parent, Access::Default)
                .map_err(|e| LoadFailure::Denied {
                    code: "VIRTUAL_FS_ERROR",
                    detail: e.to_string(),
                })?;
        }
        fs_mem
            .create_new(&full_path, blob, Access::Default)
            .map_err(|e| LoadFailure::Denied {
                code: "VIRTUAL_FS_ERROR",
                detail: e.to_string(),
            })?;
        used_shas.insert(entry.sha256.as_str());
    }

    for sha in raw_blobs_by_sha.keys() {
        if !used_shas.contains(sha) {
            return Err(LoadFailure::Denied {
                code: "UNREFERENCED_PINNED_INPUT",
                detail: format!(
                    "pinnedInput blob with sha256 {sha} is not referenced by the verified cut manifest"
                ),
            });
        }
    }

    verify_cut_against_inventory(&cut.inventory, &cut.manifest).map_err(|e| {
        LoadFailure::Denied {
            code: "INVENTORY_VERIFICATION_FAILED",
            detail: e.to_string(),
        }
    })?;
    Ok(fs_mem)
}

#[allow(clippy::too_many_arguments)]
fn verify_subject_bindings(
    subject: &EvidenceSubject,
    namespace: &str,
    cut_id: &str,
    resolver_version: &str,
    base_catalog_digest: &str,
    evidence_catalog_digest: &str,
    ir: &QueryIr,
    numeric_profile_digest: &str,
    scope_digest: &str,
) -> Result<(), LoadFailure> {
    if subject.provider_kind != PARLEY_PROVIDER_KIND
        || subject.namespace != namespace
        || subject.native_cut_digest != cut_id
        || subject.resolver_version != resolver_version
        || subject.catalog_digest != base_catalog_digest
        || subject.evidence_catalog_digest.as_deref() != Some(evidence_catalog_digest)
        || subject.numeric_profile_id != ir.numeric_profile
        || subject.numeric_profile_digest != numeric_profile_digest
        || subject.execution_profile != ir.execution_profile
        || subject.scope_digest != scope_digest
    {
        return Err(LoadFailure::Denied {
            code: "SUBJECT_BINDING_MISMATCH",
            detail: "coverageManifest subject disagreed with verified cut, catalog pair, profiles, or recipient scope".to_owned(),
        });
    }
    Ok(())
}

fn verify_overlay_bindings(
    overlay: &AssertionOverlay,
    cut_id: &str,
    namespace: &str,
    relation: &str,
    scope_digest: &str,
) -> Result<(), LoadFailure> {
    if overlay.provider() != PARLEY_PROVIDER_KIND
        || overlay.namespace() != namespace
        || overlay.base_cut_digest() != cut_id
        || overlay.relation() != relation
        || overlay.scope_digest() != scope_digest
    {
        return Err(LoadFailure::Denied {
            code: "OVERLAY_BINDING_MISMATCH",
            detail: "assertionOverlay bindings disagreed with verified cut, namespace, relation, or recipient scope".to_owned(),
        });
    }
    Ok(())
}

fn build_verified_segment_store(
    inventory: &AuthoritativeInventory,
    cut_manifest: &CutManifest,
    cut_id: &str,
    relation: &str,
    baseline_silver_rows: &[Row],
    source_history: &SourceHistoryInventory,
    cov_manifest: &CoverageManifest,
) -> Result<(CutBoundSegmentStore, Vec<AuthoritativeInventoryRecord>), LoadFailure> {
    let mut store = CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, &inventory.namespace, cut_id)
        .map_err(|e| LoadFailure::Denied {
        code: "SEGMENT_STORE_ERROR",
        detail: e.to_string(),
    })?;
    let seg_rows =
        rows_to_segment_rows(baseline_silver_rows).map_err(|detail| LoadFailure::Denied {
            code: "SEGMENT_ENCODE_ERROR",
            detail,
        })?;
    let bronze_digest = source_history
        .canonical_digest_hex()
        .map_err(|e| LoadFailure::Denied {
            code: "SOURCE_HISTORY_DIGEST_ERROR",
            detail: e.to_string(),
        })?;

    let mut silver_seg_digests = BTreeSet::new();
    let mut bronze_seg_digests = BTreeSet::new();
    for seg in &cov_manifest.segments {
        match seg.layer {
            Layer::Silver => {
                let (d, _) = store
                    .register_segment_rows(&seg.segment_id, seg_rows.clone())
                    .map_err(|e| LoadFailure::Denied {
                        code: "SEGMENT_STORE_ERROR",
                        detail: e.to_string(),
                    })?;
                silver_seg_digests.insert(d);
            }
            Layer::Bronze => {
                store
                    .register_verified_segment(&seg.segment_id, &bronze_digest, seg_rows.clone())
                    .map_err(|e| LoadFailure::Denied {
                        code: "SEGMENT_STORE_ERROR",
                        detail: e.to_string(),
                    })?;
                bronze_seg_digests.insert(bronze_digest.clone());
            }
            Layer::Gold => {}
        }
    }

    // Also register deterministic local-reconstruction segment IDs for rotated-trust re-admission.
    let (local_silver_digest, _) = store
        .register_segment_rows("local-reconstructed-silver", seg_rows.clone())
        .map_err(|e| LoadFailure::Denied {
            code: "SEGMENT_STORE_ERROR",
            detail: e.to_string(),
        })?;
    silver_seg_digests.insert(local_silver_digest);
    store
        .register_verified_segment("local-reconstructed-bronze", &bronze_digest, seg_rows)
        .map_err(|e| LoadFailure::Denied {
            code: "SEGMENT_STORE_ERROR",
            detail: e.to_string(),
        })?;
    bronze_seg_digests.insert(bronze_digest);

    let verified_prefixes: Vec<String> = cut_manifest
        .entries
        .iter()
        .map(|e| e.sha256.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let unrestricted = PopulationDomain {
        equalities: Vec::new(),
        key_sets: Vec::new(),
        intervals: Vec::new(),
        null_constraints: Vec::new(),
        temporal_role: None,
        unrestricted: true,
    };

    let records = vec![
        AuthoritativeInventoryRecord {
            inventory_digest: inventory.digest.clone(),
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: inventory.namespace.clone(),
            native_cut_digest: cut_id.to_owned(),
            layer: Layer::Silver,
            relation: relation.to_owned(),
            claim_kind: CompletenessKind::CompleteRelation,
            domain: unrestricted.clone(),
            verified_prefix_digests: verified_prefixes.clone(),
            resolved_segment_digests: silver_seg_digests.into_iter().collect(),
        },
        AuthoritativeInventoryRecord {
            inventory_digest: inventory.digest.clone(),
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: inventory.namespace.clone(),
            native_cut_digest: cut_id.to_owned(),
            layer: Layer::Bronze,
            relation: relation.to_owned(),
            claim_kind: CompletenessKind::ResolutionHistory,
            domain: unrestricted,
            verified_prefix_digests: verified_prefixes,
            resolved_segment_digests: bronze_seg_digests.into_iter().collect(),
        },
    ];
    Ok((store, records))
}

#[allow(clippy::too_many_arguments)]
fn admit_under_current_authority(
    inputs: &EvaluatedInputs,
    variant: &OperationFootprintVariant,
    include_source_history: bool,
    policy: &RecipientVerifyPolicy,
    auth: &CheckedAuthorization,
    solver_config: &CoverageSolverConfig,
    verifier: &OfflineTrustVerifier,
    current_trust_digest: &str,
) -> Result<(OperationAdmissionToken, bool), (&'static str, String)> {
    let field_types = field_types_from_catalog(&inputs.base_catalog, &inputs.relation)
        .map_err(|detail| ("INVALID_RELATION_SCHEMA", detail))?;
    let disjoint = BTreeSet::new();
    let direct_req = OperationAdmissionRequest {
        ir: &inputs.ir,
        variant,
        catalog: &inputs.catalog_meta,
        catalog_pair: &inputs.catalog_pair,
        field_types: &field_types,
        evidence: OperationEvidenceBundle::SingleSubject {
            manifest: &inputs.bundle_coverage_manifest,
            claim_inputs: &inputs.bundle_claim_inputs,
            content_adapter: &inputs.segment_store,
            source_history: include_source_history.then_some(&inputs.source_history),
        },
        trust_snapshot: &policy.current_trust_snapshot,
        authorization: auth,
        evaluation_time: policy.evaluation_time,
        live_revocation_verified: false,
        disjointness_evidence: &[],
        required_disjointness_fields: &disjoint,
        footprint_limits: FootprintLimits::DEFAULT,
        domain_budget: DomainBudget::DEFAULT,
        solver_config,
    };

    let direct_err = match admit_operation(&direct_req, verifier) {
        OperationAdmissionOutcome::Admitted(tok) => return Ok((*tok, false)),
        OperationAdmissionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
            ..
        }
        | OperationAdmissionOutcome::Rejected {
            reason,
            disclosure_policy,
            ..
        } => (
            reason.code(),
            reason.to_consumer_diagnostic(disclosure_policy).message,
        ),
    };

    // If recipient configured an authorized local reconstructor and the bundle's claims
    // were bound to a different historical trust snapshot, re-admit via fresh local
    // reconstruction under the recipient's current trust snapshot.
    let Some(reconstructor) = policy.local_reconstructor.as_ref() else {
        return Err(direct_err);
    };
    let witnesses_pinned_elsewhere = inputs.bundle_claim_inputs.values().any(|ci| {
        ci.witness.authority_ref.trust_snapshot_digest.as_deref() != Some(current_trust_digest)
    });
    if !witnesses_pinned_elsewhere {
        return Err(direct_err);
    }

    let (local_manifest, local_claims) =
        build_local_reconstructed_coverage(inputs, policy, reconstructor, current_trust_digest)
            .map_err(|detail| ("LOCAL_RECONSTRUCTION_FAILED", detail))?;
    let local_req = OperationAdmissionRequest {
        evidence: OperationEvidenceBundle::SingleSubject {
            manifest: &local_manifest,
            claim_inputs: &local_claims,
            content_adapter: &inputs.segment_store,
            source_history: include_source_history.then_some(&inputs.source_history),
        },
        ..direct_req
    };
    match admit_operation(&local_req, verifier) {
        OperationAdmissionOutcome::Admitted(tok) => Ok((*tok, true)),
        OperationAdmissionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
            ..
        }
        | OperationAdmissionOutcome::Rejected {
            reason,
            disclosure_policy,
            ..
        } => Err((
            reason.code(),
            reason.to_consumer_diagnostic(disclosure_policy).message,
        )),
    }
}

#[allow(clippy::too_many_lines)]
fn build_local_reconstructed_coverage(
    inputs: &EvaluatedInputs,
    policy: &RecipientVerifyPolicy,
    local_rec: &LocalReconstructorPolicy,
    current_trust_digest: &str,
) -> Result<(CoverageManifest, BTreeMap<String, ClaimVerificationInput>), String> {
    let silver_rec = inputs
        .inventory_records
        .iter()
        .find(|r| r.layer == Layer::Silver)
        .ok_or_else(|| "missing Silver authoritative inventory record".to_owned())?;
    let bronze_rec = inputs
        .inventory_records
        .iter()
        .find(|r| r.layer == Layer::Bronze)
        .ok_or_else(|| "missing Bronze authoritative inventory record".to_owned())?;
    let silver_digest = silver_rec
        .resolved_segment_digests
        .first()
        .ok_or_else(|| "missing Silver segment digest".to_owned())?
        .clone();
    let bronze_digest = bronze_rec
        .resolved_segment_digests
        .first()
        .ok_or_else(|| "missing Bronze segment digest".to_owned())?
        .clone();

    let schema = relation_schema_from_catalog(&inputs.base_catalog, &inputs.relation)?;
    let grain = inputs
        .catalog_meta
        .get(&inputs.relation)
        .map_or_else(|| vec!["group".to_owned()], |m| m.grain.clone());
    let unrestricted = PopulationDomain {
        equalities: Vec::new(),
        key_sets: Vec::new(),
        intervals: Vec::new(),
        null_constraints: Vec::new(),
        temporal_role: None,
        unrestricted: true,
    };

    let build_one = |wid: &str,
                     layer: Layer,
                     claim_kind: CompletenessKind,
                     content_digest: &str,
                     rec: &AuthoritativeInventoryRecord|
     -> Result<(String, ClaimVerificationInput), String> {
        let mut w = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: wid.to_owned(),
            subject: inputs.bundle_coverage_manifest.subject.clone(),
            layer,
            relation: inputs.relation.clone(),
            claim_kind,
            domain: unrestricted.clone(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![content_digest.to_owned()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Reconstructed,
                issuer_id: local_rec.issuer_id.clone(),
                verifier_profile_id: local_rec.verifier_profile_id.clone(),
                trust_snapshot_digest: Some(current_trust_digest.to_owned()),
                valid_from: Some(policy.current_trust_snapshot.valid_from.clone()),
                valid_until: Some(policy.current_trust_snapshot.valid_until.clone()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let wd = witness_digest_hex(&w).map_err(|e| e.to_string())?;
        w.witness_digest = Some(wd.clone());
        let resolved_digests = vec![content_digest.to_owned()];
        let proof = OfflineTrustVerifier::build_reconstruction_proof(
            &w,
            current_trust_digest,
            &policy.audience,
            &rec.inventory_digest,
            &rec.verified_prefix_digests,
            &resolved_digests,
        )
        .map_err(|e| e.to_string())?;
        Ok((
            wd,
            ClaimVerificationInput {
                witness: w,
                proof: WitnessProof::LocalReconstruction(proof),
            },
        ))
    };

    let (silver_wd, silver_ci) = build_one(
        "wit-local-silver",
        Layer::Silver,
        CompletenessKind::CompleteRelation,
        &silver_digest,
        silver_rec,
    )?;
    let (bronze_wd, bronze_ci) = build_one(
        "wit-local-bronze",
        Layer::Bronze,
        CompletenessKind::ResolutionHistory,
        &bronze_digest,
        bronze_rec,
    )?;

    let mut manifest = CoverageManifest {
        format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
        subject: inputs.bundle_coverage_manifest.subject.clone(),
        segments: vec![
            SegmentDescriptor {
                segment_id: "local-reconstructed-silver".to_owned(),
                layer: Layer::Silver,
                relation: inputs.relation.clone(),
                grain: grain.clone(),
                fields: schema.fields.clone(),
                domain: unrestricted.clone(),
                temporal_axis: None,
                completeness_kind: CompletenessKind::CompleteRelation,
                content_ref: ContentRef::Local {
                    content_digest: silver_digest,
                    byte_length: 1,
                },
            },
            SegmentDescriptor {
                segment_id: "local-reconstructed-bronze".to_owned(),
                layer: Layer::Bronze,
                relation: inputs.relation.clone(),
                grain,
                fields: schema.fields,
                domain: unrestricted,
                temporal_axis: None,
                completeness_kind: CompletenessKind::ResolutionHistory,
                content_ref: ContentRef::Local {
                    content_digest: bronze_digest,
                    byte_length: 1,
                },
            },
        ],
        coverage_claims: vec![
            CoverageClaim {
                claim_id: "claim-local-silver".to_owned(),
                segment_id: "local-reconstructed-silver".to_owned(),
                witness_digest: Some(silver_wd),
                establishment_kind: EstablishmentKind::Reconstructed,
            },
            CoverageClaim {
                claim_id: "claim-local-bronze".to_owned(),
                segment_id: "local-reconstructed-bronze".to_owned(),
                witness_digest: Some(bronze_wd),
                establishment_kind: EstablishmentKind::Reconstructed,
            },
        ],
        issuer_id: local_rec.issuer_id.clone(),
        verifier_profile_id: local_rec.verifier_profile_id.clone(),
        manifest_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    manifest.manifest_digest = Some(manifest_digest_hex(&manifest).map_err(|e| e.to_string())?);
    let claims = BTreeMap::from([
        ("claim-local-silver".to_owned(), silver_ci),
        ("claim-local-bronze".to_owned(), bronze_ci),
    ]);
    Ok((manifest, claims))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn replay_branch_isolated(
    fs_mem: &MemoryFilesystem,
    inputs: &EvaluatedInputs,
    schema: &BranchRelationSchema,
    branch_token: &OperationAdmissionToken,
    replayed_baseline_receipt: &DerivationReceipt,
    baseline_silver_rows: &[Row],
    replayed_baseline_rows: &[Row],
    policy: &RecipientVerifyPolicy,
) -> Result<EvaluatedBranchOutput, VerificationFailure> {
    let overlay = inputs.overlay.as_ref().ok_or_else(|| VerificationFailure {
        section: "replay".to_owned(),
        code: "MISSING_OVERLAY".to_owned(),
        detail: "missing validated assertionOverlay".to_owned(),
    })?;
    let overlay_digest = inputs
        .overlay_digest
        .as_ref()
        .ok_or_else(|| VerificationFailure {
            section: "replay".to_owned(),
            code: "MISSING_OVERLAY".to_owned(),
            detail: "missing assertionOverlay digest".to_owned(),
        })?;

    let scenario_req = ScenarioResolutionRequest {
        inventory: &inputs.inventory,
        manifest: &inputs.cut_manifest,
        relation: &inputs.relation,
        authorization_scope: &policy.authorization_scope,
        overlay,
        admission_token: Some(branch_token),
        source_history: Some(&inputs.source_history),
        disclosure_policy: policy.disclosure_policy,
        budget: policy.scenario_budget,
    };
    let resolved = match resolve_parley_scenario(fs_mem, VIRTUAL_CUT_ROOT, &scenario_req) {
        ScenarioResolutionOutcome::Resolved(r) => r,
        ScenarioResolutionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
        } => {
            return Err(VerificationFailure {
                section: "replay".to_owned(),
                code: "SCENARIO_REQUIRES_EVIDENCE".to_owned(),
                detail: reason.to_consumer_diagnostic(disclosure_policy).message,
            });
        }
        ScenarioResolutionOutcome::Rejected {
            reason,
            disclosure_policy,
        } => {
            return Err(VerificationFailure {
                section: "replay".to_owned(),
                code: "SCENARIO_REJECTED".to_owned(),
                detail: reason.to_consumer_diagnostic(disclosure_policy).message,
            });
        }
    };

    let mut tracker = ExactTracker::new(policy.exact_budget);
    let branch_silver_rows = decode_silver_rows(
        &resolved.branch_rows,
        schema,
        &mut tracker,
        &inputs.exec_ctx,
    )
    .map_err(|e| VerificationFailure {
        section: "replay".to_owned(),
        code: "BRANCH_SILVER_DECODE_FAILED".to_owned(),
        detail: e.to_string(),
    })?;

    let branch_provider = BranchCutProvider::for_counterfactual_branch(
        &inputs.cut_id,
        overlay.scenario_id(),
        overlay_digest,
        &inputs.relation,
        branch_silver_rows.clone(),
    );
    let branch_rows = execute_with_budget(
        &inputs.plan,
        &inputs.ir,
        &branch_provider,
        &inputs.exec_ctx,
        policy.exact_budget,
    )
    .map_err(|e| VerificationFailure {
        section: "replay".to_owned(),
        code: "BRANCH_EXECUTION_FAILED".to_owned(),
        detail: e.to_string(),
    })?;

    let result_digest =
        canonical_result_digest_hex(&branch_rows).map_err(|e| VerificationFailure {
            section: "replay".to_owned(),
            code: "BRANCH_RESULT_DIGEST_FAILED".to_owned(),
            detail: e.to_string(),
        })?;
    let trace = BranchTraceRecord::from_resolution_trace(&resolved.trace).map_err(|e| {
        VerificationFailure {
            section: "replay".to_owned(),
            code: "BRANCH_TRACE_FAILED".to_owned(),
            detail: e.to_string(),
        }
    })?;
    let trace_digest =
        compute_branch_trace_digest_hex(&trace).map_err(|e| VerificationFailure {
            section: "replay".to_owned(),
            code: "BRANCH_TRACE_DIGEST_FAILED".to_owned(),
            detail: e.to_string(),
        })?;
    let lineage =
        BranchLineageRecord::from_rows(&branch_rows).map_err(|e| VerificationFailure {
            section: "replay".to_owned(),
            code: "BRANCH_LINEAGE_FAILED".to_owned(),
            detail: e.to_string(),
        })?;
    let lineage_digest =
        compute_branch_lineage_digest_hex(&lineage).map_err(|e| VerificationFailure {
            section: "replay".to_owned(),
            code: "BRANCH_LINEAGE_DIGEST_FAILED".to_owned(),
            detail: e.to_string(),
        })?;

    let branch_lineage_refs: Vec<String> = branch_rows
        .iter()
        .flat_map(|r| r.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let baseline_input_count = baseline_silver_rows.len();
    let branch_input_count = branch_silver_rows.len();
    let baseline_output_count = replayed_baseline_rows.len();
    let branch_output_count = branch_rows.len();

    let executed = ExecutedBranch {
        is_counterfactual: true,
        scenario_id: resolved.scenario_id,
        overlay_digest: overlay_digest.clone(),
        base_cut_id: inputs.cut_id.clone(),
        inventory_digest: inputs.inventory.digest.clone(),
        baseline_receipt: replayed_baseline_receipt.clone(),
        baseline_silver_rows: baseline_silver_rows.to_vec(),
        baseline_rows: replayed_baseline_rows.to_vec(),
        branch_silver_rows,
        branch_rows,
        branch_result_digest: result_digest.clone(),
        branch_lineage_refs,
        resolution_trace: resolved.trace,
        plan_trace: trace_query_plan(&inputs.ir.root),
        counts: ken_exec::BranchExecutionCounts {
            baseline_executions: 1,
            baseline_provider_scans: 1,
            branch_executions: 1,
            branch_provider_scans: 1,
            baseline_input_rows: baseline_input_count,
            branch_input_rows: branch_input_count,
            baseline_output_rows: baseline_output_count,
            branch_output_rows: branch_output_count,
        },
    };

    Ok(EvaluatedBranchOutput {
        executed,
        trace,
        trace_digest,
        lineage,
        lineage_digest,
        result_digest,
    })
}

fn failed_coverage_output(
    current_trust_digest: String,
    operation_kind: String,
    code: &'static str,
    detail: &str,
) -> IsolatedEvaluationOutput {
    IsolatedEvaluationOutput {
        coverage_facts: CoverageFacts {
            status: SectionStatus::Failed,
            current_trust_snapshot_digest: current_trust_digest,
            current_decision_digest: None,
            baseline_decision_digest: None,
            footprint_digest: None,
            manifest_digest: None,
            operation_kind,
            used_local_reconstruction: false,
            failures: vec![VerificationFailure {
                section: "coverage".to_owned(),
                code: code.to_owned(),
                detail: detail.to_owned(),
            }],
        },
        inputs: None,
        primary_token: None,
        baseline_silver_rows: Vec::new(),
        replayed_baseline_rows: Vec::new(),
        replayed_baseline_receipt: None,
        replayed_baseline_lineage: None,
        replayed_baseline_result_digest: None,
        replayed_baseline_lineage_digest: None,
        branch: None,
        replay_failure: None,
    }
}

fn extract_scan_relation(node: &QueryNode) -> &RelationRef {
    match node {
        QueryNode::Scan { relation } => relation,
        QueryNode::Filter { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => extract_scan_relation(input),
    }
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

pub(crate) fn field_types_from_catalog(
    catalog: &CatalogV2,
    relation: &str,
) -> Result<BTreeMap<(String, String), SemanticType>, String> {
    let schema = relation_schema_from_catalog(catalog, relation)?;
    Ok(schema
        .fields
        .into_iter()
        .map(|f| ((relation.to_owned(), f.field_id), f.semantic_type))
        .collect())
}

pub(crate) fn relation_schema_from_catalog(
    catalog: &CatalogV2,
    relation: &str,
) -> Result<BranchRelationSchema, String> {
    let rel = catalog
        .relations
        .iter()
        .find(|r| r.name == relation)
        .ok_or_else(|| format!("relation {relation:?} not found in baseCatalog"))?;
    if rel.layer != RelationLayer::Silver {
        return Err(format!(
            "relation {relation:?} must have Silver layer, found {:?}",
            rel.layer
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

fn parse_physical_type(raw: &str) -> Result<SemanticType, String> {
    match raw {
        "String" | "Text" | "Date" => Ok(SemanticType::String),
        "Int64" | "ExactInt" | "Integer" => Ok(SemanticType::ExactInt),
        "Rational" | "ExactRational" => Ok(SemanticType::ExactRational),
        "Float64" | "Binary64Finite" | "Float" => Ok(SemanticType::Binary64Finite),
        "Bool" | "Boolean" => Ok(SemanticType::Bool),
        "Timestamp" => Ok(SemanticType::Timestamp),
        other => Err(format!("unsupported catalog physicalType {other:?}")),
    }
}

pub(crate) fn rows_to_segment_rows(rows: &[Row]) -> Result<Vec<SegmentRow>, String> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut values = BTreeMap::new();
        for (k, v) in &row.fields {
            let cv = match v {
                Value::Null => CanonicalValue::Null,
                Value::Bool(b) => CanonicalValue::Bool(*b),
                Value::String(s) => CanonicalValue::String(s.clone()),
                Value::ExactInt(i) => CanonicalValue::ExactInt(
                    ken_canon::ExactInt::parse(&i.to_canonical_string())
                        .map_err(|e| e.to_string())?,
                ),
                Value::ExactRational(r) => {
                    let num = r
                        .num_string()
                        .parse::<i128>()
                        .map_err(|e| format!("rational numerator out of i128: {e}"))?;
                    let den = r
                        .den_string()
                        .parse::<i128>()
                        .map_err(|e| format!("rational denominator out of i128: {e}"))?;
                    CanonicalValue::ExactRational(
                        ken_canon::ExactRational::from_i128(num, den).map_err(|e| e.to_string())?,
                    )
                }
                Value::Binary64Finite(f) => CanonicalValue::Binary64Finite(*f),
            };
            values.insert(k.clone(), cv);
        }
        out.push(SegmentRow { values });
    }
    Ok(out)
}
