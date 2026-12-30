//! Stateful trusted reader session (`RFC 13` §5, `PR08`, `T13`).
//!
//! Imports checked `.ken` or `.html` carriers strictly as data (zero viewer script
//! or WASM execution), pins the verified original investigation immutably, compares
//! against locally authorized Parley-vous sources, mints separate fresh-cut
//! investigations on source advances without mutating the original carrier, and
//! maintains an append-only, redacted source status transcript.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ken_bundle::{
    BundleEntryInputV2, BundleKindV2, BundleRoleV2, EntryResolutionV2, PortableBundleV2,
    encode_carrier_v2, export_bundle_v2,
};
use ken_canon::canonicalize_value_jcs;
use ken_compiler::containment::{
    ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget,
};
use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{
    AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
    CompletenessKind, ContentRef, CoverageClaim, CoverageManifest, CoverageWitness,
    DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits, EvidenceSubject,
    ObservationKind, PopulationDomain, SegmentDescriptor, WitnessCheckResult, manifest_digest_hex,
    witness_digest_hex,
};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::operations::{
    OperationAdmissionOutcome, OperationAdmissionRequest, OperationEvidenceBundle,
    OperationFootprintVariant, admit_operation,
};
use ken_compiler::trust::{
    AuthoritativeInventoryRecord, OfflineTrustVerifier, WitnessProof, trust_snapshot_digest_hex,
};
use ken_compiler::{AdmittedPlan, Layer};
use ken_delta::{
    BranchLineageRecord, canonical_branch_lineage_jcs, compute_branch_lineage_digest_hex,
    explain_silver_delta,
};
use ken_exec::{
    BranchCutProvider, DerivationReceipt, ExecutionMetadata, Row, decode_silver_rows,
    emit_derivation_receipt, execute_with_budget,
};
use ken_history::{
    PARLEY_PROVIDER_KIND, build_source_history_inventory_from_cut,
    pin_authoritative_inventory_from_manifest, resolve_verified_cut, scan_verified_cut_with_limit,
};
use ken_numeric::ExactTracker;
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, UnixNanos};

use crate::reader::config::{
    LocalProviderConfig, is_local_source_authorized, validate_local_provider_config,
};
use crate::reader::port::{ParleyLiveSnapshot, ParleySourceError, ParleySourcePort};
use crate::reader::{
    CONNECTED_READ_REPORT_VERSION, ConnectedReadLimits, ConnectedReadReport, CutDeltaSummary,
    FreshCutInvestigation, PinnedInvestigationSummary, ReaderError, SourceCheckTranscriptEntry,
    SourceComparisonFacts, SourceStatus,
};
use crate::verify::evaluator::{
    EvaluatedInputs, build_checked_authorization, build_offline_verifier, field_types_from_catalog,
    relation_schema_from_catalog, rows_to_segment_rows,
};
use crate::verify::io::read_regular_file_bounded;
#[cfg(unix)]
use crate::verify::io::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};
use crate::verify::wire::{
    COVERAGE_CLAIM_PROOFS_FORMAT, CoverageClaimProofEntry, CoverageClaimProofsEntry,
    PINNED_PARLEY_CUT_FORMAT, PinnedParleyCutEntry, WireWitnessProof,
    encode_rows_to_expected_result,
};
use crate::verify::{
    CarrierFormat, LocalReconstructorPolicy, RecipientVerifyPolicy,
    verify_carrier_bytes_with_output,
};

/// Virtual mount root used for in-memory fresh-cut resolution.
const VIRTUAL_FRESH_ROOT: &str = "/fresh";

/// Authority identifier recorded on locally reconstructed fresh-cut inventories.
const FRESH_LOCAL_INVENTORY_AUTHORITY: &str = "parley-vous.local-reader/v1";

/// Semantic input blobs preserved from the verified pinned bundle to assemble a clean,
/// credential-free separate fresh-cut `.ken` v2 bundle on source advances.
struct SemanticTemplateBlobs {
    query: Vec<u8>,
    base_catalog: Vec<u8>,
    evidence_catalog: Vec<u8>,
    numeric_profile: Vec<u8>,
    execution_profile: Vec<u8>,
    resolution_profile: Option<Vec<u8>>,
}

/// Stateful trusted reader session pinning one verified investigation across multiple
/// local source comparison checks (`RFC 13` §5, `PR08`, `T13`).
///
/// The pinned investigation summary and verified inputs are strictly immutable after
/// construction; live comparisons never overwrite or mutate them.
pub struct TrustedReaderSession {
    pinned_summary: PinnedInvestigationSummary,
    inputs: EvaluatedInputs,
    pinned_baseline_silver_rows: Vec<Row>,
    pinned_baseline_receipt: DerivationReceipt,
    pinned_baseline_result_digest: String,
    pinned_baseline_lineage_digest: String,
    template_blobs: SemanticTemplateBlobs,
    policy: RecipientVerifyPolicy,
    limits: ConnectedReadLimits,
    transcript: Vec<SourceCheckTranscriptEntry>,
    last_fresh_carrier_bytes: Option<Vec<u8>>,
}

impl std::fmt::Debug for TrustedReaderSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedReaderSession")
            .field(
                "pinned_artifact_digest",
                &self.pinned_summary.artifact_digest,
            )
            .field("pinned_cut_id", &self.pinned_summary.pinned_cut_id)
            .field("transcript_len", &self.transcript.len())
            .field(
                "has_last_fresh_carrier",
                &self.last_fresh_carrier_bytes.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl TrustedReaderSession {
    /// Imports and verifies a `.ken` or `.html` carrier strictly as data (zero viewer
    /// script or WASM execution, zero live source access).
    ///
    /// Refuses any carrier that fails offline verification (`UncheckedCarrierRefused`).
    ///
    /// # Errors
    ///
    /// Returns [`ReaderError`] when carrier extraction, policy validation, or offline
    /// verification fails.
    pub fn open_carrier_bytes(
        bytes: &[u8],
        format: CarrierFormat,
        policy: &RecipientVerifyPolicy,
        require_historical_trust: bool,
        limits: ConnectedReadLimits,
    ) -> Result<Self, ReaderError> {
        let (report, eval, bundle) =
            verify_carrier_bytes_with_output(bytes, format, policy, limits.verify)?;
        if !report.passed(require_historical_trust) {
            return Err(ReaderError::UncheckedCarrierRefused);
        }

        let inputs = eval.inputs.ok_or(ReaderError::UncheckedCarrierRefused)?;
        let baseline_receipt = eval
            .replayed_baseline_receipt
            .ok_or(ReaderError::UncheckedCarrierRefused)?;
        let baseline_result_digest = eval
            .replayed_baseline_result_digest
            .ok_or(ReaderError::UncheckedCarrierRefused)?;
        let baseline_lineage_digest = eval
            .replayed_baseline_lineage_digest
            .ok_or(ReaderError::UncheckedCarrierRefused)?;

        let pinned_result_digest = report
            .facts
            .replay
            .replayed_result_digest
            .clone()
            .unwrap_or_else(|| baseline_result_digest.clone());
        let pinned_lineage_digest = report
            .facts
            .replay
            .replayed_lineage_digest
            .clone()
            .unwrap_or_else(|| baseline_lineage_digest.clone());

        let template_blobs = extract_semantic_template_blobs(&bundle)?;

        let pinned_summary = PinnedInvestigationSummary {
            artifact_digest: report.facts.byte_integrity.artifact_digest.clone(),
            carrier_sha256: report.facts.byte_integrity.carrier_sha256.clone(),
            carrier_envelope: report.carrier_envelope.clone(),
            bundle_kind: report.facts.byte_integrity.bundle_kind,
            parent_artifact_digest: report.facts.byte_integrity.parent_artifact_digest.clone(),
            pinned_cut_id: inputs.cut_id.clone(),
            pinned_cut_manifest_digest: inputs.cut_manifest.digest.clone(),
            pinned_result_digest,
            pinned_lineage_digest,
            offline_verification: report,
        };

        Ok(Self {
            pinned_summary,
            inputs,
            pinned_baseline_silver_rows: eval.baseline_silver_rows,
            pinned_baseline_receipt: baseline_receipt,
            pinned_baseline_result_digest: baseline_result_digest,
            pinned_baseline_lineage_digest: baseline_lineage_digest,
            template_blobs,
            policy: policy.clone(),
            limits,
            transcript: Vec::new(),
            last_fresh_carrier_bytes: None,
        })
    }

    /// Imports and verifies a `.ken` or `.html` carrier file from disk under
    /// `O_NOFOLLOW | O_NONBLOCK` and bounded limits (strictly read-only).
    ///
    /// # Errors
    ///
    /// Returns [`ReaderError`] when file reading or offline verification fails.
    pub fn open_carrier_path(
        path: &Path,
        format: CarrierFormat,
        policy: &RecipientVerifyPolicy,
        require_historical_trust: bool,
        limits: ConnectedReadLimits,
    ) -> Result<Self, ReaderError> {
        let max_bytes = match format {
            CarrierFormat::Ken => limits.verify.bundle.max_carrier_bytes,
            CarrierFormat::Html | CarrierFormat::Auto => limits
                .verify
                .html
                .max_document_bytes
                .max(limits.verify.bundle.max_carrier_bytes),
        };
        let bytes = read_regular_file_bounded(path, max_bytes, "carrier_file_bytes")?;
        Self::open_carrier_bytes(&bytes, format, policy, require_historical_trust, limits)
    }

    /// Borrows the immutable pinned investigation summary.
    #[must_use]
    pub const fn pinned(&self) -> &PinnedInvestigationSummary {
        &self.pinned_summary
    }

    /// Borrows the append-only source status transcript for this session.
    #[must_use]
    pub fn transcript(&self) -> &[SourceCheckTranscriptEntry] {
        &self.transcript
    }

    /// Returns the last freshly computed separate `.ken` v2 carrier bytes (present
    /// strictly when the most recent comparison reported [`SourceStatus::Advanced`]).
    #[must_use]
    pub fn last_fresh_carrier_bytes(&self) -> Option<&[u8]> {
        self.last_fresh_carrier_bytes.as_deref()
    }

    /// Produces an offline-only report without consulting any live source.
    #[must_use]
    pub fn offline_report(&mut self) -> ConnectedReadReport {
        self.last_fresh_carrier_bytes = None;
        let reason = "offline-only mode; no local source provider configured".to_owned();
        self.record_and_build_report(SourceStatus::OfflineOnly, false, reason, None)
    }

    /// Compares the pinned investigation against a locally configured Parley-vous source
    /// through `port` without ever mutating the pinned investigation.
    ///
    /// # Errors
    ///
    /// Returns [`ReaderError::InvalidProviderConfig`] if `config` fails structural validation.
    pub fn compare_with_source(
        &mut self,
        config: &LocalProviderConfig,
        port: &dyn ParleySourcePort,
    ) -> Result<ConnectedReadReport, ReaderError> {
        validate_local_provider_config(config)?;
        // Always clear any prior fresh carrier bytes so stale advanced state can never persist.
        self.last_fresh_carrier_bytes = None;

        // Gate 1: Authorize local access BEFORE touching the provider port!
        if !is_local_source_authorized(
            config,
            &self.inputs.inventory.namespace,
            &self.inputs.relation,
            &self.policy.authorization_scope,
        ) {
            let reason = "local authority denied access to configured source".to_owned();
            return Ok(self.record_and_build_report(SourceStatus::Denied, false, reason, None));
        }

        // Gate 2: Compare the pinned cut against the live source FIRST via the port.
        let snapshot = match port.inspect_against_pinned(&self.inputs.cut_manifest, self.limits) {
            Ok(snap) => snap,
            Err(ParleySourceError::Disconnected { .. }) => {
                let reason = "configured local source is unavailable or disconnected".to_owned();
                return Ok(self.record_and_build_report(
                    SourceStatus::Disconnected,
                    false,
                    reason,
                    None,
                ));
            }
            Err(ParleySourceError::Diverged { code, .. }) => {
                let reason = format!("live source diverged from pinned cut ({code})");
                return Ok(self.record_and_build_report(
                    SourceStatus::Diverged,
                    false,
                    reason,
                    None,
                ));
            }
            Err(ParleySourceError::LimitExceeded {
                kind,
                limit,
                actual,
            }) => {
                let reason =
                    format!("live source exceeded resource limit {kind} ({actual} > {limit})");
                return Ok(self.record_and_build_report(
                    SourceStatus::Diverged,
                    false,
                    reason,
                    None,
                ));
            }
        };

        Ok(self.classify_and_evaluate_snapshot(&snapshot))
    }

    fn classify_and_evaluate_snapshot(
        &mut self,
        snapshot: &ParleyLiveSnapshot,
    ) -> ConnectedReadReport {
        // Mount verified live bytes into an isolated in-memory filesystem for deterministic scan.
        let fs_live = match mount_live_files_in_memory(&snapshot.live_files) {
            Ok(f) => f,
            Err(detail) => {
                let reason = format!("live source mount failed ({detail})");
                return self.record_and_build_report(SourceStatus::Diverged, false, reason, None);
            }
        };

        let Ok(pinned_scanned) = scan_verified_cut_with_limit(
            &fs_live,
            VIRTUAL_FRESH_ROOT,
            &self.inputs.cut_manifest,
            self.limits.max_source_records,
        ) else {
            let reason =
                "pinned cut prefix failed deterministic scan against live source".to_owned();
            return self.record_and_build_report(SourceStatus::Diverged, false, reason, None);
        };

        let Ok(fresh_scanned) = scan_verified_cut_with_limit(
            &fs_live,
            VIRTUAL_FRESH_ROOT,
            &snapshot.live_manifest,
            self.limits.max_source_records,
        ) else {
            let reason = "live source failed deterministic cut scan".to_owned();
            return self.record_and_build_report(SourceStatus::Diverged, false, reason, None);
        };

        // Exact match check: pinned prefix intact with zero appended bytes and zero new files.
        // If zero bytes were appended and zero new files were added, cut identity and manifest
        // digest must match the pinned cut; any mismatch is divergence, never an advance.
        if snapshot.appended_bytes_on_pinned_files == 0 && snapshot.new_file_count == 0 {
            if fresh_scanned.cut_id == self.pinned_summary.pinned_cut_id
                && snapshot.live_manifest.digest == self.pinned_summary.pinned_cut_manifest_digest
            {
                let reason = "local authorized source matches the pinned investigation cut exactly"
                    .to_owned();
                return self.record_and_build_report(SourceStatus::Matched, true, reason, None);
            }
            let reason = "live source diverged from pinned cut without appended bytes or new files (ZERO_APPEND_DIVERGENCE)".to_owned();
            return self.record_and_build_report(SourceStatus::Diverged, false, reason, None);
        }

        // Source advanced cleanly beyond the verified pinned prefix: compute a separate
        // fresh-cut investigation under current local authority without mutating pinned state.
        match self.evaluate_fresh_advance(
            &fs_live,
            snapshot,
            pinned_scanned.records.len(),
            &fresh_scanned,
        ) {
            Ok((fresh_investigation, fresh_ken_bytes)) => {
                self.last_fresh_carrier_bytes = Some(fresh_ken_bytes);
                let reason =
                    "local source verified pinned prefix and advanced with appended events; computed separate fresh-cut investigation"
                        .to_owned();
                self.record_and_build_report(
                    SourceStatus::Advanced,
                    true,
                    reason,
                    Some(fresh_investigation),
                )
            }
            Err(FreshEvalFailure::Unauthorized) => {
                let reason =
                    "local authority cannot admit fresh cut under current trust policy".to_owned();
                self.record_and_build_report(SourceStatus::Denied, true, reason, None)
            }
            Err(FreshEvalFailure::Diverged(code)) => {
                let reason = format!("fresh cut evaluation failed ({code})");
                self.record_and_build_report(SourceStatus::Diverged, true, reason, None)
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn evaluate_fresh_advance(
        &self,
        fs_live: &MemoryFilesystem,
        snapshot: &ParleyLiveSnapshot,
        pinned_record_count: usize,
        fresh_scanned: &ken_history::ScannedCut,
    ) -> Result<(FreshCutInvestigation, Vec<u8>), FreshEvalFailure> {
        let Some(local_rec) = self.policy.local_reconstructor.as_ref() else {
            return Err(FreshEvalFailure::Unauthorized);
        };

        let fresh_resolved =
            resolve_verified_cut(fs_live, VIRTUAL_FRESH_ROOT, &snapshot.live_manifest)
                .map_err(|_| FreshEvalFailure::Diverged("FRESH_RESOLUTION_FAILED"))?;
        let schema = relation_schema_from_catalog(&self.inputs.base_catalog, &self.inputs.relation)
            .map_err(|_| FreshEvalFailure::Diverged("SCHEMA_FAILED"))?;

        let mut tracker = ExactTracker::new(self.policy.exact_budget);
        let fresh_silver_rows = decode_silver_rows(
            &fresh_resolved.rows,
            &schema,
            &mut tracker,
            &self.inputs.exec_ctx,
        )
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_SILVER_DECODE_FAILED"))?;

        let fresh_inventory = pin_authoritative_inventory_from_manifest(
            FRESH_LOCAL_INVENTORY_AUTHORITY,
            &snapshot.live_manifest,
        )
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_INVENTORY_FAILED"))?;
        let fresh_source_history = build_source_history_inventory_from_cut(
            fs_live,
            VIRTUAL_FRESH_ROOT,
            &fresh_inventory,
            &snapshot.live_manifest,
            &self.inputs.relation,
        )
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_SOURCE_HISTORY_FAILED"))?;

        let current_trust_digest = trust_snapshot_digest_hex(&self.policy.current_trust_snapshot)
            .map_err(|_| FreshEvalFailure::Unauthorized)?;

        let fresh_subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: snapshot.live_manifest.namespace.clone(),
            native_cut_digest: fresh_scanned.cut_id.clone(),
            resolver_version: self.inputs.resolver_version.clone(),
            catalog_digest: self.inputs.base_catalog_digest.clone(),
            evidence_catalog_digest: Some(self.inputs.evidence_catalog_digest.clone()),
            numeric_profile_id: self.inputs.ir.numeric_profile.clone(),
            numeric_profile_digest: self.inputs.numeric_profile_digest.clone(),
            execution_profile: self.inputs.ir.execution_profile.clone(),
            scope_digest: self.inputs.scope_binding.scope_digest().to_owned(),
        };

        let (
            fresh_seg_store,
            fresh_inv_records,
            fresh_cov_manifest,
            fresh_claims,
            fresh_proofs_wire,
        ) = build_fresh_reconstructed_coverage(
            &self.inputs,
            &self.policy,
            local_rec,
            &current_trust_digest,
            &fresh_subject,
            &fresh_inventory,
            &snapshot.live_manifest,
            &fresh_scanned.cut_id,
            &fresh_silver_rows,
            &fresh_source_history,
        )?;

        let verifier = build_offline_verifier(&self.policy.pinned_keys, &fresh_inv_records)
            .map_err(|_| FreshEvalFailure::Unauthorized)?;
        let auth = build_checked_authorization(&self.policy);
        let field_types =
            field_types_from_catalog(&self.inputs.base_catalog, &self.inputs.relation)
                .map_err(|_| FreshEvalFailure::Diverged("SCHEMA_FAILED"))?;
        let solver_config = CoverageSolverConfig {
            admission_policy_digest: self.policy.admission_policy_digest.clone(),
            trust_profile_digest: current_trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let fresh_variant = OperationFootprintVariant::ValueQuery {
            subject: fresh_subject,
            requested_observations: vec![
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ],
        };
        let disjoint = BTreeSet::new();
        let fresh_token = match admit_operation(
            &OperationAdmissionRequest {
                ir: &self.inputs.ir,
                variant: &fresh_variant,
                catalog: &self.inputs.catalog_meta,
                catalog_pair: &self.inputs.catalog_pair,
                field_types: &field_types,
                evidence: OperationEvidenceBundle::SingleSubject {
                    manifest: &fresh_cov_manifest,
                    claim_inputs: &fresh_claims,
                    content_adapter: &fresh_seg_store,
                    source_history: None,
                },
                trust_snapshot: &self.policy.current_trust_snapshot,
                authorization: &auth,
                evaluation_time: self.policy.evaluation_time,
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &solver_config,
            },
            &verifier,
        ) {
            OperationAdmissionOutcome::Admitted(tok) => *tok,
            OperationAdmissionOutcome::RequiresEvidence { .. }
            | OperationAdmissionOutcome::Rejected { .. } => {
                return Err(FreshEvalFailure::Unauthorized);
            }
        };

        let coverage_decision_digest = fresh_token
            .decision_digests()
            .first()
            .cloned()
            .ok_or(FreshEvalFailure::Diverged("MISSING_COVERAGE_DECISION"))?;

        let fresh_plan = AdmittedPlan {
            query_ir_digest: self.inputs.ir_digest.clone(),
            cut_digest: fresh_scanned.cut_id.clone(),
            catalog_digest: self.inputs.base_catalog_digest.clone(),
            obligations: Vec::new(),
        };
        let fresh_provider = BranchCutProvider::for_baseline(
            &fresh_scanned.cut_id,
            &self.inputs.relation,
            fresh_silver_rows.clone(),
        );
        let fresh_rows = execute_with_budget(
            &fresh_plan,
            &self.inputs.ir,
            &fresh_provider,
            &self.inputs.exec_ctx,
            self.policy.exact_budget,
        )
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_EXECUTION_FAILED"))?;

        let fresh_receipt = emit_derivation_receipt(
            &fresh_plan,
            &self.inputs.ir,
            &self.inputs.exec_ctx,
            &fresh_rows,
            ExecutionMetadata {
                invocation_id: "ken-trusted-reader/fresh-cut".to_owned(),
                physical_plan_id: "ken-exec/trusted-reader/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_RECEIPT_FAILED"))?;

        let fresh_lineage = BranchLineageRecord::from_rows(&fresh_rows)
            .map_err(|_| FreshEvalFailure::Diverged("FRESH_LINEAGE_FAILED"))?;
        let fresh_lineage_digest = compute_branch_lineage_digest_hex(&fresh_lineage)
            .map_err(|_| FreshEvalFailure::Diverged("FRESH_LINEAGE_DIGEST_FAILED"))?;

        let grain_owned: Vec<String> = self
            .inputs
            .catalog_meta
            .get(&self.inputs.relation)
            .map(|m| m.grain.clone())
            .unwrap_or_default();
        let grain_refs: Vec<&str> = grain_owned.iter().map(String::as_str).collect();
        let (silver_delta_digest, silver_transition_count) = match explain_silver_delta(
            &self.pinned_baseline_receipt,
            &self.pinned_baseline_silver_rows,
            &fresh_receipt,
            &fresh_silver_rows,
            &grain_refs,
        ) {
            Ok(rep) => (Some(rep.delta_digest), Some(rep.transitions.len())),
            Err(_) => (None, None),
        };

        // Build clean, self-contained, credential-free, path-free fresh `.ken` v2 bundle.
        let (fresh_bundle, fresh_ken_bytes) = self.build_fresh_carrier_v2(
            &fresh_cov_manifest,
            &fresh_inventory,
            &snapshot.live_manifest,
            &fresh_proofs_wire,
            &snapshot.live_files,
            &fresh_rows,
            &fresh_lineage,
        )?;

        let appended_record_count = fresh_scanned
            .records
            .len()
            .saturating_sub(pinned_record_count);
        let delta = CutDeltaSummary {
            pinned_cut_id: self.pinned_summary.pinned_cut_id.clone(),
            fresh_cut_id: fresh_scanned.cut_id.clone(),
            appended_bytes: snapshot.appended_bytes_on_pinned_files,
            new_file_count: snapshot.new_file_count,
            appended_record_count,
            result_changed: fresh_receipt.result_digest != self.pinned_baseline_result_digest,
            lineage_changed: fresh_lineage_digest != self.pinned_baseline_lineage_digest,
            silver_delta_digest,
            silver_transition_count,
        };

        let fresh_investigation = FreshCutInvestigation {
            artifact_digest: fresh_bundle.artifact_digest().to_owned(),
            compared_against_artifact_digest: self.pinned_summary.artifact_digest.clone(),
            cut_id: fresh_scanned.cut_id.clone(),
            cut_manifest_digest: snapshot.live_manifest.digest.clone(),
            coverage_decision_digest,
            derivation_digest: fresh_receipt.derivation_digest,
            result_digest: fresh_receipt.result_digest,
            lineage_digest: fresh_lineage_digest,
            row_count: fresh_rows.len(),
            delta,
        };

        Ok((fresh_investigation, fresh_ken_bytes))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_fresh_carrier_v2(
        &self,
        fresh_cov_manifest: &CoverageManifest,
        fresh_inventory: &ken_history::AuthoritativeInventory,
        live_manifest: &ken_history::CutManifest,
        fresh_proofs: &CoverageClaimProofsEntry,
        live_files: &BTreeMap<String, Vec<u8>>,
        fresh_rows: &[Row],
        fresh_lineage: &BranchLineageRecord,
    ) -> Result<(PortableBundleV2, Vec<u8>), FreshEvalFailure> {
        let cut_entry = PinnedParleyCutEntry {
            format: PINNED_PARLEY_CUT_FORMAT.to_owned(),
            inventory: fresh_inventory.clone(),
            manifest: live_manifest.clone(),
        };
        let expected_res = encode_rows_to_expected_result(fresh_rows)
            .map_err(|_| FreshEvalFailure::Diverged("FRESH_BUNDLE_ENCODE_FAILED"))?;
        let exp_lin_jcs = canonical_branch_lineage_jcs(fresh_lineage)
            .map_err(|_| FreshEvalFailure::Diverged("FRESH_BUNDLE_ENCODE_FAILED"))?;

        let emb = |role: BundleRoleV2, path: &str, bytes: Vec<u8>| BundleEntryInputV2::Embedded {
            role,
            path: path.to_owned(),
            bytes,
        };
        let mut entries = vec![
            emb(
                BundleRoleV2::Query,
                "query/query.ir.json",
                self.template_blobs.query.clone(),
            ),
            emb(
                BundleRoleV2::BaseCatalog,
                "catalog/base.v2.json",
                self.template_blobs.base_catalog.clone(),
            ),
            emb(
                BundleRoleV2::EvidenceCatalog,
                "catalog/evidence.v1.json",
                self.template_blobs.evidence_catalog.clone(),
            ),
            emb(
                BundleRoleV2::NumericProfile,
                "profiles/numeric.json",
                self.template_blobs.numeric_profile.clone(),
            ),
            emb(
                BundleRoleV2::ExecutionProfile,
                "profiles/execution.json",
                self.template_blobs.execution_profile.clone(),
            ),
            emb(
                BundleRoleV2::CoverageManifest,
                "evidence/coverage-manifest.json",
                encode_jcs_fresh(fresh_cov_manifest)?,
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/pinned-cut.json",
                encode_jcs_fresh(&cut_entry)?,
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/claim-proofs.json",
                encode_jcs_fresh(fresh_proofs)?,
            ),
            emb(
                BundleRoleV2::ExpectedResult,
                "expected/result.json",
                encode_jcs_fresh(&expected_res)?,
            ),
            emb(
                BundleRoleV2::ExpectedLineage,
                "expected/lineage.json",
                exp_lin_jcs.into_bytes(),
            ),
        ];

        if let Some(res_prof) = self.template_blobs.resolution_profile.as_ref() {
            entries.push(emb(
                BundleRoleV2::ResolutionProfile,
                "profiles/resolution.json",
                res_prof.clone(),
            ));
        }
        for (logical_name, raw_bytes) in live_files {
            entries.push(emb(
                BundleRoleV2::PinnedInput,
                &format!("inputs/bronze/{logical_name}"),
                raw_bytes.clone(),
            ));
        }

        let bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries,
            self.limits.verify.bundle,
        )
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_BUNDLE_EXPORT_FAILED"))?;
        let carrier_bytes = encode_carrier_v2(&bundle, self.limits.verify.bundle)
            .map_err(|_| FreshEvalFailure::Diverged("FRESH_CARRIER_ENCODE_FAILED"))?;
        Ok((bundle, carrier_bytes))
    }

    fn record_and_build_report(
        &mut self,
        source_status: SourceStatus,
        pinned_cut_verified_against_source: bool,
        reason: String,
        fresh_investigation: Option<FreshCutInvestigation>,
    ) -> ConnectedReadReport {
        let step = self.transcript.len().saturating_add(1);
        let entry = SourceCheckTranscriptEntry {
            step,
            source_status,
            pinned_artifact_digest: self.pinned_summary.artifact_digest.clone(),
            pinned_cut_id: self.pinned_summary.pinned_cut_id.clone(),
            fresh_cut_id: fresh_investigation.as_ref().map(|f| f.cut_id.clone()),
            fresh_artifact_digest: fresh_investigation
                .as_ref()
                .map(|f| f.artifact_digest.clone()),
            original_carrier_unchanged: true,
            reason: reason.clone(),
        };
        self.transcript.push(entry);

        ConnectedReadReport {
            version: CONNECTED_READ_REPORT_VERSION.to_owned(),
            pinned: self.pinned_summary.clone(),
            source_comparison: SourceComparisonFacts {
                source_status,
                pinned_cut_verified_against_source,
                original_carrier_unchanged: true,
                reason,
                fresh_investigation,
            },
            source_status_transcript: self.transcript.clone(),
        }
    }
}

enum FreshEvalFailure {
    Unauthorized,
    Diverged(&'static str),
}

fn encode_jcs_fresh<T: serde::Serialize>(val: &T) -> Result<Vec<u8>, FreshEvalFailure> {
    let json_val = serde_json::to_value(val)
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_BUNDLE_ENCODE_FAILED"))?;
    canonicalize_value_jcs(&json_val)
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_BUNDLE_ENCODE_FAILED"))
}

fn extract_semantic_template_blobs(
    bundle: &PortableBundleV2,
) -> Result<SemanticTemplateBlobs, ReaderError> {
    let get_req = |role: BundleRoleV2| -> Result<Vec<u8>, ReaderError> {
        match bundle.resolve_singleton_role(role) {
            Some(EntryResolutionV2::Embedded { bytes, .. }) => Ok(bytes.to_vec()),
            _ => Err(ReaderError::UncheckedCarrierRefused),
        }
    };
    let resolution_profile = match bundle.resolve_singleton_role(BundleRoleV2::ResolutionProfile) {
        Some(EntryResolutionV2::Embedded { bytes, .. }) => Some(bytes.to_vec()),
        _ => None,
    };
    Ok(SemanticTemplateBlobs {
        query: get_req(BundleRoleV2::Query)?,
        base_catalog: get_req(BundleRoleV2::BaseCatalog)?,
        evidence_catalog: get_req(BundleRoleV2::EvidenceCatalog)?,
        numeric_profile: get_req(BundleRoleV2::NumericProfile)?,
        execution_profile: get_req(BundleRoleV2::ExecutionProfile)?,
        resolution_profile,
    })
}

fn mount_live_files_in_memory(
    live_files: &BTreeMap<String, Vec<u8>>,
) -> Result<MemoryFilesystem, &'static str> {
    let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
    for (logical_name, bytes) in live_files {
        let full = format!("{VIRTUAL_FRESH_ROOT}/{logical_name}");
        if let Some((parent, _)) = full.rsplit_once('/')
            && !parent.is_empty()
        {
            fs_mem
                .create_dir_all(parent, Access::Default)
                .map_err(|_| "VIRTUAL_FS_MKDIR_FAILED")?;
        }
        fs_mem
            .create_new(&full, bytes, Access::Default)
            .map_err(|_| "VIRTUAL_FS_WRITE_FAILED")?;
    }
    Ok(fs_mem)
}

#[allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::too_many_lines
)]
fn build_fresh_reconstructed_coverage(
    inputs: &EvaluatedInputs,
    policy: &RecipientVerifyPolicy,
    local_rec: &LocalReconstructorPolicy,
    current_trust_digest: &str,
    fresh_subject: &EvidenceSubject,
    fresh_inventory: &ken_history::AuthoritativeInventory,
    live_manifest: &ken_history::CutManifest,
    fresh_cut_id: &str,
    fresh_silver_rows: &[Row],
    fresh_source_history: &ken_compiler::operations::SourceHistoryInventory,
) -> Result<
    (
        CutBoundSegmentStore,
        Vec<AuthoritativeInventoryRecord>,
        CoverageManifest,
        BTreeMap<String, ClaimVerificationInput>,
        CoverageClaimProofsEntry,
    ),
    FreshEvalFailure,
> {
    let mut store = CutBoundSegmentStore::new(
        PARLEY_PROVIDER_KIND,
        &fresh_inventory.namespace,
        fresh_cut_id,
    )
    .map_err(|_| FreshEvalFailure::Diverged("FRESH_SEGMENT_STORE_FAILED"))?;
    let seg_rows = rows_to_segment_rows(fresh_silver_rows)
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_SEGMENT_ENCODE_FAILED"))?;
    let (silver_digest, silver_byte_len) = store
        .register_segment_rows("fresh-local-silver", seg_rows.clone())
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_SEGMENT_STORE_FAILED"))?;
    let bronze_digest = fresh_source_history
        .canonical_digest_hex()
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_BRONZE_DIGEST_FAILED"))?;
    store
        .register_verified_segment("fresh-local-bronze", &bronze_digest, seg_rows)
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_SEGMENT_STORE_FAILED"))?;

    let verified_prefixes: Vec<String> = live_manifest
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

    let silver_rec = AuthoritativeInventoryRecord {
        inventory_digest: fresh_inventory.digest.clone(),
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: fresh_inventory.namespace.clone(),
        native_cut_digest: fresh_cut_id.to_owned(),
        layer: Layer::Silver,
        relation: inputs.relation.clone(),
        claim_kind: CompletenessKind::CompleteRelation,
        domain: unrestricted.clone(),
        verified_prefix_digests: verified_prefixes.clone(),
        resolved_segment_digests: vec![silver_digest.clone()],
    };
    let bronze_rec = AuthoritativeInventoryRecord {
        inventory_digest: fresh_inventory.digest.clone(),
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: fresh_inventory.namespace.clone(),
        native_cut_digest: fresh_cut_id.to_owned(),
        layer: Layer::Bronze,
        relation: inputs.relation.clone(),
        claim_kind: CompletenessKind::ResolutionHistory,
        domain: unrestricted.clone(),
        verified_prefix_digests: verified_prefixes,
        resolved_segment_digests: vec![bronze_digest.clone()],
    };

    let schema = relation_schema_from_catalog(&inputs.base_catalog, &inputs.relation)
        .map_err(|_| FreshEvalFailure::Diverged("SCHEMA_FAILED"))?;
    let grain = inputs
        .catalog_meta
        .get(&inputs.relation)
        .map_or_else(|| vec!["group".to_owned()], |m| m.grain.clone());

    let build_one = |claim_id: &str,
                     wid: &str,
                     layer: Layer,
                     claim_kind: CompletenessKind,
                     content_digest: &str,
                     rec: &AuthoritativeInventoryRecord|
     -> Result<
        (String, ClaimVerificationInput, CoverageClaimProofEntry),
        FreshEvalFailure,
    > {
        let mut w = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: wid.to_owned(),
            subject: fresh_subject.clone(),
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
        let wd = witness_digest_hex(&w)
            .map_err(|_| FreshEvalFailure::Diverged("FRESH_WITNESS_DIGEST_FAILED"))?;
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
        .map_err(|_| FreshEvalFailure::Diverged("FRESH_PROOF_BUILD_FAILED"))?;
        let witness_proof = WitnessProof::LocalReconstruction(proof);
        let wire = CoverageClaimProofEntry {
            claim_id: claim_id.to_owned(),
            witness: w.clone(),
            proof: WireWitnessProof::from(&witness_proof),
        };
        Ok((
            wd,
            ClaimVerificationInput {
                witness: w,
                proof: witness_proof,
            },
            wire,
        ))
    };

    let (silver_wd, silver_ci, silver_wire) = build_one(
        "claim-fresh-silver",
        "wit-fresh-local-silver",
        Layer::Silver,
        CompletenessKind::CompleteRelation,
        &silver_digest,
        &silver_rec,
    )?;
    let (bronze_wd, bronze_ci, bronze_wire) = build_one(
        "claim-fresh-bronze",
        "wit-fresh-local-bronze",
        Layer::Bronze,
        CompletenessKind::ResolutionHistory,
        &bronze_digest,
        &bronze_rec,
    )?;

    let mut manifest = CoverageManifest {
        format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
        subject: fresh_subject.clone(),
        segments: vec![
            SegmentDescriptor {
                segment_id: "fresh-local-silver".to_owned(),
                layer: Layer::Silver,
                relation: inputs.relation.clone(),
                grain: grain.clone(),
                fields: schema.fields.clone(),
                domain: unrestricted.clone(),
                temporal_axis: None,
                completeness_kind: CompletenessKind::CompleteRelation,
                content_ref: ContentRef::Local {
                    content_digest: silver_digest,
                    byte_length: silver_byte_len.max(1),
                },
            },
            SegmentDescriptor {
                segment_id: "fresh-local-bronze".to_owned(),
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
                claim_id: "claim-fresh-silver".to_owned(),
                segment_id: "fresh-local-silver".to_owned(),
                witness_digest: Some(silver_wd),
                establishment_kind: EstablishmentKind::Reconstructed,
            },
            CoverageClaim {
                claim_id: "claim-fresh-bronze".to_owned(),
                segment_id: "fresh-local-bronze".to_owned(),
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
    manifest.manifest_digest = Some(
        manifest_digest_hex(&manifest)
            .map_err(|_| FreshEvalFailure::Diverged("FRESH_MANIFEST_DIGEST_FAILED"))?,
    );

    let claims = BTreeMap::from([
        ("claim-fresh-silver".to_owned(), silver_ci),
        ("claim-fresh-bronze".to_owned(), bronze_ci),
    ]);
    let proofs_wire = CoverageClaimProofsEntry {
        format: COVERAGE_CLAIM_PROOFS_FORMAT.to_owned(),
        claims: vec![silver_wire, bronze_wire],
    };

    Ok((
        store,
        vec![silver_rec, bronze_rec],
        manifest,
        claims,
        proofs_wire,
    ))
}

/// Input file paths that fresh-cut export must never overwrite or truncate (`PR08`, `T13`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedExportInputs {
    /// Original imported carrier path, protected with
    /// [`ReaderError::ExportWouldMutateOriginalCarrier`].
    pub original_carrier_path: Option<PathBuf>,
    /// Additional configured input file paths (policy file, provider config file,
    /// configured Parley-vous source/history files), protected with
    /// [`ReaderError::ExportWouldMutateProtectedInput`].
    pub protected_input_paths: Vec<PathBuf>,
}

impl ProtectedExportInputs {
    /// Builds a protection set covering only an optional original carrier path.
    #[must_use]
    pub fn for_original_carrier(original_carrier_path: Option<&Path>) -> Self {
        Self {
            original_carrier_path: original_carrier_path.map(Path::to_path_buf),
            protected_input_paths: Vec::new(),
        }
    }

    /// Adds a configured input file path to the protected set.
    pub fn add_protected_path(&mut self, path: impl Into<PathBuf>) {
        self.protected_input_paths.push(path.into());
    }

    /// Adds all explicitly configured Parley-vous source/history file paths from `config`.
    pub fn add_provider_source_files(&mut self, config: &LocalProviderConfig) {
        self.protected_input_paths
            .extend(config.configured_file_paths());
    }
}

fn canonicalize_parent_and_name(path: &Path) -> Option<(PathBuf, OsString)> {
    let file_name = path.file_name()?.to_os_string();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canon_parent = fs::canonicalize(parent).ok()?;
    Some((canon_parent, file_name))
}

#[cfg(unix)]
fn collect_unix_identities(path: &Path) -> Vec<(u64, u64)> {
    let mut ids = Vec::new();
    if let Ok(meta) = fs::symlink_metadata(path) {
        ids.push((meta.dev(), meta.ino()));
    }
    if let Ok(meta) = fs::metadata(path) {
        let pair = (meta.dev(), meta.ino());
        if !ids.contains(&pair) {
            ids.push(pair);
        }
    }
    ids
}

/// Returns `true` if `dest_path` refers to the same path, canonical path, or existing
/// filesystem inode as `protected_path`.
#[must_use]
pub(crate) fn paths_alias(protected_path: &Path, dest_path: &Path) -> bool {
    if protected_path == dest_path {
        return true;
    }
    if let (Ok(prot_canon), Ok(dest_canon)) = (
        fs::canonicalize(protected_path),
        fs::canonicalize(dest_path),
    ) && prot_canon == dest_canon
    {
        return true;
    }
    if let (Some(prot_norm), Some(dest_norm)) = (
        canonicalize_parent_and_name(protected_path),
        canonicalize_parent_and_name(dest_path),
    ) && prot_norm == dest_norm
    {
        return true;
    }
    #[cfg(unix)]
    {
        let prot_ids = collect_unix_identities(protected_path);
        if !prot_ids.is_empty() {
            let dest_ids = collect_unix_identities(dest_path);
            if dest_ids.iter().any(|id| prot_ids.contains(id)) {
                return true;
            }
        }
    }
    false
}

/// Checks pre-open path/inode aliasing against every protected input file.
pub(crate) fn check_export_destination_not_protected(
    protected: &ProtectedExportInputs,
    dest_path: &Path,
) -> Result<(), ReaderError> {
    if let Some(orig) = protected.original_carrier_path.as_deref()
        && paths_alias(orig, dest_path)
    {
        return Err(ReaderError::ExportWouldMutateOriginalCarrier);
    }
    for input_path in &protected.protected_input_paths {
        if paths_alias(input_path, dest_path) {
            return Err(ReaderError::ExportWouldMutateProtectedInput);
        }
    }
    Ok(())
}

fn opened_file_aliases_protected(
    protected_path: &Path,
    dest_path: &Path,
    opened_meta: &fs::Metadata,
    #[cfg(unix)] pre_open_ids: &[(u64, u64)],
) -> bool {
    if paths_alias(protected_path, dest_path) {
        return true;
    }
    #[cfg(unix)]
    {
        let opened_id = (opened_meta.dev(), opened_meta.ino());
        if pre_open_ids.contains(&opened_id) {
            return true;
        }
        if collect_unix_identities(protected_path).contains(&opened_id) {
            return true;
        }
    }
    #[cfg(not(unix))]
    let _ = opened_meta;
    false
}

/// Opens `dest_path` for writing with `O_NOFOLLOW | O_NONBLOCK` on Unix and validates
/// the opened file descriptor against every protected input file BEFORE truncating.
fn open_regular_export_file(
    protected: &ProtectedExportInputs,
    dest_path: &Path,
) -> Result<File, ReaderError> {
    #[cfg(unix)]
    let orig_ids = protected
        .original_carrier_path
        .as_deref()
        .map(collect_unix_identities)
        .unwrap_or_default();
    #[cfg(unix)]
    let protected_ids: Vec<Vec<(u64, u64)>> = protected
        .protected_input_paths
        .iter()
        .map(|p| collect_unix_identities(p))
        .collect();

    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);

    let file = opts
        .open(dest_path)
        .map_err(|e| ReaderError::ExportFailed {
            detail: e.to_string(),
        })?;
    let opened_meta = file.metadata().map_err(|e| ReaderError::ExportFailed {
        detail: e.to_string(),
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(ReaderError::ExportFailed {
            detail: "opened export destination must be a regular file".to_owned(),
        });
    }

    if let Some(orig) = protected.original_carrier_path.as_deref()
        && opened_file_aliases_protected(
            orig,
            dest_path,
            &opened_meta,
            #[cfg(unix)]
            &orig_ids,
        )
    {
        return Err(ReaderError::ExportWouldMutateOriginalCarrier);
    }

    for (idx, input_path) in protected.protected_input_paths.iter().enumerate() {
        #[cfg(unix)]
        let pre_ids: &[(u64, u64)] = protected_ids.get(idx).map_or(&[], Vec::as_slice);
        #[cfg(not(unix))]
        let _ = idx;
        if opened_file_aliases_protected(
            input_path,
            dest_path,
            &opened_meta,
            #[cfg(unix)]
            pre_ids,
        ) {
            return Err(ReaderError::ExportWouldMutateProtectedInput);
        }
    }

    file.set_len(0).map_err(|e| ReaderError::ExportFailed {
        detail: e.to_string(),
    })?;
    Ok(file)
}

/// Writes exported fresh `.ken` carrier bytes to `dest_path`, refusing BEFORE opening
/// or truncating if `dest_path` aliases any file in `protected`, targets a symlink, or
/// resolves to a non-regular file (`O_NOFOLLOW | O_NONBLOCK` + post-open `is_file()` and
/// protected-input inode/path guard, `PR08`).
///
/// # Errors
///
/// Returns [`ReaderError::ExportWouldMutateOriginalCarrier`],
/// [`ReaderError::ExportWouldMutateProtectedInput`], or [`ReaderError::ExportFailed`].
pub fn export_fresh_carrier_to_path_protected(
    protected: &ProtectedExportInputs,
    dest_path: &Path,
    fresh_carrier_bytes: &[u8],
) -> Result<(), ReaderError> {
    check_export_destination_not_protected(protected, dest_path)?;

    if let Ok(meta) = fs::symlink_metadata(dest_path) {
        if meta.file_type().is_symlink() {
            return Err(ReaderError::ExportFailed {
                detail: "export destination must not be a symlink".to_owned(),
            });
        }
        if !meta.file_type().is_file() {
            return Err(ReaderError::ExportFailed {
                detail: "export destination must be a regular file".to_owned(),
            });
        }
    }

    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| ReaderError::ExportFailed {
            detail: e.to_string(),
        })?;
    }

    let mut file = open_regular_export_file(protected, dest_path)?;
    file.write_all(fresh_carrier_bytes)
        .map_err(|e| ReaderError::ExportFailed {
            detail: e.to_string(),
        })?;
    file.sync_all().map_err(|e| ReaderError::ExportFailed {
        detail: e.to_string(),
    })?;
    Ok(())
}

/// Writes exported fresh `.ken` carrier bytes to `dest_path`, refusing BEFORE writing
/// if `dest_path` aliases `original_carrier_path`, targets a symlink, or resolves to a
/// non-regular file (`O_NOFOLLOW | O_NONBLOCK` + post-open `is_file()` guard, `PR08`).
///
/// Callers with additional configured input files (policy, provider config, source files)
/// should prefer [`export_fresh_carrier_to_path_protected`].
///
/// # Errors
///
/// Returns [`ReaderError::ExportWouldMutateOriginalCarrier`] or [`ReaderError::ExportFailed`].
pub fn export_fresh_carrier_to_path(
    original_carrier_path: Option<&Path>,
    dest_path: &Path,
    fresh_carrier_bytes: &[u8],
) -> Result<(), ReaderError> {
    let protected = ProtectedExportInputs::for_original_carrier(original_carrier_path);
    export_fresh_carrier_to_path_protected(&protected, dest_path, fresh_carrier_bytes)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static EXPORT_SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let seq = EXPORT_SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-reader-session-{}-{label}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    #[test]
    fn export_fresh_carrier_writes_new_and_truncates_existing_regular_file() {
        let dir = scratch_dir("regular-file");
        let orig = dir.join("orig.ken");
        let dest = dir.join("nested").join("fresh.ken");
        fs::write(&orig, b"original-bytes").expect("write orig");

        export_fresh_carrier_to_path(Some(&orig), &dest, b"longer-initial-fresh-carrier-bytes")
            .expect("export to new regular file");
        assert_eq!(
            fs::read(&dest).expect("read dest"),
            b"longer-initial-fresh-carrier-bytes"
        );

        export_fresh_carrier_to_path(Some(&orig), &dest, b"short")
            .expect("overwrite existing regular file with shorter payload");
        assert_eq!(fs::read(&dest).expect("read truncated dest"), b"short");
        assert_eq!(fs::read(&orig).expect("orig untouched"), b"original-bytes");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn export_fresh_carrier_rejects_fifo_symlink_and_hardlink_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = scratch_dir("unix-specials");
        let orig = dir.join("orig.ken");
        let decoy = dir.join("decoy.ken");
        let link = dir.join("dest-link.ken");
        let hardlink = dir.join("dest-hardlink.ken");
        let fifo = dir.join("dest.fifo");

        fs::write(&orig, b"original-carrier").expect("write orig");
        fs::write(&decoy, b"decoy-target").expect("write decoy");
        symlink(&decoy, &link).expect("create symlink");
        fs::hard_link(&orig, &hardlink).expect("create hardlink");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let fifo_err = export_fresh_carrier_to_path(Some(&orig), &fifo, b"fresh-bytes");
        assert!(
            matches!(fifo_err, Err(ReaderError::ExportFailed { .. })),
            "FIFO export destination must fail closed without blocking, got {fifo_err:?}"
        );

        let link_err = export_fresh_carrier_to_path(Some(&orig), &link, b"fresh-bytes");
        assert!(
            matches!(link_err, Err(ReaderError::ExportFailed { .. })),
            "symlink export destination must fail closed, got {link_err:?}"
        );
        assert_eq!(fs::read(&decoy).expect("decoy untouched"), b"decoy-target");

        let hardlink_err = export_fresh_carrier_to_path(Some(&orig), &hardlink, b"mutated");
        assert!(
            matches!(
                hardlink_err,
                Err(ReaderError::ExportWouldMutateOriginalCarrier)
            ),
            "hardlink aliasing original carrier must fail closed, got {hardlink_err:?}"
        );
        assert_eq!(
            fs::read(&orig).expect("orig untouched"),
            b"original-carrier"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_export_file_enforces_nonblock_and_post_open_is_file_guard() {
        use std::process::Command;

        let dir = scratch_dir("unix-post-open");
        let fifo_no_reader = dir.join("no-reader.fifo");
        let fifo_with_reader = dir.join("with-reader.fifo");

        for p in [&fifo_no_reader, &fifo_with_reader] {
            let status = Command::new("mkfifo")
                .arg(p)
                .status()
                .expect("spawn mkfifo");
            assert!(status.success(), "mkfifo must succeed");
        }

        // 1. FIFO with no reader: O_NONBLOCK ensures open(2) fails immediately (ENXIO)
        //    rather than blocking indefinitely.
        let no_protected = ProtectedExportInputs::default();
        let no_reader_err = open_regular_export_file(&no_protected, &fifo_no_reader);
        assert!(
            matches!(no_reader_err, Err(ReaderError::ExportFailed { .. })),
            "FIFO without reader must fail immediately under O_NONBLOCK, got {no_reader_err:?}"
        );

        // 2. FIFO with an open reader (simulating a TOCTOU swap after symlink_metadata):
        //    open(2) succeeds without blocking, and post-open file.metadata()?.is_file()
        //    MUST reject the non-regular descriptor before truncating or writing.
        let _reader_fd = OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NONBLOCK)
            .open(&fifo_with_reader)
            .expect("open nonblocking FIFO reader");
        let with_reader_err = open_regular_export_file(&no_protected, &fifo_with_reader);
        assert!(
            matches!(
                with_reader_err,
                Err(ReaderError::ExportFailed { ref detail })
                    if detail.contains("regular file")
            ),
            "FIFO with reader must be rejected by post-open is_file() check, got {with_reader_err:?}"
        );

        // 3. Character device (/dev/null): open(2) succeeds, post-open is_file() MUST reject.
        let dev_null_err = open_regular_export_file(&no_protected, Path::new("/dev/null"));
        assert!(
            matches!(
                dev_null_err,
                Err(ReaderError::ExportFailed { ref detail })
                    if detail.contains("regular file")
            ),
            "/dev/null must be rejected by post-open is_file() check, got {dev_null_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_fresh_carrier_protected_guards_all_inputs_before_truncating() {
        let dir = scratch_dir("protected-inputs");
        let orig = dir.join("orig.ken");
        let policy = dir.join("policy.json");
        let provider_cfg = dir.join("provider.json");
        let history = dir.join("store").join("history").join("01_base.jsonl");
        let earlier_export = dir.join("earlier-export.ken");

        fs::create_dir_all(history.parent().expect("history parent")).expect("mkdir history");
        fs::write(&orig, b"original-carrier-bytes").expect("write orig");
        fs::write(&policy, b"policy-json-bytes").expect("write policy");
        fs::write(&provider_cfg, b"provider-cfg-bytes").expect("write cfg");
        fs::write(&history, b"{\"seq\":1}\n").expect("write history");
        fs::write(&earlier_export, b"old-export-bytes").expect("write earlier export");

        let mut protected = ProtectedExportInputs::for_original_carrier(Some(&orig));
        protected.add_protected_path(&policy);
        protected.add_protected_path(&provider_cfg);
        protected.add_protected_path(&history);

        // Pre-open + post-open checks must both reject every protected input without truncating.
        for (label, target) in [
            ("policy", &policy),
            ("provider-config", &provider_cfg),
            ("history", &history),
        ] {
            let err = export_fresh_carrier_to_path_protected(&protected, target, b"OVERWRITE");
            assert!(
                matches!(err, Err(ReaderError::ExportWouldMutateProtectedInput)),
                "{label}: expected ExportWouldMutateProtectedInput, got {err:?}"
            );
            // Direct post-open FD guard check (bypasses pre-open check, must refuse BEFORE set_len(0)).
            let post_open_err = open_regular_export_file(&protected, target);
            assert!(
                matches!(
                    post_open_err,
                    Err(ReaderError::ExportWouldMutateProtectedInput)
                ),
                "{label}: post-open guard must refuse before set_len(0), got {post_open_err:?}"
            );
        }

        // On Unix, hardlinks to any protected input must also be refused BEFORE set_len(0).
        #[cfg(unix)]
        {
            let history_hl = dir.join("history-hl.jsonl");
            let policy_hl = dir.join("policy-hl.json");
            fs::hard_link(&history, &history_hl).expect("hardlink history");
            fs::hard_link(&policy, &policy_hl).expect("hardlink policy");

            for (label, hl) in [("history-hl", &history_hl), ("policy-hl", &policy_hl)] {
                let err = export_fresh_carrier_to_path_protected(&protected, hl, b"OVERWRITE");
                assert!(
                    matches!(err, Err(ReaderError::ExportWouldMutateProtectedInput)),
                    "{label}: expected ExportWouldMutateProtectedInput, got {err:?}"
                );
                let post_open_err = open_regular_export_file(&protected, hl);
                assert!(
                    matches!(
                        post_open_err,
                        Err(ReaderError::ExportWouldMutateProtectedInput)
                    ),
                    "{label}: post-open guard must refuse hardlink before set_len(0), got {post_open_err:?}"
                );
            }
        }

        // Verify all protected inputs remained 100% byte-identical.
        assert_eq!(
            fs::read(&orig).expect("read orig"),
            b"original-carrier-bytes"
        );
        assert_eq!(
            fs::read(&policy).expect("read policy"),
            b"policy-json-bytes"
        );
        assert_eq!(
            fs::read(&provider_cfg).expect("read cfg"),
            b"provider-cfg-bytes"
        );
        assert_eq!(fs::read(&history).expect("read history"), b"{\"seq\":1}\n");

        // Unrelated earlier export file MUST still be overwritable.
        export_fresh_carrier_to_path_protected(&protected, &earlier_export, b"new-export")
            .expect("overwrite unrelated earlier export");
        assert_eq!(
            fs::read(&earlier_export).expect("read updated export"),
            b"new-export"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
