//! Private staging pipeline orchestrating deterministic carrier rebuilds, execution-free
//! reparsing, per-surface marker inspection, and immutable candidate issuance
//! (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`, `U07`).

use std::collections::BTreeSet;

use ken_canon::canonicalize_value_jcs;
use serde_json::json;

use crate::carrier::encode_carrier_v2;
use crate::html::{
    HtmlCarrierError, HtmlCarrierProfile, HtmlShellSpec, OfflineReaderShellSpec,
    offline_reader_asset_digests, render_html_carrier_v2, render_offline_html_reader_v2,
};
use crate::v2::{
    BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, BundleV2Error,
    PortableBundleV2, export_bundle_v2, sha256_hex,
};

use super::super::authority::ReleaseVerdict;
use super::super::classifier::DisclosureDecision;
use super::super::policy::ReleasePolicy;
use super::super::projection::StagedProjection;
use super::inventory::{
    RendererApproval, StagedByteInventory, StagedByteInventoryParts, StagedCandidateParts,
    StagedCarrierKind, StagedPublicationCandidate, StagingBlockReason, StagingError, StagingLimits,
    StagingOutcome, default_shell_version_for, is_valid_sha256_hex,
};
use super::reparser::{reparse_top_level_html, reparse_top_level_ken};
use super::surfaces::{MarkerMatcher, StagingBudget, inspect_text_surface};

/// Target carrier format and approved presentation shell inputs for private staging (`U07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagingTarget {
    /// Canonical `.ken` v2 binary carrier (`T05`).
    KenBinaryV2,
    /// Inert non-executing HTML carrier (`T06`, `ken.html-carrier/v1`).
    HtmlInertV1 {
        /// HTML embedding profile.
        profile: HtmlCarrierProfile,
        /// Approved non-authoritative inert presentation shell.
        shell: HtmlShellSpec,
    },
    /// Offline executable HTML investigation reader (`T08`, `ken.shell-offline-reader/v1`).
    HtmlOfflineReaderV1 {
        /// HTML embedding profile.
        profile: HtmlCarrierProfile,
        /// Approved non-authoritative offline reader presentation shell.
        shell: OfflineReaderShellSpec,
        /// Approved compiled zero-import WebAssembly v1 engine binary.
        wasm_bytes: Vec<u8>,
    },
}

impl StagingTarget {
    /// Returns the corresponding [`StagedCarrierKind`].
    #[must_use]
    pub const fn carrier_kind(&self) -> StagedCarrierKind {
        match self {
            Self::KenBinaryV2 => StagedCarrierKind::KenBinaryV2,
            Self::HtmlInertV1 { .. } => StagedCarrierKind::HtmlInertV1,
            Self::HtmlOfflineReaderV1 { .. } => StagedCarrierKind::HtmlOfflineReaderV1,
        }
    }
}

/// Complete trusted-side request to stage and byte-account a candidate publication (`U07`).
#[derive(Debug, Clone)]
pub struct StagingRequest<'a> {
    /// Bound validated `ken.release-policy/v1` governing this publication.
    pub policy: &'a ReleasePolicy,
    /// Verified `U02` disclosure decision (must be `Allow`).
    pub disclosure_decision: &'a DisclosureDecision,
    /// Optional bound `U06` staged projection supplying approved public cells and private
    /// mapping digests that must never leak into any staged surface.
    pub staged_projection: Option<&'a StagedProjection>,
    /// Allowlisted typed v2 bundle built from approved values.
    pub bundle: &'a PortableBundleV2,
    /// Pinned renderer, template, asset, and allowed file-role approval.
    pub renderer: &'a RendererApproval,
    /// Target carrier format and presentation shell inputs.
    pub target: &'a StagingTarget,
    /// Explicit synthetic or policy-protected markers that must be absent from every surface.
    pub protected_markers: BTreeSet<String>,
    /// Bounded resource limits enforced prior to allocation and during reparsing.
    pub limits: StagingLimits,
}

/// Builds a self-contained [`PortableBundleV2`] strictly from the allowlisted public typed
/// values in a `U06` [`StagedProjection`], carrying zero private digests, notes, or unused blobs.
///
/// # Errors
///
/// Returns [`StagingError`] if canonical encoding or v2 bundle verification fails.
pub fn build_bundle_v2_from_staged_projection(
    staged: &StagedProjection,
    limits: BundleLimitsV2,
) -> Result<PortableBundleV2, StagingError> {
    let claim = staged.projected_claim();
    let cut = &claim.projected_cut;

    let query_bytes =
        canonicalize_value_jcs(&serde_json::to_value(&claim.public_query).map_err(|e| {
            StagingError::InvalidConfiguration {
                field: "public_query",
                detail: e.to_string(),
            }
        })?)?;

    let base_catalog_bytes = canonicalize_value_jcs(&json!({
        "format": "wesley-data-catalog/v2",
        "projectedCatalogDigest": cut.public_catalog_digest,
        "publicRelation": cut.public_relation,
        "columns": cut.columns,
    }))?;

    let evidence_catalog_bytes = canonicalize_value_jcs(&json!({
        "format": "ken.evidence-catalog/v1",
        "projectedCatalogDigest": cut.public_catalog_digest,
        "publicRelation": cut.public_relation,
        "classification": "public_projected_cut",
    }))?;

    let numeric_profile_bytes = canonicalize_value_jcs(&json!({
        "numericProfile": claim.public_query.numeric_profile,
    }))?;

    let execution_profile_bytes = canonicalize_value_jcs(&json!({
        "executionProfile": claim.public_query.execution_profile,
    }))?;

    let coverage_manifest_bytes = canonicalize_value_jcs(&json!({
        "version": "ken.projected-cut-coverage/v1",
        "projectedCutDigest": cut.projected_cut_digest,
        "publicRelation": cut.public_relation,
        "cellCount": cut.cells.len(),
        "publicationKind": cut.publication_kind,
    }))?;

    let expected_result_bytes = canonicalize_value_jcs(&json!({
        "resultDigest": claim.public_receipt.result_digest,
        "rows": claim.recomputed_rows,
    }))?;

    let expected_lineage_bytes = canonicalize_value_jcs(&json!({
        "derivationDigest": claim.public_receipt.derivation_digest,
        "lineageRefs": claim.public_receipt.lineage_refs,
    }))?;

    let entries = vec![
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::Query,
            path: "query/public_query.json".to_owned(),
            bytes: query_bytes,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::BaseCatalog,
            path: "catalog/projected_base_catalog.json".to_owned(),
            bytes: base_catalog_bytes,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::EvidenceCatalog,
            path: "catalog/projected_evidence_catalog.json".to_owned(),
            bytes: evidence_catalog_bytes,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::NumericProfile,
            path: "profiles/numeric_profile.json".to_owned(),
            bytes: numeric_profile_bytes,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExecutionProfile,
            path: "profiles/execution_profile.json".to_owned(),
            bytes: execution_profile_bytes,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::CoverageManifest,
            path: "coverage/projected_cut_coverage.json".to_owned(),
            bytes: coverage_manifest_bytes,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::PinnedInput,
            path: "cut/projected_claim.json".to_owned(),
            bytes: staged.projected_bytes().to_vec(),
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExpectedResult,
            path: "expected/result.json".to_owned(),
            bytes: expected_result_bytes,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExpectedLineage,
            path: "expected/lineage.json".to_owned(),
            bytes: expected_lineage_bytes,
        },
    ];

    Ok(export_bundle_v2(
        BundleKindV2::Baseline,
        None,
        entries,
        limits,
    )?)
}

/// Deterministically builds a staged `.ken` or HTML publication from allowlisted typed inputs,
/// reparses the complete file without execution, accounts for every byte, and returns an
/// immutable private [`StagedPublicationCandidate`] only on full verification (`U07`).
///
/// # Errors
///
/// Returns [`StagingError`] on invalid configuration or canonical encoding errors.
pub fn stage_publication(request: &StagingRequest<'_>) -> Result<StagingOutcome, StagingError> {
    let mut budget = StagingBudget::new(
        &request.limits,
        request.policy.analysis_limits().max_bytes,
        request.policy.analysis_limits().max_work_steps,
    );
    let matcher = MarkerMatcher::build(&request.protected_markers, request.staged_projection);
    run_prechecks(request, &matcher, &mut budget);

    let rebuilt = match build_deterministic_carrier_bytes(request) {
        Ok(bytes) => bytes,
        Err(RebuildFailure::Deny(reason)) => {
            budget.push_deny(reason);
            return Ok(into_blocked_outcome(budget));
        }
        Err(RebuildFailure::Review(reason)) => {
            budget.push_review(reason);
            return Ok(into_blocked_outcome(budget));
        }
    };

    verify_candidate_with_rebuild(&rebuilt, Some(&rebuilt), request, &matcher, budget)
}

/// Reparses arbitrary `candidate_bytes` without execution, checks every surface and nested
/// carrier under bounded limits, verifies exact byte-for-byte equality with a deterministic
/// rebuild from `request`, and returns an immutable private candidate only on full match (`U07`).
///
/// # Errors
///
/// Returns [`StagingError`] on invalid configuration or canonical encoding errors.
pub fn verify_and_stage_candidate_bytes(
    candidate_bytes: &[u8],
    request: &StagingRequest<'_>,
) -> Result<StagingOutcome, StagingError> {
    let mut budget = StagingBudget::new(
        &request.limits,
        request.policy.analysis_limits().max_bytes,
        request.policy.analysis_limits().max_work_steps,
    );
    let matcher = MarkerMatcher::build(&request.protected_markers, request.staged_projection);

    // Phase 1: Policy, disclosure, renderer, projection, and shell prechecks (Deny precedes Review).
    run_prechecks(request, &matcher, &mut budget);

    // Phase 2: Deterministic rebuild from allowlisted typed inputs.
    let rebuilt_bytes = match build_deterministic_carrier_bytes(request) {
        Ok(bytes) => Some(bytes),
        Err(RebuildFailure::Deny(reason)) => {
            budget.push_deny(reason);
            None
        }
        Err(RebuildFailure::Review(reason)) => {
            budget.push_review(reason);
            None
        }
    };

    verify_candidate_with_rebuild(
        candidate_bytes,
        rebuilt_bytes.as_deref(),
        request,
        &matcher,
        budget,
    )
}

fn verify_candidate_with_rebuild(
    candidate_bytes: &[u8],
    rebuilt_bytes: Option<&[u8]>,
    request: &StagingRequest<'_>,
    matcher: &MarkerMatcher,
    mut budget: StagingBudget,
) -> Result<StagingOutcome, StagingError> {
    let reparsed = match request.target {
        StagingTarget::KenBinaryV2 => reparse_top_level_ken(
            candidate_bytes,
            request.renderer,
            matcher,
            &request.limits,
            &mut budget,
        ),
        StagingTarget::HtmlInertV1 { profile, .. }
        | StagingTarget::HtmlOfflineReaderV1 { profile, .. } => reparse_top_level_html(
            candidate_bytes,
            *profile,
            request.renderer,
            matcher,
            &request.limits,
            &mut budget,
        ),
    };

    if let Some(expected_bytes) = rebuilt_bytes
        && candidate_bytes != expected_bytes
    {
        let first_diff_offset = candidate_bytes
            .iter()
            .zip(expected_bytes.iter())
            .position(|(a, b)| a != b)
            .or_else(|| Some(candidate_bytes.len().min(expected_bytes.len())));
        budget.push_deny(StagingBlockReason::DeterministicRebuildMismatch {
            expected_len: expected_bytes.len(),
            actual_len: candidate_bytes.len(),
            first_diff_offset,
        });
    }

    if !budget.deny_reasons.is_empty() || !budget.review_reasons.is_empty() {
        return Ok(into_blocked_outcome(budget));
    }

    let Some(reparsed) = reparsed else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "execution-free reparse produced no verified inventory".to_owned(),
        });
        return Ok(into_blocked_outcome(budget));
    };

    if !verify_contiguous_coverage(candidate_bytes, &reparsed.regions)
        || reparsed.total_accounted_top_level_bytes != candidate_bytes.len()
    {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!(
                "incomplete byte accounting: accounted {} of {} bytes",
                reparsed.total_accounted_top_level_bytes,
                candidate_bytes.len()
            ),
        });
        return Ok(into_blocked_outcome(budget));
    }

    assemble_staged_candidate(candidate_bytes, reparsed, request, budget.work_steps())
}

fn assemble_staged_candidate(
    candidate_bytes: &[u8],
    reparsed: super::reparser::ReparsedCarrier,
    request: &StagingRequest<'_>,
    work_steps: u64,
) -> Result<StagingOutcome, StagingError> {
    let renderer_binding_digest = request.renderer.binding_digest()?;
    let final_file_sha256 = sha256_hex(candidate_bytes);
    let inventory = StagedByteInventory::build(StagedByteInventoryParts {
        carrier_kind: request.renderer.carrier_kind,
        template_id: request.renderer.template_id.clone(),
        output_shape: request.renderer.output_shape.clone(),
        renderer_binding_digest,
        final_byte_len: candidate_bytes.len(),
        final_file_sha256,
        distribution_digest: reparsed.distribution_digest,
        artifact_digest: reparsed.artifact_digest,
        carrier_sha256: reparsed.carrier_sha256,
        shell_digest: reparsed.shell_digest,
        wasm_build_sha256: reparsed.wasm_build_sha256,
        projected_claim_digest: request
            .staged_projection
            .map(|p| p.projected_claim().claim_digest.clone()),
        projected_bytes_digest: request
            .staged_projection
            .map(|p| p.projected_bytes_digest().to_owned()),
        projection_inventory_digest: request
            .staged_projection
            .map(|p| p.byte_inventory().inventory_digest.clone()),
        entries: reparsed.regions,
        total_accounted_top_level_bytes: reparsed.total_accounted_top_level_bytes,
        work_steps,
    })?;

    let candidate = StagedPublicationCandidate::build(StagedCandidateParts {
        staged_bytes: candidate_bytes.to_vec(),
        inventory,
        policy_id: request.policy.policy_id().to_owned(),
        policy_revision: request.policy.revision(),
        policy_digest: request.policy.policy_digest().to_owned(),
        authority_subject_digest: request
            .disclosure_decision
            .authority_decision()
            .subject_digest()
            .to_owned(),
        disclosure_inventory_digest: request
            .disclosure_decision
            .inventory()
            .inventory_digest()
            .to_owned(),
        query_ir_digest: request.disclosure_decision.query_ir_digest().to_owned(),
        private_derivation_mapping_digest: request
            .staged_projection
            .map(|p| p.private_mapping().mapping_digest().to_owned()),
    })?;

    Ok(StagingOutcome::Staged(Box::new(candidate)))
}

enum RebuildFailure {
    Deny(StagingBlockReason),
    Review(StagingBlockReason),
}

fn build_deterministic_carrier_bytes(
    request: &StagingRequest<'_>,
) -> Result<Vec<u8>, RebuildFailure> {
    match request.target {
        StagingTarget::KenBinaryV2 => encode_carrier_v2(request.bundle, request.limits.bundle)
            .map_err(map_bundle_v2_rebuild_err),
        StagingTarget::HtmlInertV1 { profile, shell } => {
            render_html_carrier_v2(request.bundle, *profile, shell, request.limits.html)
                .map(|doc| doc.html_bytes)
                .map_err(map_html_rebuild_err)
        }
        StagingTarget::HtmlOfflineReaderV1 {
            profile,
            shell,
            wasm_bytes,
        } => render_offline_html_reader_v2(
            request.bundle,
            *profile,
            shell,
            wasm_bytes,
            request.limits.offline_reader,
        )
        .map(|doc| doc.html_bytes)
        .map_err(map_html_rebuild_err),
    }
}

fn map_bundle_v2_rebuild_err(err: BundleV2Error) -> RebuildFailure {
    match err {
        BundleV2Error::LimitExceeded {
            kind,
            limit,
            actual,
        } => RebuildFailure::Review(StagingBlockReason::DecodedSizeLimitExceeded {
            limit_kind: kind,
            limit,
            actual,
        }),
        other => RebuildFailure::Deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("deterministic .ken rebuild failed: {other}"),
        }),
    }
}

fn map_html_rebuild_err(err: HtmlCarrierError) -> RebuildFailure {
    match err {
        HtmlCarrierError::LimitExceeded {
            kind,
            limit,
            actual,
        } => RebuildFailure::Review(StagingBlockReason::DecodedSizeLimitExceeded {
            limit_kind: kind,
            limit,
            actual,
        }),
        other => RebuildFailure::Deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("deterministic HTML rebuild failed: {other}"),
        }),
    }
}

fn run_prechecks(
    request: &StagingRequest<'_>,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    check_policy_and_disclosure_binding(request, budget);
    check_renderer_and_target_approval(request, matcher, budget);
    check_staged_projection_binding(request, budget);
}

fn check_policy_and_disclosure_binding(request: &StagingRequest<'_>, budget: &mut StagingBudget) {
    let auth = request.disclosure_decision.authority_decision();
    if request.disclosure_decision.verdict() != ReleaseVerdict::Allow {
        let verdict = request.disclosure_decision.verdict();
        let reason = StagingBlockReason::DisclosureBlocked { verdict };
        if verdict == ReleaseVerdict::Deny {
            budget.push_deny(reason);
        } else {
            budget.push_review(reason);
        }
    }
    if auth.policy_id() != request.policy.policy_id()
        || auth.policy_revision() != request.policy.revision()
        || auth.policy_digest() != Some(request.policy.policy_digest())
    {
        budget.push_deny(StagingBlockReason::PolicyBindingMismatch {
            detail: "ReleasePolicy did not match DisclosureDecision authority binding".to_owned(),
        });
    }

    let spec = request.policy.spec();
    let tpl = &request.renderer.template_id;
    let shape = &request.renderer.output_shape;
    if !spec.permitted_templates.contains(tpl) {
        budget.push_deny(StagingBlockReason::UnapprovedTemplateOrShape {
            detail: format!("template {tpl:?} is not in policy permitted_templates"),
        });
    }
    if !spec.permitted_output_shapes.contains(shape) {
        budget.push_deny(StagingBlockReason::UnapprovedTemplateOrShape {
            detail: format!("output_shape {shape:?} is not in policy permitted_output_shapes"),
        });
    }

    let matched_ids: BTreeSet<&str> = auth
        .matched_grant_ids()
        .iter()
        .map(String::as_str)
        .collect();
    let grant_permits_renderer = request.policy.grants().iter().any(|g| {
        matched_ids.contains(g.grant_id.as_str())
            && g.allowed_templates.contains(tpl)
            && g.allowed_output_shapes.contains(shape)
    });
    if auth.verdict() == ReleaseVerdict::Allow && !grant_permits_renderer {
        budget.push_deny(StagingBlockReason::UnapprovedTemplateOrShape {
            detail: format!(
                "no matched Allow grant permits template {tpl:?} and output_shape {shape:?}"
            ),
        });
    }
}

fn check_renderer_and_target_approval(
    request: &StagingRequest<'_>,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    let renderer = request.renderer;
    if renderer.carrier_kind != request.target.carrier_kind() {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: format!(
                "renderer carrier_kind {:?} disagreed with target {:?}",
                renderer.carrier_kind,
                request.target.carrier_kind()
            ),
        });
    }

    match request.target {
        StagingTarget::KenBinaryV2 => {
            if renderer.approved_shell_version.is_some() || renderer.approved_wasm_sha256.is_some()
            {
                budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                    detail: "KenBinaryV2 renderer must not pin HTML shell or WASM digests"
                        .to_owned(),
                });
            }
        }
        StagingTarget::HtmlInertV1 { shell, .. } => {
            let expected_ver = renderer
                .approved_shell_version
                .as_deref()
                .or_else(|| default_shell_version_for(StagedCarrierKind::HtmlInertV1));
            if expected_ver != Some(shell.shell_version.as_str()) {
                budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                    detail: format!(
                        "inert HTML shell_version {:?} disagreed with approved {:?}",
                        shell.shell_version, expected_ver
                    ),
                });
            }
            inspect_text_surface(
                &shell.title,
                super::inventory::SurfaceCategory::Fallback,
                "shell.title",
                matcher,
                budget,
            );
            inspect_text_surface(
                &shell.static_summary,
                super::inventory::SurfaceCategory::Fallback,
                "shell.static_summary",
                matcher,
                budget,
            );
        }
        StagingTarget::HtmlOfflineReaderV1 {
            shell, wasm_bytes, ..
        } => {
            check_offline_reader_target_approval(renderer, shell, wasm_bytes, matcher, budget);
        }
    }
}

fn check_offline_reader_target_approval(
    renderer: &RendererApproval,
    shell: &OfflineReaderShellSpec,
    wasm_bytes: &[u8],
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    let compiled_assets = offline_reader_asset_digests();
    if renderer.approved_shell_version.as_deref() != Some(shell.shell_version.as_str())
        || shell.shell_version != compiled_assets.shell_version
    {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: format!(
                "offline reader shell_version {:?} disagreed with approved {:?}",
                shell.shell_version, renderer.approved_shell_version
            ),
        });
    }
    let actual_wasm_sha = sha256_hex(wasm_bytes);
    match renderer.approved_wasm_sha256.as_deref() {
        Some(pinned) if is_valid_sha256_hex(pinned) && pinned == actual_wasm_sha => {}
        _ => {
            budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                detail: format!(
                    "offline reader WASM SHA-256 {actual_wasm_sha} disagreed with approved pin"
                ),
            });
        }
    }
    if renderer.approved_script_sha256_integrity.as_deref()
        != Some(compiled_assets.script_sha256_integrity.as_str())
    {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "offline reader bootstrap script pin disagreed with compiled reader.js"
                .to_owned(),
        });
    }
    if renderer.approved_style_sha256_integrity.as_deref()
        != Some(compiled_assets.style_sha256_integrity.as_str())
    {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "offline reader stylesheet pin disagreed with compiled reader.css".to_owned(),
        });
    }
    if renderer.approved_worker_sha256.as_deref() != Some(compiled_assets.worker_sha256.as_str()) {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "offline reader worker script pin disagreed with compiled worker.js".to_owned(),
        });
    }
    inspect_text_surface(
        &shell.title,
        super::inventory::SurfaceCategory::Fallback,
        "shell.title",
        matcher,
        budget,
    );
    inspect_text_surface(
        &shell.static_summary,
        super::inventory::SurfaceCategory::Fallback,
        "shell.static_summary",
        matcher,
        budget,
    );
}

fn check_staged_projection_binding(request: &StagingRequest<'_>, budget: &mut StagingBudget) {
    let Some(proj) = request.staged_projection else {
        return;
    };
    let map = proj.private_mapping();
    let auth = request.disclosure_decision.authority_decision();
    if map.disclosure_inventory_digest()
        != request.disclosure_decision.inventory().inventory_digest()
        || map.authority_subject_digest() != auth.subject_digest()
        || map.policy_id() != request.policy.policy_id()
        || map.policy_revision() != request.policy.revision()
        || map
            .original_checked_receipt()
            .derivation_receipt
            .query_ir_digest
            != request.disclosure_decision.query_ir_digest()
    {
        budget.push_deny(StagingBlockReason::ProjectionBindingMismatch {
            detail: "StagedProjection did not match bound policy, query IR, or disclosure decision"
                .to_owned(),
        });
    }

    let expected_claim_sha = proj.projected_bytes_digest();
    let has_matching_projected_claim =
        request.bundle.manifest.entries.iter().any(|entry| {
            entry.role == BundleRoleV2::PinnedInput && entry.sha256 == expected_claim_sha
        });
    if !has_matching_projected_claim {
        budget.push_deny(StagingBlockReason::ProjectionBindingMismatch {
            detail:
                "bundle PinnedInput entries did not contain the exact U06 projected claim bytes"
                    .to_owned(),
        });
    }

    if let Ok(query_val) = serde_json::to_value(&proj.projected_claim().public_query)
        && let Ok(expected_query_bytes) = canonicalize_value_jcs(&query_val)
    {
        let expected_query_sha = sha256_hex(&expected_query_bytes);
        let query_matches =
            request.bundle.manifest.entries.iter().any(|entry| {
                entry.role == BundleRoleV2::Query && entry.sha256 == expected_query_sha
            });
        if !query_matches {
            budget.push_deny(StagingBlockReason::ProjectionBindingMismatch {
                detail: "bundle Query entry did not match U06 projected public_query".to_owned(),
            });
        }
    }

    let claim = proj.projected_claim();
    if let Ok(expected_res_bytes) = canonicalize_value_jcs(&json!({
        "resultDigest": claim.public_receipt.result_digest,
        "rows": claim.recomputed_rows,
    })) {
        let expected_res_sha = sha256_hex(&expected_res_bytes);
        let res_matches = request.bundle.manifest.entries.iter().any(|entry| {
            entry.role == BundleRoleV2::ExpectedResult && entry.sha256 == expected_res_sha
        });
        if !res_matches {
            budget.push_deny(StagingBlockReason::ProjectionBindingMismatch {
                detail: "bundle ExpectedResult entry did not match U06 projected public_receipt"
                    .to_owned(),
            });
        }
    }

    if let Ok(expected_lin_bytes) = canonicalize_value_jcs(&json!({
        "derivationDigest": claim.public_receipt.derivation_digest,
        "lineageRefs": claim.public_receipt.lineage_refs,
    })) {
        let expected_lin_sha = sha256_hex(&expected_lin_bytes);
        let lin_matches = request.bundle.manifest.entries.iter().any(|entry| {
            entry.role == BundleRoleV2::ExpectedLineage && entry.sha256 == expected_lin_sha
        });
        if !lin_matches {
            budget.push_deny(StagingBlockReason::ProjectionBindingMismatch {
                detail: "bundle ExpectedLineage entry did not match U06 projected public_receipt"
                    .to_owned(),
            });
        }
    }
}

fn verify_contiguous_coverage(
    staged_bytes: &[u8],
    regions: &[super::inventory::StagedByteRegion],
) -> bool {
    let mut cursor = 0usize;
    let mut seen_top = 0usize;
    for region in regions {
        if let Some(offset) = region.byte_offset {
            if region.nesting_depth != 0 || offset != cursor {
                return false;
            }
            let Some(end) = offset.checked_add(region.byte_len) else {
                return false;
            };
            let Some(slice) = staged_bytes.get(offset..end) else {
                return false;
            };
            if sha256_hex(slice) != region.sha256 {
                return false;
            }
            cursor = end;
            seen_top = seen_top.saturating_add(1);
        }
    }
    seen_top > 0 && cursor == staged_bytes.len()
}

fn into_blocked_outcome(budget: StagingBudget) -> StagingOutcome {
    let verdict = if budget.deny_reasons.is_empty() {
        ReleaseVerdict::Review
    } else {
        ReleaseVerdict::Deny
    };
    StagingOutcome::Blocked {
        verdict,
        deny_reasons: budget.deny_reasons.into_iter().collect(),
        review_reasons: budget.review_reasons.into_iter().collect(),
    }
}
