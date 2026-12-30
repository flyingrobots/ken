//! Aggregate-only child rebuild path over a fresh approved public cut with zero
//! private parent references or branch receipts (`RFC 13` §4–§5, `RFC 12` §3, `PR07`, `T14`).

use std::collections::BTreeSet;

use ken_exec::CheckedExecutionResult;
use ken_numeric::ExactBudget;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::carrier::decode_carrier_v2;
use crate::html::{
    HTML_WASM_ELEMENT_ID, HTML_WASM_MIME_TYPE, HtmlCarrierProfile, base64_encode_digest,
    decode_base64_bounded, extract_carrier_bytes_from_html, offline_reader_asset_digests,
};
use crate::v2::{BundleKindV2, PortableBundleV2};

use super::super::authority::{PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseVerdict};
use super::super::classifier::DisclosureDecision;
use super::super::policy::{AnalysisLimits, ReleaseMode, ReleasePolicy};
use super::super::projection::{
    IndependentSummaryAssessment, PrivateBranchProvenance, ProjectionError, ProjectionOutcome,
    ProjectionRequest, ProjectionSpec, PublicationTarget, StagedProjection, build_projected_claim,
};
use super::super::staging::{
    RendererApproval, StagedCarrierKind, StagedPublicationCandidate, StagingError, StagingLimits,
    StagingOutcome, StagingRequest, StagingTarget, build_bundle_v2_from_staged_projection,
    stage_publication,
};

/// Structural parent/branch wire markers that must NEVER appear anywhere inside an
/// aggregate-only child carrier (`RFC 13` §4, `PR07`).
const FORBIDDEN_AGGREGATE_ONLY_WIRE_TOKENS: [&str; 7] = [
    "branchReceipt",
    "ken.branch-receipt/v1",
    "assertionOverlay",
    "ken.assertion-overlay/v1",
    "parentManifest",
    "parentArtifactDigest",
    "authorizedParent",
];

/// Pinned offline reader bootstrap script (`crates/ken-bundle/src/html/assets/reader.js`),
/// cross-checked against [`offline_reader_asset_digests`] before excluding its single exact
/// verified `<script>` body from structural wire-token scanning on `HtmlOfflineReaderV1`.
const PINNED_OFFLINE_READER_JS: &str = include_str!("../../html/assets/reader.js");

/// Request to rebuild a clean aggregate-only child distribution over a fresh approved
/// public cut, omitting all private parent references and branch receipts (`PR07`, `T14`).
#[derive(Debug, Clone)]
pub struct AggregateOnlyChildRequest<'a> {
    /// Verified private `F07` checked execution result for the child's aggregate query.
    pub private_source: &'a CheckedExecutionResult,
    /// Independent `U02` disclosure decision authorizing the standalone aggregate summary.
    pub summary_disclosure_decision: &'a DisclosureDecision,
    /// Bound validated `ken.release-policy/v1`.
    pub policy: &'a ReleasePolicy,
    /// Effective release mode governed by policy.
    pub release_mode: ReleaseMode,
    /// Positive allowlist of approved public labels, aggregate measures, and replay query.
    pub projection_spec: ProjectionSpec,
    /// Private branch provenance retained strictly inside the trusted publisher mapping.
    pub private_branch_provenance: PrivateBranchProvenance,
    /// Private parent v2 `artifactDigest` (must never appear in the emitted carrier).
    pub private_parent_artifact_digest: String,
    /// Optional private `ken.scenario/v1` digest (must never appear in the emitted carrier).
    pub private_scenario_digest: Option<String>,
    /// Optional private `ken.branch-receipt/v1` digest (must never appear in the emitted carrier).
    pub private_branch_receipt_digest: Option<String>,
    /// Trusted audit identifier for this independent summary assessment.
    pub assessment_id: String,
    /// Optional `U04` residual membership-class partition digest supporting this summary.
    pub residual_partition_digest: Option<String>,
    /// Pinned renderer, template, and allowed role approval.
    pub renderer: &'a RendererApproval,
    /// Target carrier format (`.ken` binary, inert `.html`, or offline-reader `.html`).
    pub target: &'a StagingTarget,
    /// Additional synthetic or policy-protected markers scanned across every surface.
    pub protected_markers: BTreeSet<String>,
    /// Bounded analysis limits enforced during fresh-cut projection and replay.
    pub analysis_limits: AnalysisLimits,
    /// Bounded staging and reparsing limits.
    pub staging_limits: StagingLimits,
    /// Exact numeric budget enforced during fresh-cut replay.
    pub exec_budget: ExactBudget,
}

/// Private audit summary confirming an aggregate-only child contains zero parent
/// references or branch receipts (`PR07`, `T14`).
///
/// Intentionally omits `serde::Serialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateOnlyAuditSummary {
    /// Fresh public `ken.projected-aggregate-cut/v1` digest.
    pub projected_cut_digest: String,
    /// Fresh public `ken.projected-claim/v1` digest.
    pub projected_claim_digest: String,
    /// Clean `BundleKindV2::Baseline` `artifactDigest` of the rebuilt aggregate-only child.
    pub child_artifact_digest: String,
    /// Target carrier format family.
    pub carrier_kind: StagedCarrierKind,
    /// Exact byte length of the rebuilt staged carrier.
    pub final_byte_len: usize,
    /// Lowercase 64-hex SHA-256 digest of the rebuilt staged carrier.
    pub final_file_sha256: String,
    /// Trusted-side private derivation mapping digest retained solely inside the publisher.
    pub private_mapping_digest: String,
    /// Confirmed `true` after verifying zero private parent references exist in the carrier.
    pub verified_zero_parent_references: bool,
    /// Confirmed `true` after verifying zero branch receipts or overlays exist in the carrier.
    pub verified_zero_branch_receipts: bool,
}

/// Private staged aggregate-only child rebuilt over a fresh approved public cut (`PR07`, `T14`).
///
/// Intentionally omits `serde::Serialize` and carries zero publication authority until
/// committed through [`super::ManagedChildPublisher`].
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct RebuiltAggregateOnlyChild {
    pub(crate) staged_projection: StagedProjection,
    pub(crate) bundle: PortableBundleV2,
    pub(crate) staged_candidate: StagedPublicationCandidate,
    pub(crate) forbidden_provenance_markers: BTreeSet<String>,
    pub(crate) audit_summary: AggregateOnlyAuditSummary,
}

impl RebuiltAggregateOnlyChild {
    /// Borrows the underlying `U06` [`StagedProjection`] holding the fresh public cut and
    /// trusted-side private derivation mapping.
    #[must_use]
    pub const fn staged_projection(&self) -> &StagedProjection {
        &self.staged_projection
    }

    /// Borrows the clean `BundleKindV2::Baseline` bundle (zero parent ref, zero branch roles).
    #[must_use]
    pub const fn bundle(&self) -> &PortableBundleV2 {
        &self.bundle
    }

    /// Borrows the `U07` immutable [`StagedPublicationCandidate`] for the rebuilt carrier.
    #[must_use]
    pub const fn staged_candidate(&self) -> &StagedPublicationCandidate {
        &self.staged_candidate
    }

    /// Returns the exact staged carrier bytes.
    #[must_use]
    pub fn staged_bytes(&self) -> &[u8] {
        self.staged_candidate.staged_bytes()
    }

    /// Borrows the private audit summary confirming zero parent/branch leakage.
    #[must_use]
    pub const fn audit_summary(&self) -> &AggregateOnlyAuditSummary {
        &self.audit_summary
    }

    /// Returns the private provenance markers confirmed absent from every emitted byte.
    #[must_use]
    pub const fn forbidden_provenance_markers(&self) -> &BTreeSet<String> {
        &self.forbidden_provenance_markers
    }
}

/// Outcome of [`rebuild_aggregate_only_child`].
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum AggregateOnlyRebuildOutcome {
    /// Clean aggregate-only child rebuilt over a fresh cut with zero parent/branch artifacts.
    Rebuilt(Box<RebuiltAggregateOnlyChild>),
    /// Rebuild blocked by projection, disclosure, or staging checks; zero bytes emitted.
    Blocked {
        /// Blocking verdict (`Deny` or `Review`).
        verdict: ReleaseVerdict,
        /// Uniform unprivileged refusal status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
        /// Privileged diagnostic detail.
        detail: String,
    },
}

/// Structural or leak-detection error during aggregate-only child rebuild (`PR07`, `T14`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AggregateOnlyRebuildError {
    /// Underlying `U06` projection error.
    #[error("aggregate-only projection failed: {0}")]
    Projection(#[from] ProjectionError),
    /// Underlying `U07` staging error.
    #[error("aggregate-only staging failed: {0}")]
    Staging(#[from] StagingError),
    /// Invalid rebuild input coordinate.
    #[error("invalid aggregate-only rebuild input ({field}): {detail}")]
    InvalidInput {
        /// Offending field name.
        field: &'static str,
        /// Actionable detail.
        detail: String,
    },
    /// Defense-in-depth scan detected a private parent reference, branch receipt, or overlay.
    #[error("aggregate-only carrier contained forbidden parent or branch artifact: {detail}")]
    LeakDetected {
        /// Specific artifact or byte surface where the leak was detected.
        detail: String,
    },
}

/// Rebuilds a clean aggregate-only child over a fresh approved public cut without private
/// parent references or branch receipts (`RFC 13` §4, `PR07`, `T14`).
///
/// # Errors
///
/// Returns [`AggregateOnlyRebuildError`] on invalid inputs, underlying projection/staging
/// structural errors, or defense-in-depth leak detection.
pub fn rebuild_aggregate_only_child(
    request: &AggregateOnlyChildRequest<'_>,
) -> Result<AggregateOnlyRebuildOutcome, AggregateOnlyRebuildError> {
    validate_aggregate_only_request(request)?;

    let staged_projection = match build_independent_summary_projection(request)? {
        Ok(proj) => proj,
        Err(blocked) => return Ok(blocked),
    };

    let bundle =
        build_bundle_v2_from_staged_projection(&staged_projection, request.staging_limits.bundle)?;
    let forbidden_markers = collect_forbidden_provenance_markers(request, &staged_projection);

    let staging_outcome = stage_publication(&StagingRequest {
        policy: request.policy,
        disclosure_decision: request.summary_disclosure_decision,
        staged_projection: Some(&staged_projection),
        bundle: &bundle,
        renderer: request.renderer,
        target: request.target,
        protected_markers: forbidden_markers.clone(),
        limits: request.staging_limits,
    })?;

    let staged_candidate = match staging_outcome {
        StagingOutcome::Staged(cand) => *cand,
        StagingOutcome::Blocked {
            verdict,
            deny_reasons,
            review_reasons,
        } => {
            return Ok(AggregateOnlyRebuildOutcome::Blocked {
                verdict,
                public_status: PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE,
                },
                detail: format!(
                    "aggregate-only staging blocked (deny={deny_reasons:?}, review={review_reasons:?})"
                ),
            });
        }
    };

    verify_aggregate_only_carrier_clean(
        &bundle,
        staged_candidate.staged_bytes(),
        request.target.carrier_kind(),
        &forbidden_markers,
        request.staging_limits,
    )?;

    let audit_summary =
        build_aggregate_only_audit_summary(&staged_projection, &bundle, &staged_candidate);
    Ok(AggregateOnlyRebuildOutcome::Rebuilt(Box::new(
        RebuiltAggregateOnlyChild {
            staged_projection,
            bundle,
            staged_candidate,
            forbidden_provenance_markers: forbidden_markers,
            audit_summary,
        },
    )))
}

fn validate_aggregate_only_request(
    request: &AggregateOnlyChildRequest<'_>,
) -> Result<(), AggregateOnlyRebuildError> {
    if request.private_parent_artifact_digest.trim().is_empty() {
        return Err(AggregateOnlyRebuildError::InvalidInput {
            field: "privateParentArtifactDigest",
            detail: "private_parent_artifact_digest must be non-empty".to_owned(),
        });
    }
    if request.assessment_id.trim().is_empty() {
        return Err(AggregateOnlyRebuildError::InvalidInput {
            field: "assessmentId",
            detail: "assessment_id must be non-empty".to_owned(),
        });
    }
    Ok(())
}

fn build_independent_summary_projection(
    request: &AggregateOnlyChildRequest<'_>,
) -> Result<Result<StagedProjection, AggregateOnlyRebuildOutcome>, AggregateOnlyRebuildError> {
    let proj_req = ProjectionRequest {
        private_source: request.private_source,
        disclosure_decision: request.summary_disclosure_decision,
        release_mode: request.release_mode,
        spec: request.projection_spec.clone(),
        target: PublicationTarget::IndependentSummary {
            assessment: IndependentSummaryAssessment {
                assessment_id: request.assessment_id.clone(),
                summary_disclosure_decision: request.summary_disclosure_decision,
                residual_partition_digest: request.residual_partition_digest.clone(),
            },
        },
        branch_provenance: Some(request.private_branch_provenance.clone()),
        limits: request.analysis_limits,
        exec_budget: request.exec_budget,
    };

    match build_projected_claim(&proj_req)? {
        ProjectionOutcome::Staged(proj) => Ok(Ok(*proj)),
        ProjectionOutcome::Blocked {
            verdict,
            public_status,
            deny_reasons,
            review_reasons,
        } => Ok(Err(AggregateOnlyRebuildOutcome::Blocked {
            verdict,
            public_status,
            detail: format!(
                "aggregate-only projection blocked (deny={deny_reasons:?}, review={review_reasons:?})"
            ),
        })),
    }
}

fn build_aggregate_only_audit_summary(
    staged_projection: &StagedProjection,
    bundle: &PortableBundleV2,
    staged_candidate: &StagedPublicationCandidate,
) -> AggregateOnlyAuditSummary {
    let claim = staged_projection.projected_claim();
    AggregateOnlyAuditSummary {
        projected_cut_digest: claim.projected_cut.projected_cut_digest.clone(),
        projected_claim_digest: claim.claim_digest.clone(),
        child_artifact_digest: bundle.artifact_digest().to_owned(),
        carrier_kind: staged_candidate.carrier_kind(),
        final_byte_len: staged_candidate.final_byte_len(),
        final_file_sha256: staged_candidate.final_file_sha256().to_owned(),
        private_mapping_digest: staged_projection
            .private_mapping()
            .mapping_digest()
            .to_owned(),
        verified_zero_parent_references: true,
        verified_zero_branch_receipts: true,
    }
}

/// Independently verifies that an aggregate-only child bundle and carrier bytes contain
/// zero parent artifact references, zero branch-only roles, zero branch receipts/overlays,
/// and zero occurrences of any forbidden private provenance marker across top-level bytes,
/// extracted `.ken` bytes, and (for `HtmlOfflineReaderV1`) decoded embedded WASM bytes
/// (`PR07`, `T14`).
///
/// # Errors
///
/// Returns [`AggregateOnlyRebuildError::LeakDetected`] if any forbidden artifact or digest
/// is present anywhere in the bundle manifest, top-level carrier, decoded embedded WASM, or
/// extracted `.ken` bytes, or if embedded payloads are missing or malformed.
pub fn verify_aggregate_only_carrier_clean(
    bundle: &PortableBundleV2,
    carrier_bytes: &[u8],
    carrier_kind: StagedCarrierKind,
    forbidden_markers: &BTreeSet<String>,
    limits: StagingLimits,
) -> Result<(), AggregateOnlyRebuildError> {
    verify_bundle_has_zero_parent_or_branch_roles(bundle, "top_level_bundle")?;
    scan_bytes_for_forbidden_markers(carrier_bytes, "top_level_carrier", forbidden_markers)?;
    scan_top_level_carrier_wire_tokens(carrier_bytes, carrier_kind)?;

    let inner_ken_bytes: Vec<u8> = match carrier_kind {
        StagedCarrierKind::KenBinaryV2 => carrier_bytes.to_vec(),
        StagedCarrierKind::HtmlInertV1 | StagedCarrierKind::HtmlOfflineReaderV1 => {
            if carrier_kind == StagedCarrierKind::HtmlOfflineReaderV1 {
                verify_offline_reader_embedded_wasm_clean(
                    carrier_bytes,
                    forbidden_markers,
                    &limits,
                )?;
            }
            let extracted =
                extract_carrier_bytes_from_html(carrier_bytes, HtmlCarrierProfile::V1, limits.html)
                    .map_err(|err| AggregateOnlyRebuildError::LeakDetected {
                        detail: format!("failed extracting embedded .ken from HTML carrier: {err}"),
                    })?;
            scan_bytes_for_forbidden_wire_tokens(&extracted.carrier_bytes, "html_embedded_ken")?;
            scan_bytes_for_forbidden_markers(
                &extracted.carrier_bytes,
                "html_embedded_ken",
                forbidden_markers,
            )?;
            extracted.carrier_bytes
        }
    };

    let decoded_inner = decode_carrier_v2(&inner_ken_bytes, limits.bundle).map_err(|err| {
        AggregateOnlyRebuildError::LeakDetected {
            detail: format!("failed decoding aggregate-only .ken carrier: {err}"),
        }
    })?;
    verify_bundle_has_zero_parent_or_branch_roles(&decoded_inner, "decoded_inner_bundle")?;
    Ok(())
}

/// WebAssembly binary v1 magic header (`\0asm\x01\0\0\0`).
const WASM_MAGIC_V1: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

fn verify_offline_reader_embedded_wasm_clean(
    carrier_bytes: &[u8],
    forbidden_markers: &BTreeSet<String>,
    limits: &StagingLimits,
) -> Result<(), AggregateOnlyRebuildError> {
    let html = std::str::from_utf8(carrier_bytes).map_err(|_| {
        AggregateOnlyRebuildError::LeakDetected {
            detail: "html_embedded_wasm: offline reader HTML is not valid UTF-8".to_owned(),
        }
    })?;
    let wasm_b64 = locate_single_embedded_wasm_b64(html)?;
    let decoded_wasm = decode_base64_bounded(
        wasm_b64.as_bytes(),
        limits.offline_reader.max_encoded_wasm_bytes,
        limits.offline_reader.max_wasm_bytes,
    )
    .map_err(|err| AggregateOnlyRebuildError::LeakDetected {
        detail: format!("html_embedded_wasm: failed decoding embedded WASM base64: {err}"),
    })?;
    if !decoded_wasm.starts_with(&WASM_MAGIC_V1) {
        return Err(AggregateOnlyRebuildError::LeakDetected {
            detail: "html_embedded_wasm: decoded WASM payload lacked WebAssembly v1 magic header"
                .to_owned(),
        });
    }
    scan_bytes_for_forbidden_wire_tokens(&decoded_wasm, "html_embedded_wasm")?;
    scan_bytes_for_forbidden_markers(&decoded_wasm, "html_embedded_wasm", forbidden_markers)?;
    Ok(())
}

fn locate_single_embedded_wasm_b64(html: &str) -> Result<&str, AggregateOnlyRebuildError> {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    let mut found: Option<&str> = None;

    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find("<script")) {
        let tag_start =
            cursor
                .checked_add(rel)
                .ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
                    detail: "html_embedded_wasm: tag offset overflow".to_owned(),
                })?;
        let after_name = tag_start.checked_add("<script".len()).ok_or_else(|| {
            AggregateOnlyRebuildError::LeakDetected {
                detail: "html_embedded_wasm: tag name offset overflow".to_owned(),
            }
        })?;
        let next_byte = lower.as_bytes().get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'/')) {
            cursor = after_name;
            continue;
        }
        let gt_rel = lower
            .get(after_name..)
            .and_then(|s| s.find('>'))
            .ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
                detail: "html_embedded_wasm: unclosed <script> start tag".to_owned(),
            })?;
        let body_start = after_name
            .checked_add(gt_rel)
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
                detail: "html_embedded_wasm: script body offset overflow".to_owned(),
            })?;
        let (body_end, close_end) = find_script_close_tag(&lower, body_start)?;
        let start_tag = lower.get(tag_start..body_start).unwrap_or("");
        if is_wasm_script_open_tag(start_tag) {
            if found.is_some() {
                return Err(AggregateOnlyRebuildError::LeakDetected {
                    detail: "html_embedded_wasm: duplicate embedded WASM <script> elements"
                        .to_owned(),
                });
            }
            let body = html.get(body_start..body_end).ok_or_else(|| {
                AggregateOnlyRebuildError::LeakDetected {
                    detail: "html_embedded_wasm: invalid script body byte slice".to_owned(),
                }
            })?;
            found = Some(body);
        }
        cursor = close_end;
    }

    found.ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
        detail: "html_embedded_wasm: offline reader HTML missing #ken-wasm-engine element"
            .to_owned(),
    })
}

fn find_script_close_tag(
    html_lower: &str,
    from: usize,
) -> Result<(usize, usize), AggregateOnlyRebuildError> {
    let mut search = from;
    while let Some(rel) = html_lower.get(search..).and_then(|s| s.find("</script")) {
        let close_start =
            search
                .checked_add(rel)
                .ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
                    detail: "html_embedded_wasm: script close offset overflow".to_owned(),
                })?;
        let mut end = close_start.checked_add("</script".len()).ok_or_else(|| {
            AggregateOnlyRebuildError::LeakDetected {
                detail: "html_embedded_wasm: script close end overflow".to_owned(),
            }
        })?;
        let bytes = html_lower.as_bytes();
        while matches!(bytes.get(end), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            end = end
                .checked_add(1)
                .ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
                    detail: "html_embedded_wasm: script close whitespace overflow".to_owned(),
                })?;
        }
        if bytes.get(end) == Some(&b'>') {
            let after_gt =
                end.checked_add(1)
                    .ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
                        detail: "html_embedded_wasm: script close cursor overflow".to_owned(),
                    })?;
            return Ok((close_start, after_gt));
        }
        search =
            close_start
                .checked_add(1)
                .ok_or_else(|| AggregateOnlyRebuildError::LeakDetected {
                    detail: "html_embedded_wasm: script close search overflow".to_owned(),
                })?;
    }
    Err(AggregateOnlyRebuildError::LeakDetected {
        detail: "html_embedded_wasm: unclosed <script> element".to_owned(),
    })
}

fn is_wasm_script_open_tag(start_tag_lower: &str) -> bool {
    start_tag_lower.contains(HTML_WASM_ELEMENT_ID)
        || start_tag_lower.contains(HTML_WASM_MIME_TYPE)
        || start_tag_lower.contains("application/wasm+base64")
}

fn verify_bundle_has_zero_parent_or_branch_roles(
    bundle: &PortableBundleV2,
    surface: &'static str,
) -> Result<(), AggregateOnlyRebuildError> {
    if bundle.manifest.kind != BundleKindV2::Baseline {
        return Err(AggregateOnlyRebuildError::LeakDetected {
            detail: format!(
                "{surface}: expected Baseline kind for aggregate-only rebuild, found {:?}",
                bundle.manifest.kind
            ),
        });
    }
    if let Some(parent) = &bundle.manifest.parent {
        return Err(AggregateOnlyRebuildError::LeakDetected {
            detail: format!(
                "{surface}: aggregate-only bundle carried forbidden parent reference {}",
                parent.parent_artifact_digest
            ),
        });
    }
    for entry in &bundle.manifest.entries {
        if entry.role.is_branch_only() {
            return Err(AggregateOnlyRebuildError::LeakDetected {
                detail: format!(
                    "{surface}: aggregate-only bundle carried forbidden branch-only role {:?} at {:?}",
                    entry.role, entry.path
                ),
            });
        }
    }
    Ok(())
}

fn scan_top_level_carrier_wire_tokens(
    carrier_bytes: &[u8],
    carrier_kind: StagedCarrierKind,
) -> Result<(), AggregateOnlyRebuildError> {
    if carrier_kind == StagedCarrierKind::HtmlOfflineReaderV1
        && let Some((js_start, js_end)) = locate_verified_pinned_reader_js_span(carrier_bytes)
    {
        if let Some(prefix) = carrier_bytes.get(..js_start) {
            scan_bytes_for_forbidden_wire_tokens(prefix, "top_level_carrier")?;
        }
        if let Some(suffix) = carrier_bytes.get(js_end..) {
            scan_bytes_for_forbidden_wire_tokens(suffix, "top_level_carrier")?;
        }
        return Ok(());
    }
    scan_bytes_for_forbidden_wire_tokens(carrier_bytes, "top_level_carrier")
}

/// Locates the single exact inline `<script>` body matching the compiled-in pinned
/// `reader.js` asset (cross-checked against [`offline_reader_asset_digests`]).
///
/// Returns `None` if the pinned script is missing, modified, or appears more than once so
/// callers fail closed by scanning the entire top-level carrier.
fn locate_verified_pinned_reader_js_span(carrier_bytes: &[u8]) -> Option<(usize, usize)> {
    const OPEN_TAG: &[u8] = b"<script>";
    const CLOSE_TAG: &[u8] = b"</script>";

    let reader_js = PINNED_OFFLINE_READER_JS.as_bytes();
    let actual_pin = format!(
        "sha256-{}",
        base64_encode_digest(&Sha256::digest(reader_js))
    );
    if actual_pin != offline_reader_asset_digests().script_sha256_integrity {
        return None;
    }

    let mut search_from = 0usize;
    let mut matched_span: Option<(usize, usize)> = None;
    while let Some(rel) = find_subslice(carrier_bytes.get(search_from..)?, OPEN_TAG) {
        let tag_start = search_from.checked_add(rel)?;
        let js_start = tag_start.checked_add(OPEN_TAG.len())?;
        if let Some(js_end) = js_start.checked_add(reader_js.len())
            && let Some(close_end) = js_end.checked_add(CLOSE_TAG.len())
            && carrier_bytes.get(js_start..js_end) == Some(reader_js)
            && carrier_bytes.get(js_end..close_end) == Some(CLOSE_TAG)
        {
            if matched_span.is_some() {
                return None;
            }
            matched_span = Some((js_start, js_end));
        }
        search_from = tag_start.checked_add(1)?;
    }
    matched_span
}

fn scan_bytes_for_forbidden_wire_tokens(
    bytes: &[u8],
    surface: &'static str,
) -> Result<(), AggregateOnlyRebuildError> {
    for token in FORBIDDEN_AGGREGATE_ONLY_WIRE_TOKENS {
        if contains_subslice(bytes, token.as_bytes()) {
            return Err(AggregateOnlyRebuildError::LeakDetected {
                detail: format!("{surface}: detected forbidden parent/branch token {token:?}"),
            });
        }
    }
    Ok(())
}

fn scan_bytes_for_forbidden_markers(
    bytes: &[u8],
    surface: &'static str,
    forbidden_markers: &BTreeSet<String>,
) -> Result<(), AggregateOnlyRebuildError> {
    for marker in forbidden_markers {
        if !marker.is_empty() && contains_subslice(bytes, marker.as_bytes()) {
            return Err(AggregateOnlyRebuildError::LeakDetected {
                detail: format!("{surface}: detected leaked private provenance marker"),
            });
        }
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn collect_forbidden_provenance_markers(
    request: &AggregateOnlyChildRequest<'_>,
    staged_projection: &StagedProjection,
) -> BTreeSet<String> {
    let mut markers = request.protected_markers.clone();
    insert_non_empty(&mut markers, &request.private_parent_artifact_digest);
    if let Some(ref s) = request.private_scenario_digest {
        insert_non_empty(&mut markers, s);
    }
    if let Some(ref s) = request.private_branch_receipt_digest {
        insert_non_empty(&mut markers, s);
    }

    let bp = &request.private_branch_provenance;
    insert_non_empty(&mut markers, &bp.parent_cut_digest);
    insert_non_empty(&mut markers, &bp.parent_derivation_digest);
    insert_non_empty(&mut markers, &bp.scenario_id);
    if let Some(ref s) = bp.overlay_digest {
        insert_non_empty(&mut markers, s);
    }
    if let Some(ref s) = bp.rehearsal_digest {
        insert_non_empty(&mut markers, s);
    }
    if let Some(ref s) = bp.branch_note {
        insert_non_empty(&mut markers, s);
    }

    let mapping = staged_projection.private_mapping();
    insert_non_empty(&mut markers, mapping.original_cut_digest());
    insert_non_empty(&mut markers, mapping.original_derivation_digest());
    for r in mapping.original_lineage_refs() {
        insert_non_empty(&mut markers, r);
    }
    markers
}

fn insert_non_empty(set: &mut BTreeSet<String>, value: &str) {
    if !value.trim().is_empty() {
        set.insert(value.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::{BundleEntryInputV2, BundleLimitsV2, BundleRoleV2, export_bundle_v2};

    fn minimal_baseline_bundle() -> PortableBundleV2 {
        let entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/q.json".to_owned(),
                bytes: br#"{"query":"agg"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.json".to_owned(),
                bytes: br#"{"base":1}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/ev.json".to_owned(),
                bytes: br#"{"ev":1}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/num.json".to_owned(),
                bytes: br#"{"num":"exact"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/exec.json".to_owned(),
                bytes: br#"{"exec":"v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "cov/m.json".to_owned(),
                bytes: br#"{"cov":1}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "cut/c.json".to_owned(),
                bytes: br#"{"rows":[]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/r.json".to_owned(),
                bytes: br#"{"rows":[]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/l.json".to_owned(),
                bytes: br#"{"refs":[]}"#.to_vec(),
            },
        ];
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries,
            BundleLimitsV2::default(),
        )
        .expect("export minimal baseline")
    }

    #[test]
    fn aggregate_only_clean_verifier_catches_leaked_branch_tokens_and_private_digests() {
        let bundle = minimal_baseline_bundle();
        let clean_ken =
            crate::carrier::encode_carrier_v2(&bundle, BundleLimitsV2::default()).expect("encode");
        let markers = BTreeSet::from(["7".repeat(64)]);
        verify_aggregate_only_carrier_clean(
            &bundle,
            &clean_ken,
            StagedCarrierKind::KenBinaryV2,
            &markers,
            StagingLimits::default(),
        )
        .expect("clean baseline passes");

        let mut with_branch_token = clean_ken.clone();
        with_branch_token.extend_from_slice(b"ken.branch-receipt/v1");
        assert!(matches!(
            verify_aggregate_only_carrier_clean(
                &bundle,
                &with_branch_token,
                StagedCarrierKind::KenBinaryV2,
                &markers,
                StagingLimits::default(),
            ),
            Err(AggregateOnlyRebuildError::LeakDetected { .. })
        ));

        let mut with_private_digest = clean_ken;
        with_private_digest.extend_from_slice("7".repeat(64).as_bytes());
        assert!(matches!(
            verify_aggregate_only_carrier_clean(
                &bundle,
                &with_private_digest,
                StagedCarrierKind::KenBinaryV2,
                &markers,
                StagingLimits::default(),
            ),
            Err(AggregateOnlyRebuildError::LeakDetected { .. })
        ));
    }

    #[test]
    fn aggregate_only_clean_verifier_permits_pinned_offline_reader_js_and_catches_outer_leaks() {
        const MINIMAL_VALID_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

        let bundle = minimal_baseline_bundle();
        let rendered = crate::html::render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &crate::html::OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            crate::html::OfflineReaderLimits::default(),
        )
        .expect("render offline reader");
        let markers = BTreeSet::from(["7".repeat(64)]);

        verify_aggregate_only_carrier_clean(
            &bundle,
            &rendered.html_bytes,
            StagedCarrierKind::HtmlOfflineReaderV1,
            &markers,
            StagingLimits::default(),
        )
        .expect("clean offline reader passes");

        // Same bytes treated as HtmlInertV1 must still fail closed on parentArtifactDigest.
        assert!(matches!(
            verify_aggregate_only_carrier_clean(
                &bundle,
                &rendered.html_bytes,
                StagedCarrierKind::HtmlInertV1,
                &markers,
                StagingLimits::default(),
            ),
            Err(AggregateOnlyRebuildError::LeakDetected { .. })
        ));

        let clean_html = String::from_utf8(rendered.html_bytes).expect("utf8 html");
        let extra_token = clean_html.replacen("<title>", "<title>parentArtifactDigest ", 1);
        assert!(matches!(
            verify_aggregate_only_carrier_clean(
                &bundle,
                extra_token.as_bytes(),
                StagedCarrierKind::HtmlOfflineReaderV1,
                &markers,
                StagingLimits::default(),
            ),
            Err(AggregateOnlyRebuildError::LeakDetected { .. })
        ));
    }

    /// Builds a valid WebAssembly v1 module with a single custom section (section id `0x00`)
    /// carrying `payload` bytes.
    fn wasm_with_custom_section(name: &str, payload: &[u8]) -> Vec<u8> {
        fn push_uleb128(out: &mut Vec<u8>, mut value: usize) {
            loop {
                let mut byte = u8::try_from(value & 0x7F).expect("7-bit uleb128 byte");
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if value == 0 {
                    break;
                }
            }
        }

        let mut section_body = Vec::new();
        push_uleb128(&mut section_body, name.len());
        section_body.extend_from_slice(name.as_bytes());
        section_body.extend_from_slice(payload);

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
        wasm.push(0x00); // custom section id
        push_uleb128(&mut wasm, section_body.len());
        wasm.extend_from_slice(&section_body);
        wasm
    }

    #[test]
    fn aggregate_only_clean_verifier_catches_leaks_inside_embedded_offline_reader_wasm() {
        let bundle = minimal_baseline_bundle();
        let leaked_parent_digest = "7".repeat(64);
        let markers = BTreeSet::from([leaked_parent_digest.clone()]);

        // 1. Forbidden private parent digest hidden inside a WASM custom section (base64-only in HTML).
        let wasm_with_marker =
            wasm_with_custom_section("ken_private_meta", leaked_parent_digest.as_bytes());
        let rendered_marker = crate::html::render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &crate::html::OfflineReaderShellSpec::default(),
            &wasm_with_marker,
            crate::html::OfflineReaderLimits::default(),
        )
        .expect("render offline reader with custom-section marker");
        assert!(
            !contains_subslice(&rendered_marker.html_bytes, leaked_parent_digest.as_bytes()),
            "test precondition: outer HTML must not contain plaintext digest"
        );
        assert!(
            matches!(
                verify_aggregate_only_carrier_clean(
                    &bundle,
                    &rendered_marker.html_bytes,
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    &markers,
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ),
            "forbidden private digest inside base64 WASM custom section must be rejected"
        );

        // 2. Forbidden aggregate-only wire token hidden inside a WASM custom section.
        let wasm_with_wire_token =
            wasm_with_custom_section("ken_branch_meta", b"ken.branch-receipt/v1");
        let rendered_wire = crate::html::render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &crate::html::OfflineReaderShellSpec::default(),
            &wasm_with_wire_token,
            crate::html::OfflineReaderLimits::default(),
        )
        .expect("render offline reader with custom-section wire token");
        assert!(
            matches!(
                verify_aggregate_only_carrier_clean(
                    &bundle,
                    &rendered_wire.html_bytes,
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    &markers,
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ),
            "forbidden wire token inside base64 WASM custom section must be rejected"
        );

        // 3. Malformed base64 inside #ken-wasm-engine must fail closed.
        let clean_wasm = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
        let rendered_clean = crate::html::render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &crate::html::OfflineReaderShellSpec::default(),
            &clean_wasm,
            crate::html::OfflineReaderLimits::default(),
        )
        .expect("render clean offline reader");
        let clean_html = String::from_utf8(rendered_clean.html_bytes).expect("utf8 html");
        let corrupted_wasm_html = clean_html.replacen("AGFzbQEAAAA=", "!!!not-base64!!!", 1);
        assert_ne!(corrupted_wasm_html, clean_html);
        assert!(
            matches!(
                verify_aggregate_only_carrier_clean(
                    &bundle,
                    corrupted_wasm_html.as_bytes(),
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    &markers,
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ),
            "malformed embedded WASM base64 must fail closed"
        );

        // 4. Missing #ken-wasm-engine element must fail closed.
        let missing_wasm_html = clean_html.replacen(
            "id=\"ken-wasm-engine\" type=\"application/vnd.ken.wasm+base64\"",
            "id=\"ken-other-data\" type=\"application/octet-stream\"",
            1,
        );
        assert_ne!(missing_wasm_html, clean_html);
        assert!(
            matches!(
                verify_aggregate_only_carrier_clean(
                    &bundle,
                    missing_wasm_html.as_bytes(),
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    &markers,
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ),
            "missing embedded WASM element must fail closed"
        );
    }
}
