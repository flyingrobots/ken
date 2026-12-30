//! Bounded, execution-free reparsing and contiguous byte accounting for `.ken` v2 binary
//! carriers, inert HTML carriers, offline executable HTML readers, and nested carriers
//! (`RFC 12` §3, `ADR 0004`, `DC02`, `U07`).

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::carrier::{
    CARRIER_HEADER_LEN, CARRIER_MAGIC, CARRIER_WIRE_VERSION_V2, decode_carrier_v2,
};
use crate::html::{
    DecodedHtmlBundleV2, HTML_PAYLOAD_ELEMENT_ID, HTML_WASM_ELEMENT_ID, HTML_WASM_MIME_TYPE,
    HTML_WASM_SHA256_ATTR, HTML_WORKER_SOURCE_ELEMENT_ID, HTML_WORKER_SOURCE_MIME_TYPE,
    HtmlCarrierError, HtmlCarrierLimits, HtmlCarrierProfile, compute_html_distribution_digest,
    decode_base64_bounded, decode_html_carrier_v2,
};
use crate::v2::{
    BundleEntryV2, BundleRoleV2, EntryAvailabilityV2, encode_manifest_v2_jcs,
    parse_manifest_v2_bytes, sha256_hex,
};

use super::super::policy::FieldClassification;
use super::inventory::{
    RendererApproval, StagedByteRegion, StagedCarrierKind, StagedEntryKind, StagingBlockReason,
    StagingLimits, SurfaceCategory,
};
use super::surfaces::{
    HtmlSurfaceContext, HtmlSurfaceScope, MarkerMatcher, RawByteScanOutcome, StagingBudget,
    find_close_tag_ci, inspect_html_document_surfaces, inspect_json_entry_bytes,
    inspect_possible_base64_nested_carrier, inspect_text_surface,
};

/// WebAssembly binary v1 magic header (`\0asm\x01\0\0\0`).
const WASM_MAGIC_V1: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

/// Result produced by execution-free reparsing of a staged `.ken` or HTML file.
pub(crate) struct ReparsedCarrier {
    pub(crate) artifact_digest: String,
    pub(crate) carrier_sha256: String,
    pub(crate) distribution_digest: String,
    pub(crate) shell_digest: Option<String>,
    pub(crate) wasm_build_sha256: Option<String>,
    pub(crate) regions: Vec<StagedByteRegion>,
    pub(crate) total_accounted_top_level_bytes: usize,
}

/// Reparses a top-level `.ken` v2 binary carrier without executing any payload,
/// verifying every frame offset, manifest binding, role allowlist, trailing byte check,
/// nested carrier recursion, and surface marker check.
pub(crate) fn reparse_top_level_ken(
    bytes: &[u8],
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
) -> Option<ReparsedCarrier> {
    if bytes.len() > limits.max_staged_bytes {
        budget.push_review(StagingBlockReason::DecodedSizeLimitExceeded {
            limit_kind: "staged_bytes",
            limit: limits.max_staged_bytes,
            actual: bytes.len(),
        });
        return None;
    }
    if !budget.reserve_decoded_bytes(bytes.len(), "total_decoded_bytes") {
        return None;
    }

    let mut regions = Vec::new();
    let (artifact_digest, accounted) = reparse_ken_bytes_recursive(
        bytes,
        0,
        0,
        None,
        renderer,
        matcher,
        limits,
        budget,
        &mut regions,
    )?;
    let carrier_sha256 = sha256_hex(bytes);
    Some(ReparsedCarrier {
        artifact_digest,
        carrier_sha256: carrier_sha256.clone(),
        distribution_digest: carrier_sha256,
        shell_digest: None,
        wasm_build_sha256: None,
        regions,
        total_accounted_top_level_bytes: accounted,
    })
}

/// Reparses a top-level inert or offline-reader HTML document without executing scripts
/// or WebAssembly, verifying contiguous byte coverage across all shell/script/WASM/payload
/// sections, pinned reader assets, trailing bytes, and embedded `.ken` carrier bytes.
pub(crate) fn reparse_top_level_html(
    html_bytes: &[u8],
    profile: HtmlCarrierProfile,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
) -> Option<ReparsedCarrier> {
    if html_bytes.len() > limits.max_staged_bytes {
        budget.push_review(StagingBlockReason::DecodedSizeLimitExceeded {
            limit_kind: "staged_bytes",
            limit: limits.max_staged_bytes,
            actual: html_bytes.len(),
        });
        return None;
    }
    if !budget.reserve_decoded_bytes(html_bytes.len(), "total_decoded_bytes") {
        return None;
    }
    let Ok(html) = std::str::from_utf8(html_bytes) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "staged HTML document is not valid UTF-8".to_owned(),
        });
        return None;
    };

    let mut regions = Vec::new();
    let surface_ctx = HtmlSurfaceContext {
        carrier_nesting_depth: 0,
        inventory_depth: 0,
        renderer,
        matcher,
        limits,
    };
    check_html_trailing_bytes(html, budget);
    inspect_html_document_surfaces(
        html,
        renderer.carrier_kind,
        HtmlSurfaceScope::TopLevel,
        &surface_ctx,
        budget,
        &mut regions,
    );
    verify_html_shell_version_meta(html, renderer, budget);

    let wasm_build_sha256 = if renderer.carrier_kind == StagedCarrierKind::HtmlOfflineReaderV1 {
        verify_offline_reader_assets(html, renderer, matcher, limits, budget, &mut regions)
    } else {
        None
    };

    let decoded_html = decode_top_level_html_bounded(html, html_bytes, profile, limits, budget)?;

    if !budget.reserve_decoded_bytes(
        decoded_html.extracted.carrier_bytes.len(),
        "total_decoded_bytes",
    ) {
        return None;
    }

    let top_level_regions = decompose_html_top_level_regions(
        html,
        html_bytes,
        renderer,
        &decoded_html.extracted.carrier_sha256,
        wasm_build_sha256.as_deref(),
        budget,
    );
    let top_accounted: usize = top_level_regions.iter().map(|r| r.byte_len).sum();
    let mut all_regions = top_level_regions;
    all_regions.extend(regions);

    let (artifact_digest, _) = reparse_ken_bytes_recursive(
        &decoded_html.extracted.carrier_bytes,
        0,
        1,
        Some("html#ken-investigation-payload"),
        renderer,
        matcher,
        limits,
        budget,
        &mut all_regions,
    )?;

    if all_regions.len() > limits.max_inventory_regions {
        budget.push_review(StagingBlockReason::WorkBudgetExhausted {
            limit_kind: "inventory_regions",
            limit: u64::try_from(limits.max_inventory_regions).unwrap_or(u64::MAX),
            actual: u64::try_from(all_regions.len()).unwrap_or(u64::MAX),
        });
        return None;
    }

    let distribution_digest = compute_html_distribution_digest(html_bytes);
    Some(ReparsedCarrier {
        artifact_digest,
        carrier_sha256: decoded_html.extracted.carrier_sha256,
        distribution_digest,
        shell_digest: Some(decoded_html.extracted.shell_digest),
        wasm_build_sha256,
        regions: all_regions,
        total_accounted_top_level_bytes: top_accounted,
    })
}

fn clamp_html_limits_to_budget(
    base: HtmlCarrierLimits,
    max_document_bytes: usize,
    remaining_decoded: usize,
) -> (HtmlCarrierLimits, usize) {
    let mut html_limits = base;
    html_limits.max_document_bytes = html_limits.max_document_bytes.min(max_document_bytes);
    let payload_decoded_cap = html_limits.effective_decoded_limit().min(remaining_decoded);
    html_limits.max_decoded_bytes = html_limits.max_decoded_bytes.min(payload_decoded_cap);
    html_limits.max_encoded_payload_bytes = html_limits.max_encoded_payload_bytes.min(
        payload_decoded_cap
            .div_ceil(3)
            .saturating_mul(4)
            .saturating_add(4),
    );
    (html_limits, payload_decoded_cap)
}

fn decode_top_level_html_bounded(
    html: &str,
    html_bytes: &[u8],
    profile: HtmlCarrierProfile,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
) -> Option<DecodedHtmlBundleV2> {
    let (html_limits, payload_decoded_cap) = clamp_html_limits_to_budget(
        limits.html,
        limits.max_staged_bytes,
        budget.remaining_decoded_bytes(),
    );
    if let Some((payload_start, payload_end)) =
        locate_script_body_by_id(html, HTML_PAYLOAD_ELEMENT_ID)
    {
        let encoded_len = payload_end.saturating_sub(payload_start);
        let est_decoded = encoded_len.div_ceil(4).saturating_mul(3);
        if est_decoded > payload_decoded_cap {
            budget.push_review(StagingBlockReason::DecodedSizeLimitExceeded {
                limit_kind: "total_decoded_bytes",
                limit: limits.max_total_decoded_bytes,
                actual: est_decoded,
            });
            return None;
        }
    }
    match decode_html_carrier_v2(html_bytes, profile, html_limits) {
        Ok(d) => Some(d),
        Err(HtmlCarrierError::LimitExceeded {
            kind,
            limit,
            actual,
        }) => {
            budget.push_review(StagingBlockReason::DecodedSizeLimitExceeded {
                limit_kind: kind,
                limit,
                actual,
            });
            None
        }
        Err(err) => {
            budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
                detail: format!("execution-free HTML extraction failed: {err}"),
            });
            None
        }
    }
}

fn check_html_trailing_bytes(html: &str, budget: &mut StagingBudget) {
    let lower = html.to_ascii_lowercase();
    let Some(close_idx) = lower.rfind("</html>") else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "missing closing </html> tag".to_owned(),
        });
        return;
    };
    let after_tag = close_idx.saturating_add("</html>".len());
    let tail = html.get(after_tag..).unwrap_or("");
    if tail != "\n" && !tail.is_empty() {
        let extra = tail.strip_prefix('\n').map_or(tail.len(), str::len);
        if extra > 0 {
            budget.push_deny(StagingBlockReason::TrailingContent {
                location: "html.eof".to_owned(),
                extra_bytes: extra,
            });
        }
    }
}

fn verify_html_shell_version_meta(
    html: &str,
    renderer: &RendererApproval,
    budget: &mut StagingBudget,
) {
    let Some(expected) = renderer.approved_shell_version.as_deref() else {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "HTML renderer approval missing approved_shell_version".to_owned(),
        });
        return;
    };
    let expected_meta = format!("<meta name=\"ken-shell-version\" content=\"{expected}\">");
    if html.matches("<meta name=\"ken-shell-version\"").count() != 1
        || !html.contains(&expected_meta)
    {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: format!("HTML ken-shell-version meta did not match approved {expected:?}"),
        });
    }
}

fn verify_offline_reader_assets(
    html: &str,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    decoded_regions: &mut Vec<StagedByteRegion>,
) -> Option<String> {
    verify_offline_reader_style_and_scripts(html, renderer, budget);
    verify_offline_reader_wasm_asset(html, renderer, matcher, limits, budget, decoded_regions)
}

fn verify_offline_reader_style_and_scripts(
    html: &str,
    renderer: &RendererApproval,
    budget: &mut StagingBudget,
) {
    if let Some((style_start, style_end)) = locate_first_tag_body(html, "<style>", "</style>") {
        let style_body = html.get(style_start..style_end).unwrap_or("");
        let actual_style_pin = format!("sha256-{}", sha256_base64(style_body.as_bytes()));
        if renderer.approved_style_sha256_integrity.as_deref() != Some(actual_style_pin.as_str()) {
            budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                detail: format!(
                    "inlined reader stylesheet hash {actual_style_pin} disagreed with approved pin"
                ),
            });
        }
        if !html.contains(&format!("style-src '{actual_style_pin}'")) {
            budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                detail: "CSP style-src pin disagreed with inlined stylesheet".to_owned(),
            });
        }
    } else {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "offline reader missing inlined <style> block".to_owned(),
        });
    }

    if let Some((worker_start, worker_end)) =
        locate_script_body_by_id(html, HTML_WORKER_SOURCE_ELEMENT_ID)
    {
        let worker_body = html.get(worker_start..worker_end).unwrap_or("");
        let actual_worker_sha = sha256_hex(worker_body.as_bytes());
        if renderer.approved_worker_sha256.as_deref() != Some(actual_worker_sha.as_str()) {
            budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                detail: format!(
                    "inlined worker.js SHA-256 {actual_worker_sha} disagreed with approved pin"
                ),
            });
        }
    } else {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "offline reader missing #ken-worker-source element".to_owned(),
        });
    }

    if let Some((boot_start, boot_end)) = locate_first_tag_body(html, "<script>", "</script>") {
        let boot_body = html.get(boot_start..boot_end).unwrap_or("");
        let actual_script_pin = format!("sha256-{}", sha256_base64(boot_body.as_bytes()));
        if renderer.approved_script_sha256_integrity.as_deref() != Some(actual_script_pin.as_str())
        {
            budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                detail: format!(
                    "inlined reader.js hash {actual_script_pin} disagreed with approved pin"
                ),
            });
        }
        if !html.contains(&format!(
            "script-src '{actual_script_pin}' 'wasm-unsafe-eval'"
        )) {
            budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                detail: "CSP script-src pin disagreed with inlined bootstrap script".to_owned(),
            });
        }
    } else {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "offline reader missing inline bootstrap <script> block".to_owned(),
        });
    }
}

fn verify_offline_reader_wasm_asset(
    html: &str,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    decoded_regions: &mut Vec<StagedByteRegion>,
) -> Option<String> {
    let Some((wasm_start, wasm_end)) = locate_script_body_by_id(html, HTML_WASM_ELEMENT_ID) else {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "offline reader missing #ken-wasm-engine element".to_owned(),
        });
        return None;
    };
    let wasm_b64 = html.get(wasm_start..wasm_end).unwrap_or("");
    let est_wasm_len = wasm_b64.len().div_ceil(4).saturating_mul(3);
    if !budget.reserve_decoded_bytes(est_wasm_len, "wasm_bytes") {
        return None;
    }
    let decoded_wasm = match decode_base64_bounded(
        wasm_b64.as_bytes(),
        limits.offline_reader.max_encoded_wasm_bytes,
        limits.offline_reader.max_wasm_bytes,
    ) {
        Ok(b) => b,
        Err(HtmlCarrierError::LimitExceeded {
            kind,
            limit,
            actual,
        }) => {
            budget.push_review(StagingBlockReason::DecodedSizeLimitExceeded {
                limit_kind: kind,
                limit,
                actual,
            });
            return None;
        }
        Err(err) => {
            budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
                detail: format!("embedded WASM base64 decode failed: {err}"),
            });
            return None;
        }
    };
    if !decoded_wasm.starts_with(&WASM_MAGIC_V1) {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "embedded WASM binary lacked valid WebAssembly v1 magic header".to_owned(),
        });
        return None;
    }
    let actual_wasm_sha = sha256_hex(&decoded_wasm);
    if renderer.approved_wasm_sha256.as_deref() != Some(actual_wasm_sha.as_str()) {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: format!(
                "embedded WASM SHA-256 {actual_wasm_sha} disagreed with approved WASM pin"
            ),
        });
    }
    let expected_meta = format!("<meta name=\"ken-wasm-sha256\" content=\"{actual_wasm_sha}\">");
    let expected_attr = format!("{HTML_WASM_SHA256_ATTR}=\"{actual_wasm_sha}\"");
    let expected_fact = format!("<dd id=\"ken-fact-wasm-sha256\">{actual_wasm_sha}</dd>");
    if !html.contains(&expected_meta)
        || !html.contains(&expected_attr)
        || !html.contains(&expected_fact)
    {
        budget.push_deny(StagingBlockReason::ChangedOrUnapprovedReader {
            detail: "HTML WASM SHA-256 metadata disagreed with decoded WASM binary".to_owned(),
        });
    }

    if matcher.scan_raw_bytes(
        &decoded_wasm,
        SurfaceCategory::Wasm,
        "html#ken-wasm-engine/decoded.wasm",
        budget,
    ) != RawByteScanOutcome::Clean
    {
        return None;
    }

    decoded_regions.push(StagedByteRegion {
        logical_location: "html#ken-wasm-engine/decoded.wasm".to_owned(),
        entry_kind: StagedEntryKind::DecodedWasmBinary,
        content_type: "application/wasm".to_owned(),
        transformations: BTreeSet::from(["base64_standard_decode".to_owned()]),
        source_dependencies: BTreeSet::from([
            renderer.template_id.clone(),
            actual_wasm_sha.clone(),
        ]),
        classification: FieldClassification::Public,
        byte_offset: None,
        byte_len: decoded_wasm.len(),
        sha256: actual_wasm_sha.clone(),
        nesting_depth: 1,
    });

    Some(actual_wasm_sha)
}

fn decompose_html_top_level_regions(
    html: &str,
    html_bytes: &[u8],
    renderer: &RendererApproval,
    carrier_sha256: &str,
    wasm_sha256: Option<&str>,
    budget: &mut StagingBudget,
) -> Vec<StagedByteRegion> {
    match renderer.carrier_kind {
        StagedCarrierKind::HtmlInertV1 => {
            decompose_inert_html_regions(html, html_bytes, renderer, carrier_sha256, budget)
        }
        StagedCarrierKind::HtmlOfflineReaderV1 => decompose_offline_reader_regions(
            html,
            html_bytes,
            renderer,
            carrier_sha256,
            wasm_sha256,
            budget,
        ),
        StagedCarrierKind::KenBinaryV2 => Vec::new(),
    }
}

fn decompose_inert_html_regions(
    html: &str,
    html_bytes: &[u8],
    renderer: &RendererApproval,
    carrier_sha256: &str,
    budget: &mut StagingBudget,
) -> Vec<StagedByteRegion> {
    let Some(main_start) = html.find("<main>") else {
        return Vec::new();
    };
    let Some((payload_tag_start, payload_body_start, payload_body_end)) =
        locate_script_span_by_id(html, HTML_PAYLOAD_ELEMENT_ID)
    else {
        return Vec::new();
    };
    if !(main_start <= payload_tag_start
        && payload_tag_start <= payload_body_start
        && payload_body_start <= payload_body_end
        && payload_body_end <= html_bytes.len())
    {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "inert HTML sections out of canonical order".to_owned(),
        });
        return Vec::new();
    }

    let tpl = &renderer.template_id;
    let spans: [(&str, StagedEntryKind, &str, usize, usize, &str); 5] = [
        (
            "html.head_and_meta",
            StagedEntryKind::HtmlHeadAndMeta,
            "text/html; charset=utf-8",
            0,
            main_start,
            tpl,
        ),
        (
            "html.static_fallback",
            StagedEntryKind::HtmlStaticFallback,
            "text/html; charset=utf-8",
            main_start,
            payload_tag_start,
            tpl,
        ),
        (
            "html.inert_payload_open_tag",
            StagedEntryKind::HtmlInertPayloadOpenTag,
            "text/html; charset=utf-8",
            payload_tag_start,
            payload_body_start,
            tpl,
        ),
        (
            "html.inert_carrier_payload",
            StagedEntryKind::HtmlInertCarrierPayload,
            crate::html::HTML_PAYLOAD_MIME_TYPE,
            payload_body_start,
            payload_body_end,
            carrier_sha256,
        ),
        (
            "html.closing_shell",
            StagedEntryKind::HtmlClosingShell,
            "text/html; charset=utf-8",
            payload_body_end,
            html_bytes.len(),
            tpl,
        ),
    ];

    build_contiguous_html_regions(html_bytes, &spans)
}

struct OfflineReaderBoundaries {
    style_start: usize,
    page_start: usize,
    noscript_start: usize,
    main_start: usize,
    results_start: usize,
    pay_tag: usize,
    pay_body_s: usize,
    pay_body_e: usize,
    wasm_body_s: usize,
    wasm_body_e: usize,
    worker_body_s: usize,
    worker_body_e: usize,
    boot_body_s: usize,
    boot_body_e: usize,
}

fn locate_offline_reader_boundaries(
    html: &str,
    total_len: usize,
) -> Option<OfflineReaderBoundaries> {
    let style_start = html.find("<style>")?;
    let page_start = html.find("<div class=\"ken-page\">")?;
    let noscript_start = html.find("<noscript>")?;
    let main_start = html.find("<main class=\"ken-grid\">")?;
    let results_start = html.find("<section id=\"ken-recomputed-section\"")?;
    let (pay_tag, pay_body_s, pay_body_e) =
        locate_script_span_by_id(html, HTML_PAYLOAD_ELEMENT_ID)?;
    let (wasm_tag, wasm_body_s, wasm_body_e) =
        locate_script_span_by_id(html, HTML_WASM_ELEMENT_ID)?;
    let (worker_tag, worker_body_s, worker_body_e) =
        locate_script_span_by_id(html, HTML_WORKER_SOURCE_ELEMENT_ID)?;
    let boot_tag_rel = html.get(worker_body_e..)?.find("<script>")?;
    let boot_tag = worker_body_e.checked_add(boot_tag_rel)?;
    let boot_body_s = boot_tag.checked_add("<script>".len())?;
    let (boot_body_e, _) = find_close_tag_ci(html, boot_body_s, "</script>")?;

    let ordered = [
        0,
        style_start,
        page_start,
        noscript_start,
        main_start,
        results_start,
        pay_tag,
        pay_body_s,
        pay_body_e,
        wasm_tag,
        wasm_body_s,
        wasm_body_e,
        worker_tag,
        worker_body_s,
        worker_body_e,
        boot_tag,
        boot_body_s,
        boot_body_e,
        total_len,
    ];
    if ordered.windows(2).any(|w| w[0] > w[1]) {
        return None;
    }
    Some(OfflineReaderBoundaries {
        style_start,
        page_start,
        noscript_start,
        main_start,
        results_start,
        pay_tag,
        pay_body_s,
        pay_body_e,
        wasm_body_s,
        wasm_body_e,
        worker_body_s,
        worker_body_e,
        boot_body_s,
        boot_body_e,
    })
}

struct HtmlSpanSpec<'a> {
    loc: &'a str,
    kind: StagedEntryKind,
    content_type: &'a str,
    start: usize,
    end: usize,
    dep: &'a str,
}

fn decompose_offline_reader_regions(
    html: &str,
    html_bytes: &[u8],
    renderer: &RendererApproval,
    carrier_sha256: &str,
    wasm_sha256: Option<&str>,
    budget: &mut StagingBudget,
) -> Vec<StagedByteRegion> {
    let Some(b) = locate_offline_reader_boundaries(html, html_bytes.len()) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "offline reader HTML sections missing or out of canonical order".to_owned(),
        });
        return Vec::new();
    };
    let tpl = renderer.template_id.as_str();
    let wasm_dep = wasm_sha256.unwrap_or(tpl);
    let mut specs = Vec::with_capacity(15);
    push_offline_shell_head_specs(&mut specs, &b, tpl);
    push_offline_shell_script_specs(
        &mut specs,
        &b,
        html_bytes.len(),
        tpl,
        carrier_sha256,
        wasm_dep,
    );
    build_contiguous_html_regions_from_specs(html_bytes, &specs)
}

fn push_offline_shell_head_specs<'a>(
    out: &mut Vec<HtmlSpanSpec<'a>>,
    b: &OfflineReaderBoundaries,
    tpl: &'a str,
) {
    let html_ct = "text/html; charset=utf-8";
    out.extend([
        HtmlSpanSpec {
            loc: "html.head_and_meta",
            kind: StagedEntryKind::HtmlHeadAndMeta,
            content_type: html_ct,
            start: 0,
            end: b.style_start,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.inline_style",
            kind: StagedEntryKind::HtmlInlineStyle,
            content_type: "text/css",
            start: b.style_start,
            end: b.page_start,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.header_and_controls",
            kind: StagedEntryKind::HtmlHeaderAndControls,
            content_type: html_ct,
            start: b.page_start,
            end: b.noscript_start,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.noscript_notice",
            kind: StagedEntryKind::HtmlNoscriptNotice,
            content_type: html_ct,
            start: b.noscript_start,
            end: b.main_start,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.static_fallback",
            kind: StagedEntryKind::HtmlStaticFallback,
            content_type: html_ct,
            start: b.main_start,
            end: b.results_start,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.results_and_facts_shell",
            kind: StagedEntryKind::HtmlResultsAndFactsShell,
            content_type: html_ct,
            start: b.results_start,
            end: b.pay_tag,
            dep: tpl,
        },
    ]);
}

fn push_offline_shell_script_specs<'a>(
    out: &mut Vec<HtmlSpanSpec<'a>>,
    b: &OfflineReaderBoundaries,
    total_len: usize,
    tpl: &'a str,
    carrier_sha256: &'a str,
    wasm_dep: &'a str,
) {
    let html_ct = "text/html; charset=utf-8";
    out.extend([
        HtmlSpanSpec {
            loc: "html.inert_payload_open_tag",
            kind: StagedEntryKind::HtmlInertPayloadOpenTag,
            content_type: html_ct,
            start: b.pay_tag,
            end: b.pay_body_s,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.inert_carrier_payload",
            kind: StagedEntryKind::HtmlInertCarrierPayload,
            content_type: crate::html::HTML_PAYLOAD_MIME_TYPE,
            start: b.pay_body_s,
            end: b.pay_body_e,
            dep: carrier_sha256,
        },
        HtmlSpanSpec {
            loc: "html.wasm_engine_open_tag",
            kind: StagedEntryKind::HtmlWasmEngineOpenTag,
            content_type: html_ct,
            start: b.pay_body_e,
            end: b.wasm_body_s,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.wasm_engine_payload",
            kind: StagedEntryKind::HtmlWasmEnginePayload,
            content_type: HTML_WASM_MIME_TYPE,
            start: b.wasm_body_s,
            end: b.wasm_body_e,
            dep: wasm_dep,
        },
        HtmlSpanSpec {
            loc: "html.worker_script_open_tag",
            kind: StagedEntryKind::HtmlWorkerScriptOpenTag,
            content_type: html_ct,
            start: b.wasm_body_e,
            end: b.worker_body_s,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.worker_script_payload",
            kind: StagedEntryKind::HtmlWorkerScriptPayload,
            content_type: HTML_WORKER_SOURCE_MIME_TYPE,
            start: b.worker_body_s,
            end: b.worker_body_e,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.bootstrap_script_open_tag",
            kind: StagedEntryKind::HtmlBootstrapScriptOpenTag,
            content_type: html_ct,
            start: b.worker_body_e,
            end: b.boot_body_s,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.bootstrap_script_payload",
            kind: StagedEntryKind::HtmlBootstrapScriptPayload,
            content_type: "application/javascript",
            start: b.boot_body_s,
            end: b.boot_body_e,
            dep: tpl,
        },
        HtmlSpanSpec {
            loc: "html.closing_shell",
            kind: StagedEntryKind::HtmlClosingShell,
            content_type: html_ct,
            start: b.boot_body_e,
            end: total_len,
            dep: tpl,
        },
    ]);
}

fn build_contiguous_html_regions_from_specs(
    html_bytes: &[u8],
    specs: &[HtmlSpanSpec<'_>],
) -> Vec<StagedByteRegion> {
    let mut out = Vec::with_capacity(specs.len());
    for s in specs {
        let slice = html_bytes.get(s.start..s.end).unwrap_or(&[]);
        let mut transforms = BTreeSet::new();
        if matches!(
            s.kind,
            StagedEntryKind::HtmlInertCarrierPayload | StagedEntryKind::HtmlWasmEnginePayload
        ) {
            transforms.insert("base64_standard".to_owned());
        } else {
            transforms.insert("approved_html_template".to_owned());
        }
        out.push(StagedByteRegion {
            logical_location: s.loc.to_owned(),
            entry_kind: s.kind.clone(),
            content_type: s.content_type.to_owned(),
            transformations: transforms,
            source_dependencies: BTreeSet::from([s.dep.to_owned()]),
            classification: FieldClassification::Public,
            byte_offset: Some(s.start),
            byte_len: slice.len(),
            sha256: sha256_hex(slice),
            nesting_depth: 0,
        });
    }
    out
}

fn build_contiguous_html_regions(
    html_bytes: &[u8],
    spans: &[(&str, StagedEntryKind, &str, usize, usize, &str)],
) -> Vec<StagedByteRegion> {
    let mut out = Vec::with_capacity(spans.len());
    for (loc, kind, content_type, start, end, dep) in spans {
        let slice = html_bytes.get(*start..*end).unwrap_or(&[]);
        let mut transforms = BTreeSet::new();
        if matches!(
            kind,
            StagedEntryKind::HtmlInertCarrierPayload | StagedEntryKind::HtmlWasmEnginePayload
        ) {
            transforms.insert("base64_standard".to_owned());
        } else {
            transforms.insert("approved_html_template".to_owned());
        }
        out.push(StagedByteRegion {
            logical_location: (*loc).to_owned(),
            entry_kind: kind.clone(),
            content_type: (*content_type).to_owned(),
            transformations: transforms,
            source_dependencies: BTreeSet::from([(*dep).to_owned()]),
            classification: FieldClassification::Public,
            byte_offset: Some(*start),
            byte_len: slice.len(),
            sha256: sha256_hex(slice),
            nesting_depth: 0,
        });
    }
    out
}

struct ParsedKenFrame<'a> {
    path: &'a str,
    data: &'a [u8],
    frame_start: usize,
    frame_end: usize,
}

fn parse_next_ken_frame<'a>(
    bytes: &'a [u8],
    offset: usize,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
) -> Option<ParsedKenFrame<'a>> {
    let Some(path_len_u16) = read_u16_be(bytes, offset) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "truncated payload path_len".to_owned(),
        });
        return None;
    };
    let path_len = usize::from(path_len_u16);
    let path_start = offset.checked_add(2)?;
    let path_end = path_start.checked_add(path_len)?;
    let Some(path_slice) = bytes.get(path_start..path_end) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "truncated payload path bytes".to_owned(),
        });
        return None;
    };
    let Ok(path) = std::str::from_utf8(path_slice) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "payload path is not valid UTF-8".to_owned(),
        });
        return None;
    };
    let Some(data_len_u64) = read_u64_be(bytes, path_end) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "truncated payload data_len".to_owned(),
        });
        return None;
    };
    let Ok(data_len) = usize::try_from(data_len_u64) else {
        budget.push_review(StagingBlockReason::DecodedSizeLimitExceeded {
            limit_kind: "total_decoded_bytes",
            limit: limits.max_total_decoded_bytes,
            actual: usize::MAX,
        });
        return None;
    };
    let data_start = path_end.checked_add(8)?;
    let Some(data_end) = data_start.checked_add(data_len) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "payload data_len overflow".to_owned(),
        });
        return None;
    };
    let Some(data) = bytes.get(data_start..data_end) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("truncated payload bytes for {path:?}"),
        });
        return None;
    };
    Some(ParsedKenFrame {
        path,
        data,
        frame_start: offset,
        frame_end: data_end,
    })
}

struct ParsedKenHeader<'a> {
    header_slice: &'a [u8],
    manifest_slice: &'a [u8],
    manifest: crate::v2::BundleManifestV2,
    manifest_end: usize,
    payload_count: usize,
}

fn parse_ken_header_and_manifest<'a>(
    bytes: &'a [u8],
    limits: &StagingLimits,
    budget: &mut StagingBudget,
) -> Option<ParsedKenHeader<'a>> {
    let Some(header_slice) = bytes.get(..CARRIER_HEADER_LEN) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("truncated .ken header ({} bytes)", bytes.len()),
        });
        return None;
    };
    if header_slice.get(..8) != Some(CARRIER_MAGIC.as_slice()) {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "invalid .ken carrier magic prefix".to_owned(),
        });
        return None;
    }
    let wire_version = read_u16_be(header_slice, 8)?;
    let flags = read_u16_be(header_slice, 10)?;
    let manifest_len = usize::try_from(read_u32_be(header_slice, 12)?).ok()?;
    let payload_count = usize::try_from(read_u32_be(header_slice, 16)?).ok()?;
    if wire_version != CARRIER_WIRE_VERSION_V2 || flags != 0 {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("unsupported .ken wire_version={wire_version} flags={flags}"),
        });
        return None;
    }
    let Some(manifest_end) = CARRIER_HEADER_LEN.checked_add(manifest_len) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "manifest length overflow".to_owned(),
        });
        return None;
    };
    let Some(manifest_slice) = bytes.get(CARRIER_HEADER_LEN..manifest_end) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "truncated .ken manifest bytes".to_owned(),
        });
        return None;
    };
    let manifest = match parse_manifest_v2_bytes(manifest_slice, limits.bundle) {
        Ok(m) => m,
        Err(err) => {
            budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
                detail: format!("invalid .ken manifest: {err}"),
            });
            return None;
        }
    };
    let Ok(canonical_manifest) = encode_manifest_v2_jcs(&manifest) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "manifest canonicalization failed".to_owned(),
        });
        return None;
    };
    if manifest_slice != canonical_manifest.as_slice() {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: "non-canonical manifest bytes inside .ken carrier".to_owned(),
        });
    }
    Some(ParsedKenHeader {
        header_slice,
        manifest_slice,
        manifest,
        manifest_end,
        payload_count,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reparse_ken_bytes_recursive(
    bytes: &[u8],
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    parent_path: Option<&str>,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) -> Option<(String, usize)> {
    if !budget.tick() {
        return None;
    }
    let parsed = parse_ken_header_and_manifest(bytes, limits, budget)?;
    let header_slice = parsed.header_slice;
    let manifest_slice = parsed.manifest_slice;
    let manifest = parsed.manifest;
    let manifest_end = parsed.manifest_end;
    let payload_count = parsed.payload_count;
    let loc_prefix = parent_path.map_or_else(String::new, |p| format!("{p}::"));

    push_ken_header_and_manifest_regions(
        header_slice,
        manifest_slice,
        &manifest.artifact_digest,
        inventory_depth,
        parent_path,
        &loc_prefix,
        renderer,
        regions,
    );

    let manifest_by_path: BTreeMap<&str, &BundleEntryV2> = manifest
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();
    for entry in &manifest.entries {
        if !budget.tick() {
            return None;
        }
        audit_manifest_entry(
            entry,
            &loc_prefix,
            carrier_nesting_depth,
            renderer,
            matcher,
            budget,
        );
    }

    let mut offset = manifest_end;
    for _ in 0..payload_count {
        if !budget.tick() {
            return None;
        }
        let frame = parse_next_ken_frame(bytes, offset, limits, budget)?;
        offset = frame.frame_end;

        let Some(entry) = manifest_by_path.get(frame.path) else {
            budget.push_deny(StagingBlockReason::UnusedBlob {
                location: format!("{loc_prefix}{}", frame.path),
                detail: "carrier payload absent from v2 manifest".to_owned(),
            });
            continue;
        };
        let frame_slice = bytes.get(frame.frame_start..frame.frame_end).unwrap_or(&[]);
        let region_loc = format!("{loc_prefix}entry:{}", frame.path);
        push_ken_entry_region(
            entry,
            frame_slice,
            frame.data,
            frame.frame_start,
            &manifest.artifact_digest,
            inventory_depth,
            parent_path,
            &region_loc,
            regions,
        );
        inspect_embedded_entry_payload(
            entry,
            frame.data,
            &region_loc,
            carrier_nesting_depth,
            inventory_depth,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
    }

    if offset < bytes.len() {
        budget.push_deny(StagingBlockReason::TrailingContent {
            location: format!("{loc_prefix}ken.eof"),
            extra_bytes: bytes.len().saturating_sub(offset),
        });
    } else if let Err(err) = decode_carrier_v2(bytes, limits.bundle) {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("carrier v2 verification failed: {err}"),
        });
    }
    if regions.len() > limits.max_inventory_regions {
        budget.push_review(StagingBlockReason::WorkBudgetExhausted {
            limit_kind: "inventory_regions",
            limit: u64::try_from(limits.max_inventory_regions).unwrap_or(u64::MAX),
            actual: u64::try_from(regions.len()).unwrap_or(u64::MAX),
        });
        return None;
    }
    Some((manifest.artifact_digest, offset))
}

#[allow(clippy::too_many_arguments)]
fn push_ken_header_and_manifest_regions(
    header_slice: &[u8],
    manifest_slice: &[u8],
    artifact_digest: &str,
    inventory_depth: usize,
    parent_path: Option<&str>,
    loc_prefix: &str,
    renderer: &RendererApproval,
    regions: &mut Vec<StagedByteRegion>,
) {
    if inventory_depth == 0 {
        regions.push(StagedByteRegion {
            logical_location: "ken.header".to_owned(),
            entry_kind: StagedEntryKind::CarrierHeader,
            content_type: "application/vnd.ken.carrier-header+v2".to_owned(),
            transformations: BTreeSet::from(["carrier_v2_frame".to_owned()]),
            source_dependencies: BTreeSet::from([renderer.template_id.clone()]),
            classification: FieldClassification::Public,
            byte_offset: Some(0),
            byte_len: CARRIER_HEADER_LEN,
            sha256: sha256_hex(header_slice),
            nesting_depth: 0,
        });
    }
    regions.push(StagedByteRegion {
        logical_location: format!("{loc_prefix}ken.manifest"),
        entry_kind: if let Some(parent) = parent_path {
            StagedEntryKind::NestedManifest {
                parent_path: parent.to_owned(),
            }
        } else {
            StagedEntryKind::CanonicalManifest
        },
        content_type: "application/json; profile=ken.investigation-bundle/v2".to_owned(),
        transformations: BTreeSet::from(["jcs_canonicalize".to_owned()]),
        source_dependencies: BTreeSet::from([artifact_digest.to_owned()]),
        classification: FieldClassification::Public,
        byte_offset: if inventory_depth == 0 {
            Some(CARRIER_HEADER_LEN)
        } else {
            None
        },
        byte_len: manifest_slice.len(),
        sha256: sha256_hex(manifest_slice),
        nesting_depth: inventory_depth,
    });
}

#[allow(clippy::too_many_arguments)]
fn push_ken_entry_region(
    entry: &BundleEntryV2,
    frame_slice: &[u8],
    data_slice: &[u8],
    frame_start: usize,
    artifact_digest: &str,
    inventory_depth: usize,
    parent_path: Option<&str>,
    region_loc: &str,
    regions: &mut Vec<StagedByteRegion>,
) {
    let entry_kind = if let Some(parent) = parent_path {
        StagedEntryKind::NestedCarrierEntry {
            parent_path: parent.to_owned(),
            role: entry.role,
            path: entry.path.clone(),
        }
    } else {
        StagedEntryKind::EmbeddedBundleEntry {
            role: entry.role,
            path: entry.path.clone(),
        }
    };
    regions.push(StagedByteRegion {
        logical_location: region_loc.to_owned(),
        entry_kind,
        content_type: content_type_for_role(entry.role, data_slice).to_owned(),
        transformations: BTreeSet::from(["carrier_v2_frame".to_owned()]),
        source_dependencies: BTreeSet::from([artifact_digest.to_owned(), entry.sha256.clone()]),
        classification: FieldClassification::Public,
        byte_offset: if inventory_depth == 0 {
            Some(frame_start)
        } else {
            None
        },
        byte_len: if inventory_depth == 0 {
            frame_slice.len()
        } else {
            data_slice.len()
        },
        sha256: if inventory_depth == 0 {
            sha256_hex(frame_slice)
        } else {
            sha256_hex(data_slice)
        },
        nesting_depth: inventory_depth,
    });
}

fn audit_manifest_entry(
    entry: &BundleEntryV2,
    loc_prefix: &str,
    carrier_nesting_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    let path_surface = if carrier_nesting_depth > 0 {
        SurfaceCategory::NestedFile
    } else {
        SurfaceCategory::Path
    };
    inspect_text_surface(
        &entry.path,
        path_surface,
        &format!("{loc_prefix}path:{}", entry.path),
        matcher,
        budget,
    );

    if !renderer.allowed_bundle_roles.contains(&entry.role) {
        if entry.role == BundleRoleV2::Auxiliary {
            budget.push_deny(StagingBlockReason::UnusedBlob {
                location: format!("{loc_prefix}{}", entry.path),
                detail: "unapproved auxiliary blob entry is forbidden".to_owned(),
            });
        }
        budget.push_deny(StagingBlockReason::DisallowedBundleRole {
            role: entry.role.as_str().to_owned(),
            path: entry.path.clone(),
        });
    }

    if let EntryAvailabilityV2::External { locator } = &entry.availability {
        if !renderer.allow_external_entries {
            budget.push_deny(StagingBlockReason::DisallowedExternalEntry {
                path: entry.path.clone(),
            });
        }
        let loc_surface = if carrier_nesting_depth > 0 {
            SurfaceCategory::NestedFile
        } else {
            SurfaceCategory::ExternalLocator
        };
        inspect_text_surface(
            locator,
            loc_surface,
            &format!("{loc_prefix}external:{}", entry.path),
            matcher,
            budget,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_embedded_entry_payload(
    entry: &BundleEntryV2,
    data_slice: &[u8],
    region_loc: &str,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    if data_slice.starts_with(CARRIER_MAGIC) {
        inspect_nested_ken_entry(
            entry,
            data_slice,
            region_loc,
            carrier_nesting_depth,
            inventory_depth,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
        return;
    }

    let trimmed_start = data_slice
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());
    let json_extension = std::path::Path::new(&entry.path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("jsonl"));
    if matches!(trimmed_start, Some(b'{' | b'[' | b'"'))
        || (trimmed_start.is_some() && json_extension && !looks_like_html_carrier(data_slice))
    {
        inspect_json_entry_bytes(
            data_slice,
            entry.role,
            region_loc,
            carrier_nesting_depth,
            inventory_depth,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
    } else if looks_like_html_carrier(data_slice) {
        inspect_nested_html_entry(
            entry,
            data_slice,
            region_loc,
            carrier_nesting_depth,
            inventory_depth,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
    } else {
        let text = String::from_utf8_lossy(data_slice);
        let surface = if carrier_nesting_depth > 0 {
            SurfaceCategory::NestedFile
        } else {
            SurfaceCategory::BundlePayload
        };
        inspect_text_surface(&text, surface, region_loc, matcher, budget);
        inspect_possible_base64_nested_carrier(
            &text,
            region_loc,
            carrier_nesting_depth,
            inventory_depth,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_nested_ken_entry(
    entry: &BundleEntryV2,
    data_slice: &[u8],
    region_loc: &str,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    if !renderer.allow_nested_carriers {
        budget.push_deny(StagingBlockReason::DisallowedNestedCarrier {
            path: entry.path.clone(),
        });
        return;
    }
    let next_carrier_depth = carrier_nesting_depth.saturating_add(1);
    if next_carrier_depth > limits.max_nesting_depth {
        budget.push_review(StagingBlockReason::NestingDepthExceeded {
            limit_kind: "carrier_nesting_depth",
            limit: limits.max_nesting_depth,
            actual: next_carrier_depth,
        });
        return;
    }
    if !budget.reserve_decoded_bytes(data_slice.len(), "total_decoded_bytes") {
        return;
    }
    let _ = reparse_ken_bytes_recursive(
        data_slice,
        next_carrier_depth,
        inventory_depth.saturating_add(1),
        Some(region_loc),
        renderer,
        matcher,
        limits,
        budget,
        regions,
    );
}

#[allow(clippy::too_many_arguments)]
fn inspect_nested_html_entry(
    entry: &BundleEntryV2,
    data_slice: &[u8],
    region_loc: &str,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    inspect_nested_html_bytes(
        data_slice,
        &entry.path,
        region_loc,
        carrier_nesting_depth,
        inventory_depth,
        renderer,
        matcher,
        limits,
        budget,
        regions,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_nested_html_bytes(
    data_slice: &[u8],
    disallow_path: &str,
    region_loc: &str,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    if !renderer.allow_nested_carriers {
        budget.push_deny(StagingBlockReason::DisallowedNestedCarrier {
            path: disallow_path.to_owned(),
        });
        return;
    }
    let next_carrier_depth = carrier_nesting_depth.saturating_add(1);
    if next_carrier_depth > limits.max_nesting_depth {
        budget.push_review(StagingBlockReason::NestingDepthExceeded {
            limit_kind: "carrier_nesting_depth",
            limit: limits.max_nesting_depth,
            actual: next_carrier_depth,
        });
        return;
    }
    let pre_doc_remaining = budget.remaining_decoded_bytes();
    if !budget.reserve_decoded_bytes(data_slice.len(), "total_decoded_bytes") {
        return;
    }
    let Ok(nested_html) = std::str::from_utf8(data_slice) else {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("nested HTML entry {region_loc} is not valid UTF-8"),
        });
        return;
    };

    let (nested_html_limits, _) = clamp_html_limits_to_budget(
        limits.html,
        limits.max_staged_bytes.min(pre_doc_remaining),
        budget.remaining_decoded_bytes(),
    );

    let decoded_nested =
        match decode_html_carrier_v2(data_slice, HtmlCarrierProfile::V1, nested_html_limits) {
            Ok(decoded) => {
                if budget.reserve_decoded_bytes(
                    decoded.extracted.carrier_bytes.len(),
                    "total_decoded_bytes",
                ) {
                    Some(decoded)
                } else {
                    None
                }
            }
            Err(HtmlCarrierError::LimitExceeded {
                kind,
                limit,
                actual,
            }) => {
                budget.push_review(StagingBlockReason::DecodedSizeLimitExceeded {
                    limit_kind: kind,
                    limit,
                    actual,
                });
                None
            }
            Err(HtmlCarrierError::MissingPayload)
                if !nested_html.contains(HTML_PAYLOAD_ELEMENT_ID) =>
            {
                None
            }
            Err(err) => {
                budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
                    detail: format!("nested HTML carrier extraction failed at {region_loc}: {err}"),
                });
                None
            }
        };

    let nested_scope = if decoded_nested.is_some() {
        HtmlSurfaceScope::NestedVerifiedInertPayload
    } else {
        HtmlSurfaceScope::NestedUnverified
    };
    let surface_ctx = HtmlSurfaceContext {
        carrier_nesting_depth: next_carrier_depth,
        inventory_depth: inventory_depth.saturating_add(1),
        renderer,
        matcher,
        limits,
    };
    inspect_html_document_surfaces(
        nested_html,
        StagedCarrierKind::HtmlInertV1,
        nested_scope,
        &surface_ctx,
        budget,
        regions,
    );

    if let Some(decoded_nested) = decoded_nested {
        let _ = reparse_ken_bytes_recursive(
            &decoded_nested.extracted.carrier_bytes,
            next_carrier_depth,
            inventory_depth.saturating_add(1),
            Some(region_loc),
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
    }
}

pub(crate) fn looks_like_html_carrier(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let head = s.trim_start();
    let lower_head: String = head
        .chars()
        .take(64)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    lower_head.starts_with("<!doctype html")
        || lower_head.starts_with("<html")
        || s.contains(HTML_PAYLOAD_ELEMENT_ID)
}

fn content_type_for_role(role: BundleRoleV2, data: &[u8]) -> &'static str {
    if data.starts_with(CARRIER_MAGIC) {
        return "application/vnd.ken.carrier+v2";
    }
    if looks_like_html_carrier(data) {
        return "text/html; charset=utf-8";
    }
    match role {
        BundleRoleV2::Query => "application/json; profile=data-query-ir/v1",
        BundleRoleV2::BaseCatalog => "application/json; profile=wesley-data-catalog/v2",
        BundleRoleV2::EvidenceCatalog => "application/json; profile=ken.evidence-catalog/v1",
        BundleRoleV2::CoverageManifest => "application/json; profile=ken.coverage-manifest/v1",
        BundleRoleV2::ParentManifest => "application/json; profile=ken.investigation-bundle/v2",
        BundleRoleV2::Auxiliary => "application/octet-stream",
        _ => "application/json",
    }
}

fn locate_script_span_by_id(html: &str, element_id: &str) -> Option<(usize, usize, usize)> {
    let needle = format!("<script id=\"{element_id}\"");
    let tag_start = html.find(&needle)?;
    let gt_rel = html.get(tag_start..)?.find('>')?;
    let body_start = tag_start.checked_add(gt_rel)?.checked_add(1)?;
    let (body_end, _) = find_close_tag_ci(html, body_start, "</script>")?;
    Some((tag_start, body_start, body_end))
}

fn locate_script_body_by_id(html: &str, element_id: &str) -> Option<(usize, usize)> {
    let (_, body_start, body_end) = locate_script_span_by_id(html, element_id)?;
    Some((body_start, body_end))
}

fn locate_first_tag_body(
    html: &str,
    open_tag: &str,
    close_tag_lower: &str,
) -> Option<(usize, usize)> {
    let open_start = html.find(open_tag)?;
    let body_start = open_start.checked_add(open_tag.len())?;
    let (body_end, _) = find_close_tag_ci(html, body_start, close_tag_lower)?;
    Some((body_start, body_end))
}

fn sha256_base64(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    crate::html::base64_encode_digest(&digest)
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let arr: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_u64_be(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let arr: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publisher::staging::inventory::RendererApproval;
    use crate::publisher::staging::surfaces::{MarkerMatcher, StagingBudget};

    #[test]
    fn reparse_top_level_html_enforces_decoded_limit_before_allocation_on_reordered_script_attrs() {
        let oversized_b64 = "AAAA".repeat(1024);
        let html = format!(
            concat!(
                "<!DOCTYPE html>\n",
                "<html lang=\"en\">\n",
                "<head>\n",
                "<meta charset=\"utf-8\">\n",
                "<meta name=\"ken-shell-version\" content=\"ken.shell-inert/v1\">\n",
                "<title>Test</title>\n",
                "</head>\n",
                "<body>\n",
                "<main><p>Static summary</p></main>\n",
                "<script type=\"application/vnd.ken.carrier+base64\" ",
                "id=\"ken-investigation-payload\" ",
                "data-ken-profile=\"ken.html-carrier/v1\" ",
                "data-ken-encoding=\"base64\">{oversized_b64}</script>\n",
                "</body>\n",
                "</html>\n"
            ),
            oversized_b64 = oversized_b64
        );
        let html_bytes = html.as_bytes();
        let limits = StagingLimits {
            max_total_decoded_bytes: html_bytes.len().saturating_add(256),
            ..StagingLimits::default()
        };
        let renderer = RendererApproval {
            template_id: "template.inert/v1".to_owned(),
            output_shape: "html.inert/v1".to_owned(),
            carrier_kind: StagedCarrierKind::HtmlInertV1,
            approved_shell_version: Some("ken.shell-inert/v1".to_owned()),
            approved_wasm_sha256: None,
            approved_script_sha256_integrity: None,
            approved_style_sha256_integrity: None,
            approved_worker_sha256: None,
            allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
            allow_nested_carriers: false,
            allow_external_entries: false,
        };
        let matcher = MarkerMatcher::build(&BTreeSet::new(), None);
        let mut budget = StagingBudget::new(&limits, limits.max_total_decoded_bytes, 100_000);

        let reparsed = reparse_top_level_html(
            html_bytes,
            HtmlCarrierProfile::V1,
            &renderer,
            &matcher,
            &limits,
            &mut budget,
        );
        assert!(reparsed.is_none());
        assert!(
            budget.deny_reasons.is_empty(),
            "pre-allocation limit must yield pure Review without MalformedStagedCarrier: {:?}",
            budget.deny_reasons
        );
        assert!(
            budget
                .review_reasons
                .iter()
                .any(|r| matches!(r, StagingBlockReason::DecodedSizeLimitExceeded { .. })),
            "expected DecodedSizeLimitExceeded in review_reasons, got {:?}",
            budget.review_reasons
        );
    }

    #[test]
    fn verify_offline_reader_wasm_asset_denies_marker_before_recording_public_region_and_charges_budget()
     {
        use crate::publisher::staging::inventory::SurfaceViolationKind;
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        let mut wasm = WASM_MAGIC_V1.to_vec();
        wasm.extend_from_slice(b"SYNTH_WASM_UNIT_MARKER");
        let wasm_sha = sha256_hex(&wasm);
        // Standard base64 encoder for the small synthetic test payload.
        let mut wasm_b64 = String::new();
        for chunk in wasm.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            wasm_b64.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            wasm_b64.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            wasm_b64.push(if chunk.len() > 1 {
                char::from(TABLE[((n >> 6) & 0x3f) as usize])
            } else {
                '='
            });
            wasm_b64.push(if chunk.len() > 2 {
                char::from(TABLE[(n & 0x3f) as usize])
            } else {
                '='
            });
        }

        let html = format!(
            concat!(
                "<meta name=\"ken-wasm-sha256\" content=\"{sha}\">",
                "<dd id=\"ken-fact-wasm-sha256\">{sha}</dd>",
                "<script id=\"ken-wasm-engine\" {attr}=\"{sha}\">{b64}</script>"
            ),
            sha = wasm_sha,
            attr = HTML_WASM_SHA256_ATTR,
            b64 = wasm_b64,
        );
        let renderer = RendererApproval::for_current_offline_reader(
            "template.offline/v1",
            "html.offline/v1",
            wasm_sha,
            RendererApproval::standard_baseline_roles(),
        );
        let limits = StagingLimits::default();
        let matcher =
            MarkerMatcher::build(&BTreeSet::from(["SYNTH_WASM_UNIT_MARKER".to_owned()]), None);

        // 1. Marker match produces Deny BEFORE recording DecodedWasmBinary as a Public region,
        // and charges work steps to the staging budget.
        let mut budget = StagingBudget::new(&limits, limits.max_total_decoded_bytes, 100_000);
        let mut decoded_regions = Vec::new();
        let out = verify_offline_reader_wasm_asset(
            &html,
            &renderer,
            &matcher,
            &limits,
            &mut budget,
            &mut decoded_regions,
        );
        assert!(out.is_none());
        assert!(
            decoded_regions.is_empty(),
            "matched WASM must NOT be recorded as a public region: {decoded_regions:?}"
        );
        assert!(
            budget.work_steps() > 0,
            "WASM marker scan must charge budget"
        );
        assert!(budget.deny_reasons.iter().any(|r| matches!(
            r,
            StagingBlockReason::ProtectedMarkerDetected {
                surface: SurfaceCategory::Wasm,
                violation: SurfaceViolationKind::SyntheticProtectedMarker,
                ..
            }
        )));

        // 2. Exhausted work budget yields Review(WorkBudgetExhausted) without recording public region.
        let mut zero_budget = StagingBudget::new(&limits, limits.max_total_decoded_bytes, 0);
        let mut zero_regions = Vec::new();
        let out_zero = verify_offline_reader_wasm_asset(
            &html,
            &renderer,
            &matcher,
            &limits,
            &mut zero_budget,
            &mut zero_regions,
        );
        assert!(out_zero.is_none());
        assert!(
            zero_regions.is_empty(),
            "exhausted budget must not record public regions: {zero_regions:?}"
        );
        assert!(zero_budget.review_reasons.iter().any(|r| matches!(
            r,
            StagingBlockReason::WorkBudgetExhausted {
                limit_kind: "work_steps",
                ..
            }
        )));
    }
}
