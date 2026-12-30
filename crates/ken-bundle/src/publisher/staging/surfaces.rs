//! Bounded, execution-free surface inspection for synthetic protected markers,
//! `U06` private derivation leaks, access tokens/credentials, and private URLs
//! across every primary and alternate publication surface (`RFC 12` §3, `DC02`, `U07`).

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use serde_json::Value as JsonValue;

use crate::html::{HtmlCarrierError, decode_base64_bounded};
use crate::v2::BundleRoleV2;

use super::super::projection::StagedProjection;
use super::inventory::{
    RendererApproval, StagedByteRegion, StagedCarrierKind, StagingBlockReason, StagingLimits,
    SurfaceCategory, SurfaceViolationKind,
};
use super::reparser::{
    inspect_nested_html_bytes, looks_like_html_carrier, reparse_ken_bytes_recursive,
};

/// Base64 prefix of the 8-byte `.ken` carrier magic `b"KENBUND\0"` (`"S0VOQlVORA"`).
const KEN_MAGIC_BASE64_PREFIX: &str = "S0VOQlVORA";

/// Bounded execution budget and finding collector shared across reparsing and surface scans.
pub(crate) struct StagingBudget {
    work_steps: u64,
    max_work_steps: u64,
    total_decoded_bytes: usize,
    max_total_decoded_bytes: usize,
    pub(crate) deny_reasons: BTreeSet<StagingBlockReason>,
    pub(crate) review_reasons: BTreeSet<StagingBlockReason>,
}

impl StagingBudget {
    /// Creates a fresh bounded inspection budget from `limits` and the policy's byte/work caps.
    pub(crate) fn new(
        limits: &StagingLimits,
        policy_max_bytes: usize,
        policy_max_work: u64,
    ) -> Self {
        let max_total_decoded_bytes = limits.max_total_decoded_bytes.min(policy_max_bytes);
        let max_work_steps = limits.max_work_steps.min(policy_max_work);
        Self {
            work_steps: 0,
            max_work_steps,
            total_decoded_bytes: 0,
            max_total_decoded_bytes,
            deny_reasons: BTreeSet::new(),
            review_reasons: BTreeSet::new(),
        }
    }

    /// Consumes `steps` bounded analysis work steps; returns `false` if exhausted.
    pub(crate) fn consume_steps(&mut self, steps: u64) -> bool {
        let next = self.work_steps.saturating_add(steps);
        self.work_steps = next;
        if next > self.max_work_steps {
            self.review_reasons
                .insert(StagingBlockReason::WorkBudgetExhausted {
                    limit_kind: "work_steps",
                    limit: self.max_work_steps,
                    actual: next,
                });
            return false;
        }
        true
    }

    /// Consumes one bounded analysis work step; returns `false` if exhausted.
    pub(crate) fn tick(&mut self) -> bool {
        self.consume_steps(1)
    }

    /// Reserves `additional_bytes` from the cumulative decoded-byte budget before allocation.
    pub(crate) fn reserve_decoded_bytes(
        &mut self,
        additional_bytes: usize,
        limit_kind: &'static str,
    ) -> bool {
        let Some(next) = self.total_decoded_bytes.checked_add(additional_bytes) else {
            self.review_reasons
                .insert(StagingBlockReason::DecodedSizeLimitExceeded {
                    limit_kind,
                    limit: self.max_total_decoded_bytes,
                    actual: usize::MAX,
                });
            return false;
        };
        if next > self.max_total_decoded_bytes {
            self.review_reasons
                .insert(StagingBlockReason::DecodedSizeLimitExceeded {
                    limit_kind,
                    limit: self.max_total_decoded_bytes,
                    actual: next,
                });
            return false;
        }
        self.total_decoded_bytes = next;
        true
    }

    /// Returns total work steps consumed so far.
    #[must_use]
    pub(crate) const fn work_steps(&self) -> u64 {
        self.work_steps
    }

    /// Returns remaining cumulative decoded byte allowance.
    #[must_use]
    pub(crate) const fn remaining_decoded_bytes(&self) -> usize {
        self.max_total_decoded_bytes
            .saturating_sub(self.total_decoded_bytes)
    }

    /// Records a `Deny`-class staging failure reason.
    pub(crate) fn push_deny(&mut self, reason: StagingBlockReason) {
        self.deny_reasons.insert(reason);
    }

    /// Records a `Review`-class staging failure reason.
    pub(crate) fn push_review(&mut self, reason: StagingBlockReason) {
        self.review_reasons.insert(reason);
    }
}

/// Protected marker and private-derivation leak matcher harvested from the staging request.
pub(crate) struct MarkerMatcher {
    explicit_markers: Vec<String>,
    private_leaks: Vec<String>,
}

impl MarkerMatcher {
    /// Builds a matcher combining caller-supplied `protected_markers` with every private
    /// digest, lineage reference, scenario ID, and branch note from `staged_projection`.
    pub(crate) fn build(
        protected_markers: &BTreeSet<String>,
        staged_projection: Option<&StagedProjection>,
    ) -> Self {
        let explicit_markers: Vec<String> = protected_markers
            .iter()
            .filter(|m| !m.is_empty())
            .cloned()
            .collect();
        let mut private_set = BTreeSet::new();
        if let Some(proj) = staged_projection {
            let map = proj.private_mapping();
            let orig = map.original_checked_receipt();
            for s in [
                map.original_cut_digest(),
                map.original_derivation_digest(),
                orig.checked_receipt_digest.as_str(),
                orig.decision_digest.as_str(),
                orig.context_binding_digest.as_str(),
                orig.derivation_receipt.catalog_digest.as_str(),
            ] {
                if !s.is_empty() {
                    private_set.insert(s.to_owned());
                }
            }
            for r in map.original_lineage_refs() {
                if !r.is_empty() {
                    private_set.insert(r.clone());
                }
            }
            for cell in map.cell_mappings() {
                for r in cell.private_evidence_refs() {
                    if !r.is_empty() {
                        private_set.insert(r.clone());
                    }
                }
            }
            if let Some(branch) = map.branch_mapping() {
                for s in [
                    branch.private_parent_cut_digest(),
                    branch.private_parent_derivation_digest(),
                    branch.private_scenario_id(),
                ] {
                    if !s.is_empty() {
                        private_set.insert(s.to_owned());
                    }
                }
                for opt in [
                    branch.private_overlay_digest(),
                    branch.private_rehearsal_digest(),
                    branch.private_branch_note(),
                ] {
                    if let Some(s) = opt
                        && !s.is_empty()
                    {
                        private_set.insert(s.to_owned());
                    }
                }
            }
        }
        Self {
            explicit_markers,
            private_leaks: private_set.into_iter().collect(),
        }
    }

    /// Scans raw binary bytes directly for configured explicit protected markers and `U06`
    /// private-derivation leaks without applying text-only credential or URL heuristics.
    #[must_use]
    pub(crate) fn scan_raw_bytes(
        &self,
        bytes: &[u8],
        surface: SurfaceCategory,
        location: &str,
        budget: &mut StagingBudget,
    ) -> RawByteScanOutcome {
        const BYTES_PER_WORK_STEP: usize = 65_536;
        let steps = u64::try_from(bytes.len().div_ceil(BYTES_PER_WORK_STEP))
            .unwrap_or(u64::MAX)
            .max(1);
        if !budget.consume_steps(steps) {
            return RawByteScanOutcome::BudgetExhausted;
        }
        if bytes.is_empty() {
            return RawByteScanOutcome::Clean;
        }
        let mut matched = false;
        for marker in &self.explicit_markers {
            if find_subslice(bytes, marker.as_bytes()).is_some() {
                budget.push_deny(StagingBlockReason::ProtectedMarkerDetected {
                    surface,
                    location: location.to_owned(),
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                });
                matched = true;
            }
        }
        for leak in &self.private_leaks {
            if find_subslice(bytes, leak.as_bytes()).is_some() {
                budget.push_deny(StagingBlockReason::ProtectedMarkerDetected {
                    surface,
                    location: location.to_owned(),
                    violation: SurfaceViolationKind::PrivateDerivationLeak,
                });
                matched = true;
            }
        }
        if matched {
            RawByteScanOutcome::Matched
        } else {
            RawByteScanOutcome::Clean
        }
    }
}

/// Outcome of scanning raw binary bytes against explicit protected markers and private leaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawByteScanOutcome {
    /// No explicit protected markers or private leaks were detected within budget.
    Clean,
    /// One or more protected markers or private leaks were detected and recorded as `Deny`.
    Matched,
    /// Work-step budget was exhausted before scanning completed (`Review` recorded).
    BudgetExhausted,
}

/// Inspects a single logical surface string for synthetic protected markers, `U06` private
/// leaks, access tokens/credentials, and private/external URLs.
pub(crate) fn inspect_text_surface(
    text: &str,
    surface: SurfaceCategory,
    location: &str,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    if !budget.tick() || text.is_empty() {
        return;
    }
    check_text_against_rules(text, surface, location, matcher, budget);
    if matches!(
        surface,
        SurfaceCategory::Fallback
            | SurfaceCategory::Tooltip
            | SurfaceCategory::HtmlComment
            | SurfaceCategory::HtmlAttribute
            | SurfaceCategory::Metadata
            | SurfaceCategory::NestedFile
    ) && text.contains('&')
    {
        let decoded = decode_html_entities_bounded(text, text.len());
        if decoded != text {
            check_text_against_rules(&decoded, surface, location, matcher, budget);
        }
    }
}

fn check_text_against_rules(
    text: &str,
    surface: SurfaceCategory,
    location: &str,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    for marker in &matcher.explicit_markers {
        if text.contains(marker.as_str()) {
            budget.push_deny(StagingBlockReason::ProtectedMarkerDetected {
                surface,
                location: location.to_owned(),
                violation: SurfaceViolationKind::SyntheticProtectedMarker,
            });
        }
    }
    for leak in &matcher.private_leaks {
        if text.contains(leak.as_str()) {
            budget.push_deny(StagingBlockReason::ProtectedMarkerDetected {
                surface,
                location: location.to_owned(),
                violation: SurfaceViolationKind::PrivateDerivationLeak,
            });
        }
    }
    if contains_credential_or_access_token(text) {
        budget.push_deny(StagingBlockReason::ProtectedMarkerDetected {
            surface,
            location: location.to_owned(),
            violation: SurfaceViolationKind::CredentialOrAccessToken,
        });
    }
    if contains_private_or_external_url(text) {
        budget.push_deny(StagingBlockReason::ProtectedMarkerDetected {
            surface,
            location: location.to_owned(),
            violation: SurfaceViolationKind::PrivateOrExternalUrl,
        });
    }
}

/// Detects access tokens, API keys, private key headers, and credential assignments in every mode.
pub(crate) fn contains_credential_or_access_token(text: &str) -> bool {
    const CASE_SENSITIVE_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk_live_",
        "sk_test_",
        "xoxb-",
        "xoxp-",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
    ];
    const LOWER_PATTERNS: &[&str] = &[
        "bearer ",
        "authorization:",
        "access_token=",
        "api_key=",
        "apikey=",
        "client_secret=",
        "password=",
        "passwd=",
        "secret=",
        "token=",
    ];
    for prefix in CASE_SENSITIVE_PREFIXES {
        if text.contains(prefix) {
            return true;
        }
    }
    if contains_aws_access_key_id(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    for pat in LOWER_PATTERNS {
        if lower.contains(pat) {
            return true;
        }
    }
    false
}

fn contains_aws_access_key_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while let Some(end) = i.checked_add(20) {
        if end > bytes.len() {
            break;
        }
        if bytes.get(i..i.saturating_add(4)) == Some(b"AKIA")
            && bytes.get(i.saturating_add(4)..end).is_some_and(|rest| {
                rest.iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            })
        {
            return true;
        }
        i = i.saturating_add(1);
    }
    false
}

/// Detects private or external URLs forbidden in every release mode (`RFC 12` §3).
pub(crate) fn contains_private_or_external_url(text: &str) -> bool {
    const URL_SCHEMES: &[&str] = &[
        "http://",
        "https://",
        "ftp://",
        "ftps://",
        "file://",
        "ws://",
        "wss://",
        "s3://",
        "gs://",
        "postgres://",
        "postgresql://",
        "mysql://",
        "redis://",
        "mongodb://",
        "ssh://",
        "ldap://",
        "mailto:",
    ];
    let lower = text.to_ascii_lowercase();
    for scheme in URL_SCHEMES {
        if lower.contains(scheme) {
            return true;
        }
    }
    false
}

/// Decodes common named and numeric HTML character references into a bounded buffer
/// so entity-obfuscated markers (e.g. `&#x53;YNTH_...`) cannot bypass surface checks.
pub(crate) fn decode_html_entities_bounded(input: &str, max_out_bytes: usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len().min(max_out_bytes));
    let mut i = 0usize;
    while i < bytes.len() && out.len() < max_out_bytes {
        if bytes.get(i) == Some(&b'&')
            && let Some((decoded_char, consumed)) = parse_html_entity(bytes, i)
        {
            out.push(decoded_char);
            i = i.saturating_add(consumed);
            continue;
        }
        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn parse_html_entity(bytes: &[u8], start: usize) -> Option<(char, usize)> {
    let tail = bytes.get(start..)?;
    let max_scan = tail.len().min(16);
    let semi_rel = tail.get(..max_scan)?.iter().position(|&b| b == b';')?;
    let body = std::str::from_utf8(tail.get(1..semi_rel)?).ok()?;
    let consumed = semi_rel.checked_add(1)?;
    let ch = match body {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ if body.starts_with("#x") || body.starts_with("#X") => {
            let code = u32::from_str_radix(body.get(2..)?, 16).ok()?;
            char::from_u32(code)?
        }
        _ if body.starts_with('#') => {
            let code = body.get(1..)?.parse::<u32>().ok()?;
            char::from_u32(code)?
        }
        _ => return None,
    };
    Some((ch, consumed))
}

/// Measures JSON nesting depth in a single zero-allocation pass before parsing.
pub(crate) fn measure_json_nesting_depth(bytes: &[u8], max_depth: usize) -> Result<usize, usize> {
    let mut depth: usize = 0;
    let mut peak: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > peak {
                    peak = depth;
                }
                if depth > max_depth {
                    return Err(depth);
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(peak)
}

/// Inspects a JSON or JSONL bundle entry payload with bounded depth and semantic surface tagging.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_json_entry_bytes(
    bytes: &[u8],
    role: BundleRoleV2,
    entry_path: &str,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    if !budget.tick() {
        return;
    }
    if let Err(actual_depth) = measure_json_nesting_depth(bytes, limits.max_json_depth) {
        budget.push_review(StagingBlockReason::NestingDepthExceeded {
            limit_kind: "json_depth",
            limit: limits.max_json_depth,
            actual: actual_depth,
        });
        return;
    }
    let base_surface = if carrier_nesting_depth > 0 || role == BundleRoleV2::ParentManifest {
        SurfaceCategory::NestedFile
    } else {
        SurfaceCategory::BundlePayload
    };

    if let Ok(val) = serde_json::from_slice::<JsonValue>(bytes) {
        walk_json_value(
            &val,
            role,
            entry_path,
            base_surface,
            carrier_nesting_depth,
            inventory_depth,
            false,
            0,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
        return;
    }

    if inspect_jsonl_or_fallback(
        bytes,
        role,
        entry_path,
        base_surface,
        carrier_nesting_depth,
        inventory_depth,
        renderer,
        matcher,
        limits,
        budget,
        regions,
    ) {
        return;
    }

    if should_fail_closed_malformed_json(bytes, role, entry_path) {
        budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
            detail: format!("malformed JSON/JSONL entry at {entry_path}"),
        });
    }
}

/// Attempts bounded JSONL / multi-record JSON stream inspection before raw-text fallback.
///
/// Returns `true` when the entire payload was parsed as valid JSONL/JSON stream records,
/// handled as a nested HTML carrier, empty/whitespace-only, or halted on a `Review`
/// budget/depth limit. Returns `false` when unparseable content remained after inspecting
/// all parseable records and raw-text fallback surfaces.
#[allow(clippy::too_many_arguments)]
fn inspect_jsonl_or_fallback(
    bytes: &[u8],
    role: BundleRoleV2,
    entry_path: &str,
    base_surface: SurfaceCategory,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) -> bool {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return true;
    }

    let mut stream = serde_json::Deserializer::from_slice(bytes).into_iter::<JsonValue>();
    let mut parsed_records: usize = 0;
    let mut last_good_offset: usize = 0;
    let mut stream_failed = false;

    while let Some(item) = stream.next() {
        if !budget.tick() {
            return true;
        }
        if let Ok(val) = item {
            let record_loc = format!("{entry_path}[record {parsed_records}]");
            parsed_records = parsed_records.saturating_add(1);
            last_good_offset = stream.byte_offset();
            walk_json_value(
                &val,
                role,
                &record_loc,
                base_surface,
                carrier_nesting_depth,
                inventory_depth,
                false,
                0,
                renderer,
                matcher,
                limits,
                budget,
                regions,
            );
        } else {
            stream_failed = true;
            break;
        }
    }

    if !stream_failed && parsed_records > 0 {
        return true;
    }

    if parsed_records == 0 && looks_like_html_carrier(bytes) {
        inspect_nested_html_bytes(
            bytes,
            entry_path,
            entry_path,
            carrier_nesting_depth,
            inventory_depth,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
        return true;
    }

    inspect_jsonl_lines_fallback(
        bytes,
        last_good_offset,
        parsed_records,
        role,
        entry_path,
        base_surface,
        carrier_nesting_depth,
        inventory_depth,
        renderer,
        matcher,
        limits,
        budget,
        regions,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_jsonl_lines_fallback(
    bytes: &[u8],
    last_good_offset: usize,
    parsed_records: usize,
    role: BundleRoleV2,
    entry_path: &str,
    base_surface: SurfaceCategory,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) -> bool {
    let remaining = bytes.get(last_good_offset..).unwrap_or(bytes);
    let mut any_line_parsed = false;
    for (line_idx, raw_line) in remaining.split(|&b| b == b'\n').enumerate() {
        if !budget.tick() {
            return true;
        }
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        if let Err(actual_depth) = measure_json_nesting_depth(trimmed, limits.max_json_depth) {
            budget.push_review(StagingBlockReason::NestingDepthExceeded {
                limit_kind: "json_depth",
                limit: limits.max_json_depth,
                actual: actual_depth,
            });
            return true;
        }
        let line_no = line_idx.saturating_add(1);
        let line_loc = format!("{entry_path}[line {line_no}]");
        if let Ok(val) = serde_json::from_slice::<JsonValue>(trimmed) {
            any_line_parsed = true;
            walk_json_value(
                &val,
                role,
                &line_loc,
                base_surface,
                carrier_nesting_depth,
                inventory_depth,
                false,
                0,
                renderer,
                matcher,
                limits,
                budget,
                regions,
            );
        } else if looks_like_html_carrier(trimmed) {
            inspect_nested_html_bytes(
                trimmed,
                &line_loc,
                &line_loc,
                carrier_nesting_depth,
                inventory_depth,
                renderer,
                matcher,
                limits,
                budget,
                regions,
            );
        } else {
            let line_text = String::from_utf8_lossy(trimmed);
            inspect_text_surface(&line_text, base_surface, &line_loc, matcher, budget);
            inspect_possible_base64_nested_carrier(
                &line_text,
                &line_loc,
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

    if parsed_records == 0 && !any_line_parsed {
        let full_text = String::from_utf8_lossy(bytes);
        inspect_text_surface(&full_text, base_surface, entry_path, matcher, budget);
        inspect_possible_base64_nested_carrier(
            &full_text,
            entry_path,
            carrier_nesting_depth,
            inventory_depth,
            renderer,
            matcher,
            limits,
            budget,
            regions,
        );
    }

    false
}

fn has_json_or_jsonl_extension(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("jsonl"))
}

fn should_fail_closed_malformed_json(bytes: &[u8], role: BundleRoleV2, entry_path: &str) -> bool {
    let first_non_ws = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    if matches!(first_non_ws, Some(b'{' | b'[')) {
        return true;
    }
    if has_json_or_jsonl_extension(entry_path) {
        return true;
    }
    !matches!(
        role,
        BundleRoleV2::PinnedInput | BundleRoleV2::BaselineInput | BundleRoleV2::Auxiliary
    )
}

#[allow(clippy::too_many_arguments)]
fn walk_json_value(
    value: &JsonValue,
    role: BundleRoleV2,
    location: &str,
    surface: SurfaceCategory,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    in_query_literal: bool,
    depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    if !budget.tick() {
        return;
    }
    if depth > limits.max_json_depth {
        budget.push_review(StagingBlockReason::NestingDepthExceeded {
            limit_kind: "json_depth",
            limit: limits.max_json_depth,
            actual: depth,
        });
        return;
    }
    match value {
        JsonValue::String(s) => {
            inspect_json_string_leaf(
                s,
                role,
                location,
                surface,
                carrier_nesting_depth,
                inventory_depth,
                in_query_literal,
                renderer,
                matcher,
                limits,
                budget,
                regions,
            );
        }
        JsonValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                if !budget.tick() {
                    return;
                }
                let child_loc = format!("{location}[{idx}]");
                walk_json_value(
                    item,
                    role,
                    &child_loc,
                    surface,
                    carrier_nesting_depth,
                    inventory_depth,
                    in_query_literal,
                    depth.saturating_add(1),
                    renderer,
                    matcher,
                    limits,
                    budget,
                    regions,
                );
            }
        }
        JsonValue::Object(map) => {
            let is_literal_node = is_query_literal_object(role, map);
            for (key, child) in map {
                if !budget.tick() {
                    return;
                }
                let child_loc = format!("{location}.{key}");
                let child_surface =
                    classify_json_key_surface(key, role, surface, carrier_nesting_depth);
                inspect_text_surface(key, child_surface, &child_loc, matcher, budget);
                let child_in_literal = in_query_literal
                    || is_literal_node
                    || (role == BundleRoleV2::Query
                        && matches!(key.as_str(), "literal" | "Literal" | "parameters"));
                walk_json_value(
                    child,
                    role,
                    &child_loc,
                    child_surface,
                    carrier_nesting_depth,
                    inventory_depth,
                    child_in_literal,
                    depth.saturating_add(1),
                    renderer,
                    matcher,
                    limits,
                    budget,
                    regions,
                );
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {
            inspect_json_scalar_leaf(
                value,
                role,
                location,
                surface,
                carrier_nesting_depth,
                in_query_literal,
                matcher,
                budget,
            );
        }
    }
}

fn is_query_literal_object(role: BundleRoleV2, map: &serde_json::Map<String, JsonValue>) -> bool {
    role == BundleRoleV2::Query
        && (map
            .get("op")
            .and_then(JsonValue::as_str)
            .is_some_and(|k| k.eq_ignore_ascii_case("literal"))
            || map
                .get("kind")
                .and_then(JsonValue::as_str)
                .is_some_and(|k| k.eq_ignore_ascii_case("literal"))
            || map.contains_key("Literal"))
}

#[allow(clippy::too_many_arguments)]
fn inspect_json_scalar_leaf(
    value: &JsonValue,
    role: BundleRoleV2,
    location: &str,
    surface: SurfaceCategory,
    carrier_nesting_depth: usize,
    in_query_literal: bool,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    let effective_surface =
        effective_json_leaf_surface(role, surface, carrier_nesting_depth, in_query_literal);
    match value {
        JsonValue::Null => {
            inspect_text_surface("null", effective_surface, location, matcher, budget);
        }
        JsonValue::Bool(b) => {
            let literal = if *b { "true" } else { "false" };
            inspect_text_surface(literal, effective_surface, location, matcher, budget);
        }
        JsonValue::Number(n) => {
            let number_text = n.to_string();
            inspect_text_surface(&number_text, effective_surface, location, matcher, budget);
        }
        JsonValue::String(_) | JsonValue::Array(_) | JsonValue::Object(_) => {}
    }
}

const fn effective_json_leaf_surface(
    role: BundleRoleV2,
    surface: SurfaceCategory,
    carrier_nesting_depth: usize,
    in_query_literal: bool,
) -> SurfaceCategory {
    if carrier_nesting_depth > 0 || matches!(role, BundleRoleV2::ParentManifest) {
        SurfaceCategory::NestedFile
    } else if in_query_literal {
        SurfaceCategory::QueryLiteral
    } else {
        surface
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_json_string_leaf(
    s: &str,
    role: BundleRoleV2,
    location: &str,
    surface: SurfaceCategory,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    in_query_literal: bool,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    let effective_surface =
        effective_json_leaf_surface(role, surface, carrier_nesting_depth, in_query_literal);
    inspect_text_surface(s, effective_surface, location, matcher, budget);
    inspect_possible_base64_nested_carrier(
        s,
        location,
        carrier_nesting_depth,
        inventory_depth,
        renderer,
        matcher,
        limits,
        budget,
        regions,
    );
    if looks_like_html_carrier(s.as_bytes()) {
        inspect_nested_html_bytes(
            s.as_bytes(),
            location,
            location,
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

fn classify_json_key_surface(
    key: &str,
    role: BundleRoleV2,
    inherited: SurfaceCategory,
    carrier_nesting_depth: usize,
) -> SurfaceCategory {
    if carrier_nesting_depth > 0 {
        return SurfaceCategory::NestedFile;
    }
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "tooltip"
            | "tooltips"
            | "hover"
            | "hovercard"
            | "hover_card"
            | "hovertext"
            | "hover_text"
            | "titleattr"
    ) {
        return SurfaceCategory::Tooltip;
    }
    if matches!(
        lower.as_str(),
        "branchnote" | "branch_note" | "scenarionote" | "scenario_note" | "rationale"
    ) || (matches!(
        role,
        BundleRoleV2::BranchReceipt
            | BundleRoleV2::AssertionOverlay
            | BundleRoleV2::BaselineReceipt
            | BundleRoleV2::ExpectedExplanation
    ) && matches!(lower.as_str(), "note" | "notes" | "comment" | "comments"))
    {
        return SurfaceCategory::BranchNote;
    }
    if matches!(
        lower.as_str(),
        "path"
            | "sourcepath"
            | "source_path"
            | "filepath"
            | "file_path"
            | "locator"
            | "uri"
            | "url"
            | "href"
            | "src"
    ) {
        return SurfaceCategory::Path;
    }
    if matches!(
        lower.as_str(),
        "author" | "scenarioid" | "scenario_id" | "errordetail" | "error_detail"
    ) {
        return SurfaceCategory::Metadata;
    }
    inherited
}

fn starts_with_ken_magic_base64(text: &str) -> bool {
    let mut non_ws = text
        .bytes()
        .filter(|b| !matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' '));
    for expected in KEN_MAGIC_BASE64_PREFIX.bytes() {
        if non_ws.next() != Some(expected) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_possible_base64_nested_carrier(
    text: &str,
    location: &str,
    carrier_nesting_depth: usize,
    inventory_depth: usize,
    renderer: &RendererApproval,
    matcher: &MarkerMatcher,
    limits: &StagingLimits,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    let trimmed = text.trim();
    if !starts_with_ken_magic_base64(trimmed) {
        return;
    }
    if !renderer.allow_nested_carriers {
        budget.push_deny(StagingBlockReason::DisallowedNestedCarrier {
            path: location.to_owned(),
        });
    }
    let next_depth = carrier_nesting_depth.saturating_add(1);
    if next_depth > limits.max_nesting_depth {
        budget.push_review(StagingBlockReason::NestingDepthExceeded {
            limit_kind: "carrier_nesting_depth",
            limit: limits.max_nesting_depth,
            actual: next_depth,
        });
        return;
    }
    let est_decoded = trimmed.len().div_ceil(4).saturating_mul(3);
    if !budget.reserve_decoded_bytes(est_decoded, "total_decoded_bytes") {
        return;
    }
    let decoded_cap = est_decoded
        .min(limits.html.effective_decoded_limit())
        .min(limits.bundle.max_carrier_bytes);
    let decoded = match decode_base64_bounded(
        trimmed.as_bytes(),
        limits.html.max_encoded_payload_bytes,
        decoded_cap,
    ) {
        Ok(bytes) => bytes,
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
            return;
        }
        Err(err) => {
            budget.push_deny(StagingBlockReason::MalformedStagedCarrier {
                detail: format!("base64 nested .ken carrier decode failed at {location}: {err}"),
            });
            return;
        }
    };
    if renderer.allow_nested_carriers {
        if reparse_ken_bytes_recursive(
            &decoded,
            next_depth,
            inventory_depth.saturating_add(1),
            Some(location),
            renderer,
            matcher,
            limits,
            budget,
            regions,
        )
        .is_none()
        {
            let lossy = String::from_utf8_lossy(&decoded);
            inspect_text_surface(
                &lossy,
                SurfaceCategory::NestedFile,
                location,
                matcher,
                budget,
            );
        }
    } else {
        let lossy = String::from_utf8_lossy(&decoded);
        inspect_text_surface(
            &lossy,
            SurfaceCategory::NestedFile,
            location,
            matcher,
            budget,
        );
    }
}

/// Execution-free HTML surface scan scope distinguishing top-level carriers from nested HTML.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HtmlSurfaceScope {
    /// Top-level inert or offline-reader HTML publication.
    TopLevel,
    /// Nested HTML document without a verified inert `#ken-investigation-payload` carrier.
    NestedUnverified,
    /// Nested HTML document whose single inert `#ken-investigation-payload` carrier verified and
    /// will be recursively reparsed.
    NestedVerifiedInertPayload,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NestedScriptState {
    TopLevel,
    InspectAllScripts,
    SkipOneVerifiedInertPayload,
    AlreadySkippedVerifiedInertPayload,
}

impl NestedScriptState {
    const fn from_scope(scope: HtmlSurfaceScope) -> Self {
        match scope {
            HtmlSurfaceScope::TopLevel => Self::TopLevel,
            HtmlSurfaceScope::NestedUnverified => Self::InspectAllScripts,
            HtmlSurfaceScope::NestedVerifiedInertPayload => Self::SkipOneVerifiedInertPayload,
        }
    }

    const fn is_nested_html(self) -> bool {
        !matches!(self, Self::TopLevel)
    }
}

struct HtmlSurfaceScanState {
    carrier_kind: StagedCarrierKind,
    nested_scripts: NestedScriptState,
    script_count: usize,
    style_count: usize,
    in_fallback_element: bool,
    in_noscript: bool,
}

/// Shared bounded-inspection context passed through HTML surface scanning into nested
/// JSON/JSONL and carrier checks.
pub(crate) struct HtmlSurfaceContext<'a> {
    pub(crate) carrier_nesting_depth: usize,
    pub(crate) inventory_depth: usize,
    pub(crate) renderer: &'a RendererApproval,
    pub(crate) matcher: &'a MarkerMatcher,
    pub(crate) limits: &'a StagingLimits,
}

/// Scans an HTML document without execution to detect hidden comments, unused blobs,
/// unexpected `<script>` / `<template>` / `hidden` elements, and protected markers across
/// every fallback, tooltip, attribute, and metadata surface.
pub(crate) fn inspect_html_document_surfaces(
    html: &str,
    carrier_kind: StagedCarrierKind,
    scope: HtmlSurfaceScope,
    ctx: &HtmlSurfaceContext<'_>,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    let bytes = html.as_bytes();
    let mut pos = 0usize;
    let mut state = HtmlSurfaceScanState {
        carrier_kind,
        nested_scripts: NestedScriptState::from_scope(scope),
        script_count: 0,
        style_count: 0,
        in_fallback_element: false,
        in_noscript: false,
    };

    while pos < bytes.len() {
        if !budget.tick() {
            return;
        }
        let Some(rel_lt) = bytes
            .get(pos..)
            .and_then(|s| s.iter().position(|&b| b == b'<'))
        else {
            if let Some(text) = html.get(pos..) {
                let surface = fallback_or_nested(
                    state.nested_scripts.is_nested_html(),
                    state.in_fallback_element || state.in_noscript,
                );
                inspect_text_surface(text, surface, "html.text", ctx.matcher, budget);
            }
            break;
        };
        let lt = pos.saturating_add(rel_lt);
        if lt > pos
            && let Some(text) = html.get(pos..lt)
        {
            let surface = fallback_or_nested(
                state.nested_scripts.is_nested_html(),
                state.in_fallback_element || state.in_noscript,
            );
            inspect_text_surface(text, surface, "html.text", ctx.matcher, budget);
        }

        let tail = bytes.get(lt..).unwrap_or(&[]);
        if tail.starts_with(b"<!--") {
            pos = scan_html_comment_surface(
                html,
                lt,
                tail,
                state.nested_scripts.is_nested_html(),
                ctx.matcher,
                budget,
            );
            continue;
        }

        let Some(gt_rel) = find_tag_close(tail) else {
            break;
        };
        let tag_end = lt.saturating_add(gt_rel).saturating_add(1);
        let tag_slice = html.get(lt..tag_end).unwrap_or("");
        pos = handle_html_tag_surface(
            html, lt, tag_end, tag_slice, &mut state, ctx, budget, regions,
        );
    }
}

fn scan_html_comment_surface(
    html: &str,
    lt: usize,
    tail: &[u8],
    is_nested_html: bool,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) -> usize {
    let end_rel = find_subslice(tail, b"-->").map(|idx| idx.saturating_add(3));
    let end = end_rel.map_or(html.len(), |r| lt.saturating_add(r));
    let comment_body = html.get(lt..end).unwrap_or("");
    if !is_nested_html {
        budget.push_deny(StagingBlockReason::HiddenAlternateRepresentation {
            location: format!("html.comment@{lt}"),
            detail: "html comments are forbidden in staged publications".to_owned(),
        });
    }
    let surf = if is_nested_html {
        SurfaceCategory::NestedFile
    } else {
        SurfaceCategory::HtmlComment
    };
    inspect_text_surface(comment_body, surf, "html.comment", matcher, budget);
    end
}

#[allow(clippy::too_many_arguments)]
fn handle_html_tag_surface(
    html: &str,
    lt: usize,
    tag_end: usize,
    tag_slice: &str,
    state: &mut HtmlSurfaceScanState,
    ctx: &HtmlSurfaceContext<'_>,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) -> usize {
    if tag_slice.starts_with("</") {
        let close_name = extract_tag_name(tag_slice.get(2..).unwrap_or(""));
        if matches!(
            close_name.as_str(),
            "title" | "h1" | "p" | "main" | "section"
        ) {
            state.in_fallback_element = false;
        }
        if close_name == "noscript" {
            state.in_noscript = false;
        }
        return tag_end;
    }
    if tag_slice.starts_with("<!") || tag_slice.starts_with("<?") {
        return tag_end;
    }

    let tag_name = extract_tag_name(tag_slice.get(1..).unwrap_or(""));
    let attrs = extract_tag_attributes(tag_slice);

    let is_nested_html = state.nested_scripts.is_nested_html();
    if tag_name == "template" && !is_nested_html {
        budget.push_deny(StagingBlockReason::UnusedBlob {
            location: format!("html.template@{lt}"),
            detail: "<template> element is forbidden in staged publications".to_owned(),
        });
    }
    if attrs.iter().any(|attr| attr.lower_name == "hidden") && !is_nested_html {
        budget.push_deny(StagingBlockReason::HiddenAlternateRepresentation {
            location: format!("html.{tag_name}@{lt}"),
            detail: "hidden attribute element is forbidden in staged publications".to_owned(),
        });
    }

    inspect_html_tag_attributes(&tag_name, &attrs, is_nested_html, ctx.matcher, budget);

    if matches!(tag_name.as_str(), "title" | "h1" | "p") {
        state.in_fallback_element = true;
        return tag_end;
    }
    if tag_name == "noscript" {
        state.in_noscript = true;
        return tag_end;
    }
    if tag_name == "script" {
        return scan_script_body_surface(html, lt, tag_end, &attrs, state, ctx, budget, regions);
    }
    if tag_name == "style" {
        return scan_style_body_surface(html, lt, tag_end, state, ctx.matcher, budget);
    }
    tag_end
}

#[allow(clippy::too_many_arguments)]
fn scan_script_body_surface(
    html: &str,
    lt: usize,
    tag_end: usize,
    attrs: &[HtmlTagAttribute],
    state: &mut HtmlSurfaceScanState,
    ctx: &HtmlSurfaceContext<'_>,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) -> usize {
    state.script_count = state.script_count.saturating_add(1);
    let script_id = attrs
        .iter()
        .find(|attr| attr.lower_name == "id")
        .map(|attr| attr.value.as_str());
    let script_type = attrs
        .iter()
        .find(|attr| attr.lower_name == "type")
        .map(|attr| attr.value.as_str());
    let close_end = find_close_tag_ci(html, tag_end, "</script>");
    let body_end = close_end.map_or(html.len(), |(s, _)| s);
    let next_pos = close_end.map_or(html.len(), |(_, e)| e);

    if state.nested_scripts.is_nested_html() {
        if state.nested_scripts == NestedScriptState::SkipOneVerifiedInertPayload
            && is_verified_inert_payload_script(attrs)
        {
            state.nested_scripts = NestedScriptState::AlreadySkippedVerifiedInertPayload;
            return next_pos;
        }
        let script_loc = format!("html.script#{}", state.script_count);
        if is_executable_nested_script(attrs) {
            budget.push_deny(StagingBlockReason::UnusedBlob {
                location: format!("{script_loc}@{lt}"),
                detail: format!(
                    "executable <script> element is forbidden in nested HTML (id={script_id:?}, type={script_type:?})"
                ),
            });
        }
        if let Some(body) = html.get(tag_end..body_end) {
            inspect_text_surface(
                body,
                SurfaceCategory::NestedFile,
                &script_loc,
                ctx.matcher,
                budget,
            );
            inspect_nested_script_structured_body(
                body,
                script_type,
                &script_loc,
                ctx,
                budget,
                regions,
            );
        }
    } else if !is_approved_script_slot(
        state.carrier_kind,
        script_id,
        script_type,
        state.script_count,
    ) {
        budget.push_deny(StagingBlockReason::UnusedBlob {
            location: format!("html.script#{}@{lt}", state.script_count),
            detail: format!("unexpected <script> element (id={script_id:?}, type={script_type:?})"),
        });
        if let Some(body) = html.get(tag_end..body_end) {
            inspect_text_surface(
                body,
                SurfaceCategory::Script,
                &format!("html.script#{}", state.script_count),
                ctx.matcher,
                budget,
            );
        }
    }
    next_pos
}

fn is_json_script_type(script_type: Option<&str>) -> bool {
    let Some(raw_type) = script_type else {
        return false;
    };
    let essence = raw_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || essence == "text/json"
        || essence == "application/jsonl"
        || essence == "application/jsonlines"
        || essence == "application/x-ndjson"
        || essence == "application/ndjson"
        || essence.ends_with("+json")
        || essence.ends_with("+jsonl")
}

fn inspect_nested_script_structured_body(
    body: &str,
    script_type: Option<&str>,
    script_loc: &str,
    ctx: &HtmlSurfaceContext<'_>,
    budget: &mut StagingBudget,
    regions: &mut Vec<StagedByteRegion>,
) {
    let bytes = body.as_bytes();
    let Some(first_non_ws) = bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) else {
        return;
    };
    let explicit_json_type = is_json_script_type(script_type);
    if !explicit_json_type && !matches!(first_non_ws, b'{' | b'[' | b'"') {
        inspect_possible_base64_nested_carrier(
            body,
            script_loc,
            ctx.carrier_nesting_depth,
            ctx.inventory_depth,
            ctx.renderer,
            ctx.matcher,
            ctx.limits,
            budget,
            regions,
        );
        return;
    }

    let entry_path = if explicit_json_type {
        format!("{script_loc}.json")
    } else {
        script_loc.to_owned()
    };
    inspect_json_entry_bytes(
        bytes,
        BundleRoleV2::PinnedInput,
        &entry_path,
        ctx.carrier_nesting_depth,
        ctx.inventory_depth,
        ctx.renderer,
        ctx.matcher,
        ctx.limits,
        budget,
        regions,
    );
}

fn is_verified_inert_payload_script(attrs: &[HtmlTagAttribute]) -> bool {
    let attr = |name: &str| {
        attrs
            .iter()
            .find(|a| a.lower_name == name)
            .map(|a| a.value.as_str())
    };
    attr("id") == Some(crate::html::HTML_PAYLOAD_ELEMENT_ID)
        && attr("type") == Some(crate::html::HTML_PAYLOAD_MIME_TYPE)
        && attr(crate::html::HTML_PAYLOAD_PROFILE_ATTR)
            == Some(crate::html::HTML_CARRIER_PROFILE_V1)
        && attr(crate::html::HTML_PAYLOAD_ENCODING_ATTR)
            == Some(crate::html::HTML_PAYLOAD_ENCODING_BASE64)
}

fn is_executable_nested_script(attrs: &[HtmlTagAttribute]) -> bool {
    if attrs.iter().any(|attr| attr.lower_name == "src") {
        return true;
    }
    let Some(type_attr) = attrs.iter().find(|attr| attr.lower_name == "type") else {
        return true;
    };
    let raw_type = &type_attr.value;
    let essence = raw_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence.is_empty()
        || essence.contains("javascript")
        || essence.contains("ecmascript")
        || matches!(
            essence.as_str(),
            "module"
                | "importmap"
                | "speculationrules"
                | "text/jscript"
                | "text/livescript"
                | "text/vbscript"
        )
}

fn scan_style_body_surface(
    html: &str,
    lt: usize,
    tag_end: usize,
    state: &mut HtmlSurfaceScanState,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) -> usize {
    state.style_count = state.style_count.saturating_add(1);
    let close_end = find_close_tag_ci(html, tag_end, "</style>");
    let body_end = close_end.map_or(html.len(), |(s, _)| s);
    let next_pos = close_end.map_or(html.len(), |(_, e)| e);
    let is_nested_html = state.nested_scripts.is_nested_html();
    if !is_nested_html
        && (state.carrier_kind == StagedCarrierKind::HtmlInertV1 || state.style_count > 1)
    {
        budget.push_deny(StagingBlockReason::UnusedBlob {
            location: format!("html.style#{}@{lt}", state.style_count),
            detail: "unexpected <style> element in staged HTML document".to_owned(),
        });
    }
    if let Some(body) = html.get(tag_end..body_end) {
        let surf = if is_nested_html {
            SurfaceCategory::NestedFile
        } else {
            SurfaceCategory::Style
        };
        inspect_text_surface(body, surf, "html.style", matcher, budget);
    }
    next_pos
}

const fn fallback_or_nested(is_nested_html: bool, is_fallback: bool) -> SurfaceCategory {
    if is_nested_html {
        SurfaceCategory::NestedFile
    } else if is_fallback {
        SurfaceCategory::Fallback
    } else {
        SurfaceCategory::Metadata
    }
}

fn is_approved_script_slot(
    carrier_kind: StagedCarrierKind,
    id: Option<&str>,
    script_type: Option<&str>,
    script_count: usize,
) -> bool {
    match carrier_kind {
        StagedCarrierKind::KenBinaryV2 => false,
        StagedCarrierKind::HtmlInertV1 => {
            script_count == 1
                && id == Some(crate::html::HTML_PAYLOAD_ELEMENT_ID)
                && script_type == Some(crate::html::HTML_PAYLOAD_MIME_TYPE)
        }
        StagedCarrierKind::HtmlOfflineReaderV1 => match script_count {
            1 => {
                id == Some(crate::html::HTML_PAYLOAD_ELEMENT_ID)
                    && script_type == Some(crate::html::HTML_PAYLOAD_MIME_TYPE)
            }
            2 => {
                id == Some(crate::html::HTML_WASM_ELEMENT_ID)
                    && script_type == Some(crate::html::HTML_WASM_MIME_TYPE)
            }
            3 => {
                id == Some(crate::html::HTML_WORKER_SOURCE_ELEMENT_ID)
                    && script_type == Some(crate::html::HTML_WORKER_SOURCE_MIME_TYPE)
            }
            4 => id.is_none() && script_type.is_none(),
            _ => false,
        },
    }
}

struct HtmlTagAttribute {
    raw_name: String,
    lower_name: String,
    value: String,
}

fn inspect_html_tag_attributes(
    tag_name: &str,
    attrs: &[HtmlTagAttribute],
    is_nested_html: bool,
    matcher: &MarkerMatcher,
    budget: &mut StagingBudget,
) {
    for attr in attrs {
        let attr_location = format!("html.<{tag_name}>@{}", attr.lower_name);
        let name_surface = if is_nested_html {
            SurfaceCategory::NestedFile
        } else {
            SurfaceCategory::HtmlAttribute
        };
        inspect_text_surface(
            &attr.raw_name,
            name_surface,
            &attr_location,
            matcher,
            budget,
        );

        let value_surface = if is_nested_html {
            SurfaceCategory::NestedFile
        } else if matches!(
            attr.lower_name.as_str(),
            "title" | "data-tooltip" | "data-hover" | "aria-description" | "alt" | "data-title"
        ) {
            SurfaceCategory::Tooltip
        } else if matches!(attr.lower_name.as_str(), "href" | "src" | "action") {
            SurfaceCategory::Path
        } else if tag_name == "meta" && attr.lower_name == "content" {
            SurfaceCategory::Metadata
        } else {
            SurfaceCategory::HtmlAttribute
        };
        inspect_text_surface(&attr.value, value_surface, &attr_location, matcher, budget);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_tag_close(tail: &[u8]) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, &b) in tail.iter().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn extract_tag_name(raw: &str) -> String {
    let trimmed = raw.trim_start();
    trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn extract_tag_attributes(tag: &str) -> Vec<HtmlTagAttribute> {
    let mut attrs = Vec::new();
    let bytes = tag.as_bytes();
    let mut i = 1usize;
    while i < bytes.len()
        && bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        i = i.saturating_add(1);
    }
    while i < bytes.len() {
        while i < bytes.len()
            && bytes
                .get(i)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'/' || *b == b'>')
        {
            i = i.saturating_add(1);
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && bytes
                .get(i)
                .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'=' && *b != b'>' && *b != b'/')
        {
            i = i.saturating_add(1);
        }
        let raw_name = tag.get(name_start..i).unwrap_or("").to_owned();
        let lower_name = raw_name.to_ascii_lowercase();
        while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i = i.saturating_add(1);
        }
        let mut value = String::new();
        if bytes.get(i) == Some(&b'=') {
            i = i.saturating_add(1);
            while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i = i.saturating_add(1);
            }
            if let Some(&q) = bytes.get(i)
                && (q == b'"' || q == b'\'')
            {
                i = i.saturating_add(1);
                let val_start = i;
                while i < bytes.len() && bytes.get(i) != Some(&q) {
                    i = i.saturating_add(1);
                }
                tag.get(val_start..i).unwrap_or("").clone_into(&mut value);
                if i < bytes.len() {
                    i = i.saturating_add(1);
                }
            } else {
                let val_start = i;
                while i < bytes.len()
                    && bytes
                        .get(i)
                        .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>')
                {
                    i = i.saturating_add(1);
                }
                tag.get(val_start..i).unwrap_or("").clone_into(&mut value);
            }
        }
        if !raw_name.is_empty() {
            attrs.push(HtmlTagAttribute {
                raw_name,
                lower_name,
                value,
            });
        }
    }
    attrs
}

/// Finds a case-insensitive closing tag starting at `from`, returning `(body_end, after_close_tag)`.
pub(crate) fn find_close_tag_ci(
    html: &str,
    from: usize,
    needle_lower: &str,
) -> Option<(usize, usize)> {
    let hay = html.get(from..)?.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    for rel in 0..=hay.len().saturating_sub(needle.len()) {
        let slice = hay.get(rel..rel.saturating_add(needle.len()))?;
        if slice.eq_ignore_ascii_case(needle) {
            let start = from.checked_add(rel)?;
            let end = start.checked_add(needle.len())?;
            return Some((start, end));
        }
    }
    None
}
