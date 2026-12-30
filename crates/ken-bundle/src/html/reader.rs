//! Offline executable HTML investigation renderer (`T08`, `RFC 13 §4–§5`, `PR06`, `ADR 0004`).
//!
//! This module owns:
//! - Embedding an approved compiled `ken_wasm.wasm` engine and inlined offline reader
//!   assets separately from the designated `T06` inert `.ken` v2 carrier element
//!   (`<script id="ken-investigation-payload" type="application/vnd.ken.carrier+base64" ...>`).
//! - Computing exact SHA-256 CSP integrity pins (`style-src 'sha256-...'`,
//!   `script-src 'sha256-...' 'wasm-unsafe-eval'`, `worker-src blob:`, `connect-src 'none'`,
//!   `default-src 'none'`).
//! - Preserving strict separation between viewer/shell identity (`shell_digest`,
//!   `wasm_build_sha256`, `distribution_digest`) and investigation identity
//!   (`artifact_digest`, `carrier_sha256`), so `T06`'s data-only extractor recovers
//!   identical carrier bytes without executing any script or WASM.

use std::fs;
use std::io::Write;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::carrier::encode_carrier_v2;
use crate::v2::{PortableBundleV2, sha256_hex};

use super::base64::encode_base64_standard;
use super::{
    HTML_PAYLOAD_ELEMENT_ID, HTML_PAYLOAD_ENCODING_ATTR, HTML_PAYLOAD_ENCODING_BASE64,
    HTML_PAYLOAD_MIME_TYPE, HTML_PAYLOAD_PROFILE_ATTR, HtmlCarrierError, HtmlCarrierLimits,
    HtmlCarrierProfile, bounded_escaped_attr_len, bounded_escaped_text_len,
    compute_html_distribution_digest, compute_html_shell_digest,
    open_writable_regular_file_nofollow, push_escaped_html_attr, push_escaped_html_text,
};

/// Declarative shell version identifier for the offline executable HTML reader (`T08`).
pub const HTML_OFFLINE_READER_SHELL_VERSION: &str = "ken.shell-offline-reader/v1";

/// Designated DOM `id` for the inert base64-encoded WebAssembly binary element.
pub const HTML_WASM_ELEMENT_ID: &str = "ken-wasm-engine";

/// Designated inert MIME type for the embedded WebAssembly engine element.
pub const HTML_WASM_MIME_TYPE: &str = "application/vnd.ken.wasm+base64";

/// Designated attribute name recording the lowercase hex SHA-256 of the embedded WASM binary.
pub const HTML_WASM_SHA256_ATTR: &str = "data-ken-wasm-sha256";

/// Designated DOM `id` for the inert Web Worker source element.
pub const HTML_WORKER_SOURCE_ELEMENT_ID: &str = "ken-worker-source";

/// Designated inert MIME type for the embedded Web Worker source element.
pub const HTML_WORKER_SOURCE_MIME_TYPE: &str = "application/vnd.ken.worker+javascript";

/// WebAssembly binary magic + version 1 header (`\0asm\x01\0\0\0`).
const WASM_HEADER_PREFIX: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

/// Inlined offline reader stylesheet (`crates/ken-bundle/src/html/assets/reader.css`).
const READER_CSS: &str = include_str!("assets/reader.css");

/// Inlined bounded Web Worker script (`crates/ken-bundle/src/html/assets/worker.js`).
const WORKER_JS: &str = include_str!("assets/worker.js");

/// Inlined offline reader bootstrap script (`crates/ken-bundle/src/html/assets/reader.js`).
const READER_JS: &str = include_str!("assets/reader.js");

/// Maximum number of attributes on any start tag emitted by [`render_offline_html_reader_v2`].
///
/// Reached by `#ken-live-announcer` (`id`, `class`, `role`, `aria-live`, `aria-atomic`),
/// action/theme buttons (`id`, `class`, `type`, `data-ken-*`, `aria-*`), and `#ken-question-input`
/// (`id`, `class`, `type`, `autocomplete`, `placeholder`).
const MAX_READER_START_TAG_ATTRS: usize = 5;

/// Byte length of the longest fixed static start tag in the offline reader HTML template
/// (`<input id="ken-question-input" ...>`).
const MAX_STATIC_READER_TAG_BYTES: usize = 174;

/// Fixed leading boilerplate before the CSP `<meta>` tag.
const READER_PREFIX_HEAD: &str = "<!DOCTYPE html>\n<html lang=\"en\" data-theme=\"system\" data-ken-status=\"unverified\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n";

/// Opening prefix of the Content-Security-Policy `<meta>` tag.
const READER_CSP_TAG_PREFIX: &str = "<meta http-equiv=\"Content-Security-Policy\" content=\"";

/// Opening prefix of the HTML carrier profile `<meta>` tag.
const READER_PROFILE_TAG_PREFIX: &str = "<meta name=\"ken-html-profile\" content=\"";

/// Opening prefix of the shell version `<meta>` tag.
const READER_SHELL_VERSION_TAG_PREFIX: &str = "<meta name=\"ken-shell-version\" content=\"";

/// Opening prefix of the embedded WASM SHA-256 `<meta>` tag.
const READER_WASM_SHA_TAG_PREFIX: &str = "<meta name=\"ken-wasm-sha256\" content=\"";

/// Opening prefix of the auto-replay `<meta>` tag.
const READER_AUTO_REPLAY_TAG_PREFIX: &str = "<meta name=\"ken-auto-replay\" content=\"";

/// Closing suffix of a double-quoted `<meta ... content="...">` tag.
const READER_META_TAG_SUFFIX: &str = "\">";

/// Boilerplate between the final `<meta>` tag and the `<title>` text.
const READER_TITLE_OPEN: &str = "\n<title>";

/// Boilerplate between `</title>` and the inlined `<style>` body.
const READER_TITLE_TO_STYLE: &str = "</title>\n<style>";

/// Boilerplate between `</style>` and the page `<h1 class="ken-title">` text.
const READER_STYLE_TO_H1: &str = "</style>\n</head>\n<body>\n<div class=\"ken-page\">\n<header class=\"ken-header\">\n<div>\n<h1 class=\"ken-title\">";

/// Boilerplate between `</h1>` and the static summary paragraph text.
const READER_H1_TO_STATIC_SUMMARY: &str = "</h1>\n<div class=\"ken-badge-row\">\n<span id=\"ken-replay-badge\" class=\"ken-badge\" data-ken-status=\"unverified\">Static summary · replay not run</span>\n</div>\n<div id=\"ken-live-announcer\" class=\"ken-sr-only\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\">Static summary · replay not run</div>\n<p id=\"ken-status-detail\" class=\"ken-status-detail\">Offline WASM worker has not executed yet. The static summary below is unverified.</p>\n<div id=\"ken-hypothetical-banner\" class=\"ken-hypothetical\" role=\"note\" data-ken-visible=\"false\"></div>\n</div>\n<div class=\"ken-controls\" role=\"toolbar\" aria-label=\"Replay and theme controls\">\n<button id=\"ken-btn-replay\" class=\"ken-btn ken-btn-primary\" type=\"button\">Replay</button>\n<button id=\"ken-btn-cancel\" class=\"ken-btn ken-btn-danger\" type=\"button\">Cancel</button>\n<button id=\"ken-theme-light\" class=\"ken-btn\" type=\"button\" data-ken-theme-btn=\"light\" aria-pressed=\"false\">Light</button>\n<button id=\"ken-theme-dark\" class=\"ken-btn\" type=\"button\" data-ken-theme-btn=\"dark\" aria-pressed=\"false\">Dark</button>\n<button id=\"ken-theme-system\" class=\"ken-btn\" type=\"button\" data-ken-theme-btn=\"system\" aria-pressed=\"true\">System</button>\n</div>\n</header>\n<noscript><div id=\"ken-noscript-notice\" class=\"ken-noscript\">Scripting is disabled. Offline WASM replay has not run; only the unverified static summary below is shown.</div></noscript>\n<main class=\"ken-grid\">\n<section id=\"ken-static-summary\" class=\"ken-card\" aria-labelledby=\"ken-static-heading\">\n<h2 id=\"ken-static-heading\">Unverified static summary</h2>\n<p id=\"ken-static-summary-text\">";

/// Boilerplate between the static summary paragraph text and the artifact digest `<dd>`.
const READER_STATIC_SUMMARY_TO_ARTIFACT_DIGEST: &str = "</p>\n<p class=\"ken-muted\">This static text is bundled for offline readability when scripting or WebAssembly is unavailable and is not a verified computation.</p>\n</section>\n<section id=\"ken-operations-section\" class=\"ken-card\" aria-labelledby=\"ken-operations-heading\">\n<h2 id=\"ken-operations-heading\">Offline reader actions</h2>\n<div class=\"ken-op-actions\" role=\"group\" aria-label=\"Counterfactual and baseline actions\">\n<button id=\"ken-btn-filter-g1\" class=\"ken-btn\" type=\"button\" data-ken-op=\"filterResultRows\" aria-describedby=\"ken-op-desc-filter\">Filter result rows: Hide g1</button>\n<button id=\"ken-btn-retract-source\" class=\"ken-btn\" type=\"button\" data-ken-op=\"retractSourceAssertion\" aria-describedby=\"ken-op-desc-retract\">Retract source assertion</button>\n<button id=\"ken-btn-reset\" class=\"ken-btn\" type=\"button\" data-ken-op=\"baseline\" aria-describedby=\"ken-op-desc-reset\">Reset</button>\n</div>\n<p id=\"ken-op-desc-filter\" class=\"ken-muted\">Filter result rows hides matching baseline rows without re-running history resolution.</p>\n<p id=\"ken-op-desc-retract\" class=\"ken-muted\">Retract source assertion re-resolves source history in a hypothetical branch and requires complete history.</p>\n<p id=\"ken-op-desc-reset\" class=\"ken-muted\">Reset restores the observed baseline query and clears hypothetical state.</p>\n<form id=\"ken-question-form\" class=\"ken-question-form\">\n<label for=\"ken-question-input\" class=\"ken-label\">New SQL question</label>\n<div class=\"ken-question-row\">\n<input id=\"ken-question-input\" class=\"ken-input\" type=\"text\" autocomplete=\"off\" placeholder=\"SELECT group, SUM(value) AS total FROM items WHERE group = 'g1' GROUP BY group\">\n<button id=\"ken-btn-ask\" class=\"ken-btn\" type=\"submit\">Run question</button>\n</div>\n<label for=\"ken-question-params\" class=\"ken-label ken-params-label\">Typed parameters (optional JSON)</label>\n<input id=\"ken-question-params\" class=\"ken-input\" type=\"text\" autocomplete=\"off\" placeholder=\"Optional JSON parameters\">\n<label class=\"ken-checkbox-label\"><input id=\"ken-question-preview\" type=\"checkbox\"> Preview over released rows only (completeness not established)</label>\n</form>\n</section>\n<section id=\"ken-coverage-section\" class=\"ken-card\" aria-labelledby=\"ken-coverage-heading\">\n<h2 id=\"ken-coverage-heading\">Operation-specific coverage</h2>\n<ul id=\"ken-coverage-list\" class=\"ken-cov-list\">\n<li id=\"ken-cov-baseline\" data-ken-cov-status=\"pending\">Published baseline query · Pending</li>\n<li id=\"ken-cov-filter\" data-ken-cov-status=\"pending\">Filter result rows · Pending</li>\n<li id=\"ken-cov-retract\" data-ken-cov-status=\"pending\">Retract source assertion · Pending</li>\n<li id=\"ken-cov-question\" data-ken-cov-status=\"pending\">New SQL question · Fresh admission required per question</li>\n</ul>\n</section>\n<section id=\"ken-recomputed-section\" class=\"ken-card\" aria-labelledby=\"ken-results-heading\">\n<h2 id=\"ken-results-heading\">Recomputed offline results</h2>\n<ul id=\"ken-delta-list\" class=\"ken-delta-list\" aria-label=\"Counterfactual group deltas\" data-ken-visible=\"false\"></ul>\n<p id=\"ken-results-empty\" class=\"ken-muted\">Waiting for bounded WASM worker execution.</p>\n<table id=\"ken-results-table\" class=\"ken-table\">\n<thead id=\"ken-results-thead\"></thead>\n<tbody id=\"ken-results-tbody\"></tbody>\n</table>\n</section>\n<section id=\"ken-history-section\" class=\"ken-card\" aria-labelledby=\"ken-history-heading\">\n<h2 id=\"ken-history-heading\">Local question history</h2>\n<p id=\"ken-history-empty\" class=\"ken-muted\">No follow-up questions submitted yet. Parent carrier and receipts remain unchanged.</p>\n<ol id=\"ken-history-list\" class=\"ken-history-list\" aria-label=\"Local offline question history\"></ol>\n</section>\n<section id=\"ken-trust-section\" class=\"ken-card\" aria-labelledby=\"ken-trust-heading\">\n<h2 id=\"ken-trust-heading\">Verification &amp; identity facts</h2>\n<dl class=\"ken-facts\">\n<dt>Active operation</dt><dd id=\"ken-fact-operation\">Pending</dd>\n<dt>Transport integrity</dt><dd id=\"ken-fact-transport\">Not yet verified</dd>\n<dt>Evidence coverage</dt><dd id=\"ken-fact-coverage\">Pending</dd>\n<dt>Request footprint</dt><dd id=\"ken-fact-footprint\">Pending</dd>\n<dt>Derived question digest</dt><dd id=\"ken-fact-question-digest\">None</dd>\n<dt>Query IR digest</dt><dd id=\"ken-fact-query-ir-digest\">Pending</dd>\n<dt>Publication state</dt><dd id=\"ken-fact-publication-state\">Local only · parent carrier unchanged</dd>\n<dt>Replay match</dt><dd id=\"ken-fact-match\">Not run</dd>\n<dt>Source authentication</dt><dd id=\"ken-fact-auth\">Offline local carrier only · zero source credentials</dd>\n<dt>Scenario status</dt><dd id=\"ken-fact-scenario\">Not run</dd>\n<dt>Numeric profile</dt><dd id=\"ken-fact-profile\">Pending</dd>\n<dt>Result digest</dt><dd id=\"ken-fact-result-digest\">Pending</dd>\n<dt>Lineage refs</dt><dd id=\"ken-fact-lineage\">Pending</dd>\n<dt>Artifact digest</dt><dd id=\"ken-fact-artifact-digest\">";

/// Boilerplate between the artifact digest and the shell version `<dd>`.
const READER_ARTIFACT_TO_SHELL_VERSION: &str =
    "</dd>\n<dt>Shell version</dt><dd id=\"ken-fact-shell-version\">";

/// Boilerplate between the shell version `<dd>` and the WASM build SHA-256 `<dd>`.
const READER_SHELL_VERSION_TO_WASM_SHA: &str =
    "</dd>\n<dt>WASM build SHA-256</dt><dd id=\"ken-fact-wasm-sha256\">";

/// Boilerplate between the WASM build SHA-256 `<dd>` and the inert carrier `<script>` tag.
const READER_WASM_SHA_TO_PAYLOAD_TAG: &str = "</dd>\n</dl>\n</section>\n</main>\n</div>\n";

/// Closing `</script>` delimiter emitted before the embedded WASM `<script>` tag.
const READER_SUFFIX_AFTER_PAYLOAD: &str = "</script>\n";

/// Closing `</script>` delimiter emitted before the embedded worker source `<script>` tag.
const READER_SUFFIX_AFTER_WASM: &str = "</script>\n";

/// Closing `</script>` and opening inline bootstrap `<script>` delimiter.
const READER_SUFFIX_BEFORE_BOOTSTRAP: &str = "</script>\n<script>";

/// Final closing HTML document suffix after the inline bootstrap `<script>` body.
const READER_SUFFIX_END: &str = "</script>\n</body>\n</html>\n";

/// Non-authoritative presentation shell configuration for the offline executable HTML reader.
///
/// Changing shell fields or the embedded WASM build updates `shell_digest`,
/// `wasm_build_sha256`, and `distribution_digest` while keeping `artifact_digest`
/// and `carrier_sha256` identical (`ADR 0004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineReaderShellSpec {
    /// Document `<title>` and page heading text (HTML-escaped during emission).
    pub title: String,
    /// Declarative shell/renderer version label (HTML-escaped during emission).
    pub shell_version: String,
    /// Static unverified fallback summary shown before replay, when scripting is
    /// disabled, or when the WASM engine is blocked or terminated (HTML-escaped).
    pub static_summary: String,
    /// When `true` (default), automatically starts the bounded WASM worker on load.
    pub auto_replay: bool,
}

impl Default for OfflineReaderShellSpec {
    fn default() -> Self {
        Self {
            title: "KEN Offline Investigation Reader".to_owned(),
            shell_version: HTML_OFFLINE_READER_SHELL_VERSION.to_owned(),
            static_summary: "Unverified static summary (offline WASM replay not run).".to_owned(),
            auto_replay: true,
        }
    }
}

/// Bounded resource limits enforced before encoding or allocation when rendering an
/// offline executable HTML investigation reader (`T08`, `PR06`).
///
/// [`OfflineReaderLimits::default`] raises both [`Self::max_document_bytes`] and
/// `self.html.max_document_bytes` to 128 MiB (above [`HtmlCarrierLimits::default`]'s
/// 104 MiB) to accommodate up to 24 MiB of base64-encoded WebAssembly alongside a
/// full `.ken` v2 carrier, while keeping `limits.html` self-consistent for
/// [`crate::html::extract_carrier_bytes_from_html`].
///
/// [`render_offline_html_reader_v2`] always enforces the component-wise minimum
/// [`Self::effective_max_document_bytes`] (`min(self.max_document_bytes,
/// self.html.max_document_bytes)`), so tightening either field fails closed before
/// allocation and guarantees that any rendered document fits within
/// `self.html.max_document_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineReaderLimits {
    /// Underlying `T06` HTML carrier and v2 bundle limits.
    ///
    /// In [`OfflineReaderLimits::default`], `html.max_document_bytes` is raised to
    /// 128 MiB to match [`Self::max_document_bytes`]. Rendering always enforces
    /// `min(self.max_document_bytes, self.html.max_document_bytes)` via
    /// [`Self::effective_max_document_bytes`].
    pub html: HtmlCarrierLimits,
    /// Maximum raw byte size of the embedded compiled `.wasm` binary (default 16 MiB).
    pub max_wasm_bytes: usize,
    /// Maximum base64-encoded byte size of the embedded `.wasm` binary (default 24 MiB).
    pub max_encoded_wasm_bytes: usize,
    /// Maximum total rendered HTML document byte size (default 128 MiB).
    ///
    /// Combined with `self.html.max_document_bytes` via component-wise minimum in
    /// [`Self::effective_max_document_bytes`].
    pub max_document_bytes: usize,
}

impl Default for OfflineReaderLimits {
    fn default() -> Self {
        const DEFAULT_READER_MAX_DOCUMENT_BYTES: usize = 128 * 1024 * 1024;
        Self {
            html: HtmlCarrierLimits {
                max_document_bytes: DEFAULT_READER_MAX_DOCUMENT_BYTES,
                ..HtmlCarrierLimits::default()
            },
            max_wasm_bytes: 16 * 1024 * 1024,
            max_encoded_wasm_bytes: 24 * 1024 * 1024,
            max_document_bytes: DEFAULT_READER_MAX_DOCUMENT_BYTES,
        }
    }
}

impl OfflineReaderLimits {
    /// Returns the effective rendered HTML document byte limit
    /// (`min(self.max_document_bytes, self.html.max_document_bytes)`).
    ///
    /// Enforcing the component-wise minimum guarantees that lowering either
    /// [`Self::max_document_bytes`] or `self.html.max_document_bytes` fails closed
    /// and that every rendered document fits within `self.html.max_document_bytes`
    /// for data-only extraction.
    #[must_use]
    pub const fn effective_max_document_bytes(&self) -> usize {
        if self.max_document_bytes < self.html.max_document_bytes {
            self.max_document_bytes
        } else {
            self.html.max_document_bytes
        }
    }
}

/// Rendered self-contained offline executable HTML investigation document with
/// separate investigation, shell, WASM build, and final distribution identities (`ADR 0004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineReaderDocument {
    /// HTML carrier embedding profile used for the inert investigation payload element.
    pub profile: HtmlCarrierProfile,
    /// Final rendered UTF-8 HTML document bytes.
    pub html_bytes: Vec<u8>,
    /// Exact canonical `.ken` v2 carrier bytes embedded inside `#ken-investigation-payload`.
    pub carrier_bytes: Vec<u8>,
    /// Canonical v2 investigation `artifactDigest` (invariant across shell & WASM updates).
    pub artifact_digest: String,
    /// Lowercase hex SHA-256 of `carrier_bytes`.
    pub carrier_sha256: String,
    /// Domain-framed SHA-256 digest of the surrounding HTML shell (including inlined
    /// assets and WASM engine, excluding the inert carrier payload body).
    pub shell_digest: String,
    /// Domain-framed SHA-256 digest of the complete final rendered HTML bytes.
    pub distribution_digest: String,
    /// Lowercase hex SHA-256 of the embedded compiled `.wasm` binary.
    pub wasm_build_sha256: String,
    /// Exact Content-Security-Policy directive string emitted in `<meta http-equiv="Content-Security-Policy">`.
    pub csp_policy: String,
    /// Exact CSP SHA-256 pin (`sha256-...`) for the inlined bootstrap `<script>`.
    pub script_sha256_integrity: String,
    /// Exact CSP SHA-256 pin (`sha256-...`) for the inlined `<style>`.
    pub style_sha256_integrity: String,
}

/// Renders a verified [`PortableBundleV2`] and compiled zero-import WebAssembly binary
/// into a self-contained offline executable HTML investigation document (`T08`, `PR06`).
///
/// The emitted HTML:
/// - Embeds the `.ken` v2 carrier strictly in the single `T06` inert data element
///   (`#ken-investigation-payload`) so data-only extractors recover identical bytes
///   without running any script or WASM.
/// - Embeds the compiled `.wasm` binary and worker bootstrap separately in inert
///   non-carrier elements (`#ken-wasm-engine`, `#ken-worker-source`).
/// - Enforces a fixed offline CSP (`default-src 'none'; connect-src 'none'; ...`)
///   pinning the exact SHA-256 hashes of the inline style and bootstrap script and
///   allowing only `'wasm-unsafe-eval'` + `worker-src blob:`.
/// - Includes zero source credentials and zero external URLs.
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on invalid/empty/oversized WASM bytes, control bytes
/// in shell fields, carrier verification failures, or byte limit overruns.
pub fn render_offline_html_reader_v2(
    bundle: &PortableBundleV2,
    profile: HtmlCarrierProfile,
    shell: &OfflineReaderShellSpec,
    wasm_bytes: &[u8],
    limits: OfflineReaderLimits,
) -> Result<OfflineReaderDocument, HtmlCarrierError> {
    validate_shell_inputs(shell)?;
    if limits.html.max_attributes_per_tag < MAX_READER_START_TAG_ATTRS {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_tag_attributes",
            limit: limits.html.max_attributes_per_tag,
            actual: MAX_READER_START_TAG_ATTRS,
        });
    }
    validate_wasm_bytes(wasm_bytes, limits.max_wasm_bytes)?;

    let encoded_wasm_len = checked_base64_encoded_len(
        wasm_bytes.len(),
        limits.max_encoded_wasm_bytes,
        "encoded_payload_bytes",
    )?;

    let carrier_bytes = encode_carrier_v2(bundle, limits.html.bundle)?;
    let decoded_limit = limits.html.effective_decoded_limit();
    if carrier_bytes.len() > decoded_limit {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "decoded_payload_bytes",
            limit: decoded_limit,
            actual: carrier_bytes.len(),
        });
    }
    let encoded_carrier_len = checked_base64_encoded_len(
        carrier_bytes.len(),
        limits.html.max_encoded_payload_bytes,
        "encoded_payload_bytes",
    )?;

    let wasm_build_sha256 = sha256_hex(wasm_bytes);
    let style_sha256_integrity = format!("sha256-{}", sha256_base64(READER_CSS.as_bytes()));
    let script_sha256_integrity = format!("sha256-{}", sha256_base64(READER_JS.as_bytes()));
    let csp_policy = format!(
        "default-src 'none'; connect-src 'none'; img-src 'none'; font-src 'none'; media-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; style-src '{style_sha256_integrity}'; script-src '{script_sha256_integrity}' 'wasm-unsafe-eval'; worker-src blob:"
    );

    let effective_max_document_bytes = limits.effective_max_document_bytes();

    let layout = ReaderShellLayout::measure_and_validate(
        profile,
        shell,
        bundle.artifact_digest(),
        &wasm_build_sha256,
        &csp_policy,
        encoded_carrier_len,
        encoded_wasm_len,
        limits.html.max_tag_bytes,
        effective_max_document_bytes,
    )?;

    let encoded_carrier =
        encode_base64_standard(&carrier_bytes, limits.html.max_encoded_payload_bytes)?;
    let encoded_wasm = encode_base64_standard(wasm_bytes, limits.max_encoded_wasm_bytes)?;

    let (prefix, suffix) = build_reader_shell_parts(
        profile,
        shell,
        bundle.artifact_digest(),
        &wasm_build_sha256,
        &csp_policy,
        &encoded_wasm,
        layout,
    );

    let total_len = prefix
        .len()
        .checked_add(encoded_carrier.len())
        .and_then(|n| n.checked_add(suffix.len()))
        .ok_or(HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: effective_max_document_bytes,
            actual: usize::MAX,
        })?;
    if total_len > effective_max_document_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: effective_max_document_bytes,
            actual: total_len,
        });
    }

    let mut html_bytes = Vec::with_capacity(total_len);
    html_bytes.extend_from_slice(prefix.as_bytes());
    html_bytes.extend_from_slice(encoded_carrier.as_bytes());
    html_bytes.extend_from_slice(suffix.as_bytes());

    let shell_digest = compute_html_shell_digest(prefix.as_bytes(), suffix.as_bytes());
    let distribution_digest = compute_html_distribution_digest(&html_bytes);
    let carrier_sha256 = sha256_hex(&carrier_bytes);

    Ok(OfflineReaderDocument {
        profile,
        html_bytes,
        carrier_bytes,
        artifact_digest: bundle.artifact_digest().to_owned(),
        carrier_sha256,
        shell_digest,
        distribution_digest,
        wasm_build_sha256,
        csp_policy,
        script_sha256_integrity,
        style_sha256_integrity,
    })
}

/// Renders a verified [`PortableBundleV2`] and compiled WASM binary into a self-contained
/// offline HTML investigation file at `path` using symlink-safe regular-file creation.
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on validation, limit, symlink/non-regular rejection,
/// or filesystem I/O failure before leaving any partial file on pre-write errors.
pub fn write_offline_html_reader_v2_to_path(
    bundle: &PortableBundleV2,
    profile: HtmlCarrierProfile,
    shell: &OfflineReaderShellSpec,
    wasm_bytes: &[u8],
    path: &Path,
    limits: OfflineReaderLimits,
) -> Result<OfflineReaderDocument, HtmlCarrierError> {
    let doc = render_offline_html_reader_v2(bundle, profile, shell, wasm_bytes, limits)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: format!("html reader path {} must not be a symlink", path.display()),
            });
        }
        if !meta.file_type().is_file() {
            return Err(HtmlCarrierError::Io(format!(
                "html reader path {} must be a regular file",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| HtmlCarrierError::Io(e.to_string()))?;
    }
    let mut file = open_writable_regular_file_nofollow(path)?;
    file.write_all(&doc.html_bytes)
        .map_err(|e| HtmlCarrierError::Io(e.to_string()))?;
    Ok(doc)
}

fn validate_shell_inputs(shell: &OfflineReaderShellSpec) -> Result<(), HtmlCarrierError> {
    for field in [&shell.title, &shell.shell_version, &shell.static_summary] {
        if field.as_bytes().contains(&0) {
            return Err(HtmlCarrierError::MalformedHtml {
                detail: "html reader shell fields must not contain NUL bytes".to_owned(),
            });
        }
        if field.as_bytes().contains(&0x1B) {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: "html reader shell fields must not contain escape (0x1B) bytes".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_wasm_bytes(wasm_bytes: &[u8], max_wasm_bytes: usize) -> Result<(), HtmlCarrierError> {
    if wasm_bytes.len() > max_wasm_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "wasm_bytes",
            limit: max_wasm_bytes,
            actual: wasm_bytes.len(),
        });
    }
    if wasm_bytes.len() < WASM_HEADER_PREFIX.len() || !wasm_bytes.starts_with(&WASM_HEADER_PREFIX) {
        return Err(HtmlCarrierError::MalformedHtml {
            detail: "embedded wasm engine must be a valid WebAssembly v1 binary".to_owned(),
        });
    }
    Ok(())
}

/// Pinned asset digests for the compiled-in offline executable HTML reader (`T08`, `U07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OfflineReaderAssetDigests {
    /// Default compiled-in shell version string (`ken.shell-offline-reader/v1`).
    pub shell_version: &'static str,
    /// Exact CSP SHA-256 pin (`sha256-...`) of the inlined `reader.css` stylesheet.
    pub style_sha256_integrity: String,
    /// Exact CSP SHA-256 pin (`sha256-...`) of the inlined `reader.js` bootstrap script.
    pub script_sha256_integrity: String,
    /// Lowercase hex SHA-256 digest of the inlined `worker.js` Web Worker source.
    pub worker_sha256: String,
}

/// Computes the exact digests of the compiled-in offline reader assets (`U07`).
pub(crate) fn offline_reader_asset_digests() -> OfflineReaderAssetDigests {
    OfflineReaderAssetDigests {
        shell_version: HTML_OFFLINE_READER_SHELL_VERSION,
        style_sha256_integrity: format!("sha256-{}", sha256_base64(READER_CSS.as_bytes())),
        script_sha256_integrity: format!("sha256-{}", sha256_base64(READER_JS.as_bytes())),
        worker_sha256: sha256_hex(WORKER_JS.as_bytes()),
    }
}

fn sha256_base64(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_base64_standard(&digest, 64).unwrap_or_default()
}

fn checked_base64_encoded_len(
    raw_len: usize,
    max_encoded_bytes: usize,
    kind: &'static str,
) -> Result<usize, HtmlCarrierError> {
    let encoded_len =
        raw_len
            .div_ceil(3)
            .checked_mul(4)
            .ok_or(HtmlCarrierError::LimitExceeded {
                kind,
                limit: max_encoded_bytes,
                actual: usize::MAX,
            })?;
    if encoded_len > max_encoded_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind,
            limit: max_encoded_bytes,
            actual: encoded_len,
        });
    }
    Ok(encoded_len)
}

/// Pre-validated exact byte lengths of the offline reader prefix and suffix, computed
/// before allocating any shell or base64 strings.
#[derive(Debug, Clone, Copy)]
struct ReaderShellLayout {
    /// Exact UTF-8 byte length of the emitted prefix before the inert carrier base64 body.
    prefix_len: usize,
    /// Exact UTF-8 byte length of the emitted suffix after the inert carrier base64 body.
    suffix_len: usize,
}

/// Measured lengths of the dynamic start tags emitted in an offline reader document.
struct DynamicStartTagLengths {
    /// Byte length of `<meta http-equiv="Content-Security-Policy" content="...">`.
    csp_meta: usize,
    /// Byte length of `<meta name="ken-html-profile" content="...">`.
    profile_meta: usize,
    /// Byte length of `<meta name="ken-shell-version" content="...">` after attribute escaping.
    shell_version_meta: usize,
    /// Byte length of `<meta name="ken-wasm-sha256" content="...">`.
    wasm_meta: usize,
    /// Byte length of `<meta name="ken-auto-replay" content="...">`.
    auto_replay_meta: usize,
    /// Byte length of the inert carrier `<script ...>` start tag.
    payload_script: usize,
    /// Byte length of the inert WASM `<script ...>` start tag.
    wasm_script: usize,
    /// Byte length of the inert worker source `<script ...>` start tag.
    worker_script: usize,
}

impl DynamicStartTagLengths {
    /// Computes all dynamic start-tag byte lengths and validates every emitted start tag
    /// against `max_tag_bytes` without allocating escaped strings.
    fn measure_and_validate(
        profile: HtmlCarrierProfile,
        shell: &OfflineReaderShellSpec,
        wasm_build_sha256: &str,
        csp_policy: &str,
        max_tag_bytes: usize,
    ) -> Result<Self, HtmlCarrierError> {
        let profile_str = profile.as_str();
        let auto_replay_str = if shell.auto_replay { "true" } else { "false" };

        let shell_version_overhead = READER_SHELL_VERSION_TAG_PREFIX
            .len()
            .saturating_add(READER_META_TAG_SUFFIX.len());
        let Some(max_shell_version_escaped) = max_tag_bytes.checked_sub(shell_version_overhead)
        else {
            return Err(HtmlCarrierError::LimitExceeded {
                kind: "html_tag_bytes",
                limit: max_tag_bytes,
                actual: shell_version_overhead.saturating_add(shell.shell_version.len()),
            });
        };
        let escaped_shell_version_attr_len =
            bounded_escaped_attr_len(&shell.shell_version, max_shell_version_escaped).map_err(
                |over| HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    limit: max_tag_bytes,
                    actual: shell_version_overhead.saturating_add(over),
                },
            )?;

        let lengths = Self {
            csp_meta: READER_CSP_TAG_PREFIX
                .len()
                .saturating_add(csp_policy.len())
                .saturating_add(READER_META_TAG_SUFFIX.len()),
            profile_meta: READER_PROFILE_TAG_PREFIX
                .len()
                .saturating_add(profile_str.len())
                .saturating_add(READER_META_TAG_SUFFIX.len()),
            shell_version_meta: shell_version_overhead
                .saturating_add(escaped_shell_version_attr_len),
            wasm_meta: READER_WASM_SHA_TAG_PREFIX
                .len()
                .saturating_add(wasm_build_sha256.len())
                .saturating_add(READER_META_TAG_SUFFIX.len()),
            auto_replay_meta: READER_AUTO_REPLAY_TAG_PREFIX
                .len()
                .saturating_add(auto_replay_str.len())
                .saturating_add(READER_META_TAG_SUFFIX.len()),
            payload_script: "<script id=\""
                .len()
                .saturating_add(HTML_PAYLOAD_ELEMENT_ID.len())
                .saturating_add("\" type=\"".len())
                .saturating_add(HTML_PAYLOAD_MIME_TYPE.len())
                .saturating_add("\" ".len())
                .saturating_add(HTML_PAYLOAD_PROFILE_ATTR.len())
                .saturating_add("=\"".len())
                .saturating_add(profile_str.len())
                .saturating_add("\" ".len())
                .saturating_add(HTML_PAYLOAD_ENCODING_ATTR.len())
                .saturating_add("=\"".len())
                .saturating_add(HTML_PAYLOAD_ENCODING_BASE64.len())
                .saturating_add("\">".len()),
            wasm_script: "<script id=\""
                .len()
                .saturating_add(HTML_WASM_ELEMENT_ID.len())
                .saturating_add("\" type=\"".len())
                .saturating_add(HTML_WASM_MIME_TYPE.len())
                .saturating_add("\" ".len())
                .saturating_add(HTML_WASM_SHA256_ATTR.len())
                .saturating_add("=\"".len())
                .saturating_add(wasm_build_sha256.len())
                .saturating_add("\">".len()),
            worker_script: "<script id=\""
                .len()
                .saturating_add(HTML_WORKER_SOURCE_ELEMENT_ID.len())
                .saturating_add("\" type=\"".len())
                .saturating_add(HTML_WORKER_SOURCE_MIME_TYPE.len())
                .saturating_add("\">".len()),
        };

        for tag_len in [
            MAX_STATIC_READER_TAG_BYTES,
            lengths.csp_meta,
            lengths.profile_meta,
            lengths.shell_version_meta,
            lengths.wasm_meta,
            lengths.auto_replay_meta,
            lengths.payload_script,
            lengths.wasm_script,
            lengths.worker_script,
        ] {
            if tag_len > max_tag_bytes {
                return Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    limit: max_tag_bytes,
                    actual: tag_len,
                });
            }
        }

        Ok(lengths)
    }
}

impl ReaderShellLayout {
    /// Validates every emitted start tag against `max_tag_bytes` and computes the exact
    /// rendered document byte length against `max_document_bytes` *before* any shell
    /// or base64 allocation.
    #[allow(
        clippy::too_many_arguments,
        reason = "internal pre-allocation length validator"
    )]
    fn measure_and_validate(
        profile: HtmlCarrierProfile,
        shell: &OfflineReaderShellSpec,
        artifact_digest: &str,
        wasm_build_sha256: &str,
        csp_policy: &str,
        encoded_carrier_len: usize,
        encoded_wasm_len: usize,
        max_tag_bytes: usize,
        max_document_bytes: usize,
    ) -> Result<Self, HtmlCarrierError> {
        let doc_overflow = |actual| HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: max_document_bytes,
            actual,
        };
        let tags = DynamicStartTagLengths::measure_and_validate(
            profile,
            shell,
            wasm_build_sha256,
            csp_policy,
            max_tag_bytes,
        )?;

        let fixed_prefix_len = READER_PREFIX_HEAD
            .len()
            .checked_add(tags.csp_meta)
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(tags.profile_meta))
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(tags.shell_version_meta))
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(tags.wasm_meta))
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(tags.auto_replay_meta))
            .and_then(|n| n.checked_add(READER_TITLE_OPEN.len()))
            .and_then(|n| n.checked_add(READER_TITLE_TO_STYLE.len()))
            .and_then(|n| n.checked_add(READER_CSS.len()))
            .and_then(|n| n.checked_add(READER_STYLE_TO_H1.len()))
            .and_then(|n| n.checked_add(READER_H1_TO_STATIC_SUMMARY.len()))
            .and_then(|n| n.checked_add(READER_STATIC_SUMMARY_TO_ARTIFACT_DIGEST.len()))
            .and_then(|n| n.checked_add(artifact_digest.len()))
            .and_then(|n| n.checked_add(READER_ARTIFACT_TO_SHELL_VERSION.len()))
            .and_then(|n| n.checked_add(READER_SHELL_VERSION_TO_WASM_SHA.len()))
            .and_then(|n| n.checked_add(wasm_build_sha256.len()))
            .and_then(|n| n.checked_add(READER_WASM_SHA_TO_PAYLOAD_TAG.len()))
            .and_then(|n| n.checked_add(tags.payload_script))
            .ok_or_else(|| doc_overflow(usize::MAX))?;

        let suffix_len = READER_SUFFIX_AFTER_PAYLOAD
            .len()
            .checked_add(tags.wasm_script)
            .and_then(|n| n.checked_add(encoded_wasm_len))
            .and_then(|n| n.checked_add(READER_SUFFIX_AFTER_WASM.len()))
            .and_then(|n| n.checked_add(tags.worker_script))
            .and_then(|n| n.checked_add(WORKER_JS.len()))
            .and_then(|n| n.checked_add(READER_SUFFIX_BEFORE_BOOTSTRAP.len()))
            .and_then(|n| n.checked_add(READER_JS.len()))
            .and_then(|n| n.checked_add(READER_SUFFIX_END.len()))
            .ok_or_else(|| doc_overflow(usize::MAX))?;

        let base_doc_len = fixed_prefix_len
            .checked_add(encoded_carrier_len)
            .and_then(|n| n.checked_add(suffix_len))
            .ok_or_else(|| doc_overflow(usize::MAX))?;
        let Some(rem_after_base) = max_document_bytes.checked_sub(base_doc_len) else {
            return Err(doc_overflow(base_doc_len));
        };

        let escaped_shell_version_text_len =
            bounded_escaped_text_len(&shell.shell_version, rem_after_base)
                .map_err(|over| doc_overflow(base_doc_len.saturating_add(over)))?;
        let doc_with_version_text = base_doc_len
            .checked_add(escaped_shell_version_text_len)
            .ok_or_else(|| doc_overflow(usize::MAX))?;
        let Some(rem_for_titles) = max_document_bytes.checked_sub(doc_with_version_text) else {
            return Err(doc_overflow(doc_with_version_text));
        };

        // `shell.title` is emitted twice (`<title>` and `<h1>`), so each copy gets half.
        let escaped_title_len = bounded_escaped_text_len(&shell.title, rem_for_titles / 2)
            .map_err(|over| {
                doc_overflow(doc_with_version_text.saturating_add(over.saturating_mul(2)))
            })?;
        let both_titles_len = escaped_title_len
            .checked_mul(2)
            .ok_or_else(|| doc_overflow(usize::MAX))?;
        let doc_with_titles = doc_with_version_text
            .checked_add(both_titles_len)
            .ok_or_else(|| doc_overflow(usize::MAX))?;
        let Some(rem_for_summary) = max_document_bytes.checked_sub(doc_with_titles) else {
            return Err(doc_overflow(doc_with_titles));
        };

        let escaped_summary_len = bounded_escaped_text_len(&shell.static_summary, rem_for_summary)
            .map_err(|over| doc_overflow(doc_with_titles.saturating_add(over)))?;

        let prefix_len = fixed_prefix_len
            .checked_add(escaped_shell_version_text_len)
            .and_then(|n| n.checked_add(both_titles_len))
            .and_then(|n| n.checked_add(escaped_summary_len))
            .ok_or_else(|| doc_overflow(usize::MAX))?;

        Ok(Self {
            prefix_len,
            suffix_len,
        })
    }
}

fn build_reader_shell_parts(
    profile: HtmlCarrierProfile,
    shell: &OfflineReaderShellSpec,
    artifact_digest: &str,
    wasm_build_sha256: &str,
    csp_policy: &str,
    encoded_wasm: &str,
    layout: ReaderShellLayout,
) -> (String, String) {
    let profile_str = profile.as_str();
    let auto_replay_str = if shell.auto_replay { "true" } else { "false" };

    let mut prefix = String::with_capacity(layout.prefix_len);
    prefix.push_str(READER_PREFIX_HEAD);
    prefix.push_str(READER_CSP_TAG_PREFIX);
    prefix.push_str(csp_policy);
    prefix.push_str(READER_META_TAG_SUFFIX);
    prefix.push('\n');
    prefix.push_str(READER_PROFILE_TAG_PREFIX);
    prefix.push_str(profile_str);
    prefix.push_str(READER_META_TAG_SUFFIX);
    prefix.push('\n');
    prefix.push_str(READER_SHELL_VERSION_TAG_PREFIX);
    push_escaped_html_attr(&mut prefix, &shell.shell_version);
    prefix.push_str(READER_META_TAG_SUFFIX);
    prefix.push('\n');
    prefix.push_str(READER_WASM_SHA_TAG_PREFIX);
    prefix.push_str(wasm_build_sha256);
    prefix.push_str(READER_META_TAG_SUFFIX);
    prefix.push('\n');
    prefix.push_str(READER_AUTO_REPLAY_TAG_PREFIX);
    prefix.push_str(auto_replay_str);
    prefix.push_str(READER_META_TAG_SUFFIX);
    prefix.push_str(READER_TITLE_OPEN);
    push_escaped_html_text(&mut prefix, &shell.title);
    prefix.push_str(READER_TITLE_TO_STYLE);
    prefix.push_str(READER_CSS);
    prefix.push_str(READER_STYLE_TO_H1);
    push_escaped_html_text(&mut prefix, &shell.title);
    prefix.push_str(READER_H1_TO_STATIC_SUMMARY);
    push_escaped_html_text(&mut prefix, &shell.static_summary);
    prefix.push_str(READER_STATIC_SUMMARY_TO_ARTIFACT_DIGEST);
    prefix.push_str(artifact_digest);
    prefix.push_str(READER_ARTIFACT_TO_SHELL_VERSION);
    push_escaped_html_text(&mut prefix, &shell.shell_version);
    prefix.push_str(READER_SHELL_VERSION_TO_WASM_SHA);
    prefix.push_str(wasm_build_sha256);
    prefix.push_str(READER_WASM_SHA_TO_PAYLOAD_TAG);
    prefix.push_str("<script id=\"");
    prefix.push_str(HTML_PAYLOAD_ELEMENT_ID);
    prefix.push_str("\" type=\"");
    prefix.push_str(HTML_PAYLOAD_MIME_TYPE);
    prefix.push_str("\" ");
    prefix.push_str(HTML_PAYLOAD_PROFILE_ATTR);
    prefix.push_str("=\"");
    prefix.push_str(profile_str);
    prefix.push_str("\" ");
    prefix.push_str(HTML_PAYLOAD_ENCODING_ATTR);
    prefix.push_str("=\"");
    prefix.push_str(HTML_PAYLOAD_ENCODING_BASE64);
    prefix.push_str("\">");

    let mut suffix = String::with_capacity(layout.suffix_len);
    suffix.push_str(READER_SUFFIX_AFTER_PAYLOAD);
    suffix.push_str("<script id=\"");
    suffix.push_str(HTML_WASM_ELEMENT_ID);
    suffix.push_str("\" type=\"");
    suffix.push_str(HTML_WASM_MIME_TYPE);
    suffix.push_str("\" ");
    suffix.push_str(HTML_WASM_SHA256_ATTR);
    suffix.push_str("=\"");
    suffix.push_str(wasm_build_sha256);
    suffix.push_str("\">");
    suffix.push_str(encoded_wasm);
    suffix.push_str(READER_SUFFIX_AFTER_WASM);
    suffix.push_str("<script id=\"");
    suffix.push_str(HTML_WORKER_SOURCE_ELEMENT_ID);
    suffix.push_str("\" type=\"");
    suffix.push_str(HTML_WORKER_SOURCE_MIME_TYPE);
    suffix.push_str("\">");
    suffix.push_str(WORKER_JS);
    suffix.push_str(READER_SUFFIX_BEFORE_BOOTSTRAP);
    suffix.push_str(READER_JS);
    suffix.push_str(READER_SUFFIX_END);

    (prefix, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::extract_carrier_bytes_from_html;
    use crate::v2::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, export_bundle_v2,
    };

    const MINIMAL_VALID_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

    fn sample_baseline_bundle() -> PortableBundleV2 {
        let inputs = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: br#"{"version":"data-query-ir/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.catalog.json".to_owned(),
                bytes: br#"{"format":"wesley-data-catalog/v2"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.catalog.json".to_owned(),
                bytes: br#"{"format":"ken.evidence-catalog/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: br#"{"profile":"bunny.exact/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: br#"{"profile":"ken.exec/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage.manifest.json".to_owned(),
                bytes: br#"{"format":"ken.coverage-manifest/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/cut/history.jsonl".to_owned(),
                bytes: b"{\"fact_id\":\"f1\"}\n".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: br#"{"resultDigest":"0000"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: br#"{"lineageRefs":[]}"#.to_vec(),
            },
        ];
        match export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            inputs,
            BundleLimitsV2::default(),
        ) {
            Ok(bundle) => bundle,
            Err(err) => panic!("sample baseline bundle export failed: {err}"),
        }
    }

    #[test]
    fn html_f1_enter_unavailable_invalidates_active_run_and_drops_dead_mismatch_assignment() {
        let enter_start = READER_JS
            .find("function enterUnavailable(reason) {")
            .unwrap_or_else(|| panic!("enterUnavailable function missing from reader.js"));
        let body = &READER_JS[enter_start..];
        let first_lines: Vec<&str> = body.lines().take(3).map(str::trim).collect();
        assert_eq!(
            first_lines.get(1).copied(),
            Some("activeRunId += 1;"),
            "enterUnavailable must increment activeRunId as its first line so stale worker messages and secondary CSP errors are ignored; got {first_lines:?}"
        );

        let mismatch_branch = READER_JS
            .find("setStatus(\n          \"mismatch\"")
            .unwrap_or_else(|| panic!("mismatch branch missing from reader.js"));
        let preceding = &READER_JS[mismatch_branch.saturating_sub(64)..mismatch_branch];
        assert!(
            !preceding.contains("lastResult = res;"),
            "dead `lastResult = res;` assignment before setStatus(\"mismatch\", ...) must be removed; saw {preceding:?}"
        );
    }

    #[test]
    fn html_f2_oversized_shell_version_fails_closed_on_max_tag_bytes_and_valid_renders_roundtrip() {
        let bundle = sample_baseline_bundle();
        let oversized_shell = OfflineReaderShellSpec {
            shell_version: "v".repeat(20_000),
            ..OfflineReaderShellSpec::default()
        };
        let err = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &oversized_shell,
            MINIMAL_VALID_WASM,
            OfflineReaderLimits::default(),
        );
        assert!(
            matches!(
                err,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    limit: 16_384,
                    ..
                })
            ),
            "20,000-byte shell_version must fail closed against default 16,384 max_tag_bytes, got {err:?}"
        );

        // Escaped expansion pushing shell_version meta tag over max_tag_bytes must also fail closed.
        let escaped_shell = OfflineReaderShellSpec {
            shell_version: "\"".repeat(3_000), // 3,000 * 6 = 18,000 > 16,384
            ..OfflineReaderShellSpec::default()
        };
        let err_escaped = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &escaped_shell,
            MINIMAL_VALID_WASM,
            OfflineReaderLimits::default(),
        );
        assert!(
            matches!(
                err_escaped,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    limit: 16_384,
                    ..
                })
            ),
            "escaped shell_version exceeding max_tag_bytes must fail closed, got {err_escaped:?}"
        );

        // Tight max_tag_bytes below CSP <meta> tag length must fail closed.
        let mut tight_tag_limits = OfflineReaderLimits::default();
        tight_tag_limits.html.max_tag_bytes = 200;
        let err_csp_tag = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            tight_tag_limits,
        );
        assert!(
            matches!(
                err_csp_tag,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    limit: 200,
                    ..
                })
            ),
            "tight max_tag_bytes below CSP meta tag must fail closed, got {err_csp_tag:?}"
        );

        // Valid shell with special HTML characters round-trips cleanly through T06 extractor.
        let special_shell = OfflineReaderShellSpec {
            title: "Title <\"&'>".to_owned(),
            shell_version: "ken.shell/v1 <\"&'>".to_owned(),
            static_summary: "Summary <\"&'>".to_owned(),
            auto_replay: true,
        };
        let doc = match render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &special_shell,
            MINIMAL_VALID_WASM,
            OfflineReaderLimits::default(),
        ) {
            Ok(doc) => doc,
            Err(err) => panic!("valid special-char render should succeed: {err}"),
        };
        let extracted = match extract_carrier_bytes_from_html(
            &doc.html_bytes,
            HtmlCarrierProfile::V1,
            HtmlCarrierLimits::default(),
        ) {
            Ok(extracted) => extracted,
            Err(err) => {
                panic!("accepted render must round-trip cleanly through T06 extractor: {err}")
            }
        };
        assert_eq!(extracted.carrier_bytes, doc.carrier_bytes);
        assert_eq!(extracted.shell_digest, doc.shell_digest);
        assert_eq!(extracted.distribution_digest, doc.distribution_digest);
    }

    #[test]
    fn html_f2_tight_max_attributes_per_tag_fails_closed() {
        let bundle = sample_baseline_bundle();
        let mut limits = OfflineReaderLimits::default();
        limits.html.max_attributes_per_tag = 3;
        let err = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            limits,
        );
        assert!(
            matches!(
                err,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_attributes",
                    limit: 3,
                    actual: 5,
                })
            ),
            "max_attributes_per_tag = 3 must fail closed against 5-attribute tags, got {err:?}"
        );

        // Exact boundary 5 must succeed AND round-trip through T06 extractor with limit 5.
        limits.html.max_attributes_per_tag = 5;
        let doc = match render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            limits,
        ) {
            Ok(doc) => doc,
            Err(err) => panic!("max_attributes_per_tag = 5 must succeed: {err}"),
        };
        let extracted =
            extract_carrier_bytes_from_html(&doc.html_bytes, HtmlCarrierProfile::V1, limits.html);
        assert!(
            extracted.is_ok(),
            "rendered HTML with max_attributes_per_tag = 5 must extract cleanly under limit 5, got {extracted:?}"
        );
    }

    #[test]
    fn html_f2_tight_max_document_bytes_fails_closed_at_exact_boundary() {
        let bundle = sample_baseline_bundle();
        let special_shell = OfflineReaderShellSpec {
            title: "Audit <Title & \"Quotes\" 'Single'>".to_owned(),
            shell_version: "ken.shell/v1 & \"attr\" 'single' <tag>".to_owned(),
            static_summary: "Static & <summary> \"quote\" 'apos'".to_owned(),
            auto_replay: false,
        };
        let baseline = match render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &special_shell,
            MINIMAL_VALID_WASM,
            OfflineReaderLimits::default(),
        ) {
            Ok(doc) => doc,
            Err(err) => panic!("baseline render failed: {err}"),
        };
        let exact_len = baseline.html_bytes.len();

        // Exact byte budget succeeds.
        let exact_limits = OfflineReaderLimits {
            max_document_bytes: exact_len,
            ..OfflineReaderLimits::default()
        };
        let ok_doc = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &special_shell,
            MINIMAL_VALID_WASM,
            exact_limits,
        );
        assert!(
            ok_doc.is_ok(),
            "render at exact max_document_bytes={exact_len} must succeed, got {ok_doc:?}"
        );

        // One byte tighter fails closed before allocation.
        let tight_limits = OfflineReaderLimits {
            max_document_bytes: exact_len.saturating_sub(1),
            ..OfflineReaderLimits::default()
        };
        let err_tight = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &special_shell,
            MINIMAL_VALID_WASM,
            tight_limits,
        );
        assert!(
            matches!(
                err_tight,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    limit,
                    actual,
                }) if limit == exact_len - 1 && actual == exact_len
            ),
            "render at max_document_bytes = exact_len - 1 must fail closed, got {err_tight:?}"
        );

        // Huge title/summary with tiny max_document_bytes fails fast without allocating.
        let huge_shell = OfflineReaderShellSpec {
            title: "&".repeat(100_000),
            ..OfflineReaderShellSpec::default()
        };
        let tiny_limits = OfflineReaderLimits {
            max_document_bytes: exact_len + 100,
            ..OfflineReaderLimits::default()
        };
        let err_huge = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &huge_shell,
            MINIMAL_VALID_WASM,
            tiny_limits,
        );
        assert!(
            matches!(
                err_huge,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    ..
                })
            ),
            "huge title must fail closed on max_document_bytes before allocation, got {err_huge:?}"
        );
    }

    #[test]
    fn html_f3_on_compiled_guards_post_message_and_fields_uses_has_own_property() {
        let compiled_start = READER_JS
            .find("function onCompiled(wasmModule) {")
            .unwrap_or_else(|| panic!("onCompiled callback missing from reader.js"));
        let compile_err_offset = READER_JS[compiled_start..]
            .find("function onCompileError(")
            .unwrap_or_else(|| panic!("onCompileError callback missing from reader.js"));
        let on_compiled_body = &READER_JS[compiled_start..compiled_start + compile_err_offset];

        let try_pos = on_compiled_body
            .find("try {")
            .unwrap_or_else(|| panic!("onCompiled must wrap worker.postMessage in try/catch"));
        let post_pos = on_compiled_body
            .find("worker.postMessage(")
            .unwrap_or_else(|| panic!("onCompiled must call worker.postMessage"));
        let catch_pos = on_compiled_body
            .find("} catch (postErr) {")
            .unwrap_or_else(|| panic!("onCompiled must catch synchronous postMessage errors"));
        let unavailable_pos = on_compiled_body[catch_pos..]
            .find("enterUnavailable(")
            .unwrap_or_else(|| {
                panic!("onCompiled catch block must transition immediately via enterUnavailable")
            });

        assert!(
            try_pos < post_pos && post_pos < catch_pos,
            "worker.postMessage must be inside try/catch in onCompiled"
        );
        assert!(
            on_compiled_body[catch_pos + unavailable_pos..]
                .contains("failed to dispatch WASM module to worker: "),
            "onCompiled catch block must report dispatch failure reason"
        );

        assert!(
            READER_JS.contains("Object.prototype.hasOwnProperty.call(fields, cols[c])"),
            "renderRecomputedRows must guard field access with Object.prototype.hasOwnProperty.call"
        );
        assert!(
            !READER_JS.contains("formatExactWireValue(fields[cols[c]])"),
            "unguarded formatExactWireValue(fields[cols[c]]) must not remain in reader.js"
        );
    }

    #[test]
    fn html_f3_on_compiled_catch_guards_stale_run_id_before_enter_unavailable() {
        let compiled_start = READER_JS
            .find("function onCompiled(wasmModule) {")
            .unwrap_or_else(|| panic!("onCompiled callback missing from reader.js"));
        let compile_err_offset = READER_JS[compiled_start..]
            .find("function onCompileError(")
            .unwrap_or_else(|| panic!("onCompileError callback missing from reader.js"));
        let on_compiled_body = &READER_JS[compiled_start..compiled_start + compile_err_offset];

        let catch_pos = on_compiled_body
            .find("} catch (postErr) {")
            .unwrap_or_else(|| panic!("onCompiled must catch synchronous postMessage errors"));
        let catch_body = &on_compiled_body[catch_pos..];

        let stale_guard_pos = catch_body
            .find("if (myRunId !== activeRunId)")
            .unwrap_or_else(|| {
                panic!(
                    "onCompiled catch (postErr) must guard stale runs with myRunId !== activeRunId"
                )
            });
        let unavailable_pos = catch_body
            .find("enterUnavailable(")
            .unwrap_or_else(|| panic!("onCompiled catch (postErr) must call enterUnavailable"));

        assert!(
            stale_guard_pos < unavailable_pos,
            "myRunId !== activeRunId guard must precede enterUnavailable in catch (postErr)"
        );
        let guard_block = &catch_body[stale_guard_pos..unavailable_pos];
        assert!(
            guard_block.contains("staleResponsesDropped += 1;"),
            "stale postErr branch must increment staleResponsesDropped"
        );
        assert!(
            guard_block.contains("terminateWorkerHandle(worker, blobUrl);"),
            "stale postErr branch must terminate the stale worker handle"
        );
        assert!(
            guard_block.contains("return;"),
            "stale postErr branch must return before enterUnavailable"
        );
    }

    #[test]
    fn html_f4_cr1_effective_max_document_bytes_componentwise_min_semantics() {
        let default_limits = OfflineReaderLimits::default();
        assert_eq!(
            default_limits.max_document_bytes,
            128 * 1024 * 1024,
            "default OfflineReaderLimits::max_document_bytes must stay 128 MiB"
        );
        assert_eq!(
            default_limits.html.max_document_bytes,
            128 * 1024 * 1024,
            "default OfflineReaderLimits::html.max_document_bytes must match 128 MiB for self-consistent extraction"
        );
        assert_eq!(
            default_limits.effective_max_document_bytes(),
            128 * 1024 * 1024
        );

        // Raising only html.max_document_bytes does not weaken OfflineReaderLimits::max_document_bytes.
        let mut raised_html = OfflineReaderLimits::default();
        raised_html.html.max_document_bytes = 256 * 1024 * 1024;
        assert_eq!(
            raised_html.effective_max_document_bytes(),
            128 * 1024 * 1024
        );

        // Raising only OfflineReaderLimits::max_document_bytes does not bypass html.max_document_bytes.
        let raised_reader_only = OfflineReaderLimits {
            max_document_bytes: 200 * 1024 * 1024,
            ..OfflineReaderLimits::default()
        };
        assert_eq!(
            raised_reader_only.effective_max_document_bytes(),
            128 * 1024 * 1024
        );

        // Raising both honors the raised cap.
        let mut raised_both = OfflineReaderLimits {
            max_document_bytes: 200 * 1024 * 1024,
            ..OfflineReaderLimits::default()
        };
        raised_both.html.max_document_bytes = 200 * 1024 * 1024;
        assert_eq!(
            raised_both.effective_max_document_bytes(),
            200 * 1024 * 1024
        );

        // Passing standard HtmlCarrierLimits::default() (104 MiB) is honored as the tighter cap.
        let with_t06_default_html = OfflineReaderLimits {
            html: HtmlCarrierLimits::default(),
            ..OfflineReaderLimits::default()
        };
        assert_eq!(
            with_t06_default_html.effective_max_document_bytes(),
            HtmlCarrierLimits::default().max_document_bytes
        );
    }

    #[test]
    fn html_f4_cr1_lowering_html_max_document_bytes_fails_closed_and_roundtrips() {
        let bundle = sample_baseline_bundle();
        let baseline = match render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            OfflineReaderLimits::default(),
        ) {
            Ok(doc) => doc,
            Err(err) => panic!("baseline render failed: {err}"),
        };
        let exact_len = baseline.html_bytes.len();

        let mut tightened_html_exact = OfflineReaderLimits::default();
        tightened_html_exact.html.max_document_bytes = exact_len;
        let doc_exact = match render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            tightened_html_exact,
        ) {
            Ok(doc) => doc,
            Err(err) => {
                panic!("tightened html.max_document_bytes == exact_len must succeed: {err}")
            }
        };
        let extracted = extract_carrier_bytes_from_html(
            &doc_exact.html_bytes,
            HtmlCarrierProfile::V1,
            tightened_html_exact.html,
        );
        assert!(
            extracted.is_ok(),
            "rendered document must extract cleanly under the same limits.html, got {extracted:?}"
        );

        let mut tightened_html_under = OfflineReaderLimits::default();
        tightened_html_under.html.max_document_bytes = exact_len.saturating_sub(1);
        let err_under = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            tightened_html_under,
        );
        assert!(
            matches!(
                err_under,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    limit,
                    actual,
                }) if limit == exact_len - 1 && actual == exact_len
            ),
            "lowering only limits.html.max_document_bytes must fail closed in render_offline_html_reader_v2, got {err_under:?}"
        );

        let mut tightened_html_one = OfflineReaderLimits::default();
        tightened_html_one.html.max_document_bytes = 1;
        let err_one = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec::default(),
            MINIMAL_VALID_WASM,
            tightened_html_one,
        );
        assert!(
            matches!(
                err_one,
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    limit: 1,
                    ..
                })
            ),
            "lowering only limits.html.max_document_bytes to 1 must fail closed, got {err_one:?}"
        );

        let mut both_tightened = OfflineReaderLimits {
            max_document_bytes: exact_len - 1,
            ..OfflineReaderLimits::default()
        };
        both_tightened.html.max_document_bytes = exact_len;
        assert_eq!(both_tightened.effective_max_document_bytes(), exact_len - 1);
    }

    #[test]
    fn html_cr1_update_facts_on_reset_resets_question_coverage_without_clearing_carrier_capabilities()
     {
        let reset_start = READER_JS
            .find("function updateFactsOnReset(matchLabel, operationLabel) {")
            .unwrap_or_else(|| panic!("updateFactsOnReset missing from reader.js"));
        let reset_end_rel = READER_JS[reset_start..]
            .find("\n  }\n")
            .unwrap_or_else(|| panic!("updateFactsOnReset closing brace missing from reader.js"));
        let reset_body = &READER_JS[reset_start..reset_start + reset_end_rel];

        assert!(
            reset_body.contains("covQuestionEl"),
            "updateFactsOnReset must reset request-specific covQuestionEl; body:\n{reset_body}"
        );
        assert!(
            reset_body.contains("data-ken-cov-status") && reset_body.contains("\"pending\""),
            "updateFactsOnReset must invalidate covQuestionEl data-ken-cov-status back to pending; body:\n{reset_body}"
        );
        assert!(
            reset_body
                .to_ascii_lowercase()
                .contains("fresh admission required"),
            "updateFactsOnReset must restore fresh-admission-required text on covQuestionEl; body:\n{reset_body}"
        );
        for carrier_el in ["covBaselineEl", "covFilterEl", "covRetractEl"] {
            assert!(
                !reset_body.contains(carrier_el),
                "updateFactsOnReset must keep carrier-wide capability {carrier_el} separate; body:\n{reset_body}"
            );
        }

        // Verify all three reset lifecycle paths invoke updateFactsOnReset.
        for fn_sig in [
            "function startReaderOperation(actionRequest, options) {",
            "function cancelReplay(reason) {",
            "function enterUnavailable(reason) {",
        ] {
            let fn_start = READER_JS
                .find(fn_sig)
                .unwrap_or_else(|| panic!("{fn_sig} missing from reader.js"));
            let snippet = &READER_JS[fn_start..(fn_start + 1200).min(READER_JS.len())];
            assert!(
                snippet.contains("updateFactsOnReset("),
                "{fn_sig} must call updateFactsOnReset"
            );
        }
    }

    #[test]
    fn html_cr2_worker_creation_tracks_and_revokes_blob_url_before_and_on_constructor_failure() {
        let start_op = READER_JS
            .find("function startReaderOperation(actionRequest, options) {")
            .unwrap_or_else(|| panic!("startReaderOperation missing from reader.js"));
        let start_replay = READER_JS[start_op..]
            .find("function startReplay(options) {")
            .unwrap_or_else(|| panic!("startReplay missing from reader.js"));
        let op_body = &READER_JS[start_op..start_op + start_replay];

        let create_url_pos = op_body
            .find("URL.createObjectURL(blob)")
            .unwrap_or_else(|| panic!("URL.createObjectURL(blob) missing from reader.js"));
        let track_url_pos = op_body
            .find("liveBlobUrls.add(blobUrl)")
            .unwrap_or_else(|| panic!("liveBlobUrls.add(blobUrl) missing from reader.js"));
        let new_worker_pos = op_body
            .find("new Worker(blobUrl)")
            .unwrap_or_else(|| panic!("new Worker(blobUrl) missing from reader.js"));
        assert!(
            create_url_pos < track_url_pos && track_url_pos < new_worker_pos,
            "liveBlobUrls.add(blobUrl) must happen after URL.createObjectURL(blob) and BEFORE new Worker(blobUrl)"
        );

        let catch_pos = op_body
            .find("} catch (spawnErr) {")
            .unwrap_or_else(|| panic!("catch (spawnErr) missing from reader.js"));
        let catch_body = &op_body[catch_pos..];
        let unavailable_pos = catch_body
            .find("enterUnavailable(")
            .unwrap_or_else(|| panic!("enterUnavailable missing from catch (spawnErr)"));
        let before_unavailable = &catch_body[..unavailable_pos];
        assert!(
            before_unavailable.contains("terminateWorkerHandle(null, ")
                || before_unavailable.contains("URL.revokeObjectURL("),
            "catch (spawnErr) must revoke any created blobUrl before calling enterUnavailable; saw:\n{catch_body}"
        );
    }

    #[test]
    fn html_pr149_f3_preview_branch_and_history_require_result_digest() {
        let apply_start = READER_JS
            .find("function applyOperationResult(res, telemetry) {")
            .unwrap_or_else(|| panic!("applyOperationResult missing from reader.js"));
        let apply_body = &READER_JS[apply_start..];
        let preview_guard = "if (res.isPreview && res.evidenceCoverageStatus !== \"rejected\" && Boolean(res.resultDigest)) {";
        let preview_pos = apply_body.find(preview_guard).unwrap_or_else(|| {
            panic!("applyOperationResult must gate preview rendering on `{preview_guard}`")
        });
        assert!(
            !apply_body
                .contains("if (res.isPreview && res.evidenceCoverageStatus !== \"rejected\") {"),
            "unguarded preview branch without Boolean(res.resultDigest) must not remain in reader.js"
        );

        let requires_pos = apply_body
            .find("if (res.evidenceCoverageStatus === \"requiresEvidence\") {")
            .unwrap_or_else(|| panic!("requiresEvidence branch missing from reader.js"));
        let rejected_pos = apply_body
            .find("if (res.evidenceCoverageStatus === \"rejected\") {")
            .unwrap_or_else(|| panic!("rejected branch missing from reader.js"));
        assert!(
            preview_pos < requires_pos && requires_pos < rejected_pos,
            "preview branch must precede requiresEvidence and rejected refusal fallbacks"
        );
        let requires_snippet = &apply_body[requires_pos..rejected_pos];
        assert!(
            requires_snippet.contains("setStatus(\"requires-evidence\", reason, reason, false);"),
            "requiresEvidence fallback must clear results (keepResults = false)"
        );

        let history_start = READER_JS
            .find("function appendQuestionHistory(res) {")
            .unwrap_or_else(|| panic!("appendQuestionHistory missing from reader.js"));
        let history_body = &READER_JS[history_start..apply_start];
        assert!(
            !history_body.contains(
                "const modeTag = entry.isPreview ? \"preview\" : entry.evidenceCoverageStatus;"
            ),
            "appendQuestionHistory must not log refused preview responses without resultDigest as \"preview\""
        );
        assert!(
            history_body.contains("Boolean(entry.resultDigest)")
                && history_body.contains("entry.evidenceCoverageStatus !== \"rejected\""),
            "appendQuestionHistory modeTag must require both non-rejected status and Boolean(entry.resultDigest); saw:\n{history_body}"
        );
    }

    #[test]
    fn html_pr149_cr4_question_params_reject_duplicate_json_keys_before_parse() {
        let ask_start = READER_JS
            .find("function askQuestion(sqlText, options) {")
            .unwrap_or_else(|| panic!("askQuestion missing from reader.js"));
        let apply_theme_start = READER_JS[ask_start..]
            .find("function applyTheme(theme) {")
            .unwrap_or_else(|| panic!("applyTheme missing after askQuestion in reader.js"));
        let ask_body = &READER_JS[ask_start..ask_start + apply_theme_start];

        let validator_pos = ask_body
            .find("assertNoDuplicateJsonKeys(")
            .unwrap_or_else(|| {
                panic!(
                    "askQuestion must validate raw questionParamsInput text with assertNoDuplicateJsonKeys(...) before JSON.parse"
                )
            });
        let parse_pos = ask_body
            .find("JSON.parse(questionParamsInput.value)")
            .unwrap_or_else(|| {
                panic!("JSON.parse(questionParamsInput.value) missing from askQuestion")
            });
        assert!(
            validator_pos < parse_pos,
            "assertNoDuplicateJsonKeys must run BEFORE JSON.parse(questionParamsInput.value)"
        );

        let helper_start = READER_JS
            .find("function assertNoDuplicateJsonKeys(")
            .unwrap_or_else(|| panic!("assertNoDuplicateJsonKeys helper missing from reader.js"));
        let helper_snippet = &READER_JS[helper_start..ask_start];
        assert!(
            helper_snippet.contains("Object.create(null)"),
            "assertNoDuplicateJsonKeys must track seen keys with a prototype-free map (Object.create(null))"
        );
        assert!(
            helper_snippet.contains("duplicate JSON object key"),
            "assertNoDuplicateJsonKeys must throw on duplicate JSON object keys"
        );
    }
}
