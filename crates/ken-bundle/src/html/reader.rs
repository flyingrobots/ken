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
    HtmlCarrierProfile, compute_html_distribution_digest, compute_html_shell_digest,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineReaderLimits {
    /// Underlying `T06` HTML carrier and v2 bundle limits.
    pub html: HtmlCarrierLimits,
    /// Maximum raw byte size of the embedded compiled `.wasm` binary (default 16 MiB).
    pub max_wasm_bytes: usize,
    /// Maximum base64-encoded byte size of the embedded `.wasm` binary (default 24 MiB).
    pub max_encoded_wasm_bytes: usize,
    /// Maximum total rendered HTML document byte size (default 128 MiB).
    pub max_document_bytes: usize,
}

impl Default for OfflineReaderLimits {
    fn default() -> Self {
        Self {
            html: HtmlCarrierLimits::default(),
            max_wasm_bytes: 16 * 1024 * 1024,
            max_encoded_wasm_bytes: 24 * 1024 * 1024,
            max_document_bytes: 128 * 1024 * 1024,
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
    validate_wasm_bytes(wasm_bytes, limits.max_wasm_bytes)?;

    let carrier_bytes = encode_carrier_v2(bundle, limits.html.bundle)?;
    let decoded_limit = limits.html.effective_decoded_limit();
    if carrier_bytes.len() > decoded_limit {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "decoded_payload_bytes",
            limit: decoded_limit,
            actual: carrier_bytes.len(),
        });
    }
    let encoded_carrier =
        encode_base64_standard(&carrier_bytes, limits.html.max_encoded_payload_bytes)?;
    let encoded_wasm = encode_base64_standard(wasm_bytes, limits.max_encoded_wasm_bytes)?;

    let wasm_build_sha256 = sha256_hex(wasm_bytes);
    let style_sha256_integrity = format!("sha256-{}", sha256_base64(READER_CSS.as_bytes()));
    let script_sha256_integrity = format!("sha256-{}", sha256_base64(READER_JS.as_bytes()));
    let csp_policy = format!(
        "default-src 'none'; connect-src 'none'; img-src 'none'; font-src 'none'; media-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; style-src '{style_sha256_integrity}'; script-src '{script_sha256_integrity}' 'wasm-unsafe-eval'; worker-src blob:"
    );

    let (prefix, suffix) = build_reader_shell_parts(
        profile,
        shell,
        bundle.artifact_digest(),
        &wasm_build_sha256,
        &csp_policy,
        &encoded_wasm,
    );

    let total_len = prefix
        .len()
        .checked_add(encoded_carrier.len())
        .and_then(|n| n.checked_add(suffix.len()))
        .ok_or(HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: limits.max_document_bytes,
            actual: usize::MAX,
        })?;
    if total_len > limits.max_document_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: limits.max_document_bytes,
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

fn sha256_base64(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_base64_standard(&digest, 64).unwrap_or_default()
}

fn build_reader_shell_parts(
    profile: HtmlCarrierProfile,
    shell: &OfflineReaderShellSpec,
    artifact_digest: &str,
    wasm_build_sha256: &str,
    csp_policy: &str,
    encoded_wasm: &str,
) -> (String, String) {
    let profile_str = profile.as_str();
    let auto_replay_str = if shell.auto_replay { "true" } else { "false" };

    let mut prefix = String::with_capacity(READER_CSS.len().saturating_add(4096));
    prefix.push_str("<!DOCTYPE html>\n<html lang=\"en\" data-theme=\"system\" data-ken-status=\"unverified\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"");
    prefix.push_str(csp_policy);
    prefix.push_str("\">\n<meta name=\"ken-html-profile\" content=\"");
    prefix.push_str(profile_str);
    prefix.push_str("\">\n<meta name=\"ken-shell-version\" content=\"");
    push_escaped_html_attr(&mut prefix, &shell.shell_version);
    prefix.push_str("\">\n<meta name=\"ken-wasm-sha256\" content=\"");
    prefix.push_str(wasm_build_sha256);
    prefix.push_str("\">\n<meta name=\"ken-auto-replay\" content=\"");
    prefix.push_str(auto_replay_str);
    prefix.push_str("\">\n<title>");
    push_escaped_html_text(&mut prefix, &shell.title);
    prefix.push_str("</title>\n<style>");
    prefix.push_str(READER_CSS);
    prefix.push_str("</style>\n</head>\n<body>\n<div class=\"ken-page\">\n<header class=\"ken-header\">\n<div>\n<h1 class=\"ken-title\">");
    push_escaped_html_text(&mut prefix, &shell.title);
    prefix.push_str("</h1>\n<div class=\"ken-badge-row\">\n<span id=\"ken-replay-badge\" class=\"ken-badge\" data-ken-status=\"unverified\">Static summary · replay not run</span>\n</div>\n<div id=\"ken-live-announcer\" class=\"ken-sr-only\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\">Static summary · replay not run</div>\n<p id=\"ken-status-detail\" class=\"ken-status-detail\">Offline WASM worker has not executed yet. The static summary below is unverified.</p>\n<div id=\"ken-hypothetical-banner\" class=\"ken-hypothetical\" role=\"note\" hidden></div>\n</div>\n<div class=\"ken-controls\" role=\"toolbar\" aria-label=\"Replay and theme controls\">\n<button id=\"ken-btn-replay\" class=\"ken-btn ken-btn-primary\" type=\"button\">Replay</button>\n<button id=\"ken-btn-cancel\" class=\"ken-btn ken-btn-danger\" type=\"button\">Cancel</button>\n<button id=\"ken-theme-light\" class=\"ken-btn\" type=\"button\" data-ken-theme-btn=\"light\" aria-pressed=\"false\">Light</button>\n<button id=\"ken-theme-dark\" class=\"ken-btn\" type=\"button\" data-ken-theme-btn=\"dark\" aria-pressed=\"false\">Dark</button>\n<button id=\"ken-theme-system\" class=\"ken-btn\" type=\"button\" data-ken-theme-btn=\"system\" aria-pressed=\"true\">System</button>\n</div>\n</header>\n<noscript><div id=\"ken-noscript-notice\" class=\"ken-noscript\">Scripting is disabled. Offline WASM replay has not run; only the unverified static summary below is shown.</div></noscript>\n<main class=\"ken-grid\">\n<section id=\"ken-static-summary\" class=\"ken-card\" aria-labelledby=\"ken-static-heading\">\n<h2 id=\"ken-static-heading\">Unverified static summary</h2>\n<p id=\"ken-static-summary-text\">");
    push_escaped_html_text(&mut prefix, &shell.static_summary);
    prefix.push_str("</p>\n<p class=\"ken-muted\">This static text is bundled for offline readability when scripting or WebAssembly is unavailable and is not a verified computation.</p>\n</section>\n<section id=\"ken-operations-section\" class=\"ken-card\" aria-labelledby=\"ken-operations-heading\">\n<h2 id=\"ken-operations-heading\">Offline reader actions</h2>\n<div class=\"ken-op-actions\" role=\"group\" aria-label=\"Counterfactual and baseline actions\">\n<button id=\"ken-btn-filter-g1\" class=\"ken-btn\" type=\"button\" data-ken-op=\"filterResultRows\" aria-describedby=\"ken-op-desc-filter\">Filter result rows: Hide g1</button>\n<button id=\"ken-btn-retract-source\" class=\"ken-btn\" type=\"button\" data-ken-op=\"retractSourceAssertion\" aria-describedby=\"ken-op-desc-retract\">Retract source assertion</button>\n<button id=\"ken-btn-reset\" class=\"ken-btn\" type=\"button\" data-ken-op=\"baseline\" aria-describedby=\"ken-op-desc-reset\">Reset</button>\n</div>\n<p id=\"ken-op-desc-filter\" class=\"ken-muted\">Filter result rows hides matching baseline rows without re-running history resolution.</p>\n<p id=\"ken-op-desc-retract\" class=\"ken-muted\">Retract source assertion re-resolves source history in a hypothetical branch and requires complete history.</p>\n<p id=\"ken-op-desc-reset\" class=\"ken-muted\">Reset restores the observed baseline query and clears hypothetical state.</p>\n<form id=\"ken-question-form\" class=\"ken-question-form\">\n<label for=\"ken-question-input\" class=\"ken-label\">New SQL question</label>\n<div class=\"ken-question-row\">\n<input id=\"ken-question-input\" class=\"ken-input\" type=\"text\" autocomplete=\"off\" spellcheck=\"false\" placeholder=\"SELECT group, SUM(value) AS total FROM items WHERE group = 'g1' GROUP BY group\">\n<button id=\"ken-btn-ask\" class=\"ken-btn\" type=\"submit\">Run question</button>\n</div>\n</form>\n</section>\n<section id=\"ken-coverage-section\" class=\"ken-card\" aria-labelledby=\"ken-coverage-heading\">\n<h2 id=\"ken-coverage-heading\">Operation-specific coverage</h2>\n<ul id=\"ken-coverage-list\" class=\"ken-cov-list\">\n<li id=\"ken-cov-baseline\" data-ken-cov-status=\"pending\">Published baseline query · Pending</li>\n<li id=\"ken-cov-filter\" data-ken-cov-status=\"pending\">Filter result rows · Pending</li>\n<li id=\"ken-cov-retract\" data-ken-cov-status=\"pending\">Retract source assertion · Pending</li>\n<li id=\"ken-cov-question\" data-ken-cov-status=\"pending\">New SQL question · Fresh admission required per question</li>\n</ul>\n</section>\n<section id=\"ken-recomputed-section\" class=\"ken-card\" aria-labelledby=\"ken-results-heading\">\n<h2 id=\"ken-results-heading\">Recomputed offline results</h2>\n<ul id=\"ken-delta-list\" class=\"ken-delta-list\" aria-label=\"Counterfactual group deltas\" hidden></ul>\n<p id=\"ken-results-empty\" class=\"ken-muted\">Waiting for bounded WASM worker execution.</p>\n<table id=\"ken-results-table\" class=\"ken-table\">\n<thead id=\"ken-results-thead\"></thead>\n<tbody id=\"ken-results-tbody\"></tbody>\n</table>\n</section>\n<section id=\"ken-trust-section\" class=\"ken-card\" aria-labelledby=\"ken-trust-heading\">\n<h2 id=\"ken-trust-heading\">Verification &amp; identity facts</h2>\n<dl class=\"ken-facts\">\n<dt>Active operation</dt><dd id=\"ken-fact-operation\">Pending</dd>\n<dt>Transport integrity</dt><dd id=\"ken-fact-transport\">Not yet verified</dd>\n<dt>Evidence coverage</dt><dd id=\"ken-fact-coverage\">Pending</dd>\n<dt>Request footprint</dt><dd id=\"ken-fact-footprint\">Pending</dd>\n<dt>Replay match</dt><dd id=\"ken-fact-match\">Not run</dd>\n<dt>Source authentication</dt><dd id=\"ken-fact-auth\">Offline local carrier only · zero source credentials</dd>\n<dt>Scenario status</dt><dd id=\"ken-fact-scenario\">Not run</dd>\n<dt>Numeric profile</dt><dd id=\"ken-fact-profile\">Pending</dd>\n<dt>Result digest</dt><dd id=\"ken-fact-result-digest\">Pending</dd>\n<dt>Lineage refs</dt><dd id=\"ken-fact-lineage\">Pending</dd>\n<dt>Artifact digest</dt><dd id=\"ken-fact-artifact-digest\">");
    prefix.push_str(artifact_digest);
    prefix.push_str("</dd>\n<dt>Shell version</dt><dd id=\"ken-fact-shell-version\">");
    push_escaped_html_text(&mut prefix, &shell.shell_version);
    prefix.push_str("</dd>\n<dt>WASM build SHA-256</dt><dd id=\"ken-fact-wasm-sha256\">");
    prefix.push_str(wasm_build_sha256);
    prefix.push_str("</dd>\n</dl>\n</section>\n</main>\n</div>\n<script id=\"");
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

    let mut suffix = String::with_capacity(
        encoded_wasm
            .len()
            .saturating_add(WORKER_JS.len())
            .saturating_add(READER_JS.len())
            .saturating_add(256),
    );
    suffix.push_str("</script>\n<script id=\"");
    suffix.push_str(HTML_WASM_ELEMENT_ID);
    suffix.push_str("\" type=\"");
    suffix.push_str(HTML_WASM_MIME_TYPE);
    suffix.push_str("\" ");
    suffix.push_str(HTML_WASM_SHA256_ATTR);
    suffix.push_str("=\"");
    suffix.push_str(wasm_build_sha256);
    suffix.push_str("\">");
    suffix.push_str(encoded_wasm);
    suffix.push_str("</script>\n<script id=\"");
    suffix.push_str(HTML_WORKER_SOURCE_ELEMENT_ID);
    suffix.push_str("\" type=\"");
    suffix.push_str(HTML_WORKER_SOURCE_MIME_TYPE);
    suffix.push_str("\">");
    suffix.push_str(WORKER_JS);
    suffix.push_str("</script>\n<script>");
    suffix.push_str(READER_JS);
    suffix.push_str("</script>\n</body>\n</html>\n");

    (prefix, suffix)
}
