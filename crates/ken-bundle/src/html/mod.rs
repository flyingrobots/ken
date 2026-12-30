//! Bounded HTML carrier embedding profile and data-only inert payload extractor
//! (`ken.html-carrier/v1`, `RFC 13` §4, `ADR 0004`, `PR04`, `T06`).
//!
//! This module owns:
//! - Explicit HTML embedding profile [`HtmlCarrierProfile`] (`ken.html-carrier/v1`)
//!   that wraps canonical `.ken` v2 carrier bytes in a single inert base64 data
//!   element (`<script id="ken-investigation-payload" type="application/vnd.ken.carrier+base64" ...>`).
//! - Strict separation between HTML shell/distribution identity (`shell_digest`,
//!   `distribution_digest`) and investigation identity (`artifact_digest`,
//!   `carrier_sha256`).
//! - Bounded, fail-closed data-only extraction that never executes embedded scripts
//!   or WASM and rejects ambiguous, duplicate, smuggled, malformed, or oversized
//!   documents before decoding or allocation.

mod base64;
mod parser;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::carrier::{decode_carrier_v2, encode_carrier_v2};
use crate::v2::{BundleLimitsV2, BundleV2Error, PortableBundleV2, sha256_hex};

use self::base64::{decode_base64_bounded, encode_base64_standard};
use self::parser::locate_single_inert_payload;

/// Wire identifier for the v1 inert HTML carrier embedding profile (`RFC 13` §4, `PR04`).
pub const HTML_CARRIER_PROFILE_V1: &str = "ken.html-carrier/v1";

/// Designated DOM `id` attribute for the single inert carrier element.
pub const HTML_PAYLOAD_ELEMENT_ID: &str = "ken-investigation-payload";

/// Designated inert non-executable MIME type for the carrier `<script>` data block.
pub const HTML_PAYLOAD_MIME_TYPE: &str = "application/vnd.ken.carrier+base64";

/// Designated attribute name binding the HTML embedding profile.
pub const HTML_PAYLOAD_PROFILE_ATTR: &str = "data-ken-profile";

/// Designated attribute name binding the carrier payload text encoding.
pub const HTML_PAYLOAD_ENCODING_ATTR: &str = "data-ken-encoding";

/// Designated value for [`HTML_PAYLOAD_ENCODING_ATTR`].
pub const HTML_PAYLOAD_ENCODING_BASE64: &str = "base64";

/// Domain separator for HTML shell identity independent of carrier payload (`ADR 0004`).
pub const HTML_SHELL_DOMAIN: &str = "ken.html-shell/v1";

/// Domain separator for final rendered HTML distribution identity (`ADR 0004`).
pub const HTML_DISTRIBUTION_DOMAIN: &str = "ken.html-distribution/v1";

/// Explicit HTML carrier embedding profile selector (`RFC 13` §4, `PR04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HtmlCarrierProfile {
    /// Inert `<script id="ken-investigation-payload" type="application/vnd.ken.carrier+base64" data-ken-profile="ken.html-carrier/v1" data-ken-encoding="base64">` carrying canonical `.ken` v2 bytes in strict RFC 4648 base64.
    V1,
}

impl HtmlCarrierProfile {
    /// Returns the canonical wire profile identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => HTML_CARRIER_PROFILE_V1,
        }
    }

    /// Parses a wire profile identifier string into a supported [`HtmlCarrierProfile`].
    ///
    /// # Errors
    ///
    /// Returns [`HtmlCarrierError::UnsupportedProfile`] for unrecognized profile strings.
    pub fn parse(raw: &str) -> Result<Self, HtmlCarrierError> {
        if raw == HTML_CARRIER_PROFILE_V1 {
            Ok(Self::V1)
        } else {
            Err(HtmlCarrierError::UnsupportedProfile {
                found: raw.to_owned(),
                expected: HTML_CARRIER_PROFILE_V1,
            })
        }
    }
}

/// Bounded resource limits enforced before base64 decoding or allocation when
/// rendering or extracting an HTML investigation carrier (`RFC 13` §4, `PR04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtmlCarrierLimits {
    /// Underlying v2 bundle and `.ken` binary carrier limits.
    pub bundle: BundleLimitsV2,
    /// Maximum total byte size of the HTML document.
    pub max_document_bytes: usize,
    /// Maximum raw byte size of the encoded payload text inside the inert element.
    pub max_encoded_payload_bytes: usize,
    /// Maximum decoded carrier byte size accepted by the HTML extractor.
    pub max_decoded_bytes: usize,
    /// Maximum number of attributes permitted on any single HTML start tag.
    pub max_attributes_per_tag: usize,
    /// Maximum byte length of any single HTML start tag (from `<` through `>`).
    pub max_tag_bytes: usize,
}

impl Default for HtmlCarrierLimits {
    fn default() -> Self {
        let bundle = BundleLimitsV2::default();
        Self {
            max_decoded_bytes: bundle.max_carrier_bytes,
            bundle,
            max_document_bytes: 104 * 1024 * 1024,
            max_encoded_payload_bytes: 96 * 1024 * 1024,
            max_attributes_per_tag: 64,
            max_tag_bytes: 16 * 1024,
        }
    }
}

impl HtmlCarrierLimits {
    /// Returns the effective decoded carrier byte limit (`min(max_decoded_bytes, bundle.max_carrier_bytes)`).
    #[must_use]
    pub const fn effective_decoded_limit(&self) -> usize {
        if self.max_decoded_bytes < self.bundle.max_carrier_bytes {
            self.max_decoded_bytes
        } else {
            self.bundle.max_carrier_bytes
        }
    }
}

/// Non-authoritative HTML presentation shell surrounding the inert carrier element.
///
/// Changing shell fields changes `shell_digest` and `distribution_digest` while
/// leaving investigation `artifact_digest` and `.ken` carrier bytes invariant (`ADR 0004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlShellSpec {
    /// Document `<title>` text (HTML-escaped during emission).
    pub title: String,
    /// Declarative shell/renderer version label (HTML-escaped during emission).
    pub shell_version: String,
    /// Static fallback summary shown when scripting is disabled (HTML-escaped during emission).
    pub static_summary: String,
}

impl Default for HtmlShellSpec {
    fn default() -> Self {
        Self {
            title: "KEN Portable Investigation".to_owned(),
            shell_version: "ken.shell-inert/v1".to_owned(),
            static_summary: "Static inert investigation carrier (replay not run).".to_owned(),
        }
    }
}

/// Rendered HTML investigation carrier document with separate shell and artifact identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlCarrierDocument {
    /// HTML embedding profile used to render this document.
    pub profile: HtmlCarrierProfile,
    /// Final rendered UTF-8 HTML document bytes.
    pub html_bytes: Vec<u8>,
    /// Exact canonical `.ken` v2 carrier bytes embedded inside the inert element.
    pub carrier_bytes: Vec<u8>,
    /// Canonical v2 investigation `artifactDigest` (invariant across shell changes).
    pub artifact_digest: String,
    /// SHA-256 hex digest of `carrier_bytes`.
    pub carrier_sha256: String,
    /// Domain-framed SHA-256 hex digest of the surrounding HTML shell (excluding payload text).
    pub shell_digest: String,
    /// Domain-framed SHA-256 hex digest of the full rendered HTML distribution bytes.
    pub distribution_digest: String,
}

/// Checked `.ken` carrier bytes extracted from an HTML document without executing scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedHtmlCarrier {
    /// Verified HTML embedding profile matched on the inert payload element.
    pub profile: HtmlCarrierProfile,
    /// Verified `.ken` v2 carrier bytes recovered from the inert data element.
    pub carrier_bytes: Vec<u8>,
    /// SHA-256 hex digest of `carrier_bytes`.
    pub carrier_sha256: String,
    /// Domain-framed SHA-256 hex digest of the surrounding HTML shell (excluding payload text).
    pub shell_digest: String,
    /// Domain-framed SHA-256 hex digest of the full input HTML distribution bytes.
    pub distribution_digest: String,
}

/// Fully verified v2 investigation bundle decoded from an HTML carrier document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedHtmlBundleV2 {
    /// Verified v2 investigation bundle.
    pub bundle: PortableBundleV2,
    /// Verified extraction metadata and exact recovered carrier bytes.
    pub extracted: ExtractedHtmlCarrier,
}

/// Errors produced by HTML carrier rendering or bounded data-only extraction.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HtmlCarrierError {
    /// Input HTML bytes were not valid UTF-8.
    #[error("html carrier document is not valid utf-8")]
    InvalidUtf8,
    /// A configured byte or count limit was exceeded before allocation or decoding.
    #[error("html carrier limit exceeded for {kind}: limit {limit}, actual {actual}")]
    LimitExceeded {
        /// Limit dimension that was exceeded.
        kind: &'static str,
        /// Configured upper bound.
        limit: usize,
        /// Observed value.
        actual: usize,
    },
    /// No designated inert payload element was found in the HTML document.
    #[error("missing designated inert investigation payload element")]
    MissingPayload,
    /// The designated inert payload element contained no base64 data.
    #[error("inert investigation payload element is empty")]
    EmptyPayload,
    /// More than one inert payload element was present in the HTML document.
    #[error("duplicate inert investigation payload elements found ({count})")]
    DuplicatePayload {
        /// Number of payload elements observed.
        count: usize,
    },
    /// Another element shared the designated payload DOM `id`.
    #[error("duplicate payload element id on <{tag}> element")]
    DuplicatePayloadId {
        /// Lowercased tag name of the conflicting element.
        tag: String,
    },
    /// A start tag repeated an attribute name, risking first-wins vs last-wins parser divergence.
    #[error("duplicate attribute {attribute:?} on <{tag}> start tag")]
    DuplicateAttribute {
        /// Lowercased tag name.
        tag: String,
        /// Lowercased repeated attribute name.
        attribute: String,
    },
    /// The payload element declared an unsupported or mismatched HTML embedding profile.
    #[error("unsupported html carrier profile {found:?}; expected {expected:?}")]
    UnsupportedProfile {
        /// Profile string encountered.
        found: String,
        /// Expected profile string.
        expected: &'static str,
    },
    /// A candidate payload element violated required or forbidden attribute invariants.
    #[error("malformed inert payload element: {detail}")]
    MalformedPayloadElement {
        /// Specific structural violation.
        detail: String,
    },
    /// The HTML document contained an ambiguous construct that risks browser-vs-native divergence.
    #[error("ambiguous html construct rejected: {detail}")]
    AmbiguousHtml {
        /// Specific ambiguity reason.
        detail: String,
    },
    /// The HTML document violated bounded well-formedness rules.
    #[error("malformed html document: {detail}")]
    MalformedHtml {
        /// Specific syntax violation.
        detail: String,
    },
    /// A raw-text, RCDATA, comment, or `<script>` element was not closed before EOF.
    #[error("unclosed <{tag}> element before end of document")]
    UnclosedElement {
        /// Lowercased tag or construct name.
        tag: String,
    },
    /// Base64 payload text ended mid-quartet (truncated encoding).
    #[error("truncated base64 payload encoding ({length} non-whitespace characters)")]
    TruncatedEncoding {
        /// Non-whitespace encoded character count.
        length: usize,
    },
    /// Base64 payload text contained invalid characters, illegal padding, or non-canonical pad bits.
    #[error("invalid base64 payload encoding: {detail}")]
    InvalidEncoding {
        /// Specific encoding violation.
        detail: String,
    },
    /// Underlying `.ken` v2 carrier or bundle verification failed.
    #[error("carrier verification failed: {0}")]
    Carrier(#[from] BundleV2Error),
    /// Filesystem or stream I/O error.
    #[error("html carrier i/o error: {0}")]
    Io(String),
}

/// Computes the domain-framed SHA-256 distribution digest over final HTML document bytes (`ADR 0004`).
#[must_use]
pub fn compute_html_distribution_digest(html_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(HTML_DISTRIBUTION_DOMAIN.as_bytes());
    hasher.update([0u8]);
    let len = u64::try_from(html_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(html_bytes);
    hex::encode(hasher.finalize())
}

/// Computes the domain-framed SHA-256 shell digest over HTML bytes before and after the inert payload (`ADR 0004`).
#[must_use]
pub fn compute_html_shell_digest(prefix_bytes: &[u8], suffix_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(HTML_SHELL_DOMAIN.as_bytes());
    hasher.update([0u8]);
    let prefix_len = u64::try_from(prefix_bytes.len()).unwrap_or(u64::MAX);
    let suffix_len = u64::try_from(suffix_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(prefix_len.to_be_bytes());
    hasher.update(prefix_bytes);
    hasher.update(suffix_len.to_be_bytes());
    hasher.update(suffix_bytes);
    hex::encode(hasher.finalize())
}

/// Renders a verified [`PortableBundleV2`] into an inert HTML carrier document under `profile`.
///
/// The emitted HTML document contains strict offline-inert CSP metadata, HTML-escaped
/// static fallback text, and a single designated inert base64 `<script>` element
/// carrying the exact canonical `.ken` v2 carrier bytes.
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on bundle verification failure, shell NUL bytes,
/// or tag/attribute/encoded/decoded/document limit overrun.
pub fn render_html_carrier_v2(
    bundle: &PortableBundleV2,
    profile: HtmlCarrierProfile,
    shell: &HtmlShellSpec,
    limits: HtmlCarrierLimits,
) -> Result<HtmlCarrierDocument, HtmlCarrierError> {
    const PAYLOAD_SCRIPT_ATTR_COUNT: usize = 4;

    if shell.title.as_bytes().contains(&0)
        || shell.shell_version.as_bytes().contains(&0)
        || shell.static_summary.as_bytes().contains(&0)
    {
        return Err(HtmlCarrierError::MalformedHtml {
            detail: "html shell fields must not contain NUL bytes".to_owned(),
        });
    }
    if limits.max_attributes_per_tag < PAYLOAD_SCRIPT_ATTR_COUNT {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_tag_attributes",
            limit: limits.max_attributes_per_tag,
            actual: PAYLOAD_SCRIPT_ATTR_COUNT,
        });
    }

    let carrier_bytes = encode_carrier_v2(bundle, limits.bundle)?;
    let decoded_limit = limits.effective_decoded_limit();
    if carrier_bytes.len() > decoded_limit {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "decoded_payload_bytes",
            limit: decoded_limit,
            actual: carrier_bytes.len(),
        });
    }

    let encoded_payload = encode_base64_standard(&carrier_bytes, limits.max_encoded_payload_bytes)?;
    let (prefix, suffix) = build_inert_shell_parts(profile, shell, limits.max_tag_bytes)?;

    let total_len = prefix
        .len()
        .checked_add(encoded_payload.len())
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
    html_bytes.extend_from_slice(encoded_payload.as_bytes());
    html_bytes.extend_from_slice(suffix.as_bytes());

    let shell_digest = compute_html_shell_digest(prefix.as_bytes(), suffix.as_bytes());
    let distribution_digest = compute_html_distribution_digest(&html_bytes);
    let carrier_sha256 = sha256_hex(&carrier_bytes);

    Ok(HtmlCarrierDocument {
        profile,
        html_bytes,
        carrier_bytes,
        artifact_digest: bundle.artifact_digest().to_owned(),
        carrier_sha256,
        shell_digest,
        distribution_digest,
    })
}

/// Renders a verified [`PortableBundleV2`] into an inert HTML carrier file at `path`.
///
/// Fails cleanly before creating or writing any bytes if verification or limits fail.
/// Rejects symlinks and non-regular files at `path`, opens with `O_NOFOLLOW` on Unix,
/// and re-validates regular-file status on the opened file descriptor before writing
/// to close TOCTOU races.
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on verification, limit, symlink/non-regular rejection,
/// or filesystem I/O failure.
pub fn write_html_carrier_v2_to_path(
    bundle: &PortableBundleV2,
    profile: HtmlCarrierProfile,
    shell: &HtmlShellSpec,
    path: &Path,
    limits: HtmlCarrierLimits,
) -> Result<HtmlCarrierDocument, HtmlCarrierError> {
    let doc = render_html_carrier_v2(bundle, profile, shell, limits)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: format!("html carrier path {} must not be a symlink", path.display()),
            });
        }
        if !meta.file_type().is_file() {
            return Err(HtmlCarrierError::Io(format!(
                "html carrier path {} must be a regular file",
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
    let opened_meta = file
        .metadata()
        .map_err(|e| HtmlCarrierError::Io(e.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(HtmlCarrierError::Io(format!(
            "html carrier path {} must be a regular file",
            path.display()
        )));
    }
    file.write_all(&doc.html_bytes)
        .map_err(|e| HtmlCarrierError::Io(e.to_string()))?;
    Ok(doc)
}

/// Extracts and verifies the embedded `.ken` v2 carrier bytes from an HTML document
/// strictly as data (never executing scripts or WASM).
///
/// Returns only fully verified `.ken` v2 carrier bytes; ambiguous or malformed
/// documents fail closed without producing any partial artifact.
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on any HTML ambiguity, duplicate/missing payload,
/// encoding error, size limit overrun, or underlying carrier verification failure.
pub fn extract_carrier_bytes_from_html(
    html_bytes: &[u8],
    profile: HtmlCarrierProfile,
    limits: HtmlCarrierLimits,
) -> Result<ExtractedHtmlCarrier, HtmlCarrierError> {
    let decoded = decode_html_carrier_v2(html_bytes, profile, limits)?;
    Ok(decoded.extracted)
}

/// Extracts, decodes, and fully verifies a [`PortableBundleV2`] from an HTML carrier document
/// strictly as data (never executing scripts or WASM).
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on any extraction, encoding, limit, or bundle verification failure.
pub fn decode_html_carrier_v2(
    html_bytes: &[u8],
    profile: HtmlCarrierProfile,
    limits: HtmlCarrierLimits,
) -> Result<DecodedHtmlBundleV2, HtmlCarrierError> {
    let span = locate_single_inert_payload(html_bytes, profile, limits)?;
    let prefix = html_bytes
        .get(..span.body_start)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "invalid payload prefix slice".to_owned(),
        })?;
    let payload_raw =
        html_bytes
            .get(span.body_start..span.body_end)
            .ok_or(HtmlCarrierError::MalformedHtml {
                detail: "invalid payload body slice".to_owned(),
            })?;
    let suffix = html_bytes
        .get(span.body_end..)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "invalid payload suffix slice".to_owned(),
        })?;

    let decoded_limit = limits.effective_decoded_limit();
    let carrier_bytes =
        decode_base64_bounded(payload_raw, limits.max_encoded_payload_bytes, decoded_limit)?;

    let bundle = decode_carrier_v2(&carrier_bytes, limits.bundle)?;
    let carrier_sha256 = sha256_hex(&carrier_bytes);
    let shell_digest = compute_html_shell_digest(prefix, suffix);
    let distribution_digest = compute_html_distribution_digest(html_bytes);

    Ok(DecodedHtmlBundleV2 {
        bundle,
        extracted: ExtractedHtmlCarrier {
            profile,
            carrier_bytes,
            carrier_sha256,
            shell_digest,
            distribution_digest,
        },
    })
}

/// Extracts, decodes, and verifies a [`PortableBundleV2`] from a bounded HTML [`Read`] stream.
///
/// Reads at most `limits.max_document_bytes + 1` bytes before failing closed.
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on I/O failure, size limit overflow, or extraction/verification failure.
pub fn decode_html_carrier_v2_reader<R: Read>(
    reader: R,
    profile: HtmlCarrierProfile,
    limits: HtmlCarrierLimits,
) -> Result<DecodedHtmlBundleV2, HtmlCarrierError> {
    let cap = u64::try_from(limits.max_document_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| HtmlCarrierError::Io(e.to_string()))?;
    if buf.len() > limits.max_document_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: limits.max_document_bytes,
            actual: buf.len(),
        });
    }
    decode_html_carrier_v2(&buf, profile, limits)
}

/// Reads and verifies an HTML investigation carrier from `path` under `limits`.
///
/// Rejects symlinks and non-regular files at `path`, opens with `O_NOFOLLOW` on
/// Unix, re-validates regular-file status and byte length on the opened file
/// descriptor to close TOCTOU races, and bounds reads to `limits.max_document_bytes`.
///
/// # Errors
///
/// Returns [`HtmlCarrierError`] on symlink/non-regular rejection, size overflow,
/// I/O error, or extraction failure.
pub fn read_html_carrier_v2_from_path(
    path: &Path,
    profile: HtmlCarrierProfile,
    limits: HtmlCarrierLimits,
) -> Result<DecodedHtmlBundleV2, HtmlCarrierError> {
    let meta = fs::symlink_metadata(path).map_err(|e| HtmlCarrierError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: format!("html carrier path {} must not be a symlink", path.display()),
        });
    }
    if !meta.file_type().is_file() {
        return Err(HtmlCarrierError::Io(format!(
            "html carrier path {} must be a regular file",
            path.display()
        )));
    }
    check_file_len_within_document_limit(meta.len(), limits.max_document_bytes)?;

    let file = open_regular_file_nofollow(path)?;
    let opened_meta = file
        .metadata()
        .map_err(|e| HtmlCarrierError::Io(e.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(HtmlCarrierError::Io(format!(
            "html carrier path {} must be a regular file",
            path.display()
        )));
    }
    check_file_len_within_document_limit(opened_meta.len(), limits.max_document_bytes)?;
    decode_html_carrier_v2_reader(file, profile, limits)
}

/// Validates that a file's metadata byte length fits within `max_document_bytes`.
fn check_file_len_within_document_limit(
    raw_len: u64,
    max_document_bytes: usize,
) -> Result<(), HtmlCarrierError> {
    let file_len = usize::try_from(raw_len).map_err(|_| HtmlCarrierError::LimitExceeded {
        kind: "html_document_bytes",
        limit: max_document_bytes,
        actual: usize::MAX,
    })?;
    if file_len > max_document_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: max_document_bytes,
            actual: file_len,
        });
    }
    Ok(())
}

/// Platform `O_NOFOLLOW` open flag for symlink-safe file opens on Unix without `libc`.
#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0o400_000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        0x2_0000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos"
    )))]
    {
        0
    }
};

/// Platform `ELOOP` errno returned by `open(2)` when `O_NOFOLLOW` encounters a symlink.
#[cfg(unix)]
const UNIX_ELOOP: Option<i32> = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(62)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        Some(40)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        )
    )))]
    {
        None
    }
};

/// Opens `path` read-only with `O_NOFOLLOW` on Unix to prevent symlink TOCTOU races.
fn open_regular_file_nofollow(path: &Path) -> Result<File, HtmlCarrierError> {
    #[cfg(unix)]
    {
        OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                if UNIX_ELOOP.is_some() && e.raw_os_error() == UNIX_ELOOP {
                    HtmlCarrierError::AmbiguousHtml {
                        detail: format!(
                            "html carrier path {} must not be a symlink",
                            path.display()
                        ),
                    }
                } else {
                    HtmlCarrierError::Io(e.to_string())
                }
            })
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|e| HtmlCarrierError::Io(e.to_string()))
    }
}

/// Opens `path` for writing (create/truncate) with `O_NOFOLLOW` on Unix to prevent symlink TOCTOU races.
fn open_writable_regular_file_nofollow(path: &Path) -> Result<File, HtmlCarrierError> {
    #[cfg(unix)]
    {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(UNIX_O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                if UNIX_ELOOP.is_some() && e.raw_os_error() == UNIX_ELOOP {
                    HtmlCarrierError::AmbiguousHtml {
                        detail: format!(
                            "html carrier path {} must not be a symlink",
                            path.display()
                        ),
                    }
                } else {
                    HtmlCarrierError::Io(e.to_string())
                }
            })
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| HtmlCarrierError::Io(e.to_string()))
    }
}

/// Builds the deterministic HTML prefix and suffix surrounding the inert base64 payload,
/// enforcing `max_tag_bytes` on all emitted start tags.
fn build_inert_shell_parts(
    profile: HtmlCarrierProfile,
    shell: &HtmlShellSpec,
    max_tag_bytes: usize,
) -> Result<(String, String), HtmlCarrierError> {
    let title = escape_html_text(&shell.title);
    let shell_version = escape_html_attr(&shell.shell_version);
    let summary = escape_html_text(&shell.static_summary);
    let profile_str = profile.as_str();

    let csp_meta_tag = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; connect-src 'none'; script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'\">";
    let profile_meta_tag = format!("<meta name=\"ken-html-profile\" content=\"{profile_str}\">");
    let shell_version_meta_tag =
        format!("<meta name=\"ken-shell-version\" content=\"{shell_version}\">");
    let payload_script_tag = format!(
        "<script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{profile_str}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">"
    );

    for tag in [
        shell_version_meta_tag.as_str(),
        csp_meta_tag,
        profile_meta_tag.as_str(),
        payload_script_tag.as_str(),
    ] {
        if tag.len() > max_tag_bytes {
            return Err(HtmlCarrierError::LimitExceeded {
                kind: "html_tag_bytes",
                limit: max_tag_bytes,
                actual: tag.len(),
            });
        }
    }

    let prefix = format!(
        concat!(
            "<!DOCTYPE html>\n",
            "<html lang=\"en\">\n",
            "<head>\n",
            "<meta charset=\"utf-8\">\n",
            "{csp_meta_tag}\n",
            "{profile_meta_tag}\n",
            "{shell_version_meta_tag}\n",
            "<title>{title}</title>\n",
            "</head>\n",
            "<body>\n",
            "<main><p>{summary}</p></main>\n",
            "{payload_script_tag}"
        ),
        csp_meta_tag = csp_meta_tag,
        profile_meta_tag = profile_meta_tag,
        shell_version_meta_tag = shell_version_meta_tag,
        title = title,
        summary = summary,
        payload_script_tag = payload_script_tag,
    );

    let suffix = "</script>\n</body>\n</html>\n".to_owned();
    Ok((prefix, suffix))
}

/// Escapes `&`, `<`, and `>` for safe insertion into HTML text nodes.
fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes `&`, `<`, `>`, `"`, and `'` for safe insertion into quoted HTML attribute values.
fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(all(test, unix))]
mod unix_nofollow_tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::{
        HtmlCarrierError, open_regular_file_nofollow, open_writable_regular_file_nofollow,
    };

    #[test]
    fn open_regular_file_nofollow_rejects_symlink_at_open_boundary() {
        let dir =
            std::env::temp_dir().join(format!("ken-html-nofollow-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let create_res = fs::create_dir_all(&dir);
        assert!(create_res.is_ok());

        let target = dir.join("target.html");
        let link = dir.join("link.html");
        assert!(fs::write(&target, b"<!DOCTYPE html>").is_ok());
        assert!(symlink(&target, &link).is_ok());

        let err = open_regular_file_nofollow(&link);
        assert!(
            matches!(err, Err(HtmlCarrierError::AmbiguousHtml { .. })),
            "O_NOFOLLOW must reject symlink with AmbiguousHtml, got {err:?}"
        );

        let ok = open_regular_file_nofollow(&target);
        assert!(ok.is_ok(), "O_NOFOLLOW must open regular file, got {ok:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_writable_regular_file_nofollow_rejects_symlink_at_open_boundary() {
        let dir = std::env::temp_dir().join(format!(
            "ken-html-write-nofollow-unit-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let create_res = fs::create_dir_all(&dir);
        assert!(create_res.is_ok());

        let target = dir.join("target.html");
        let link = dir.join("link.html");
        let fresh = dir.join("fresh.html");
        assert!(fs::write(&target, b"sentinel").is_ok());
        assert!(symlink(&target, &link).is_ok());

        let err = open_writable_regular_file_nofollow(&link);
        assert!(
            matches!(err, Err(HtmlCarrierError::AmbiguousHtml { .. })),
            "write O_NOFOLLOW must reject symlink with AmbiguousHtml, got {err:?}"
        );
        assert_eq!(
            fs::read(&target).ok().as_deref(),
            Some(b"sentinel".as_slice())
        );

        let ok_existing = open_writable_regular_file_nofollow(&target);
        assert!(
            ok_existing.is_ok(),
            "write O_NOFOLLOW must open existing regular file, got {ok_existing:?}"
        );

        let ok_fresh = open_writable_regular_file_nofollow(&fresh);
        assert!(
            ok_fresh.is_ok(),
            "write O_NOFOLLOW must create new regular file, got {ok_fresh:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
