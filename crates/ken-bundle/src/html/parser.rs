//! Bounded WHATWG HTML5-aligned tokenizer and single-payload extractor (`RFC 13` §4, `T06`).
//!
//! Scans the entire UTF-8 HTML document as inert bytes (never executing scripts)
//! and eliminates browser-vs-native parser differentials by:
//! - Tracking HTML comments, raw-text/RCDATA elements, `<script>` data state
//!   (rejecting HTML5 double-escaped `<!-- <script>` script comments), `<template>`,
//!   `<noscript>`, and foreign `<svg>`/`<math>` contexts.
//! - Rejecting `<plaintext>`, `<frameset>`, `<select>`, `<![CDATA[`, NUL bytes,
//!   `0x1B` escape bytes, non-UTF-8 `<meta>` charset declarations, non-UTF-8, unclosed
//!   elements, duplicate attributes on `<script>`, charset-bearing `<meta>`, or
//!   marker-bearing elements, entity-obfuscated payload markers, duplicate payload
//!   elements, and duplicate `id` attributes across the entire document.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use super::base64::is_whatwg_ascii_whitespace;
use super::{
    HTML_PAYLOAD_ELEMENT_ID, HTML_PAYLOAD_ENCODING_ATTR, HTML_PAYLOAD_ENCODING_BASE64,
    HTML_PAYLOAD_MIME_TYPE, HTML_PAYLOAD_PROFILE_ATTR, HtmlCarrierError, HtmlCarrierLimits,
    HtmlCarrierProfile,
};

/// Exact byte offsets of the single verified inert payload text inside an HTML document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PayloadSpan {
    /// Inclusive start byte offset of the raw base64 text inside `<script ...>`.
    pub body_start: usize,
    /// Exclusive end byte offset of the raw base64 text before `</script>`.
    pub body_end: usize,
}

/// Parsed representation of one HTML start tag.
struct ParsedStartTag {
    /// ASCII-lowercased element tag name.
    tag: String,
    /// Attribute map (first-wins stored, duplicates flagged in `first_duplicate`).
    attrs: BTreeMap<String, String>,
    /// First repeated lowercased attribute name on this start tag, if any.
    first_duplicate: Option<String>,
    /// True iff the start tag closed with a trailing `/` before `>`.
    self_closing: bool,
    /// Byte offset immediately following the closing `>`.
    next_pos: usize,
}

/// Nesting depths for contexts that alter browser DOM visibility or parsing rules.
#[derive(Default)]
struct ContextDepths {
    /// Active `<template>` nesting depth (separate `DocumentFragment` in browsers).
    template: usize,
    /// Active `<noscript>` nesting depth (RAWTEXT vs HTML depending on JS toggle).
    noscript: usize,
    /// Active `<svg>` foreign namespace nesting depth.
    svg: usize,
    /// Active `<math>` foreign namespace nesting depth.
    math: usize,
}

impl ContextDepths {
    /// Returns `true` iff currently inside a foreign `<svg>` or `<math>` namespace.
    const fn in_foreign(&self) -> bool {
        self.svg > 0 || self.math > 0
    }

    /// Returns the name of the innermost ambiguous container if currently inside one.
    const fn active_ambiguous_container(&self) -> Option<&'static str> {
        if self.template > 0 {
            Some("template")
        } else if self.noscript > 0 {
            Some("noscript")
        } else if self.in_foreign() {
            Some("foreign svg/math")
        } else {
            None
        }
    }
}

/// Scans an entire HTML document under `limits` and returns the byte span of the
/// single unambiguous inert payload matching `expected_profile`.
pub(crate) fn locate_single_inert_payload(
    html_bytes: &[u8],
    expected_profile: HtmlCarrierProfile,
    limits: HtmlCarrierLimits,
) -> Result<PayloadSpan, HtmlCarrierError> {
    if html_bytes.len() > limits.max_document_bytes {
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_document_bytes",
            limit: limits.max_document_bytes,
            actual: html_bytes.len(),
        });
    }
    let _ = std::str::from_utf8(html_bytes).map_err(|_| HtmlCarrierError::InvalidUtf8)?;
    if html_bytes.contains(&0) {
        return Err(HtmlCarrierError::MalformedHtml {
            detail: "document must not contain NUL bytes".to_owned(),
        });
    }
    if html_bytes.contains(&0x1B) {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail:
                "escape byte (0x1B) is forbidden to prevent ISO-2022 encoding-switch divergence"
                    .to_owned(),
        });
    }

    let mut pos: usize = if html_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    prescan_meta_charset_declarations(html_bytes, pos, limits)?;
    let mut depths = ContextDepths::default();
    let mut found_payload: Option<PayloadSpan> = None;

    while pos < html_bytes.len() {
        let Some(lt_rel) = find_byte(html_bytes, pos, b'<') else {
            break;
        };
        pos = lt_rel;
        pos = dispatch_markup(
            html_bytes,
            pos,
            expected_profile,
            limits,
            &mut depths,
            &mut found_payload,
        )?;
    }

    found_payload.ok_or(HtmlCarrierError::MissingPayload)
}

/// Dispatches one `<`-prefixed markup construct starting at `pos` and returns the next byte offset.
fn dispatch_markup(
    bytes: &[u8],
    pos: usize,
    expected_profile: HtmlCarrierProfile,
    limits: HtmlCarrierLimits,
    depths: &mut ContextDepths,
    found_payload: &mut Option<PayloadSpan>,
) -> Result<usize, HtmlCarrierError> {
    let tail = bytes.get(pos..).unwrap_or(&[]);
    if tail.starts_with(b"<!--") {
        if depths.noscript > 0 {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: "html comment inside <noscript> diverges between scripting-enabled and scripting-disabled parsers".to_owned(),
            });
        }
        return scan_html_comment(bytes, pos);
    }
    if starts_with_ignore_ascii_case(tail, b"<![CDATA[") {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: "cdata section is forbidden".to_owned(),
        });
    }
    if tail.starts_with(b"<!") || tail.starts_with(b"<?") {
        return scan_declaration_or_pi(bytes, pos, limits.max_tag_bytes, depths.noscript > 0);
    }
    if tail.starts_with(b"</") {
        return scan_end_tag(bytes, pos, limits.max_tag_bytes, depths);
    }
    if let Some(&next_byte) = tail.get(1)
        && next_byte.is_ascii_alphabetic()
    {
        return handle_start_tag(bytes, pos, expected_profile, limits, depths, found_payload);
    }
    pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
        detail: "offset overflow scanning markup".to_owned(),
    })
}

/// Handles one parsed start tag, validating markers, contexts, and raw-text/script bodies.
fn handle_start_tag(
    bytes: &[u8],
    pos: usize,
    expected_profile: HtmlCarrierProfile,
    limits: HtmlCarrierLimits,
    depths: &mut ContextDepths,
    found_payload: &mut Option<PayloadSpan>,
) -> Result<usize, HtmlCarrierError> {
    let parsed = parse_start_tag(bytes, pos, limits)?;
    if matches!(parsed.tag.as_str(), "plaintext" | "frameset" | "select") {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: format!("<{}> element is forbidden", parsed.tag),
        });
    }

    if parsed.tag == "meta" {
        validate_meta_charset_attrs(&parsed.attrs, parsed.first_duplicate.as_deref())?;
    }

    let marker_check = inspect_payload_markers(&parsed.attrs)?;
    if (parsed.tag == "script" || marker_check.touches_any_marker)
        && let Some(dup_attr) = parsed.first_duplicate
    {
        return Err(HtmlCarrierError::DuplicateAttribute {
            tag: parsed.tag,
            attribute: dup_attr,
        });
    }

    validate_container_start_tag(bytes, pos, &parsed, marker_check, depths)?;

    if parsed.tag == "script" {
        return handle_script_element(
            bytes,
            &parsed,
            marker_check,
            expected_profile,
            found_payload,
        );
    }

    if marker_check.has_payload_id {
        return Err(HtmlCarrierError::DuplicatePayloadId { tag: parsed.tag });
    }
    if marker_check.touches_any_marker {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: format!("payload marker attribute on non-script <{}>", parsed.tag),
        });
    }

    update_open_container_depth(&parsed.tag, parsed.self_closing, depths)?;

    if !depths.in_foreign() && is_raw_or_rcdata_tag(&parsed.tag) {
        return scan_raw_text_element(bytes, parsed.next_pos, &parsed.tag);
    }
    Ok(parsed.next_pos)
}

/// Enforces container-specific ambiguity rules inside `<noscript>`, `<svg>`/`<math>`, and `<template>`.
fn validate_container_start_tag(
    bytes: &[u8],
    tag_start: usize,
    parsed: &ParsedStartTag,
    marker_check: MarkerInspection,
    depths: &ContextDepths,
) -> Result<(), HtmlCarrierError> {
    if depths.noscript > 0 {
        if is_forbidden_in_noscript(&parsed.tag) {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: format!(
                    "<{}> inside <noscript> diverges between scripting-enabled and scripting-disabled parsers",
                    parsed.tag
                ),
            });
        }
        if bytes
            .get(tag_start..parsed.next_pos)
            .is_some_and(|raw| contains_ignore_ascii_case(raw, b"</noscript"))
        {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: "start tag containing </noscript inside <noscript> diverges between scripting-enabled and scripting-disabled parsers".to_owned(),
            });
        }
    }

    if depths.in_foreign() {
        if is_forbidden_in_foreign_content(&parsed.tag) {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: format!(
                    "<{}> inside foreign <svg>/<math> context creates browser-vs-native parsing ambiguity",
                    parsed.tag
                ),
            });
        }
        if (depths.svg > 0 && parsed.tag == "math") || (depths.math > 0 && parsed.tag == "svg") {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: format!(
                    "nested <{}> inside opposite foreign namespace is forbidden",
                    parsed.tag
                ),
            });
        }
    }

    if let Some(container) = depths.active_ambiguous_container()
        && marker_check.touches_any_marker
    {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: format!(
                "payload marker or script inside <{container}> creates browser-vs-native ambiguity"
            ),
        });
    }

    Ok(())
}

/// Returns `true` for tags whose parsing diverges inside `<noscript>` under scripting toggles.
fn is_forbidden_in_noscript(tag: &str) -> bool {
    tag == "script"
        || is_raw_or_rcdata_tag(tag)
        || matches!(tag, "noscript" | "template" | "svg" | "math")
}

/// Returns `true` for WHATWG foreign-content breakout tags, HTML/MathML integration
/// points, and rawtext/RCDATA/container tags forbidden inside `<svg>` or `<math>`.
fn is_forbidden_in_foreign_content(tag: &str) -> bool {
    is_raw_or_rcdata_tag(tag)
        || matches!(
            tag,
            // Script and ambiguous container elements
            "script"
                | "noscript"
                | "template"
                // WHATWG HTML5 §13.2.6.5 foreign-content breakout tags
                | "b"
                | "big"
                | "blockquote"
                | "body"
                | "br"
                | "center"
                | "code"
                | "dd"
                | "div"
                | "dl"
                | "dt"
                | "em"
                | "embed"
                | "font"
                | "h1"
                | "h2"
                | "h3"
                | "h4"
                | "h5"
                | "h6"
                | "head"
                | "hr"
                | "i"
                | "img"
                | "li"
                | "listing"
                | "menu"
                | "meta"
                | "nobr"
                | "ol"
                | "p"
                | "pre"
                | "ruby"
                | "s"
                | "small"
                | "span"
                | "strong"
                | "strike"
                | "sub"
                | "sup"
                | "table"
                | "tt"
                | "u"
                | "ul"
                | "var"
                // HTML / MathML integration points
                | "foreignobject"
                | "desc"
                | "annotation-xml"
                | "mi"
                | "mo"
                | "mn"
                | "ms"
                | "mtext"
        )
}

/// Summary of payload marker attributes detected on a start tag.
#[derive(Debug, Clone, Copy)]
struct MarkerInspection {
    /// True iff `id == HTML_PAYLOAD_ELEMENT_ID`.
    has_payload_id: bool,
    /// True iff the element carries any payload identity, MIME, or profile marker.
    touches_any_marker: bool,
    /// True iff the element carries `data-ken-encoding`.
    has_encoding_attr: bool,
}

/// Inspects payload-relevant attributes, rejecting HTML character-reference obfuscation.
fn inspect_payload_markers(
    attrs: &BTreeMap<String, String>,
) -> Result<MarkerInspection, HtmlCarrierError> {
    let id_raw = attrs.get("id").map(String::as_str);
    let type_raw = attrs.get("type").map(String::as_str);
    let profile_raw = attrs.get(HTML_PAYLOAD_PROFILE_ATTR).map(String::as_str);
    let encoding_raw = attrs.get(HTML_PAYLOAD_ENCODING_ATTR).map(String::as_str);

    let id_decoded = id_raw.map(decode_html_entities);
    let type_decoded = type_raw.map(decode_html_entities);
    let profile_decoded = profile_raw.map(decode_html_entities);
    let encoding_decoded = encoding_raw.map(decode_html_entities);

    let id_is_payload = id_raw == Some(HTML_PAYLOAD_ELEMENT_ID)
        || id_decoded.as_deref() == Some(HTML_PAYLOAD_ELEMENT_ID);
    let type_is_carrier = type_raw.is_some_and(is_carrier_mime_prefix)
        || type_decoded.as_deref().is_some_and(is_carrier_mime_prefix);
    let has_profile = profile_raw.is_some();
    let has_encoding = encoding_raw.is_some();

    let touches_any_marker = id_is_payload || type_is_carrier || has_profile;

    if touches_any_marker || has_encoding {
        reject_if_entity_obfuscated("id", id_raw, id_decoded.as_deref())?;
        reject_if_entity_obfuscated("type", type_raw, type_decoded.as_deref())?;
        reject_if_entity_obfuscated(
            HTML_PAYLOAD_PROFILE_ATTR,
            profile_raw,
            profile_decoded.as_deref(),
        )?;
        reject_if_entity_obfuscated(
            HTML_PAYLOAD_ENCODING_ATTR,
            encoding_raw,
            encoding_decoded.as_deref(),
        )?;
    }

    Ok(MarkerInspection {
        has_payload_id: id_is_payload,
        touches_any_marker,
        has_encoding_attr: has_encoding,
    })
}

/// Rejects an attribute whose decoded HTML entities differ from its literal text.
fn reject_if_entity_obfuscated(
    attr_name: &str,
    raw: Option<&str>,
    decoded: Option<&str>,
) -> Result<(), HtmlCarrierError> {
    if let (Some(r), Some(d)) = (raw, decoded)
        && r != d
    {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: format!("character-reference obfuscation in {attr_name:?} attribute"),
        });
    }
    Ok(())
}

/// Validates and scans a `<script>` element (either the inert carrier or an ignored executable script).
fn handle_script_element(
    bytes: &[u8],
    parsed: &ParsedStartTag,
    markers: MarkerInspection,
    expected_profile: HtmlCarrierProfile,
    found_payload: &mut Option<PayloadSpan>,
) -> Result<usize, HtmlCarrierError> {
    let is_candidate = markers.touches_any_marker || markers.has_encoding_attr;
    if !is_candidate {
        let (_body_end, after_close) = scan_script_body(bytes, parsed.next_pos, false)?;
        return Ok(after_close);
    }

    validate_payload_script_attrs(parsed, expected_profile)?;
    let (body_end, after_close) = scan_script_body(bytes, parsed.next_pos, true)?;
    if found_payload.is_some() {
        return Err(HtmlCarrierError::DuplicatePayload { count: 2 });
    }
    *found_payload = Some(PayloadSpan {
        body_start: parsed.next_pos,
        body_end,
    });
    Ok(after_close)
}

/// Validates all required and forbidden attributes on the designated inert payload `<script>`.
fn validate_payload_script_attrs(
    parsed: &ParsedStartTag,
    expected_profile: HtmlCarrierProfile,
) -> Result<(), HtmlCarrierError> {
    if parsed.self_closing {
        return Err(HtmlCarrierError::MalformedPayloadElement {
            detail: "self-closing <script .../> is forbidden on payload element".to_owned(),
        });
    }

    for attr_name in parsed.attrs.keys() {
        if is_forbidden_payload_attr(attr_name) {
            return Err(HtmlCarrierError::MalformedPayloadElement {
                detail: format!("forbidden attribute {attr_name:?} on inert payload element"),
            });
        }
    }

    if parsed.attrs.get("id").map(String::as_str) != Some(HTML_PAYLOAD_ELEMENT_ID) {
        return Err(HtmlCarrierError::MalformedPayloadElement {
            detail: format!("payload element must have id={HTML_PAYLOAD_ELEMENT_ID:?}"),
        });
    }

    let Some(mime) = parsed.attrs.get("type").map(String::as_str) else {
        return Err(HtmlCarrierError::MalformedPayloadElement {
            detail: "inert payload <script> must declare explicit inert type attribute".to_owned(),
        });
    };
    if !mime.eq_ignore_ascii_case(HTML_PAYLOAD_MIME_TYPE) {
        return Err(HtmlCarrierError::MalformedPayloadElement {
            detail: format!("payload element type {mime:?} must be {HTML_PAYLOAD_MIME_TYPE:?}"),
        });
    }

    let Some(profile_raw) = parsed
        .attrs
        .get(HTML_PAYLOAD_PROFILE_ATTR)
        .map(String::as_str)
    else {
        return Err(HtmlCarrierError::MalformedPayloadElement {
            detail: format!("missing {HTML_PAYLOAD_PROFILE_ATTR:?} attribute on payload element"),
        });
    };
    let parsed_profile = HtmlCarrierProfile::parse(profile_raw)?;
    if parsed_profile != expected_profile {
        return Err(HtmlCarrierError::UnsupportedProfile {
            found: profile_raw.to_owned(),
            expected: expected_profile.as_str(),
        });
    }

    let encoding = parsed
        .attrs
        .get(HTML_PAYLOAD_ENCODING_ATTR)
        .map(String::as_str);
    if encoding != Some(HTML_PAYLOAD_ENCODING_BASE64) {
        return Err(HtmlCarrierError::MalformedPayloadElement {
            detail: format!(
                "payload element must declare {HTML_PAYLOAD_ENCODING_ATTR}={HTML_PAYLOAD_ENCODING_BASE64:?}"
            ),
        });
    }

    Ok(())
}

/// Returns `true` for executable/external script attributes forbidden on an inert carrier element.
fn is_forbidden_payload_attr(name: &str) -> bool {
    matches!(
        name,
        "src"
            | "async"
            | "defer"
            | "nomodule"
            | "integrity"
            | "crossorigin"
            | "referrerpolicy"
            | "fetchpriority"
    ) || name.starts_with("on")
}

/// Returns `true` when `mime` starts with the KEN carrier MIME prefix (ASCII case-insensitive).
fn is_carrier_mime_prefix(mime: &str) -> bool {
    const PREFIX: &[u8] = b"application/vnd.ken.carrier";
    starts_with_ignore_ascii_case(mime.trim_ascii().as_bytes(), PREFIX)
}

/// Updates `<template>`, `<noscript>`, and foreign `<svg>`/`<math>` nesting depths on open tags.
fn update_open_container_depth(
    tag: &str,
    self_closing: bool,
    depths: &mut ContextDepths,
) -> Result<(), HtmlCarrierError> {
    match tag {
        "template" => {
            depths.template =
                depths
                    .template
                    .checked_add(1)
                    .ok_or(HtmlCarrierError::AmbiguousHtml {
                        detail: "template nesting depth overflow".to_owned(),
                    })?;
        }
        "noscript" => {
            depths.noscript =
                depths
                    .noscript
                    .checked_add(1)
                    .ok_or(HtmlCarrierError::AmbiguousHtml {
                        detail: "noscript nesting depth overflow".to_owned(),
                    })?;
        }
        "svg" if !self_closing => {
            depths.svg = depths
                .svg
                .checked_add(1)
                .ok_or(HtmlCarrierError::AmbiguousHtml {
                    detail: "foreign svg nesting depth overflow".to_owned(),
                })?;
        }
        "math" if !self_closing => {
            depths.math = depths
                .math
                .checked_add(1)
                .ok_or(HtmlCarrierError::AmbiguousHtml {
                    detail: "foreign math nesting depth overflow".to_owned(),
                })?;
        }
        _ => {}
    }
    Ok(())
}

/// Parses one start tag starting at `<` under `max_tag_bytes` and `max_attributes_per_tag`.
fn parse_start_tag(
    bytes: &[u8],
    start: usize,
    limits: HtmlCarrierLimits,
) -> Result<ParsedStartTag, HtmlCarrierError> {
    let tag_limit_end = start.saturating_add(limits.max_tag_bytes);
    let mut pos = start
        .checked_add(1)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "offset overflow at start tag".to_owned(),
        })?;

    let name_start = pos;
    while let Some(&b) = bytes.get(pos) {
        if is_whatwg_ascii_whitespace(b) || b == b'>' || b == b'/' {
            break;
        }
        pos = checked_advance_tag(pos, start, tag_limit_end, limits.max_tag_bytes)?;
    }
    let tag_slice = bytes
        .get(name_start..pos)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "invalid start tag name span".to_owned(),
        })?;
    let tag = std::str::from_utf8(tag_slice)
        .map_err(|_| HtmlCarrierError::InvalidUtf8)?
        .to_ascii_lowercase();

    let mut attrs = BTreeMap::new();
    let mut first_duplicate = None;
    let mut attr_count: usize = 0;
    let mut self_closing = false;

    loop {
        while let Some(&b) = bytes.get(pos) {
            if !is_whatwg_ascii_whitespace(b) {
                break;
            }
            pos = checked_advance_tag(pos, start, tag_limit_end, limits.max_tag_bytes)?;
        }
        let Some(&b) = bytes.get(pos) else {
            return Err(HtmlCarrierError::MalformedHtml {
                detail: format!("unterminated <{tag}> start tag before end of document"),
            });
        };
        if b == b'>' {
            let next_pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "offset overflow closing start tag".to_owned(),
            })?;
            return Ok(ParsedStartTag {
                tag,
                attrs,
                first_duplicate,
                self_closing,
                next_pos,
            });
        }
        if b == b'/' {
            let next_pos = checked_advance_tag(pos, start, tag_limit_end, limits.max_tag_bytes)?;
            if bytes.get(next_pos) == Some(&b'>') {
                self_closing = true;
                pos = next_pos;
                continue;
            }
            pos = next_pos;
            continue;
        }

        attr_count = attr_count
            .checked_add(1)
            .ok_or(HtmlCarrierError::LimitExceeded {
                kind: "html_tag_attributes",
                limit: limits.max_attributes_per_tag,
                actual: usize::MAX,
            })?;
        if attr_count > limits.max_attributes_per_tag {
            return Err(HtmlCarrierError::LimitExceeded {
                kind: "html_tag_attributes",
                limit: limits.max_attributes_per_tag,
                actual: attr_count,
            });
        }

        let (attr_name, attr_value, after_attr) =
            parse_one_attribute(bytes, pos, start, tag_limit_end, limits.max_tag_bytes)?;
        pos = after_attr;

        match attrs.entry(attr_name) {
            Entry::Occupied(entry) => {
                if first_duplicate.is_none() {
                    first_duplicate = Some(entry.key().clone());
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(attr_value);
            }
        }
    }
}

/// Parses one HTML attribute (`name`, `name=val`, `name='val'`, `name="val"`).
fn parse_one_attribute(
    bytes: &[u8],
    mut pos: usize,
    tag_start: usize,
    tag_limit_end: usize,
    max_tag_bytes: usize,
) -> Result<(String, String, usize), HtmlCarrierError> {
    let name_start = pos;
    while let Some(&b) = bytes.get(pos) {
        if is_whatwg_ascii_whitespace(b) || b == b'=' || b == b'>' || b == b'/' {
            break;
        }
        if matches!(b, b'"' | b'\'' | b'<') {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: "illegal character in html attribute name".to_owned(),
            });
        }
        pos = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;
    }
    if pos == name_start {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: "leading '=' before attribute name is forbidden".to_owned(),
        });
    }
    let name_slice = bytes
        .get(name_start..pos)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "invalid attribute name span".to_owned(),
        })?;
    let attr_name = std::str::from_utf8(name_slice)
        .map_err(|_| HtmlCarrierError::InvalidUtf8)?
        .to_ascii_lowercase();

    while let Some(&b) = bytes.get(pos) {
        if !is_whatwg_ascii_whitespace(b) {
            break;
        }
        pos = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;
    }

    if bytes.get(pos) != Some(&b'=') {
        return Ok((attr_name, String::new(), pos));
    }
    pos = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;

    while let Some(&b) = bytes.get(pos) {
        if !is_whatwg_ascii_whitespace(b) {
            break;
        }
        pos = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;
    }

    let Some(&quote_or_val) = bytes.get(pos) else {
        return Err(HtmlCarrierError::MalformedHtml {
            detail: "unexpected EOF after '=' in attribute".to_owned(),
        });
    };

    if quote_or_val == b'"' || quote_or_val == b'\'' {
        let quote = quote_or_val;
        pos = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;
        let val_start = pos;
        while let Some(&b) = bytes.get(pos) {
            if b == quote {
                let val_slice =
                    bytes
                        .get(val_start..pos)
                        .ok_or(HtmlCarrierError::MalformedHtml {
                            detail: "invalid quoted attribute value span".to_owned(),
                        })?;
                let val = std::str::from_utf8(val_slice)
                    .map_err(|_| HtmlCarrierError::InvalidUtf8)?
                    .to_owned();
                let next = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;
                return Ok((attr_name, val, next));
            }
            pos = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;
        }
        return Err(HtmlCarrierError::MalformedHtml {
            detail: format!("unclosed quoted value for attribute {attr_name:?}"),
        });
    }

    let val_start = pos;
    while let Some(&b) = bytes.get(pos) {
        if is_whatwg_ascii_whitespace(b) || b == b'>' {
            break;
        }
        if b == b'<' || b == b'"' || b == b'\'' || b == b'`' {
            return Err(HtmlCarrierError::MalformedHtml {
                detail: format!("illegal character in unquoted value for attribute {attr_name:?}"),
            });
        }
        pos = checked_advance_tag(pos, tag_start, tag_limit_end, max_tag_bytes)?;
    }
    let val_slice = bytes
        .get(val_start..pos)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "invalid unquoted attribute value span".to_owned(),
        })?;
    let val = std::str::from_utf8(val_slice)
        .map_err(|_| HtmlCarrierError::InvalidUtf8)?
        .to_owned();
    Ok((attr_name, val, pos))
}

/// Advances `pos` by 1 byte while enforcing `max_tag_bytes` from `tag_start`.
fn checked_advance_tag(
    pos: usize,
    tag_start: usize,
    tag_limit_end: usize,
    max_tag_bytes: usize,
) -> Result<usize, HtmlCarrierError> {
    let next = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
        detail: "tag byte offset overflow".to_owned(),
    })?;
    if next > tag_limit_end {
        let actual = next.saturating_sub(tag_start);
        return Err(HtmlCarrierError::LimitExceeded {
            kind: "html_tag_bytes",
            limit: max_tag_bytes,
            actual,
        });
    }
    Ok(next)
}

/// Scans an HTML comment (`<!-- ... -->`, including WHATWG `<!-->`, `<!--->`, `--!>`).
fn scan_html_comment(bytes: &[u8], start: usize) -> Result<usize, HtmlCarrierError> {
    let mut pos = start
        .checked_add(4)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "comment offset overflow".to_owned(),
        })?;
    let after_open = bytes.get(pos..).unwrap_or(&[]);
    if after_open.starts_with(b">") {
        return pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
            detail: "comment offset overflow".to_owned(),
        });
    }
    if after_open.starts_with(b"->") {
        return pos.checked_add(2).ok_or(HtmlCarrierError::MalformedHtml {
            detail: "comment offset overflow".to_owned(),
        });
    }
    while pos < bytes.len() {
        let tail = bytes.get(pos..).unwrap_or(&[]);
        if tail.starts_with(b"-->") {
            return pos.checked_add(3).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "comment end overflow".to_owned(),
            });
        }
        if tail.starts_with(b"--!>") {
            return pos.checked_add(4).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "comment end overflow".to_owned(),
            });
        }
        pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
            detail: "comment scan overflow".to_owned(),
        })?;
    }
    Err(HtmlCarrierError::UnclosedElement {
        tag: "comment".to_owned(),
    })
}

/// Scans a `<!DOCTYPE ...>` declaration or `<?...>` processing instruction.
fn scan_declaration_or_pi(
    bytes: &[u8],
    start: usize,
    max_tag_bytes: usize,
    in_noscript: bool,
) -> Result<usize, HtmlCarrierError> {
    let limit_end = start.saturating_add(max_tag_bytes);
    let mut pos = start
        .checked_add(2)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "declaration offset overflow".to_owned(),
        })?;
    while let Some(&b) = bytes.get(pos) {
        if b == b'>' {
            let next_pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "declaration end overflow".to_owned(),
            })?;
            if in_noscript
                && bytes
                    .get(start..next_pos)
                    .is_some_and(|raw| contains_ignore_ascii_case(raw, b"</noscript"))
            {
                return Err(HtmlCarrierError::AmbiguousHtml {
                    detail: "declaration or processing instruction containing </noscript inside <noscript> is forbidden".to_owned(),
                });
            }
            return Ok(next_pos);
        }
        pos = checked_advance_tag(pos, start, limit_end, max_tag_bytes)?;
    }
    Err(HtmlCarrierError::MalformedHtml {
        detail: "unterminated markup declaration before end of document".to_owned(),
    })
}

/// Scans an end tag `</name>` (allowing only optional WHATWG ASCII whitespace before `>`)
/// and updates open container nesting depths.
fn scan_end_tag(
    bytes: &[u8],
    start: usize,
    max_tag_bytes: usize,
    depths: &mut ContextDepths,
) -> Result<usize, HtmlCarrierError> {
    let limit_end = start.saturating_add(max_tag_bytes);
    let mut pos = start
        .checked_add(2)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "end tag offset overflow".to_owned(),
        })?;
    let name_start = pos;
    while let Some(&b) = bytes.get(pos) {
        if is_whatwg_ascii_whitespace(b) || b == b'>' || b == b'/' {
            break;
        }
        pos = checked_advance_tag(pos, start, limit_end, max_tag_bytes)?;
    }
    let name_slice = bytes
        .get(name_start..pos)
        .ok_or(HtmlCarrierError::MalformedHtml {
            detail: "invalid end tag name span".to_owned(),
        })?;
    let tag = std::str::from_utf8(name_slice)
        .map_err(|_| HtmlCarrierError::InvalidUtf8)?
        .to_ascii_lowercase();

    while let Some(&b) = bytes.get(pos) {
        if b == b'>' {
            let next_pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "end tag close overflow".to_owned(),
            })?;
            update_close_container_depth(&tag, depths)?;
            return Ok(next_pos);
        }
        if !is_whatwg_ascii_whitespace(b) {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: format!("unexpected trailing tokens in </{tag}> end tag"),
            });
        }
        pos = checked_advance_tag(pos, start, limit_end, max_tag_bytes)?;
    }
    Err(HtmlCarrierError::MalformedHtml {
        detail: format!("unterminated </{tag}> end tag"),
    })
}

/// Updates container depths on end tags, rejecting foreign breakout and cross-namespace closes.
fn update_close_container_depth(
    tag: &str,
    depths: &mut ContextDepths,
) -> Result<(), HtmlCarrierError> {
    if depths.in_foreign() && matches!(tag, "br" | "p") {
        return Err(HtmlCarrierError::AmbiguousHtml {
            detail: format!("foreign content breakout end tag </{tag}> is forbidden"),
        });
    }
    match tag {
        "template" => depths.template = depths.template.saturating_sub(1),
        "noscript" => depths.noscript = depths.noscript.saturating_sub(1),
        "svg" => {
            if depths.math > 0 {
                return Err(HtmlCarrierError::AmbiguousHtml {
                    detail: "mismatched </svg> end tag inside <math> foreign context".to_owned(),
                });
            }
            depths.svg = depths.svg.saturating_sub(1);
        }
        "math" => {
            if depths.svg > 0 {
                return Err(HtmlCarrierError::AmbiguousHtml {
                    detail: "mismatched </math> end tag inside <svg> foreign context".to_owned(),
                });
            }
            depths.math = depths.math.saturating_sub(1);
        }
        _ => {}
    }
    Ok(())
}

/// Scans a `<script>` body following WHATWG HTML5 script-data states.
///
/// Rejects HTML5 script-data double-escaped state (`<!--` followed by `<script`)
/// to eliminate browser-vs-native closing-tag differentials. When `strict_close`
/// is true (the inert carrier element), requires `</script>` with only optional
/// ASCII whitespace before `>`.
fn scan_script_body(
    bytes: &[u8],
    body_start: usize,
    strict_close: bool,
) -> Result<(usize, usize), HtmlCarrierError> {
    let mut pos = body_start;
    let mut escaped = false;

    while pos < bytes.len() {
        let tail = bytes.get(pos..).unwrap_or(&[]);
        if !strict_close {
            if !escaped && tail.starts_with(b"<!--") {
                escaped = true;
                pos = pos.checked_add(4).ok_or(HtmlCarrierError::MalformedHtml {
                    detail: "script scan overflow".to_owned(),
                })?;
                continue;
            }
            if escaped && tail.starts_with(b"-->") {
                escaped = false;
                pos = pos.checked_add(3).ok_or(HtmlCarrierError::MalformedHtml {
                    detail: "script scan overflow".to_owned(),
                })?;
                continue;
            }
            if escaped && starts_with_tag_boundary(tail, b"<script") {
                return Err(HtmlCarrierError::AmbiguousHtml {
                    detail: "script data double-escaped state (<!-- <script>) is forbidden"
                        .to_owned(),
                });
            }
        }

        if starts_with_tag_boundary(tail, b"</script") {
            let body_end = pos;
            let after_name = pos.checked_add(8).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "script end tag overflow".to_owned(),
            })?;
            let after_close = parse_script_close_tail(bytes, after_name, strict_close)?;
            return Ok((body_end, after_close));
        }

        pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
            detail: "script scan overflow".to_owned(),
        })?;
    }

    Err(HtmlCarrierError::UnclosedElement {
        tag: "script".to_owned(),
    })
}

/// Validates and advances past the tail of a `</script...>` closing tag.
fn parse_script_close_tail(
    bytes: &[u8],
    mut pos: usize,
    strict_close: bool,
) -> Result<usize, HtmlCarrierError> {
    while let Some(&b) = bytes.get(pos) {
        if b == b'>' {
            return pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "script close offset overflow".to_owned(),
            });
        }
        if !is_whatwg_ascii_whitespace(b) {
            return Err(if strict_close {
                HtmlCarrierError::MalformedHtml {
                    detail: "unexpected trailing tokens in inert payload </script> end tag"
                        .to_owned(),
                }
            } else {
                HtmlCarrierError::AmbiguousHtml {
                    detail: "unexpected trailing tokens in </script> end tag".to_owned(),
                }
            });
        }
        pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
            detail: "script close scan overflow".to_owned(),
        })?;
    }
    Err(HtmlCarrierError::UnclosedElement {
        tag: "script".to_owned(),
    })
}

/// Scans a raw-text or RCDATA element (`style`, `textarea`, `title`, `xmp`, `iframe`, `noembed`, `noframes`).
fn scan_raw_text_element(
    bytes: &[u8],
    body_start: usize,
    tag: &str,
) -> Result<usize, HtmlCarrierError> {
    let needle = format!("</{tag}");
    let needle_bytes = needle.as_bytes();
    let mut pos = body_start;

    while pos < bytes.len() {
        let tail = bytes.get(pos..).unwrap_or(&[]);
        if starts_with_tag_boundary(tail, needle_bytes) {
            let mut close_pos =
                pos.checked_add(needle_bytes.len())
                    .ok_or(HtmlCarrierError::MalformedHtml {
                        detail: "raw text close overflow".to_owned(),
                    })?;
            while let Some(&b) = bytes.get(close_pos) {
                if b == b'>' {
                    return close_pos
                        .checked_add(1)
                        .ok_or(HtmlCarrierError::MalformedHtml {
                            detail: "raw text end overflow".to_owned(),
                        });
                }
                if !is_whatwg_ascii_whitespace(b) {
                    return Err(HtmlCarrierError::AmbiguousHtml {
                        detail: format!("unexpected trailing tokens in </{tag}> end tag"),
                    });
                }
                close_pos = close_pos
                    .checked_add(1)
                    .ok_or(HtmlCarrierError::MalformedHtml {
                        detail: "raw text close scan overflow".to_owned(),
                    })?;
            }
            return Err(HtmlCarrierError::UnclosedElement {
                tag: tag.to_owned(),
            });
        }
        pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
            detail: "raw text scan overflow".to_owned(),
        })?;
    }
    Err(HtmlCarrierError::UnclosedElement {
        tag: tag.to_owned(),
    })
}

/// Returns `true` for HTML5 raw-text and RCDATA element names (excluding `<script>`).
fn is_raw_or_rcdata_tag(tag: &str) -> bool {
    matches!(
        tag,
        "style" | "xmp" | "iframe" | "noembed" | "noframes" | "textarea" | "title"
    )
}

/// Checks if `haystack` starts with `prefix` (ASCII case-insensitive) followed by
/// an HTML5 tag boundary byte (ASCII whitespace, `/`, or `>`).
fn starts_with_tag_boundary(haystack: &[u8], prefix: &[u8]) -> bool {
    if !starts_with_ignore_ascii_case(haystack, prefix) {
        return false;
    }
    matches!(
        haystack.get(prefix.len()),
        Some(&b) if is_whatwg_ascii_whitespace(b) || b == b'/' || b == b'>'
    )
}

/// Checks if `haystack` starts with `prefix` ignoring ASCII case.
fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Checks if `haystack` contains `needle` ignoring ASCII case.
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Finds the next occurrence of `needle` at or after `start`.
fn find_byte(bytes: &[u8], start: usize, needle: u8) -> Option<usize> {
    let tail = bytes.get(start..)?;
    let rel = tail.iter().position(|&b| b == needle)?;
    start.checked_add(rel)
}

/// Decodes HTML numeric (`&#...;`, `&#x...;`) and common named character references
/// in an attribute value so obfuscated payload markers cannot evade detection.
fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos: usize = 0;

    while pos < bytes.len() {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if b == b'&'
            && let Some((decoded_char, next_pos)) = try_decode_entity_at(input, pos)
        {
            out.push(decoded_char);
            pos = next_pos;
            continue;
        }
        if let Some(ch) = input.get(pos..).and_then(|s| s.chars().next()) {
            out.push(ch);
            pos = pos.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

/// Attempts to decode one HTML character reference starting at `&` (index `pos`).
///
/// Supports numeric references (`&#[0-9]+;?` and `&#[xX][0-9a-fA-F]+;?`) per WHATWG
/// §13.2.5.73-80 without length caps or required semicolons, plus common named references.
fn try_decode_entity_at(input: &str, pos: usize) -> Option<(char, usize)> {
    let tail = input.get(pos..)?;
    if tail.starts_with("&#") {
        return try_decode_numeric_entity(tail, pos);
    }

    let search_len = tail.len().min(17);
    let semi_rel = tail
        .as_bytes()
        .get(..search_len)?
        .iter()
        .position(|&b| b == b';')?;
    if !(2..=16).contains(&semi_rel) {
        return None;
    }
    let body = tail.get(1..semi_rel)?;
    let next_pos = pos.checked_add(semi_rel)?.checked_add(1)?;

    let named = match body {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "plus" => '+',
        "sol" => '/',
        "period" => '.',
        "hyphen" | "dash" => '-',
        "lowbar" => '_',
        "Tab" => '\t',
        "NewLine" => '\n',
        _ => return None,
    };
    Some((named, next_pos))
}

/// Decodes one WHATWG §13.2.5.73-80 numeric HTML character reference (`&#...` or `&#x...`)
/// with unbounded leading zeros, optional trailing `;`, and overflow saturation to `U+FFFD`.
fn try_decode_numeric_entity(tail: &str, pos: usize) -> Option<(char, usize)> {
    let bytes = tail.as_bytes();
    let (is_hex, digits_start) = match bytes.get(2) {
        Some(b'x' | b'X') => (true, 3usize),
        Some(_) => (false, 2usize),
        None => return None,
    };

    let mut digits_end = digits_start;
    let mut code: u32 = 0;
    while let Some(&b) = bytes.get(digits_end) {
        let digit = if is_hex {
            hex_digit_value(b)
        } else {
            decimal_digit_value(b)
        };
        let Some(digit) = digit else {
            break;
        };
        let radix: u32 = if is_hex { 16 } else { 10 };
        code = code.saturating_mul(radix).saturating_add(u32::from(digit));
        if code > 0x10_FFFF {
            code = 0x11_0000;
        }
        digits_end = digits_end.checked_add(1)?;
    }

    if digits_end == digits_start {
        return None;
    }

    let consumed = if bytes.get(digits_end) == Some(&b';') {
        digits_end.checked_add(1)?
    } else {
        digits_end
    };
    let next_pos = pos.checked_add(consumed)?;
    let ch = if code == 0 {
        char::REPLACEMENT_CHARACTER
    } else {
        char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
    };
    Some((ch, next_pos))
}

/// Converts an ASCII decimal digit byte to its numeric value `0..=9`.
const fn decimal_digit_value(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        byte.checked_sub(b'0')
    } else {
        None
    }
}

/// Converts an ASCII hexadecimal digit byte to its numeric value `0..=15`.
const fn hex_digit_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => match byte.checked_sub(b'a') {
            Some(v) => v.checked_add(10),
            None => None,
        },
        b'A'..=b'F' => match byte.checked_sub(b'A') {
            Some(v) => v.checked_add(10),
            None => None,
        },
        _ => None,
    }
}

/// Prescans the first 1024 bytes after `start` (WHATWG HTML5 §13.2.3.3 window) for any
/// `<meta>` charset declaration, including those hidden inside `<title>`/`<script>`/`<style>`.
fn prescan_meta_charset_declarations(
    bytes: &[u8],
    start: usize,
    limits: HtmlCarrierLimits,
) -> Result<(), HtmlCarrierError> {
    const WHATWG_PRESCAN_BYTES: usize = 1024;
    let prescan_end = start.saturating_add(WHATWG_PRESCAN_BYTES).min(bytes.len());
    let mut pos = start;

    while pos < prescan_end {
        let Some(lt_rel) = bytes
            .get(pos..prescan_end)
            .and_then(|window| window.iter().position(|&b| b == b'<'))
        else {
            break;
        };
        let Some(lt) = pos.checked_add(lt_rel) else {
            break;
        };
        let tail = bytes.get(lt..prescan_end).unwrap_or(&[]);
        if tail.starts_with(b"<!--") {
            let Some(after_comment) = prescan_skip_comment(bytes, lt, prescan_end) else {
                break;
            };
            pos = after_comment;
            continue;
        }
        if starts_with_ignore_ascii_case(tail, b"<meta")
            && matches!(
                tail.get(5),
                Some(&b) if is_whatwg_ascii_whitespace(b) || b == b'/'
            )
        {
            let tag_scan_end = lt.saturating_add(limits.max_tag_bytes).min(bytes.len());
            let Some(attr_start) = lt.checked_add(5) else {
                break;
            };
            let (attrs, first_dup, after_tag) =
                prescan_parse_meta_attrs(bytes, attr_start, tag_scan_end);
            validate_meta_charset_attrs(&attrs, first_dup.as_deref())?;
            pos = after_tag;
            continue;
        }
        let Some(next) = lt.checked_add(1) else {
            break;
        };
        pos = next;
    }

    Ok(())
}

/// Skips an HTML comment within `prescan_end` for WHATWG §13.2.3.3 charset prescanning.
fn prescan_skip_comment(bytes: &[u8], start: usize, prescan_end: usize) -> Option<usize> {
    let mut pos = start.checked_add(4)?;
    let after_open = bytes.get(pos..prescan_end)?;
    if after_open.starts_with(b">") {
        return pos.checked_add(1);
    }
    if after_open.starts_with(b"->") {
        return pos.checked_add(2);
    }
    while pos < prescan_end {
        let tail = bytes.get(pos..prescan_end)?;
        if tail.starts_with(b"-->") {
            return pos.checked_add(3);
        }
        if tail.starts_with(b"--!>") {
            return pos.checked_add(4);
        }
        pos = pos.checked_add(1)?;
    }
    None
}

/// Advances `pos` past WHATWG ASCII whitespace (and optionally `/`) within `limit_end`.
fn prescan_skip_sep(bytes: &[u8], mut pos: usize, limit_end: usize, skip_slash: bool) -> usize {
    while pos < limit_end {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if !(is_whatwg_ascii_whitespace(b) || (skip_slash && b == b'/')) {
            break;
        }
        pos = pos.saturating_add(1);
    }
    pos
}

/// Reads one quoted or unquoted attribute value during `<meta>` prescanning.
fn prescan_read_attr_value(bytes: &[u8], pos: usize, limit_end: usize) -> (String, usize) {
    let pos = prescan_skip_sep(bytes, pos, limit_end, false);
    if pos >= limit_end {
        return (String::new(), pos);
    }
    match bytes.get(pos) {
        Some(&q @ (b'"' | b'\'')) => {
            let val_start = pos.saturating_add(1);
            let mut end = val_start;
            while end < limit_end && bytes.get(end) != Some(&q) {
                end = end.saturating_add(1);
            }
            let val = bytes
                .get(val_start..end)
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("")
                .to_owned();
            let next = if end < limit_end && bytes.get(end) == Some(&q) {
                end.saturating_add(1)
            } else {
                end
            };
            (val, next)
        }
        Some(_) => {
            let val_start = pos;
            let mut end = pos;
            while end < limit_end {
                let Some(&b) = bytes.get(end) else {
                    break;
                };
                if is_whatwg_ascii_whitespace(b) || b == b'>' {
                    break;
                }
                end = end.saturating_add(1);
            }
            let val = bytes
                .get(val_start..end)
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("")
                .to_owned();
            (val, end)
        }
        None => (String::new(), pos),
    }
}

/// Parses `<meta>` tag attributes leniently during the WHATWG §13.2.3.3 prescan window.
fn prescan_parse_meta_attrs(
    bytes: &[u8],
    mut pos: usize,
    limit_end: usize,
) -> (BTreeMap<String, String>, Option<String>, usize) {
    let mut attrs = BTreeMap::new();
    let mut first_dup = None;

    while pos < limit_end {
        pos = prescan_skip_sep(bytes, pos, limit_end, true);
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if pos >= limit_end || b == b'>' {
            return (attrs, first_dup, pos.saturating_add(1).min(limit_end));
        }

        let name_start = pos;
        while pos < limit_end {
            let Some(&nb) = bytes.get(pos) else {
                break;
            };
            if is_whatwg_ascii_whitespace(nb) || matches!(nb, b'=' | b'>' | b'/') {
                break;
            }
            pos = pos.saturating_add(1);
        }
        if pos == name_start {
            pos = pos.saturating_add(1);
            continue;
        }
        let attr_name = bytes
            .get(name_start..pos)
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        pos = prescan_skip_sep(bytes, pos, limit_end, false);
        let value = if pos < limit_end && bytes.get(pos) == Some(&b'=') {
            let (val, next) = prescan_read_attr_value(bytes, pos.saturating_add(1), limit_end);
            pos = next;
            val
        } else {
            String::new()
        };

        match attrs.entry(attr_name) {
            Entry::Occupied(entry) => {
                if first_dup.is_none() {
                    first_dup = Some(entry.key().clone());
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
        }
    }

    (attrs, first_dup, pos)
}

/// Validates `<meta>` charset attributes (`charset` and `http-equiv="content-type"`),
/// requiring any declared charset to be strictly `utf-8` without duplicate or entity-obfuscated attributes.
fn validate_meta_charset_attrs(
    attrs: &BTreeMap<String, String>,
    first_duplicate: Option<&str>,
) -> Result<(), HtmlCarrierError> {
    let charset_raw = attrs.get("charset").map(String::as_str);
    let http_equiv_raw = attrs.get("http-equiv").map(String::as_str);
    let content_raw = attrs.get("content").map(String::as_str);

    let touches_charset_meta = charset_raw.is_some()
        || http_equiv_raw.is_some()
        || matches!(first_duplicate, Some("charset" | "http-equiv" | "content"));
    if touches_charset_meta && let Some(dup_attr) = first_duplicate {
        return Err(HtmlCarrierError::DuplicateAttribute {
            tag: "meta".to_owned(),
            attribute: dup_attr.to_owned(),
        });
    }

    if let Some(raw_charset) = charset_raw {
        let decoded = decode_html_entities(raw_charset);
        reject_if_entity_obfuscated("charset", Some(raw_charset), Some(&decoded))?;
        validate_utf8_charset_label(raw_charset)?;
    }

    if let Some(raw_equiv) = http_equiv_raw {
        let decoded_equiv = decode_html_entities(raw_equiv);
        let raw_is_ct =
            trim_whatwg_ascii_whitespace(raw_equiv).eq_ignore_ascii_case("content-type");
        let decoded_is_ct =
            trim_whatwg_ascii_whitespace(&decoded_equiv).eq_ignore_ascii_case("content-type");
        if raw_is_ct || decoded_is_ct {
            reject_if_entity_obfuscated("http-equiv", Some(raw_equiv), Some(&decoded_equiv))?;
            if let Some(raw_content) = content_raw {
                let decoded_content = decode_html_entities(raw_content);
                reject_if_entity_obfuscated("content", Some(raw_content), Some(&decoded_content))?;
                validate_content_type_charset(raw_content)?;
            }
        }
    }

    Ok(())
}

/// Validates every `charset=...` parameter inside a `<meta http-equiv="content-type">` `content`
/// attribute per WHATWG HTML5 §13.2.3.3, rejecting any non-UTF-8, empty, or unterminated value.
fn validate_content_type_charset(content: &str) -> Result<(), HtmlCarrierError> {
    const NEEDLE: &[u8] = b"charset";
    let bytes = content.as_bytes();
    let mut pos: usize = 0;

    while pos < bytes.len() {
        let tail = bytes.get(pos..).unwrap_or(&[]);
        if !starts_with_ignore_ascii_case(tail, NEEDLE) {
            pos = pos.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "offset overflow scanning meta content-type".to_owned(),
            })?;
            continue;
        }
        let mut scan = pos
            .checked_add(NEEDLE.len())
            .ok_or(HtmlCarrierError::MalformedHtml {
                detail: "offset overflow scanning meta content-type".to_owned(),
            })?;
        while let Some(&b) = bytes.get(scan) {
            if !is_whatwg_ascii_whitespace(b) {
                break;
            }
            scan = scan.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "offset overflow scanning meta content-type".to_owned(),
            })?;
        }
        if bytes.get(scan) != Some(&b'=') {
            pos = scan;
            continue;
        }
        scan = scan.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
            detail: "offset overflow scanning meta content-type".to_owned(),
        })?;
        while let Some(&b) = bytes.get(scan) {
            if !is_whatwg_ascii_whitespace(b) {
                break;
            }
            scan = scan.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "offset overflow scanning meta content-type".to_owned(),
            })?;
        }

        let Some(&first) = bytes.get(scan) else {
            return Err(HtmlCarrierError::AmbiguousHtml {
                detail: "empty charset parameter in content-type meta is forbidden".to_owned(),
            });
        };

        let (label, next_pos) = if first == b'"' || first == b'\'' {
            let val_start = scan.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                detail: "offset overflow scanning quoted charset".to_owned(),
            })?;
            let Some(close_rel) = bytes
                .get(val_start..)
                .and_then(|rest| rest.iter().position(|&b| b == first))
            else {
                return Err(HtmlCarrierError::AmbiguousHtml {
                    detail: "unterminated quoted charset parameter in content-type meta".to_owned(),
                });
            };
            let close_pos =
                val_start
                    .checked_add(close_rel)
                    .ok_or(HtmlCarrierError::MalformedHtml {
                        detail: "offset overflow closing quoted charset".to_owned(),
                    })?;
            let label =
                content
                    .get(val_start..close_pos)
                    .ok_or(HtmlCarrierError::MalformedHtml {
                        detail: "invalid quoted charset slice".to_owned(),
                    })?;
            let after = close_pos
                .checked_add(1)
                .ok_or(HtmlCarrierError::MalformedHtml {
                    detail: "offset overflow advancing past quoted charset".to_owned(),
                })?;
            (label, after)
        } else {
            let val_start = scan;
            let mut end = scan;
            while let Some(&b) = bytes.get(end) {
                if is_whatwg_ascii_whitespace(b) || b == b';' {
                    break;
                }
                end = end.checked_add(1).ok_or(HtmlCarrierError::MalformedHtml {
                    detail: "offset overflow scanning unquoted charset".to_owned(),
                })?;
            }
            let label = content
                .get(val_start..end)
                .ok_or(HtmlCarrierError::MalformedHtml {
                    detail: "invalid unquoted charset slice".to_owned(),
                })?;
            (label, end)
        };

        validate_utf8_charset_label(label)?;
        pos = next_pos;
    }

    Ok(())
}

/// Validates that a declared HTML charset label is strictly `utf-8` (ASCII case-insensitive
/// after trimming WHATWG ASCII whitespace).
fn validate_utf8_charset_label(raw: &str) -> Result<(), HtmlCarrierError> {
    let trimmed = trim_whatwg_ascii_whitespace(raw);
    if trimmed.eq_ignore_ascii_case("utf-8") {
        Ok(())
    } else {
        Err(HtmlCarrierError::AmbiguousHtml {
            detail: format!("non-utf-8 charset declaration {raw:?} is forbidden"),
        })
    }
}

/// Trims leading and trailing WHATWG ASCII whitespace characters (`\t`, `\n`, `\x0c`, `\r`, `' '`).
fn trim_whatwg_ascii_whitespace(input: &str) -> &str {
    input.trim_matches(|c: char| matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' '))
}
