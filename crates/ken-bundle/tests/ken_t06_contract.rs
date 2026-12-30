//! Contract tests for `T06` — bounded HTML carrier writer, data-only inert payload
//! extractor, malformed document corpus, and browser-vs-native differential oracle
//! (`ken.html-carrier/v1`, `RFC 13` §4, `ADR 0004`, `PR04`).
//!
//! Structured into `ken_t06_contract::golden` and `ken_t06_contract::boundary` so
//! `cargo test --test ken_t06_contract`, `cargo test ken_t06_contract::golden`, and
//! `cargo test ken_t06_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t06_contract {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HTML_CARRIER_PROFILE_V1,
        HTML_PAYLOAD_ELEMENT_ID, HTML_PAYLOAD_ENCODING_ATTR, HTML_PAYLOAD_ENCODING_BASE64,
        HTML_PAYLOAD_MIME_TYPE, HTML_PAYLOAD_PROFILE_ATTR, HtmlCarrierError, HtmlCarrierLimits,
        HtmlCarrierProfile, HtmlShellSpec, ParentRefV2, PortableBundleV2,
        compute_html_distribution_digest, compute_html_shell_digest, decode_html_carrier_v2,
        decode_html_carrier_v2_reader, encode_carrier_v2, export_bundle_v2,
        extract_carrier_bytes_from_html, read_html_carrier_v2_from_path, render_html_carrier_v2,
        write_html_carrier_v2_to_path,
    };
    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn scratch_dir(label: &str) -> PathBuf {
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-t06-contract-{}-{label}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    /// Deterministic seeded `XorShift64` PRNG for hermetic fuzz/stress testing
    /// (zero ambient randomness; seed printed on any assertion failure).
    struct SeededRng(u64);

    impl SeededRng {
        const fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            let bound_u64 = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % bound_u64).expect("remainder fits usize")
        }

        fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                out.push(u8::try_from(self.next_u64() & 0xFF).expect("byte"));
            }
            out
        }
    }

    fn baseline_entry_inputs(pinned_input_bytes: Vec<u8>) -> Vec<BundleEntryInputV2> {
        vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: br#"{"version":"data-query-ir/v1","relation":"items"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.catalog.json".to_owned(),
                bytes: br#"{"format":"wesley-data-catalog/v2","relations":["items"]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.catalog.json".to_owned(),
                bytes: br#"{"version":"ken.evidence-catalog/v1","relations":["items"]}"#.to_vec(),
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
                bytes: br#"{"version":"ken.coverage-manifest/v1","segments":[]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/cut-items.jsonl".to_owned(),
                bytes: pinned_input_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: br#"{"rows":[{"group":"g1","sum":15}]}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: br#"{"rows":[{"ordinal":0,"refs":["run-a:2"]}]}"#.to_vec(),
            },
        ]
    }

    fn export_sample_baseline(limits: BundleLimitsV2) -> PortableBundleV2 {
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            baseline_entry_inputs(
                b"{\"factId\":\"r1\",\"run\":\"run-a\",\"seq\":1,\"val\":10}\n{\"factId\":\"r1\",\"run\":\"run-a\",\"seq\":2,\"val\":15}\n".to_vec(),
            ),
            limits,
        )
        .expect("baseline export succeeds")
    }

    /// Independent reference RFC 4648 base64 encoder for test fixture construction
    /// (does not share implementation with `ken_bundle::html`).
    fn oracle_encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = if chunk.len() > 1 {
                u32::from(chunk[1])
            } else {
                0
            };
            let b2 = if chunk.len() > 2 {
                u32::from(chunk[2])
            } else {
                0
            };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    /// Independent browser-DOM selection oracle modeling WHATWG HTML5 first-wins
    /// attribute resolution, `document.getElementById`, `querySelectorAll`, and
    /// `window.atob` (without sharing code with `ken-bundle`'s native extractor).
    mod browser_dom_oracle {
        use super::*;

        #[derive(Debug, Clone)]
        pub struct DomElement {
            pub tag: String,
            pub attrs_first_wins: BTreeMap<String, String>,
            pub text_content: String,
            pub in_template: bool,
        }

        fn is_ascii_ws(b: u8) -> bool {
            matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
        }

        fn skip_comment(bytes: &[u8], mut i: usize) -> usize {
            i += 4;
            if bytes[i..].starts_with(b">") {
                return i + 1;
            }
            if bytes[i..].starts_with(b"->") {
                return i + 2;
            }
            while i < bytes.len() {
                if bytes[i..].starts_with(b"-->") {
                    return i + 3;
                }
                if bytes[i..].starts_with(b"--!>") {
                    return i + 4;
                }
                i += 1;
            }
            i
        }

        fn parse_attrs_first_wins(
            html: &str,
            bytes: &[u8],
            mut i: usize,
        ) -> (BTreeMap<String, String>, usize) {
            let mut attrs = BTreeMap::new();
            while i < bytes.len() {
                while i < bytes.len() && (is_ascii_ws(bytes[i]) || bytes[i] == b'/') {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] == b'>' {
                    if i < bytes.len() {
                        i += 1;
                    }
                    break;
                }
                let a_start = i;
                while i < bytes.len()
                    && !is_ascii_ws(bytes[i])
                    && bytes[i] != b'='
                    && bytes[i] != b'>'
                    && bytes[i] != b'/'
                {
                    i += 1;
                }
                let attr_name = html[a_start..i].to_ascii_lowercase();
                while i < bytes.len() && is_ascii_ws(bytes[i]) {
                    i += 1;
                }
                let value = if i < bytes.len() && bytes[i] == b'=' {
                    i += 1;
                    while i < bytes.len() && is_ascii_ws(bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                        let quote = bytes[i];
                        i += 1;
                        let v_start = i;
                        while i < bytes.len() && bytes[i] != quote {
                            i += 1;
                        }
                        let v = html[v_start..i].to_owned();
                        if i < bytes.len() {
                            i += 1;
                        }
                        v
                    } else {
                        let v_start = i;
                        while i < bytes.len() && !is_ascii_ws(bytes[i]) && bytes[i] != b'>' {
                            i += 1;
                        }
                        html[v_start..i].to_owned()
                    }
                } else {
                    String::new()
                };
                attrs.entry(attr_name).or_insert(value);
            }
            (attrs, i)
        }

        fn scan_raw_body(html: &str, bytes: &[u8], tag: &str, start: usize) -> (String, usize) {
            let close_needle = format!("</{tag}");
            let mut scan = start;
            while scan < bytes.len() {
                if scan + close_needle.len() < bytes.len()
                    && html[scan..scan + close_needle.len()].eq_ignore_ascii_case(&close_needle)
                {
                    let after = bytes[scan + close_needle.len()];
                    if is_ascii_ws(after) || after == b'/' || after == b'>' {
                        let mut end = scan + close_needle.len();
                        while end < bytes.len() && bytes[end] != b'>' {
                            end += 1;
                        }
                        if end < bytes.len() {
                            end += 1;
                        }
                        return (html[start..scan].to_owned(), end);
                    }
                }
                scan += 1;
            }
            (html[start..].to_owned(), bytes.len())
        }

        /// Parses HTML into a flat list of DOM elements following WHATWG HTML5
        /// comments, raw-text/script-data, first-wins attribute deduplication,
        /// and `<template>` fragment separation.
        pub fn parse_dom_elements(html: &str) -> Vec<DomElement> {
            let bytes = html.as_bytes();
            let mut i = 0usize;
            let mut template_depth = 0usize;
            let mut out = Vec::new();

            while i < bytes.len() {
                if bytes[i] != b'<' {
                    i += 1;
                    continue;
                }
                if bytes[i..].starts_with(b"<!--") {
                    i = skip_comment(bytes, i);
                    continue;
                }
                if bytes[i..].starts_with(b"<!") || bytes[i..].starts_with(b"<?") {
                    while i < bytes.len() && bytes[i] != b'>' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    continue;
                }
                if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    let start = i + 2;
                    let mut end = start;
                    while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                        end += 1;
                    }
                    if html[start..end].eq_ignore_ascii_case("template") {
                        template_depth = template_depth.saturating_sub(1);
                    }
                    while i < bytes.len() && bytes[i] != b'>' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    continue;
                }
                if i + 1 >= bytes.len() || !bytes[i + 1].is_ascii_alphabetic() {
                    i += 1;
                    continue;
                }
                let name_start = i + 1;
                let mut name_end = name_start;
                while name_end < bytes.len()
                    && !is_ascii_ws(bytes[name_end])
                    && bytes[name_end] != b'>'
                    && bytes[name_end] != b'/'
                {
                    name_end += 1;
                }
                let tag = html[name_start..name_end].to_ascii_lowercase();
                let (attrs, after_start) = parse_attrs_first_wins(html, bytes, name_end);
                i = after_start;

                if tag == "template" {
                    template_depth += 1;
                    out.push(DomElement {
                        tag,
                        attrs_first_wins: attrs,
                        text_content: String::new(),
                        in_template: false,
                    });
                    continue;
                }

                let text_content = if matches!(
                    tag.as_str(),
                    "script"
                        | "style"
                        | "textarea"
                        | "title"
                        | "xmp"
                        | "iframe"
                        | "noembed"
                        | "noframes"
                ) {
                    let (body, next) = scan_raw_body(html, bytes, &tag, i);
                    i = next;
                    body
                } else {
                    String::new()
                };

                out.push(DomElement {
                    tag,
                    attrs_first_wins: attrs,
                    text_content,
                    in_template: template_depth > 0,
                });
            }
            out
        }

        /// Simulates browser `document.getElementById(HTML_PAYLOAD_ELEMENT_ID)` and
        /// `querySelectorAll('script[type="application/vnd.ken.carrier+base64"]')`
        /// followed by `atob`, returning `Ok(bytes)` only when both browser queries
        /// unambiguously select the exact same single inert payload element.
        pub fn browser_select_and_decode(html: &str) -> Result<Vec<u8>, String> {
            let elements = parse_dom_elements(html);
            let main_tree: Vec<&DomElement> = elements.iter().filter(|e| !e.in_template).collect();

            let by_id = main_tree.iter().copied().find(|e| {
                e.attrs_first_wins.get("id").map(String::as_str) == Some(HTML_PAYLOAD_ELEMENT_ID)
            });
            let by_type: Vec<&DomElement> = main_tree
                .iter()
                .copied()
                .filter(|e| {
                    e.tag == "script"
                        && e.attrs_first_wins
                            .get("type")
                            .is_some_and(|t| t.eq_ignore_ascii_case(HTML_PAYLOAD_MIME_TYPE))
                })
                .collect();

            let Some(el) = by_id else {
                return Err("getElementById returned null".to_owned());
            };
            if by_type.len() != 1 || !std::ptr::eq(el, by_type[0]) {
                return Err("getElementById and querySelectorAll disagreed".to_owned());
            }
            oracle_decode_atob(&el.text_content)
        }

        fn oracle_decode_atob(raw: &str) -> Result<Vec<u8>, String> {
            let filtered: Vec<u8> = raw.bytes().filter(|b| !is_ascii_ws(*b)).collect();
            if filtered.is_empty() || !filtered.len().is_multiple_of(4) {
                return Err("invalid base64 length".to_owned());
            }
            let val = |b: u8| -> Result<u8, String> {
                match b {
                    b'A'..=b'Z' => Ok(b - b'A'),
                    b'a'..=b'z' => Ok(b - b'a' + 26),
                    b'0'..=b'9' => Ok(b - b'0' + 52),
                    b'+' => Ok(62),
                    b'/' => Ok(63),
                    _ => Err(format!("bad b64 byte {b}")),
                }
            };
            let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
            for (idx, chunk) in filtered.as_chunks::<4>().0.iter().enumerate() {
                let is_last = (idx + 1) * 4 == filtered.len();
                let a = val(chunk[0])?;
                let b = val(chunk[1])?;
                match (chunk[2], chunk[3]) {
                    (b'=', b'=') if is_last => {
                        out.push((a << 2) | (b >> 4));
                    }
                    (c, b'=') if is_last => {
                        let c = val(c)?;
                        out.push((a << 2) | (b >> 4));
                        out.push((b << 4) | (c >> 2));
                    }
                    (c, d) => {
                        let c = val(c)?;
                        let d = val(d)?;
                        out.push((a << 2) | (b >> 4));
                        out.push((b << 4) | (c >> 2));
                        out.push((c << 6) | d);
                    }
                }
            }
            Ok(out)
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V2BundleFixture {
        kind: BundleKindV2,
        parent_artifact_digest: Option<String>,
        entries: Vec<V2FixtureEntry>,
        expected_artifact_digest: String,
        expected_carrier_sha256: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V2FixtureEntry {
        role: BundleRoleV2,
        path: String,
        availability: String,
        content_utf8: Option<String>,
        locator: Option<String>,
        size_bytes: Option<u64>,
        sha256: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct MalformedCorpus {
        profile: String,
        cases: Vec<MalformedCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct MalformedCase {
        id: String,
        expected_error: String,
        rationale: String,
        html: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HtmlGoldenFixture {
        profile: String,
        source_bundle_fixture: String,
        expected_artifact_digest: String,
        expected_carrier_sha256: String,
        shells: Vec<HtmlGoldenShellCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HtmlGoldenShellCase {
        name: String,
        title: String,
        shell_version: String,
        static_summary: String,
        expected_shell_digest: String,
        expected_distribution_digest: String,
        expected_html_bytes_len: usize,
    }

    fn fixture_to_inputs(entries: &[V2FixtureEntry]) -> Vec<BundleEntryInputV2> {
        entries
            .iter()
            .map(|e| match e.availability.as_str() {
                "embedded" => BundleEntryInputV2::Embedded {
                    role: e.role,
                    path: e.path.clone(),
                    bytes: e
                        .content_utf8
                        .as_ref()
                        .expect("embedded contentUtf8")
                        .as_bytes()
                        .to_vec(),
                },
                "external" => BundleEntryInputV2::External {
                    role: e.role,
                    path: e.path.clone(),
                    locator: e.locator.clone().expect("external locator"),
                    size_bytes: e.size_bytes.expect("external sizeBytes"),
                    sha256: e.sha256.clone().expect("external sha256"),
                },
                other => panic!("unexpected availability {other:?}"),
            })
            .collect()
    }

    fn error_variant_name(err: &HtmlCarrierError) -> &'static str {
        match err {
            HtmlCarrierError::InvalidUtf8 => "InvalidUtf8",
            HtmlCarrierError::LimitExceeded { .. } => "LimitExceeded",
            HtmlCarrierError::MissingPayload => "MissingPayload",
            HtmlCarrierError::EmptyPayload => "EmptyPayload",
            HtmlCarrierError::DuplicatePayload { .. } => "DuplicatePayload",
            HtmlCarrierError::DuplicatePayloadId { .. } => "DuplicatePayloadId",
            HtmlCarrierError::DuplicateAttribute { .. } => "DuplicateAttribute",
            HtmlCarrierError::UnsupportedProfile { .. } => "UnsupportedProfile",
            HtmlCarrierError::MalformedPayloadElement { .. } => "MalformedPayloadElement",
            HtmlCarrierError::AmbiguousHtml { .. } => "AmbiguousHtml",
            HtmlCarrierError::MalformedHtml { .. } => "MalformedHtml",
            HtmlCarrierError::UnclosedElement { .. } => "UnclosedElement",
            HtmlCarrierError::TruncatedEncoding { .. } => "TruncatedEncoding",
            HtmlCarrierError::InvalidEncoding { .. } => "InvalidEncoding",
            HtmlCarrierError::Carrier(_) => "Carrier",
            HtmlCarrierError::Io(_) => "Io",
            _ => "Other",
        }
    }

    mod golden {
        use super::*;

        /// Acceptance (`ken_t06_contract::golden`): Extracted carrier bytes match the
        /// original `.ken` carrier byte-for-byte even when entry text and shell text
        /// contain HTML end tags (`</script>`, `</body>`, `</html>`, `<!--`, `]]>`).
        #[test]
        fn extracted_bytes_match_input_carrier_even_with_html_end_tags_in_entry_text() {
            let limits = HtmlCarrierLimits::default();
            let hostile_entry_text = b"{\"factId\":\"r1\",\"note\":\"</script><script>alert('xss')</script></SCRIPT></body></html><!-- ]]> </template></noscript>\"}\n".to_vec();
            let mut inputs = baseline_entry_inputs(hostile_entry_text.clone());
            // Also include an auxiliary entry containing all 256 byte values.
            inputs.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Auxiliary,
                path: "aux/all-bytes.bin".to_owned(),
                bytes: (0u8..=255u8).collect(),
            });

            let bundle = export_bundle_v2(BundleKindV2::Baseline, None, inputs, limits.bundle)
                .expect("export bundle with HTML end tags");
            let expected_carrier =
                encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken carrier");
            let expected_carrier_sha = sha256_hex(&expected_carrier);

            let shell = HtmlShellSpec {
                title: "Investigation </title></script><script>alert(1)</script>".to_owned(),
                shell_version: "ken.shell-inert/v1".to_owned(),
                static_summary: "Total 15 </main></script></body></html><!-- comment".to_owned(),
            };

            let doc = render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &shell, limits)
                .expect("render HTML carrier");
            assert_eq!(doc.profile, HtmlCarrierProfile::V1);
            assert_eq!(doc.carrier_bytes, expected_carrier);
            assert_eq!(doc.carrier_sha256, expected_carrier_sha);
            assert_eq!(doc.artifact_digest, bundle.artifact_digest());
            assert_eq!(
                doc.distribution_digest,
                compute_html_distribution_digest(&doc.html_bytes)
            );

            // Slice extraction recovers identical carrier bytes.
            let extracted =
                extract_carrier_bytes_from_html(&doc.html_bytes, HtmlCarrierProfile::V1, limits)
                    .expect("extract carrier bytes from HTML");
            assert_eq!(extracted.carrier_bytes, expected_carrier);
            assert_eq!(extracted.carrier_sha256, expected_carrier_sha);
            assert_eq!(extracted.shell_digest, doc.shell_digest);
            assert_eq!(extracted.distribution_digest, doc.distribution_digest);

            // Full decode recovers identical bundle + exact hostile entry bytes.
            let decoded = decode_html_carrier_v2(&doc.html_bytes, HtmlCarrierProfile::V1, limits)
                .expect("decode HTML carrier");
            assert_eq!(decoded.bundle, bundle);
            assert_eq!(decoded.extracted, extracted);
            let recovered_input = decoded
                .bundle
                .files
                .iter()
                .find(|(p, _)| p == "inputs/cut-items.jsonl")
                .expect("pinned input present");
            assert_eq!(recovered_input.1, hostile_entry_text);

            // Stream reader and relocated file path (after deleting original directory) agree byte-for-byte.
            let from_reader = decode_html_carrier_v2_reader(
                Cursor::new(&doc.html_bytes),
                HtmlCarrierProfile::V1,
                limits,
            )
            .expect("decode from reader");
            assert_eq!(from_reader, decoded);

            let dir_a = scratch_dir("html-reloc-a");
            let dir_b = scratch_dir("html-reloc-b");
            let file_a = dir_a.join("investigation.html");
            let file_b = dir_b.join("investigation.html");
            let written = write_html_carrier_v2_to_path(
                &bundle,
                HtmlCarrierProfile::V1,
                &shell,
                &file_a,
                limits,
            )
            .expect("write HTML carrier");
            assert_eq!(written, doc);
            fs::copy(&file_a, &file_b).expect("relocate HTML carrier");
            fs::remove_dir_all(&dir_a).expect("delete original dir");

            let reloaded = read_html_carrier_v2_from_path(&file_b, HtmlCarrierProfile::V1, limits)
                .expect("read relocated HTML carrier");
            assert_eq!(reloaded, decoded);
            fs::remove_dir_all(&dir_b).expect("cleanup dir B");

            // Browser DOM differential oracle agrees byte-for-byte on rendered HTML.
            let html_str = std::str::from_utf8(&doc.html_bytes).expect("utf-8 html");
            let browser_bytes = browser_dom_oracle::browser_select_and_decode(html_str)
                .expect("browser oracle selects exact inert element");
            assert_eq!(browser_bytes, expected_carrier);
        }

        /// Acceptance (`ken_t06_contract::golden`): Shell identity stays strictly separate
        /// from investigation identity (`ADR 0004`, `RFC 13` §4).
        #[test]
        fn shell_identity_stays_separate_from_investigation_identity() {
            let limits = HtmlCarrierLimits::default();
            let bundle_a = export_sample_baseline(limits.bundle);
            let bundle_b = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                baseline_entry_inputs(
                    b"{\"factId\":\"r1\",\"run\":\"run-a\",\"seq\":1,\"val\":42}\n".to_vec(),
                ),
                limits.bundle,
            )
            .expect("export bundle B");
            assert_ne!(bundle_a.artifact_digest(), bundle_b.artifact_digest());

            let shell_1 = HtmlShellSpec {
                title: "Publisher Alpha Renderer".to_owned(),
                shell_version: "alpha.shell/v1".to_owned(),
                static_summary: "Alpha static summary".to_owned(),
            };
            let shell_2 = HtmlShellSpec {
                title: "Publisher Beta Renderer".to_owned(),
                shell_version: "beta.shell/v2".to_owned(),
                static_summary: "Beta static summary".to_owned(),
            };

            let first_alpha =
                render_html_carrier_v2(&bundle_a, HtmlCarrierProfile::V1, &shell_1, limits)
                    .expect("render A1");
            let first_beta =
                render_html_carrier_v2(&bundle_a, HtmlCarrierProfile::V1, &shell_2, limits)
                    .expect("render A2");
            let second_alpha =
                render_html_carrier_v2(&bundle_b, HtmlCarrierProfile::V1, &shell_1, limits)
                    .expect("render B1");

            // Same investigation in two different shells -> identical carrier & artifactDigest, different shell & distribution digests.
            assert_eq!(first_alpha.artifact_digest, first_beta.artifact_digest);
            assert_eq!(first_alpha.carrier_bytes, first_beta.carrier_bytes);
            assert_eq!(first_alpha.carrier_sha256, first_beta.carrier_sha256);
            assert_ne!(first_alpha.shell_digest, first_beta.shell_digest);
            assert_ne!(
                first_alpha.distribution_digest,
                first_beta.distribution_digest
            );

            // Two different investigations in the SAME shell -> identical shell_digest, different artifact/carrier/distribution digests.
            assert_eq!(first_alpha.shell_digest, second_alpha.shell_digest);
            assert_ne!(first_alpha.artifact_digest, second_alpha.artifact_digest);
            assert_ne!(first_alpha.carrier_sha256, second_alpha.carrier_sha256);
            assert_ne!(
                first_alpha.distribution_digest,
                second_alpha.distribution_digest
            );

            // Shell digest formula is non-ambiguous across prefix/suffix split boundaries.
            assert_ne!(
                compute_html_shell_digest(b"ab", b"c"),
                compute_html_shell_digest(b"a", b"bc")
            );
        }

        /// Acceptance (`ken_t06_contract::golden`): Committed PR04 baseline and branch
        /// fixtures round-trip through HTML carrier preserving exact T05 pinned hashes.
        #[test]
        fn committed_pr04_v2_fixtures_roundtrip_through_html_with_identical_hashes() {
            let limits = HtmlCarrierLimits::default();
            let shell = HtmlShellSpec::default();
            for rel in [
                "fixtures/replay/pr04_v2_baseline_bundle.json",
                "fixtures/replay/pr04_v2_branch_bundle.json",
            ] {
                let raw = fs::read_to_string(repo_root().join(rel)).expect("read v2 fixture");
                let fixture: V2BundleFixture =
                    serde_json::from_str(&raw).expect("parse v2 fixture");
                let parent = fixture.parent_artifact_digest.map(|d| ParentRefV2 {
                    parent_artifact_digest: d,
                });
                let bundle = export_bundle_v2(
                    fixture.kind,
                    parent,
                    fixture_to_inputs(&fixture.entries),
                    limits.bundle,
                )
                .expect("export v2 fixture");
                let raw_carrier =
                    encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken carrier");

                let rendered =
                    render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &shell, limits)
                        .expect("render HTML");
                let decoded =
                    decode_html_carrier_v2(&rendered.html_bytes, HtmlCarrierProfile::V1, limits)
                        .expect("decode HTML");

                assert_eq!(decoded.extracted.carrier_bytes, raw_carrier);
                assert_eq!(
                    decoded.extracted.carrier_sha256,
                    fixture.expected_carrier_sha256
                );
                assert_eq!(
                    decoded.bundle.artifact_digest(),
                    fixture.expected_artifact_digest
                );
            }
        }

        /// Acceptance (`ken_t06_contract::golden`): Independently computed HTML golden
        /// vectors match exact `shellDigest`, `distributionDigest`, `carrierSha256`,
        /// `artifactDigest`, and rendered byte length.
        #[test]
        fn committed_html_golden_vectors_match_independent_reference_digests() {
            let limits = HtmlCarrierLimits::default();
            let raw_html_fix = fs::read_to_string(
                repo_root().join("fixtures/replay/pr04_html_carrier_golden.json"),
            )
            .expect("read HTML golden fixture");
            let html_fix: HtmlGoldenFixture =
                serde_json::from_str(&raw_html_fix).expect("parse HTML golden fixture");
            assert_eq!(html_fix.profile, HTML_CARRIER_PROFILE_V1);

            let raw_bundle = fs::read_to_string(repo_root().join(&html_fix.source_bundle_fixture))
                .expect("read source bundle fixture");
            let bundle_fix: V2BundleFixture =
                serde_json::from_str(&raw_bundle).expect("parse source bundle fixture");
            let bundle = export_bundle_v2(
                bundle_fix.kind,
                bundle_fix.parent_artifact_digest.map(|d| ParentRefV2 {
                    parent_artifact_digest: d,
                }),
                fixture_to_inputs(&bundle_fix.entries),
                limits.bundle,
            )
            .expect("export source bundle");

            assert!(!html_fix.shells.is_empty());
            for case in &html_fix.shells {
                let shell = HtmlShellSpec {
                    title: case.title.clone(),
                    shell_version: case.shell_version.clone(),
                    static_summary: case.static_summary.clone(),
                };
                let doc = render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &shell, limits)
                    .expect("render golden HTML");
                assert_eq!(
                    doc.artifact_digest, html_fix.expected_artifact_digest,
                    "{}",
                    case.name
                );
                assert_eq!(
                    doc.carrier_sha256, html_fix.expected_carrier_sha256,
                    "{}",
                    case.name
                );
                assert_eq!(
                    doc.shell_digest, case.expected_shell_digest,
                    "{}",
                    case.name
                );
                assert_eq!(
                    doc.distribution_digest, case.expected_distribution_digest,
                    "{}",
                    case.name
                );
                assert_eq!(
                    doc.html_bytes.len(),
                    case.expected_html_bytes_len,
                    "{}",
                    case.name
                );

                let decoded =
                    decode_html_carrier_v2(&doc.html_bytes, HtmlCarrierProfile::V1, limits)
                        .expect("decode golden HTML");
                assert_eq!(decoded.bundle, bundle);
                assert_eq!(decoded.extracted.shell_digest, case.expected_shell_digest);
                assert_eq!(
                    decoded.extracted.distribution_digest,
                    case.expected_distribution_digest
                );
            }
        }

        /// Acceptance (`ken_t06_contract::golden`): Independent publisher HTML documents
        /// with varied attribute order, quoting, whitespace, comments, `<style>`, `<svg>`
        /// icons, and wrapped base64 match both the native extractor and browser DOM oracle.
        #[test]
        fn third_party_publisher_html_variants_match_browser_dom_oracle() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);

            // Wrap base64 with all five WHATWG ASCII whitespace characters (\t, \n, \x0c, \r, ' ').
            let wrapped_b64 = format!(
                "\n  {}\r\n\t{}\x0c{}\n",
                &b64[..16],
                &b64[16..48],
                &b64[48..]
            );

            let html = format!(
                concat!(
                    "<!DOCTYPE html>\n",
                    "<html lang=\"en\"><head>",
                    "<meta charset=\"utf-8\">",
                    "<title>Fake &lt;script id=&quot;ken-investigation-payload&quot;&gt; in title</title>",
                    "<style>/* <script id=\"ken-investigation-payload\">ignored</script> */</style>",
                    "<!-- <script id=\"ken-investigation-payload\" type=\"application/vnd.ken.carrier+base64\" data-ken-profile=\"ken.html-carrier/v1\" data-ken-encoding=\"base64\">AAAA</script> -->",
                    "<!--><!--->",
                    "</head><body>",
                    "<svg viewBox=\"0 0 10 10\"><path d=\"M0 0L10 10\"/></svg>",
                    "<textarea><script id=\"ken-investigation-payload\">not an element</script></textarea>",
                    "<noscript><p>JavaScript disabled: static summary only.</p></noscript>",
                    "<SCRIPT\n  data-ken-encoding = 'base64'\t",
                    "DATA-KEN-PROFILE = \"ken.html-carrier/v1\"\r\n",
                    "TYPE=application/vnd.ken.carrier+base64 ",
                    "ID = ken-investigation-payload>{payload}</SCRIPT >",
                    "</body></html>"
                ),
                payload = wrapped_b64
            );

            let extracted =
                extract_carrier_bytes_from_html(html.as_bytes(), HtmlCarrierProfile::V1, limits)
                    .expect("extract publisher HTML variant");
            assert_eq!(extracted.carrier_bytes, carrier);

            let browser_bytes = browser_dom_oracle::browser_select_and_decode(&html)
                .expect("browser oracle agrees on publisher HTML");
            assert_eq!(browser_bytes, carrier);
            assert_eq!(
                HtmlCarrierProfile::parse(HTML_CARRIER_PROFILE_V1).unwrap(),
                HtmlCarrierProfile::V1
            );
        }
    }

    mod boundary {
        use super::*;

        /// Acceptance (`ken_t06_contract::boundary`): Every malformed, duplicate,
        /// smuggled, truncated, or ambiguous HTML document in the committed PR04 corpus
        /// fails closed with its exact expected refusal category.
        #[test]
        fn malformed_document_corpus_refusal_matrix_fails_closed() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let valid_b64 = oracle_encode_base64(&carrier);

            let raw = fs::read_to_string(
                repo_root().join("fixtures/replay/pr04_html_malformed_corpus.json"),
            )
            .expect("read malformed HTML corpus");
            let corpus: MalformedCorpus =
                serde_json::from_str(&raw).expect("parse malformed HTML corpus");
            assert_eq!(corpus.profile, HTML_CARRIER_PROFILE_V1);
            assert!(
                corpus.cases.len() >= 30,
                "malformed corpus must cover comprehensive refusal matrix"
            );

            for case in &corpus.cases {
                let html = case.html.replace("{{VALID_B64}}", &valid_b64);
                let err_extract = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!(
                    "corpus case {:?} must fail ({})",
                    case.id, case.rationale
                ));
                assert_eq!(
                    error_variant_name(&err_extract),
                    case.expected_error,
                    "corpus case {:?} returned wrong error variant: {err_extract:?}",
                    case.id
                );

                // Full decoder must also fail with the exact same variant (never partial artifact).
                let err_decode =
                    decode_html_carrier_v2(html.as_bytes(), HtmlCarrierProfile::V1, limits)
                        .expect_err(&format!("decode must fail on {:?}", case.id));
                assert_eq!(
                    error_variant_name(&err_decode),
                    case.expected_error,
                    "decode mismatch for {:?}",
                    case.id
                );
            }
        }

        /// Acceptance (`ken_t06_contract::boundary`): Importing a document with an
        /// executable script marker never calls the script, never touches the network,
        /// and never confuses script string literals with the inert payload element.
        #[test]
        fn importing_document_with_script_marker_never_executes_script_or_touches_network() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let valid_b64 = oracle_encode_base64(&carrier);

            // Bind a real local loopback listener to assert ZERO outbound connections.
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            listener.set_nonblocking(true).expect("set nonblocking");
            let addr = listener.local_addr().expect("local addr");

            let html_with_active_script = format!(
                concat!(
                    "<!DOCTYPE html><html><head>",
                    "<script>",
                    "globalThis.__KEN_SCRIPT_EXECUTED = true;",
                    "fetch('http://{addr}/script-marker-called');",
                    "const readerLookup = document.getElementById('ken-investigation-payload');",
                    "const decoy = '<script id=\"ken-investigation-payload\" type=\"application/vnd.ken.carrier+base64\" data-ken-profile=\"ken.html-carrier/v1\" data-ken-encoding=\"base64\">AAAA</script>';",
                    "</script>",
                    "</head><body>",
                    "<script id=\"{id}\" type=\"{mime}\" {pattr}=\"{prof}\" {eattr}=\"{enc}\">{b64}</script>",
                    "</body></html>"
                ),
                addr = addr,
                id = HTML_PAYLOAD_ELEMENT_ID,
                mime = HTML_PAYLOAD_MIME_TYPE,
                pattr = HTML_PAYLOAD_PROFILE_ATTR,
                prof = HTML_CARRIER_PROFILE_V1,
                eattr = HTML_PAYLOAD_ENCODING_ATTR,
                enc = HTML_PAYLOAD_ENCODING_BASE64,
                b64 = valid_b64
            );

            let decoded = decode_html_carrier_v2(
                html_with_active_script.as_bytes(),
                HtmlCarrierProfile::V1,
                limits,
            )
            .expect("data-only import succeeds despite executable script marker");
            assert_eq!(decoded.bundle, bundle);
            assert_eq!(decoded.extracted.carrier_bytes, carrier);

            // Assert ZERO connections were attempted to the loopback endpoint.
            assert!(
                matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "data-only HTML import must never execute scripts or initiate network I/O"
            );

            // When ONLY the decoy inside an executable script exists (no real inert element),
            // both native extractor and browser oracle find NO payload element.
            let decoy_only_html = concat!(
                "<!DOCTYPE html><html><body>",
                "<script>const x = '<script id=\"ken-investigation-payload\" type=\"application/vnd.ken.carrier+base64\" data-ken-profile=\"ken.html-carrier/v1\" data-ken-encoding=\"base64\">AAAA</script>';</script>",
                "</body></html>"
            );
            assert_eq!(
                extract_carrier_bytes_from_html(
                    decoy_only_html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits
                ),
                Err(HtmlCarrierError::MissingPayload)
            );
            assert!(browser_dom_oracle::browser_select_and_decode(decoy_only_html).is_err());
        }

        /// Acceptance (`ken_t06_contract::boundary`): Document size, encoded base64 size,
        /// decoded carrier size, tag size, and attribute count limits are enforced before decoding.
        #[test]
        fn size_bounds_and_decoded_overflow_enforced_before_decoding() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);
            let carrier = encode_carrier_v2(&bundle, default_limits.bundle).expect("encode .ken");
            let doc = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &HtmlShellSpec::default(),
                default_limits,
            )
            .expect("render valid doc");
            let b64_len = oracle_encode_base64(&carrier).len();

            // 1. Exact boundary passes for document, encoded, and decoded limits.
            let exact_limits = HtmlCarrierLimits {
                bundle: BundleLimitsV2 {
                    max_carrier_bytes: carrier.len(),
                    ..default_limits.bundle
                },
                max_document_bytes: doc.html_bytes.len(),
                max_encoded_payload_bytes: b64_len,
                max_decoded_bytes: carrier.len(),
                max_attributes_per_tag: 4,
                max_tag_bytes: 512,
            };
            let ok = extract_carrier_bytes_from_html(
                &doc.html_bytes,
                HtmlCarrierProfile::V1,
                exact_limits,
            )
            .expect("exact limits must succeed");
            assert_eq!(ok.carrier_bytes, carrier);

            // 2. Document size overflow by 1 byte fails before scanning.
            let mut tight_doc = exact_limits;
            tight_doc.max_document_bytes = doc.html_bytes.len() - 1;
            assert_eq!(
                extract_carrier_bytes_from_html(&doc.html_bytes, HtmlCarrierProfile::V1, tight_doc),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    limit: doc.html_bytes.len() - 1,
                    actual: doc.html_bytes.len(),
                })
            );

            // 3. Encoded payload size overflow by 1 byte fails before base64 decoding.
            let mut tight_encoded = exact_limits;
            tight_encoded.max_encoded_payload_bytes = b64_len - 1;
            assert_eq!(
                extract_carrier_bytes_from_html(
                    &doc.html_bytes,
                    HtmlCarrierProfile::V1,
                    tight_encoded
                ),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "encoded_payload_bytes",
                    limit: b64_len - 1,
                    actual: b64_len,
                })
            );

            // 4. Decoded-size overflow (encoded fits, decoded exceeds max_decoded_bytes by 1 byte).
            let mut tight_decoded = exact_limits;
            tight_decoded.max_decoded_bytes = carrier.len() - 1;
            assert_eq!(
                extract_carrier_bytes_from_html(
                    &doc.html_bytes,
                    HtmlCarrierProfile::V1,
                    tight_decoded
                ),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "decoded_payload_bytes",
                    limit: carrier.len() - 1,
                    actual: carrier.len(),
                })
            );

            // 5. Decoded-size overflow via bundle.max_carrier_bytes also fails before decoding.
            let mut tight_carrier_limit = exact_limits;
            tight_carrier_limit.bundle.max_carrier_bytes = carrier.len() - 1;
            assert_eq!(
                extract_carrier_bytes_from_html(
                    &doc.html_bytes,
                    HtmlCarrierProfile::V1,
                    tight_carrier_limit
                ),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "decoded_payload_bytes",
                    limit: carrier.len() - 1,
                    actual: carrier.len(),
                })
            );
        }

        /// Acceptance (`ken_t06_contract::boundary`): Start tag byte length and attribute
        /// count caps are enforced before storing attributes.
        #[test]
        fn tag_size_and_attribute_count_limits_fail_closed() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);
            let doc = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &HtmlShellSpec::default(),
                default_limits,
            )
            .expect("render valid doc");

            let mut tight_tag = default_limits;
            tight_tag.max_tag_bytes = 32;
            assert!(matches!(
                extract_carrier_bytes_from_html(&doc.html_bytes, HtmlCarrierProfile::V1, tight_tag),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    ..
                })
            ));

            let mut tight_attrs = default_limits;
            tight_attrs.max_attributes_per_tag = 3;
            assert!(matches!(
                extract_carrier_bytes_from_html(
                    &doc.html_bytes,
                    HtmlCarrierProfile::V1,
                    tight_attrs
                ),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_attributes",
                    ..
                })
            ));
        }

        /// Acceptance (`ken_t06_contract::boundary`): Stream reader bounds, non-UTF-8,
        /// NUL bytes, non-WHATWG whitespace, unsupported profile parsing, and symlinks fail closed.
        #[test]
        fn utf8_nul_non_whatwg_ws_stream_and_symlink_boundaries_fail_closed() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);
            let carrier = encode_carrier_v2(&bundle, default_limits.bundle).expect("encode .ken");
            let doc = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &HtmlShellSpec::default(),
                default_limits,
            )
            .expect("render valid doc");

            // 1. Bounded reader stops immediately on an infinite stream.
            let bounded_reader_limits = HtmlCarrierLimits {
                max_document_bytes: 256,
                ..default_limits
            };
            assert_eq!(
                decode_html_carrier_v2_reader(
                    std::io::repeat(b'A'),
                    HtmlCarrierProfile::V1,
                    bounded_reader_limits
                ),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    limit: 256,
                    actual: 257,
                })
            );

            // 2. Non-UTF-8 and NUL byte documents fail closed.
            assert_eq!(
                extract_carrier_bytes_from_html(
                    &[0xFF, 0xFE, b'<', b'h', b't', b'm', b'l', b'>'],
                    HtmlCarrierProfile::V1,
                    default_limits
                ),
                Err(HtmlCarrierError::InvalidUtf8)
            );
            let mut with_nul = doc.html_bytes.clone();
            with_nul.insert(10, 0x00);
            assert!(matches!(
                extract_carrier_bytes_from_html(&with_nul, HtmlCarrierProfile::V1, default_limits),
                Err(HtmlCarrierError::MalformedHtml { .. })
            ));

            // 3. Unsupported profile parse fails closed.
            assert_eq!(
                HtmlCarrierProfile::parse("ken.html-carrier/v99"),
                Err(HtmlCarrierError::UnsupportedProfile {
                    found: "ken.html-carrier/v99".to_owned(),
                    expected: HTML_CARRIER_PROFILE_V1,
                })
            );

            // 4. Non-WHATWG whitespace (vertical tab \x0b, U+00A0 NBSP) inside base64 is rejected.
            let b64 = oracle_encode_base64(&carrier);
            for (label, bad_ws) in [("vtab", "\x0b"), ("nbsp", "\u{00A0}")] {
                let bad_html = format!(
                    "<!DOCTYPE html><html><body><script id=\"{id}\" type=\"{mime}\" {pattr}=\"{prof}\" {eattr}=\"{enc}\">{a}{bad_ws}{b}</script></body></html>",
                    id = HTML_PAYLOAD_ELEMENT_ID,
                    mime = HTML_PAYLOAD_MIME_TYPE,
                    pattr = HTML_PAYLOAD_PROFILE_ATTR,
                    prof = HTML_CARRIER_PROFILE_V1,
                    eattr = HTML_PAYLOAD_ENCODING_ATTR,
                    enc = HTML_PAYLOAD_ENCODING_BASE64,
                    a = &b64[..8],
                    b = &b64[8..],
                );
                assert!(
                    matches!(
                        extract_carrier_bytes_from_html(
                            bad_html.as_bytes(),
                            HtmlCarrierProfile::V1,
                            default_limits
                        ),
                        Err(HtmlCarrierError::InvalidEncoding { .. })
                    ),
                    "non-WHATWG whitespace {label} must fail base64 validation"
                );
            }

            // 5. Symlink path is rejected on both read and write.
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let dir = scratch_dir("html-symlink");
                let real = dir.join("real.html");
                let link = dir.join("link.html");
                fs::write(&real, &doc.html_bytes).expect("write real");
                symlink(&real, &link).expect("create symlink");
                assert!(matches!(
                    read_html_carrier_v2_from_path(&link, HtmlCarrierProfile::V1, default_limits),
                    Err(HtmlCarrierError::AmbiguousHtml { .. })
                ));
                assert!(matches!(
                    write_html_carrier_v2_to_path(
                        &bundle,
                        HtmlCarrierProfile::V1,
                        &HtmlShellSpec::default(),
                        &link,
                        default_limits
                    ),
                    Err(HtmlCarrierError::AmbiguousHtml { .. })
                ));
                fs::remove_dir_all(&dir).expect("cleanup symlink dir");
            }
        }

        /// Fuzz & stress (`T06`): Compare native extractor against independent browser
        /// DOM oracle across all 24 attribute permutations, all 3 quoting styles, and all 5
        /// WHATWG ASCII whitespace characters (360 exhaustive combinations).
        #[test]
        fn fuzz_attribute_order_quoting_and_whitespace_match_browser_oracle() {
            let limits = HtmlCarrierLimits::default();
            let ws_tokens = [" ", "\t", "\n", "\r\n", "\x0c"];
            let base_bundle = export_sample_baseline(limits.bundle);
            let base_carrier = encode_carrier_v2(&base_bundle, limits.bundle).expect("encode");
            let base_b64 = oracle_encode_base64(&base_carrier);

            let mut checked_cases = 0usize;
            for perm_idx in 0usize..24 {
                for quote_style in 0usize..3 {
                    for (ws_idx, ws) in ws_tokens.iter().enumerate() {
                        let tag = build_permuted_script_tag(perm_idx, quote_style, ws);
                        let split = ((perm_idx + 1) * 17) % (base_b64.len() - 1) + 1;
                        let payload =
                            format!("{ws}{}{ws}{}{ws}", &base_b64[..split], &base_b64[split..]);
                        let html = format!(
                            "<!DOCTYPE html><html><body><!-- decoy <script id=\"ken-investigation-payload\">XXXX</script> -->{tag}{payload}</script></body></html>"
                        );

                        let native = extract_carrier_bytes_from_html(
                            html.as_bytes(),
                            HtmlCarrierProfile::V1,
                            limits,
                        )
                        .unwrap_or_else(|e| {
                            panic!(
                                "native failed (perm={perm_idx}, quote={quote_style}, ws={ws_idx}): {e:?}"
                            )
                        });
                        let browser = browser_dom_oracle::browser_select_and_decode(&html)
                            .unwrap_or_else(|e| {
                                panic!(
                                    "browser oracle failed (perm={perm_idx}, quote={quote_style}, ws={ws_idx}): {e}"
                                )
                            });
                        assert_eq!(native.carrier_bytes, base_carrier);
                        assert_eq!(browser, base_carrier);
                        checked_cases += 1;
                    }
                }
            }
            assert_eq!(checked_cases, 360);
        }

        /// Fuzz & stress (`T06`): Seeded stress over randomized binary payloads and exact
        /// decoded/encoded/document size boundaries.
        #[test]
        fn fuzz_seeded_payload_sizes_and_exact_maximum_boundaries_match_browser_oracle() {
            const SEED: u64 = 0x5430_365F_4655_5A5A; // "T06_FUZZ"
            let mut rng = SeededRng::new(SEED);
            let limits = HtmlCarrierLimits::default();
            let ws_tokens = [" ", "\t", "\n", "\r\n", "\x0c"];

            for iter in 0usize..64 {
                let extra_len = if iter == 63 {
                    4096
                } else {
                    rng.next_usize(512)
                };
                let extra_bytes = rng.fill_bytes(extra_len);
                let mut inputs = baseline_entry_inputs(b"{\"factId\":\"fuzz\"}\n".to_vec());
                inputs.push(BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::Auxiliary,
                    path: "aux/fuzz.bin".to_owned(),
                    bytes: extra_bytes,
                });
                let bundle = export_bundle_v2(BundleKindV2::Baseline, None, inputs, limits.bundle)
                    .expect("export fuzz bundle");
                let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
                let b64 = oracle_encode_base64(&carrier);

                let ws = ws_tokens[rng.next_usize(ws_tokens.len())];
                let html = format!(
                    "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{ws}{b64}{ws}</script></body></html>"
                );
                let exact_limits = HtmlCarrierLimits {
                    bundle: BundleLimitsV2 {
                        max_carrier_bytes: carrier.len(),
                        ..limits.bundle
                    },
                    max_document_bytes: html.len(),
                    max_encoded_payload_bytes: b64.len() + ws.len() * 2,
                    max_decoded_bytes: carrier.len(),
                    max_attributes_per_tag: 8,
                    max_tag_bytes: 512,
                };
                let native = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    exact_limits,
                )
                .unwrap_or_else(|e| panic!("seed={SEED:#x} iter={iter} exact limit failed: {e:?}"));
                let browser =
                    browser_dom_oracle::browser_select_and_decode(&html).unwrap_or_else(|e| {
                        panic!("seed={SEED:#x} iter={iter} browser oracle failed: {e}")
                    });
                assert_eq!(native.carrier_bytes, carrier, "seed={SEED:#x} iter={iter}");
                assert_eq!(browser, carrier, "seed={SEED:#x} iter={iter}");

                let mut over = exact_limits;
                over.max_decoded_bytes = carrier.len() - 1;
                assert!(
                    matches!(
                        extract_carrier_bytes_from_html(
                            html.as_bytes(),
                            HtmlCarrierProfile::V1,
                            over
                        ),
                        Err(HtmlCarrierError::LimitExceeded {
                            kind: "decoded_payload_bytes",
                            ..
                        })
                    ),
                    "seed={SEED:#x} iter={iter} decoded overflow must fail"
                );
            }
        }

        fn build_permuted_script_tag(perm_idx: usize, quote_style: usize, ws: &str) -> String {
            let mut attrs = [
                ("id", HTML_PAYLOAD_ELEMENT_ID),
                ("type", HTML_PAYLOAD_MIME_TYPE),
                (HTML_PAYLOAD_PROFILE_ATTR, HTML_CARRIER_PROFILE_V1),
                (HTML_PAYLOAD_ENCODING_ATTR, HTML_PAYLOAD_ENCODING_BASE64),
            ];
            let mut rem = perm_idx;
            for i in (1..attrs.len()).rev() {
                let j = rem % (i + 1);
                rem /= i + 1;
                attrs.swap(i, j);
            }
            let mut tag = String::from("<script");
            for (k, v) in attrs {
                tag.push_str(ws);
                tag.push_str(k);
                match quote_style {
                    0 => {
                        tag.push_str("=\"");
                        tag.push_str(v);
                        tag.push('"');
                    }
                    1 => {
                        tag.push_str(" = '");
                        tag.push_str(v);
                        tag.push('\'');
                    }
                    _ => {
                        tag.push('=');
                        tag.push_str(v);
                    }
                }
            }
            tag.push('>');
            tag
        }

        /// Fuzz & stress (`T06`): Any duplicate payload ID (on any tag, before or after)
        /// and any truncated base64 prefix always fails closed in the native extractor.
        #[test]
        fn fuzz_duplicate_ids_and_truncations_always_fail_closed() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);

            let decoy_tags = [
                "div", "span", "p", "section", "article", "meta", "template", "noscript", "script",
                "svg", "math",
            ];
            for decoy_tag in decoy_tags {
                for place_before in [true, false] {
                    let decoy = match decoy_tag {
                        "meta" => {
                            format!("<meta id=\"{HTML_PAYLOAD_ELEMENT_ID}\" content=\"decoy\">")
                        }
                        "script" => format!(
                            "<script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script>"
                        ),
                        _ => format!(
                            "<{decoy_tag} id=\"{HTML_PAYLOAD_ELEMENT_ID}\">decoy</{decoy_tag}>"
                        ),
                    };
                    let real = format!(
                        "<script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script>"
                    );
                    let html = if place_before {
                        format!("<!DOCTYPE html><html><body>{decoy}{real}</body></html>")
                    } else {
                        format!("<!DOCTYPE html><html><body>{real}{decoy}</body></html>")
                    };

                    let res = extract_carrier_bytes_from_html(
                        html.as_bytes(),
                        HtmlCarrierProfile::V1,
                        limits,
                    );
                    assert!(
                        matches!(
                            res,
                            Err(HtmlCarrierError::DuplicatePayloadId { .. }
                                | HtmlCarrierError::DuplicatePayload { .. }
                                | HtmlCarrierError::AmbiguousHtml { .. })
                        ),
                        "duplicate id on <{decoy_tag}> (before={place_before}) must fail closed, got {res:?}"
                    );
                }
            }

            // Every truncated base64 prefix of the valid carrier fails closed.
            for cut in (1..b64.len()).step_by(13) {
                let truncated = &b64[..cut];
                let html = format!(
                    "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{truncated}</script></body></html>"
                );
                let res = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                );
                assert!(
                    res.is_err(),
                    "truncated base64 at offset {cut} (len={}) must fail",
                    b64.len()
                );
                if cut % 4 != 0 {
                    assert!(
                        matches!(res, Err(HtmlCarrierError::TruncatedEncoding { .. })),
                        "non-multiple-of-4 truncation at {cut} must report TruncatedEncoding, got {res:?}"
                    );
                }
            }
        }

        fn valid_payload_script(b64: &str) -> String {
            format!(
                "<script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script>"
            )
        }

        /// Regression (`G-1`): End tags with trailing non-WHATWG-whitespace tokens
        /// (including quote-smuggled `>` in `</div ...>`, non-payload `</script ...>`,
        /// and rawtext/RCDATA `</style ...>`/`</textarea ...>`) must fail closed as
        /// `AmbiguousHtml`, while end tags with only WHATWG whitespace continue to pass.
        #[test]
        fn end_tags_with_trailing_tokens_or_quoted_gt_fail_as_ambiguous_html() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let payload = valid_payload_script(&b64);

            let rejected_cases = [
                (
                    "div_end_tag_quote_smuggled_payload",
                    format!("<!DOCTYPE html><html><body><div></div x='>{payload}'></body></html>"),
                ),
                (
                    "div_end_tag_trailing_slash",
                    format!("<!DOCTYPE html><html><body><div></div/>{payload}</body></html>"),
                ),
                (
                    "div_end_tag_trailing_attr",
                    format!(
                        "<!DOCTYPE html><html><body><div></div foo=\"bar\">{payload}</body></html>"
                    ),
                ),
                (
                    "non_payload_script_end_tag_quote_smuggled_payload",
                    format!(
                        "<!DOCTYPE html><html><body><script>var x = 1;</script x='>{payload}'></body></html>"
                    ),
                ),
                (
                    "non_payload_script_end_tag_trailing_slash",
                    format!(
                        "<!DOCTYPE html><html><body><script>var x = 1;</script/>{payload}</body></html>"
                    ),
                ),
                (
                    "rawtext_style_end_tag_quote_smuggled_payload",
                    format!(
                        "<!DOCTYPE html><html><body><style>body{{}}</style x='>{payload}'></body></html>"
                    ),
                ),
                (
                    "rcdata_textarea_end_tag_trailing_slash",
                    format!(
                        "<!DOCTYPE html><html><body><textarea>hello</textarea/>{payload}</body></html>"
                    ),
                ),
            ];

            for (label, html) in rejected_cases {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }

            // Positive control: WHATWG ASCII whitespace before '>' in end tags still passes.
            let benign = format!(
                "<!DOCTYPE html><html><head><style>body{{}}</style \t\n\x0c\r></head><body><script>var x = 1;</script \t><div>ok</div\r\n >{payload}</body></html>"
            );
            let extracted =
                extract_carrier_bytes_from_html(benign.as_bytes(), HtmlCarrierProfile::V1, limits)
                    .expect("end tags with WHATWG whitespace must pass");
            assert_eq!(extracted.carrier_bytes, carrier);
        }

        /// Regression (`G-2`): `<noscript>` RAWTEXT vs HTML scripting-toggle polyglots
        /// (nested `<script>`, rawtext/RCDATA tags, nested ambiguous containers, or
        /// raw tag spans containing `</noscript`) must fail closed as `AmbiguousHtml`,
        /// while benign `<noscript><p>...</p></noscript>` continues to pass.
        #[test]
        fn noscript_rawtext_polyglots_fail_while_benign_noscript_passes() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let payload = valid_payload_script(&b64);

            let mut rejected_cases = vec![
                (
                    "noscript_style_polyglot",
                    format!(
                        "<!DOCTYPE html><html><body><noscript><style></noscript>{payload}</style></noscript></body></html>"
                    ),
                ),
                (
                    "noscript_attr_closing_noscript_polyglot",
                    format!(
                        "<!DOCTYPE html><html><body><noscript><a title=\"</noscript>{payload}\"></a></noscript></body></html>"
                    ),
                ),
                (
                    "noscript_attr_closing_noscript_mixed_case",
                    format!(
                        "<!DOCTYPE html><html><body><noscript><span data-x=\"</NoScRiPt>\"></span></noscript>{payload}</body></html>"
                    ),
                ),
                (
                    "noscript_non_payload_script",
                    format!(
                        "<!DOCTYPE html><html><body><noscript><script>alert(1)</script></noscript>{payload}</body></html>"
                    ),
                ),
                (
                    "noscript_pi_containing_closing_noscript",
                    format!(
                        "<!DOCTYPE html><html><body><noscript><? </noscript> ?></noscript>{payload}</body></html>"
                    ),
                ),
            ];

            for forbidden_tag in [
                "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript",
                "template", "svg", "math",
            ] {
                rejected_cases.push((
                    forbidden_tag,
                    format!(
                        "<!DOCTYPE html><html><body><noscript><{forbidden_tag}>x</{forbidden_tag}></noscript>{payload}</body></html>"
                    ),
                ));
            }

            for (label, html) in rejected_cases {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("noscript case {label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "noscript case {label} must return AmbiguousHtml, got {err:?}"
                );
            }

            // Positive control: benign <noscript><p>...</p></noscript> still passes.
            let benign = format!(
                "<!DOCTYPE html><html><body><noscript><p class=\"note\">Static fallback.</p></noscript>{payload}</body></html>"
            );
            let extracted =
                extract_carrier_bytes_from_html(benign.as_bytes(), HtmlCarrierProfile::V1, limits)
                    .expect("benign <noscript><p>...</p></noscript> must pass");
            assert_eq!(extracted.carrier_bytes, carrier);
        }

        const FORBIDDEN_FOREIGN_TAGS: &[&str] = &[
            // WHATWG foreign-content breakout tags
            "b",
            "big",
            "blockquote",
            "body",
            "br",
            "center",
            "code",
            "dd",
            "div",
            "dl",
            "dt",
            "em",
            "embed",
            "font",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "head",
            "hr",
            "i",
            "img",
            "li",
            "listing",
            "menu",
            "meta",
            "nobr",
            "ol",
            "p",
            "pre",
            "ruby",
            "s",
            "small",
            "span",
            "strong",
            "strike",
            "sub",
            "sup",
            "table",
            "tt",
            "u",
            "ul",
            "var",
            // HTML/MathML integration points
            "foreignObject",
            "desc",
            "title",
            "annotation-xml",
            "mi",
            "mo",
            "mn",
            "ms",
            "mtext",
            // Rawtext / RCDATA / container tags
            "style",
            "textarea",
            "xmp",
            "iframe",
            "noembed",
            "noframes",
            "noscript",
            "template",
        ];

        /// Regression (`G-3`): Foreign `<svg>`/`<math>` breakout tags, HTML/MathML
        /// integration points, rawtext/RCDATA/container tags, and cross-namespace
        /// end-tag spoofing must fail closed as `AmbiguousHtml`, while benign `<svg>`
        /// graphics continue to pass.
        #[test]
        fn foreign_svg_and_math_breakout_integration_and_rawtext_tags_fail_while_benign_svg_passes()
        {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let payload = valid_payload_script(&b64);

            let polyglots = [
                (
                    "svg_p_breakout_style_polyglot",
                    format!(
                        "<!DOCTYPE html><html><body><svg><p><style></svg>{payload}</style></body></html>"
                    ),
                ),
                (
                    "svg_foreignobject_style_polyglot",
                    format!(
                        "<!DOCTYPE html><html><body><svg><foreignObject><style></svg>{payload}</style></foreignObject></svg></body></html>"
                    ),
                ),
                (
                    "svg_mismatched_math_end_tag",
                    format!("<!DOCTYPE html><html><body><svg></math>{payload}</svg></body></html>"),
                ),
                (
                    "math_mismatched_svg_end_tag",
                    format!(
                        "<!DOCTYPE html><html><body><math></svg>{payload}</math></body></html>"
                    ),
                ),
                (
                    "svg_p_end_tag_breakout",
                    format!("<!DOCTYPE html><html><body><svg></p>{payload}</svg></body></html>"),
                ),
                (
                    "svg_br_end_tag_breakout",
                    format!("<!DOCTYPE html><html><body><svg></br>{payload}</svg></body></html>"),
                ),
            ];
            for (label, html) in polyglots {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }

            for container in ["svg", "math"] {
                for tag in FORBIDDEN_FOREIGN_TAGS {
                    let html = format!(
                        "<!DOCTYPE html><html><body><{container}><{tag}></{tag}></{container}>{payload}</body></html>"
                    );
                    let err = extract_carrier_bytes_from_html(
                        html.as_bytes(),
                        HtmlCarrierProfile::V1,
                        limits,
                    )
                    .expect_err(&format!("<{container}><{tag}> must fail closed"));
                    assert!(
                        matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                        "<{container}><{tag}> must return AmbiguousHtml, got {err:?}"
                    );
                }
            }

            // Positive control: benign <svg viewBox="..."><path .../></svg> passes.
            let benign = format!(
                "<!DOCTYPE html><html><body><svg viewBox=\"0 0 24 24\"><g><path d=\"M0 0L24 24\"/><circle cx=\"5\" cy=\"5\" r=\"2\"/></g></svg>{payload}</body></html>"
            );
            let extracted =
                extract_carrier_bytes_from_html(benign.as_bytes(), HtmlCarrierProfile::V1, limits)
                    .expect("benign <svg> icon must pass");
            assert_eq!(extracted.carrier_bytes, carrier);
        }

        /// Regression (`G-4`): Leading-zero (>16-byte) and semicolon-less decimal/hex
        /// numeric HTML character references are decoded per WHATWG §13.2.5.73-80 so
        /// obfuscated payload markers are rejected as `AmbiguousHtml` without panicking
        /// or overflowing on huge code points.
        #[test]
        fn leading_zero_and_semicolonless_numeric_entities_fail_closed() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let payload = valid_payload_script(&b64);

            let obfuscated_cases = [
                (
                    "leading_zero_decimal_id",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"&#0000000000000000107;en-investigation-payload\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "leading_zero_hex_id",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"&#x00000000000000006b;en-investigation-payload\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "leading_zero_upper_hex_id",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"&#X00000000000000006B;en-investigation-payload\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "semicolonless_decimal_id",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"ken&#45investigation-payload\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "semicolonless_hex_id",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"ken&#x2dinvestigation-payload\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "leading_zero_semicolonless_id_on_decoy_div",
                    format!(
                        "<!DOCTYPE html><html><body><div id=\"ken&#000000000000000045investigation-payload\">decoy</div>{payload}</body></html>"
                    ),
                ),
                (
                    "semicolonless_mime_type",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"application&#47vnd.ken.carrier&#43base64\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "huge_overflow_numeric_entity_in_profile",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"&#99999999999999999999999999999999;\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "zero_numeric_entity_in_profile",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"&#0\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
            ];

            for (label, html) in obfuscated_cases {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }

            // Huge overflow numeric entity on an unrelated non-marker div never panics.
            let benign_huge_entity = format!(
                "<!DOCTYPE html><html><body><div id=\"&#99999999999999999999999999999999;\">ok</div>{payload}</body></html>"
            );
            let extracted = extract_carrier_bytes_from_html(
                benign_huge_entity.as_bytes(),
                HtmlCarrierProfile::V1,
                limits,
            )
            .expect("huge overflow entity on unrelated div must not panic");
            assert_eq!(extracted.carrier_bytes, carrier);
        }

        /// Regression (`G-5`): `<frameset>` drops `<script>` elements in HTML5 browsers
        /// and must be rejected as `AmbiguousHtml`.
        #[test]
        fn frameset_element_rejected_as_ambiguous_html() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let payload = valid_payload_script(&b64);

            for (label, html) in [
                (
                    "frameset_wrapping_payload",
                    format!("<!DOCTYPE html><html><frameset>{payload}</frameset></html>"),
                ),
                (
                    "uppercase_frameset_before_payload",
                    format!(
                        "<!DOCTYPE html><html><FRAMESET cols=\"50%,50%\"></FRAMESET><body>{payload}</body></html>"
                    ),
                ),
            ] {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }
        }

        /// Regression (`G-6`): `render_html_carrier_v2` enforces `limits.max_tag_bytes`
        /// on emitted tags (including `<meta name="ken-shell-version" ...>`), and
        /// `read_html_carrier_v2_from_path` requires a regular file (rejecting
        /// directories, devices, and FIFOs without hanging).
        #[test]
        fn render_enforces_max_tag_bytes_and_read_from_path_requires_regular_file() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);

            // 1. Oversized shell_version exceeds max_tag_bytes during rendering.
            let oversized_shell = HtmlShellSpec {
                shell_version: "v".repeat(default_limits.max_tag_bytes),
                ..HtmlShellSpec::default()
            };
            let err = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &oversized_shell,
                default_limits,
            )
            .expect_err("oversized ken-shell-version meta tag must fail render");
            assert!(
                matches!(
                    err,
                    HtmlCarrierError::LimitExceeded {
                        kind: "html_tag_bytes",
                        ..
                    }
                ),
                "expected LimitExceeded(html_tag_bytes), got {err:?}"
            );

            // 2. Exact tag boundary succeeds on render and round-trips through decode.
            let shell = HtmlShellSpec {
                shell_version: "v".repeat(200),
                ..HtmlShellSpec::default()
            };
            let expected_meta_len = format!(
                "<meta name=\"ken-shell-version\" content=\"{}\">",
                shell.shell_version
            )
            .len();
            let exact_tag_limits = HtmlCarrierLimits {
                max_tag_bytes: expected_meta_len,
                ..default_limits
            };
            let rendered =
                render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &shell, exact_tag_limits)
                    .expect("exact max_tag_bytes boundary must render");
            let decoded = decode_html_carrier_v2(
                &rendered.html_bytes,
                HtmlCarrierProfile::V1,
                exact_tag_limits,
            )
            .expect("exact max_tag_bytes boundary must decode");
            assert_eq!(decoded.bundle, bundle);

            let too_small_by_one = HtmlCarrierLimits {
                max_tag_bytes: expected_meta_len - 1,
                ..default_limits
            };
            assert!(matches!(
                render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &shell, too_small_by_one),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    ..
                })
            ));

            // 3. read_html_carrier_v2_from_path rejects non-regular files (directories,
            //    devices, and FIFOs) fail-closed without blocking.
            let dir = scratch_dir("html-non-regular");
            assert!(matches!(
                read_html_carrier_v2_from_path(&dir, HtmlCarrierProfile::V1, default_limits),
                Err(HtmlCarrierError::Io(_))
            ));

            #[cfg(unix)]
            {
                let dev_null = PathBuf::from("/dev/null");
                assert!(matches!(
                    read_html_carrier_v2_from_path(
                        &dev_null,
                        HtmlCarrierProfile::V1,
                        default_limits
                    ),
                    Err(HtmlCarrierError::Io(_))
                ));

                let fifo_path = dir.join("carrier.fifo");
                let status = std::process::Command::new("mkfifo")
                    .arg(&fifo_path)
                    .status()
                    .expect("spawn mkfifo");
                assert!(status.success(), "mkfifo must succeed");
                assert!(matches!(
                    read_html_carrier_v2_from_path(
                        &fifo_path,
                        HtmlCarrierProfile::V1,
                        default_limits
                    ),
                    Err(HtmlCarrierError::Io(_))
                ));
            }
            fs::remove_dir_all(&dir).expect("cleanup non-regular scratch dir");
        }

        /// Regression (`GB-1`): Leading `=` before an attribute name and WHATWG
        /// illegal attribute-name characters (`"`, `'`, `<`) must fail closed as
        /// `AmbiguousHtml`, eliminating the HTML5 leading-`=` quoted-value polyglot.
        #[test]
        fn leading_equals_and_illegal_attr_name_chars_rejected_as_ambiguous_html() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let decoy = valid_payload_script("AAAA");
            let payload = valid_payload_script(&b64);

            let rejected_cases = [
                (
                    "leading_equals_single_quoted_polyglot",
                    format!(
                        "<!DOCTYPE html><html><body><div ='x>{decoy}<!--'--></div>{payload}</body></html>"
                    ),
                ),
                (
                    "leading_equals_double_quoted_polyglot",
                    format!(
                        "<!DOCTYPE html><html><body><div =\"x>{decoy}<!--\"--></div>{payload}</body></html>"
                    ),
                ),
                (
                    "leading_equals_after_quoted_attr",
                    format!(
                        "<!DOCTYPE html><html><body><div a='1'='x>{decoy}<!--'--></div>{payload}</body></html>"
                    ),
                ),
                (
                    "leading_equals_unquoted",
                    format!("<!DOCTYPE html><html><body><div =foo></div>{payload}</body></html>"),
                ),
                (
                    "double_quote_start_attr_name",
                    format!("<!DOCTYPE html><html><body><div \"x></div>{payload}</body></html>"),
                ),
                (
                    "single_quote_start_attr_name",
                    format!("<!DOCTYPE html><html><body><div 'x></div>{payload}</body></html>"),
                ),
                (
                    "lt_start_attr_name",
                    format!("<!DOCTYPE html><html><body><div <x></div>{payload}</body></html>"),
                ),
                (
                    "double_quote_mid_attr_name",
                    format!(
                        "<!DOCTYPE html><html><body><div a\"b=\"c\"></div>{payload}</body></html>"
                    ),
                ),
                (
                    "single_quote_mid_attr_name",
                    format!(
                        "<!DOCTYPE html><html><body><div a'b=\"c\"></div>{payload}</body></html>"
                    ),
                ),
                (
                    "lt_mid_attr_name",
                    format!(
                        "<!DOCTYPE html><html><body><div a<b=\"c\"></div>{payload}</body></html>"
                    ),
                ),
            ];

            for (label, html) in rejected_cases {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }

            // Positive control: '=' inside quoted attribute values remains valid.
            let benign = format!(
                "<!DOCTYPE html><html><body><div data-expr=\"a=b\" data-q='c=d'>ok</div>{payload}</body></html>"
            );
            let extracted =
                extract_carrier_bytes_from_html(benign.as_bytes(), HtmlCarrierProfile::V1, limits)
                    .expect("quoted '=' attribute values must pass");
            assert_eq!(extracted.carrier_bytes, carrier);
        }

        /// Regression (`GB-2`): `<select>` enters a WHATWG HTML5 insertion mode that
        /// ignores rawtext/RCDATA tags (`<xmp>`, `<style>`, `<title>`, `<iframe>`,
        /// `<noembed>`, `<noframes>`) while inserting `<script>`; it must be rejected
        /// as `AmbiguousHtml`.
        #[test]
        fn select_element_rejected_as_ambiguous_html() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let decoy = valid_payload_script("AAAA");
            let payload = valid_payload_script(&b64);

            for raw_tag in ["xmp", "style", "title", "iframe", "noembed", "noframes"] {
                let html = format!(
                    "<!DOCTYPE html><html><body><select><{raw_tag}>{decoy}</{raw_tag}></select>{payload}</body></html>"
                );
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("<select><{raw_tag}> polyglot must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "<select><{raw_tag}> must return AmbiguousHtml, got {err:?}"
                );
            }

            let uppercase = format!(
                "<!DOCTYPE html><html><body><SELECT><option>1</option></SELECT>{payload}</body></html>"
            );
            let err = extract_carrier_bytes_from_html(
                uppercase.as_bytes(),
                HtmlCarrierProfile::V1,
                limits,
            )
            .expect_err("uppercase <SELECT> must fail closed");
            assert!(
                matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                "uppercase <SELECT> must return AmbiguousHtml, got {err:?}"
            );
        }

        /// Regression (`GB-3`): `write_html_carrier_v2_to_path` rejects non-regular
        /// files (directories, devices, FIFOs) without blocking and rejects symlinks
        /// without touching their target.
        #[test]
        fn write_to_path_rejects_non_regular_files_without_blocking() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);
            let shell = HtmlShellSpec::default();
            let dir = scratch_dir("html-write-non-regular");

            // 1. Directory path fails closed.
            assert!(matches!(
                write_html_carrier_v2_to_path(
                    &bundle,
                    HtmlCarrierProfile::V1,
                    &shell,
                    &dir,
                    default_limits
                ),
                Err(HtmlCarrierError::Io(_))
            ));

            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;

                // 2. Character device (/dev/null) fails closed.
                let dev_null = PathBuf::from("/dev/null");
                assert!(matches!(
                    write_html_carrier_v2_to_path(
                        &bundle,
                        HtmlCarrierProfile::V1,
                        &shell,
                        &dev_null,
                        default_limits
                    ),
                    Err(HtmlCarrierError::Io(_))
                ));

                // 3. FIFO fails closed without blocking on open(O_WRONLY).
                let fifo_path = dir.join("carrier.fifo");
                let status = std::process::Command::new("mkfifo")
                    .arg(&fifo_path)
                    .status()
                    .expect("spawn mkfifo");
                assert!(status.success(), "mkfifo must succeed");
                assert!(matches!(
                    write_html_carrier_v2_to_path(
                        &bundle,
                        HtmlCarrierProfile::V1,
                        &shell,
                        &fifo_path,
                        default_limits
                    ),
                    Err(HtmlCarrierError::Io(_))
                ));

                // 4. Symlink fails closed with AmbiguousHtml and leaves target unmodified.
                let target = dir.join("target.html");
                let link = dir.join("link.html");
                fs::write(&target, b"sentinel").expect("write sentinel");
                symlink(&target, &link).expect("create symlink");
                assert!(matches!(
                    write_html_carrier_v2_to_path(
                        &bundle,
                        HtmlCarrierProfile::V1,
                        &shell,
                        &link,
                        default_limits
                    ),
                    Err(HtmlCarrierError::AmbiguousHtml { .. })
                ));
                assert_eq!(fs::read(&target).expect("read sentinel"), b"sentinel");
            }

            // 5. Regular file creation and overwrite both succeed and round-trip.
            let out_path = dir.join("nested").join("carrier.html");
            let doc1 = write_html_carrier_v2_to_path(
                &bundle,
                HtmlCarrierProfile::V1,
                &shell,
                &out_path,
                default_limits,
            )
            .expect("write new regular file");
            let doc2 = write_html_carrier_v2_to_path(
                &bundle,
                HtmlCarrierProfile::V1,
                &shell,
                &out_path,
                default_limits,
            )
            .expect("overwrite existing regular file");
            assert_eq!(doc1, doc2);
            let reloaded =
                read_html_carrier_v2_from_path(&out_path, HtmlCarrierProfile::V1, default_limits)
                    .expect("read written carrier");
            assert_eq!(reloaded.bundle, bundle);

            fs::remove_dir_all(&dir).expect("cleanup write non-regular scratch dir");
        }

        /// Regression (`GB-5`): Named whitespace entities `&Tab;` and `&NewLine;` are
        /// decoded during payload marker inspection so entity-obfuscated markers fail
        /// closed as `AmbiguousHtml`, while benign uses on unrelated elements pass.
        #[test]
        fn named_tab_and_newline_entities_rejected_as_ambiguous_html() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let payload = valid_payload_script(&b64);

            let obfuscated_cases = [
                (
                    "tab_entity_decoy_mime_type",
                    format!(
                        "<!DOCTYPE html><html><body><script type=\"&Tab;{HTML_PAYLOAD_MIME_TYPE}\">AAAA</script>{payload}</body></html>"
                    ),
                ),
                (
                    "newline_entity_decoy_mime_type",
                    format!(
                        "<!DOCTYPE html><html><body><script type=\"&NewLine;{HTML_PAYLOAD_MIME_TYPE}\">AAAA</script>{payload}</body></html>"
                    ),
                ),
                (
                    "tab_entity_payload_mime_type",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"&Tab;{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "newline_entity_payload_mime_type",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"&NewLine;{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "tab_entity_profile_attr",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"&Tab;{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
                (
                    "newline_entity_encoding_attr",
                    format!(
                        "<!DOCTYPE html><html><body><script id=\"{HTML_PAYLOAD_ELEMENT_ID}\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"&NewLine;{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
                    ),
                ),
            ];

            for (label, html) in obfuscated_cases {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }

            // Positive control: &Tab; / &NewLine; on non-marker elements still pass.
            let benign = format!(
                "<!DOCTYPE html><html><body><div title=\"&Tab;ok&NewLine;\">ok</div>{payload}</body></html>"
            );
            let extracted =
                extract_carrier_bytes_from_html(benign.as_bytes(), HtmlCarrierProfile::V1, limits)
                    .expect("benign &Tab;/&NewLine; on non-marker attribute must pass");
            assert_eq!(extracted.carrier_bytes, carrier);
        }

        /// Regression (`GB-5`): `render_html_carrier_v2` enforces
        /// `limits.max_attributes_per_tag >= 4` so any rendered document always
        /// satisfies `decode_html_carrier_v2` under identical limits.
        #[test]
        fn render_enforces_max_attributes_per_tag_consistent_with_decode() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);
            let shell = HtmlShellSpec::default();

            for cap in [0usize, 1, 2, 3] {
                let tight_limits = HtmlCarrierLimits {
                    max_attributes_per_tag: cap,
                    ..default_limits
                };
                let err =
                    render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &shell, tight_limits)
                        .expect_err(&format!("max_attributes_per_tag={cap} must fail render"));
                assert_eq!(
                    err,
                    HtmlCarrierError::LimitExceeded {
                        kind: "html_tag_attributes",
                        limit: cap,
                        actual: 4,
                    }
                );
            }

            let exact_limits = HtmlCarrierLimits {
                max_attributes_per_tag: 4,
                ..default_limits
            };
            let rendered =
                render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &shell, exact_limits)
                    .expect("max_attributes_per_tag=4 must render");
            let decoded =
                decode_html_carrier_v2(&rendered.html_bytes, HtmlCarrierProfile::V1, exact_limits)
                    .expect("max_attributes_per_tag=4 must decode with identical limits");
            assert_eq!(decoded.bundle, bundle);
        }

        /// Regression (`CR-1`): `render_html_carrier_v2` enforces `max_document_bytes`
        /// using bounded pre-allocation length checks so oversized escaped shell fields
        /// fail fast without allocating an 80+ MiB escaped string.
        #[test]
        fn render_enforces_document_limit_before_allocating_escaped_shell() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);
            let tight_doc_limits = HtmlCarrierLimits {
                max_document_bytes: 65_536,
                ..default_limits
            };

            // 1. 16 MiB of '&' in title with 64 KiB document cap fails without 80 MiB escape.
            let huge_title_shell = HtmlShellSpec {
                title: "&".repeat(16 * 1024 * 1024),
                ..HtmlShellSpec::default()
            };
            let err = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &huge_title_shell,
                tight_doc_limits,
            )
            .expect_err("16 MiB '&' title must fail max_document_bytes");
            match err {
                HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    limit: 65_536,
                    actual,
                } => {
                    assert!(actual > 65_536);
                    assert!(
                        actual < 20 * 1024 * 1024,
                        "expected pre-escape rejection without 80 MiB escape, got actual={actual}"
                    );
                }
                other => panic!("unexpected error for huge title: {other:?}"),
            }

            // 2. 20 KiB of '&' in title / '<' in summary (fits raw, overflows escaped) stops at budget.
            for (label, shell) in [
                (
                    "expanding_title",
                    HtmlShellSpec {
                        title: "&".repeat(20_000),
                        ..HtmlShellSpec::default()
                    },
                ),
                (
                    "expanding_summary",
                    HtmlShellSpec {
                        static_summary: "<".repeat(20_000),
                        ..HtmlShellSpec::default()
                    },
                ),
            ] {
                let err = render_html_carrier_v2(
                    &bundle,
                    HtmlCarrierProfile::V1,
                    &shell,
                    tight_doc_limits,
                )
                .expect_err(&format!("{label} must fail max_document_bytes"));
                match err {
                    HtmlCarrierError::LimitExceeded {
                        kind: "html_document_bytes",
                        limit: 65_536,
                        actual,
                    } => assert!(
                        (65_537..=65_542).contains(&actual),
                        "{label}: expected bounded early-stop escape check near 65536, got actual={actual}"
                    ),
                    other => panic!("{label}: unexpected error {other:?}"),
                }
            }
        }

        /// Regression (`CR-1`): Exact `max_document_bytes` boundary with escaped shell
        /// characters renders and round-trips cleanly while `exact - 1` fails closed.
        #[test]
        fn render_exact_document_limit_with_escaped_shell_roundtrips() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);
            let escaped_shell = HtmlShellSpec {
                title: "A & B < C > D".to_owned(),
                shell_version: "v1\"'&<>".to_owned(),
                static_summary: "Summary & <details>".to_owned(),
            };
            let rendered = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &escaped_shell,
                default_limits,
            )
            .expect("escaped shell renders under default limits");
            let exact_doc_limits = HtmlCarrierLimits {
                max_document_bytes: rendered.html_bytes.len(),
                ..default_limits
            };
            let rendered_exact = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &escaped_shell,
                exact_doc_limits,
            )
            .expect("exact max_document_bytes boundary must render");
            assert_eq!(rendered_exact, rendered);
            let decoded = decode_html_carrier_v2(
                &rendered_exact.html_bytes,
                HtmlCarrierProfile::V1,
                exact_doc_limits,
            )
            .expect("exact max_document_bytes boundary must decode");
            assert_eq!(decoded.bundle, bundle);

            let too_small_by_one = HtmlCarrierLimits {
                max_document_bytes: rendered.html_bytes.len() - 1,
                ..default_limits
            };
            assert!(matches!(
                render_html_carrier_v2(
                    &bundle,
                    HtmlCarrierProfile::V1,
                    &escaped_shell,
                    too_small_by_one
                ),
                Err(HtmlCarrierError::LimitExceeded {
                    kind: "html_document_bytes",
                    ..
                })
            ));
        }

        /// Regression (`CR-1`): `render_html_carrier_v2` enforces `max_tag_bytes` on
        /// escaped `shell_version` attributes before allocating the escaped attribute string.
        #[test]
        fn render_enforces_tag_limit_before_allocating_escaped_shell_version() {
            let default_limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(default_limits.bundle);

            // 5,000 '"' in shell_version (fits raw under 16 KiB max_tag_bytes, 30 KiB escaped)
            // must stop at max_tag_bytes without escaping the full attribute.
            let expand_version_shell = HtmlShellSpec {
                shell_version: "\"".repeat(5_000),
                ..HtmlShellSpec::default()
            };
            let err = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &expand_version_shell,
                default_limits,
            )
            .expect_err("5,000 '\"' shell_version must fail max_tag_bytes when escaped");
            match err {
                HtmlCarrierError::LimitExceeded {
                    kind: "html_tag_bytes",
                    limit,
                    actual,
                } => {
                    assert_eq!(limit, default_limits.max_tag_bytes);
                    assert!(
                        (limit + 1..=limit + 6).contains(&actual),
                        "expected bounded early-stop tag length check near limit {limit}, got actual={actual}"
                    );
                }
                other => panic!("unexpected error for expanding shell_version: {other:?}"),
            }
        }

        /// Regression (`CR-3`): ISO-2022-JP ESC-comment polyglots and non-UTF-8
        /// `<meta charset=...>` declarations fail closed as `AmbiguousHtml` or `DuplicateAttribute`.
        #[test]
        fn iso_2022_jp_and_non_utf8_meta_charset_declarations_fail_closed() {
            let limits = HtmlCarrierLimits::default();
            let bundle_a = export_sample_baseline(limits.bundle);
            let bundle_b = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                baseline_entry_inputs(
                    b"{\"factId\":\"r1\",\"run\":\"run-b\",\"seq\":1,\"val\":99}\n".to_vec(),
                ),
                limits.bundle,
            )
            .expect("export bundle B");
            let carrier_a = encode_carrier_v2(&bundle_a, limits.bundle).expect("encode A");
            let carrier_b = encode_carrier_v2(&bundle_b, limits.bundle).expect("encode B");
            let payload_a = valid_payload_script(&oracle_encode_base64(&carrier_a));
            let payload_b = valid_payload_script(&oracle_encode_base64(&carrier_b));

            let rejected_ambiguous = [
                (
                    "iso_2022_jp_esc_comment_polyglot",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"iso-2022-jp\"></head><body>\x1b$B<!--\x1b(B{payload_a}\x1b$B-->\x1b(B\x1b$B{payload_b}\x1b(B</body></html>"
                    ),
                ),
                (
                    "meta_charset_iso_2022_jp_without_esc",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"iso-2022-jp\"></head><body>{payload_a}</body></html>"
                    ),
                ),
                (
                    "meta_charset_shift_jis",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"shift_jis\"></head><body>{payload_a}</body></html>"
                    ),
                ),
                (
                    "meta_charset_windows_1252",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"windows-1252\"></head><body>{payload_a}</body></html>"
                    ),
                ),
                (
                    "meta_charset_empty",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"\"></head><body>{payload_a}</body></html>"
                    ),
                ),
                (
                    "meta_charset_after_1024_bytes",
                    format!(
                        "<!DOCTYPE html><html><head>{pad}<meta charset=\"iso-2022-jp\"></head><body>{payload_a}</body></html>",
                        pad = " ".repeat(1200)
                    ),
                ),
                (
                    "meta_charset_entity_obfuscated",
                    format!(
                        "<!DOCTYPE html><html><head><meta charset=\"&#x69;so-2022-jp\"></head><body>{payload_a}</body></html>"
                    ),
                ),
            ];

            for (label, html) in rejected_ambiguous {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }

            let dup_charset_html = format!(
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\" charset=\"iso-2022-jp\"></head><body>{payload_a}</body></html>"
            );
            assert!(matches!(
                extract_carrier_bytes_from_html(
                    dup_charset_html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits
                ),
                Err(HtmlCarrierError::DuplicateAttribute { .. })
            ));
        }

        /// Regression (`CR-3`): Non-UTF-8 `<meta http-equiv="Content-Type">` directives
        /// and prescan-window `<meta>` tags smuggled inside `<title>`/`<script>` fail closed.
        #[test]
        fn meta_http_equiv_and_prescan_smuggled_non_utf8_charsets_fail_closed() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let payload = valid_payload_script(&oracle_encode_base64(&carrier));

            let rejected_cases = [
                (
                    "meta_http_equiv_content_type_iso_2022_jp",
                    format!(
                        "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-2022-jp\"></head><body>{payload}</body></html>"
                    ),
                ),
                (
                    "meta_http_equiv_content_type_quoted_charset",
                    format!(
                        "<!DOCTYPE html><html><head><meta http-equiv=\"content-type\" content=\"text/html; charset='shift_jis'\"></head><body>{payload}</body></html>"
                    ),
                ),
                (
                    "meta_http_equiv_second_non_utf8_charset",
                    format!(
                        "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8; charset=iso-2022-jp\"></head><body>{payload}</body></html>"
                    ),
                ),
                (
                    "meta_http_equiv_empty_charset",
                    format!(
                        "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=\"></head><body>{payload}</body></html>"
                    ),
                ),
                (
                    "meta_charset_smuggled_in_title_prescan",
                    format!(
                        "<!DOCTYPE html><html><head><title><meta charset=\"iso-2022-jp\"></title></head><body>{payload}</body></html>"
                    ),
                ),
                (
                    "meta_charset_smuggled_in_script_prescan",
                    format!(
                        "<!DOCTYPE html><html><head><script>var s = '<meta charset=\"shift_jis\">';</script></head><body>{payload}</body></html>"
                    ),
                ),
            ];

            for (label, html) in rejected_cases {
                let err = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .expect_err(&format!("{label} must fail closed"));
                assert!(
                    matches!(err, HtmlCarrierError::AmbiguousHtml { .. }),
                    "{label} must return AmbiguousHtml, got {err:?}"
                );
            }
        }

        /// Regression (`CR-3`): Raw `0x1B` (ESC) bytes fail closed during extraction
        /// and rendering, while explicit UTF-8 `<meta>` charset declarations and
        /// commented-out `<meta>` declarations continue to pass.
        #[test]
        fn escape_bytes_rejected_while_utf8_meta_charset_declarations_pass() {
            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let payload = valid_payload_script(&oracle_encode_base64(&carrier));

            let raw_esc_html = format!("<!DOCTYPE html><html><body>\x1b(B{payload}</body></html>");
            assert!(matches!(
                extract_carrier_bytes_from_html(
                    raw_esc_html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits
                ),
                Err(HtmlCarrierError::AmbiguousHtml { .. })
            ));

            let esc_shell = HtmlShellSpec {
                title: "Bad \x1b$B title".to_owned(),
                ..HtmlShellSpec::default()
            };
            assert!(matches!(
                render_html_carrier_v2(&bundle, HtmlCarrierProfile::V1, &esc_shell, limits),
                Err(HtmlCarrierError::AmbiguousHtml { .. })
            ));

            let valid_cases = [
                format!(
                    "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body>{payload}</body></html>"
                ),
                format!(
                    "<!DOCTYPE html><html><head><meta charset=\" UTF-8 \"></head><body>{payload}</body></html>"
                ),
                format!(
                    "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\"></head><body>{payload}</body></html>"
                ),
                format!(
                    "<!DOCTYPE html><html><head><meta http-equiv=\"Content-Type\" content=\"text/html\"></head><body>{payload}</body></html>"
                ),
                format!(
                    "<!DOCTYPE html><html><head><!-- <meta charset=\"iso-2022-jp\"> --><meta charset=\"utf-8\"></head><body>{payload}</body></html>"
                ),
            ];
            for (idx, html) in valid_cases.iter().enumerate() {
                let extracted = extract_carrier_bytes_from_html(
                    html.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits,
                )
                .unwrap_or_else(|e| panic!("valid charset case {idx} failed: {e:?}"));
                assert_eq!(extracted.carrier_bytes, carrier);
            }
        }

        /// Regression (`CR-4`): Named character-reference lookup bounds its semicolon
        /// search to the first 17 bytes so repeated `&` attributes scale linearly
        /// (no quadratic `DoS`) and remain safe when multi-byte UTF-8 straddles byte 17.
        #[test]
        fn repeated_ampersands_without_semicolon_stay_linear_and_utf8_boundary_safe() {
            use std::time::Instant;

            let limits = HtmlCarrierLimits::default();
            let bundle = export_sample_baseline(limits.bundle);
            let carrier = encode_carrier_v2(&bundle, limits.bundle).expect("encode .ken");
            let b64 = oracle_encode_base64(&carrier);
            let payload = valid_payload_script(&b64);

            // 1. Same-run linear-scaling check with identical total '&' count (200,000 '&'):
            //    - short_html: 800 tags x    250 '&' (200,000 '&' total)
            //    - long_html:    1 tag  x 200,000 '&' (200,000 '&' total)
            //    Under an O(L^2) semicolon search, long_html scans 800x more bytes (~20 GB)
            //    than short_html (~25 MB); under a 17-byte bounded search, both scan ~3.4 MB.
            let scaling_limits = HtmlCarrierLimits {
                max_tag_bytes: 256 * 1024,
                ..limits
            };
            let short_tag = format!("<div id=\"{}\"></div>", "&".repeat(250));
            let mut short_html = String::from("<!DOCTYPE html><html><body>");
            for _ in 0..800 {
                short_html.push_str(&short_tag);
            }
            short_html.push_str(&payload);
            short_html.push_str("</body></html>");

            let long_html = format!(
                "<!DOCTYPE html><html><body><div id=\"{}\"></div>{payload}</body></html>",
                "&".repeat(200_000)
            );

            let t0 = Instant::now();
            let short_extracted = extract_carrier_bytes_from_html(
                short_html.as_bytes(),
                HtmlCarrierProfile::V1,
                scaling_limits,
            )
            .expect("short repeated '&' attributes must extract cleanly");
            let short_elapsed = t0.elapsed();
            assert_eq!(short_extracted.carrier_bytes, carrier);

            let t1 = Instant::now();
            let long_extracted = extract_carrier_bytes_from_html(
                long_html.as_bytes(),
                HtmlCarrierProfile::V1,
                scaling_limits,
            )
            .expect("long repeated '&' attributes must extract cleanly");
            let long_elapsed = t1.elapsed();
            assert_eq!(long_extracted.carrier_bytes, carrier);

            // Allow generous 5x headroom for scheduler jitter; quadratic scan is >20x slower.
            let ceiling = short_elapsed
                .saturating_mul(5)
                .max(std::time::Duration::from_millis(20));
            assert!(
                long_elapsed <= ceiling,
                "1x200000 '&' ({long_elapsed:?}) exceeded 5x of 800x250 '&' ({short_elapsed:?}); quadratic named-entity search detected"
            );

            // 2. Named entity followed by multi-byte UTF-8 straddling byte 17 still decodes
            //    and flags obfuscated payload markers cleanly without char-boundary errors.
            let utf8_boundary_obfuscated = format!(
                "<!DOCTYPE html><html><body><script type=\"&Tab;{HTML_PAYLOAD_MIME_TYPE}éééééééé\">AAAA</script>{payload}</body></html>"
            );
            assert!(matches!(
                extract_carrier_bytes_from_html(
                    utf8_boundary_obfuscated.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits
                ),
                Err(HtmlCarrierError::AmbiguousHtml { .. })
            ));

            // 3. Long leading-zero numeric entities (>17 bytes) continue to decode on the
            //    separate numeric path and reject obfuscated markers.
            let long_numeric = format!(
                "<!DOCTYPE html><html><body><script id=\"&#00000000000000000000107;en-investigation-payload\" type=\"{HTML_PAYLOAD_MIME_TYPE}\" {HTML_PAYLOAD_PROFILE_ATTR}=\"{HTML_CARRIER_PROFILE_V1}\" {HTML_PAYLOAD_ENCODING_ATTR}=\"{HTML_PAYLOAD_ENCODING_BASE64}\">{b64}</script></body></html>"
            );
            assert!(matches!(
                extract_carrier_bytes_from_html(
                    long_numeric.as_bytes(),
                    HtmlCarrierProfile::V1,
                    limits
                ),
                Err(HtmlCarrierError::AmbiguousHtml { .. })
            ));
        }
    }
}
