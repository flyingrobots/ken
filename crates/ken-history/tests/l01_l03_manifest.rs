//! Integration tests for `ken-history` (`G2B-1`: `L01`–`L03`).

use ken_canon::domain_digest_hex;
use ken_history::{
    CUT_MANIFEST_DOMAIN, CaptureInput, CutFileSource, CutManifestError, capture_manifest,
    capture_manifest_from_located, parse_manifest_json, serialize_manifest_jcs, verify_manifest,
};
use parley_vous_core::memory::{MemoryEnvironment, MemoryFilesystem};
use parley_vous_core::port::{Access, Filesystem, IfAbsent, UnixNanos};
use parley_vous_core::read::LocateOptions;
use serde_json::{Map, Value};

fn fs_with_files(files: &[(&str, &[u8])]) -> MemoryFilesystem {
    let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
    for (path, bytes) in files {
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            fs.create_dir_all(parent, Access::Default)
                .expect("create parent dir");
        }
        fs.create_new(path, bytes, Access::Default)
            .expect("create file");
    }
    fs
}

const RECEIPT_A: &[u8] =
    b"{\"run\":\"r1\",\"seq\":0,\"type\":\"start\"}\n{\"run\":\"r1\",\"seq\":1,\"type\":\"end\"}\n";
const RECEIPT_B: &[u8] = b"{\"run\":\"r2\",\"seq\":0,\"type\":\"start\"}\n";
const HISTORY_0: &[u8] = b"{\"run\":\"r1\",\"seq\":0,\"k\":\"v\"}\n";

#[test]
fn l01_capture_verify_and_relocation_invariance() {
    let fs = fs_with_files(&[
        ("/cut-a/repo/r1.jsonl", RECEIPT_A),
        ("/cut-a/repo/r2.jsonl", RECEIPT_B),
        ("/cut-a/history/2026-12-01.jsonl", HISTORY_0),
        // Identical files relocated under a different mount root
        ("/relocated/nested/repo/r1.jsonl", RECEIPT_A),
        ("/relocated/nested/repo/r2.jsonl", RECEIPT_B),
        ("/relocated/nested/history/2026-12-01.jsonl", HISTORY_0),
    ]);

    // Capture in reverse input order to prove canonical sorting & digest determinism.
    let manifest_a = capture_manifest(
        &fs,
        "gh-profile",
        &[
            CaptureInput {
                logical_name: "repo/r2.jsonl".to_owned(),
                path: "/cut-a/repo/r2.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
            CaptureInput {
                logical_name: "history/2026-12-01.jsonl".to_owned(),
                path: "/cut-a/history/2026-12-01.jsonl".to_owned(),
                source: CutFileSource::History,
            },
            CaptureInput {
                logical_name: "repo/r1.jsonl".to_owned(),
                path: "/cut-a/repo/r1.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
        ],
    )
    .expect("capture manifest_a");

    let manifest_b = capture_manifest(
        &fs,
        "gh-profile",
        &[
            CaptureInput {
                logical_name: "history/2026-12-01.jsonl".to_owned(),
                path: "/relocated/nested/history/2026-12-01.jsonl".to_owned(),
                source: CutFileSource::History,
            },
            CaptureInput {
                logical_name: "repo/r1.jsonl".to_owned(),
                path: "/relocated/nested/repo/r1.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
            CaptureInput {
                logical_name: "repo/r2.jsonl".to_owned(),
                path: "/relocated/nested/repo/r2.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
        ],
    )
    .expect("capture manifest_b");

    assert_eq!(manifest_a, manifest_b);
    assert_eq!(manifest_a.entries.len(), 3);
    assert_eq!(
        manifest_a.entries[0].logical_name,
        "history/2026-12-01.jsonl"
    );
    assert_eq!(manifest_a.entries[1].logical_name, "repo/r1.jsonl");
    assert_eq!(manifest_a.entries[1].line_count, 2);
    assert_eq!(manifest_a.entries[2].logical_name, "repo/r2.jsonl");
    assert_eq!(manifest_a.entries[2].line_count, 1);

    let verified_a = verify_manifest(&fs, "/cut-a", &manifest_a).expect("verify original");
    let verified_b =
        verify_manifest(&fs, "/relocated/nested", &manifest_a).expect("verify relocated");
    assert_eq!(verified_a, verified_b);
    assert!(verified_a.entries.iter().all(|e| e.appended_bytes == 0));
}

#[test]
fn l01_appended_bytes_after_committed_prefix_still_verify() {
    let mut fs = fs_with_files(&[("/cut/repo/r1.jsonl", RECEIPT_A)]);
    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[CaptureInput {
            logical_name: "repo/r1.jsonl".to_owned(),
            path: "/cut/repo/r1.jsonl".to_owned(),
            source: CutFileSource::Receipt,
        }],
    )
    .expect("capture");

    let extra = b"{\"run\":\"r1\",\"seq\":2,\"type\":\"late\"}\n";
    fs.append("/cut/repo/r1.jsonl", extra, IfAbsent::Fail)
        .expect("append late record");

    let verified = verify_manifest(&fs, "/cut", &manifest).expect("prefix remains valid");
    assert_eq!(verified.entries.len(), 1);
    assert_eq!(verified.entries[0].committed_bytes, RECEIPT_A.len() as u64);
    assert_eq!(
        verified.entries[0].observed_bytes,
        (RECEIPT_A.len() + extra.len()) as u64
    );
    assert_eq!(verified.entries[0].appended_bytes, extra.len() as u64);
}

#[test]
fn l01_capture_from_located_discovers_parley_vous_receipts_and_history() {
    let fs = fs_with_files(&[
        ("/work/.parley-vous/receipts/r1.jsonl", RECEIPT_A),
        ("/work/history/2026-12-01.jsonl", HISTORY_0),
    ]);
    let mut env = MemoryEnvironment::new("/work");

    let opts = LocateOptions {
        cwd: Some("/work".to_owned()),
        history: vec!["history/2026-12-01.jsonl".to_owned()],
    };
    // Without XDG_STATE_HOME or home_dir, locate_receipt_files reports an uninspected state dir
    // and capture_manifest_from_located must fail closed.
    assert!(matches!(
        capture_manifest_from_located(&fs, &env, "located-test", &opts),
        Err(CutManifestError::Locate { .. })
    ));

    env.set_var("XDG_STATE_HOME", "/state");
    let manifest =
        capture_manifest_from_located(&fs, &env, "located-test", &opts).expect("capture located");

    assert_eq!(manifest.entries.len(), 2);
    assert_eq!(manifest.entries[0].logical_name, "history/2026-12-01.jsonl");
    assert_eq!(manifest.entries[0].source, CutFileSource::History);
    assert_eq!(manifest.entries[1].logical_name, "repo/r1.jsonl");
    assert_eq!(manifest.entries[1].source, CutFileSource::Receipt);
}

#[test]
fn l02_rejects_missing_prefix() {
    let fs = fs_with_files(&[("/cut/repo/r1.jsonl", RECEIPT_A)]);
    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[CaptureInput {
            logical_name: "repo/r1.jsonl".to_owned(),
            path: "/cut/repo/r1.jsonl".to_owned(),
            source: CutFileSource::Receipt,
        }],
    )
    .expect("capture");

    let empty_fs = fs_with_files(&[]);
    let err = verify_manifest(&empty_fs, "/cut", &manifest).expect_err("must reject missing");
    assert_eq!(
        err,
        CutManifestError::MissingPrefix {
            logical_name: "repo/r1.jsonl".to_owned()
        }
    );
}

#[test]
fn l02_rejects_truncated_prefix() {
    let fs = fs_with_files(&[("/cut/repo/r1.jsonl", RECEIPT_A)]);
    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[CaptureInput {
            logical_name: "repo/r1.jsonl".to_owned(),
            path: "/cut/repo/r1.jsonl".to_owned(),
            source: CutFileSource::Receipt,
        }],
    )
    .expect("capture");

    let truncated = &RECEIPT_A[..RECEIPT_A.len() - 5];
    let trunc_fs = fs_with_files(&[("/cut/repo/r1.jsonl", truncated)]);
    let err = verify_manifest(&trunc_fs, "/cut", &manifest).expect_err("must reject truncated");
    assert_eq!(
        err,
        CutManifestError::TruncatedPrefix {
            logical_name: "repo/r1.jsonl".to_owned(),
            expected_bytes: RECEIPT_A.len() as u64,
            actual_bytes: truncated.len() as u64,
        }
    );
}

#[test]
fn l02_rejects_tampered_prefix_bytes() {
    let fs = fs_with_files(&[("/cut/repo/r1.jsonl", RECEIPT_A)]);
    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[CaptureInput {
            logical_name: "repo/r1.jsonl".to_owned(),
            path: "/cut/repo/r1.jsonl".to_owned(),
            source: CutFileSource::Receipt,
        }],
    )
    .expect("capture");

    let mut tampered = RECEIPT_A.to_vec();
    tampered[9] = b'2'; // r1 -> r2, same byte length
    let tampered_fs = fs_with_files(&[("/cut/repo/r1.jsonl", &tampered)]);
    let err = verify_manifest(&tampered_fs, "/cut", &manifest).expect_err("must reject tampered");
    assert!(matches!(
        err,
        CutManifestError::TamperedPrefix { logical_name, .. } if logical_name == "repo/r1.jsonl"
    ));
}

#[test]
fn l02_rejects_tampered_manifest_digest_and_line_count_mismatch() {
    let fs = fs_with_files(&[("/cut/repo/r1.jsonl", RECEIPT_A)]);
    let mut manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[CaptureInput {
            logical_name: "repo/r1.jsonl".to_owned(),
            path: "/cut/repo/r1.jsonl".to_owned(),
            source: CutFileSource::Receipt,
        }],
    )
    .expect("capture");

    // Flip one nibble in manifest.digest without changing entries.
    let mut bad_digest = manifest.digest.clone();
    bad_digest.replace_range(
        0..1,
        if bad_digest.starts_with('0') {
            "1"
        } else {
            "0"
        },
    );
    manifest.digest = bad_digest;
    let err = verify_manifest(&fs, "/cut", &manifest).expect_err("must reject bad digest");
    assert!(matches!(
        err,
        CutManifestError::ManifestDigestMismatch { .. }
    ));

    // Forged manifest with wrong line_count and recomputed manifest digest.
    manifest.entries[0].line_count = 99;
    let mut payload = Map::new();
    payload.insert(
        "entries".to_owned(),
        serde_json::to_value(&manifest.entries).expect("entries value"),
    );
    payload.insert("format".to_owned(), Value::String(manifest.format.clone()));
    payload.insert(
        "namespace".to_owned(),
        Value::String(manifest.namespace.clone()),
    );
    payload.insert(
        "provider_kind".to_owned(),
        Value::String(manifest.provider_kind.clone()),
    );
    manifest.digest =
        domain_digest_hex(CUT_MANIFEST_DOMAIN, &Value::Object(payload)).expect("digest");

    let err = verify_manifest(&fs, "/cut", &manifest).expect_err("must reject line count mismatch");
    assert_eq!(
        err,
        CutManifestError::LineCountMismatch {
            logical_name: "repo/r1.jsonl".to_owned(),
            expected_lines: 99,
            actual_lines: 2,
        }
    );
}

#[test]
fn l02_rejects_unterminated_trailing_fragment_on_capture() {
    let bad = b"{\"run\":\"r1\",\"seq\":0}\n{\"run\":\"r1\",\"seq\":1}";
    let fs = fs_with_files(&[("/cut/repo/r1.jsonl", bad)]);
    let err = capture_manifest(
        &fs,
        "gh-profile",
        &[CaptureInput {
            logical_name: "repo/r1.jsonl".to_owned(),
            path: "/cut/repo/r1.jsonl".to_owned(),
            source: CutFileSource::Receipt,
        }],
    )
    .expect_err("must reject unterminated tail");
    assert_eq!(
        err,
        CutManifestError::UnterminatedPrefix {
            logical_name: "repo/r1.jsonl".to_owned(),
            trailing_bytes: 20,
        }
    );
}

#[test]
fn l03_jcs_roundtrip_and_empty_cut_edge_case() {
    let fs = fs_with_files(&[("/cut/repo/r1.jsonl", RECEIPT_A)]);
    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[CaptureInput {
            logical_name: "repo/r1.jsonl".to_owned(),
            path: "/cut/repo/r1.jsonl".to_owned(),
            source: CutFileSource::Receipt,
        }],
    )
    .expect("capture");

    let jcs = serialize_manifest_jcs(&manifest).expect("serialize");
    let parsed = parse_manifest_json(&jcs).expect("parse");
    assert_eq!(parsed, manifest);
    assert_eq!(serialize_manifest_jcs(&parsed).expect("reserialize"), jcs);

    // Empty cut edge case
    let empty = capture_manifest(&fs, "empty-cut", &[]).expect("capture empty");
    assert_eq!(empty.entries.len(), 0);
    let empty_jcs = serialize_manifest_jcs(&empty).expect("serialize empty");
    let empty_parsed = parse_manifest_json(&empty_jcs).expect("parse empty");
    assert_eq!(empty_parsed, empty);
    let verified = verify_manifest(&fs, "/cut", &empty_parsed).expect("verify empty");
    assert_eq!(verified.entries.len(), 0);
}

#[test]
fn l03_rejects_malformed_json_and_structural_violations() {
    let fs = fs_with_files(&[
        ("/cut/repo/a.jsonl", RECEIPT_A),
        ("/cut/repo/b.jsonl", RECEIPT_B),
    ]);
    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[
            CaptureInput {
                logical_name: "repo/a.jsonl".to_owned(),
                path: "/cut/repo/a.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
            CaptureInput {
                logical_name: "repo/b.jsonl".to_owned(),
                path: "/cut/repo/b.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
        ],
    )
    .expect("capture");

    // Duplicate JSON key rejected by strict decoder.
    let dup_json = format!(
        "{{\"format\":\"{}\",\"format\":\"{}\",\"provider_kind\":\"parley-vous\",\"namespace\":\"gh-profile\",\"entries\":[],\"digest\":\"{}\"}}",
        manifest.format, manifest.format, manifest.digest
    );
    assert!(matches!(
        parse_manifest_json(&dup_json),
        Err(CutManifestError::Canonical(_))
    ));

    // Unsorted entries.
    let mut unsorted = manifest.clone();
    unsorted.entries.reverse();
    assert_eq!(
        verify_manifest(&fs, "/cut", &unsorted).unwrap_err(),
        CutManifestError::UnsortedEntries
    );

    // Duplicate logical name on capture.
    assert!(matches!(
        capture_manifest(
            &fs,
            "gh-profile",
            &[
                CaptureInput {
                    logical_name: "repo/a.jsonl".to_owned(),
                    path: "/cut/repo/a.jsonl".to_owned(),
                    source: CutFileSource::Receipt,
                },
                CaptureInput {
                    logical_name: "repo/a.jsonl".to_owned(),
                    path: "/cut/repo/b.jsonl".to_owned(),
                    source: CutFileSource::Receipt,
                },
            ],
        ),
        Err(CutManifestError::DuplicateLogicalName { .. })
    ));

    // Unsupported format / provider / empty namespace / invalid digest hex / bad logical names.
    let mut bad_format = manifest.clone();
    bad_format.format = "ken-cut-manifest/v99".to_owned();
    assert!(matches!(
        verify_manifest(&fs, "/cut", &bad_format),
        Err(CutManifestError::UnsupportedFormat { .. })
    ));

    let mut bad_provider = manifest.clone();
    bad_provider.provider_kind = "other".to_owned();
    assert!(matches!(
        verify_manifest(&fs, "/cut", &bad_provider),
        Err(CutManifestError::UnsupportedProvider { .. })
    ));

    assert_eq!(
        capture_manifest(&fs, "   ", &[]).unwrap_err(),
        CutManifestError::InvalidNamespace
    );

    let mut bad_hex = manifest.clone();
    bad_hex.digest = manifest.digest.to_uppercase();
    assert!(matches!(
        verify_manifest(&fs, "/cut", &bad_hex),
        Err(CutManifestError::InvalidDigestHex { .. })
    ));

    for bad_name in [
        "",
        "/abs.jsonl",
        "../escape.jsonl",
        "repo//double.jsonl",
        "repo/trail/",
    ] {
        let err = capture_manifest(
            &fs,
            "gh-profile",
            &[CaptureInput {
                logical_name: bad_name.to_owned(),
                path: "/cut/repo/a.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            }],
        )
        .unwrap_err();
        assert!(
            matches!(err, CutManifestError::InvalidLogicalName { .. }),
            "expected InvalidLogicalName for `{bad_name}`, got {err:?}"
        );
    }
}
