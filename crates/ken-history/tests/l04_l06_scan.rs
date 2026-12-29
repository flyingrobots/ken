//! Integration tests for deterministic JSONL scanning, conflict detection, and
//! relocation-invariant cut identity (`G2B-2`: `L04`–`L06`, `E05`, `E07`).

use ken_history::{
    CaptureInput, CutFileSource, ScanError, capture_manifest, scan_jsonl_slice, scan_verified_cut,
};
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, IfAbsent, UnixNanos};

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

#[test]
fn l04_deterministic_order_blank_skipping_and_idempotent_dedup() {
    let slice = concat!(
        "\n",
        "   \r\n",
        "{\"run\":\"b\",\"seq\":1,\"v\":20}\n",
        "{\"run\":\"a\",\"seq\":2,\"v\":2}\n",
        "{\"run\":\"a\",\"seq\":1,\"v\":1}\n",
        // Same (a, 1) with different key order -> identical canonical JCS -> deduplicated
        "{\"seq\":1,\"v\":1,\"run\":\"a\"}\n",
    );
    let (records, blanks) = scan_jsonl_slice("repo/mix.jsonl", slice.as_bytes()).expect("scan ok");
    assert_eq!(blanks, 2);
    assert_eq!(records.len(), 3);
    assert_eq!(
        records
            .iter()
            .map(|r| (r.run.as_str(), r.seq))
            .collect::<Vec<_>>(),
        vec![("a", 1), ("a", 2), ("b", 1)]
    );
}

#[test]
fn e05_conflicting_same_run_seq_within_slice_and_across_files() {
    let in_slice = concat!(
        "{\"run\":\"r1\",\"seq\":1,\"v\":100}\n",
        "{\"run\":\"r1\",\"seq\":1,\"v\":200}\n",
    );
    let err = scan_jsonl_slice("repo/r1.jsonl", in_slice.as_bytes()).expect_err("must conflict");
    assert!(matches!(
        err,
        ScanError::ConflictingRecord { ref run, seq: 1, line: 2, .. } if run == "r1"
    ));

    // Across two separate files inside a verified cut
    let fs = fs_with_files(&[
        (
            "/cut/repo/r1.jsonl",
            b"{\"run\":\"r1\",\"seq\":7,\"v\":\"first\"}\n",
        ),
        (
            "/cut/history/seg.jsonl",
            b"{\"run\":\"r1\",\"seq\":7,\"v\":\"second\"}\n",
        ),
    ]);
    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[
            CaptureInput {
                logical_name: "repo/r1.jsonl".to_owned(),
                path: "/cut/repo/r1.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
            CaptureInput {
                logical_name: "history/seg.jsonl".to_owned(),
                path: "/cut/history/seg.jsonl".to_owned(),
                source: CutFileSource::History,
            },
        ],
    )
    .expect("capture");

    let err = scan_verified_cut(&fs, "/cut", &manifest).expect_err("must conflict across files");
    assert!(matches!(
        err,
        ScanError::ConflictingRecord { ref run, seq: 7, .. } if run == "r1"
    ));
}

#[test]
fn e07_relocated_verified_cut_produces_identical_cut_id_and_ignores_appended_tail() {
    let r1 =
        b"{\"run\":\"r1\",\"seq\":0,\"type\":\"start\"}\n{\"run\":\"r1\",\"seq\":1,\"v\":1200}\n";
    let h0 = b"{\"run\":\"r1\",\"seq\":0,\"type\":\"start\"}\n"; // idempotent duplicate of (r1, 0)

    let mut fs = fs_with_files(&[
        ("/mount-a/repo/r1.jsonl", r1),
        ("/mount-a/history/2026-12-01.jsonl", h0),
        ("/somewhere/else/relocated/repo/r1.jsonl", r1),
        ("/somewhere/else/relocated/history/2026-12-01.jsonl", h0),
    ]);

    let manifest = capture_manifest(
        &fs,
        "gh-profile",
        &[
            CaptureInput {
                logical_name: "repo/r1.jsonl".to_owned(),
                path: "/mount-a/repo/r1.jsonl".to_owned(),
                source: CutFileSource::Receipt,
            },
            CaptureInput {
                logical_name: "history/2026-12-01.jsonl".to_owned(),
                path: "/mount-a/history/2026-12-01.jsonl".to_owned(),
                source: CutFileSource::History,
            },
        ],
    )
    .expect("capture");

    let scanned_a = scan_verified_cut(&fs, "/mount-a", &manifest).expect("scan original");
    let scanned_b =
        scan_verified_cut(&fs, "/somewhere/else/relocated", &manifest).expect("scan relocated");

    assert_eq!(scanned_a.cut_id, scanned_b.cut_id);
    assert_eq!(scanned_a.manifest_digest, scanned_b.manifest_digest);
    assert_eq!(scanned_a.records, scanned_b.records);
    assert_eq!(scanned_a.records.len(), 2);
    assert_eq!(scanned_a.deduplicated_records, 1);

    // Append a backdated/late observation after the cut was frozen (E06/L06).
    fs.append(
        "/mount-a/repo/r1.jsonl",
        b"{\"run\":\"r1\",\"seq\":2,\"v\":900}\n",
        IfAbsent::Fail,
    )
    .expect("append late record");

    let scanned_after_append =
        scan_verified_cut(&fs, "/mount-a", &manifest).expect("scan ignores appended tail");
    assert_eq!(scanned_after_append.cut_id, scanned_a.cut_id);
    assert_eq!(scanned_after_append.records.len(), 2);
}

#[test]
fn l04_fail_closed_on_malformed_lines_unterminated_tail_and_empty_cut() {
    assert!(matches!(
        scan_jsonl_slice("repo/bad.jsonl", b"not json\n"),
        Err(ScanError::InvalidLine { line: 1, .. })
    ));
    assert!(matches!(
        scan_jsonl_slice("repo/arr.jsonl", b"[1,2,3]\n"),
        Err(ScanError::InvalidLine { line: 1, .. })
    ));
    assert!(matches!(
        scan_jsonl_slice(
            "repo/dup.jsonl",
            b"{\"run\":\"r\",\"seq\":0,\"k\":1,\"k\":2}\n"
        ),
        Err(ScanError::InvalidLine { line: 1, .. })
    ));
    assert!(matches!(
        scan_jsonl_slice("repo/noenv.jsonl", b"{\"hello\":\"world\"}\n"),
        Err(ScanError::InvalidLine { line: 1, .. })
    ));
    assert!(matches!(
        scan_jsonl_slice("repo/trunc.jsonl", b"{\"run\":\"r\",\"seq\":0}"),
        Err(ScanError::UnterminatedFragment {
            trailing_bytes: 19,
            ..
        })
    ));

    // Empty cut edge case.
    let fs = fs_with_files(&[]);
    let empty_manifest = capture_manifest(&fs, "empty", &[]).expect("capture empty");
    let scanned = scan_verified_cut(&fs, "/", &empty_manifest).expect("scan empty");
    assert_eq!(scanned.records.len(), 0);
    assert_eq!(scanned.cut_id.len(), 64);
}
