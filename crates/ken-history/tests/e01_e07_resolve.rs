//! Acceptance probe tests `E01`–`E07` for cut-bound Bronze-to-Silver resolution replay
//! (`G2B-3`).

use ken_history::{
    AssertionId, CaptureInput, CutFileSource, ResolutionDisposition, ResolveError, ScanError,
    capture_manifest, resolve_assertions, resolve_verified_cut,
};
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, IfAbsent, UnixNanos};
use serde_json::json;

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

fn capture_single(fs: &MemoryFilesystem, root: &str, name: &str) -> ken_history::CutManifest {
    capture_manifest(
        fs,
        "acceptance",
        &[CaptureInput {
            logical_name: name.to_owned(),
            path: format!("{root}/{name}"),
            source: CutFileSource::Receipt,
        }],
    )
    .expect("capture manifest")
}

#[test]
fn e01_and_e02_late_correction_and_retraction_restores_prior_winner() {
    // E01: same fact 1200 then 900; WHERE > 1000 produces no Silver row.
    let e01_jsonl = concat!(
        "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":10,\"effective_at\":1,\"payload\":1200}\n",
        "{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":20,\"effective_at\":1,\"payload\":900}\n",
    );
    let fs = fs_with_files(&[("/cut/repo/e01.jsonl", e01_jsonl.as_bytes())]);
    let manifest = capture_single(&fs, "/cut", "repo/e01.jsonl");
    let resolved = resolve_verified_cut(&fs, "/cut", &manifest).expect("resolve E01");
    assert_eq!(resolved.rows.len(), 1);
    assert_eq!(resolved.rows[0].payload, json!(900));
    let filtered: Vec<_> = resolved
        .rows
        .iter()
        .filter(|r| r.payload.as_i64().is_some_and(|v| v > 1000))
        .collect();
    assert_eq!(filtered.len(), 0);

    // E02: retract the 900 correction -> 1200 is restored.
    let e02_jsonl = concat!(
        "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":10,\"effective_at\":1,\"payload\":1200}\n",
        "{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":20,\"effective_at\":1,\"payload\":900}\n",
        "{\"run\":\"r1\",\"seq\":3,\"fact_id\":\"f1\",\"kind\":\"retract\",\"observed_at\":30,\"effective_at\":1,\"target\":{\"run\":\"r1\",\"seq\":2}}\n",
    );
    let fs2 = fs_with_files(&[("/cut/repo/e02.jsonl", e02_jsonl.as_bytes())]);
    let manifest2 = capture_single(&fs2, "/cut", "repo/e02.jsonl");
    let resolved2 = resolve_verified_cut(&fs2, "/cut", &manifest2).expect("resolve E02");
    assert_eq!(resolved2.rows.len(), 1);
    assert_eq!(resolved2.rows[0].payload, json!(1200));
    assert_eq!(resolved2.rows[0].winner, AssertionId::new("r1", 1));
    assert_eq!(
        resolved2.evidence[0].retracted,
        vec![AssertionId::new("r1", 2)]
    );
}

#[test]
fn e03_and_e04_winning_tombstone_and_retracting_tombstone() {
    // E03: winning tombstone suppresses active row while retaining resolution evidence.
    let e03_jsonl = concat!(
        "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f2\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":\"alive\"}\n",
        "{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f2\",\"kind\":\"tombstone\",\"observed_at\":20}\n",
    );
    let fs = fs_with_files(&[("/cut/repo/e03.jsonl", e03_jsonl.as_bytes())]);
    let manifest = capture_single(&fs, "/cut", "repo/e03.jsonl");
    let resolved = resolve_verified_cut(&fs, "/cut", &manifest).expect("resolve E03");
    assert_eq!(resolved.rows.len(), 0);
    assert_eq!(resolved.evidence.len(), 1);
    assert_eq!(
        resolved.evidence[0].disposition,
        ResolutionDisposition::Tombstoned
    );
    assert_eq!(
        resolved.evidence[0].winner,
        Some(AssertionId::new("r1", 2))
    );
    assert!(resolved.evidence[0].winning_evidence_sha256.is_some());

    // E04: retracting the winning tombstone restores the prior eligible assertion.
    let e04_jsonl = concat!(
        "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f2\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":\"alive\"}\n",
        "{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f2\",\"kind\":\"tombstone\",\"observed_at\":20}\n",
        "{\"run\":\"r1\",\"seq\":3,\"fact_id\":\"f2\",\"kind\":\"retract\",\"observed_at\":30,\"target\":{\"run\":\"r1\",\"seq\":2}}\n",
    );
    let fs4 = fs_with_files(&[("/cut/repo/e04.jsonl", e04_jsonl.as_bytes())]);
    let manifest4 = capture_single(&fs4, "/cut", "repo/e04.jsonl");
    let resolved4 = resolve_verified_cut(&fs4, "/cut", &manifest4).expect("resolve E04");
    assert_eq!(resolved4.rows.len(), 1);
    assert_eq!(resolved4.rows[0].payload, json!("alive"));
    assert_eq!(resolved4.rows[0].winner, AssertionId::new("r1", 1));
    assert_eq!(
        resolved4.evidence[0].disposition,
        ResolutionDisposition::Asserted
    );
    assert_eq!(
        resolved4.evidence[0].retracted,
        vec![AssertionId::new("r1", 2)]
    );
}

#[test]
fn e05_conflicting_same_run_seq_fails_resolution() {
    let conflict = concat!(
        "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":1}\n",
        "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":2}\n",
    );
    let fs = fs_with_files(&[("/cut/repo/e05.jsonl", conflict.as_bytes())]);
    let manifest = capture_single(&fs, "/cut", "repo/e05.jsonl");
    let err = resolve_verified_cut(&fs, "/cut", &manifest).expect_err("must fail E05");
    assert!(matches!(
        err,
        ResolveError::Scan(ScanError::ConflictingRecord { .. })
    ));
}

#[test]
fn e06_and_e07_backdated_append_after_cut_and_relocation_invariance() {
    let initial =
        b"{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":10,\"effective_at\":5,\"payload\":100}\n";
    let mut fs = fs_with_files(&[
        ("/cut-orig/repo/log.jsonl", initial),
        ("/relocated/mount/repo/log.jsonl", initial),
    ]);
    let manifest = capture_single(&fs, "/cut-orig", "repo/log.jsonl");

    let r_orig = resolve_verified_cut(&fs, "/cut-orig", &manifest).expect("orig");
    let r_reloc = resolve_verified_cut(&fs, "/relocated/mount", &manifest).expect("relocated");
    // E07: relocated cut produces identical cut_id, rows, and evidence.
    assert_eq!(r_orig, r_reloc);

    // E06: append a backdated observation after the cut was frozen.
    fs.append(
        "/cut-orig/repo/log.jsonl",
        b"{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":100,\"effective_at\":1,\"payload\":999}\n",
        IfAbsent::Fail,
    )
    .expect("append backdated");

    let r_after = resolve_verified_cut(&fs, "/cut-orig", &manifest).expect("after append");
    assert_eq!(r_after, r_orig);
    assert_eq!(r_after.rows[0].payload, json!(100));
}

#[test]
fn fail_closed_on_invalid_retractions_and_empty_cut() {
    // Unknown retraction target
    let unknown = b"{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"retract\",\"target\":{\"run\":\"r1\",\"seq\":99}}\n";
    let fs = fs_with_files(&[("/cut/repo/u.jsonl", unknown)]);
    let m = capture_single(&fs, "/cut", "repo/u.jsonl");
    assert!(matches!(
        resolve_verified_cut(&fs, "/cut", &m),
        Err(ResolveError::UnknownRetractionTarget { .. })
    ));

    // Self-retraction
    let self_ret = b"{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"retract\",\"target\":{\"run\":\"r1\",\"seq\":1}}\n";
    let fs2 = fs_with_files(&[("/cut/repo/s.jsonl", self_ret)]);
    let m2 = capture_single(&fs2, "/cut", "repo/s.jsonl");
    assert!(matches!(
        resolve_verified_cut(&fs2, "/cut", &m2),
        Err(ResolveError::SelfRetraction { .. })
    ));

    // Cross-fact retraction
    let cross = concat!(
        "{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"payload\":1}\n",
        "{\"run\":\"r1\",\"seq\":2,\"fact_id\":\"f2\",\"kind\":\"retract\",\"target\":{\"run\":\"r1\",\"seq\":1}}\n",
    );
    let fs3 = fs_with_files(&[("/cut/repo/c.jsonl", cross.as_bytes())]);
    let m3 = capture_single(&fs3, "/cut", "repo/c.jsonl");
    assert!(matches!(
        resolve_verified_cut(&fs3, "/cut", &m3),
        Err(ResolveError::MismatchedFactRetraction { .. })
    ));

    // Empty cut edge case
    let empty = resolve_assertions("empty-cut", &[]).expect("empty resolves");
    assert_eq!(empty.rows.len(), 0);
    assert_eq!(empty.evidence.len(), 0);
}
