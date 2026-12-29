//! Integration tests for portable investigation bundle export/import (`G6a`: `W02`, `E24`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_bundle::{
    BUNDLE_FORMAT_VERSION, BundleError, BundleLimits, export_bundle, import_bundle_to_dir,
    load_and_verify_from_dir, verify_bundle,
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("ken-bundle-g6a-{}-{label}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_files() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        (
            "catalog.json".to_owned(),
            br#"{"format":"wesley-data-catalog/v2"}"#.to_vec(),
        ),
        ("cut/events.jsonl".to_owned(), b"{\"id\":1}\n".to_vec()),
        (
            "query.ir.json".to_owned(),
            br#"{"version":"data-query-ir/v1"}"#.to_vec(),
        ),
    ])
}

#[test]
fn w02_relocated_offline_export_import_and_replay_succeeds() {
    let limits = BundleLimits::default();
    let bundle = export_bundle(
        "cut-abc",
        "cat-def",
        "ir-123",
        "bunny.exact/v1",
        "ken.exec/v1",
        "res-456",
        "lin-789",
        sample_files(),
        &[],
        limits,
    )
    .unwrap();
    assert_eq!(bundle.manifest.version, BUNDLE_FORMAT_VERSION);
    assert!(bundle.manifest.offline_complete);
    verify_bundle(&bundle, limits).unwrap();

    // Extract to dir A, then copy to relocated dir B and verify offline reload.
    let dir_a = scratch_dir("loc-a");
    let dir_b = scratch_dir("loc-b");
    let manifest = import_bundle_to_dir(&bundle, &dir_a, limits).unwrap();
    fs::create_dir_all(dir_b.join("cut")).unwrap();
    fs::copy(dir_a.join("catalog.json"), dir_b.join("catalog.json")).unwrap();
    fs::copy(
        dir_a.join("cut/events.jsonl"),
        dir_b.join("cut/events.jsonl"),
    )
    .unwrap();
    fs::copy(dir_a.join("query.ir.json"), dir_b.join("query.ir.json")).unwrap();

    let reloaded = load_and_verify_from_dir(&dir_b, &manifest, limits).unwrap();
    assert_eq!(reloaded, bundle);
}

#[test]
fn e24_tampered_content_missing_dependency_and_manifest_mismatch_fail() {
    let limits = BundleLimits::default();
    let bundle = export_bundle(
        "cut-abc",
        "cat-def",
        "ir-123",
        "bunny.exact/v1",
        "ken.exec/v1",
        "res-456",
        "lin-789",
        sample_files(),
        &[],
        limits,
    )
    .unwrap();

    // Tampered file content (same length).
    let mut tampered = bundle.clone();
    tampered.files[0].1[0] ^= 0x01;
    assert!(matches!(
        verify_bundle(&tampered, limits),
        Err(BundleError::TamperedContent { .. })
    ));

    // Missing embedded dependency.
    let mut missing = bundle.clone();
    missing.files.pop();
    assert!(matches!(
        verify_bundle(&missing, limits),
        Err(BundleError::MissingDependency { .. })
    ));

    // Tampered manifest digest.
    let mut bad_manifest = bundle.clone();
    bad_manifest.manifest.manifest_digest = "00".repeat(32);
    assert!(matches!(
        verify_bundle(&bad_manifest, limits),
        Err(BundleError::ManifestDigestMismatch { .. })
    ));

    // Duplicate entry in bundle files.
    let mut dup = bundle;
    let first = dup.files[0].clone();
    dup.files.push(first);
    assert!(matches!(
        verify_bundle(&dup, limits),
        Err(BundleError::DuplicateEntry { .. })
    ));
}

#[test]
fn w02_rejects_unsafe_paths_exceeded_limits_and_marks_external_refs() {
    let limits = BundleLimits::default();
    for bad_path in ["../escape.txt", "/etc/passwd", "a\\b.txt", "cut/../secret"] {
        let files = BTreeMap::from([(bad_path.to_owned(), b"x".to_vec())]);
        assert!(
            matches!(
                export_bundle("c", "k", "q", "p", "e", "r", "l", files, &[], limits),
                Err(BundleError::UnsafePath { .. })
            ),
            "expected UnsafePath for {bad_path:?}"
        );
    }

    // Bounded extraction limit enforced.
    let tight = BundleLimits {
        max_entry_bytes: 4,
        ..BundleLimits::default()
    };
    assert!(matches!(
        export_bundle(
            "c",
            "k",
            "q",
            "p",
            "e",
            "r",
            "l",
            sample_files(),
            &[],
            tight
        ),
        Err(BundleError::LimitExceeded {
            kind: "entry_bytes",
            ..
        })
    ));

    // External reference marks offline_complete == false.
    let ext_bundle = export_bundle(
        "c",
        "k",
        "q",
        "p",
        "e",
        "r",
        "l",
        sample_files(),
        &["external/archive.bin".to_owned()],
        limits,
    )
    .unwrap();
    assert!(!ext_bundle.manifest.offline_complete);
    verify_bundle(&ext_bundle, limits).unwrap();
}
