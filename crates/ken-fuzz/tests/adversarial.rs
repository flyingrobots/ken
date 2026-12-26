//! Reproducibility and rejection-classification tests for `ken-fuzz::adversarial` (`F1b`, `F01`).

use ken_canon::{CanonError, decode_strict_json};
use ken_catalog::{
    CATALOG_V4_FORMAT, CatalogError, CompatError, load_catalog_compat_json, load_catalog_v2_json,
    reject_silent_v3_to_v4,
};
use ken_fuzz::{
    ADVERSARIAL_FIXTURE_FORMAT, AdversarialClass, AdversarialTargetKind, CanonErrorKind,
    CatalogErrorKind, CompatErrorKind, ExpectedRejection, GENERATOR_NAME, GENERATOR_VERSION,
    LedgerObligationKind, ObligationClass, adversarial_fixture_digest_hex,
    generate_adversarial_fixture, generate_adversarial_suite,
    serialize_adversarial_fixture_canonical,
};

#[test]
fn adversarial_suite_covers_every_class_deterministically() {
    let suite_a = generate_adversarial_suite(42).expect("suite A must generate");
    let suite_b = generate_adversarial_suite(42).expect("suite B must generate");

    assert_eq!(suite_a.len(), AdversarialClass::ALL.len());
    assert_eq!(suite_a, suite_b);

    for (fixture_a, fixture_b) in suite_a.iter().zip(suite_b.iter()) {
        assert_eq!(fixture_a.format, ADVERSARIAL_FIXTURE_FORMAT);
        assert_eq!(fixture_a.generator_name, GENERATOR_NAME);
        assert_eq!(fixture_a.generator_version, GENERATOR_VERSION);
        assert_eq!(fixture_a.seed, "42");
        assert_eq!(fixture_a.obligation_class, ObligationClass::Invalid);
        assert_ne!(fixture_a.raw_invalid_bytes, [] as [u8; 0]);
        assert!(fixture_a.base_catalog_digest_hex.is_some());

        let bytes_a = serialize_adversarial_fixture_canonical(fixture_a).expect("canonical A");
        let bytes_b = serialize_adversarial_fixture_canonical(fixture_b).expect("canonical B");
        assert_eq!(bytes_a, bytes_b);
        decode_strict_json(&bytes_a).expect("envelope itself must be strict JCS JSON");

        let digest_a = adversarial_fixture_digest_hex(fixture_a).expect("digest A");
        let digest_b = adversarial_fixture_digest_hex(fixture_b).expect("digest B");
        assert_eq!(digest_a, digest_b);
    }
}

#[test]
fn max_u64_seed_is_encoded_safely_for_jcs() {
    let fixture = generate_adversarial_fixture(u64::MAX, AdversarialClass::UnknownLawId)
        .expect("max seed must generate");
    assert_eq!(fixture.seed, u64::MAX.to_string());
    let bytes = serialize_adversarial_fixture_canonical(&fixture).expect("JCS must accept max u64");
    decode_strict_json(&bytes).expect("strict JSON decode must succeed");
}

#[test]
fn distinct_seeds_produce_distinct_adversarial_digests() {
    let s1 = generate_adversarial_suite(10).expect("seed 10");
    let s2 = generate_adversarial_suite(11).expect("seed 11");
    let diffs = s1
        .iter()
        .zip(s2.iter())
        .filter(|(a, b)| a.raw_invalid_bytes != b.raw_invalid_bytes)
        .count();
    assert!(
        diffs > 0,
        "distinct seeds should alter generated adversarial payloads"
    );
}

#[test]
fn catalog_and_canon_adversarial_fixtures_rejected_with_expected_error_class() {
    for seed in 0..16 {
        let suite = generate_adversarial_suite(seed).expect("suite must generate");
        for fixture in suite {
            match fixture.expected_rejection {
                ExpectedRejection::Catalog(kind) => assert_catalog_rejection(&fixture, kind),
                ExpectedRejection::Canon(kind) => assert_canon_rejection(&fixture, kind),
                ExpectedRejection::Compat(CompatErrorKind::SilentUpgradeRejected) => {
                    let raw = std::str::from_utf8(&fixture.raw_invalid_bytes)
                        .expect("v3 fixture is UTF-8");
                    let err = reject_silent_v3_to_v4(raw, CATALOG_V4_FORMAT)
                        .expect_err("v3->v4 silent upgrade must be rejected");
                    assert!(
                        matches!(err, CompatError::SilentUpgradeRejected { .. }),
                        "expected SilentUpgradeRejected, got {err:?}"
                    );
                }
                ExpectedRejection::Compat(CompatErrorKind::UnsupportedFormat) => {
                    let raw = std::str::from_utf8(&fixture.raw_invalid_bytes)
                        .expect("compat fixture is UTF-8");
                    let err = load_catalog_compat_json(raw)
                        .expect_err("unsupported format must be rejected");
                    assert!(
                        matches!(err, CompatError::UnsupportedFormat { .. }),
                        "expected UnsupportedFormat, got {err:?}"
                    );
                }
                ExpectedRejection::LedgerObligation(kind) => {
                    assert_ledger_obligation(&fixture, kind);
                }
            }
        }
    }
}

fn assert_catalog_rejection(fixture: &ken_fuzz::AdversarialFixture, kind: CatalogErrorKind) {
    let raw = std::str::from_utf8(&fixture.raw_invalid_bytes)
        .expect("catalog fixture bytes must be UTF-8");
    let err = load_catalog_v2_json(raw).expect_err("adversarial catalog fixture must be rejected");
    match kind {
        CatalogErrorKind::MalformedGrain => {
            assert!(
                matches!(err, CatalogError::MalformedGrain { .. }),
                "expected MalformedGrain, got {err:?}"
            );
        }
        CatalogErrorKind::UnknownDimension => {
            assert!(
                matches!(err, CatalogError::UnknownDimension { .. }),
                "expected UnknownDimension, got {err:?}"
            );
        }
        CatalogErrorKind::UnknownLawId => {
            assert!(
                matches!(err, CatalogError::UnknownLawId { .. }),
                "expected UnknownLawId, got {err:?}"
            );
        }
        CatalogErrorKind::InvalidShape => {
            assert!(
                matches!(err, CatalogError::InvalidShape(_)),
                "expected InvalidShape, got {err:?}"
            );
        }
        CatalogErrorKind::IncompatibleLaw => {
            assert!(
                matches!(err, CatalogError::IncompatibleLaw { .. }),
                "expected IncompatibleLaw, got {err:?}"
            );
        }
        CatalogErrorKind::UnsupportedFormat => {
            assert!(
                matches!(err, CatalogError::UnsupportedFormat { .. }),
                "expected UnsupportedFormat, got {err:?}"
            );
            let compat_err = load_catalog_compat_json(raw)
                .expect_err("compat loader must also reject unsupported format");
            assert!(
                matches!(compat_err, CompatError::UnsupportedFormat { .. }),
                "expected CompatError::UnsupportedFormat, got {compat_err:?}"
            );
        }
    }
}

fn assert_canon_rejection(fixture: &ken_fuzz::AdversarialFixture, kind: CanonErrorKind) {
    let err = decode_strict_json(&fixture.raw_invalid_bytes)
        .expect_err("adversarial framing fixture must be rejected by ken-canon");
    match kind {
        CanonErrorKind::DuplicateKey => {
            assert!(
                matches!(err, CanonError::DuplicateKey { .. }),
                "expected DuplicateKey, got {err:?}"
            );
            let raw = std::str::from_utf8(&fixture.raw_invalid_bytes)
                .expect("duplicate key fixture is UTF-8");
            let cat_err = load_catalog_v2_json(raw)
                .expect_err("catalog loader must also reject duplicate keys");
            assert!(
                matches!(
                    cat_err,
                    CatalogError::Canon(CanonError::DuplicateKey { .. })
                ),
                "expected CatalogError::Canon(DuplicateKey), got {cat_err:?}"
            );
        }
        CanonErrorKind::UnsafeInteger => {
            assert!(
                matches!(err, CanonError::UnsafeInteger { .. }),
                "expected UnsafeInteger, got {err:?}"
            );
        }
        CanonErrorKind::InvalidUtf8 => {
            assert!(
                matches!(err, CanonError::InvalidUtf8 { .. }),
                "expected InvalidUtf8, got {err:?}"
            );
        }
        CanonErrorKind::InvalidJson => {
            assert!(
                matches!(err, CanonError::InvalidJson { .. }),
                "expected InvalidJson, got {err:?}"
            );
        }
    }
}

fn assert_ledger_obligation(fixture: &ken_fuzz::AdversarialFixture, kind: LedgerObligationKind) {
    if kind == LedgerObligationKind::PartialTailTruncated {
        let err = decode_strict_json(&fixture.raw_invalid_bytes)
            .expect_err("truncated partial tail must fail strict JSON decoding");
        assert!(
            matches!(err, CanonError::InvalidJson { .. }),
            "expected InvalidJson for partial tail, got {err:?}"
        );
        assert_eq!(fixture.target_kind, AdversarialTargetKind::RawBytes);
        return;
    }

    assert_eq!(fixture.target_kind, AdversarialTargetKind::Ledger);
    let value = decode_strict_json(&fixture.raw_invalid_bytes)
        .expect("non-truncated ledger adversarial fixture must be valid JSON");
    match kind {
        LedgerObligationKind::TieResolution => {
            let recs = value["records"].as_array().expect("records array");
            assert_eq!(recs.len(), 2);
            assert_eq!(recs[0]["eventTimeMs"], recs[1]["eventTimeMs"]);
            assert_eq!(recs[0]["observationTimeMs"], recs[1]["observationTimeMs"]);
        }
        LedgerObligationKind::LateArrivalHandling => {
            let recs = value["records"].as_array().expect("records array");
            assert!(
                recs[1]["eventTimeMs"].as_i64().unwrap() < recs[0]["eventTimeMs"].as_i64().unwrap()
            );
            assert!(
                recs[1]["observationTimeMs"].as_i64().unwrap()
                    > recs[0]["observationTimeMs"].as_i64().unwrap()
            );
        }
        LedgerObligationKind::DuplicateIdentity => {
            let recs = value["records"].as_array().expect("records array");
            assert_eq!(recs[0], recs[1]);
        }
        LedgerObligationKind::ConflictingIdentity => {
            let recs = value["records"].as_array().expect("records array");
            assert_eq!(recs[0]["recordId"], recs[1]["recordId"]);
            assert_ne!(recs[0]["values"], recs[1]["values"]);
        }
        LedgerObligationKind::CorrectionSupersession => {
            let recs = value["records"].as_array().expect("records array");
            assert_eq!(recs[1]["kind"], "correction");
            assert_eq!(recs[1]["supersedesRecordId"], recs[0]["recordId"]);
        }
        LedgerObligationKind::TombstoneDeletion => {
            let recs = value["records"].as_array().expect("records array");
            assert_eq!(recs[1]["kind"], "tombstone");
            assert_eq!(recs[1]["tombstonesRecordId"], recs[0]["recordId"]);
        }
        LedgerObligationKind::Retraction => {
            let recs = value["records"].as_array().expect("records array");
            assert_eq!(recs[1]["kind"], "retraction");
            assert_eq!(recs[1]["retractsRecordId"], recs[0]["recordId"]);
        }
        LedgerObligationKind::NullGrainViolation => {
            let values = value["values"].as_object().expect("values object");
            assert!(values.values().any(serde_json::Value::is_null));
        }
        LedgerObligationKind::IllegalMeasureViolation => {
            assert_eq!(value["values"]["conversion_rate"], "10/0");
            assert!(value["values"]["views"].is_string());
        }
        LedgerObligationKind::PartialTailTruncated => unreachable!(),
    }
}
