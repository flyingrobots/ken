//! Independent Rust tests and golden vectors for `ken-canon` (`G01`–`G06`, `I03`).

use ken_canon::{
    ExactInt, ExactRational, canonicalize_value_jcs, decode_exact_int, decode_exact_rational,
    decode_strict_json, domain_digest_hex, encode_exact_int, encode_exact_rational,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
fn golden_vectors_match_canonical_bytes_and_domain_digest() {
    let raw = std::fs::read_to_string("../../vectors/canon_v1.json").expect("read vectors");
    let doc: Value = serde_json::from_str(&raw).expect("parse vectors JSON");

    for case in doc["vectors"].as_array().expect("vectors array") {
        let id = case["id"].as_str().expect("id");
        let domain = case["domain"].as_str().expect("domain");
        let input = case["input"].as_str().expect("input");
        let expected_canonical = case["canonical"].as_str().expect("canonical");

        let parsed = decode_strict_json(input.as_bytes())
            .unwrap_or_else(|err| panic!("{id}: decode failed: {err}"));
        let actual_bytes =
            canonicalize_value_jcs(&parsed).unwrap_or_else(|err| panic!("{id}: JCS failed: {err}"));
        let actual_canonical = String::from_utf8(actual_bytes.clone()).expect("utf8");
        assert_eq!(
            actual_canonical, expected_canonical,
            "{id}: canonical mismatch"
        );

        // Independent digest computation from domain || 0x00 || expected_canonical.
        let mut hasher = Sha256::new();
        hasher.update(domain.as_bytes());
        hasher.update([0x00]);
        hasher.update(expected_canonical.as_bytes());
        let expected_digest = hex::encode(hasher.finalize());

        let actual_digest = domain_digest_hex(domain, &parsed)
            .unwrap_or_else(|err| panic!("{id}: digest failed: {err}"));
        assert_eq!(actual_digest, expected_digest, "{id}: digest mismatch");
    }

    for bad in doc["reject_inputs"]
        .as_array()
        .expect("reject_inputs array")
    {
        let id = bad["id"].as_str().expect("id");
        let input = bad["input"].as_str().expect("input");
        assert!(
            decode_strict_json(input.as_bytes()).is_err(),
            "{id}: expected rejection for {input}"
        );
    }
}

#[test]
fn exact_int_and_rational_roundtrip_and_reject_invalid() {
    let big = ExactInt::parse("9007199254740995").expect("big int");
    assert_eq!(big.as_str(), "9007199254740995");
    assert_eq!(ExactInt::parse("-000").expect("neg zero").as_str(), "0");
    assert_eq!(
        ExactInt::parse("00042").expect("leading zeros").as_str(),
        "42"
    );
    assert!(ExactInt::parse("").is_err());
    assert!(ExactInt::parse("+1").is_err());

    let enc = encode_exact_int(&big);
    assert_eq!(decode_exact_int(&enc).expect("decode int"), big);
    assert!(decode_exact_int(&json!({"$type": "ken.int/v1", "value": "01"})).is_err());
    assert!(decode_exact_int(&json!({"$type": "ken.int/v1", "value": "-0"})).is_err());
    assert!(decode_exact_int(&json!({"$type": "ken.int/v1", "value": "1", "extra": 1})).is_err());

    let rat = ExactRational::from_i128(10, 12).expect("reduce 10/12");
    assert_eq!(rat.num(), "5");
    assert_eq!(rat.den(), "6");
    assert_eq!(ExactRational::from_i128(0, -7).expect("zero").den(), "1");
    assert_eq!(
        ExactRational::from_i128(3, -2).expect("neg den").num(),
        "-3"
    );
    assert_eq!(ExactRational::from_i128(3, -2).expect("neg den").den(), "2");
    assert!(ExactRational::from_i128(1, 0).is_err());

    let enc_r = encode_exact_rational(&rat);
    assert_eq!(decode_exact_rational(&enc_r).expect("decode rat"), rat);
    assert!(
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "10", "den": "12"}))
            .is_err()
    );
    assert!(
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "1", "den": "-2"}))
            .is_err()
    );
}

#[test]
fn domain_framing_rejects_empty_and_nul_domain() {
    assert!(domain_digest_hex("", &json!({})).is_err());
    assert!(domain_digest_hex("a\0b", &json!({})).is_err());
    assert_ne!(
        domain_digest_hex("ken.a/v1", &json!({"x": 1})).expect("a"),
        domain_digest_hex("ken.b/v1", &json!({"x": 1})).expect("b")
    );
}
