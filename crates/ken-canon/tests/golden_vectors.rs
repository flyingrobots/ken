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

#[test]
fn exact_rational_decodes_wide_values_and_enforces_reduction_and_bounds() {
    let two_pow_127 = "170141183460469231731687303715884105728";
    let neg_two_pow_127 = "-170141183460469231731687303715884105728";
    let two_pow_128 = "340282366920938463463374607431768211456";
    // 3 * 2^127 = 510423550381407695195061911147652317184
    let three_times_two_pow_127 = "510423550381407695195061911147652317184";
    // 2^512
    let two_pow_512 = "13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084096";

    let r_pos =
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": two_pow_127, "den": "1"}))
            .expect("decode 2^127 / 1");
    assert_eq!(r_pos.num(), two_pow_127);
    assert_eq!(r_pos.den(), "1");

    let r_neg = decode_exact_rational(
        &json!({"$type": "ken.rational/v1", "num": neg_two_pow_127, "den": "1"}),
    )
    .expect("decode -2^127 / 1");
    assert_eq!(r_neg.num(), neg_two_pow_127);
    assert_eq!(r_neg.den(), "1");

    let r_512 =
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": two_pow_512, "den": "3"}))
            .expect("decode 2^512 / 3 (gcd = 1)");
    assert_eq!(r_512.num(), two_pow_512);
    assert_eq!(r_512.den(), "3");

    // 4096-bit decimal (1233 digits of '9', < 2^4096) over 1 must succeed.
    let big_4096_digits = "9".repeat(1233);
    let r_4096 = decode_exact_rational(
        &json!({"$type": "ken.rational/v1", "num": big_4096_digits, "den": "1"}),
    )
    .expect("decode 4096-bit numerator / 1");
    assert_eq!(r_4096.num(), big_4096_digits);
    assert_eq!(r_4096.den(), "1");

    // Unreduced wide rationals must be rejected.
    let err_even =
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": two_pow_128, "den": "2"}))
            .expect_err("reject unreduced 2^128 / 2");
    assert!(
        err_even.to_string().contains("unreduced"),
        "expected unreduced error, got {err_even}"
    );

    let err_three = decode_exact_rational(
        &json!({"$type": "ken.rational/v1", "num": three_times_two_pow_127, "den": "3"}),
    )
    .expect_err("reject unreduced (3 * 2^127) / 3");
    assert!(
        err_three.to_string().contains("unreduced"),
        "expected unreduced error, got {err_three}"
    );

    // Zero canonicalization, sign, non-canonical text, and pathological size rejections.
    let zero = decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "0", "den": "1"}))
        .expect("0/1 valid");
    assert_eq!(zero.num(), "0");
    assert_eq!(zero.den(), "1");

    assert!(
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "0", "den": "2"}))
            .is_err()
    );
    assert!(
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "-0", "den": "1"}))
            .is_err()
    );
    assert!(
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "1", "den": "0"}))
            .is_err()
    );
    assert!(
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "1", "den": "-1"}))
            .is_err()
    );
    assert!(
        decode_exact_rational(&json!({"$type": "ken.rational/v1", "num": "001", "den": "1"}))
            .is_err()
    );
    assert!(
        decode_exact_rational(
            &json!({"$type": "ken.rational/v1", "num": "9".repeat(10_000), "den": "1"})
        )
        .is_err()
    );
}

#[test]
fn exact_rational_enforces_8192_bit_boundary_and_from_decimal_strings_reduction() {
    let two_pow_127 = "170141183460469231731687303715884105728";
    let two_pow_128 = "340282366920938463463374607431768211456";

    // Exact MAX_RATIONAL_BITS (8192-bit) boundary: 2^8192 - 1 passes, 2^8192 fails.
    let two_pow_8192 = decimal_pow2(8_192);
    let max_8192_bit = decimal_sub_one(&two_pow_8192);
    let at_limit = decode_exact_rational(
        &json!({"$type": "ken.rational/v1", "num": max_8192_bit, "den": "1"}),
    )
    .expect("2^8192 - 1 fits within 8192 bits");
    assert_eq!(at_limit.num(), max_8192_bit);
    assert_eq!(at_limit.den(), "1");
    assert!(
        decode_exact_rational(
            &json!({"$type": "ken.rational/v1", "num": two_pow_8192, "den": "1"})
        )
        .is_err(),
        "2^8192 (8193 bits) must be rejected"
    );
    assert!(
        decode_exact_rational(
            &json!({"$type": "ken.rational/v1", "num": "0", "den": two_pow_8192})
        )
        .is_err(),
        "0 / 2^8192 must be rejected by bit cap"
    );

    // Direct ExactRational::from_decimal_strings sign normalization and wide reduction.
    let neg_neg = ExactRational::from_decimal_strings(&format!("-{two_pow_128}"), "-2")
        .expect("reduce (-2^128)/(-2)");
    assert_eq!(neg_neg.num(), two_pow_127);
    assert_eq!(neg_neg.den(), "1");
    let zero_wide = ExactRational::from_decimal_strings("0", &format!("-{two_pow_128}"))
        .expect("zero with wide negative den");
    assert_eq!(zero_wide.num(), "0");
    assert_eq!(zero_wide.den(), "1");
}

fn decimal_pow2(exp: usize) -> String {
    let mut digits: Vec<u8> = vec![1];
    for _ in 0..exp {
        let mut carry = 0u8;
        for d in &mut digits {
            let v = *d * 2 + carry;
            *d = v % 10;
            carry = v / 10;
        }
        if carry > 0 {
            digits.push(carry);
        }
    }
    digits
        .into_iter()
        .rev()
        .map(|d| char::from(b'0' + d))
        .collect()
}

fn decimal_sub_one(positive_decimal: &str) -> String {
    let mut bytes = positive_decimal.as_bytes().to_vec();
    for b in bytes.iter_mut().rev() {
        if *b > b'0' {
            *b -= 1;
            break;
        }
        *b = b'9';
    }
    String::from_utf8(bytes).expect("ascii decimal")
}

#[test]
fn jcs_float_serialization_matches_rfc8785_ecmascript_number_to_string() {
    // Oracle: RFC 8785 §3.2.2.3 / ECMAScript ES6 §7.1.12.1 (`JSON.stringify` in Node.js).
    let cases: &[(f64, &str)] = &[
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (-1.0, "-1"),
        (1e-5, "0.00001"),
        (1e-6, "0.000001"),
        (-1e-6, "-0.000001"),
        (1.23e-6, "0.00000123"),
        (1e-7, "1e-7"),
        (-1e-7, "-1e-7"),
        (1.23e-7, "1.23e-7"),
        (1e15, "1000000000000000"),
        (1e16, "10000000000000000"),
        (-1e16, "-10000000000000000"),
        (1e20, "100000000000000000000"),
        (1.23e20, "123000000000000000000"),
        (1e21, "1e+21"),
        (-1e21, "-1e+21"),
        (1.23e21, "1.23e+21"),
        (5e-324, "5e-324"),
        (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
        (f64::MAX, "1.7976931348623157e+308"),
        // Round-to-even halfway tie-breaking cases (ES6 §7.1.12.1 Note 2 / RFC 8785 §3.2.2.3):
        (f64::from_bits(0x4302_f5a9_40e2_7caa), "667082108456853.2"),
        (f64::from_bits(0x431c_05bf_375e_768d), "1971904543432099.2"),
        (f64::from_bits(0xc31e_a8d5_7c45_49dd), "-2157471041933943.2"),
    ];

    for &(input, expected) in cases {
        let num = serde_json::Number::from_f64(input).expect("finite f64");
        let val = Value::Number(num);
        let bytes = canonicalize_value_jcs(&val).expect("canonicalize float");
        let actual = String::from_utf8(bytes).expect("utf-8");
        assert_eq!(
            actual, expected,
            "RFC 8785 mismatch for float {input:?}: got {actual:?}, expected {expected:?}"
        );
    }
}
