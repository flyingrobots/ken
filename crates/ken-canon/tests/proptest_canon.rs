//! Property-based tests for `ken-canon` canonical encoding, JCS determinism,
//! `-0.0` normalization, and domain-separated hashing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::BTreeSet;

use ken_canon::{
    ExactInt, ExactRational, MAX_SAFE_INT, MIN_SAFE_INT, canonicalize_value_jcs, decode_exact_int,
    decode_exact_rational, decode_strict_json, domain_digest_hex, domain_framed_bytes,
    encode_exact_int, encode_exact_rational,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, FileFailurePersistence};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

fn proptest_config() -> Config {
    Config {
        cases: 256,
        source_file: Some(file!()),
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..Config::default()
    }
}

fn valid_jcs_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        any::<char>().prop_filter("forbid NUL", |&ch| ch != '\0'),
        0..24,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn valid_domain() -> impl Strategy<Value = String> {
    prop::collection::vec(
        any::<char>().prop_filter("forbid NUL", |&ch| ch != '\0'),
        1..32,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn safe_scalar_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (MIN_SAFE_INT..=MAX_SAFE_INT).prop_map(|i| Value::Number(Number::from(i))),
        (-1e12_f64..1e12_f64).prop_filter_map("finite f64", |f| {
            let norm = if f == 0.0 { 0.0 } else { f };
            Number::from_f64(norm).map(Value::Number)
        }),
        valid_jcs_string().prop_map(Value::String),
    ]
}

fn safe_json_value() -> impl Strategy<Value = Value> {
    safe_scalar_value().prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(valid_jcs_string(), inner, 0..6).prop_map(|map| {
                let mut obj = Map::new();
                for (k, v) in map {
                    obj.insert(k, v);
                }
                Value::Object(obj)
            }),
        ]
    })
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

proptest! {
    #![proptest_config(proptest_config())]

    #[test]
    fn exact_int_encode_decode_roundtrips_and_is_canonical(n in any::<i128>()) {
        let raw = n.to_string();
        let parsed = ExactInt::parse(&raw).expect("valid i128 decimal string");
        assert_eq!(parsed.as_str(), raw);
        assert_ne!(parsed.as_str(), "-0");
        if parsed.as_str() != "0" {
            let digits = parsed.as_str().strip_prefix('-').unwrap_or(parsed.as_str());
            assert!(!digits.starts_with('0'), "unexpected leading zero in {parsed:?}");
        }

        let encoded = encode_exact_int(&parsed);
        let decoded = decode_exact_int(&encoded).expect("round-trip decode");
        assert_eq!(decoded, parsed);
    }

    #[test]
    fn exact_int_normalizes_negative_zero_and_leading_zeros(zeros in 0usize..12) {
        let padded = format!("-{}0", "0".repeat(zeros));
        let parsed = ExactInt::parse(&padded).expect("parse padded negative zero");
        assert_eq!(parsed.as_str(), "0");
    }

    #[test]
    fn exact_rational_encode_decode_roundtrips_and_reduces(
        num in (i128::MIN + 1)..=i128::MAX,
        den in ((i128::MIN + 1)..=i128::MAX).prop_filter("non-zero denominator", |&d| d != 0),
    ) {
        let rat = ExactRational::from_i128(num, den).expect("construct rational");
        let n_abs = rat.num().parse::<i128>().expect("num fits i128").unsigned_abs();
        let d_val = rat.den().parse::<i128>().expect("den fits i128");
        assert!(d_val > 0, "denominator must be positive: {rat:?}");
        assert_eq!(gcd_u128(n_abs, d_val.unsigned_abs()), 1, "must be reduced: {rat:?}");
        if n_abs == 0 {
            assert_eq!(rat.num(), "0");
            assert_eq!(rat.den(), "1");
        }

        let encoded = encode_exact_rational(&rat);
        let decoded = decode_exact_rational(&encoded).expect("round-trip decode");
        assert_eq!(decoded, rat);

        let from_dec = ExactRational::from_decimal_strings(&num.to_string(), &den.to_string())
            .expect("from_decimal_strings matches from_i128");
        assert_eq!(from_dec, rat);
    }

    #[test]
    fn exact_rational_wide_scaling_reduces_and_rejects_unreduced_wire(
        num in -1_000_000i64..=1_000_000i64,
        den in 1u64..=1_000_000u64,
        extra_zeros in 38usize..80,
    ) {
        // Scale both num and den by 10^extra_zeros (> 2^126) so both exceed i128 whenever non-zero.
        let scale_zeros = "0".repeat(extra_zeros);
        let scaled_num = if num == 0 {
            "0".to_owned()
        } else {
            format!("{num}{scale_zeros}")
        };
        let scaled_den = format!("{den}{scale_zeros}");

        let expected = ExactRational::from_i128(i128::from(num), i128::from(den))
            .expect("reduced reference");
        let reduced = ExactRational::from_decimal_strings(&scaled_num, &scaled_den)
            .expect("wide decimal reduction");
        assert_eq!(reduced, expected);

        // Wire decoder must reject the unreduced wide form (since gcd >= 10^38 > 1).
        let unreduced_wire = serde_json::json!({
            "$type": "ken.rational/v1",
            "num": scaled_num,
            "den": scaled_den,
        });
        assert!(
            decode_exact_rational(&unreduced_wire).is_err(),
            "unreduced wide rational {scaled_num}/{scaled_den} must be rejected"
        );
    }

    #[test]
    fn jcs_roundtrips_and_is_idempotent(value in safe_json_value()) {
        let bytes = canonicalize_value_jcs(&value).expect("initial JCS");
        let decoded = decode_strict_json(&bytes).expect("strict decode of JCS output");
        let recanon = canonicalize_value_jcs(&decoded).expect("second JCS");
        assert_eq!(bytes, recanon, "JCS must be idempotent across decode/re-encode");
    }

    #[test]
    fn jcs_object_order_is_invariant_under_wire_key_order(
        pairs in prop::collection::vec((valid_jcs_string(), safe_scalar_value()), 0..16),
    ) {
        let mut seen = BTreeSet::new();
        let unique: Vec<(String, Value)> = pairs
            .into_iter()
            .filter(|(k, _)| seen.insert(k.clone()))
            .collect();

        let format_obj = |items: &[(String, Value)]| -> String {
            let mut s = String::from("{");
            for (idx, (k, v)) in items.iter().enumerate() {
                if idx > 0 {
                    s.push(',');
                }
                let k_json = String::from_utf8(
                    canonicalize_value_jcs(&Value::String(k.clone())).expect("key JCS"),
                )
                .expect("utf8 key");
                let v_json = String::from_utf8(canonicalize_value_jcs(v).expect("val JCS"))
                    .expect("utf8 val");
                s.push_str(&k_json);
                s.push(':');
                s.push_str(&v_json);
            }
            s.push('}');
            s
        };

        let fwd_raw = format_obj(&unique);
        let mut rev = unique.clone();
        rev.reverse();
        let rev_raw = format_obj(&rev);

        let fwd_val = decode_strict_json(fwd_raw.as_bytes()).expect("decode fwd");
        let rev_val = decode_strict_json(rev_raw.as_bytes()).expect("decode rev");

        let fwd_jcs = canonicalize_value_jcs(&fwd_val).expect("jcs fwd");
        let rev_jcs = canonicalize_value_jcs(&rev_val).expect("jcs rev");
        assert_eq!(fwd_jcs, rev_jcs);

        let fwd_digest = domain_digest_hex("ken.proptest/v1", &fwd_val).expect("digest fwd");
        let rev_digest = domain_digest_hex("ken.proptest/v1", &rev_val).expect("digest rev");
        assert_eq!(fwd_digest, rev_digest);
    }

    #[test]
    fn decode_and_jcs_normalize_negative_zero_to_zero(
        frac_zeros in 1usize..8,
        exp in -10i32..=10,
    ) {
        let token = format!("-0.{}e{exp}", "0".repeat(frac_zeros));
        let parsed = decode_strict_json(token.as_bytes()).expect("parse -0.0 token");
        let jcs = canonicalize_value_jcs(&parsed).expect("JCS -0.0");
        assert_eq!(jcs, b"0");
    }

    #[test]
    fn domain_digest_matches_framing_and_separates_domains(
        domain_a in valid_domain(),
        domain_b in valid_domain(),
        value in safe_json_value(),
    ) {
        let framed = domain_framed_bytes(&domain_a, &value).expect("framed bytes");
        let mut hasher = Sha256::new();
        hasher.update(&framed);
        let expected = hex::encode(hasher.finalize());

        let actual = domain_digest_hex(&domain_a, &value).expect("domain digest");
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 64);

        let other = domain_digest_hex(&domain_b, &value).expect("other domain digest");
        if domain_a != domain_b {
            assert_ne!(actual, other, "distinct domains must produce distinct digests");
        }
    }
}
