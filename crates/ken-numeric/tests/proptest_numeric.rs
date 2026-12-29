//! Property-based tests for `ken-numeric` exact arithmetic identities,
//! rational reduction, `-0.0` normalization, and profile identity digests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use ken_numeric::{
    Binary64Finite, ExactBigInt, ExactBigRational, ExactBudget, ExactTracker, NumericProfile, add,
    bind_derivation_identity, div, from_f64_normalized, mul, normalize_zero, profile_digest_hex,
    sub, sum_canonical,
};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::Signed;
use proptest::prelude::*;
use proptest::test_runner::{Config, FileFailurePersistence};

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

fn non_zero_i64() -> impl Strategy<Value = i64> {
    any::<i64>().prop_filter("non-zero denominator", |&d| d != 0)
}

fn finite_f64() -> impl Strategy<Value = f64> {
    (-1e6_f64..1e6_f64).prop_filter("finite", |f| f.is_finite())
}

fn non_zero_finite_f64() -> impl Strategy<Value = f64> {
    finite_f64().prop_filter("non-zero", |&f| f != 0.0)
}

fn rat_from_i64(num: i64, den: i64, tracker: &ExactTracker) -> ExactBigRational {
    ExactBigRational::new(BigInt::from(num), BigInt::from(den), tracker).expect("valid rational")
}

proptest! {
    #![proptest_config(proptest_config())]

    #[test]
    fn exact_bigint_add_is_commutative_and_associative(
        a in any::<i128>(),
        b in any::<i128>(),
        c in any::<i128>(),
    ) {
        let mut t = ExactTracker::new(ExactBudget::default());
        let ea = ExactBigInt::from_i128(a, &t).expect("a");
        let eb = ExactBigInt::from_i128(b, &t).expect("b");
        let ec = ExactBigInt::from_i128(c, &t).expect("c");

        let ab = ea.add(&eb, &mut t).expect("a+b");
        let ba = eb.add(&ea, &mut t).expect("b+a");
        assert_eq!(ab, ba);

        let left = ab.add(&ec, &mut t).expect("(a+b)+c");
        let bc = eb.add(&ec, &mut t).expect("b+c");
        let right = ea.add(&bc, &mut t).expect("a+(b+c)");
        assert_eq!(left, right);
    }

    #[test]
    fn exact_bigint_mul_is_commutative_associative_and_distributive(
        a in any::<i64>(),
        b in any::<i64>(),
        c in any::<i64>(),
    ) {
        let mut t = ExactTracker::new(ExactBudget::default());
        let ea = ExactBigInt::from_i128(i128::from(a), &t).expect("a");
        let eb = ExactBigInt::from_i128(i128::from(b), &t).expect("b");
        let ec = ExactBigInt::from_i128(i128::from(c), &t).expect("c");

        let ab = ea.mul(&eb, &mut t).expect("a*b");
        let ba = eb.mul(&ea, &mut t).expect("b*a");
        assert_eq!(ab, ba);

        let left = ab.mul(&ec, &mut t).expect("(a*b)*c");
        let bc = eb.mul(&ec, &mut t).expect("b*c");
        let right = ea.mul(&bc, &mut t).expect("a*(b*c)");
        assert_eq!(left, right);

        let b_plus_c = eb.add(&ec, &mut t).expect("b+c");
        let lhs = ea.mul(&b_plus_c, &mut t).expect("a*(b+c)");
        let ac = ea.mul(&ec, &mut t).expect("a*c");
        let rhs = ab.add(&ac, &mut t).expect("a*b + a*c");
        assert_eq!(lhs, rhs);
    }

    #[test]
    fn exact_bigint_add_sub_inverse_and_zero_identity(
        a in any::<i128>(),
        b in any::<i128>(),
    ) {
        let mut t = ExactTracker::new(ExactBudget::default());
        let ea = ExactBigInt::from_i128(a, &t).expect("a");
        let eb = ExactBigInt::from_i128(b, &t).expect("b");
        let zero = ExactBigInt::zero();

        assert_eq!(ea.add(&zero, &mut t).expect("a+0"), ea);
        assert_eq!(ea.sub(&zero, &mut t).expect("a-0"), ea);
        assert_eq!(ea.sub(&ea, &mut t).expect("a-a"), zero);
        assert_eq!(ea.add(&eb, &mut t).expect("a+b").sub(&eb, &mut t).expect("(a+b)-b"), ea);
    }

    #[test]
    fn exact_rational_reduction_and_scaling_invariance(
        num in any::<i128>(),
        den in any::<i128>().prop_filter("non-zero denominator", |&d| d != 0),
        scale in non_zero_i64(),
    ) {
        let t = ExactTracker::new(ExactBudget::default());
        let r = ExactBigRational::new(BigInt::from(num), BigInt::from(den), &t).expect("r");

        let n: BigInt = r.num_string().parse().expect("num parse");
        let d: BigInt = r.den_string().parse().expect("den parse");
        assert!(d.is_positive(), "denominator must be positive: {r}");
        assert_eq!(n.abs().gcd(&d), BigInt::from(1), "must be reduced: {r}");
        if n == BigInt::from(0) {
            assert_eq!(r.num_string(), "0");
            assert_eq!(r.den_string(), "1");
        }

        let k = BigInt::from(scale);
        let scaled = ExactBigRational::new(BigInt::from(num) * &k, BigInt::from(den) * &k, &t)
            .expect("scaled rational");
        assert_eq!(r, scaled, "scaling numerator and denominator must not change reduced value");
    }

    #[test]
    fn exact_rational_add_and_mul_are_commutative_and_associative(
        n1 in any::<i64>(), d1 in non_zero_i64(),
        n2 in any::<i64>(), d2 in non_zero_i64(),
        n3 in any::<i64>(), d3 in non_zero_i64(),
    ) {
        let mut t = ExactTracker::new(ExactBudget::default());
        let r1 = rat_from_i64(n1, d1, &t);
        let r2 = rat_from_i64(n2, d2, &t);
        let r3 = rat_from_i64(n3, d3, &t);

        let r1_plus_r2 = r1.add(&r2, &mut t).expect("r1+r2");
        assert_eq!(r1_plus_r2, r2.add(&r1, &mut t).expect("r2+r1"));
        let add_left = r1_plus_r2.add(&r3, &mut t).expect("(r1+r2)+r3");
        let add_right = r1.add(&r2.add(&r3, &mut t).expect("r2+r3"), &mut t).expect("r1+(r2+r3)");
        assert_eq!(add_left, add_right);

        let r1_mul_r2 = r1.mul(&r2, &mut t).expect("r1*r2");
        assert_eq!(r1_mul_r2, r2.mul(&r1, &mut t).expect("r2*r1"));
        let mul_left = r1_mul_r2.mul(&r3, &mut t).expect("(r1*r2)*r3");
        let mul_right = r1.mul(&r2.mul(&r3, &mut t).expect("r2*r3"), &mut t).expect("r1*(r2*r3)");
        assert_eq!(mul_left, mul_right);
    }

    #[test]
    fn binary64_normalizes_negative_zero_across_operations(x in non_zero_finite_f64()) {
        let neg_zero_bits = (-0.0_f64).to_bits();
        let pos_zero_bits = 0.0_f64.to_bits();
        assert_ne!(neg_zero_bits, pos_zero_bits);

        let fx = from_f64_normalized(x, "x").expect("finite x");
        let nz = from_f64_normalized(-0.0, "neg_zero").expect("normalized -0.0");
        assert_eq!(nz.to_f64().to_bits(), pos_zero_bits);
        assert_eq!(normalize_zero(Binary64Finite::try_from_f64(-0.0).unwrap()).to_f64().to_bits(), pos_zero_bits);

        assert_eq!(sub(fx, fx).expect("x-x").to_f64().to_bits(), pos_zero_bits);
        assert_eq!(mul(fx, nz).expect("x*0").to_f64().to_bits(), pos_zero_bits);
        assert_eq!(add(nz, nz).expect("0+0").to_f64().to_bits(), pos_zero_bits);
        assert_eq!(div(nz, fx).expect("0/x").to_f64().to_bits(), pos_zero_bits);
    }

    #[test]
    fn binary64_sum_canonical_matches_left_to_right_add(
        vals in prop::collection::vec(finite_f64(), 0..32),
    ) {
        let inputs: Vec<Binary64Finite> = vals
            .into_iter()
            .map(|v| from_f64_normalized(v, "elem").expect("finite element"))
            .collect();
        let expected = inputs
            .iter()
            .try_fold(Binary64Finite::POSITIVE_ZERO, |acc, &v| add(acc, v))
            .expect("fold sum");
        let actual = sum_canonical(&inputs).expect("sum_canonical");
        assert_eq!(actual.to_f64().to_bits(), expected.to_f64().to_bits());
        if actual.is_zero() {
            assert_eq!(actual.to_f64().to_bits(), 0.0_f64.to_bits());
        }
    }

    #[test]
    fn profile_identity_is_deterministic_and_separates_profiles(
        q in "[a-f0-9]{8,16}",
        c in "[a-f0-9]{8,16}",
        cat in "[a-f0-9]{8,16}",
    ) {
        let p_exact = profile_digest_hex(NumericProfile::ExactV1).expect("exact digest");
        let p_bin = profile_digest_hex(NumericProfile::Binary64FiniteV1).expect("bin64 digest");
        assert_ne!(p_exact, p_bin);

        let id_exact_1 = bind_derivation_identity(&q, &c, &cat, NumericProfile::ExactV1).expect("id1");
        let id_exact_2 = bind_derivation_identity(&q, &c, &cat, NumericProfile::ExactV1).expect("id2");
        let id_bin = bind_derivation_identity(&q, &c, &cat, NumericProfile::Binary64FiniteV1).expect("id3");

        assert_eq!(id_exact_1, id_exact_2);
        assert_ne!(id_exact_1, id_bin);
    }
}
