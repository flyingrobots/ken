//! `N02` acceptance tests for `ken-numeric` over published `bunny-num` `0.8.0`.

use ken_numeric::{
    BINARY64_FINITE_PROFILE_ID, BackendCapabilities, Binary64Error, Binary64Finite,
    ConversionError, ConversionPolicy, KEN_BINARY64_PROFILE_ID, add, div, from_f64_normalized,
    mul, normalize_zero, parse_literal, require_strict_backend, sub, sum_canonical,
};

#[test]
fn profile_ids_are_versioned_and_stable() {
    assert_eq!(BINARY64_FINITE_PROFILE_ID, "bunny.binary64.finite/v1");
    assert_eq!(KEN_BINARY64_PROFILE_ID, "ken.binary64.finite/v1");
}

#[test]
fn negative_zero_normalizes_to_positive_zero() {
    let neg_zero = parse_literal("-0.0", ConversionPolicy::Exact)
        .expect("parse -0.0")
        .value();
    assert_eq!(neg_zero.to_bits(), Binary64Finite::POSITIVE_ZERO.to_bits());
    assert_eq!(
        normalize_zero(Binary64Finite::NEGATIVE_ZERO).to_bits(),
        Binary64Finite::POSITIVE_ZERO.to_bits()
    );
    let neg = from_f64_normalized(-1.0, "init").expect("-1.0");
    let zero = from_f64_normalized(0.0, "init").expect("0.0");
    assert_eq!(mul(neg, zero).expect("mul").to_bits(), 0);
}

#[test]
fn cancellation_and_canonical_order_are_preserved() {
    let big = from_f64_normalized(1e16, "big").expect("1e16");
    let neg_big = from_f64_normalized(-1e16, "neg_big").expect("-1e16");
    let one = from_f64_normalized(1.0, "one").expect("1.0");

    // (1e16 + 1.0) + (-1e16) == 0.0 under canonical left-to-right IEEE-754 order.
    let order_a = sum_canonical(&[big, one, neg_big]).expect("order_a");
    // (1e16 + -1e16) + 1.0 == 1.0 under different traversal order.
    let order_b = sum_canonical(&[big, neg_big, one]).expect("order_b");

    assert_eq!(order_a.to_bits(), 0.0_f64.to_bits());
    assert_eq!(order_b.to_bits(), 1.0_f64.to_bits());
    assert_ne!(order_a, order_b);
}

#[test]
fn subnormal_and_overflow_fixtures() {
    let min_sub = Binary64Finite::MIN_POSITIVE_SUBNORMAL;
    assert!(min_sub.is_subnormal());
    let doubled = add(min_sub, min_sub).expect("2 * min_sub");
    assert!(doubled.is_subnormal());

    // Overflow in literal parsing and arithmetic must fail closed.
    let overflow_lit = parse_literal("1e400", ConversionPolicy::RoundNearestTiesEven);
    assert!(matches!(
        overflow_lit,
        Err(Binary64Error::Conversion(ConversionError::Overflow))
    ));

    let max = Binary64Finite::MAX;
    assert!(matches!(
        add(max, max),
        Err(Binary64Error::NonFinite { op: "add" })
    ));
    assert!(matches!(
        sub(Binary64Finite::MIN, max),
        Err(Binary64Error::NonFinite { op: "sub" })
    ));
    let one = from_f64_normalized(1.0, "one").expect("1.0");
    let zero = Binary64Finite::POSITIVE_ZERO;
    assert!(matches!(
        div(one, zero),
        Err(Binary64Error::NonFinite { op: "div" })
    ));
    assert!(matches!(
        from_f64_normalized(f64::NAN, "nan"),
        Err(Binary64Error::NonFinite { op: "nan" })
    ));
}

#[test]
fn exact_literal_policy_rejects_rounding_and_underflow() {
    assert!(matches!(
        parse_literal("0.1", ConversionPolicy::Exact),
        Err(Binary64Error::Conversion(ConversionError::PrecisionLoss))
    ));
    assert!(
        parse_literal("0.1", ConversionPolicy::RoundNearestTiesEven)
            .expect("rounded 0.1")
            .is_rounded()
    );
    assert!(
        parse_literal("0.5", ConversionPolicy::Exact)
            .expect("exact 0.5")
            .is_exact()
    );
    assert!(matches!(
        parse_literal("1e-400", ConversionPolicy::ExactIntegralOtherwiseRound),
        Err(Binary64Error::Conversion(ConversionError::Underflow))
    ));
}

#[test]
fn backend_refuses_missing_n02_guarantees() {
    let ok = BackendCapabilities {
        preserves_operation_order: true,
        disables_implicit_fma: true,
        round_nearest_ties_even: true,
    };
    assert!(require_strict_backend(ok).is_ok());
    assert!(matches!(
        require_strict_backend(BackendCapabilities {
            preserves_operation_order: false,
            ..ok
        }),
        Err(Binary64Error::BackendRefused { .. })
    ));
    assert!(matches!(
        require_strict_backend(BackendCapabilities {
            disables_implicit_fma: false,
            ..ok
        }),
        Err(Binary64Error::BackendRefused { .. })
    ));
    assert!(matches!(
        require_strict_backend(BackendCapabilities {
            round_nearest_ties_even: false,
            ..ok
        }),
        Err(Binary64Error::BackendRefused { .. })
    ));
}
