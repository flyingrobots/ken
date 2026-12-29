//! `N01` acceptance tests for `bunny.exact/v1` in `ken-numeric`.

use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactError, ExactTracker,
    avg_ints, even_median_ints,
};

#[test]
fn huge_integer_addition_is_exact_e13() {
    assert_eq!(EXACT_PROFILE_ID, "bunny.exact/v1");
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let a = ExactBigInt::parse_str("9007199254740993", &mut tracker).expect("parse a");
    let b = ExactBigInt::parse_str("2", &mut tracker).expect("parse b");
    let sum = a.add(&b, &mut tracker).expect("sum");
    assert_eq!(sum.to_canonical_string(), "9007199254740995");

    // 256-bit integer exact roundtrip.
    let big = ExactBigInt::parse_str(
        "115792089237316195423570985008687907853269984665640564039457584007913129639935",
        &mut tracker,
    )
    .expect("2^256 - 1");
    let one = ExactBigInt::from_i128(1, &tracker).expect("1");
    let next = big.add(&one, &mut tracker).expect("2^256");
    assert_eq!(
        next.to_canonical_string(),
        "115792089237316195423570985008687907853269984665640564039457584007913129639936"
    );
}

#[test]
fn rational_reduction_signed_zero_and_ordering() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let ten = ExactBigInt::from_i128(10, &tracker).expect("10");
    let twelve = ExactBigInt::from_i128(12, &tracker).expect("12");
    let r = ExactBigRational::from_ints(&ten, &twelve, &tracker).expect("10/12");
    assert_eq!(r.to_string(), "5/6");

    let zero = ExactBigInt::parse_str("-0", &mut tracker).expect("-0");
    assert_eq!(zero.to_canonical_string(), "0");
    let neg_seven = ExactBigInt::from_i128(-7, &tracker).expect("-7");
    let rz = ExactBigRational::from_ints(&zero, &neg_seven, &tracker).expect("0/-7");
    assert_eq!(rz.to_string(), "0/1");

    let one = ExactBigInt::from_i128(1, &tracker).expect("1");
    let two = ExactBigInt::from_i128(2, &tracker).expect("2");
    let avg = avg_ints(&[one.clone(), two.clone()], &mut tracker).expect("avg(1,2)");
    assert_eq!(avg.to_string(), "3/2"); // E14

    let med = even_median_ints(&one, &two, &mut tracker).expect("even median");
    assert_eq!(med, avg);
    assert!(r < avg);
}

#[test]
fn division_by_zero_and_invalid_literals_fail_closed() {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let one = ExactBigInt::from_i128(1, &tracker).expect("1");
    let zero = ExactBigInt::zero();
    assert_eq!(
        one.div_rational(&zero, &mut tracker),
        Err(ExactError::DivisionByZero)
    );
    let r_one = ExactBigRational::from_ints(&one, &one, &tracker).expect("1/1");
    let r_zero = ExactBigRational::from_ints(&zero, &one, &tracker).expect("0/1");
    assert_eq!(
        r_one.div(&r_zero, &mut tracker),
        Err(ExactError::DivisionByZero)
    );

    for bad in ["", "+1", "1.5", "1e10", " 1", "0x10", "-"] {
        assert!(
            matches!(
                ExactBigInt::parse_str(bad, &mut tracker),
                Err(ExactError::InvalidLiteral { .. })
            ),
            "expected InvalidLiteral for {bad:?}"
        );
    }
}

#[test]
fn budgets_reject_excessive_bits_ops_and_retained_values() {
    let mut int_t = ExactTracker::new(ExactBudget {
        max_int_bits: 16,
        ..ExactBudget::default()
    });
    assert!(matches!(
        ExactBigInt::parse_str("100000", &mut int_t),
        Err(ExactError::BudgetExceeded {
            kind: "int_bits",
            ..
        })
    ));

    let mut op_t = ExactTracker::new(ExactBudget {
        max_ops: 1,
        ..ExactBudget::default()
    });
    let one = ExactBigInt::from_i128(1, &op_t).expect("1");
    let _ = one.add(&one, &mut op_t).expect("first op");
    assert!(matches!(
        one.add(&one, &mut op_t),
        Err(ExactError::BudgetExceeded { kind: "ops", .. })
    ));

    let mut ret_t = ExactTracker::new(ExactBudget {
        max_retained_values: 1,
        ..ExactBudget::default()
    });
    ret_t.charge_retained().expect("first retained");
    assert!(matches!(
        ret_t.charge_retained(),
        Err(ExactError::BudgetExceeded {
            kind: "retained_values",
            ..
        })
    ));

    let rational_tracker = ExactTracker::new(ExactBudget {
        max_rational_bits: 8,
        ..ExactBudget::default()
    });
    let big = ExactBigInt::from_i128(1024, &rational_tracker).expect("1024 fits int_bits");
    assert!(matches!(
        ExactBigRational::from_ints(
            &big,
            &ExactBigInt::from_i128(3, &rational_tracker).expect("3"),
            &rational_tracker
        ),
        Err(ExactError::BudgetExceeded {
            kind: "rational_bits",
            ..
        })
    ));
}
