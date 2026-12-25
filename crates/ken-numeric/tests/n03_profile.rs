//! `N03` acceptance tests for numeric profile identity and statistic refusal.

use ken_numeric::{
    NumericProfile, ProfileError, StatisticOp, bind_derivation_identity, profile_digest_hex,
    require_supported_statistic,
};

#[test]
fn profile_digests_are_deterministic_and_distinct() {
    let exact_a = profile_digest_hex(NumericProfile::ExactV1).expect("exact digest");
    let exact_b = profile_digest_hex(NumericProfile::ExactV1).expect("exact digest 2");
    let b64 = profile_digest_hex(NumericProfile::Binary64FiniteV1).expect("b64 digest");

    assert_eq!(exact_a.len(), 64);
    assert_eq!(exact_a, exact_b);
    assert_ne!(exact_a, b64);
}

#[test]
fn changing_profile_changes_derivation_identity() {
    let d_exact = bind_derivation_identity(
        "query-digest-1",
        "cut-digest-1",
        "catalog-digest-1",
        NumericProfile::ExactV1,
    )
    .expect("exact binding");
    let d_b64 = bind_derivation_identity(
        "query-digest-1",
        "cut-digest-1",
        "catalog-digest-1",
        NumericProfile::Binary64FiniteV1,
    )
    .expect("b64 binding");
    assert_ne!(d_exact, d_b64);
}

#[test]
fn unsupported_statistics_are_refused() {
    for ok in [
        StatisticOp::Sum,
        StatisticOp::Count,
        StatisticOp::Avg,
        StatisticOp::Min,
        StatisticOp::Max,
        StatisticOp::Median,
    ] {
        assert!(require_supported_statistic(ok).is_ok());
    }

    for bad in [
        StatisticOp::Correlation,
        StatisticOp::Regression,
        StatisticOp::Nnls,
        StatisticOp::Quantile,
        StatisticOp::Sketch,
    ] {
        assert!(matches!(
            require_supported_statistic(bad),
            Err(ProfileError::UnsupportedStatistic { .. })
        ));
    }
}
