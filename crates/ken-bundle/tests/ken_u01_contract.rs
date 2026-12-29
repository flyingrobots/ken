//! Contract tests for U01 / DC01: Publisher authority validation separate from query access.
//!
//! Oracle: RFC 12 §2 (DC01), ADR 0003, `docs/topics/verification/evidence-exam.md` (DC01),
//! and `fixtures/publisher/dc01_release_policy_v1.json` + `fixtures/publisher/dc01_grant_matrix.json`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_bundle::publisher::{
    AuthReason, CatalogPairBinding, ContributionBounds, EffectiveInterval, GrantEffect,
    HistoryAvailability, OverlapResolution, PolicyError, PolicyRegistryError, PreStagingOutcome,
    PublicReleaseStatus, QueryAccessState, RELEASE_BLOCKED_CODE, RELEASE_POLICY_VERSION,
    ReleaseAuthRequest, ReleaseAuthorizer, ReleaseGrant, ReleaseMode, ReleasePolicy,
    ReleaseVerdict, RestrictedAggregateRules, SessionExportState, TrustedPolicyRegistry,
    authorize_before_staging, parse_release_policy_json,
};
use serde::Deserialize;

const FIXTURE_POLICY_JSON: &str =
    include_str!("../../../fixtures/publisher/dc01_release_policy_v1.json");
const FIXTURE_MATRIX_JSON: &str =
    include_str!("../../../fixtures/publisher/dc01_grant_matrix.json");

const TRUSTED_ISSUER: &str = "ken.policy-owner.synthetic/v1";
const BASE_CATALOG_DIGEST: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
const SIDECAR_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const ACTIVE_EPOCH_SECS: i64 = 1_775_000_000;

fn load_fixture_authorizer() -> (ReleasePolicy, ReleaseAuthorizer) {
    let policy = parse_release_policy_json(FIXTURE_POLICY_JSON).expect("valid DC01 fixture policy");
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry
        .register_policy(policy.clone())
        .expect("trusted issuer policy registers cleanly");
    (policy, ReleaseAuthorizer::new(registry))
}

fn golden_allow_request() -> ReleaseAuthRequest {
    ReleaseAuthRequest {
        policy_id: "policy.dc01.synthetic".to_owned(),
        policy_revision: 1,
        principal: "analyst.alice".to_owned(),
        audience: "audience.public-web".to_owned(),
        purpose: "purpose.public-report".to_owned(),
        destination: "dest.public-cdn".to_owned(),
        operation: "export_bundle".to_owned(),
        catalog_pair: CatalogPairBinding::new(BASE_CATALOG_DIGEST, SIDECAR_DIGEST)
            .expect("valid catalog pair"),
        provider_namespace: "parley.synthetic".to_owned(),
        scope: "repo_daily_traffic".to_owned(),
        mode: ReleaseMode::PublicMaterial,
        requested_fields: BTreeSet::from(["day".to_owned(), "views".to_owned()]),
        requested_relationships: BTreeSet::from(["repo_to_traffic".to_owned()]),
        requested_transformations: BTreeSet::from(["identity".to_owned()]),
        output_shape: "bundle.portable/v1".to_owned(),
        template: "template.public-report/v1".to_owned(),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        evaluated_at_epoch_secs: ACTIVE_EPOCH_SECS,
        query_access: QueryAccessState::Established,
        session_export: SessionExportState::Authorized,
        overlap_resolution: OverlapResolution::Resolved,
        history_availability: HistoryAvailability::Available,
        active_review_triggers: BTreeSet::new(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantMatrixFixture {
    policy_id: String,
    policy_revision: u64,
    cases: Vec<GrantMatrixCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantMatrixCase {
    id: String,
    principal: String,
    audience: String,
    purpose: String,
    destination: String,
    operation: String,
    scope: String,
    mode: ReleaseMode,
    fields: Vec<String>,
    output_shape: String,
    template: String,
    evaluated_at_epoch_secs: i64,
    query_access: QueryAccessState,
    session_export: SessionExportState,
    expected_verdict: ReleaseVerdict,
    expected_staged: bool,
}

mod ken_u01_contract {
    use super::*;

    /// Oracle: Issue #106 Acceptance (`ken_u01_contract::golden`) and RFC 12 DC01.
    /// An established query without an export grant yields `Deny` before staging.
    #[test]
    fn golden() {
        let (policy, authorizer) = load_fixture_authorizer();
        assert_eq!(policy.version(), RELEASE_POLICY_VERSION);
        assert_eq!(policy.revision(), 1);
        assert_eq!(policy.policy_digest().len(), 64);

        // Positive control: trusted policy + explicit destination + active grant allows staging.
        let allow_req = golden_allow_request();
        let staged_calls = AtomicUsize::new(0);
        let staged_bytes = AtomicUsize::new(0);
        let outcome = authorize_before_staging(&authorizer, &allow_req, |decision| {
            staged_calls.fetch_add(1, Ordering::SeqCst);
            staged_bytes.fetch_add(64, Ordering::SeqCst);
            Ok::<_, ()>(decision.subject_digest().to_owned())
        })
        .expect("staging callback returns Ok");

        match outcome {
            PreStagingOutcome::Staged { decision, .. } => {
                assert_eq!(decision.verdict(), ReleaseVerdict::Allow);
                assert_eq!(decision.public_status(), PublicReleaseStatus::Allowed);
                assert_eq!(decision.policy_revision(), 1);
                assert_eq!(decision.policy_digest(), Some(policy.policy_digest()));
                assert_eq!(decision.matched_grant_ids(), &["grant-public-active"]);
                assert_eq!(decision.deny_reasons(), []);
                assert_eq!(decision.review_reasons(), []);
            }
            PreStagingOutcome::Blocked { decision } => {
                panic!("expected Allow for golden request, got Blocked: {decision:?}");
            }
        }
        assert_eq!(staged_calls.load(Ordering::SeqCst), 1);
        assert_eq!(staged_bytes.load(Ordering::SeqCst), 64);

        // Golden refusal: established query + session export flag = true,
        // but principal `analyst.bob` has NO export grant for `audience.public-web` / `dest.public-cdn`.
        let mut no_grant_req = golden_allow_request();
        no_grant_req.principal = "analyst.bob".to_owned();
        assert_eq!(no_grant_req.query_access, QueryAccessState::Established);
        assert_eq!(no_grant_req.session_export, SessionExportState::Authorized);

        let blocked_stage_calls = AtomicUsize::new(0);
        let blocked_stage_bytes = AtomicUsize::new(0);
        let blocked = authorize_before_staging(&authorizer, &no_grant_req, |_| {
            blocked_stage_calls.fetch_add(1, Ordering::SeqCst);
            blocked_stage_bytes.fetch_add(128, Ordering::SeqCst);
            Ok::<_, ()>(())
        })
        .expect("pre-staging returns structured Blocked outcome");

        match blocked {
            PreStagingOutcome::Blocked { decision } => {
                assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
                assert!(decision.verdict().blocks_release());
                assert_eq!(
                    decision.public_status(),
                    PublicReleaseStatus::Blocked {
                        code: RELEASE_BLOCKED_CODE
                    }
                );
                assert!(
                    decision
                        .deny_reasons()
                        .contains(&AuthReason::MissingExportGrant),
                    "expected MissingExportGrant, got {:?}",
                    decision.deny_reasons()
                );
            }
            PreStagingOutcome::Staged { .. } => {
                panic!("established query without export grant must never stage");
            }
        }
        assert_eq!(
            blocked_stage_calls.load(Ordering::SeqCst),
            0,
            "zero staging calls allowed on Deny"
        );
        assert_eq!(
            blocked_stage_bytes.load(Ordering::SeqCst),
            0,
            "zero bytes staged on Deny"
        );
    }

    /// Oracle: Issue #106 Acceptance (`ken_u01_contract::boundary`) and RFC 12 §2.
    /// Unknown classification yields `Review`. A simultaneous expired grant still yields `Deny`.
    #[test]
    fn boundary() {
        let (_policy, authorizer) = load_fixture_authorizer();

        // 1. Unknown classification (absent from policy.field_classifications) with active grant -> Review.
        let mut unknown_req = golden_allow_request();
        unknown_req
            .requested_fields
            .insert("unclassified_score".to_owned());

        let review_calls = AtomicUsize::new(0);
        let review_outcome = authorize_before_staging(&authorizer, &unknown_req, |_| {
            review_calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        })
        .expect("review returns Blocked");

        match review_outcome {
            PreStagingOutcome::Blocked { decision } => {
                assert_eq!(decision.verdict(), ReleaseVerdict::Review);
                assert!(decision.verdict().blocks_release());
                assert_eq!(
                    decision.public_status(),
                    PublicReleaseStatus::Blocked {
                        code: RELEASE_BLOCKED_CODE
                    }
                );
                assert_eq!(decision.deny_reasons(), []);
                assert!(
                    decision
                        .review_reasons()
                        .contains(&AuthReason::UnknownClassification {
                            field: "unclassified_score".to_owned(),
                        }),
                    "expected UnknownClassification review reason, got {:?}",
                    decision.review_reasons()
                );
            }
            PreStagingOutcome::Staged { .. } => {
                panic!("unknown classification must block staging with Review");
            }
        }
        assert_eq!(
            review_calls.load(Ordering::SeqCst),
            0,
            "Review must write zero bytes and never call staging"
        );

        // 1b. Explicit `"unknown"` classification in policy also yields Review.
        let mut explicit_unknown_req = golden_allow_request();
        explicit_unknown_req
            .requested_fields
            .insert("explicit_unknown_field".to_owned());
        let explicit_unknown_decision = authorizer.authorize(&explicit_unknown_req);
        assert_eq!(explicit_unknown_decision.verdict(), ReleaseVerdict::Review);
        assert!(explicit_unknown_decision.review_reasons().contains(
            &AuthReason::UnknownClassification {
                field: "explicit_unknown_field".to_owned(),
            }
        ));

        // 2. Simultaneous unknown classification AND expired grant -> Deny wins over Review!
        let mut combined_req = golden_allow_request();
        combined_req.audience = "audience.partner-alpha".to_owned();
        combined_req.purpose = "purpose.partner-briefing".to_owned();
        combined_req.destination = "dest.partner-drop".to_owned();
        combined_req.requested_fields =
            BTreeSet::from(["day".to_owned(), "unclassified_score".to_owned()]);
        // grant-expired-partner ends at 1_770_000_000; ACTIVE_EPOCH_SECS is 1_775_000_000.
        combined_req.evaluated_at_epoch_secs = ACTIVE_EPOCH_SECS;

        let deny_calls = AtomicUsize::new(0);
        let deny_outcome = authorize_before_staging(&authorizer, &combined_req, |_| {
            deny_calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        })
        .expect("simultaneous expired grant + unknown classification returns Blocked");

        match deny_outcome {
            PreStagingOutcome::Blocked { decision } => {
                assert_eq!(
                    decision.verdict(),
                    ReleaseVerdict::Deny,
                    "known prohibition (expired grant) must win over uncertainty (unknown classification)"
                );
                assert!(
                    decision.deny_reasons().contains(&AuthReason::ExpiredGrant {
                        grant_id: "grant-expired-partner".to_owned(),
                    }),
                    "expected ExpiredGrant deny reason, got {:?}",
                    decision.deny_reasons()
                );
                assert!(
                    decision
                        .review_reasons()
                        .contains(&AuthReason::UnknownClassification {
                            field: "unclassified_score".to_owned(),
                        }),
                    "audit decision should retain concurrent review reason as well"
                );
            }
            PreStagingOutcome::Staged { .. } => {
                panic!("simultaneous expired grant + unknown classification must never stage");
            }
        }
        assert_eq!(deny_calls.load(Ordering::SeqCst), 0);
    }
}

/// Verifies every row of `fixtures/publisher/dc01_grant_matrix.json` against the trusted policy.
#[test]
fn synthetic_grant_matrix_matches_expected_verdicts() {
    let (_policy, authorizer) = load_fixture_authorizer();
    let matrix: GrantMatrixFixture =
        serde_json::from_str(FIXTURE_MATRIX_JSON).expect("valid grant matrix fixture");
    assert_eq!(matrix.policy_id, "policy.dc01.synthetic");
    assert_eq!(matrix.policy_revision, 1);
    assert!(
        !matrix.cases.is_empty(),
        "matrix must have non-zero witness count"
    );

    for case in &matrix.cases {
        let mut req = golden_allow_request();
        req.policy_id.clone_from(&matrix.policy_id);
        req.policy_revision = matrix.policy_revision;
        req.principal.clone_from(&case.principal);
        req.audience.clone_from(&case.audience);
        req.purpose.clone_from(&case.purpose);
        req.destination.clone_from(&case.destination);
        req.operation.clone_from(&case.operation);
        req.scope.clone_from(&case.scope);
        req.mode = case.mode;
        req.requested_fields = case.fields.iter().cloned().collect();
        req.requested_relationships = if case.scope == "repo_daily_traffic" {
            BTreeSet::from(["repo_to_traffic".to_owned()])
        } else {
            BTreeSet::new()
        };
        req.output_shape.clone_from(&case.output_shape);
        req.template.clone_from(&case.template);
        req.evaluated_at_epoch_secs = case.evaluated_at_epoch_secs;
        req.query_access = case.query_access;
        req.session_export = case.session_export;

        let calls = AtomicUsize::new(0);
        let outcome = authorize_before_staging(&authorizer, &req, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ()>(())
        })
        .expect("matrix evaluation succeeds");

        let (actual_verdict, actual_staged) = match outcome {
            PreStagingOutcome::Staged { decision, .. } => (decision.verdict(), true),
            PreStagingOutcome::Blocked { decision } => (decision.verdict(), false),
        };
        assert_eq!(
            actual_verdict, case.expected_verdict,
            "matrix case `{}` verdict mismatch",
            case.id
        );
        assert_eq!(
            actual_staged, case.expected_staged,
            "matrix case `{}` staging mismatch",
            case.id
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            usize::from(case.expected_staged),
            "matrix case `{}` staging call count mismatch",
            case.id
        );
    }
}

/// Oracle: Issue #106 Known Failure Modes + RFC 12 §2.
/// A caller-provided label or untrusted issuer can never confer export authority.
#[test]
fn untrusted_issuer_and_caller_labels_never_confer_authority() {
    // 1. Policy signed by an untrusted issuer is rejected by TrustedPolicyRegistry.
    let mut raw: serde_json::Value =
        serde_json::from_str(FIXTURE_POLICY_JSON).expect("parse fixture json");
    raw["issuer"] = serde_json::Value::String("catalog.uploader.untrusted".to_owned());
    let untrusted_policy =
        parse_release_policy_json(&raw.to_string()).expect("syntactically valid policy");

    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    let err = registry
        .register_policy(untrusted_policy)
        .expect_err("untrusted issuer must be refused at registration");
    assert_eq!(
        err,
        PolicyRegistryError::UntrustedIssuer {
            issuer: "catalog.uploader.untrusted".to_owned()
        }
    );

    // 2. Revoking an issuer after registration denies all subsequent requests.
    let (policy, _) = load_fixture_authorizer();
    let mut revocable = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    revocable.register_policy(policy).expect("register ok");
    revocable.revoke_issuer(TRUSTED_ISSUER);
    let authorizer = ReleaseAuthorizer::new(revocable);
    let decision = authorizer.authorize(&golden_allow_request());
    assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
    assert!(
        decision
            .deny_reasons()
            .contains(&AuthReason::UntrustedIssuer {
                issuer: TRUSTED_ISSUER.to_owned()
            })
    );

    // 3. Injecting unknown caller-provided fields like `"exportAuthority": "allow"` into policy JSON fails decoding.
    let mut injected: serde_json::Value =
        serde_json::from_str(FIXTURE_POLICY_JSON).expect("parse fixture json");
    injected["callerExportOverride"] = serde_json::Value::Bool(true);
    assert!(matches!(
        parse_release_policy_json(&injected.to_string()),
        Err(PolicyError::InvalidSchema(_))
    ));

    // 4. Caller-provided catalog labels held outside the trusted policy have zero effect.
    let (_policy, trusted_authorizer) = load_fixture_authorizer();
    let _untrusted_catalog_labels = BTreeMap::from([
        ("unclassified_score".to_owned(), "public".to_owned()),
        ("export_grant".to_owned(), "allow".to_owned()),
    ]);
    let mut req = golden_allow_request();
    req.requested_fields.insert("unclassified_score".to_owned());
    // Still Review because classification comes exclusively from trusted policy.
    assert_eq!(
        trusted_authorizer.authorize(&req).verdict(),
        ReleaseVerdict::Review
    );
}

/// Oracle: Issue #106 Edges & Effective Intervals.
/// Exact half-open `[not_before, not_after)` boundaries on both policy and grant intervals.
#[test]
fn effective_interval_half_open_boundaries_and_policy_expiry() {
    let (_policy, authorizer) = load_fixture_authorizer();

    // grant-expired-partner is [1767225600, 1770000000)
    let mut req = golden_allow_request();
    req.audience = "audience.partner-alpha".to_owned();
    req.purpose = "purpose.partner-briefing".to_owned();
    req.destination = "dest.partner-drop".to_owned();

    // At not_before: active -> Allow
    req.evaluated_at_epoch_secs = 1_767_225_600;
    assert_eq!(authorizer.authorize(&req).verdict(), ReleaseVerdict::Allow);

    // One second before not_after: active -> Allow
    req.evaluated_at_epoch_secs = 1_769_999_999;
    assert_eq!(authorizer.authorize(&req).verdict(), ReleaseVerdict::Allow);

    // Exact not_after: expired -> Deny(ExpiredGrant) while query stays Established!
    req.evaluated_at_epoch_secs = 1_770_000_000;
    let expired = authorizer.authorize(&req);
    assert_eq!(expired.verdict(), ReleaseVerdict::Deny);
    assert!(expired.deny_reasons().contains(&AuthReason::ExpiredGrant {
        grant_id: "grant-expired-partner".to_owned(),
    }));

    // Policy interval [1767225600, 1798761600): before policy start -> PolicyNotYetEffective.
    let mut early = golden_allow_request();
    early.evaluated_at_epoch_secs = 1_767_225_599;
    let early_dec = authorizer.authorize(&early);
    assert_eq!(early_dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        early_dec
            .deny_reasons()
            .contains(&AuthReason::PolicyNotYetEffective)
    );

    // At policy end -> PolicyExpired.
    let mut late = golden_allow_request();
    late.evaluated_at_epoch_secs = 1_798_761_600;
    let late_dec = authorizer.authorize(&late);
    assert_eq!(late_dec.verdict(), ReleaseVerdict::Deny);
    assert!(late_dec.deny_reasons().contains(&AuthReason::PolicyExpired));
}

/// Oracle: Issue #106 Fuzz & Stress — Permute grant order and verify digest and verdict invariance.
#[test]
fn grant_order_permutations_preserve_policy_digest_and_verdicts() {
    let (base_policy, base_authorizer) = load_fixture_authorizer();
    let raw_value: serde_json::Value =
        serde_json::from_str(FIXTURE_POLICY_JSON).expect("fixture parses");
    let grants = raw_value["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 6);

    // Deterministic seeded LCG (no ambient randomness) permuting the 6 grants 32 times.
    let probe_requests = [
        golden_allow_request(),
        {
            let mut r = golden_allow_request();
            r.principal = "analyst.carol".to_owned();
            r
        },
        {
            let mut r = golden_allow_request();
            r.requested_fields.insert("unclassified_score".to_owned());
            r
        },
        {
            let mut r = golden_allow_request();
            r.audience = "audience.partner-alpha".to_owned();
            r.purpose = "purpose.partner-briefing".to_owned();
            r.destination = "dest.partner-drop".to_owned();
            r.requested_fields.insert("unclassified_score".to_owned());
            r
        },
    ];
    let baseline_decisions: Vec<_> = probe_requests
        .iter()
        .map(|req| base_authorizer.authorize(req))
        .collect();

    let mut seed: u64 = 0x5EED_DC01_0000_0106;
    for iteration in 0..32u64 {
        let mut permuted_grants = grants.clone();
        // Fisher-Yates using deterministic LCG
        for i in (1..permuted_grants.len()).rev() {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let j = usize::try_from(seed >> 33).expect("fits usize") % (i + 1);
            permuted_grants.swap(i, j);
        }
        let mut cloned = raw_value.clone();
        cloned["grants"] = serde_json::Value::Array(permuted_grants);
        let parsed =
            parse_release_policy_json(&cloned.to_string()).expect("permuted policy parses");
        assert_eq!(
            parsed.policy_digest(),
            base_policy.policy_digest(),
            "policy digest must be invariant to grant order (iteration {iteration})"
        );
        let mut reg = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
        reg.register_policy(parsed).expect("register ok");
        let auth = ReleaseAuthorizer::new(reg);

        for (idx, req) in probe_requests.iter().enumerate() {
            let dec = auth.authorize(req);
            assert_eq!(
                dec, baseline_decisions[idx],
                "decision must be invariant to grant permutation (iter {iteration}, probe {idx})"
            );
        }
    }
}

type RequestMutator = fn(&mut ReleaseAuthRequest);

fn subject_coordinate_mutations() -> Vec<(&'static str, bool, RequestMutator)> {
    vec![
        ("policy_id", true, |r| {
            "policy.other".clone_into(&mut r.policy_id);
        }),
        ("policy_revision", true, |r| r.policy_revision = 2),
        ("principal", true, |r| {
            "analyst.bob".clone_into(&mut r.principal);
        }),
        ("audience", true, |r| {
            "audience.finance-exec".clone_into(&mut r.audience);
        }),
        ("purpose", true, |r| {
            "purpose.board-review".clone_into(&mut r.purpose);
        }),
        ("destination", true, |r| {
            "dest.finance-vault".clone_into(&mut r.destination);
        }),
        ("operation", true, |r| {
            "export_summary".clone_into(&mut r.operation);
        }),
        ("base_catalog_digest", true, |r| {
            r.catalog_pair = CatalogPairBinding::new("3".repeat(64), SIDECAR_DIGEST).unwrap();
        }),
        ("sidecar_digest", true, |r| {
            r.catalog_pair = CatalogPairBinding::new(BASE_CATALOG_DIGEST, "4".repeat(64)).unwrap();
        }),
        ("provider_namespace", true, |r| {
            "parley.untrusted".clone_into(&mut r.provider_namespace);
        }),
        ("scope", true, |r| {
            "payroll_summary".clone_into(&mut r.scope);
        }),
        ("mode", true, |r| r.mode = ReleaseMode::FullDisclosure),
        ("requested_fields", true, |r| {
            r.requested_fields.insert("unauthorized_col".to_owned());
        }),
        ("requested_relationships", true, |r| {
            r.requested_relationships.insert("secret_join".to_owned());
        }),
        ("requested_transformations", true, |r| {
            r.requested_transformations.insert("custom_udf".to_owned());
        }),
        ("output_shape", true, |r| {
            "table.summary/v1".clone_into(&mut r.output_shape);
        }),
        ("template", true, |r| {
            "template.restricted-sum/v1".clone_into(&mut r.template);
        }),
        ("distribution_conditions", true, |r| {
            r.distribution_conditions.clear();
        }),
        ("query_access_denied", false, |r| {
            r.query_access = QueryAccessState::Denied;
        }),
        ("query_access_requires_evidence", false, |r| {
            r.query_access = QueryAccessState::RequiresEvidence;
        }),
        ("session_export", false, |r| {
            r.session_export = SessionExportState::Denied;
        }),
    ]
}

/// Oracle: Issue #106 Fuzz & Stress — Mutate each subject coordinate independently.
/// Every mutation must yield `Deny`, and subject coordinate mutations must change `subject_digest`.
#[test]
fn mutating_each_subject_coordinate_independently_denies() {
    let (_base_policy, base_authorizer) = load_fixture_authorizer();
    let base_req = golden_allow_request();
    let base_decision = base_authorizer.authorize(&base_req);
    assert_eq!(base_decision.verdict(), ReleaseVerdict::Allow);

    let mutations = subject_coordinate_mutations();
    assert!(
        mutations.len() >= 21,
        "all subject coordinates must be tested"
    );
    for (name, changes_subject_digest, mutate) in mutations {
        let mut mutated = base_req.clone();
        mutate(&mut mutated);
        let dec = base_authorizer.authorize(&mutated);
        assert_eq!(
            dec.verdict(),
            ReleaseVerdict::Deny,
            "mutating coordinate `{name}` must yield Deny, got {dec:?}"
        );
        if changes_subject_digest {
            assert_ne!(
                dec.subject_digest(),
                base_decision.subject_digest(),
                "mutating subject coordinate `{name}` must change subject_digest"
            );
        }
    }
}

/// Verifies strict parse-validate-admit rejections on malformed `ken.release-policy/v1` inputs.
#[test]
fn strict_policy_parser_rejects_malformed_and_unsafe_inputs() {
    // Wrong version
    let mut wrong_ver: serde_json::Value = serde_json::from_str(FIXTURE_POLICY_JSON).unwrap();
    wrong_ver["version"] = serde_json::Value::String("ken.release-policy/v2".to_owned());
    assert!(matches!(
        parse_release_policy_json(&wrong_ver.to_string()),
        Err(PolicyError::UnsupportedVersion { .. })
    ));

    // Inverted effective interval (notBefore >= notAfter)
    let mut bad_interval: serde_json::Value = serde_json::from_str(FIXTURE_POLICY_JSON).unwrap();
    bad_interval["effectiveInterval"]["notBeforeEpochSecs"] = serde_json::json!(1_798_761_600);
    bad_interval["effectiveInterval"]["notAfterEpochSecs"] = serde_json::json!(1_798_761_600);
    assert!(matches!(
        parse_release_policy_json(&bad_interval.to_string()),
        Err(PolicyError::InvalidEffectiveInterval { .. })
    ));

    // Duplicate grantId
    let mut dup_grant: serde_json::Value = serde_json::from_str(FIXTURE_POLICY_JSON).unwrap();
    let first = dup_grant["grants"][0].clone();
    dup_grant["grants"].as_array_mut().unwrap().push(first);
    assert!(matches!(
        parse_release_policy_json(&dup_grant.to_string()),
        Err(PolicyError::DuplicateGrantId { .. })
    ));

    // Restricted aggregate k < 2
    let mut small_k: serde_json::Value = serde_json::from_str(FIXTURE_POLICY_JSON).unwrap();
    small_k["restrictedAggregate"]["minDistinctUnits"] = serde_json::json!(1);
    assert!(matches!(
        parse_release_policy_json(&small_k.to_string()),
        Err(PolicyError::InvalidRestrictedAggregate { .. })
    ));

    // Duplicate JSON object key rejected by ken-canon strict decoder
    let dup_key_json = r#"{"version":"ken.release-policy/v1","version":"ken.release-policy/v1"}"#;
    assert!(matches!(
        parse_release_policy_json(dup_key_json),
        Err(PolicyError::Canon(_))
    ));
}

/// Verifies RFC 12 §2 uncertainty conditions (unresolved overlap, missing history, review triggers)
/// yield `Review` alone and `Deny` when paired with an explicit denial.
#[test]
fn review_uncertainty_conditions_yield_review_alone_and_deny_with_prohibition() {
    let (_policy, authorizer) = load_fixture_authorizer();

    // Unresolved overlap -> Review
    let mut overlap_req = golden_allow_request();
    overlap_req.overlap_resolution = OverlapResolution::Unresolved;
    let dec = authorizer.authorize(&overlap_req);
    assert_eq!(dec.verdict(), ReleaseVerdict::Review);
    assert!(
        dec.review_reasons()
            .contains(&AuthReason::UnresolvedAudienceOverlap)
    );

    // Missing history -> Review
    let mut history_req = golden_allow_request();
    history_req.history_availability = HistoryAvailability::Missing;
    let dec = authorizer.authorize(&history_req);
    assert_eq!(dec.verdict(), ReleaseVerdict::Review);
    assert!(dec.review_reasons().contains(&AuthReason::MissingHistory));

    // Matched review trigger -> Review
    let mut trigger_req = golden_allow_request();
    trigger_req
        .active_review_triggers
        .insert("trigger.novel-cohort".to_owned());
    let dec = authorizer.authorize(&trigger_req);
    assert_eq!(dec.verdict(), ReleaseVerdict::Review);
    assert!(
        dec.review_reasons()
            .contains(&AuthReason::ReviewTriggerMatched {
                trigger: "trigger.novel-cohort".to_owned(),
            })
    );

    // Combined with missing session export -> Deny wins!
    trigger_req.session_export = SessionExportState::Denied;
    let dec = authorizer.authorize(&trigger_req);
    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(
        dec.deny_reasons()
            .contains(&AuthReason::SessionExportNotAuthorized)
    );
    assert!(
        dec.review_reasons()
            .contains(&AuthReason::ReviewTriggerMatched {
                trigger: "trigger.novel-cohort".to_owned(),
            })
    );
}

fn authorizer_with_custom_deny(deny_grant: ReleaseGrant) -> ReleaseAuthorizer {
    let base_policy = parse_release_policy_json(FIXTURE_POLICY_JSON).expect("valid fixture");
    let mut spec = base_policy.to_spec();
    // Broaden alice's allow grant so we can test targeted Deny on every scope dimension
    // against an overlapping Allow grant.
    let allow = spec
        .grants
        .iter_mut()
        .find(|g| g.grant_id == "grant-public-active")
        .expect("grant-public-active exists");
    allow
        .allowed_output_shapes
        .insert("table.summary/v1".to_owned());
    allow
        .allowed_templates
        .insert("template.restricted-sum/v1".to_owned());
    spec.grants.push(deny_grant);
    let policy = ReleasePolicy::from_spec(spec).expect("policy with deny grant validates");
    let mut registry = TrustedPolicyRegistry::new([TRUSTED_ISSUER]);
    registry.register_policy(policy).expect("register ok");
    ReleaseAuthorizer::new(registry)
}

fn base_alice_deny_grant(grant_id: &str) -> ReleaseGrant {
    ReleaseGrant {
        grant_id: grant_id.to_owned(),
        effect: GrantEffect::Deny,
        effective_interval: EffectiveInterval::new(1_767_225_600, 1_798_761_600).unwrap(),
        mode: ReleaseMode::PublicMaterial,
        principals: BTreeSet::from(["analyst.alice".to_owned()]),
        audience: "audience.public-web".to_owned(),
        purpose: "purpose.public-report".to_owned(),
        destination: "dest.public-cdn".to_owned(),
        operations: BTreeSet::from(["export_bundle".to_owned()]),
        catalog_pair: CatalogPairBinding::new(BASE_CATALOG_DIGEST, SIDECAR_DIGEST).unwrap(),
        scopes: BTreeSet::from(["repo_daily_traffic".to_owned()]),
        allowed_fields: BTreeSet::new(),
        allowed_relationships: BTreeSet::new(),
        allowed_output_shapes: BTreeSet::new(),
        allowed_templates: BTreeSet::new(),
        distribution_conditions: BTreeSet::new(),
    }
}

/// Oracle: F-1 Baker Street finding — Explicit `Deny` grants must evaluate ALL scope dimensions
/// (`allowed_fields`, `allowed_relationships`, `allowed_output_shapes`, `allowed_templates`)
/// and cannot be bypassed by an overlapping `Allow` grant.
#[test]
fn explicit_deny_grant_enforces_field_relationship_output_shape_template_and_blanket_scope() {
    // 1. Field-scoped deny: blocks requests touching `views`, allows requests with only `day`.
    let mut field_deny = base_alice_deny_grant("deny-field-views");
    field_deny.allowed_fields = BTreeSet::from(["views".to_owned()]);
    let auth = authorizer_with_custom_deny(field_deny);

    let req_with_views = golden_allow_request();
    let dec = auth.authorize(&req_with_views);
    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(dec.deny_reasons().contains(&AuthReason::ExplicitGrantDeny {
        grant_id: "deny-field-views".to_owned(),
    }));
    let mut req_only_day = golden_allow_request();
    req_only_day.requested_fields = BTreeSet::from(["day".to_owned()]);
    assert_eq!(
        auth.authorize(&req_only_day).verdict(),
        ReleaseVerdict::Allow
    );

    // 2. Relationship-scoped deny: blocks requests touching `repo_to_traffic`, allows requests
    // without that relationship. Also verify multi-dimension deny cannot be bypassed when
    // `allowed_fields` does not match but `allowed_relationships` does.
    let mut rel_deny = base_alice_deny_grant("deny-rel-traffic");
    rel_deny.allowed_relationships = BTreeSet::from(["repo_to_traffic".to_owned()]);
    let auth = authorizer_with_custom_deny(rel_deny);

    let dec = auth.authorize(&golden_allow_request());
    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(dec.deny_reasons().contains(&AuthReason::ExplicitGrantDeny {
        grant_id: "deny-rel-traffic".to_owned(),
    }));
    let mut req_no_rel = golden_allow_request();
    req_no_rel.requested_relationships.clear();
    assert_eq!(auth.authorize(&req_no_rel).verdict(), ReleaseVerdict::Allow);

    let mut multi_rel_deny = base_alice_deny_grant("deny-field-or-rel");
    multi_rel_deny.allowed_fields = BTreeSet::from(["repo".to_owned()]);
    multi_rel_deny.allowed_relationships = BTreeSet::from(["repo_to_traffic".to_owned()]);
    let auth = authorizer_with_custom_deny(multi_rel_deny);
    let dec = auth.authorize(&golden_allow_request());
    assert_eq!(
        dec.verdict(),
        ReleaseVerdict::Deny,
        "relationship deny must trigger even when allowed_fields does not overlap"
    );
    assert!(dec.deny_reasons().contains(&AuthReason::ExplicitGrantDeny {
        grant_id: "deny-field-or-rel".to_owned(),
    }));

    // 3. Output-shape-scoped deny: blocks `bundle.portable/v1`, allows `table.summary/v1`.
    let mut shape_deny = base_alice_deny_grant("deny-shape-portable");
    shape_deny.allowed_fields = BTreeSet::from(["repo".to_owned()]);
    shape_deny.allowed_output_shapes = BTreeSet::from(["bundle.portable/v1".to_owned()]);
    let auth = authorizer_with_custom_deny(shape_deny);

    let dec = auth.authorize(&golden_allow_request());
    assert_eq!(
        dec.verdict(),
        ReleaseVerdict::Deny,
        "output-shape deny must not be bypassed by overlapping allow grant"
    );
    assert!(dec.deny_reasons().contains(&AuthReason::ExplicitGrantDeny {
        grant_id: "deny-shape-portable".to_owned(),
    }));
    let mut req_other_shape = golden_allow_request();
    req_other_shape.output_shape = "table.summary/v1".to_owned();
    assert_eq!(
        auth.authorize(&req_other_shape).verdict(),
        ReleaseVerdict::Allow
    );

    // 4. Template-scoped deny: blocks `template.public-report/v1`, allows `template.restricted-sum/v1`.
    let mut tmpl_deny = base_alice_deny_grant("deny-template-public");
    tmpl_deny.allowed_fields = BTreeSet::from(["repo".to_owned()]);
    tmpl_deny.allowed_templates = BTreeSet::from(["template.public-report/v1".to_owned()]);
    let auth = authorizer_with_custom_deny(tmpl_deny);

    let dec = auth.authorize(&golden_allow_request());
    assert_eq!(
        dec.verdict(),
        ReleaseVerdict::Deny,
        "template deny must not be bypassed by overlapping allow grant"
    );
    assert!(dec.deny_reasons().contains(&AuthReason::ExplicitGrantDeny {
        grant_id: "deny-template-public".to_owned(),
    }));
    let mut req_other_tmpl = golden_allow_request();
    req_other_tmpl.template = "template.restricted-sum/v1".to_owned();
    assert_eq!(
        auth.authorize(&req_other_tmpl).verdict(),
        ReleaseVerdict::Allow
    );

    // 5. Blanket deny: all four scope dimensions empty denies the entire core subject.
    let blanket_deny = base_alice_deny_grant("deny-blanket-alice");
    let auth = authorizer_with_custom_deny(blanket_deny);
    let mut req_minimal = golden_allow_request();
    req_minimal.requested_fields = BTreeSet::from(["day".to_owned()]);
    req_minimal.requested_relationships.clear();
    req_minimal.output_shape = "table.summary/v1".to_owned();
    req_minimal.template = "template.restricted-sum/v1".to_owned();
    let dec = auth.authorize(&req_minimal);
    assert_eq!(dec.verdict(), ReleaseVerdict::Deny);
    assert!(dec.deny_reasons().contains(&AuthReason::ExplicitGrantDeny {
        grant_id: "deny-blanket-alice".to_owned(),
    }));
}

/// Oracle: F-1 Baker Street finding — `distribution_conditions` must never be silently
/// dropped on a `Deny` grant; policy validation rejects non-empty `distributionConditions` on `Deny`.
#[test]
fn deny_grant_rejects_non_empty_distribution_conditions() {
    let mut raw: serde_json::Value = serde_json::from_str(FIXTURE_POLICY_JSON).unwrap();
    let deny_grant = raw["grants"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|g| g["grantId"] == "grant-carol-explicit-deny")
        .expect("carol deny grant present");
    deny_grant["distributionConditions"] = serde_json::json!(["cond.no-redistribution"]);

    assert!(matches!(
        parse_release_policy_json(&raw.to_string()),
        Err(PolicyError::GrantOutOfPolicyScope { grant_id, .. })
            if grant_id == "grant-carol-explicit-deny"
    ));

    let base_policy = parse_release_policy_json(FIXTURE_POLICY_JSON).unwrap();
    let mut spec = base_policy.to_spec();
    let mut bad_deny = base_alice_deny_grant("deny-with-cond");
    bad_deny
        .distribution_conditions
        .insert("cond.no-redistribution".to_owned());
    spec.grants.push(bad_deny);
    assert!(matches!(
        ReleasePolicy::from_spec(spec),
        Err(PolicyError::GrantOutOfPolicyScope { grant_id, .. })
            if grant_id == "deny-with-cond"
    ));
}

/// Oracle: F-3 Baker Street finding — Direct `serde::Deserialize` of invariant-bearing
/// policy value types must enforce the same invariants as `::new()`.
#[test]
fn direct_deserialization_of_policy_value_types_enforces_invariants() {
    // EffectiveInterval: inverted, zero-width, and unsafe integer bounds rejected.
    assert!(
        serde_json::from_str::<EffectiveInterval>(
            r#"{"notBeforeEpochSecs":100,"notAfterEpochSecs":100}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EffectiveInterval>(
            r#"{"notBeforeEpochSecs":200,"notAfterEpochSecs":100}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EffectiveInterval>(
            r#"{"notBeforeEpochSecs":0,"notAfterEpochSecs":9007199254740992}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EffectiveInterval>(
            r#"{"notBeforeEpochSecs":100,"notAfterEpochSecs":200}"#
        )
        .is_ok()
    );

    // CatalogPairBinding: blank and NUL digests rejected.
    assert!(
        serde_json::from_str::<CatalogPairBinding>(
            r#"{"baseCatalogDigest":"   ","sidecarDigest":"2222"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<CatalogPairBinding>(
            r#"{"baseCatalogDigest":"1111","sidecarDigest":"a\u0000b"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<CatalogPairBinding>(
            r#"{"baseCatalogDigest":"1111","sidecarDigest":"2222"}"#
        )
        .is_ok()
    );

    // ContributionBounds: min >= max and unsafe ints rejected.
    assert!(
        serde_json::from_str::<ContributionBounds>(r#"{"minMinorUnits":50,"maxMinorUnits":50}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<ContributionBounds>(r#"{"minMinorUnits":50,"maxMinorUnits":10}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<ContributionBounds>(
            r#"{"minMinorUnits":0,"maxMinorUnits":9007199254740992}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ContributionBounds>(r#"{"minMinorUnits":0,"maxMinorUnits":50}"#)
            .is_ok()
    );

    // RestrictedAggregateRules: k < 2, k > MAX_SAFE_INT, and nested invalid bounds rejected.
    assert!(
        serde_json::from_str::<RestrictedAggregateRules>(
            r#"{"minDistinctUnits":1,"contributionBounds":{"minMinorUnits":0,"maxMinorUnits":50}}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RestrictedAggregateRules>(
            r#"{"minDistinctUnits":9007199254740992,"contributionBounds":{"minMinorUnits":0,"maxMinorUnits":50}}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RestrictedAggregateRules>(
            r#"{"minDistinctUnits":5,"contributionBounds":{"minMinorUnits":50,"maxMinorUnits":50}}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RestrictedAggregateRules>(
            r#"{"minDistinctUnits":5,"contributionBounds":{"minMinorUnits":0,"maxMinorUnits":50}}"#
        )
        .is_ok()
    );
}
