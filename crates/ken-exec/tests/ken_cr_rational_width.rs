//! End-to-end regression tests for PR #144 findings `CR-4` and `CR-7`:
//! - `CR-4`: branch row decoding (`decode_silver_rows`) and execution accept exact
//!   rationals wider than `i128` (such as `2^127 / 1`) while still rejecting unreduced
//!   wide rationals (such as `2^128 / 2`).
//! - `CR-7`: a forward join `AVG` producing `2^127 / 1` (and a wide non-integer ratio)
//!   succeeds through `emit_forward_join_receipt`, `encode_join_receipt_json`,
//!   `decode_join_receipt_json`, `verify_join_receipt`, and
//!   `verify_join_receipt_against_forward_result`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;

use ken_canon::ExactInt;
use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
use ken_compiler::containment::SegmentRow;
use ken_compiler::evidence::{
    AuthorityKind, CanonicalValue, CompletenessKind, ObservationKind, TypedFieldRef,
};
use ken_compiler::join_coverage::{
    CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
    CheckedJoinExecutionContext, CountingJoinProvider, CutBoundJoinProvider, JoinCoverageBudget,
    JoinEvidenceProducerAuth, JoinMatchCoverageMode, JoinProducerRequest, JoinProducerSigningMode,
    JoinSubjectBinding, LeftInputEvidence, OfflineJoinWitnessVerifier, ProducedJoinEvidence,
    RightMatchEvidence, admit_join_checked, produce_join_evidence,
};
use ken_compiler::trust::{
    AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, PinnedCatalogPair,
    TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey, UtcTimestamp,
    trust_snapshot_digest_hex,
};
use ken_compiler::{
    AggregateOp, AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_V2_VERSION,
    DiagnosticDisclosurePolicy, ExprV2, JOIN_EXECUTION_PROFILE_V2, JoinAuthorizationPolicy,
    JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand, JoinSide, Layer, MeasureV2,
    QueryIrV2, QueryNodeV2, RelationRef, SemanticType,
};
use ken_exec::{
    BranchCutProvider, BranchExecError, BranchRelationSchema, CutProvider, ExecContext,
    ExecutionMetadata, ForwardJoinBudget, ForwardJoinDispatchRequest, ForwardJoinResult,
    InMemoryCutProvider, Row, Value, decode_join_receipt_json, decode_silver_rows,
    emit_forward_join_receipt, encode_join_receipt_json, execute_forward_join, verify_join_receipt,
    verify_join_receipt_against_forward_result,
};
use ken_history::{AssertionId, SilverRow};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};
use serde_json::json;

/// `2^127 = 170141183460469231731687303715884105728` (one above `i128::MAX`).
const TWO_POW_127: &str = "170141183460469231731687303715884105728";
/// `2^128 = 340282366920938463463374607431768211456`.
const TWO_POW_128: &str = "340282366920938463463374607431768211456";
/// `2^127 + 1 = 170141183460469231731687303715884105729`.
const TWO_POW_127_PLUS_1: &str = "170141183460469231731687303715884105729";
/// `2^128 + 1 = 340282366920938463463374607431768211457`.
const TWO_POW_128_PLUS_1: &str = "340282366920938463463374607431768211457";

const BASE_CATALOG_JSON: &str =
    include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
const COMPANION_CATALOG_JSON: &str =
    include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");

const CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ADMISSION_POLICY_DIGEST: &str =
    "6666666666666666666666666666666666666666666666666666666666666666";
const PROVIDER_KIND: &str = "parley-vous";
const NAMESPACE: &str = "storeA";
const RESOLVER_VERSION: &str = "ken.resolver/v1";
const BRANCH_MAIN: &str = "branch:main";
const ISSUER_ID: &str = "ken.join-evidence-attester/v1";
const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
const AUDIENCE: &str = "audience:internal-analytics";
const POPULATION_SCOPE: &str = "storeA;relations=Customer,Order;layer=silver";
const KEY_ID: &str = "key-cr-width-2026";
const SECRET_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

const VALID_FROM: &str = "2026-01-01T00:00:00Z";
const CUT_TIME: &str = "2026-06-15T12:00:00Z";
const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

fn ts(raw: &str) -> UtcTimestamp {
    UtcTimestamp::parse(raw).expect("valid UTC timestamp")
}

fn exact_int_str(raw: &str) -> Value {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::parse_str(raw, &mut tracker).expect("exact int"))
}

fn seg_int_str(raw: &str) -> CanonicalValue {
    CanonicalValue::ExactInt(ExactInt::parse(raw).expect("exact int"))
}

fn branch_schema() -> BranchRelationSchema {
    BranchRelationSchema {
        relation: "metrics".to_owned(),
        fact_id_field: Some("id".to_owned()),
        fields: vec![
            TypedFieldRef {
                field_id: "id".to_owned(),
                semantic_type: SemanticType::String,
                unit: None,
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "avg_score".to_owned(),
                semantic_type: SemanticType::ExactRational,
                unit: None,
                currency: None,
                temporal_role: None,
            },
        ],
    }
}

fn make_silver_row(fact_id: &str, num: &str, den: &str) -> SilverRow {
    SilverRow {
        fact_id: fact_id.to_owned(),
        payload: json!({
            "id": fact_id,
            "avg_score": {
                "$type": "ken.rational/v1",
                "num": num,
                "den": den,
            }
        }),
        winner: AssertionId {
            run: "run-001".to_owned(),
            seq: 1,
        },
        evidence_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_owned(),
        effective_at: 1_700_000_000,
        observed_at: 1_700_000_001,
    }
}

#[test]
fn cr4_branch_row_decode_and_provider_scan_accept_wide_rational_two_pow_127() {
    let schema = branch_schema();
    let silver_rows = vec![make_silver_row("f1", TWO_POW_127, "1")];
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let ctx = ExecContext::with_scopes(["metrics"]);

    let rows = decode_silver_rows(&silver_rows, &schema, &mut tracker, &ctx)
        .expect("2^127/1 rational must decode in branch provider");
    assert_eq!(rows.len(), 1);
    match rows[0].fields.get("avg_score") {
        Some(Value::ExactRational(rat)) => {
            assert_eq!(rat.num_string(), TWO_POW_127);
            assert_eq!(rat.den_string(), "1");
        }
        other => panic!("expected ExactRational(2^127/1), got {other:?}"),
    }

    let provider = BranchCutProvider::for_baseline(CUT_A, "metrics", rows);
    let scanned = provider
        .scan(
            &RelationRef {
                layer: Layer::Silver,
                name: "metrics".to_owned(),
                schema_digest: None,
            },
            CUT_A,
            &ctx,
        )
        .expect("branch provider scan succeeds");
    assert_eq!(scanned.len(), 1);
}

#[test]
fn cr4_branch_row_decode_rejects_unreduced_wide_rational() {
    let schema = branch_schema();
    let silver_rows = vec![make_silver_row("f-unreduced", TWO_POW_128, "2")];
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let ctx = ExecContext::with_scopes(["metrics"]);

    let err = decode_silver_rows(&silver_rows, &schema, &mut tracker, &ctx)
        .expect_err("unreduced 2^128/2 must be rejected");
    assert!(
        matches!(
            err,
            BranchExecError::RowDecode {
                ref fact_id,
                ref field_id,
                ref detail,
            } if fact_id == "f-unreduced"
                && field_id == "avg_score"
                && detail.contains("unreduced rational")
        ),
        "expected RowDecode citing unreduced rational, got {err:?}"
    );
}

struct ExecutedForwardBundle {
    checked: CheckedJoinExecutionContext,
    produced: ProducedJoinEvidence,
    ir: QueryIrV2,
    exec_ctx: ExecContext,
    result: ForwardJoinResult,
}

fn build_trust_and_verifier() -> (TrustSnapshot, String, OfflineJoinWitnessVerifier) {
    let mut verifier = OfflineJoinWitnessVerifier::new();
    let active_key_digest = verifier
        .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
        .expect("register key");
    let snapshot = TrustSnapshot {
        format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
        snapshot_id: "trust-cr7-2026".to_owned(),
        valid_from: VALID_FROM.to_owned(),
        valid_until: VALID_UNTIL.to_owned(),
        freshness_policy: FreshnessPolicy::OfflinePinned,
        require_pinned_snapshot_digest: true,
        require_witness_expiry: true,
        authorities: vec![TrustedAuthority {
            issuer_id: ISSUER_ID.to_owned(),
            scope: AuthorityScope {
                allowed_authority_kinds: vec![AuthorityKind::Attested],
                allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
                allowed_providers: vec![PROVIDER_KIND.to_owned()],
                allowed_namespaces: vec![NAMESPACE.to_owned()],
                allowed_audiences: vec![AUDIENCE.to_owned()],
                allowed_layers: vec![Layer::Silver],
                allowed_relations: vec!["Customer".to_owned(), "Order".to_owned()],
                allowed_claim_kinds: vec![
                    CompletenessKind::CompleteRelation,
                    CompletenessKind::CompleteKeySet,
                    CompletenessKind::EmptyCompleteRange,
                ],
                allowed_scope_digests: Vec::new(),
            },
            pinned_keys: vec![TrustedKey {
                key_id: KEY_ID.to_owned(),
                algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                key_digest: active_key_digest,
                status: KeyStatus::Active,
            }],
            valid_from: Some(VALID_FROM.to_owned()),
            valid_until: Some(VALID_UNTIL.to_owned()),
            revoked: false,
        }],
        revoked_issuers: Vec::new(),
        revoked_key_ids: Vec::new(),
        snapshot_digest: None,
    };
    let trust_digest = trust_snapshot_digest_hex(&snapshot).expect("trust digest");
    (snapshot, trust_digest, verifier)
}

fn build_auth() -> CheckedAuthorization {
    CheckedAuthorization {
        audience: AUDIENCE.to_owned(),
        grant: AudienceGrant::Entitled,
        population_scope: POPULATION_SCOPE.to_owned(),
        permitted_observations: BTreeSet::from([
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ]),
        authorized_relations: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
        disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
    }
}

fn build_forward_avg_ir(pair: &CheckedCatalogPair) -> QueryIrV2 {
    QueryIrV2 {
        version: DATA_QUERY_IR_V2_VERSION.to_owned(),
        companion_digest: pair.companion_digest().to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Inner,
                relationship: "purchase".to_owned(),
                direction: JoinDirection::Forward,
                left: JoinOperand::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "Order".to_owned(),
                        schema_digest: None,
                    },
                },
                right: JoinOperand::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "Customer".to_owned(),
                        schema_digest: None,
                    },
                },
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "buyer".to_owned(),
                    right_field: "id".to_owned(),
                }],
            })),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "avg_cents".to_owned(),
                op: AggregateOp::Avg,
                expr: Some(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactRational,
            }],
        },
    }
}

fn subject_binding(relation: &str) -> JoinSubjectBinding {
    JoinSubjectBinding {
        relation: relation.to_owned(),
        layer: Layer::Silver,
        provider_kind: PROVIDER_KIND.to_owned(),
        namespace: NAMESPACE.to_owned(),
        native_cut_digest: CUT_A.to_owned(),
        cut_timestamp: ts(CUT_TIME),
        resolver_version: RESOLVER_VERSION.to_owned(),
        branch_id: BRANCH_MAIN.to_owned(),
    }
}

fn build_rows(order_cents: &[&str]) -> (Vec<Row>, Vec<SegmentRow>, Vec<Row>, Vec<SegmentRow>) {
    let customers_exec = vec![Row::with_evidence(
        BTreeMap::from([
            ("id".to_owned(), Value::String("A".to_owned())),
            ("region".to_owned(), Value::String("us-east".to_owned())),
        ]),
        vec!["ev:customer:A".to_owned()],
    )];
    let customers_seg = vec![SegmentRow {
        values: BTreeMap::from([
            ("id".to_owned(), CanonicalValue::String("A".to_owned())),
            (
                "region".to_owned(),
                CanonicalValue::String("us-east".to_owned()),
            ),
        ]),
    }];

    let mut orders_exec = Vec::with_capacity(order_cents.len());
    let mut orders_seg = Vec::with_capacity(order_cents.len());
    for (idx, cents) in order_cents.iter().enumerate() {
        let id = (idx + 1).to_string();
        orders_exec.push(Row::with_evidence(
            BTreeMap::from([
                ("id".to_owned(), Value::String(id.clone())),
                ("buyer".to_owned(), Value::String("A".to_owned())),
                ("cents".to_owned(), exact_int_str(cents)),
            ]),
            vec![format!("ev:order:{id}")],
        ));
        orders_seg.push(SegmentRow {
            values: BTreeMap::from([
                ("id".to_owned(), CanonicalValue::String(id)),
                ("buyer".to_owned(), CanonicalValue::String("A".to_owned())),
                ("cents".to_owned(), seg_int_str(cents)),
            ]),
        });
    }
    (orders_exec, orders_seg, customers_exec, customers_seg)
}

fn produce_and_admit_join(
    pair: &CheckedCatalogPair,
    ir: &QueryIrV2,
    subjects: (&JoinSubjectBinding, &JoinSubjectBinding),
    join_auth: &JoinAuthorizationPolicy,
    auth: &CheckedAuthorization,
    segments: (Vec<SegmentRow>, Vec<SegmentRow>),
) -> (CheckedJoinExecutionContext, ProducedJoinEvidence, String) {
    let (left_subj, right_subj) = subjects;
    let (orders_seg, customers_seg) = segments;
    let (snapshot, trust_digest, verifier) = build_trust_and_verifier();
    let mut store = CutBoundJoinProvider::new(
        PROVIDER_KIND,
        NAMESPACE,
        CUT_A,
        ts(CUT_TIME),
        RESOLVER_VERSION,
        BRANCH_MAIN,
    )
    .expect("cut bound provider");
    store
        .insert_relation("Order", orders_seg)
        .expect("insert Order");
    store
        .insert_relation("Customer", customers_seg)
        .expect("insert Customer");
    let counting = CountingJoinProvider::new(&store);
    let producer_auth = JoinEvidenceProducerAuth {
        issuer_id: ISSUER_ID.to_owned(),
        verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
        trust_snapshot_digest: trust_digest.clone(),
        signing_mode: JoinProducerSigningMode::Attested {
            key_id: KEY_ID.to_owned(),
            algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
            secret_hex: SECRET_HEX.to_owned(),
        },
        valid_from: ts(VALID_FROM),
        valid_until: ts(VALID_UNTIL),
    };
    let cancelled = AtomicBool::new(false);
    let produced = produce_join_evidence(
        &JoinProducerRequest {
            ir,
            catalog_pair: pair,
            left_subject: left_subj,
            right_subject: right_subj,
            join_authorization: join_auth,
            checked_authorization: auth,
            desired_mode: JoinMatchCoverageMode::FullRightRelation,
            budget: JoinCoverageBudget::DEFAULT,
            producer_auth: &producer_auth,
            cancelled: &cancelled,
        },
        &counting,
    )
    .expect("produce join evidence");
    let right_full = produced.right_full_witness.as_ref().map(|(w, p)| (w, p));
    let checked = match admit_join_checked(
        &CheckedJoinAdmissionRequest {
            ir,
            catalog_pair: pair,
            left_subject: left_subj,
            right_subject: right_subj,
            join_authorization: join_auth,
            checked_authorization: auth,
            trust_snapshot: &snapshot,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            evaluation_time: ts(EVAL_TIME),
            live_revocation_verified: false,
            left_evidence: Some(LeftInputEvidence {
                witness: &produced.left_witness,
                proof: &produced.left_proof,
                rows: &produced.left_rows,
            }),
            right_evidence: RightMatchEvidence::Witnessed {
                witness: &produced.match_witness,
                proof: &produced.match_proof,
                full_right_coverage: right_full,
            },
            budget: JoinCoverageBudget::DEFAULT,
        },
        &verifier,
        &verifier,
    ) {
        CheckedJoinAdmissionOutcome::Admitted(ctx) => *ctx,
        other => panic!("expected admitted join, got {other:?}"),
    };
    (checked, produced, trust_digest)
}

fn run_forward_avg_cents(order_cents: &[&str]) -> ExecutedForwardBundle {
    let pair: CheckedCatalogPair =
        load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
            .expect("valid Customer/Order catalog pair");
    let pinned = PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest())
        .expect("valid pinned catalog pair");
    let auth = build_auth();
    let ir = build_forward_avg_ir(&pair);
    let left_subj = subject_binding("Order");
    let right_subj = subject_binding("Customer");
    let join_auth =
        JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
    let (orders_exec, orders_seg, customers_exec, customers_seg) = build_rows(order_cents);
    let (checked, produced, trust_digest) = produce_and_admit_join(
        &pair,
        &ir,
        (&left_subj, &right_subj),
        &join_auth,
        &auth,
        (orders_seg, customers_seg),
    );

    let mut provider = InMemoryCutProvider::new();
    provider.insert(CUT_A, "Order", orders_exec);
    provider.insert(CUT_A, "Customer", customers_exec);
    let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
    let contracts = CheckedJoinDispatchContracts {
        left_subject: &left_subj,
        right_subject: &right_subj,
        catalog_pair: &pinned,
        join_authorization: &join_auth,
        checked_authorization: &auth,
        trust_snapshot_digest: &trust_digest,
        admission_policy_digest: ADMISSION_POLICY_DIGEST,
        dispatch_time: ts(DISPATCH_TIME),
        cancelled: &exec_ctx.cancelled,
    };
    let result = execute_forward_join(
        &ForwardJoinDispatchRequest {
            checked: &checked,
            match_witness: &produced.match_witness,
            catalog_pair: &pair,
            ir: &ir,
            contracts: &contracts,
            exec_ctx: &exec_ctx,
            budget: ForwardJoinBudget::DEFAULT,
        },
        &provider,
    )
    .expect("execute forward join");

    ExecutedForwardBundle {
        checked,
        produced,
        ir,
        exec_ctx,
        result,
    }
}

#[test]
fn cr7_forward_join_avg_two_pow_127_roundtrips_and_verifies_join_receipt() {
    let bundle = run_forward_avg_cents(&[TWO_POW_127]);
    let metadata = ExecutionMetadata {
        invocation_id: "inv-cr7-2pow127".to_owned(),
        physical_plan_id: "plan-cr7-avg".to_owned(),
        elapsed_ms: 5,
        cache_hit: false,
    };

    let receipt = emit_forward_join_receipt(
        &bundle.checked,
        &bundle.produced.match_witness,
        &bundle.ir,
        &bundle.exec_ctx,
        &bundle.result,
        metadata,
    )
    .expect("emit_forward_join_receipt must accept 2^127/1 AVG");

    let encoded = encode_join_receipt_json(&receipt).expect("encode receipt JSON");
    let wire_str = std::str::from_utf8(&encoded).expect("valid utf-8 receipt JSON");
    assert!(
        wire_str.contains(&format!(
            r#"{{"$type":"ken.rational/v1","den":"1","num":"{TWO_POW_127}"}}"#
        )),
        "expected canonical tagged 2^127/1 rational in wire JSON: {wire_str}"
    );

    let decoded = decode_join_receipt_json(&encoded).expect("decode receipt JSON");
    assert_eq!(decoded, receipt);

    verify_join_receipt(&decoded).expect("verify_join_receipt must succeed");
    verify_join_receipt_against_forward_result(
        &decoded,
        &bundle.checked,
        &bundle.produced.match_witness,
        &bundle.result,
    )
    .expect("verify_join_receipt_against_forward_result must succeed");
}

#[test]
fn cr7_forward_join_avg_wide_non_integer_rational_roundtrips_and_verifies() {
    // AVG(2^127, 2^127 + 1) = (2^128 + 1) / 2, irreducible and wider than i128.
    let bundle = run_forward_avg_cents(&[TWO_POW_127, TWO_POW_127_PLUS_1]);
    let metadata = ExecutionMetadata {
        invocation_id: "inv-cr7-half".to_owned(),
        physical_plan_id: "plan-cr7-avg-half".to_owned(),
        elapsed_ms: 7,
        cache_hit: false,
    };

    let receipt = emit_forward_join_receipt(
        &bundle.checked,
        &bundle.produced.match_witness,
        &bundle.ir,
        &bundle.exec_ctx,
        &bundle.result,
        metadata,
    )
    .expect("emit_forward_join_receipt must accept (2^128 + 1)/2 AVG");

    let encoded = encode_join_receipt_json(&receipt).expect("encode receipt JSON");
    let decoded = decode_join_receipt_json(&encoded).expect("decode receipt JSON");
    assert_eq!(decoded, receipt);

    match decoded.rows[0].fields.get("avg_cents") {
        Some(CanonicalValue::ExactRational(rat)) => {
            assert_eq!(rat.num(), TWO_POW_128_PLUS_1);
            assert_eq!(rat.den(), "2");
        }
        other => panic!("expected ExactRational((2^128+1)/2), got {other:?}"),
    }

    verify_join_receipt(&decoded).expect("verify_join_receipt must succeed");
    verify_join_receipt_against_forward_result(
        &decoded,
        &bundle.checked,
        &bundle.produced.match_witness,
        &bundle.result,
    )
    .expect("verify_join_receipt_against_forward_result must succeed");
}
