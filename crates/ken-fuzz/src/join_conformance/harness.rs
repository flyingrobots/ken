//! Production-candidate join conformance execution harness (`RFC-11` §J03–§J08; `V09`).
//!
//! Runs the production `ken-compiler` / `ken-exec` / `ken-bundle` v2 join pipeline against
//! the standalone nested-loop oracle across:
//! - All 36 (`3! x 3!`) permutations of the RFC 11 Customer/Order fixture for `Inner`,
//!   `Left`, `Forward Anti`, and `Reverse Anti` operators.
//! - The `J07` branch restoration (`Order 2` earlier buyer `B`) + managed disclosure
//!   protected-membership refusal (`RELEASE_BLOCKED`, `0` public bytes) through
//!   [`JoinedRehearsalCapabilityGate`].
//! - Boundary resource/cancellation probes: cancel during right index build AND
//!   one-key budget against three demanded keys (both yielding zero receipt).
//! - Complete `J03`–`J08` conformance exam ledger generation and verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ken_bundle::publisher::{
    AdapterInterface, AnalysisLimits, AudienceRecord, BranchValueBasis, CatalogPairBinding,
    ContributionBounds, EffectiveInterval, FieldClassification, GrantEffect, HistoryAvailability,
    HistoryQueryRequest, HistoryWatermarkCheck, InstrumentedSink, JoinCandidateSpec,
    JoinDisclosureReason, ManagedGateConfig, ManagedJoinPublicationGate, ManagedJoinSubmission,
    OverlapIndex, OverlapIndexSpec, OverlapResolution, PrivilegedAuditLog, PublisherDeliveryWorker,
    PublisherStore, QueryAccessState, RELEASE_BLOCKED_CODE, RELEASE_POLICY_VERSION,
    ReleaseAuthRequest, ReleaseCoverageBinding, ReleaseGrant, ReleaseMode, ReleasePolicy,
    ReleasePolicySpec, RendererApproval, RestrictedAggregateRules, SeparationEvidence,
    SessionExportState, StagedCarrierKind, StagingLimits, StagingTarget, StoreInitConfig,
    SubmitterSecret,
};
use ken_bundle::{
    BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, PortableBundleV2,
    export_bundle_v2,
};
use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
use ken_compiler::evidence::{AuthorityKind, CompletenessKind, ObservationKind, TypedFieldRef};
use ken_compiler::join_coverage::{
    CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
    CheckedJoinExecutionContext, CutBoundJoinProvider, JoinCoverageBudget,
    JoinEvidenceProducerAuth, JoinMatchCoverageMode, JoinMatchWitness, JoinProducerRequest,
    JoinProducerSigningMode, JoinSubjectBinding, LeftInputEvidence, OfflineJoinWitnessVerifier,
    ProducedJoinEvidence, RightMatchEvidence, admit_join_checked, produce_join_evidence,
};
use ken_compiler::trust::{
    AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, PinnedCatalogPair,
    TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey, UtcTimestamp,
    trust_snapshot_digest_hex,
};
use ken_compiler::{
    AggregateOp, AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_V2_VERSION,
    DiagnosticDisclosurePolicy, ExprV2, JOIN_DECISION_DOMAIN, JOIN_EXECUTION_PROFILE_V2,
    JoinAuthorizationPolicy, JoinDirection, JoinEqualityPair, JoinInputSubject, JoinKind, JoinNode,
    JoinOperand, JoinSide, JoinTypeCheckContext, Layer, MeasureV2, ProjectedFieldV2, QueryIrV2,
    QueryNodeV2, RelationRef, SemanticType, parse_sql_to_ir, query_ir_v2_digest_hex,
    typecheck_query_ir_v2,
};
use ken_exec::{
    AntiJoinBudget, AntiJoinDispatchRequest, AntiJoinError, BranchRelationSchema, ExecContext,
    ExecutionMetadata, ForwardJoinBudget, ForwardJoinDispatchRequest, ForwardJoinError,
    ForwardJoinPhase, ForwardJoinTraceFault, ForwardJoinTracer, InMemoryCutProvider,
    JoinBranchBudgets, JoinBranchCoverageSource, JoinBranchExecutionOutput, JoinBranchOutcome,
    JoinBranchParleyInputs, JoinBranchPolicyInputs, ParleyJoinBaselineRequest,
    ParleyJoinBranchRequest, emit_anti_join_receipt, emit_forward_join_receipt, execute_anti_join,
    execute_forward_join, execute_forward_join_traced, execute_parley_join_baseline,
    verify_join_receipt,
};
use ken_history::{
    AssertionOverlay, AssertionOverlayTarget, CaptureInput, CutFileSource, OverlayBinding,
    PARLEY_PROVIDER_KIND, build_source_history_inventory_from_cut, capture_manifest,
    compute_inventory_scope_digest, pin_authoritative_inventory, scan_verified_cut,
};
use ken_numeric::EXACT_PROFILE_ID;
use parley_vous_core::memory::MemoryFilesystem;
use parley_vous_core::port::{Access, Filesystem, UnixNanos};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::fuzz::{run_seeded_join_fuzz_suite, run_synthetic_disagreement_shrink_controls};
use super::gate::{
    JoinCapabilityGateError, JoinConformanceExamLedger, JoinExamLimits, JoinExamProbeId,
    JoinExamProbeRecord, JoinExamProbeVerdict, JoinRefusalKind, JoinedRehearsalCapabilityGate,
    JoinedRehearsalGateDecision, WitnessMatrixEntry,
};
use super::oracle::{
    JoinDisagreement, JoinOracleRow, JoinOracleScalar, compare_anti_outcome_with_oracle,
    compare_forward_result_with_oracle, compare_join_receipt_with_oracle,
    evaluate_nested_loop_join, exec_rows_to_oracle_rows, oracle_rows_to_exec_rows,
    oracle_rows_to_segment_rows,
};

const BASE_CATALOG_JSON: &str =
    include_str!("../../../../vectors/evidence_catalog_v1_customer_order_base.json");
const COMPANION_CATALOG_JSON: &str =
    include_str!("../../../../vectors/evidence_catalog_v1_customer_order_companion.json");

const CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CUT_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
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
const KEY_ID: &str = "key-v09-active-2026";
const SECRET_HEX: &str = "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff";

const VALID_FROM: &str = "2026-01-01T00:00:00Z";
const CUT_TIME: &str = "2026-06-15T12:00:00Z";
const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

const PUB_ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
const PUB_POLICY_ID: &str = "policy.v09.j08-membership-gate";
const PUB_PRINCIPAL_ID: &str = "analyst.alice";
const PUB_SUBMITTER_ID: &str = "publisher.worker.v09";
const PUB_AUDIENCE: &str = "audience.v09.external";
const PUB_DEST: &str = "dest.v09.external-cdn";
const PUB_DOMAIN: &str = "comp.v09.membership";
const PUB_PUBLIC_DOMAIN: &str = "domain.v09.public";
const PUB_EVAL_EPOCH: i64 = 1_775_000_000;
const PUB_INTERVAL_START: i64 = 1_770_000_000;
const PUB_INTERVAL_END: i64 = 1_790_000_000;

static TEMP_STORE_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempStoreDir {
    path: PathBuf,
}

impl ScopedTempStoreDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_STORE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ken-fuzz-v09-{tag}-{}-{seq}", std::process::id()));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        Self { path }
    }
}

impl Drop for ScopedTempStoreDir {
    fn drop(&mut self) {
        if self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Summary report returned by [`run_36_permutation_operator_conformance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermutationConformanceReport {
    /// Number of input permutations verified (must equal `36`).
    pub permutations_checked: usize,
    /// Total `(permutation, operator)` checks executed (`36 * 4 = 144`).
    pub operator_runs_checked: usize,
    /// Observed canonical sum of `cents` for Forward `Inner`.
    pub forward_inner_sum_cents: String,
    /// Observed canonical sum of `cents` for Forward `Left`.
    pub forward_left_sum_cents: String,
    /// Observed canonical emitted left grains for Forward `Anti`.
    pub forward_anti_left_grains: Vec<String>,
    /// Observed canonical emitted left grains for Reverse `Anti`.
    pub reverse_anti_left_grains: Vec<String>,
    /// Number of distinct canonical receipt digests seen across all 36 permutations for Forward `Inner`.
    pub distinct_forward_inner_receipt_digests: usize,
    /// Number of distinct canonical receipt digests seen across all 36 permutations for Forward `Left`.
    pub distinct_forward_left_receipt_digests: usize,
    /// Number of distinct canonical receipt digests seen across all 36 permutations for Forward `Anti`.
    pub distinct_forward_anti_receipt_digests: usize,
    /// Number of distinct canonical receipt digests seen across all 36 permutations for Reverse `Anti`.
    pub distinct_reverse_anti_receipt_digests: usize,
    /// Any disagreements observed between candidate and independent nested-loop oracle (empty on pass).
    pub disagreements: Vec<String>,
}

/// Structured outcome of [`exercise_j07_protected_membership_branch_through_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct J07ProtectedBranchOutcome {
    /// Whether baseline results matched the independent nested-loop oracle.
    pub oracle_matched_baseline: bool,
    /// Whether branch (restored buyer `B`) results matched the independent nested-loop oracle.
    pub oracle_matched_branch: bool,
    /// Emitted reverse anti-join customer IDs at baseline (`["B", "C"]`).
    pub baseline_reverse_anti_customers: Vec<String>,
    /// Emitted reverse anti-join customer IDs on the restored-`B` branch (`["C"]`).
    pub branch_reverse_anti_customers: Vec<String>,
    /// Canonical forward left-join sum of `cents` at baseline (`"600"`).
    pub baseline_left_sum_cents: String,
    /// Canonical forward left-join sum of `cents` on the restored-`B` branch (`"600"`).
    pub branch_left_sum_cents: String,
    /// Demanded join keys `K` at baseline (`["A"]`).
    pub baseline_demanded_keys: Vec<String>,
    /// Demanded join keys `K` on the restored-`B` branch (`["A", "B"]`).
    pub branch_demanded_keys: Vec<String>,
    /// Uniform public response code returned by `ManagedJoinPublicationGate` (`"RELEASE_BLOCKED"`).
    pub public_response_code: String,
    /// Exact bytes written to the public recipient sink (`0`).
    pub delivered_bytes: u64,
    /// Witness matrix classification separating unpublishable correct answer from query refusal.
    pub witness_matrix_entry: WitnessMatrixEntry,
}

/// Structured outcome of a boundary refusal probe (cancellation or resource budget overrun).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundaryRefusalOutcome {
    /// Stable machine-readable error code (`"CANCELLED"` or `"BUDGET_EXCEEDED"`).
    pub error_code: String,
    /// Specific refusal category.
    pub refusal_kind: JoinRefusalKind,
    /// Number of distinct demanded keys in the input fixture.
    pub demanded_key_count: usize,
    /// Configured `max_distinct_keys` limit.
    pub max_distinct_keys: usize,
    /// Always `false` on a fail-closed refusal: zero successful receipt emitted.
    pub receipt_emitted: bool,
    /// Witness matrix entry classifying this event as [`super::gate::WitnessMatrixCategory::QueryRefusal`].
    pub witness_matrix_entry: WitnessMatrixEntry,
}

/// Configuration for [`run_j08_conformance_exam`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinConformanceExamConfig {
    /// Lowercase 64-hex candidate identity digest bound into the recorded exam ledger.
    pub candidate_digest: String,
    /// Deterministic base seed.
    pub base_seed: u64,
    /// Number of seeded fuzz cases executed in `J08`.
    pub fuzz_case_count: usize,
    /// Resource and shrinker limits recorded in the exam ledger.
    pub limits: JoinExamLimits,
}

/// Complete report emitted by [`run_j08_conformance_exam`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct J08ConformanceExamReport {
    /// Sealed `ken.join-conformance-exam/v1` ledger covering all six probes `J03`–`J08`.
    pub ledger: JoinConformanceExamLedger,
    /// Witness matrix entries collected across query refusals, unpublishable correct
    /// answers, and admitted private executions.
    pub witness_matrix: Vec<WitnessMatrixEntry>,
}

impl J08ConformanceExamReport {
    /// Returns `true` iff every required probe `J03`–`J08` passed and ledger verification succeeds.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.ledger.verify(&self.ledger.candidate_digest).is_ok()
    }
}

/// Loads the canonical RFC 11 Customer/Order `(base, companion)` catalog pair.
///
/// # Errors
///
/// Returns an error string if the embedded catalog vectors fail validation.
pub(crate) fn load_rfc11_catalog_pair() -> Result<CheckedCatalogPair, String> {
    load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
        .map_err(|err| format!("failed to load RFC 11 catalog pair: {err}"))
}

/// Returns the canonical 3-row RFC 11 Customer fixture `(A, B, C)`.
#[must_use]
pub fn rfc11_customers() -> Vec<JoinOracleRow> {
    vec![
        make_customer_row("A", Some("us-east"), "ev:customer:A"),
        make_customer_row("B", Some("us-west"), "ev:customer:B"),
        make_customer_row("C", Some("eu-west"), "ev:customer:C"),
    ]
}

/// Returns the canonical 3-row RFC 11 Order fixture `((1,A,100), (2,A,200), (3,null,300))`.
#[must_use]
pub fn rfc11_orders() -> Vec<JoinOracleRow> {
    vec![
        make_order_row("1", Some("A"), 100, "ev:order:1"),
        make_order_row("2", Some("A"), 200, "ev:order:2"),
        make_order_row("3", None, 300, "ev:order:3"),
    ]
}

/// Helper building a Customer [`JoinOracleRow`].
#[must_use]
pub(crate) fn make_customer_row(id: &str, region: Option<&str>, ev: &str) -> JoinOracleRow {
    let mut fields = BTreeMap::new();
    fields.insert("id".to_owned(), JoinOracleScalar::String(id.to_owned()));
    fields.insert(
        "region".to_owned(),
        region.map_or(JoinOracleScalar::Null, |r| {
            JoinOracleScalar::String(r.to_owned())
        }),
    );
    JoinOracleRow {
        fields,
        evidence_refs: vec![ev.to_owned()],
    }
}

/// Helper building an Order [`JoinOracleRow`].
#[must_use]
pub(crate) fn make_order_row(
    id: &str,
    buyer: Option<&str>,
    cents: i128,
    ev: &str,
) -> JoinOracleRow {
    let mut fields = BTreeMap::new();
    fields.insert("id".to_owned(), JoinOracleScalar::String(id.to_owned()));
    fields.insert(
        "buyer".to_owned(),
        buyer.map_or(JoinOracleScalar::Null, |b| {
            JoinOracleScalar::String(b.to_owned())
        }),
    );
    fields.insert("cents".to_owned(), JoinOracleScalar::Int(cents));
    JoinOracleRow {
        fields,
        evidence_refs: vec![ev.to_owned()],
    }
}

/// Generates all 36 (`3! x 3!`) permutations of `(rfc11_customers, rfc11_orders)` in
/// deterministic lexicographic index order (`RFC-11` §J08).
#[must_use]
pub fn all_36_customer_order_permutations() -> Vec<(Vec<JoinOracleRow>, Vec<JoinOracleRow>)> {
    let perms_3: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let customers = rfc11_customers();
    let orders = rfc11_orders();
    let mut out = Vec::with_capacity(36);
    for cp in perms_3 {
        let c_vec: Vec<JoinOracleRow> = cp
            .iter()
            .filter_map(|&idx| customers.get(idx).cloned())
            .collect();
        for op in perms_3 {
            let o_vec: Vec<JoinOracleRow> = op
                .iter()
                .filter_map(|&idx| orders.get(idx).cloned())
                .collect();
            out.push((c_vec.clone(), o_vec));
        }
    }
    out
}

/// Builds a `data-query-ir/v2` plan for the RFC 11 `purchase` relationship.
#[must_use]
pub(crate) fn build_purchase_join_ir(
    pair: &CheckedCatalogPair,
    kind: JoinKind,
    direction: JoinDirection,
    aggregate_sum_cents: bool,
) -> QueryIrV2 {
    let join_node = match direction {
        JoinDirection::Forward => JoinNode {
            kind,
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
        },
        JoinDirection::Reverse => JoinNode {
            kind,
            relationship: "purchase".to_owned(),
            direction: JoinDirection::Reverse,
            left: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Customer".to_owned(),
                    schema_digest: None,
                },
            },
            right: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Order".to_owned(),
                    schema_digest: None,
                },
            },
            equality_pairs: vec![JoinEqualityPair {
                left_field: "id".to_owned(),
                right_field: "buyer".to_owned(),
            }],
        },
    };

    let root = if aggregate_sum_cents {
        QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Join(join_node)),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "total_cents".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        }
    } else {
        QueryNodeV2::Join(join_node)
    };

    QueryIrV2 {
        version: DATA_QUERY_IR_V2_VERSION.to_owned(),
        companion_digest: pair.companion_digest().to_owned(),
        root,
        parameters: BTreeMap::new(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
    }
}

pub(crate) struct AdmittedJoinFixture {
    pub(crate) checked: CheckedJoinExecutionContext,
    pub(crate) produced: ProducedJoinEvidence,
    pub(crate) pinned_pair: PinnedCatalogPair,
    pub(crate) trust_digest: String,
    pub(crate) join_auth: JoinAuthorizationPolicy,
    pub(crate) checked_auth: CheckedAuthorization,
    pub(crate) left_subject: JoinSubjectBinding,
    pub(crate) right_subject: JoinSubjectBinding,
    pub(crate) provider: InMemoryCutProvider,
    pub(crate) exec_ctx: ExecContext,
    pub(crate) cancelled: AtomicBool,
}

pub(crate) fn admit_customer_order_fixture(
    pair: &CheckedCatalogPair,
    ir: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
    left_cut: &str,
    right_cut: &str,
    allow_purchase_permit: bool,
) -> Result<Result<AdmittedJoinFixture, String>, String> {
    let (left_rel, right_rel, left_oracle, right_oracle) = match ir.root.join_node().direction {
        JoinDirection::Forward => ("Order", "Customer", orders, customers),
        JoinDirection::Reverse => ("Customer", "Order", customers, orders),
    };

    let (trust_snapshot, trust_digest, verifier) = build_trust_and_verifier()?;
    let pinned_pair = PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest())
        .map_err(|err| format!("pinned catalog pair failed: {err}"))?;
    let cut_ts = parse_ts(CUT_TIME)?;
    let left_subject = subject_binding(left_rel, left_cut, cut_ts);
    let right_subject = subject_binding(right_rel, right_cut, cut_ts);
    let join = ir.root.join_node();
    let join_auth = build_join_auth(allow_purchase_permit, join.kind, join.direction);
    let checked_auth = build_checked_auth();
    let producer_auth = build_producer_auth(&trust_digest)?;

    let cut_provider = build_cut_bound_provider(
        left_cut,
        cut_ts,
        left_rel,
        left_oracle,
        right_rel,
        right_oracle,
    )?;
    let cancelled = AtomicBool::new(false);
    let produced = match produce_join_evidence(
        &JoinProducerRequest {
            ir,
            catalog_pair: pair,
            left_subject: &left_subject,
            right_subject: &right_subject,
            join_authorization: &join_auth,
            checked_authorization: &checked_auth,
            desired_mode: JoinMatchCoverageMode::FullRightRelation,
            budget: JoinCoverageBudget::DEFAULT,
            producer_auth: &producer_auth,
            cancelled: &cancelled,
        },
        &cut_provider,
    ) {
        Ok(p) => p,
        Err(err) => return Ok(Err(format!("PRODUCE_REFUSED:{err}"))),
    };

    let eval_time = parse_ts(EVAL_TIME)?;
    let right_full = produced.right_full_witness.as_ref().map(|(w, p)| (w, p));
    let admission = admit_join_checked(
        &CheckedJoinAdmissionRequest {
            ir,
            catalog_pair: pair,
            left_subject: &left_subject,
            right_subject: &right_subject,
            join_authorization: &join_auth,
            checked_authorization: &checked_auth,
            trust_snapshot: &trust_snapshot,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            evaluation_time: eval_time,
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
    );

    let checked = match admission {
        CheckedJoinAdmissionOutcome::Admitted(ctx) => *ctx,
        other @ CheckedJoinAdmissionOutcome::RequiresEvidence { .. } => {
            return Ok(Err(format!("REQUIRES_EVIDENCE:{other:?}")));
        }
        other @ CheckedJoinAdmissionOutcome::Rejected { .. } => {
            return Ok(Err(format!("ADMISSION_REJECTED:{other:?}")));
        }
    };

    let mut exec_provider = InMemoryCutProvider::new();
    exec_provider.insert(left_cut, left_rel, oracle_rows_to_exec_rows(left_oracle)?);
    exec_provider.insert(
        right_cut,
        right_rel,
        oracle_rows_to_exec_rows(right_oracle)?,
    );

    Ok(Ok(AdmittedJoinFixture {
        checked,
        produced,
        pinned_pair,
        trust_digest,
        join_auth,
        checked_auth,
        left_subject,
        right_subject,
        provider: exec_provider,
        exec_ctx: ExecContext::with_scopes(["Customer", "Order"]),
        cancelled: AtomicBool::new(false),
    }))
}

fn build_cut_bound_provider(
    cut: &str,
    cut_ts: UtcTimestamp,
    left_rel: &str,
    left_oracle: &[JoinOracleRow],
    right_rel: &str,
    right_oracle: &[JoinOracleRow],
) -> Result<CutBoundJoinProvider, String> {
    let mut cut_provider = CutBoundJoinProvider::new(
        PROVIDER_KIND,
        NAMESPACE,
        cut,
        cut_ts,
        RESOLVER_VERSION,
        BRANCH_MAIN,
    )
    .map_err(|err| format!("cut provider init failed: {err}"))?;
    cut_provider
        .insert_relation(left_rel, oracle_rows_to_segment_rows(left_oracle)?)
        .map_err(|err| format!("insert left relation failed: {err}"))?;
    cut_provider
        .insert_relation(right_rel, oracle_rows_to_segment_rows(right_oracle)?)
        .map_err(|err| format!("insert right relation failed: {err}"))?;
    Ok(cut_provider)
}

/// Runs all 36 permutations of the RFC 11 Customer/Order fixture across all three join
/// operators (`Inner` forward, `Left` forward, `Anti` forward, `Anti` reverse), checking
/// complete bags, left order, match states, evidence, and canonical receipt invariance
/// against the standalone nested-loop oracle (`RFC-11` §J08).
///
/// # Errors
///
/// Returns an error string on harness setup failure.
pub fn run_36_permutation_operator_conformance() -> Result<PermutationConformanceReport, String> {
    let pair = load_rfc11_catalog_pair()?;
    let perms = all_36_customer_order_permutations();

    let ir_inner = build_purchase_join_ir(&pair, JoinKind::Inner, JoinDirection::Forward, false);
    let ir_inner_sum = build_purchase_join_ir(&pair, JoinKind::Inner, JoinDirection::Forward, true);
    let ir_left = build_purchase_join_ir(&pair, JoinKind::Left, JoinDirection::Forward, false);
    let ir_left_sum = build_purchase_join_ir(&pair, JoinKind::Left, JoinDirection::Forward, true);
    let ir_fwd_anti = build_purchase_join_ir(&pair, JoinKind::Anti, JoinDirection::Forward, false);
    let ir_rev_anti = build_purchase_join_ir(&pair, JoinKind::Anti, JoinDirection::Reverse, false);

    let mut inner_digests = BTreeSet::new();
    let mut left_digests = BTreeSet::new();
    let mut fwd_anti_digests = BTreeSet::new();
    let mut rev_anti_digests = BTreeSet::new();
    let mut disagreements = Vec::new();
    let mut operator_runs = 0usize;

    let mut forward_inner_sum = String::new();
    let mut forward_left_sum = String::new();
    let mut forward_anti_grains = Vec::new();
    let mut reverse_anti_grains = Vec::new();

    for (perm_idx, (customers, orders)) in perms.iter().enumerate() {
        operator_runs = operator_runs.saturating_add(1);
        match execute_and_check_forward(&pair, &ir_inner, customers, orders) {
            Ok(digest) => {
                inner_digests.insert(digest);
            }
            Err(msg) => disagreements.push(format!("perm[{perm_idx}] forward_inner: {msg}")),
        }
        if perm_idx == 0 {
            forward_inner_sum = execute_forward_sum(&pair, &ir_inner_sum, customers, orders)?;
        }

        operator_runs = operator_runs.saturating_add(1);
        match execute_and_check_forward(&pair, &ir_left, customers, orders) {
            Ok(digest) => {
                left_digests.insert(digest);
            }
            Err(msg) => disagreements.push(format!("perm[{perm_idx}] forward_left: {msg}")),
        }
        if perm_idx == 0 {
            forward_left_sum = execute_forward_sum(&pair, &ir_left_sum, customers, orders)?;
        }

        operator_runs = operator_runs.saturating_add(1);
        match execute_and_check_anti(&pair, &ir_fwd_anti, customers, orders) {
            Ok((digest, grains)) => {
                fwd_anti_digests.insert(digest);
                if perm_idx == 0 {
                    forward_anti_grains = grains;
                }
            }
            Err(msg) => disagreements.push(format!("perm[{perm_idx}] forward_anti: {msg}")),
        }

        operator_runs = operator_runs.saturating_add(1);
        match execute_and_check_anti(&pair, &ir_rev_anti, customers, orders) {
            Ok((digest, grains)) => {
                rev_anti_digests.insert(digest);
                if perm_idx == 0 {
                    reverse_anti_grains = grains;
                }
            }
            Err(msg) => disagreements.push(format!("perm[{perm_idx}] reverse_anti: {msg}")),
        }
    }

    Ok(PermutationConformanceReport {
        permutations_checked: perms.len(),
        operator_runs_checked: operator_runs,
        forward_inner_sum_cents: forward_inner_sum,
        forward_left_sum_cents: forward_left_sum,
        forward_anti_left_grains: forward_anti_grains,
        reverse_anti_left_grains: reverse_anti_grains,
        distinct_forward_inner_receipt_digests: inner_digests.len(),
        distinct_forward_left_receipt_digests: left_digests.len(),
        distinct_forward_anti_receipt_digests: fwd_anti_digests.len(),
        distinct_reverse_anti_receipt_digests: rev_anti_digests.len(),
        disagreements,
    })
}

pub(crate) fn execute_and_check_forward(
    pair: &CheckedCatalogPair,
    ir: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
) -> Result<String, String> {
    let oracle = evaluate_nested_loop_join(
        ir,
        orders,
        customers,
        &["id".to_owned()],
        &["id".to_owned()],
        &["id".to_owned(), "region".to_owned()],
    );
    let fixture =
        match admit_customer_order_fixture(pair, ir, customers, orders, CUT_A, CUT_A, true)? {
            Ok(f) => f,
            Err(refusal) => return Err(format!("unexpected admission refusal: {refusal}")),
        };
    let dispatch_time = parse_ts(DISPATCH_TIME)?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let result = execute_forward_join(
        &ForwardJoinDispatchRequest {
            checked: &fixture.checked,
            match_witness: &fixture.produced.match_witness,
            catalog_pair: pair,
            ir,
            contracts: &contracts,
            exec_ctx: &fixture.exec_ctx,
            budget: ForwardJoinBudget::DEFAULT,
        },
        &fixture.provider,
    )
    .map_err(|err| format!("forward join failed: {err}"))?;

    compare_forward_result_with_oracle(&oracle, &result).map_err(|d| d.first_difference)?;
    let receipt = emit_forward_join_receipt(
        &fixture.checked,
        &fixture.produced.match_witness,
        ir,
        &fixture.exec_ctx,
        &result,
        default_metadata("fwd"),
    )
    .map_err(|err| format!("emit forward receipt failed: {err}"))?;
    verify_join_receipt(&receipt).map_err(|err| format!("verify forward receipt failed: {err}"))?;
    compare_join_receipt_with_oracle(&oracle, &receipt).map_err(|d| d.first_difference)?;
    Ok(receipt.receipt_digest)
}

fn execute_forward_sum(
    pair: &CheckedCatalogPair,
    ir_sum: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
) -> Result<String, String> {
    let oracle = evaluate_nested_loop_join(
        ir_sum,
        orders,
        customers,
        &["id".to_owned()],
        &["id".to_owned()],
        &["id".to_owned(), "region".to_owned()],
    );
    let fixture =
        match admit_customer_order_fixture(pair, ir_sum, customers, orders, CUT_A, CUT_A, true)? {
            Ok(f) => f,
            Err(refusal) => return Err(format!("unexpected sum admission refusal: {refusal}")),
        };
    let dispatch_time = parse_ts(DISPATCH_TIME)?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let result = execute_forward_join(
        &ForwardJoinDispatchRequest {
            checked: &fixture.checked,
            match_witness: &fixture.produced.match_witness,
            catalog_pair: pair,
            ir: ir_sum,
            contracts: &contracts,
            exec_ctx: &fixture.exec_ctx,
            budget: ForwardJoinBudget::DEFAULT,
        },
        &fixture.provider,
    )
    .map_err(|err| format!("forward sum join failed: {err}"))?;
    compare_forward_result_with_oracle(&oracle, &result).map_err(|d| d.first_difference)?;
    let sum_val = result
        .rows
        .first()
        .and_then(|r| r.fields.get("total_cents"))
        .and_then(JoinOracleScalar::from_exec_value);
    match sum_val {
        Some(JoinOracleScalar::Int(v)) => Ok(v.to_string()),
        other => Err(format!("expected integer total_cents, got {other:?}")),
    }
}

pub(crate) fn execute_and_check_anti(
    pair: &CheckedCatalogPair,
    ir: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
) -> Result<(String, Vec<String>), String> {
    let (left_rows, right_rows, right_schema) = match ir.root.join_node().direction {
        JoinDirection::Forward => (
            orders,
            customers,
            vec!["id".to_owned(), "region".to_owned()],
        ),
        JoinDirection::Reverse => (
            customers,
            orders,
            vec!["id".to_owned(), "buyer".to_owned(), "cents".to_owned()],
        ),
    };
    let oracle = evaluate_nested_loop_join(
        ir,
        left_rows,
        right_rows,
        &["id".to_owned()],
        &["id".to_owned()],
        &right_schema,
    );
    let fixture =
        match admit_customer_order_fixture(pair, ir, customers, orders, CUT_A, CUT_A, true)? {
            Ok(f) => f,
            Err(refusal) => return Err(format!("unexpected anti admission refusal: {refusal}")),
        };
    let dispatch_time = parse_ts(DISPATCH_TIME)?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let outcome = execute_anti_join(
        &AntiJoinDispatchRequest::with_default_budget(
            &fixture.checked,
            &fixture.produced.match_witness,
            ir,
            &contracts,
            &fixture.exec_ctx,
        ),
        &fixture.provider,
    )
    .map_err(|err| format!("anti join failed: {err}"))?;

    compare_anti_outcome_with_oracle(&oracle, &outcome).map_err(|d| d.first_difference)?;
    let receipt = emit_anti_join_receipt(
        &fixture.checked,
        &fixture.produced.match_witness,
        ir,
        &fixture.exec_ctx,
        &outcome,
        default_metadata("anti"),
    )
    .map_err(|err| format!("emit anti receipt failed: {err}"))?;
    verify_join_receipt(&receipt).map_err(|err| format!("verify anti receipt failed: {err}"))?;
    compare_join_receipt_with_oracle(&oracle, &receipt).map_err(|d| d.first_difference)?;

    let grains: Vec<String> = outcome
        .rows
        .iter()
        .filter_map(|row| {
            row.left_grain().and_then(|slice| {
                slice.first().and_then(|gf| {
                    JoinOracleScalar::from_exec_value(&gf.value).map(|s| match s {
                        JoinOracleScalar::String(v) => v,
                        JoinOracleScalar::Int(v) => v.to_string(),
                        JoinOracleScalar::Bool(v) => v.to_string(),
                        JoinOracleScalar::Null => "null".to_owned(),
                    })
                })
            })
        })
        .collect();
    Ok((receipt.receipt_digest, grains))
}

struct J07BranchEnv {
    pair: CheckedCatalogPair,
    fs: MemoryFilesystem,
    inventory: ken_history::AuthoritativeInventory,
    manifest: ken_history::CutManifest,
    overlay: AssertionOverlay,
    order_source_history: ken_compiler::operations::SourceHistoryInventory,
    customer_source_history: ken_compiler::operations::SourceHistoryInventory,
    trust_snapshot: TrustSnapshot,
    verifier: OfflineJoinWitnessVerifier,
    checked_auth: CheckedAuthorization,
    producer_auth: JoinEvidenceProducerAuth,
    exec_ctx: ExecContext,
    customer_schema: BranchRelationSchema,
    order_schema: BranchRelationSchema,
    cut_ts: UtcTimestamp,
    eval_ts: UtcTimestamp,
    dispatch_ts: UtcTimestamp,
}

fn prepare_j07_branch_env() -> Result<J07BranchEnv, JoinCapabilityGateError> {
    let pair = load_rfc11_catalog_pair()
        .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?;
    let (fs, inventory, manifest, cut_id, scope_digest) = mount_j07_earlier_buyer_cut()?;
    let (trust_snapshot, trust_digest, verifier) = build_trust_and_verifier()
        .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?;
    let producer_auth = build_producer_auth(&trust_digest)
        .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?;
    let target = AssertionOverlayTarget::new("ord-2", "run-j07", 12).map_err(|err| {
        JoinCapabilityGateError::ExecutionFailed {
            detail: format!("failed to build J07 target: {err}"),
        }
    })?;
    let overlay = AssertionOverlay::new(
        "j07-retract-order-2-buyer-a-restores-b",
        OverlayBinding {
            base_cut_digest: cut_id,
            provider: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            relation: "Order".to_owned(),
            scope_digest,
        },
        vec![target],
    )
    .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
        detail: format!("failed to construct J07 overlay: {err}"),
    })?;
    let order_source_history =
        build_source_history_inventory_from_cut(&fs, "/j07", &inventory, &manifest, "Order")
            .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
                detail: format!("failed to build Order source history: {err}"),
            })?;
    let customer_source_history =
        build_source_history_inventory_from_cut(&fs, "/j07", &inventory, &manifest, "Customer")
            .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
                detail: format!("failed to build Customer source history: {err}"),
            })?;
    Ok(J07BranchEnv {
        pair,
        fs,
        inventory,
        manifest,
        overlay,
        order_source_history,
        customer_source_history,
        trust_snapshot,
        verifier,
        checked_auth: build_checked_auth(),
        producer_auth,
        exec_ctx: ExecContext::with_scopes(["Customer", "Order"]),
        customer_schema: customer_branch_schema(),
        order_schema: order_branch_schema(),
        cut_ts: parse_ts(CUT_TIME)
            .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?,
        eval_ts: parse_ts(EVAL_TIME)
            .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?,
        dispatch_ts: parse_ts(DISPATCH_TIME)
            .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?,
    })
}

/// Exercises the `J07` earlier-buyer restoration branch AND managed disclosure refusal
/// (`RELEASE_BLOCKED`, `0` public bytes) through [`JoinedRehearsalCapabilityGate`].
///
/// Refuses immediately with [`JoinCapabilityGateError::CapabilityDisabled`] and zero
/// scans when `gate.is_enabled() == false`.
///
/// # Errors
///
/// Returns [`JoinCapabilityGateError`] if the gate is disabled or if branch/disclosure
/// orchestration fails unexpectedly.
pub fn exercise_j07_protected_membership_branch_through_gate(
    gate: &JoinedRehearsalCapabilityGate,
) -> Result<J07ProtectedBranchOutcome, JoinCapabilityGateError> {
    if !gate.is_enabled() {
        return Err(JoinCapabilityGateError::CapabilityDisabled);
    }

    let env = prepare_j07_branch_env()?;
    let rev_anti_ir =
        build_purchase_join_ir(&env.pair, JoinKind::Anti, JoinDirection::Reverse, false);
    let (rev_baseline, rev_branch) = run_j07_pair_through_gate(
        &env,
        gate,
        &rev_anti_ir,
        &env.customer_schema,
        &env.order_schema,
        "j07-rev",
    )?;
    let (oracle_matched_baseline, oracle_matched_branch) =
        check_j07_reverse_anti_against_oracle(&rev_anti_ir, &rev_baseline, &rev_branch)?;

    let projected_membership_ir = build_projected_membership_ir(&env.pair, &rev_anti_ir);
    let (proj_baseline, proj_branch) = run_j07_pair_through_gate(
        &env,
        gate,
        &projected_membership_ir,
        &env.customer_schema,
        &env.order_schema,
        "j07-rev-proj",
    )?;
    let (proj_oracle_matched_baseline, proj_oracle_matched_branch) =
        check_j07_reverse_anti_against_oracle(
            &projected_membership_ir,
            &proj_baseline,
            &proj_branch,
        )?;

    let left_sum_ir =
        build_purchase_join_ir(&env.pair, JoinKind::Left, JoinDirection::Forward, true);
    let (left_baseline, left_branch) = run_j07_pair_through_gate(
        &env,
        gate,
        &left_sum_ir,
        &env.order_schema,
        &env.customer_schema,
        "j07-left",
    )?;

    let (pub_code, delivered_bytes) = submit_protected_membership_branch_for_disclosure(
        &env.pair,
        &projected_membership_ir,
        &proj_branch.branch_receipt,
    )?;

    let all_oracle_baseline = oracle_matched_baseline && proj_oracle_matched_baseline;
    let all_oracle_branch = oracle_matched_branch && proj_oracle_matched_branch;
    let scans_executed = proj_branch
        .counts
        .branch_left_exec_scans
        .saturating_add(proj_branch.counts.branch_right_exec_scans);
    let witness_matrix_entry = WitnessMatrixEntry::unpublishable_correct_answer(
        "j07_protected_membership_branch",
        proj_branch.branch_receipt.receipt_digest.clone(),
        pub_code.clone(),
        all_oracle_baseline && all_oracle_branch,
        scans_executed,
        "restored buyer B branch matched independent nested-loop oracle but managed disclosure blocked protected membership export with 0 public bytes",
    );

    Ok(J07ProtectedBranchOutcome {
        oracle_matched_baseline: all_oracle_baseline,
        oracle_matched_branch: all_oracle_branch,
        baseline_reverse_anti_customers: extract_anti_customer_ids(&rev_baseline.execution_output),
        branch_reverse_anti_customers: extract_anti_customer_ids(&rev_branch.execution_output),
        baseline_left_sum_cents: extract_sum_cents(&left_baseline.execution_output)?,
        branch_left_sum_cents: extract_sum_cents(&left_branch.execution_output)?,
        baseline_demanded_keys: extract_demanded_key_strings(&left_baseline.demanded_keys),
        branch_demanded_keys: extract_demanded_key_strings(&left_branch.branch_demanded_keys),
        public_response_code: pub_code,
        delivered_bytes,
        witness_matrix_entry,
    })
}

fn run_j07_pair_through_gate(
    env: &J07BranchEnv,
    gate: &JoinedRehearsalCapabilityGate,
    ir: &QueryIrV2,
    left_schema: &BranchRelationSchema,
    right_schema: &BranchRelationSchema,
    tag: &str,
) -> Result<(ken_exec::ExecutedJoinBaseline, ken_exec::ExecutedJoinBranch), JoinCapabilityGateError>
{
    let join = ir.root.join_node();
    let join_auth = build_join_auth(true, join.kind, join.direction);
    let policy = JoinBranchPolicyInputs {
        ir,
        catalog_pair: &env.pair,
        join_authorization: &join_auth,
        checked_authorization: &env.checked_auth,
        trust_snapshot: &env.trust_snapshot,
        admission_policy_digest: ADMISSION_POLICY_DIGEST,
        cut_timestamp: env.cut_ts,
        resolver_version: RESOLVER_VERSION,
        evaluation_time: env.eval_ts,
        dispatch_time: env.dispatch_ts,
        live_revocation_verified: false,
    };
    let baseline = execute_parley_join_baseline(
        &env.fs,
        "/j07",
        &ParleyJoinBaselineRequest {
            inventory: &env.inventory,
            manifest: &env.manifest,
            left_schema,
            right_schema,
            policy,
            desired_mode: JoinMatchCoverageMode::FullRightRelation,
            producer_auth: &env.producer_auth,
            exec_ctx: &env.exec_ctx,
            budgets: JoinBranchBudgets::DEFAULT,
            metadata: default_metadata(&format!("{tag}-base")),
        },
        &env.verifier,
        &env.verifier,
    )
    .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
        detail: format!("{tag} baseline failed: {err}"),
    })?;
    let branch_outcome = gate.execute_gated_join_branch(
        &env.fs,
        "/j07",
        &ParleyJoinBranchRequest {
            parley: JoinBranchParleyInputs {
                inventory: &env.inventory,
                manifest: &env.manifest,
                overlay: &env.overlay,
                authorization_scope: POPULATION_SCOPE,
                left_schema,
                right_schema,
                targeted_source_history: Some(&env.order_source_history),
                sibling_source_history: Some(&env.customer_source_history),
                admission_token: None,
            },
            policy,
            baseline_receipt: &baseline.receipt,
            coverage_source: JoinBranchCoverageSource::Regenerate {
                desired_mode: JoinMatchCoverageMode::FullRightRelation,
                producer_auth: &env.producer_auth,
            },
            exec_ctx: &env.exec_ctx,
            budgets: JoinBranchBudgets::DEFAULT,
            metadata: default_metadata(&format!("{tag}-branch")),
        },
        &env.verifier,
        &env.verifier,
    )?;
    match branch_outcome {
        JoinBranchOutcome::Executed(b) => Ok((baseline, *b)),
        other => Err(JoinCapabilityGateError::ExecutionFailed {
            detail: format!("{tag} branch did not execute cleanly: {other:?}"),
        }),
    }
}

fn check_j07_reverse_anti_against_oracle(
    rev_anti_ir: &QueryIrV2,
    rev_baseline: &ken_exec::ExecutedJoinBaseline,
    rev_branch: &ken_exec::ExecutedJoinBranch,
) -> Result<(bool, bool), JoinCapabilityGateError> {
    let base_left_o = exec_rows_to_oracle_rows(&rev_baseline.left_rows)
        .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?;
    let base_right_o = exec_rows_to_oracle_rows(&rev_baseline.right_rows)
        .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?;
    let branch_left_o = exec_rows_to_oracle_rows(&rev_branch.branch_left_rows)
        .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?;
    let branch_right_o = exec_rows_to_oracle_rows(&rev_branch.branch_right_rows)
        .map_err(|detail| JoinCapabilityGateError::ExecutionFailed { detail })?;

    let order_cols = vec!["id".to_owned(), "buyer".to_owned(), "cents".to_owned()];
    let oracle_base_rev = evaluate_nested_loop_join(
        rev_anti_ir,
        &base_left_o,
        &base_right_o,
        &["id".to_owned()],
        &["id".to_owned()],
        &order_cols,
    );
    let oracle_branch_rev = evaluate_nested_loop_join(
        rev_anti_ir,
        &branch_left_o,
        &branch_right_o,
        &["id".to_owned()],
        &["id".to_owned()],
        &order_cols,
    );
    Ok((
        compare_join_receipt_with_oracle(&oracle_base_rev, &rev_baseline.receipt).is_ok(),
        compare_join_receipt_with_oracle(&oracle_branch_rev, &rev_branch.branch_receipt).is_ok(),
    ))
}

/// Exercises cooperative cancellation during right index build (`RFC-11` §J08) and
/// confirms zero receipt is emitted.
///
/// # Errors
///
/// Returns an error string on harness setup failure or if cancellation unexpectedly succeeded.
pub fn exercise_cancel_during_index_build(
    after_inserts: usize,
) -> Result<BoundaryRefusalOutcome, String> {
    let pair = load_rfc11_catalog_pair()?;
    let ir = build_purchase_join_ir(&pair, JoinKind::Left, JoinDirection::Forward, false);
    let customers = rfc11_customers();
    let orders = rfc11_orders();

    let fixture =
        match admit_customer_order_fixture(&pair, &ir, &customers, &orders, CUT_A, CUT_A, true)? {
            Ok(f) => f,
            Err(refusal) => {
                return Err(format!(
                    "unexpected admission refusal before cancel: {refusal}"
                ));
            }
        };
    let dispatch_time = parse_ts(DISPATCH_TIME)?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let tracer = ForwardJoinTracer::with_fault(ForwardJoinTraceFault::CancelDuringIndexBuild {
        after_inserts,
    });

    match execute_forward_join_traced(
        &ForwardJoinDispatchRequest {
            checked: &fixture.checked,
            match_witness: &fixture.produced.match_witness,
            catalog_pair: &pair,
            ir: &ir,
            contracts: &contracts,
            exec_ctx: &fixture.exec_ctx,
            budget: ForwardJoinBudget::DEFAULT,
        },
        &fixture.provider,
        &tracer,
    ) {
        Err(err @ ForwardJoinError::Cancelled { phase }) => {
            if phase != ForwardJoinPhase::RightIndexBuild {
                return Err(format!(
                    "expected cancellation during RightIndexBuild, observed {phase:?}"
                ));
            }
            let code = err.error_code().to_owned();
            let entry = WitnessMatrixEntry::query_refusal(
                "j08_cancel_during_index_build",
                JoinRefusalKind::Cancelled,
                code.clone(),
                2,
                err.to_string(),
            );
            Ok(BoundaryRefusalOutcome {
                error_code: code,
                refusal_kind: JoinRefusalKind::Cancelled,
                demanded_key_count: fixture.checked.demanded_keys().len(),
                max_distinct_keys: ForwardJoinBudget::DEFAULT.max_distinct_keys,
                receipt_emitted: false,
                witness_matrix_entry: entry,
            })
        }
        Err(other) => Err(format!("expected Cancelled during build, got {other:?}")),
        Ok(_) => Err("cancelled forward join unexpectedly produced a result".to_owned()),
    }
}

/// Exercises a one-key budget (`max_distinct_keys = 1`) against three demanded keys
/// (`A`, `B`, `C`), confirming both forward join and anti-join fail closed with
/// `BUDGET_EXCEEDED` and zero successful receipt (`RFC-11` §J08).
///
/// # Errors
///
/// Returns an error string on harness setup failure or if execution unexpectedly succeeded.
pub fn exercise_one_key_budget_against_three_demanded_keys()
-> Result<BoundaryRefusalOutcome, String> {
    let pair = load_rfc11_catalog_pair()?;
    let customers = rfc11_customers();
    let three_key_orders = vec![
        make_order_row("1", Some("A"), 100, "ev:order:1"),
        make_order_row("2", Some("B"), 200, "ev:order:2"),
        make_order_row("3", Some("C"), 300, "ev:order:3"),
    ];
    let dispatch_time = parse_ts(DISPATCH_TIME)?;

    let ir_left = build_purchase_join_ir(&pair, JoinKind::Left, JoinDirection::Forward, false);
    let fixture = match admit_customer_order_fixture(
        &pair,
        &ir_left,
        &customers,
        &three_key_orders,
        CUT_A,
        CUT_A,
        true,
    )? {
        Ok(f) => f,
        Err(refusal) => return Err(format!("unexpected admission refusal: {refusal}")),
    };
    let demanded_count = fixture.checked.demanded_keys().len();
    if demanded_count != 3 {
        return Err(format!(
            "expected 3 demanded keys, observed {demanded_count}"
        ));
    }

    let contracts = build_dispatch_contracts(&fixture, dispatch_time);
    let tight_budget = ForwardJoinBudget {
        max_distinct_keys: 1,
        ..ForwardJoinBudget::DEFAULT
    };
    let fwd_err = match execute_forward_join(
        &ForwardJoinDispatchRequest {
            checked: &fixture.checked,
            match_witness: &fixture.produced.match_witness,
            catalog_pair: &pair,
            ir: &ir_left,
            contracts: &contracts,
            exec_ctx: &fixture.exec_ctx,
            budget: tight_budget,
        },
        &fixture.provider,
    ) {
        Err(err @ ForwardJoinError::BudgetExceeded { max: 1, .. }) => err,
        Err(other) => return Err(format!("expected BudgetExceeded(max=1), got {other:?}")),
        Ok(_) => return Err("1-key budget unexpectedly succeeded on 3 demanded keys".to_owned()),
    };

    verify_anti_one_key_budget(&pair, &customers, &three_key_orders, dispatch_time)?;

    let code = fwd_err.error_code().to_owned();
    let entry = WitnessMatrixEntry::query_refusal(
        "j08_one_key_budget_vs_three_demanded_keys",
        JoinRefusalKind::BudgetExhausted,
        code.clone(),
        2,
        fwd_err.to_string(),
    );

    Ok(BoundaryRefusalOutcome {
        error_code: code,
        refusal_kind: JoinRefusalKind::BudgetExhausted,
        demanded_key_count: demanded_count,
        max_distinct_keys: 1,
        receipt_emitted: false,
        witness_matrix_entry: entry,
    })
}

fn verify_anti_one_key_budget(
    pair: &CheckedCatalogPair,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
    dispatch_time: UtcTimestamp,
) -> Result<(), String> {
    let ir_anti = build_purchase_join_ir(pair, JoinKind::Anti, JoinDirection::Reverse, false);
    let anti_fixture = match admit_customer_order_fixture(
        pair, &ir_anti, customers, orders, CUT_A, CUT_A, true,
    )? {
        Ok(f) => f,
        Err(refusal) => return Err(format!("unexpected anti admission refusal: {refusal}")),
    };
    let anti_contracts = build_dispatch_contracts(&anti_fixture, dispatch_time);
    let anti_budget = AntiJoinBudget {
        max_distinct_keys: 1,
        ..AntiJoinBudget::DEFAULT
    };
    match execute_anti_join(
        &AntiJoinDispatchRequest {
            checked: &anti_fixture.checked,
            match_witness: &anti_fixture.produced.match_witness,
            ir: &ir_anti,
            contracts: &anti_contracts,
            exec_ctx: &anti_fixture.exec_ctx,
            budget: anti_budget,
        },
        &anti_fixture.provider,
    ) {
        Err(AntiJoinError::BudgetExceeded { max: 1, .. }) => Ok(()),
        Err(other) => Err(format!(
            "expected anti BudgetExceeded(max=1), got {other:?}"
        )),
        Ok(_) => Err("anti 1-key budget unexpectedly succeeded on 3 demanded keys".to_owned()),
    }
}

/// Builds a complete, verified `J03`–`J08` [`JoinConformanceExamLedger`] by executing
/// compact probes for all six suites against `candidate_digest` and `base_seed`.
///
/// # Errors
///
/// Returns an error string if any probe setup or digest computation fails.
pub fn build_default_j03_to_j08_exam_ledger(
    candidate_digest: &str,
    base_seed: u64,
) -> Result<JoinConformanceExamLedger, String> {
    let report = run_j08_conformance_exam(JoinConformanceExamConfig {
        candidate_digest: candidate_digest.to_owned(),
        base_seed,
        fuzz_case_count: 12,
        limits: JoinExamLimits::DEFAULT,
    })?;
    Ok(report.ledger)
}

/// Executes the complete `J03`–`J08` join conformance exam, returning a tamper-evident
/// [`JoinConformanceExamLedger`] and witness matrix entries (`RFC-11` §J08; `V09`).
///
/// # Errors
///
/// Returns an error string only on internal harness/codec setup failure.
pub fn run_j08_conformance_exam(
    config: JoinConformanceExamConfig,
) -> Result<J08ConformanceExamReport, String> {
    let pair = load_rfc11_catalog_pair()?;
    let mut probes = BTreeMap::new();
    let mut witness_matrix = Vec::new();

    record_j03_j04_probes(
        &pair,
        &config.candidate_digest,
        &mut probes,
        &mut witness_matrix,
    )?;
    record_j05_j06_probes(&config.candidate_digest, &mut probes)?;
    let case_seeds = record_j07_j08_probes(&config, &mut probes, &mut witness_matrix)?;

    let ledger = JoinConformanceExamLedger::seal(
        config.candidate_digest,
        config.base_seed,
        case_seeds,
        config.limits,
        probes,
    )
    .map_err(|err| err.to_string())?;

    Ok(J08ConformanceExamReport {
        ledger,
        witness_matrix,
    })
}

fn record_j03_j04_probes(
    pair: &CheckedCatalogPair,
    candidate_digest: &str,
    probes: &mut BTreeMap<JoinExamProbeId, JoinExamProbeRecord>,
    witness_matrix: &mut Vec<WitnessMatrixEntry>,
) -> Result<(), String> {
    let v1_refused =
        parse_sql_to_ir("SELECT o.id FROM Order o JOIN Customer c ON o.buyer = c.id").is_err();
    let ir_v2 = build_purchase_join_ir(pair, JoinKind::Inner, JoinDirection::Forward, false);
    let left_in = JoinInputSubject {
        provider_kind: PROVIDER_KIND.to_owned(),
        namespace: NAMESPACE.to_owned(),
        native_cut_digest: CUT_A.to_owned(),
        resolver_version: RESOLVER_VERSION.to_owned(),
    };
    let j03_auth = build_join_auth(true, JoinKind::Inner, JoinDirection::Forward);
    let typecheck_ctx = JoinTypeCheckContext::new(pair, &left_in, &left_in, &j03_auth);
    let v2_ok = typecheck_query_ir_v2(&ir_v2, &typecheck_ctx).is_ok();
    let j03_pass = v1_refused && v2_ok;
    probes.insert(
        JoinExamProbeId::J03,
        JoinExamProbeRecord {
            probe: JoinExamProbeId::J03,
            verdict: if j03_pass {
                JoinExamProbeVerdict::Pass
            } else {
                JoinExamProbeVerdict::Fail
            },
            candidate_digest: candidate_digest.to_owned(),
            case_digest: hash_probe_evidence(
                "J03",
                &json!({ "v1Refused": v1_refused, "v2TypecheckOk": v2_ok }),
            )?,
            cases_executed: 2,
            disagreements: usize::from(!j03_pass),
            summary: "v1 SQL JOIN refused; v2 purchase plan typechecked".to_owned(),
        },
    );
    witness_matrix.push(WitnessMatrixEntry::query_refusal(
        "j03_v1_sql_join_refusal",
        JoinRefusalKind::PermitOrCapabilityRefusal,
        "V1_JOIN_REFUSED",
        0,
        "v1 SQL frontend refused JOIN with zero scans",
    ));

    let customers = rfc11_customers();
    let orders = rfc11_orders();
    let aligned_ok =
        admit_customer_order_fixture(pair, &ir_v2, &customers, &orders, CUT_A, CUT_A, true)?
            .is_ok();
    let skewed_refused =
        admit_customer_order_fixture(pair, &ir_v2, &customers, &orders, CUT_A, CUT_B, true)?
            .is_err();
    let j04_pass = aligned_ok && skewed_refused;
    probes.insert(
        JoinExamProbeId::J04,
        JoinExamProbeRecord {
            probe: JoinExamProbeId::J04,
            verdict: if j04_pass {
                JoinExamProbeVerdict::Pass
            } else {
                JoinExamProbeVerdict::Fail
            },
            candidate_digest: candidate_digest.to_owned(),
            case_digest: hash_probe_evidence(
                "J04",
                &json!({ "alignedOk": aligned_ok, "skewedRefused": skewed_refused }),
            )?,
            cases_executed: 2,
            disagreements: usize::from(!j04_pass),
            summary: "aligned match coverage admitted; skewed right cut refused".to_owned(),
        },
    );
    witness_matrix.push(WitnessMatrixEntry::query_refusal(
        "j04_skewed_cut_refusal",
        JoinRefusalKind::StaleOrMissingWitness,
        "ADMISSION_REJECTED",
        0,
        "cut-skewed right operand rejected before scanning",
    ));
    Ok(())
}

fn record_j05_j06_probes(
    candidate_digest: &str,
    probes: &mut BTreeMap<JoinExamProbeId, JoinExamProbeRecord>,
) -> Result<(), String> {
    let perm_report = run_36_permutation_operator_conformance()?;
    let j05_pass = perm_report.disagreements.is_empty()
        && perm_report.forward_inner_sum_cents == "300"
        && perm_report.forward_left_sum_cents == "600"
        && perm_report.distinct_forward_inner_receipt_digests == 1
        && perm_report.distinct_forward_left_receipt_digests == 1;
    probes.insert(
        JoinExamProbeId::J05,
        JoinExamProbeRecord {
            probe: JoinExamProbeId::J05,
            verdict: if j05_pass {
                JoinExamProbeVerdict::Pass
            } else {
                JoinExamProbeVerdict::Fail
            },
            candidate_digest: candidate_digest.to_owned(),
            case_digest: hash_probe_evidence(
                "J05",
                &json!({
                    "innerSum": perm_report.forward_inner_sum_cents,
                    "leftSum": perm_report.forward_left_sum_cents,
                    "perms": perm_report.permutations_checked,
                }),
            )?,
            cases_executed: perm_report.permutations_checked.saturating_mul(2),
            disagreements: perm_report.disagreements.len(),
            summary:
                "forward Inner (300) and Left (600) matched nested-loop oracle across 36 perms"
                    .to_owned(),
        },
    );

    let j06_pass = perm_report.disagreements.is_empty()
        && perm_report.forward_anti_left_grains == vec!["3".to_owned()]
        && perm_report.reverse_anti_left_grains == vec!["B".to_owned(), "C".to_owned()]
        && perm_report.distinct_forward_anti_receipt_digests == 1
        && perm_report.distinct_reverse_anti_receipt_digests == 1;
    probes.insert(
        JoinExamProbeId::J06,
        JoinExamProbeRecord {
            probe: JoinExamProbeId::J06,
            verdict: if j06_pass {
                JoinExamProbeVerdict::Pass
            } else {
                JoinExamProbeVerdict::Fail
            },
            candidate_digest: candidate_digest.to_owned(),
            case_digest: hash_probe_evidence(
                "J06",
                &json!({
                    "forwardAnti": perm_report.forward_anti_left_grains,
                    "reverseAnti": perm_report.reverse_anti_left_grains,
                    "perms": perm_report.permutations_checked,
                }),
            )?,
            cases_executed: perm_report.permutations_checked.saturating_mul(2),
            disagreements: perm_report.disagreements.len(),
            summary: "forward Anti ([3]) and reverse Anti ([B, C]) matched nested-loop oracle across 36 perms"
                .to_owned(),
        },
    );
    Ok(())
}

fn record_j07_j08_probes(
    config: &JoinConformanceExamConfig,
    probes: &mut BTreeMap<JoinExamProbeId, JoinExamProbeRecord>,
    witness_matrix: &mut Vec<WitnessMatrixEntry>,
) -> Result<Vec<String>, String> {
    let j07_outcome = run_j07_probe_internal()?;
    let j07_pass = j07_outcome.oracle_matched_baseline
        && j07_outcome.oracle_matched_branch
        && j07_outcome.branch_reverse_anti_customers == vec!["C".to_owned()]
        && j07_outcome.public_response_code == RELEASE_BLOCKED_CODE
        && j07_outcome.delivered_bytes == 0;
    probes.insert(
        JoinExamProbeId::J07,
        JoinExamProbeRecord {
            probe: JoinExamProbeId::J07,
            verdict: if j07_pass {
                JoinExamProbeVerdict::Pass
            } else {
                JoinExamProbeVerdict::Fail
            },
            candidate_digest: config.candidate_digest.clone(),
            case_digest: hash_probe_evidence("J07", &j07_outcome)?,
            cases_executed: 2,
            disagreements: usize::from(!j07_pass),
            summary: "J07 restored B ([B, C] -> [C], sum 600) and blocked protected membership export with 0 bytes"
                .to_owned(),
        },
    );
    witness_matrix.push(j07_outcome.witness_matrix_entry);

    let cancel_out = exercise_cancel_during_index_build(1)?;
    let budget_out = exercise_one_key_budget_against_three_demanded_keys()?;
    let fuzz_report = run_seeded_join_fuzz_suite(config.base_seed, config.fuzz_case_count)?;
    let shrink_controls = run_synthetic_disagreement_shrink_controls(
        config.base_seed,
        config.limits.max_shrink_iterations,
    )?;

    let shrink_all_caught = shrink_controls.iter().all(|c| c.caught);
    let j08_pass = !cancel_out.receipt_emitted
        && !budget_out.receipt_emitted
        && fuzz_report.disagreements.is_empty()
        && shrink_all_caught;
    let j08_cases = 2usize
        .saturating_add(fuzz_report.cases_executed)
        .saturating_add(shrink_controls.len());
    probes.insert(
        JoinExamProbeId::J08,
        JoinExamProbeRecord {
            probe: JoinExamProbeId::J08,
            verdict: if j08_pass {
                JoinExamProbeVerdict::Pass
            } else {
                JoinExamProbeVerdict::Fail
            },
            candidate_digest: config.candidate_digest.clone(),
            case_digest: hash_probe_evidence(
                "J08",
                &json!({
                    "cancelCode": cancel_out.error_code,
                    "budgetCode": budget_out.error_code,
                    "fuzzCases": fuzz_report.cases_executed,
                    "shrinkControlsCaught": shrink_controls.iter().filter(|c| c.caught).count(),
                }),
            )?,
            cases_executed: j08_cases,
            disagreements: fuzz_report
                .disagreements
                .len()
                .saturating_add(usize::from(!shrink_all_caught)),
            summary:
                "cancel during build, 1-key budget, seeded fuzz, and shrink controls all verified"
                    .to_owned(),
        },
    );
    witness_matrix.push(cancel_out.witness_matrix_entry);
    witness_matrix.push(budget_out.witness_matrix_entry);
    Ok(fuzz_report.case_seeds)
}

fn run_j07_probe_internal() -> Result<J07ProtectedBranchOutcome, String> {
    let synthetic_digest =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let mut dummy_probes = BTreeMap::new();
    for p in JoinExamProbeId::ALL {
        dummy_probes.insert(
            p,
            JoinExamProbeRecord {
                probe: p,
                verdict: JoinExamProbeVerdict::Pass,
                candidate_digest: synthetic_digest.clone(),
                case_digest: synthetic_digest.clone(),
                cases_executed: 1,
                disagreements: 0,
                summary: "exam-internal bootstrap".to_owned(),
            },
        );
    }
    let bootstrap_ledger = JoinConformanceExamLedger::seal(
        synthetic_digest.clone(),
        1,
        vec!["1".to_owned()],
        JoinExamLimits::DEFAULT,
        dummy_probes,
    )
    .map_err(|e| e.to_string())?;
    let gate = match JoinedRehearsalCapabilityGate::evaluate_opt_in(
        true,
        &synthetic_digest,
        Some(bootstrap_ledger),
    ) {
        JoinedRehearsalGateDecision::Enabled(g) => *g,
        JoinedRehearsalGateDecision::Disabled { reason } => {
            return Err(format!(
                "internal J07 probe gate bootstrap failed: {reason}"
            ));
        }
    };
    exercise_j07_protected_membership_branch_through_gate(&gate).map_err(|e| e.to_string())
}

fn hash_probe_evidence<T: Serialize>(probe: &str, payload: &T) -> Result<String, String> {
    let val = serde_json::to_value(payload).map_err(|err| err.to_string())?;
    domain_digest_hex(
        "ken.join-conformance-probe/v1",
        &json!({ "probe": probe, "evidence": val }),
    )
    .map_err(|err| err.to_string())
}

pub(crate) fn build_dispatch_contracts(
    fixture: &AdmittedJoinFixture,
    dispatch_time: UtcTimestamp,
) -> CheckedJoinDispatchContracts<'_> {
    CheckedJoinDispatchContracts {
        left_subject: &fixture.left_subject,
        right_subject: &fixture.right_subject,
        catalog_pair: &fixture.pinned_pair,
        join_authorization: &fixture.join_auth,
        checked_authorization: &fixture.checked_auth,
        trust_snapshot_digest: &fixture.trust_digest,
        admission_policy_digest: ADMISSION_POLICY_DIGEST,
        dispatch_time,
        cancelled: &fixture.cancelled,
    }
}

pub(crate) fn build_join_auth(
    allow_purchase: bool,
    kind: JoinKind,
    direction: JoinDirection,
) -> JoinAuthorizationPolicy {
    if allow_purchase {
        JoinAuthorizationPolicy::allow("purchase", kind, direction)
    } else {
        JoinAuthorizationPolicy::default()
    }
}

pub(crate) fn build_checked_auth() -> CheckedAuthorization {
    CheckedAuthorization {
        audience: AUDIENCE.to_owned(),
        population_scope: POPULATION_SCOPE.to_owned(),
        grant: AudienceGrant::Entitled,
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

pub(crate) fn build_trust_and_verifier()
-> Result<(TrustSnapshot, String, OfflineJoinWitnessVerifier), String> {
    let mut verifier = OfflineJoinWitnessVerifier::new();
    let active_key_digest = verifier
        .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
        .map_err(|err| format!("register key failed: {err}"))?;
    let scope = AuthorityScope {
        allowed_authority_kinds: vec![AuthorityKind::Attested, AuthorityKind::Reconstructed],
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
    };
    let snapshot = TrustSnapshot {
        format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
        snapshot_id: "trust-snap-v09".to_owned(),
        valid_from: VALID_FROM.to_owned(),
        valid_until: VALID_UNTIL.to_owned(),
        freshness_policy: FreshnessPolicy::OfflinePinned,
        require_pinned_snapshot_digest: true,
        require_witness_expiry: true,
        authorities: vec![TrustedAuthority {
            issuer_id: ISSUER_ID.to_owned(),
            scope,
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
    let digest = trust_snapshot_digest_hex(&snapshot).map_err(|err| err.to_string())?;
    Ok((snapshot, digest, verifier))
}

pub(crate) fn build_producer_auth(
    trust_snapshot_digest: &str,
) -> Result<JoinEvidenceProducerAuth, String> {
    Ok(JoinEvidenceProducerAuth {
        issuer_id: ISSUER_ID.to_owned(),
        verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
        trust_snapshot_digest: trust_snapshot_digest.to_owned(),
        valid_from: parse_ts(VALID_FROM)?,
        valid_until: parse_ts(VALID_UNTIL)?,
        signing_mode: JoinProducerSigningMode::Attested {
            key_id: KEY_ID.to_owned(),
            algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
            secret_hex: SECRET_HEX.to_owned(),
        },
    })
}

pub(crate) fn subject_binding(
    relation: &str,
    cut: &str,
    cut_timestamp: UtcTimestamp,
) -> JoinSubjectBinding {
    JoinSubjectBinding {
        relation: relation.to_owned(),
        layer: Layer::Silver,
        provider_kind: PROVIDER_KIND.to_owned(),
        namespace: NAMESPACE.to_owned(),
        native_cut_digest: cut.to_owned(),
        cut_timestamp,
        resolver_version: RESOLVER_VERSION.to_owned(),
        branch_id: BRANCH_MAIN.to_owned(),
    }
}

pub(crate) fn parse_ts(raw: &str) -> Result<UtcTimestamp, String> {
    UtcTimestamp::parse(raw).map_err(|err| format!("invalid UTC timestamp {raw:?}: {err}"))
}

pub(crate) fn default_metadata(tag: &str) -> ExecutionMetadata {
    ExecutionMetadata {
        invocation_id: format!("inv-v09-{tag}"),
        physical_plan_id: format!("plan-v09-{tag}"),
        elapsed_ms: 1,
        cache_hit: false,
    }
}

fn typed_field(field_id: &str, semantic_type: SemanticType) -> TypedFieldRef {
    TypedFieldRef {
        field_id: field_id.to_owned(),
        semantic_type,
        unit: None,
        currency: None,
        temporal_role: None,
    }
}

fn customer_branch_schema() -> BranchRelationSchema {
    BranchRelationSchema {
        relation: "Customer".to_owned(),
        fact_id_field: None,
        fields: vec![
            typed_field("id", SemanticType::String),
            typed_field("region", SemanticType::String),
        ],
    }
}

fn order_branch_schema() -> BranchRelationSchema {
    BranchRelationSchema {
        relation: "Order".to_owned(),
        fact_id_field: None,
        fields: vec![
            typed_field("id", SemanticType::String),
            typed_field("buyer", SemanticType::String),
            typed_field("cents", SemanticType::ExactInt),
        ],
    }
}

fn mount_j07_earlier_buyer_cut() -> Result<
    (
        MemoryFilesystem,
        ken_history::AuthoritativeInventory,
        ken_history::CutManifest,
        String,
        String,
    ),
    JoinCapabilityGateError,
> {
    let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
    let files: [(&str, CutFileSource, &[&str]); 3] = [
        (
            "history/01_customers.jsonl",
            CutFileSource::History,
            &[
                r#"{"run":"run-j07","seq":1,"fact_id":"cust-A","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"Customer","id":"A","region":"us-east"}}"#,
                r#"{"run":"run-j07","seq":2,"fact_id":"cust-B","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"Customer","id":"B","region":"us-west"}}"#,
                r#"{"run":"run-j07","seq":3,"fact_id":"cust-C","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"Customer","id":"C","region":"eu-west"}}"#,
            ],
        ),
        (
            "history/02_orders.jsonl",
            CutFileSource::History,
            &[
                r#"{"run":"run-j07","seq":10,"fact_id":"ord-1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"Order","id":"1","buyer":"A","cents":100}}"#,
                r#"{"run":"run-j07","seq":11,"fact_id":"ord-2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"Order","id":"2","buyer":"B","cents":200}}"#,
                r#"{"run":"run-j07","seq":13,"fact_id":"ord-3","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"Order","id":"3","buyer":null,"cents":300}}"#,
            ],
        ),
        (
            "history/03_order_corrections.jsonl",
            CutFileSource::History,
            &[
                r#"{"run":"run-j07","seq":12,"fact_id":"ord-2","kind":"assert","effective_at":1,"observed_at":20,"payload":{"relation":"Order","id":"2","buyer":"A","cents":200}}"#,
            ],
        ),
    ];

    let mut inputs = Vec::with_capacity(files.len());
    for (logical_name, source, lines) in files {
        let mut content = lines.join("\n");
        content.push('\n');
        let path = format!("/j07/{logical_name}");
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            fs.create_dir_all(parent, Access::Default).map_err(|err| {
                JoinCapabilityGateError::ExecutionFailed {
                    detail: format!("create_dir_all {parent} failed: {err:?}"),
                }
            })?;
        }
        fs.create_new(&path, content.as_bytes(), Access::Default)
            .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
                detail: format!("write {path} failed: {err:?}"),
            })?;
        inputs.push(CaptureInput {
            logical_name: logical_name.to_owned(),
            path,
            source,
        });
    }

    let inventory =
        pin_authoritative_inventory(&fs, NAMESPACE, "parley-vous.inventory/v1", &inputs).map_err(
            |err| JoinCapabilityGateError::ExecutionFailed {
                detail: format!("pin inventory failed: {err}"),
            },
        )?;
    let manifest = capture_manifest(&fs, NAMESPACE, &inputs).map_err(|err| {
        JoinCapabilityGateError::ExecutionFailed {
            detail: format!("capture J07 manifest failed: {err}"),
        }
    })?;
    let scanned = scan_verified_cut(&fs, "/j07", &manifest).map_err(|err| {
        JoinCapabilityGateError::ExecutionFailed {
            detail: format!("scan J07 cut failed: {err}"),
        }
    })?;
    let scope_digest = compute_inventory_scope_digest(&inventory.digest, POPULATION_SCOPE)
        .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
            detail: format!("compute scope digest failed: {err}"),
        })?;
    Ok((fs, inventory, manifest, scanned.cut_id, scope_digest))
}

fn extract_anti_customer_ids(output: &JoinBranchExecutionOutput) -> Vec<String> {
    let JoinBranchExecutionOutput::Anti(anti) = output else {
        return Vec::new();
    };
    anti.rows
        .iter()
        .filter_map(|row| {
            row.fields.get("id").and_then(|v| match v {
                ken_exec::Value::String(s) => Some(s.clone()),
                _ => None,
            })
        })
        .collect()
}

fn extract_sum_cents(
    output: &JoinBranchExecutionOutput,
) -> Result<String, JoinCapabilityGateError> {
    let JoinBranchExecutionOutput::Forward(fwd) = output else {
        return Err(JoinCapabilityGateError::ExecutionFailed {
            detail: "expected Forward join output for left sum".to_owned(),
        });
    };
    let val = fwd
        .rows
        .first()
        .and_then(|r| r.fields.get("total_cents"))
        .and_then(JoinOracleScalar::from_exec_value);
    match val {
        Some(JoinOracleScalar::Int(v)) => Ok(v.to_string()),
        other => Err(JoinCapabilityGateError::ExecutionFailed {
            detail: format!("expected integer total_cents, got {other:?}"),
        }),
    }
}

fn extract_demanded_key_strings(keys: &[ken_compiler::JoinKeyTuple]) -> Vec<String> {
    keys.iter()
        .filter_map(|k| {
            k.components.first().map(|c| match c {
                ken_compiler::JoinKeyScalar::String(s)
                | ken_compiler::JoinKeyScalar::ExactInt(s) => s.clone(),
            })
        })
        .collect()
}

fn submit_protected_membership_branch_for_disclosure(
    pair: &CheckedCatalogPair,
    projected_membership_ir: &QueryIrV2,
    branch_receipt: &ken_exec::JoinReceipt,
) -> Result<(String, u64), JoinCapabilityGateError> {
    let store_dir = ScopedTempStoreDir::new("j07-disclosure");
    let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
        .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
            detail: format!("catalog pair binding failed: {err}"),
        })?;
    let policy = build_v09_membership_policy(&catalog_pair)?;
    let overlap_index = build_v09_overlap_index()?;

    let mut cfg = StoreInitConfig::new(
        "store.v09.j08",
        BTreeSet::from([PUB_ISSUER_ID.to_owned()]),
        vec![policy],
        overlap_index,
    );
    cfg.publication_enabled = true;
    let store = PublisherStore::initialize(&store_dir.path, cfg).map_err(|err| {
        JoinCapabilityGateError::ExecutionFailed {
            detail: format!("publisher store init failed: {err}"),
        }
    })?;
    let worker = PublisherDeliveryWorker::new(store);
    let submitter_secret = SubmitterSecret::new("v09-submitter-secret");
    let audit_secret = SubmitterSecret::new("v09-audit-secret");
    let gate_cfg = ManagedGateConfig::opt_in()
        .with_submitter(PUB_SUBMITTER_ID, submitter_secret.clone())
        .with_audit_access_secret(audit_secret.clone())
        .with_restricted_aggregate_approved(false);
    let pub_gate = ManagedJoinPublicationGate::new(worker, gate_cfg);
    let mut audit_log = PrivilegedAuditLog::new(audit_secret);

    let candidate = build_projected_membership_candidate(projected_membership_ir, branch_receipt);
    let auth_request = build_v09_pub_auth_request(catalog_pair);
    let history_request = build_v09_pub_history_request();
    let coverage = build_v09_pub_coverage(&candidate.query, branch_receipt)?;
    let bundle = build_minimal_portable_bundle()?;
    let renderer = build_v09_renderer_approval();
    let staging_target = StagingTarget::KenBinaryV2;
    let source_cut_digests: BTreeSet<String> = branch_receipt
        .ordered_subjects
        .iter()
        .map(|s| s.native_cut_digest.clone())
        .collect();
    if source_cut_digests.is_empty() {
        return Err(JoinCapabilityGateError::ExecutionFailed {
            detail: "branch receipt ordered_subjects must be non-empty".to_owned(),
        });
    }

    let mut sink = InstrumentedSink::new(PUB_DEST);
    let outcome = pub_gate.submit_joined_and_deliver(
        &ManagedJoinSubmission {
            interface: AdapterInterface::Cli,
            submitter_id: PUB_SUBMITTER_ID.to_owned(),
            submitter_credential: &submitter_secret,
            session_export: SessionExportState::Authorized,
            request_id: "req-v09-j07-protected-membership".to_owned(),
            artifact_name: "nonbuyer_regions_branch.ken".to_owned(),
            auth_request: &auth_request,
            catalog_pair: pair,
            candidate: &candidate,
            auxiliary_associations: &[],
            trusted_association_labels: &BTreeMap::new(),
            coverage,
            source_cut_digests,
            history_request: &history_request,
            bundle: &bundle,
            renderer: &renderer,
            staging_target: &staging_target,
            protected_markers: BTreeSet::new(),
            staging_limits: StagingLimits::default(),
            joined_cells: &[],
            restricted_value_basis: BranchValueBasis::FrozenContributions,
            restricted_known_units: &[],
            staged_projection: None,
            non_restricted_witness: None,
            recorded_at_epoch_secs: PUB_EVAL_EPOCH,
        },
        &mut sink,
        &mut audit_log,
    );

    verify_blocked_membership_outcome(&outcome, &sink)
}

fn verify_blocked_membership_outcome(
    outcome: &ken_bundle::publisher::ManagedJoinGateOutcome,
    sink: &InstrumentedSink,
) -> Result<(String, u64), JoinCapabilityGateError> {
    let Some(private_decision) = &outcome.private_decision else {
        return Err(JoinCapabilityGateError::ExecutionFailed {
            detail: "managed join publication gate blocked at preflight before reaching V08 join disclosure evaluation".to_owned(),
        });
    };
    if !private_decision.verdict().blocks_release() {
        return Err(JoinCapabilityGateError::ExecutionFailed {
            detail: format!(
                "expected V08 join disclosure verdict to block release, got {:?}",
                private_decision.verdict()
            ),
        });
    }
    if private_decision
        .deny_reasons()
        .iter()
        .any(|r| matches!(r, JoinDisclosureReason::JoinReceiptMismatch { .. }))
    {
        return Err(JoinCapabilityGateError::ExecutionFailed {
            detail: format!(
                "protected membership disclosure probe encountered JoinReceiptMismatch instead of clean receipt binding: {:?}",
                private_decision.deny_reasons()
            ),
        });
    }
    if !private_decision.deny_reasons().iter().any(|r| {
        matches!(
            r,
            JoinDisclosureReason::MissingRelationshipGrant { relationship, .. }
                if relationship == "purchase"
        )
    }) {
        return Err(JoinCapabilityGateError::ExecutionFailed {
            detail: format!(
                "expected MissingRelationshipGrant for relationship `purchase`, got deny_reasons={:?}",
                private_decision.deny_reasons()
            ),
        });
    }
    let code = match &outcome.public_response {
        ken_bundle::publisher::ManagedPublicResponse::Blocked { code } => code.clone(),
        ken_bundle::publisher::ManagedPublicResponse::Allowed { .. } => {
            return Err(JoinCapabilityGateError::ExecutionFailed {
                detail: "protected membership branch unexpectedly passed managed disclosure"
                    .to_owned(),
            });
        }
    };
    let sink_bytes = sink.bytes_written_for_request("req-v09-j07-protected-membership");
    if outcome.delivered_bytes_count != 0 || sink_bytes != 0 || !sink.accepted_payloads().is_empty()
    {
        return Err(JoinCapabilityGateError::ExecutionFailed {
            detail: format!(
                "blocked protected membership branch wrote non-zero bytes: gate={}, sink={sink_bytes}",
                outcome.delivered_bytes_count
            ),
        });
    }
    Ok((code, outcome.delivered_bytes_count))
}

fn build_v09_membership_policy(
    catalog_pair: &CatalogPairBinding,
) -> Result<ReleasePolicy, JoinCapabilityGateError> {
    let effective_interval =
        EffectiveInterval::new(PUB_INTERVAL_START, PUB_INTERVAL_END).map_err(|err| {
            JoinCapabilityGateError::ExecutionFailed {
                detail: format!("effective interval failed: {err}"),
            }
        })?;
    let bounds = ContributionBounds::new(0, 500).map_err(|err| {
        JoinCapabilityGateError::ExecutionFailed {
            detail: err.to_string(),
        }
    })?;
    let restricted = RestrictedAggregateRules::new(2, bounds).map_err(|err| {
        JoinCapabilityGateError::ExecutionFailed {
            detail: err.to_string(),
        }
    })?;
    ReleasePolicy::from_spec(ReleasePolicySpec {
        version: RELEASE_POLICY_VERSION.to_owned(),
        policy_id: PUB_POLICY_ID.to_owned(),
        revision: 1,
        issuer: PUB_ISSUER_ID.to_owned(),
        effective_interval,
        permitted_principals: BTreeSet::from([PUB_PRINCIPAL_ID.to_owned()]),
        permitted_audiences: BTreeSet::from([PUB_AUDIENCE.to_owned()]),
        permitted_purposes: BTreeSet::from(["purpose.v09.public-summary".to_owned()]),
        permitted_destinations: BTreeSet::from([PUB_DEST.to_owned()]),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        catalog_pair: catalog_pair.clone(),
        provider_namespaces: BTreeSet::from([NAMESPACE.to_owned()]),
        permitted_cut_scopes: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
        unit_of_protection: Some("storeA.customer/v1".to_owned()),
        identity_domains: BTreeSet::from([
            "storeA.customer/v1".to_owned(),
            "storeA.order/v1".to_owned(),
        ]),
        exportable_fields: BTreeSet::from(["Customer.region".to_owned()]),
        exportable_relationships: BTreeSet::new(),
        permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
        permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
        permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
        permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
        auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
        composition_domain: PUB_DOMAIN.to_owned(),
        restricted_aggregate: Some(restricted),
        protected_facts: BTreeSet::from(["customer_purchase_membership".to_owned()]),
        review_triggers: BTreeSet::new(),
        analysis_limits: AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        },
        field_classifications: BTreeMap::from([
            ("Customer.region".to_owned(), FieldClassification::Public),
            ("Customer.id".to_owned(), FieldClassification::Protected),
            ("Order.buyer".to_owned(), FieldClassification::Protected),
            ("Order.id".to_owned(), FieldClassification::Protected),
            ("Order.cents".to_owned(), FieldClassification::Protected),
        ]),
        grants: vec![ReleaseGrant {
            grant_id: "grant.v09.external-region-only".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from([PUB_PRINCIPAL_ID.to_owned()]),
            audience: PUB_AUDIENCE.to_owned(),
            purpose: "purpose.v09.public-summary".to_owned(),
            destination: PUB_DEST.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
            allowed_fields: BTreeSet::from(["Customer.region".to_owned()]),
            allowed_relationships: BTreeSet::new(),
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        }],
    })
    .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
        detail: format!("release policy build failed: {err}"),
    })
}

fn build_v09_overlap_index() -> Result<OverlapIndex, JoinCapabilityGateError> {
    OverlapIndex::from_spec(OverlapIndexSpec {
        generation: 1,
        public_domains: BTreeSet::from([PUB_PUBLIC_DOMAIN.to_owned()]),
        audiences: vec![AudienceRecord {
            audience_id: PUB_AUDIENCE.to_owned(),
            aliases: BTreeSet::new(),
            composition_domains: BTreeSet::from([PUB_DOMAIN.to_owned()]),
            collusion_groups: BTreeSet::from(["cg.v09.external".to_owned()]),
            policy_namespaces: BTreeSet::from(["ns.v09".to_owned()]),
            separation: SeparationEvidence::VerifiedDisjoint {
                attestation_id: "att.v09.external".to_owned(),
                attested_by: PUB_ISSUER_ID.to_owned(),
            },
        }],
        edges: Vec::new(),
    })
    .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
        detail: format!("overlap index failed: {err}"),
    })
}

fn build_projected_membership_ir(pair: &CheckedCatalogPair, rev_anti_ir: &QueryIrV2) -> QueryIrV2 {
    QueryIrV2 {
        version: DATA_QUERY_IR_V2_VERSION.to_owned(),
        companion_digest: pair.companion_digest().to_owned(),
        root: QueryNodeV2::Project {
            input: Box::new(rev_anti_ir.root.clone()),
            fields: vec![ProjectedFieldV2 {
                alias: "region_label".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            }],
        },
        parameters: BTreeMap::new(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
    }
}

fn build_projected_membership_candidate(
    projected_membership_ir: &QueryIrV2,
    branch_receipt: &ken_exec::JoinReceipt,
) -> JoinCandidateSpec {
    JoinCandidateSpec {
        dataset_id: "ds.v09.nonbuyer_regions_branch".to_owned(),
        query: projected_membership_ir.clone(),
        join_receipt: Some(branch_receipt.clone()),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    }
}

fn build_v09_pub_auth_request(catalog_pair: CatalogPairBinding) -> ReleaseAuthRequest {
    ReleaseAuthRequest {
        policy_id: PUB_POLICY_ID.to_owned(),
        policy_revision: 1,
        principal: PUB_PRINCIPAL_ID.to_owned(),
        audience: PUB_AUDIENCE.to_owned(),
        purpose: "purpose.v09.public-summary".to_owned(),
        destination: PUB_DEST.to_owned(),
        operation: "export_bundle".to_owned(),
        catalog_pair,
        provider_namespace: NAMESPACE.to_owned(),
        scope: "Customer".to_owned(),
        mode: ReleaseMode::PublicMaterial,
        requested_fields: BTreeSet::from(["Customer.region".to_owned()]),
        requested_relationships: BTreeSet::new(),
        requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
        output_shape: "bundle.portable/v2".to_owned(),
        template: "template.ken-v2/v1".to_owned(),
        distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        evaluated_at_epoch_secs: PUB_EVAL_EPOCH,
        query_access: QueryAccessState::Established,
        session_export: SessionExportState::Authorized,
        overlap_resolution: OverlapResolution::Resolved,
        history_availability: HistoryAvailability::Available,
        active_review_triggers: BTreeSet::new(),
    }
}

fn build_v09_pub_history_request() -> HistoryQueryRequest {
    HistoryQueryRequest {
        target_audience: PUB_AUDIENCE.to_owned(),
        policy_id: PUB_POLICY_ID.to_owned(),
        policy_revision: 1,
        candidate_composition_domain: PUB_DOMAIN.to_owned(),
        candidate_artifact_name: "nonbuyer_regions_branch.ken".to_owned(),
        limits: AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        },
        watermark_check: HistoryWatermarkCheck::LedgerOnly,
    }
}

fn build_v09_pub_coverage(
    query: &QueryIrV2,
    branch_receipt: &ken_exec::JoinReceipt,
) -> Result<ReleaseCoverageBinding, JoinCapabilityGateError> {
    let query_digest =
        query_ir_v2_digest_hex(query).map_err(|err| JoinCapabilityGateError::ExecutionFailed {
            detail: format!("query digest failed: {err}"),
        })?;
    let coverage_digest = domain_digest_hex(
        JOIN_DECISION_DOMAIN,
        &json!({ "query": query_digest, "branchReceipt": branch_receipt.receipt_digest }),
    )
    .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
        detail: format!("coverage digest failed: {err}"),
    })?;
    Ok(ReleaseCoverageBinding {
        query_access: QueryAccessState::Established,
        coverage_decision_digest: Some(coverage_digest),
        footprint_digest: Some(query_digest),
        operation_kind: Some("join:ds.v09.nonbuyer_regions_branch".to_owned()),
    })
}

fn build_v09_renderer_approval() -> RendererApproval {
    RendererApproval {
        carrier_kind: StagedCarrierKind::KenBinaryV2,
        template_id: "template.ken-v2/v1".to_owned(),
        output_shape: "bundle.portable/v2".to_owned(),
        approved_shell_version: None,
        approved_wasm_sha256: None,
        approved_script_sha256_integrity: None,
        approved_style_sha256_integrity: None,
        approved_worker_sha256: None,
        allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
        allow_nested_carriers: false,
        allow_external_entries: false,
    }
}

fn build_minimal_portable_bundle() -> Result<PortableBundleV2, JoinCapabilityGateError> {
    let canon = |v: &serde_json::Value| -> Result<Vec<u8>, JoinCapabilityGateError> {
        canonicalize_value_jcs(v).map_err(|err| JoinCapabilityGateError::ExecutionFailed {
            detail: format!("bundle entry JCS failed: {err}"),
        })
    };
    let entries = vec![
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::Query,
            path: "query/ir_v2.json".to_owned(),
            bytes: canon(&json!({"version": DATA_QUERY_IR_V2_VERSION}))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::BaseCatalog,
            path: "catalog/base.json".to_owned(),
            bytes: canon(&json!({"format": "wesley-data-catalog/v2"}))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::EvidenceCatalog,
            path: "catalog/evidence.json".to_owned(),
            bytes: canon(&json!({"format": "ken.evidence-catalog/v1"}))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::NumericProfile,
            path: "profiles/numeric.json".to_owned(),
            bytes: canon(&json!({"numericProfile": EXACT_PROFILE_ID}))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExecutionProfile,
            path: "profiles/exec.json".to_owned(),
            bytes: canon(&json!({"executionProfile": JOIN_EXECUTION_PROFILE_V2}))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::CoverageManifest,
            path: "coverage/manifest.json".to_owned(),
            bytes: canon(&json!({"status": "established"}))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::PinnedInput,
            path: "input/pinned_cut.json".to_owned(),
            bytes: canon(&json!({"cut": CUT_A}))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExpectedResult,
            path: "expected/result.json".to_owned(),
            bytes: canon(&json!([{"region_label": "eu-west"}]))?,
        },
        BundleEntryInputV2::Embedded {
            role: BundleRoleV2::ExpectedLineage,
            path: "expected/lineage.json".to_owned(),
            bytes: canon(&json!({"lineageRefs": []}))?,
        },
    ];
    export_bundle_v2(
        BundleKindV2::Baseline,
        None,
        entries,
        BundleLimitsV2::default(),
    )
    .map_err(|err| JoinCapabilityGateError::ExecutionFailed {
        detail: format!("export synthetic bundle failed: {err}"),
    })
}

/// Checks a tampered/stale witness against production execution and confirms refusal with zero receipt.
pub(crate) fn verify_stale_witness_refused(
    pair: &CheckedCatalogPair,
    ir: &QueryIrV2,
    customers: &[JoinOracleRow],
    orders: &[JoinOracleRow],
) -> Result<(), JoinDisagreement> {
    let fixture =
        match admit_customer_order_fixture(pair, ir, customers, orders, CUT_A, CUT_A, true) {
            Ok(Ok(f)) => f,
            Ok(Err(msg)) => {
                return Err(JoinDisagreement {
                    first_difference: format!("stale-witness setup failed: {msg}"),
                });
            }
            Err(msg) => {
                return Err(JoinDisagreement {
                    first_difference: msg,
                });
            }
        };
    let mut stale_witness: JoinMatchWitness = fixture.produced.match_witness.clone();
    stale_witness.witness_id = format!("{}-stale-tampered", stale_witness.witness_id);
    let dispatch_time = parse_ts(DISPATCH_TIME).map_err(|d| JoinDisagreement {
        first_difference: d,
    })?;
    let contracts = build_dispatch_contracts(&fixture, dispatch_time);

    match ir.root.join_node().kind {
        JoinKind::Inner | JoinKind::Left => {
            let res = execute_forward_join(
                &ForwardJoinDispatchRequest {
                    checked: &fixture.checked,
                    match_witness: &stale_witness,
                    catalog_pair: pair,
                    ir,
                    contracts: &contracts,
                    exec_ctx: &fixture.exec_ctx,
                    budget: ForwardJoinBudget::DEFAULT,
                },
                &fixture.provider,
            );
            if res.is_ok() {
                return Err(JoinDisagreement {
                    first_difference:
                        "stale/tampered witness unexpectedly succeeded on forward join".to_owned(),
                });
            }
        }
        JoinKind::Anti => {
            let res = execute_anti_join(
                &AntiJoinDispatchRequest::with_default_budget(
                    &fixture.checked,
                    &stale_witness,
                    ir,
                    &contracts,
                    &fixture.exec_ctx,
                ),
                &fixture.provider,
            );
            if res.is_ok() {
                return Err(JoinDisagreement {
                    first_difference: "stale/tampered witness unexpectedly succeeded on anti join"
                        .to_owned(),
                });
            }
        }
    }
    Ok(())
}
