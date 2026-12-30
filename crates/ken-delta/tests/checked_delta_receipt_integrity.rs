//! Integration tests for `explain_checked_silver_delta` derivation receipt integrity (`F08` F-8).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::ExactInt;
use ken_compiler::containment::{
    ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
};
use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{
    AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN, CanonicalValue,
    CompletenessKind, ContentRef, CoverageClaim, CoverageManifest, CoverageWitness,
    DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits, EvidenceSubject,
    FieldInterval, ObservationKind, PopulationDomain, SegmentDescriptor, TemporalAxis,
    TypedFieldRef, WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::operations::{
    DeltaComparisonSpec, DeltaSubjectSlot, OperationAdmissionRequest, OperationAdmissionToken,
    OperationEvidenceBundle, OperationFootprintVariant, SubjectEvidenceInput, WhySelector,
    admit_operation,
};
use ken_compiler::trust::{
    AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
    PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
    TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
};
use ken_compiler::{
    AudienceGrant, CheckedAdmissionRequest, CheckedAuthorization, DEFAULT_EXECUTION_PROFILE,
    DiagnosticDisclosurePolicy, FieldMeta, Layer, MeasureLaw, QueryIr, RelationMeta, SemanticType,
    TemporalRole, admit_checked_query, parse_sql_to_ir,
};
use ken_delta::{
    CheckedDeltaError, DeltaCoverageRequest, EXPLAIN_DELTA_VERSION, TransitionKind,
    admit_explain_delta, explain_checked_silver_delta,
};
use ken_exec::{
    CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecutionReceipt, ExecContext,
    ExecutionMetadata, InMemoryCutProvider, Row, Value, execute_checked,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, NumericProfile, profile_digest_hex,
};

const CUT1_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CUT2_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const BASE_CATALOG_DIGEST: &str =
    "3333333333333333333333333333333333333333333333333333333333333333";
const COMPANION_CATALOG_DIGEST: &str =
    "4444444444444444444444444444444444444444444444444444444444444444";
const ADMISSION_POLICY_DIGEST: &str =
    "6666666666666666666666666666666666666666666666666666666666666666";
const PROVIDER_KIND: &str = "parley-vous";
const NAMESPACE: &str = "flyingrobots/ken";
const RESOLVER_VERSION: &str = "ken.resolver/v1";
const ISSUER_ID: &str = "ken.trusted-attester/v1";
const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
const AUDIENCE: &str = "audience:internal-analytics";
const POPULATION_SCOPE: &str = "repo=flyingrobots/ken;layer=silver";
const ACTIVE_KEY_ID: &str = "key-delta-f8";
const ACTIVE_SECRET_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const VALID_FROM: &str = "2026-01-01T00:00:00Z";
const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
const PER_GRAIN_DELTA_SQL: &str =
    "SELECT day, repo, views FROM repo_daily WHERE day >= '2026-01-01' AND day < '2026-01-03'";

struct SideEvidence {
    manifest: CoverageManifest,
    claim_inputs: BTreeMap<String, ClaimVerificationInput>,
    store: CutBoundSegmentStore,
}

impl SideEvidence {
    fn as_input(&self) -> SubjectEvidenceInput<'_> {
        SubjectEvidenceInput {
            manifest: &self.manifest,
            claim_inputs: &self.claim_inputs,
            content_adapter: &self.store,
        }
    }
}

struct DeltaTestEnv {
    ir: QueryIr,
    catalog: BTreeMap<String, RelationMeta>,
    catalog_pair: PinnedCatalogPair,
    snap: TrustSnapshot,
    trust_digest: String,
    verifier: OfflineTrustVerifier,
    config: CoverageSolverConfig,
    field_types: BTreeMap<(String, String), SemanticType>,
    disjoint: BTreeSet<String>,
    grain: Vec<String>,
}

impl DeltaTestEnv {
    fn new() -> Self {
        let ir = parse_sql_to_ir(PER_GRAIN_DELTA_SQL).unwrap();
        let catalog = build_catalog();
        let catalog_pair =
            PinnedCatalogPair::new(BASE_CATALOG_DIGEST, COMPANION_CATALOG_DIGEST).unwrap();
        let (snap, trust_digest, verifier) = build_trust_snapshot();
        let config = CoverageSolverConfig {
            admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        Self {
            ir,
            catalog,
            catalog_pair,
            snap,
            trust_digest,
            verifier,
            config,
            field_types: BTreeMap::new(),
            disjoint: BTreeSet::new(),
            grain: vec!["day".to_owned(), "repo".to_owned()],
        }
    }

    fn side_evidence(&self, subject: &EvidenceSubject, rows: Vec<SegmentRow>) -> SideEvidence {
        let (manifest, claim_inputs, store) =
            build_side_evidence(subject, &self.trust_digest, rows);
        SideEvidence {
            manifest,
            claim_inputs,
            store,
        }
    }

    fn execute_side(
        &self,
        subject: &EvidenceSubject,
        evidence: &SideEvidence,
        auth: &CheckedAuthorization,
        rows: Vec<Row>,
        requested_observations: &[ObservationKind],
    ) -> (CheckedExecutionReceipt, Vec<Row>) {
        execute_checked_side(
            &self.ir,
            subject,
            &self.catalog,
            &self.catalog_pair,
            &evidence.manifest,
            &evidence.claim_inputs,
            &evidence.store,
            &self.snap,
            &self.trust_digest,
            auth,
            &self.config,
            &self.verifier,
            rows,
            requested_observations,
        )
    }

    fn admit_delta(
        &self,
        before_subject: &EvidenceSubject,
        after_subject: &EvidenceSubject,
        before_evidence: &SideEvidence,
        after_evidence: &SideEvidence,
        selector: Option<&WhySelector>,
        auth: &CheckedAuthorization,
    ) -> OperationAdmissionToken {
        admit_explain_delta(
            &DeltaCoverageRequest {
                ir: &self.ir,
                before_subject,
                after_subject,
                grain_fields: &self.grain,
                selector,
                catalog: &self.catalog,
                catalog_pair: &self.catalog_pair,
                field_types: &self.field_types,
                before_evidence: Some(before_evidence.as_input()),
                after_evidence: Some(after_evidence.as_input()),
                observed_values_equal: Some(false),
                trust_snapshot: &self.snap,
                authorization: auth,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &self.disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &self.config,
            },
            &self.verifier,
        )
        .as_admitted()
        .expect("delta admitted")
        .clone()
    }
}

fn full_auth() -> CheckedAuthorization {
    CheckedAuthorization {
        audience: AUDIENCE.to_owned(),
        population_scope: POPULATION_SCOPE.to_owned(),
        grant: AudienceGrant::Entitled,
        authorized_relations: BTreeSet::from(["repo_daily".to_owned()]),
        permitted_observations: BTreeSet::from([
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::Lineage,
            ObservationKind::PerGrainExplanation,
        ]),
        disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
    }
}

struct DeltaFixture {
    env: DeltaTestEnv,
    auth: CheckedAuthorization,
    before_subject: EvidenceSubject,
    token: OperationAdmissionToken,
    from_receipt: CheckedExecutionReceipt,
    from_rows: Vec<Row>,
    to_receipt: CheckedExecutionReceipt,
    to_rows: Vec<Row>,
}

fn exact_val(n: i128) -> Value {
    let tracker = ExactTracker::new(ExactBudget::default());
    Value::ExactInt(ExactBigInt::from_i128(n, &tracker).unwrap())
}

fn make_exec_row(day: &str, repo: &str, views: i128, evidence: &[&str]) -> Row {
    Row::with_evidence(
        BTreeMap::from([
            ("day".to_owned(), Value::String(day.to_owned())),
            ("repo".to_owned(), Value::String(repo.to_owned())),
            ("views".to_owned(), exact_val(views)),
        ]),
        evidence.iter().map(|s| (*s).to_owned()).collect(),
    )
}

fn make_seg_row(day: &str, repo: &str, views: i64) -> SegmentRow {
    SegmentRow {
        values: BTreeMap::from([
            ("day".to_owned(), CanonicalValue::String(day.to_owned())),
            ("repo".to_owned(), CanonicalValue::String(repo.to_owned())),
            (
                "views".to_owned(),
                CanonicalValue::ExactInt(ExactInt::parse(&views.to_string()).unwrap()),
            ),
        ]),
    }
}

fn build_catalog() -> BTreeMap<String, RelationMeta> {
    let mut fields = BTreeMap::new();
    fields.insert(
        "day".to_owned(),
        FieldMeta {
            field_id: "day".to_owned(),
            quantity_kind: "date".to_owned(),
            unit: "day".to_owned(),
            currency: None,
            temporal_role: Some(TemporalRole::EventTime),
            law: MeasureLaw::NonAdditive,
            additive_across: BTreeSet::new(),
        },
    );
    fields.insert(
        "repo".to_owned(),
        FieldMeta {
            field_id: "repo".to_owned(),
            quantity_kind: "identifier".to_owned(),
            unit: "id".to_owned(),
            currency: None,
            temporal_role: None,
            law: MeasureLaw::NonAdditive,
            additive_across: BTreeSet::new(),
        },
    );
    fields.insert(
        "views".to_owned(),
        FieldMeta {
            field_id: "views".to_owned(),
            quantity_kind: "count".to_owned(),
            unit: "count".to_owned(),
            currency: None,
            temporal_role: None,
            law: MeasureLaw::Sum,
            additive_across: BTreeSet::from(["day".to_owned(), "repo".to_owned()]),
        },
    );
    BTreeMap::from([(
        "repo_daily".to_owned(),
        RelationMeta {
            name: "repo_daily".to_owned(),
            grain: vec!["day".to_owned(), "repo".to_owned()],
            fields,
        },
    )])
}

fn build_subject(cut_digest: &str) -> EvidenceSubject {
    let scope = ScopeBinding::new(AUDIENCE, POPULATION_SCOPE).unwrap();
    EvidenceSubject {
        provider_kind: PROVIDER_KIND.to_owned(),
        namespace: NAMESPACE.to_owned(),
        native_cut_digest: cut_digest.to_owned(),
        resolver_version: RESOLVER_VERSION.to_owned(),
        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
        evidence_catalog_digest: Some(COMPANION_CATALOG_DIGEST.to_owned()),
        numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
        numeric_profile_digest: profile_digest_hex(NumericProfile::ExactV1).unwrap(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        scope_digest: scope.scope_digest().to_owned(),
    }
}

fn build_typed_fields() -> Vec<TypedFieldRef> {
    vec![
        TypedFieldRef {
            field_id: "day".to_owned(),
            semantic_type: SemanticType::String,
            unit: Some("day".to_owned()),
            currency: None,
            temporal_role: Some(TemporalRole::EventTime),
        },
        TypedFieldRef {
            field_id: "repo".to_owned(),
            semantic_type: SemanticType::String,
            unit: Some("id".to_owned()),
            currency: None,
            temporal_role: None,
        },
        TypedFieldRef {
            field_id: "views".to_owned(),
            semantic_type: SemanticType::ExactInt,
            unit: Some("count".to_owned()),
            currency: None,
            temporal_role: None,
        },
    ]
}

fn build_side_evidence(
    subject: &EvidenceSubject,
    trust_digest: &str,
    rows: Vec<SegmentRow>,
) -> (
    CoverageManifest,
    BTreeMap<String, ClaimVerificationInput>,
    CutBoundSegmentStore,
) {
    let mut store =
        CutBoundSegmentStore::new(PROVIDER_KIND, NAMESPACE, &subject.native_cut_digest).unwrap();
    let seg_id = format!("seg-{}", &subject.native_cut_digest[..8]);
    let (content_digest, byte_length) = store.register_segment_rows(&seg_id, rows).unwrap();
    let domain = PopulationDomain {
        equalities: Vec::new(),
        key_sets: Vec::new(),
        intervals: vec![FieldInterval {
            field_id: "day".to_owned(),
            lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
            upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
        }],
        null_constraints: Vec::new(),
        temporal_role: Some(TemporalRole::EventTime),
        unrestricted: false,
    };
    let mut witness = CoverageWitness {
        format: COVERAGE_WITNESS_DOMAIN.to_owned(),
        witness_id: format!("wit-{}", &subject.native_cut_digest[..8]),
        subject: subject.clone(),
        layer: Layer::Silver,
        relation: "repo_daily".to_owned(),
        claim_kind: CompletenessKind::CompleteRange,
        domain: domain.clone(),
        check_result: WitnessCheckResult::Verified,
        covered_content_digests: vec![content_digest.clone()],
        check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
        authority_ref: AuthorityRef {
            authority_kind: AuthorityKind::Attested,
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            trust_snapshot_digest: Some(trust_digest.to_owned()),
            valid_from: Some(VALID_FROM.to_owned()),
            valid_until: Some(VALID_UNTIL.to_owned()),
        },
        instantiated_requirement_digest: None,
        derivation_digest: None,
        witness_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let wit_digest = witness_digest_hex(&witness).unwrap();
    witness.witness_digest = Some(wit_digest.clone());
    let att = OfflineTrustVerifier::sign_attestation(
        &witness,
        trust_digest,
        AUDIENCE,
        ACTIVE_KEY_ID,
        KEN_HMAC_SHA256_ALG,
        ACTIVE_SECRET_HEX,
    )
    .unwrap();
    let claim_id = format!("claim-{}", &subject.native_cut_digest[..8]);
    let mut manifest = CoverageManifest {
        format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
        subject: subject.clone(),
        segments: vec![SegmentDescriptor {
            segment_id: seg_id.clone(),
            layer: Layer::Silver,
            relation: "repo_daily".to_owned(),
            grain: vec!["day".to_owned(), "repo".to_owned()],
            fields: build_typed_fields(),
            domain,
            temporal_axis: Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            }),
            completeness_kind: CompletenessKind::CompleteRange,
            content_ref: ContentRef::Local {
                content_digest,
                byte_length,
            },
        }],
        coverage_claims: vec![CoverageClaim {
            claim_id: claim_id.clone(),
            segment_id: seg_id,
            witness_digest: Some(wit_digest),
            establishment_kind: EstablishmentKind::Attested,
        }],
        issuer_id: ISSUER_ID.to_owned(),
        verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
        manifest_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    manifest.manifest_digest = Some(manifest_digest_hex(&manifest).unwrap());
    let inputs = BTreeMap::from([(
        claim_id,
        ClaimVerificationInput {
            witness,
            proof: WitnessProof::Attestation(att),
        },
    )]);
    (manifest, inputs, store)
}

#[allow(
    clippy::too_many_arguments,
    reason = "test helper assembling checked execution inputs"
)]
fn execute_checked_side(
    ir: &QueryIr,
    subject: &EvidenceSubject,
    catalog: &BTreeMap<String, RelationMeta>,
    catalog_pair: &PinnedCatalogPair,
    manifest: &CoverageManifest,
    claim_inputs: &BTreeMap<String, ClaimVerificationInput>,
    store: &CutBoundSegmentStore,
    snap: &TrustSnapshot,
    trust_digest: &str,
    auth: &CheckedAuthorization,
    config: &CoverageSolverConfig,
    verifier: &OfflineTrustVerifier,
    rows: Vec<Row>,
    requested_observations: &[ObservationKind],
) -> (CheckedExecutionReceipt, Vec<Row>) {
    let field_types = BTreeMap::new();
    let disjoint = BTreeSet::new();
    let admitted = admit_checked_query(
        &CheckedAdmissionRequest {
            ir,
            operation: ken_compiler::evidence::OperationKind::Query,
            requested_observations,
            subject,
            catalog,
            catalog_pair,
            field_types: &field_types,
            manifest,
            claim_inputs,
            trust_snapshot: snap,
            authorization: auth,
            evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: config,
        },
        verifier,
        store,
    );
    let checked_ctx = admitted.as_admitted().expect("checked query admitted");
    let mut mem = InMemoryCutProvider::new();
    mem.insert(&subject.native_cut_digest, "repo_daily", rows);
    let exec_ctx = ExecContext::with_scopes(["repo_daily"]);
    let contracts = CheckedDispatchContracts {
        provider_kind: PROVIDER_KIND,
        namespace: NAMESPACE,
        active_cut_digest: &subject.native_cut_digest,
        resolver_version: RESOLVER_VERSION,
        catalog_pair,
        trust_snapshot_digest: trust_digest,
        admission_policy_digest: ADMISSION_POLICY_DIGEST,
        authorization: auth,
        dispatch_time: UtcTimestamp::parse(DISPATCH_TIME).unwrap(),
    };
    let result = execute_checked(
        &CheckedDispatchRequest::with_default_budget(
            checked_ctx,
            ir,
            &contracts,
            &exec_ctx,
            ExecutionMetadata {
                invocation_id: "inv-delta-f8".to_owned(),
                physical_plan_id: "plan-delta-f8".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        ),
        &mem,
    )
    .expect("checked side execution succeeds");
    (result.receipt, result.rows)
}

fn build_trust_snapshot() -> (TrustSnapshot, String, OfflineTrustVerifier) {
    let mut verifier = OfflineTrustVerifier::new();
    let key_digest = verifier
        .register_key(ACTIVE_KEY_ID, KEN_HMAC_SHA256_ALG, ACTIVE_SECRET_HEX)
        .unwrap();
    let mut snap = TrustSnapshot {
        format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
        snapshot_id: "trust-delta-f8".to_owned(),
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
                allowed_relations: vec!["repo_daily".to_owned()],
                allowed_claim_kinds: vec![CompletenessKind::CompleteRange],
                allowed_scope_digests: Vec::new(),
            },
            pinned_keys: vec![TrustedKey {
                key_id: ACTIVE_KEY_ID.to_owned(),
                algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                key_digest,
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
    let trust_digest = trust_snapshot_digest_hex(&snap).unwrap();
    snap.snapshot_digest = Some(trust_digest.clone());
    (snap, trust_digest, verifier)
}

fn build_fixture() -> DeltaFixture {
    let env = DeltaTestEnv::new();
    let auth = full_auth();
    let before_subject = build_subject(CUT1_DIGEST);
    let after_subject = build_subject(CUT2_DIGEST);
    let before_ev = env.side_evidence(
        &before_subject,
        vec![make_seg_row("2026-01-01", "ken", 100)],
    );
    let after_ev = env.side_evidence(&after_subject, vec![make_seg_row("2026-01-01", "ken", 120)]);
    let token = env.admit_delta(
        &before_subject,
        &after_subject,
        &before_ev,
        &after_ev,
        None,
        &auth,
    );
    let per_side_obs = [
        ObservationKind::Values,
        ObservationKind::RowMultiplicity,
        ObservationKind::Lineage,
    ];
    let (from_receipt, from_rows) = env.execute_side(
        &before_subject,
        &before_ev,
        &auth,
        vec![make_exec_row("2026-01-01", "ken", 100, &["ev-1"])],
        &per_side_obs,
    );
    let (to_receipt, to_rows) = env.execute_side(
        &after_subject,
        &after_ev,
        &auth,
        vec![make_exec_row("2026-01-01", "ken", 120, &["ev-2"])],
        &per_side_obs,
    );
    DeltaFixture {
        env,
        auth,
        before_subject,
        token,
        from_receipt,
        from_rows,
        to_receipt,
        to_rows,
    }
}

/// Oracle: CR-18 — genuine coverage-bound checked execution receipts succeed and produce
/// the expected `ChangedValue` transition.
#[test]
fn genuine_checked_execution_receipts_succeed_in_explain_checked_silver_delta() {
    let fx = build_fixture();
    let checked = explain_checked_silver_delta(
        &fx.token,
        &fx.from_receipt,
        &fx.from_rows,
        &fx.to_receipt,
        &fx.to_rows,
        &["day", "repo"],
    )
    .expect("matched checked receipts succeed");
    assert_eq!(checked.decision_digests.len(), 2);
    assert_eq!(checked.report.transitions.len(), 1);
    assert_eq!(
        checked.report.transitions[0].kind,
        TransitionKind::ChangedValue
    );
}

/// Oracle: F-8 — tampered `from_rows` must be rejected by `explain_checked_silver_delta`.
#[test]
fn tampered_from_rows_rejected_by_explain_checked_silver_delta() {
    let fx = build_fixture();
    let tampered_from_rows = vec![make_exec_row("2026-01-01", "ken", 999, &["ev-1"])];
    let res = explain_checked_silver_delta(
        &fx.token,
        &fx.from_receipt,
        &tampered_from_rows,
        &fx.to_receipt,
        &fx.to_rows,
        &["day", "repo"],
    );
    assert!(matches!(
        res,
        Err(CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::Before,
            ..
        })
    ));
}

/// Oracle: F-8 — tampered `to_rows` must be rejected by `explain_checked_silver_delta`.
#[test]
fn tampered_to_rows_rejected_by_explain_checked_silver_delta() {
    let fx = build_fixture();
    let tampered_to_rows = vec![make_exec_row("2026-01-01", "ken", 999, &["ev-2"])];
    let res = explain_checked_silver_delta(
        &fx.token,
        &fx.from_receipt,
        &fx.from_rows,
        &fx.to_receipt,
        &tampered_to_rows,
        &["day", "repo"],
    );
    assert!(matches!(
        res,
        Err(CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::After,
            ..
        })
    ));
}

/// Oracle: F-8 — forged `result_digest` on `from` receipt must be rejected.
#[test]
fn forged_from_result_digest_rejected_by_explain_checked_silver_delta() {
    let fx = build_fixture();
    let mut forged_from = fx.from_receipt.clone();
    forged_from.derivation_receipt.result_digest = "f".repeat(64);
    let res = explain_checked_silver_delta(
        &fx.token,
        &forged_from,
        &fx.from_rows,
        &fx.to_receipt,
        &fx.to_rows,
        &["day", "repo"],
    );
    assert!(matches!(
        res,
        Err(CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::Before,
            ..
        })
    ));
}

/// Oracle: F-8 — forged `derivation_digest` on `to` receipt must be rejected.
#[test]
fn forged_to_derivation_digest_rejected_by_explain_checked_silver_delta() {
    let fx = build_fixture();
    let mut forged_to = fx.to_receipt.clone();
    forged_to.derivation_receipt.derivation_digest = "e".repeat(64);
    let res = explain_checked_silver_delta(
        &fx.token,
        &fx.from_receipt,
        &fx.from_rows,
        &forged_to,
        &fx.to_rows,
        &["day", "repo"],
    );
    assert!(matches!(
        res,
        Err(CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::After,
            ..
        })
    ));
}

/// Oracle: F-8 — tampered row `evidence_refs` must be rejected.
#[test]
fn tampered_row_evidence_refs_rejected_by_explain_checked_silver_delta() {
    let fx = build_fixture();
    let tampered_to_rows = vec![make_exec_row("2026-01-01", "ken", 120, &["ev-forged"])];
    let res = explain_checked_silver_delta(
        &fx.token,
        &fx.from_receipt,
        &fx.from_rows,
        &fx.to_receipt,
        &tampered_to_rows,
        &["day", "repo"],
    );
    assert!(matches!(
        res,
        Err(CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::After,
            ..
        })
    ));
}

/// Oracle: CR-17 — `ExplainDelta` token admitted with `require_lineage = false` and an
/// authorization excluding `ObservationKind::Lineage` must be rejected by
/// `explain_checked_silver_delta` with `LineageObservationNotAdmitted` before running the diff.
#[test]
fn cr17_delta_token_without_lineage_observation_rejected_by_explain_checked_silver_delta() {
    let env = DeltaTestEnv::new();
    let no_lineage_auth = CheckedAuthorization {
        permitted_observations: BTreeSet::from([
            ObservationKind::Values,
            ObservationKind::RowMultiplicity,
            ObservationKind::PerGrainExplanation,
        ]),
        ..full_auth()
    };
    let before_subject = build_subject(CUT1_DIGEST);
    let after_subject = build_subject(CUT2_DIGEST);
    let before_ev = env.side_evidence(
        &before_subject,
        vec![make_seg_row("2026-01-01", "ken", 100)],
    );
    let after_ev = env.side_evidence(&after_subject, vec![make_seg_row("2026-01-01", "ken", 100)]);
    let variant = OperationFootprintVariant::ExplainDelta {
        spec: Box::new(DeltaComparisonSpec {
            before_subject: before_subject.clone(),
            after_subject: after_subject.clone(),
            explanation_version: EXPLAIN_DELTA_VERSION.to_owned(),
            grain_fields: env.grain.clone(),
            selector: None,
            require_lineage: false,
        }),
    };
    let outcome = admit_operation(
        &OperationAdmissionRequest {
            ir: &env.ir,
            variant: &variant,
            catalog: &env.catalog,
            catalog_pair: &env.catalog_pair,
            field_types: &env.field_types,
            evidence: OperationEvidenceBundle::OrderedPair {
                before: Some(before_ev.as_input()),
                after: Some(after_ev.as_input()),
                observed_values_equal: Some(true),
            },
            trust_snapshot: &env.snap,
            authorization: &no_lineage_auth,
            evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &env.disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &env.config,
        },
        &env.verifier,
    );
    let token = outcome
        .as_admitted()
        .expect("require_lineage=false delta admitted");
    assert!(
        !token
            .requested_observations()
            .contains(&ObservationKind::Lineage)
    );

    let no_lineage_side_obs = [ObservationKind::Values, ObservationKind::RowMultiplicity];
    let (from_receipt, from_rows) = env.execute_side(
        &before_subject,
        &before_ev,
        &no_lineage_auth,
        vec![make_exec_row("2026-01-01", "ken", 100, &["ev-1"])],
        &no_lineage_side_obs,
    );
    let (to_receipt, to_rows) = env.execute_side(
        &after_subject,
        &after_ev,
        &no_lineage_auth,
        vec![make_exec_row("2026-01-01", "ken", 100, &["ev-2"])],
        &no_lineage_side_obs,
    );

    let res = explain_checked_silver_delta(
        token,
        &from_receipt,
        &from_rows,
        &to_receipt,
        &to_rows,
        &["day", "repo"],
    );
    assert!(matches!(
        res,
        Err(CheckedDeltaError::LineageObservationNotAdmitted { .. })
    ));
}

/// Oracle: CR-18 — a `CheckedExecutionReceipt` produced under an alternate coverage
/// manifest/decision (e.g. empty segment rows on the same query and cut) or with mismatched
/// coverage bindings cannot substitute for the token's admitted side coverage.
#[test]
fn cr18_mismatched_coverage_checked_receipt_rejected_by_explain_checked_silver_delta() {
    let fx = build_fixture();
    let alt_before_ev = fx.env.side_evidence(&fx.before_subject, Vec::new());
    let per_side_obs = [
        ObservationKind::Values,
        ObservationKind::RowMultiplicity,
        ObservationKind::Lineage,
    ];
    let (alt_empty_from_receipt, alt_empty_from_rows) = fx.env.execute_side(
        &fx.before_subject,
        &alt_before_ev,
        &fx.auth,
        Vec::new(),
        &per_side_obs,
    );

    let res = explain_checked_silver_delta(
        &fx.token,
        &alt_empty_from_receipt,
        &alt_empty_from_rows,
        &fx.to_receipt,
        &fx.to_rows,
        &["day", "repo"],
    );
    assert!(matches!(
        res,
        Err(CheckedDeltaError::SubjectBindingMismatch {
            field: "before.manifestDigest"
                | "before.decisionDigest"
                | "before.acceptedWitnessDigests",
            ..
        })
    ));

    let mut bad_segments = fx.from_receipt.clone();
    bad_segments.selected_segment_ids = vec!["seg-other".to_owned()];
    assert!(matches!(
        explain_checked_silver_delta(
            &fx.token,
            &bad_segments,
            &fx.from_rows,
            &fx.to_receipt,
            &fx.to_rows,
            &["day", "repo"],
        ),
        Err(CheckedDeltaError::SubjectBindingMismatch {
            field: "before.selectedSegmentIds",
            ..
        })
    ));

    let mut bad_policy = fx.to_receipt.clone();
    bad_policy.admission_policy_digest = "a".repeat(64);
    assert!(matches!(
        explain_checked_silver_delta(
            &fx.token,
            &fx.from_receipt,
            &fx.from_rows,
            &bad_policy,
            &fx.to_rows,
            &["day", "repo"],
        ),
        Err(CheckedDeltaError::SubjectBindingMismatch {
            field: "after.admissionPolicyDigest",
            ..
        })
    ));

    let mut bad_checked_digest = fx.from_receipt.clone();
    bad_checked_digest.checked_receipt_digest = "b".repeat(64);
    assert!(matches!(
        explain_checked_silver_delta(
            &fx.token,
            &bad_checked_digest,
            &fx.from_rows,
            &fx.to_receipt,
            &fx.to_rows,
            &["day", "repo"],
        ),
        Err(CheckedDeltaError::ReceiptIntegrityMismatch {
            slot: DeltaSubjectSlot::Before,
            ..
        })
    ));
}

/// Oracle: CR-19 — a selector-bearing `ExplainDelta` token must fail closed with
/// `UnsupportedSelectorScope` instead of silently ignoring the admitted selector.
#[test]
fn cr19_selector_bearing_delta_token_rejected_instead_of_ignored() {
    let env = DeltaTestEnv::new();
    let auth = full_auth();
    let before_subject = build_subject(CUT1_DIGEST);
    let after_subject = build_subject(CUT2_DIGEST);
    let before_ev = env.side_evidence(
        &before_subject,
        vec![
            make_seg_row("2026-01-01", "ken", 100),
            make_seg_row("2026-01-02", "ken", 50),
        ],
    );
    let after_ev = env.side_evidence(
        &after_subject,
        vec![
            make_seg_row("2026-01-01", "ken", 100),
            make_seg_row("2026-01-02", "ken", 75),
        ],
    );
    let selector = WhySelector {
        relation: "repo_daily".to_owned(),
        fact_ids: Vec::new(),
        grain_keys: BTreeMap::from([(
            "day".to_owned(),
            CanonicalValue::String("2026-01-01".to_owned()),
        )]),
        explanation_version: EXPLAIN_DELTA_VERSION.to_owned(),
    };
    let token = env.admit_delta(
        &before_subject,
        &after_subject,
        &before_ev,
        &after_ev,
        Some(&selector),
        &auth,
    );
    let expected_selector_digest = token
        .selector_digest()
        .expect("selector digest present")
        .to_owned();

    let per_side_obs = [
        ObservationKind::Values,
        ObservationKind::RowMultiplicity,
        ObservationKind::Lineage,
    ];
    let (from_receipt, from_rows) = env.execute_side(
        &before_subject,
        &before_ev,
        &auth,
        vec![
            make_exec_row("2026-01-01", "ken", 100, &["ev-1"]),
            make_exec_row("2026-01-02", "ken", 50, &["ev-2"]),
        ],
        &per_side_obs,
    );
    let (to_receipt, to_rows) = env.execute_side(
        &after_subject,
        &after_ev,
        &auth,
        vec![
            make_exec_row("2026-01-01", "ken", 100, &["ev-1"]),
            make_exec_row("2026-01-02", "ken", 75, &["ev-3"]),
        ],
        &per_side_obs,
    );

    let res = explain_checked_silver_delta(
        &token,
        &from_receipt,
        &from_rows,
        &to_receipt,
        &to_rows,
        &["day", "repo"],
    );
    assert_eq!(
        res,
        Err(CheckedDeltaError::UnsupportedSelectorScope {
            selector_digest: expected_selector_digest,
        })
    );
}
