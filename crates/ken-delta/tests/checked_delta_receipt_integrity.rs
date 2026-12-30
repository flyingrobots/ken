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
use ken_compiler::operations::{DeltaSubjectSlot, OperationAdmissionToken, SubjectEvidenceInput};
use ken_compiler::trust::{
    AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
    PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
    TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
};
use ken_compiler::{
    AdmittedPlan, AudienceGrant, CheckedAuthorization, DEFAULT_EXECUTION_PROFILE,
    DiagnosticDisclosurePolicy, FieldMeta, Layer, MeasureLaw, QueryIr, RelationMeta, SemanticType,
    TemporalRole, parse_sql_to_ir, query_ir_digest_hex,
};
use ken_delta::{
    CheckedDeltaError, DeltaCoverageRequest, admit_explain_delta, explain_checked_silver_delta,
};
use ken_exec::{
    DerivationReceipt, ExecContext, ExecutionMetadata, Row, Value, emit_derivation_receipt,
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
const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

struct DeltaFixture {
    token: OperationAdmissionToken,
    from_receipt: DerivationReceipt,
    from_rows: Vec<Row>,
    to_receipt: DerivationReceipt,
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

fn emit_receipt(ir: &QueryIr, cut_digest: &str, rows: &[Row]) -> DerivationReceipt {
    let ctx = ExecContext::with_scopes(["repo_daily"]);
    let plan = AdmittedPlan {
        query_ir_digest: query_ir_digest_hex(ir).unwrap(),
        cut_digest: cut_digest.to_owned(),
        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
        obligations: Vec::new(),
    };
    emit_derivation_receipt(
        &plan,
        ir,
        &ctx,
        rows,
        ExecutionMetadata {
            invocation_id: "inv-delta-f8".to_owned(),
            physical_plan_id: "plan-delta-f8".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        },
    )
    .unwrap()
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
    let ir = parse_sql_to_ir(
        "SELECT SUM(views) AS views FROM repo_daily WHERE day >= '2026-01-01' AND day < '2026-01-03'",
    )
    .unwrap();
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
    let auth = CheckedAuthorization {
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
    };
    let s1 = build_subject(CUT1_DIGEST);
    let s2 = build_subject(CUT2_DIGEST);
    let (m1, i1, st1) = build_side_evidence(
        &s1,
        &trust_digest,
        vec![make_seg_row("2026-01-01", "ken", 100)],
    );
    let (m2, i2, st2) = build_side_evidence(
        &s2,
        &trust_digest,
        vec![make_seg_row("2026-01-01", "ken", 120)],
    );
    let grain = vec!["day".to_owned(), "repo".to_owned()];
    let field_types = BTreeMap::new();
    let disjoint = BTreeSet::new();
    let outcome = admit_explain_delta(
        &DeltaCoverageRequest {
            ir: &ir,
            before_subject: &s1,
            after_subject: &s2,
            grain_fields: &grain,
            selector: None,
            catalog: &catalog,
            catalog_pair: &catalog_pair,
            field_types: &field_types,
            before_evidence: Some(SubjectEvidenceInput {
                manifest: &m1,
                claim_inputs: &i1,
                content_adapter: &st1,
            }),
            after_evidence: Some(SubjectEvidenceInput {
                manifest: &m2,
                claim_inputs: &i2,
                content_adapter: &st2,
            }),
            observed_values_equal: Some(false),
            trust_snapshot: &snap,
            authorization: &auth,
            evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &config,
        },
        &verifier,
    );
    let token = outcome.as_admitted().expect("delta admitted").clone();

    let from_rows = vec![make_exec_row("2026-01-01", "ken", 100, &["ev-1"])];
    let to_rows = vec![make_exec_row("2026-01-01", "ken", 120, &["ev-2"])];
    let from_receipt = emit_receipt(&ir, CUT1_DIGEST, &from_rows);
    let to_receipt = emit_receipt(&ir, CUT2_DIGEST, &to_rows);

    DeltaFixture {
        token,
        from_receipt,
        from_rows,
        to_receipt,
        to_rows,
    }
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
    forged_from.result_digest = "f".repeat(64);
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
    forged_to.derivation_digest = "e".repeat(64);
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
