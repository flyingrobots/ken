//! Seeded small-world generator, hand-enumerated golden histories, F08/F09 cross-checks,
//! and bounded ddmin counterexample minimizer for `F10` (`EF06`, `EF09`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::ExactInt;
use ken_compiler::containment::{
    ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
};
use ken_compiler::domain::{DomainBudget, solve_query_demand};
use ken_compiler::evidence::{
    AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN, CanonicalValue,
    CompletenessKind, ContentRef, CoverageClaim, CoverageManifest, CoverageWitness,
    DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceFootprint, EvidenceLimits,
    EvidenceSubject, FieldEquality, FieldInterval, FieldKeySet, ObservationKind, OperationKind,
    PlanStrategy, PopulationDomain, SegmentDescriptor, TemporalAxis, TypedFieldRef,
    WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
};
use ken_compiler::footprint::{FootprintLimits, FootprintRequest};
use ken_compiler::operations::{
    DEFAULT_DELTA_EXPLANATION_VERSION, DEFAULT_SOURCE_REHEARSAL_VERSION,
    DEFAULT_WHY_EXPLANATION_VERSION, DeltaComparisonSpec, NativeAssertionRef,
    OperationAdmissionOutcome, OperationAdmissionRequest, OperationEvidenceBundle,
    OperationFootprintVariant, SourceHistoryInventory, SourceHistoryRole, SourceRehearsalSpec,
    SourceRetractionTarget, SourceRoleCoverageState, SourceRoleEntry, SubjectEvidenceInput,
    WhySelector, admit_operation, evaluate_operation_matrix,
};
use ken_compiler::sufficient_stats::{
    CohortDisjointness, CohortGroupStats, CohortMeasureStat, ExactPartialSum,
    SUFFICIENT_STATS_COHORT_DOMAIN, SufficientStatsCohort, SufficientStatsRewritePolicy,
    analyze_sufficient_stats_rewrite,
};
use ken_compiler::trust::{
    AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
    PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
    TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
};
use ken_compiler::{
    AggregateOp, AudienceGrant, BooleanOp, CheckedAdmissionOutcome, CheckedAdmissionRequest,
    CheckedAuthorization, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
    DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer, LiteralValue, Measure,
    MeasureLaw, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationMeta, RelationRef,
    SemanticType, SortDirection, SortKey, TemporalRole, admit_checked_query_with_rewrite,
    parse_sql_to_ir,
};
use ken_exec::{
    CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecError,
    CheckedSufficientStatsDispatchRequest, CutBoundSufficientStatsStore, ExecContext,
    ExecutionMetadata, InMemoryCutProvider, Row, SufficientStatsExecBudget, execute_checked,
    execute_checked_sufficient_stats, verify_checked_execution_receipt,
    verify_checked_sufficient_stats_receipt,
};
use ken_history::{
    Assertion, AssertionId, AssertionKind, ResolutionDisposition, ResolvedCut, SilverRow,
    resolve_assertions,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactBudget, NumericProfile, profile_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::footprint_conformance::oracle::{
    CompletionDeterminacyVerdict, OracleAssertion, OracleAssertionKind, OracleEvalOutcome,
    OracleResolvedHistory, OracleRow, OracleValue, check_completion_determinacy,
    collect_oracle_relevant_base_rows, compare_exec_rows_with_oracle, evaluate_oracle_query,
    independent_oracle_row_matches_domain, resolve_oracle_history,
};
use crate::footprint_conformance::trace::{
    FieldRestrictedCutProvider, TracingCutProvider, TracingSufficientStatsProvider,
    check_cohort_trace_contained_in_footprint, check_row_trace_contained_in_footprint,
    independent_exec_row_matches_domain,
};
use crate::r#gen::SplitMix64;

pub(crate) const CUT_BASE: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
pub(crate) const CUT_AFTER: &str =
    "2222222222222222222222222222222222222222222222222222222222222222";
pub(crate) const BASE_CATALOG_DIGEST: &str =
    "3333333333333333333333333333333333333333333333333333333333333333";
pub(crate) const COMPANION_CATALOG_DIGEST: &str =
    "4444444444444444444444444444444444444444444444444444444444444444";
pub(crate) const ADMISSION_POLICY_DIGEST: &str =
    "6666666666666666666666666666666666666666666666666666666666666666";
const SCENARIO_DIGEST: &str = "9191919191919191919191919191919191919191919191919191919191919191";

pub(crate) const PROVIDER_KIND: &str = "parley-vous";
pub(crate) const NAMESPACE: &str = "flyingrobots/ken";
pub(crate) const RESOLVER_VERSION: &str = "ken.resolver/v1";
pub(crate) const ISSUER_ID: &str = "ken.trusted-attester/v1";
pub(crate) const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
pub(crate) const AUDIENCE_INTERNAL: &str = "audience:internal-analytics";
pub(crate) const POPULATION_SCOPE: &str = "scope=f10-conformance;layer=silver";
const ACTIVE_KEY_ID: &str = "key-f10-active-2026";
const ACTIVE_SECRET_HEX: &str = "1a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233343536373839";

const VALID_FROM: &str = "2026-01-01T00:00:00Z";
const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

/// Expected admission verdict for hand-enumerated golden/boundary cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExpectedAdmission {
    /// Case must be admitted and match the independent reference oracle.
    MustAdmit,
    /// Case must be refused at admission (zero scans) or refused at runtime checked dispatch.
    MustRefuse,
    /// Seeded case: whatever the compiler decides must be sound (zero false admissions).
    SoundnessOnly,
}

/// Classification of one failure retained by the F10 conformance suite (`EF09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct F10FailureRecord {
    /// Seed that generated this case (`0` for hand-enumerated cases).
    pub seed: u64,
    /// Stable case identifier.
    pub case_id: String,
    /// Original history row count prior to shrinking.
    pub original_history_len: usize,
    /// Minimized history row count after bounded ddmin shrinking.
    pub minimized_history_len: usize,
    /// Minimized failing history rows.
    pub minimized_history: Vec<OracleRow>,
    /// Requested observations bound to this case.
    pub requested_observations: Vec<ObservationKind>,
    /// Exact first differing dependency or observation divergence.
    pub first_differing_dependency: String,
    /// Number of ddmin shrinking iterations consumed.
    pub shrink_iterations: usize,
    /// Confirmed `true` by re-evaluating the failure predicate on `minimized_history`.
    pub reproduced: bool,
}

/// Coverage specification for one segment in a small-world test case.
#[derive(Debug, Clone)]
pub struct SmallWorldSegment {
    /// Unique segment identifier.
    pub segment_id: String,
    /// Catalog relation name.
    pub relation: String,
    /// Analytical layer.
    pub layer: Layer,
    /// Completeness claim kind.
    pub kind: CompletenessKind,
    /// Population domain claimed complete by this segment.
    pub domain: PopulationDomain,
    /// Optional temporal axis metadata.
    pub temporal_axis: Option<TemporalAxis>,
    /// Optional sufficient-statistics cohort payload (when `kind == SufficientStatistics`).
    pub cohort: Option<SufficientStatsCohort>,
}

/// One complete small-world conformance case evaluated by `F10`.
#[derive(Debug, Clone)]
pub struct SmallWorldCase {
    /// Deterministic case identifier.
    pub case_id: String,
    /// Seed that produced this case (`0` for hand-enumerated golden/boundary cases).
    pub seed: u64,
    /// Target relation name (`daily_metrics`, `repo_rank`, or `ab_trials`).
    pub relation: String,
    /// Query IR under test.
    pub ir: QueryIr,
    /// Requested observations.
    pub requested_observations: Vec<ObservationKind>,
    /// Sufficient-statistics rewrite policy.
    pub rewrite_policy: SufficientStatsRewritePolicy,
    /// Complete underlying Silver history `H`.
    pub complete_history: Vec<OracleRow>,
    /// Verified segments exposed in the artifact manifest `v`.
    pub segments: Vec<SmallWorldSegment>,
    /// Additional admissible completions `H'` agreeing with `v` on all covered segments.
    pub completions: Vec<(String, Vec<OracleRow>)>,
    /// Expected admission classification.
    pub expected: ExpectedAdmission,
}

/// Outcome of executing one [`SmallWorldCase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseRunOutcome {
    /// Case identifier.
    pub case_id: String,
    /// Whether admission succeeded.
    pub admitted: bool,
    /// Strategy selected if admitted.
    pub selected_strategy: Option<PlanStrategy>,
    /// Runtime dependencies checked if admitted.
    pub dependencies_checked: usize,
    /// Any failure recorded (None means the case passed all checks).
    pub failure: Option<F10FailureRecord>,
}

/// Shared small-world trust, catalog, and signing environment for `F10` cases.
pub(crate) struct F10WorldEnv {
    pub catalog: BTreeMap<String, RelationMeta>,
    pub field_types: BTreeMap<(String, String), SemanticType>,
    pub pair: PinnedCatalogPair,
    pub trust_snapshot: TrustSnapshot,
    pub trust_digest: String,
    pub verifier: OfflineTrustVerifier,
    pub solver_config: CoverageSolverConfig,
}

impl F10WorldEnv {
    pub(crate) fn new() -> Result<Self, String> {
        let pair = PinnedCatalogPair::new(BASE_CATALOG_DIGEST, COMPANION_CATALOG_DIGEST)
            .map_err(|e| e.to_string())?;
        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(ACTIVE_KEY_ID, KEN_HMAC_SHA256_ALG, ACTIVE_SECRET_HEX)
            .map_err(|e| e.to_string())?;

        let scope = AuthorityScope {
            allowed_authority_kinds: vec![AuthorityKind::Attested, AuthorityKind::Reconstructed],
            allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
            allowed_providers: vec![PROVIDER_KIND.to_owned()],
            allowed_namespaces: vec![NAMESPACE.to_owned()],
            allowed_audiences: vec![AUDIENCE_INTERNAL.to_owned()],
            allowed_layers: vec![Layer::Bronze, Layer::Silver, Layer::Gold],
            allowed_relations: vec![
                "daily_metrics".to_owned(),
                "repo_rank".to_owned(),
                "ab_trials".to_owned(),
            ],
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRange,
                CompletenessKind::CompleteRelation,
                CompletenessKind::CompleteKeySet,
                CompletenessKind::EmptyCompleteRange,
                CompletenessKind::SufficientStatistics,
                CompletenessKind::ResolutionHistory,
            ],
            allowed_scope_digests: Vec::new(),
        };

        let mut trust_snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-f10-2026".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: ISSUER_ID.to_owned(),
                scope,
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
        let trust_digest = trust_snapshot_digest_hex(&trust_snapshot).map_err(|e| e.to_string())?;
        trust_snapshot.snapshot_digest = Some(trust_digest.clone());

        let solver_config = CoverageSolverConfig {
            admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };

        Ok(Self {
            catalog: small_world_catalog(),
            field_types: small_world_field_types(),
            pair,
            trust_snapshot,
            trust_digest,
            verifier,
            solver_config,
        })
    }

    pub(crate) fn subject(
        &self,
        cut_digest: &str,
        profile: NumericProfile,
    ) -> Result<EvidenceSubject, String> {
        let scope =
            ScopeBinding::new(AUDIENCE_INTERNAL, POPULATION_SCOPE).map_err(|e| e.to_string())?;
        Ok(EvidenceSubject {
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: cut_digest.to_owned(),
            resolver_version: RESOLVER_VERSION.to_owned(),
            catalog_digest: self.pair.base_catalog_digest().to_owned(),
            evidence_catalog_digest: Some(self.pair.evidence_catalog_digest().to_owned()),
            numeric_profile_id: profile.id().to_owned(),
            numeric_profile_digest: profile_digest_hex(profile).map_err(|e| e.to_string())?,
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        })
    }

    pub(crate) fn authorization(relation: &str) -> CheckedAuthorization {
        CheckedAuthorization {
            audience: AUDIENCE_INTERNAL.to_owned(),
            population_scope: POPULATION_SCOPE.to_owned(),
            grant: AudienceGrant::Entitled,
            authorized_relations: BTreeSet::from([relation.to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::PerGrainExplanation,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        }
    }

    fn build_bronze_manifest_for_inventory(
        &self,
        subject: &EvidenceSubject,
        rows: &[OracleRow],
        silver_seg: SmallWorldSegment,
        relation: &str,
        inventory: &SourceHistoryInventory,
    ) -> Result<
        (
            CoverageManifest,
            BTreeMap<String, ClaimVerificationInput>,
            CutBoundSegmentStore,
        ),
        String,
    > {
        let bronze_segs = vec![
            silver_seg,
            SmallWorldSegment {
                segment_id: "seg-bronze-res".to_owned(),
                relation: relation.to_owned(),
                layer: Layer::Bronze,
                kind: CompletenessKind::ResolutionHistory,
                domain: unrestricted_domain(),
                temporal_axis: None,
                cohort: None,
            },
        ];
        let digest = inventory
            .canonical_digest_hex()
            .map_err(|e| e.to_string())?;
        let (m, i, s, _) = self.build_manifest_and_stores_with_history_digest(
            subject,
            rows,
            &bronze_segs,
            Some(&digest),
        )?;
        Ok((m, i, s))
    }

    pub(crate) fn build_manifest_and_stores(
        &self,
        subject: &EvidenceSubject,
        complete_history: &[OracleRow],
        segments: &[SmallWorldSegment],
    ) -> Result<
        (
            CoverageManifest,
            BTreeMap<String, ClaimVerificationInput>,
            CutBoundSegmentStore,
            CutBoundSufficientStatsStore,
        ),
        String,
    > {
        self.build_manifest_and_stores_with_history_digest(
            subject,
            complete_history,
            segments,
            None,
        )
    }

    fn build_manifest_and_stores_with_history_digest(
        &self,
        subject: &EvidenceSubject,
        complete_history: &[OracleRow],
        segments: &[SmallWorldSegment],
        resolution_history_digest: Option<&str>,
    ) -> Result<
        (
            CoverageManifest,
            BTreeMap<String, ClaimVerificationInput>,
            CutBoundSegmentStore,
            CutBoundSufficientStatsStore,
        ),
        String,
    > {
        let mut row_store =
            CutBoundSegmentStore::new(PROVIDER_KIND, NAMESPACE, &subject.native_cut_digest)
                .map_err(|e| e.to_string())?;
        let mut cohort_store =
            CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, &subject.native_cut_digest)
                .map_err(|e| e.to_string())?;

        let mut seg_descriptors = Vec::with_capacity(segments.len());
        let mut claims = Vec::with_capacity(segments.len());
        let mut inputs = BTreeMap::new();

        for (idx, seg) in segments.iter().enumerate() {
            let (content_digest, byte_length) = if let Some(cohort) = &seg.cohort {
                cohort_store
                    .register_cohort(cohort.clone())
                    .map_err(|e| e.to_string())?
            } else {
                let seg_rows: Vec<SegmentRow> = complete_history
                    .iter()
                    .filter(|r| independent_oracle_row_matches_domain(r, &seg.domain))
                    .map(oracle_row_to_segment_row)
                    .collect::<Result<Vec<_>, _>>()?;
                if seg.kind == CompletenessKind::ResolutionHistory
                    && let Some(hist_digest) = resolution_history_digest
                {
                    let (_, byte_len) =
                        ken_compiler::containment::canonical_segment_rows_digest_hex(&seg_rows)
                            .map_err(|e| e.to_string())?;
                    row_store
                        .register_verified_segment(&seg.segment_id, hist_digest, seg_rows)
                        .map_err(|e| e.to_string())?;
                    (hist_digest.to_owned(), byte_len)
                } else {
                    let (digest, byte_len) = row_store
                        .register_segment_rows(&seg.segment_id, seg_rows)
                        .map_err(|e| e.to_string())?;
                    (digest, byte_len)
                }
            };

            let grain = self
                .catalog
                .get(&seg.relation)
                .map(|m| m.grain.clone())
                .ok_or_else(|| format!("unknown relation {:?}", seg.relation))?;
            let fields = typed_fields_for_relation(&seg.relation)?;

            let desc = SegmentDescriptor {
                segment_id: seg.segment_id.clone(),
                layer: seg.layer,
                relation: seg.relation.clone(),
                grain,
                fields,
                domain: seg.domain.clone(),
                temporal_axis: seg.temporal_axis.clone(),
                completeness_kind: seg.kind,
                content_ref: ContentRef::Local {
                    content_digest: content_digest.clone(),
                    byte_length,
                },
            };

            let claim_id = format!("claim-f10-{idx:03}");
            let (w_digest, input) = self.sign_witness(subject, &desc, &content_digest, idx)?;
            claims.push(CoverageClaim {
                claim_id: claim_id.clone(),
                segment_id: desc.segment_id.clone(),
                witness_digest: Some(w_digest),
                establishment_kind: EstablishmentKind::Attested,
            });
            inputs.insert(claim_id, input);
            seg_descriptors.push(desc);
        }

        let mut manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: seg_descriptors,
            coverage_claims: claims,
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            manifest_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        manifest.manifest_digest = Some(manifest_digest_hex(&manifest).map_err(|e| e.to_string())?);

        Ok((manifest, inputs, row_store, cohort_store))
    }

    fn sign_witness(
        &self,
        subject: &EvidenceSubject,
        seg: &SegmentDescriptor,
        content_digest: &str,
        idx: usize,
    ) -> Result<(String, ClaimVerificationInput), String> {
        let mut witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: format!("wit-f10-{idx:03}"),
            subject: subject.clone(),
            layer: seg.layer,
            relation: seg.relation.clone(),
            claim_kind: seg.completeness_kind,
            domain: seg.domain.clone(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![content_digest.to_owned()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Attested,
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: Some(self.trust_digest.clone()),
                valid_from: Some(VALID_FROM.to_owned()),
                valid_until: Some(VALID_UNTIL.to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let w_digest = witness_digest_hex(&witness).map_err(|e| e.to_string())?;
        witness.witness_digest = Some(w_digest.clone());
        let att = OfflineTrustVerifier::sign_attestation(
            &witness,
            &self.trust_digest,
            AUDIENCE_INTERNAL,
            ACTIVE_KEY_ID,
            KEN_HMAC_SHA256_ALG,
            ACTIVE_SECRET_HEX,
        )
        .map_err(|e| e.to_string())?;
        Ok((
            w_digest,
            ClaimVerificationInput {
                witness,
                proof: WitnessProof::Attestation(att),
            },
        ))
    }
}

/// Evaluates one [`SmallWorldCase`] end-to-end against real admission, checked execution,
/// test-only runtime dependency tracing, and the independent reference oracle.
///
/// # Errors
///
/// Returns an internal harness error only if fixture setup itself is invalid.
pub fn run_small_world_case(case: &SmallWorldCase) -> Result<CaseRunOutcome, String> {
    let env = F10WorldEnv::new()?;
    run_small_world_case_with_env(&env, case)
}

const DEFAULT_CORPUS_SHRINK_ITERATIONS: usize = 32;

pub(crate) fn run_small_world_case_with_env(
    env: &F10WorldEnv,
    case: &SmallWorldCase,
) -> Result<CaseRunOutcome, String> {
    let mut outcome = run_small_world_case_raw(env, case)?;
    if let Some(raw_fail) = outcome.failure.take() {
        outcome.failure = Some(minimize_case_failure(env, case, raw_fail));
    }
    Ok(outcome)
}

fn run_small_world_case_raw(
    env: &F10WorldEnv,
    case: &SmallWorldCase,
) -> Result<CaseRunOutcome, String> {
    let profile = if case.ir.numeric_profile == ken_numeric::KEN_BINARY64_PROFILE_ID {
        NumericProfile::Binary64FiniteV1
    } else {
        NumericProfile::ExactV1
    };
    let subject = env.subject(CUT_BASE, profile)?;
    let auth = F10WorldEnv::authorization(&case.relation);
    let eval_time = UtcTimestamp::parse(EVAL_TIME).map_err(|e| e.to_string())?;
    let (manifest, claim_inputs, row_store, cohort_store) =
        env.build_manifest_and_stores(&subject, &case.complete_history, &case.segments)?;

    let empty_disjoint = BTreeSet::new();
    let req = CheckedAdmissionRequest {
        ir: &case.ir,
        operation: OperationKind::Query,
        requested_observations: &case.requested_observations,
        subject: &subject,
        catalog: &env.catalog,
        catalog_pair: &env.pair,
        field_types: &env.field_types,
        manifest: &manifest,
        claim_inputs: &claim_inputs,
        trust_snapshot: &env.trust_snapshot,
        authorization: &auth,
        evaluation_time: eval_time,
        live_revocation_verified: false,
        disjointness_evidence: &[],
        required_disjointness_fields: &empty_disjoint,
        footprint_limits: FootprintLimits::DEFAULT,
        domain_budget: DomainBudget::DEFAULT,
        solver_config: &env.solver_config,
    };

    let admission =
        admit_checked_query_with_rewrite(&req, case.rewrite_policy, &env.verifier, &row_store);

    let mut all_completions: Vec<(&str, Vec<OracleRow>)> =
        Vec::with_capacity(case.completions.len().saturating_add(1));
    all_completions.push(("complete_history", case.complete_history.clone()));
    for (label, rows) in &case.completions {
        all_completions.push((label.as_str(), rows.clone()));
    }
    let determinacy =
        check_completion_determinacy(&case.ir, &case.requested_observations, &all_completions)?;

    match admission {
        CheckedAdmissionOutcome::Admitted(checked) => verify_admitted_case(
            env,
            case,
            &subject,
            &auth,
            &checked,
            &cohort_store,
            &determinacy,
        ),
        CheckedAdmissionOutcome::RequiresEvidence { .. }
        | CheckedAdmissionOutcome::Rejected { .. } => {
            let failure = (case.expected == ExpectedAdmission::MustAdmit).then(|| {
                build_failure_record(
                    case,
                    format!(
                        "unexpected refusal {:?} on MustAdmit case",
                        admission.reason()
                    ),
                )
            });
            Ok(CaseRunOutcome {
                case_id: case.case_id.clone(),
                admitted: false,
                selected_strategy: None,
                dependencies_checked: 0,
                failure,
            })
        }
    }
}

fn verify_admitted_case(
    env: &F10WorldEnv,
    case: &SmallWorldCase,
    subject: &EvidenceSubject,
    auth: &CheckedAuthorization,
    checked: &ken_compiler::CheckedExecutionContext,
    cohort_store: &CutBoundSufficientStatsStore,
    determinacy: &CompletionDeterminacyVerdict,
) -> Result<CaseRunOutcome, String> {
    let mut fp_req =
        FootprintRequest::query(subject, &env.catalog, case.requested_observations.clone());
    fp_req.field_types.clone_from(&env.field_types);
    let rewrite_analysis = analyze_sufficient_stats_rewrite(
        &case.ir,
        &fp_req,
        &DomainBudget::DEFAULT,
        case.rewrite_policy,
    )
    .map_err(|e| e.to_string())?;
    let footprint = &rewrite_analysis.footprint;

    if let CompletionDeterminacyVerdict::Incomplete {
        diverging_completion,
        first_difference,
    } = determinacy
    {
        return Ok(admitted_failure_outcome(
            case,
            checked.selected_strategy(),
            0,
            format!(
                "FALSE ADMISSION: view is incomplete under completion {diverging_completion:?}: {first_difference}"
            ),
        ));
    }

    let dispatch_time = UtcTimestamp::parse(DISPATCH_TIME).map_err(|e| e.to_string())?;
    let contracts = CheckedDispatchContracts {
        provider_kind: PROVIDER_KIND,
        namespace: NAMESPACE,
        active_cut_digest: CUT_BASE,
        resolver_version: RESOLVER_VERSION,
        catalog_pair: &env.pair,
        trust_snapshot_digest: &env.trust_digest,
        admission_policy_digest: ADMISSION_POLICY_DIGEST,
        authorization: auth,
        dispatch_time,
    };
    let exec_ctx = ExecContext::with_scopes([case.relation.as_str()]);
    let meta = default_metadata(&case.case_id);

    if checked.selected_strategy() == PlanStrategy::SufficientStatistics {
        verify_admitted_sufficient_stats(
            case,
            checked,
            footprint,
            &contracts,
            &exec_ctx,
            cohort_store,
            meta,
            determinacy,
        )
    } else {
        verify_admitted_row_scan(
            case,
            checked,
            footprint,
            &contracts,
            &exec_ctx,
            meta,
            determinacy,
        )
    }
}

fn admitted_failure_outcome(
    case: &SmallWorldCase,
    strategy: PlanStrategy,
    dependencies_checked: usize,
    reason: String,
) -> CaseRunOutcome {
    CaseRunOutcome {
        case_id: case.case_id.clone(),
        admitted: true,
        selected_strategy: Some(strategy),
        dependencies_checked,
        failure: Some(build_failure_record(case, reason)),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal verifier combining admitted context, footprint, contracts, and oracle verdict"
)]
fn verify_admitted_sufficient_stats(
    case: &SmallWorldCase,
    checked: &ken_compiler::CheckedExecutionContext,
    footprint: &EvidenceFootprint,
    contracts: &CheckedDispatchContracts<'_>,
    exec_ctx: &ExecContext,
    cohort_store: &CutBoundSufficientStatsStore,
    metadata: ExecutionMetadata,
    determinacy: &CompletionDeterminacyVerdict,
) -> Result<CaseRunOutcome, String> {
    let strat = PlanStrategy::SufficientStatistics;
    if case.expected == ExpectedAdmission::MustRefuse {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            "FALSE ADMISSION: MustRefuse case was admitted under SufficientStatistics".to_owned(),
        ));
    }
    if let CompletionDeterminacyVerdict::NonDeterministic { reason } = determinacy {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            format!("FALSE ADMISSION: {reason}"),
        ));
    }

    let spy = TracingSufficientStatsProvider::new(cohort_store);
    let res = execute_checked_sufficient_stats(
        &CheckedSufficientStatsDispatchRequest {
            checked,
            ir: &case.ir,
            contracts,
            exec_ctx,
            budget: SufficientStatsExecBudget::default(),
            metadata,
        },
        &spy,
    )
    .map_err(|e| format!("checked sufficient-stats execution failed: {e}"))?;
    verify_checked_sufficient_stats_receipt(&res.receipt, &res.rows, &res.observed_values)
        .map_err(|e| format!("sufficient-stats receipt verification failed: {e}"))?;

    let OracleEvalOutcome::Deterministic(oracle_rows) = evaluate_oracle_query(
        &case.ir,
        &case.complete_history,
        &case.requested_observations,
    )?
    else {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            "oracle flagged non-deterministic sufficient-stats outcome".to_owned(),
        ));
    };
    if let Err(diff) =
        compare_exec_rows_with_oracle(&res.rows, &oracle_rows, &case.requested_observations)
    {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            format!("sufficient-stats observation mismatch vs complete reference: {diff}"),
        ));
    }

    let required_fields = collect_query_base_fields(&case.ir.root);
    let fetched = spy.fetched_cohorts();
    let trace_report = check_cohort_trace_contained_in_footprint(
        footprint,
        checked.selected_alternative_id(),
        &fetched,
        &required_fields,
    );
    if !trace_report.contained {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            trace_report.dependencies_checked,
            trace_report
                .first_differing_dependency
                .unwrap_or_else(|| "cohort trace escaped footprint".to_owned()),
        ));
    }
    Ok(CaseRunOutcome {
        case_id: case.case_id.clone(),
        admitted: true,
        selected_strategy: Some(strat),
        dependencies_checked: trace_report.dependencies_checked,
        failure: None,
    })
}

fn verify_admitted_row_scan(
    case: &SmallWorldCase,
    checked: &ken_compiler::CheckedExecutionContext,
    footprint: &EvidenceFootprint,
    contracts: &CheckedDispatchContracts<'_>,
    exec_ctx: &ExecContext,
    metadata: ExecutionMetadata,
    determinacy: &CompletionDeterminacyVerdict,
) -> Result<CaseRunOutcome, String> {
    let strat = checked.selected_strategy();
    let exec_rows: Vec<Row> = case
        .complete_history
        .iter()
        .map(OracleRow::to_exec_row)
        .collect::<Result<Vec<_>, _>>()?;
    let mut mem = InMemoryCutProvider::new();
    mem.insert(CUT_BASE, &case.relation, exec_rows.clone());
    let tracer = TracingCutProvider::new(mem);

    let dispatch_res = execute_checked(
        &CheckedDispatchRequest {
            checked,
            ir: &case.ir,
            contracts,
            exec_ctx,
            budget: ExactBudget::default(),
            metadata: metadata.clone(),
        },
        &tracer,
    );

    match dispatch_res {
        Err(CheckedExecError::RuntimeDivergence { .. })
            if case.expected == ExpectedAdmission::MustRefuse
                || (case.expected == ExpectedAdmission::SoundnessOnly
                    && matches!(
                        determinacy,
                        CompletionDeterminacyVerdict::NonDeterministic { .. }
                    )) =>
        {
            Ok(CaseRunOutcome {
                case_id: case.case_id.clone(),
                admitted: false,
                selected_strategy: Some(strat),
                dependencies_checked: tracer.trace_log().dependencies.len(),
                failure: None,
            })
        }
        Err(CheckedExecError::RuntimeDivergence { detail }) => Ok(CaseRunOutcome {
            case_id: case.case_id.clone(),
            admitted: false,
            selected_strategy: Some(strat),
            dependencies_checked: tracer.trace_log().dependencies.len(),
            failure: Some(build_failure_record(
                case,
                format!("checked dispatch failed: runtime divergence: {detail}"),
            )),
        }),
        Err(err) => Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            format!("checked dispatch failed: {err}"),
        )),
        Ok(res) => verify_admitted_row_scan_success(
            case,
            checked,
            footprint,
            contracts,
            exec_ctx,
            metadata,
            determinacy,
            &exec_rows,
            &tracer,
            &res,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal post-dispatch invariant verifier"
)]
fn verify_admitted_row_scan_success(
    case: &SmallWorldCase,
    checked: &ken_compiler::CheckedExecutionContext,
    footprint: &EvidenceFootprint,
    contracts: &CheckedDispatchContracts<'_>,
    exec_ctx: &ExecContext,
    metadata: ExecutionMetadata,
    determinacy: &CompletionDeterminacyVerdict,
    exec_rows: &[Row],
    tracer: &TracingCutProvider<InMemoryCutProvider>,
    res: &ken_exec::CheckedExecutionResult,
) -> Result<CaseRunOutcome, String> {
    let strat = checked.selected_strategy();
    if case.expected == ExpectedAdmission::MustRefuse {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            "FALSE ADMISSION: MustRefuse case succeeded through checked execution".to_owned(),
        ));
    }
    if let CompletionDeterminacyVerdict::NonDeterministic { reason } = determinacy {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            format!("FALSE ADMISSION: {reason}"),
        ));
    }

    verify_checked_execution_receipt(&res.receipt, &res.rows)
        .map_err(|e| format!("checked receipt verification failed: {e}"))?;

    let OracleEvalOutcome::Deterministic(oracle_rows) = evaluate_oracle_query(
        &case.ir,
        &case.complete_history,
        &case.requested_observations,
    )?
    else {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            "oracle flagged non-deterministic outcome".to_owned(),
        ));
    };

    if let Err(diff) =
        compare_exec_rows_with_oracle(&res.rows, &oracle_rows, &case.requested_observations)
    {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            format!("observation mismatch vs complete reference: {diff}"),
        ));
    }

    if let Some(fail_reason) = verify_permutation_and_field_containment(
        case,
        checked,
        footprint,
        contracts,
        exec_ctx,
        &metadata,
        exec_rows,
        &oracle_rows,
    )? {
        return Ok(admitted_failure_outcome(case, strat, 0, fail_reason));
    }

    verify_domain_and_trace_containment(
        case,
        checked,
        footprint,
        contracts,
        exec_ctx,
        metadata,
        exec_rows,
        &oracle_rows,
        tracer,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal permutation and field-stripping dependency verifier"
)]
fn verify_permutation_and_field_containment(
    case: &SmallWorldCase,
    checked: &ken_compiler::CheckedExecutionContext,
    footprint: &EvidenceFootprint,
    contracts: &CheckedDispatchContracts<'_>,
    exec_ctx: &ExecContext,
    metadata: &ExecutionMetadata,
    exec_rows: &[Row],
    oracle_rows: &[OracleRow],
) -> Result<Option<String>, String> {
    if case.ir.numeric_profile == EXACT_PROFILE_ID {
        let mut reversed_rows = exec_rows.to_vec();
        reversed_rows.reverse();
        let mut rev_mem = InMemoryCutProvider::new();
        rev_mem.insert(CUT_BASE, &case.relation, reversed_rows);
        let rev_res = execute_checked(
            &CheckedDispatchRequest {
                checked,
                ir: &case.ir,
                contracts,
                exec_ctx,
                budget: ExactBudget::default(),
                metadata: metadata.clone(),
            },
            &rev_mem,
        )
        .map_err(|e| format!("reversed permutation dispatch failed: {e}"))?;
        if let Err(diff) =
            compare_exec_rows_with_oracle(&rev_res.rows, oracle_rows, &case.requested_observations)
        {
            return Ok(Some(format!(
                "input-order permutation broke determinism: {diff}"
            )));
        }
    }

    let declared_fields =
        collect_declared_footprint_fields(footprint, checked.selected_alternative_id());
    let mut full_mem = InMemoryCutProvider::new();
    full_mem.insert(CUT_BASE, &case.relation, exec_rows.to_vec());
    let restricted = FieldRestrictedCutProvider::new(&full_mem, declared_fields);
    match execute_checked(
        &CheckedDispatchRequest {
            checked,
            ir: &case.ir,
            contracts,
            exec_ctx,
            budget: ExactBudget::default(),
            metadata: metadata.clone(),
        },
        &restricted,
    ) {
        Err(err) => Ok(Some(format!(
            "field dependency escaped admitted footprint: {err}"
        ))),
        Ok(r_res) => Ok(compare_exec_rows_with_oracle(
            &r_res.rows,
            oracle_rows,
            &case.requested_observations,
        )
        .err()
        .map(|diff| {
            format!("stripping undeclared fields altered output (dependency escape): {diff}")
        })),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal row-domain and trace containment verifier"
)]
fn verify_domain_and_trace_containment(
    case: &SmallWorldCase,
    checked: &ken_compiler::CheckedExecutionContext,
    footprint: &EvidenceFootprint,
    contracts: &CheckedDispatchContracts<'_>,
    exec_ctx: &ExecContext,
    metadata: ExecutionMetadata,
    exec_rows: &[Row],
    oracle_rows: &[OracleRow],
    tracer: &TracingCutProvider<InMemoryCutProvider>,
) -> Result<CaseRunOutcome, String> {
    let strat = checked.selected_strategy();
    let admitted_domains = collect_admitted_domains(footprint, checked.selected_alternative_id());
    let domain_filtered_rows: Vec<Row> = exec_rows
        .iter()
        .filter(|r| {
            admitted_domains
                .iter()
                .any(|d| independent_exec_row_matches_domain(r, d))
        })
        .cloned()
        .collect();
    let mut dom_mem = InMemoryCutProvider::new();
    dom_mem.insert(CUT_BASE, &case.relation, domain_filtered_rows.clone());
    let dom_res = execute_checked(
        &CheckedDispatchRequest {
            checked,
            ir: &case.ir,
            contracts,
            exec_ctx,
            budget: ExactBudget::default(),
            metadata,
        },
        &dom_mem,
    )
    .map_err(|e| format!("domain-filtered dispatch failed: {e}"))?;
    if let Err(diff) =
        compare_exec_rows_with_oracle(&dom_res.rows, oracle_rows, &case.requested_observations)
    {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            0,
            format!("query depended on rows outside admitted footprint domain: {diff}"),
        ));
    }

    let required_fields = collect_query_base_fields(&case.ir.root);
    let relevant_oracle_rows = collect_oracle_relevant_base_rows(&case.ir, &case.complete_history)?;
    let relevant_exec_rows: Vec<Row> = relevant_oracle_rows
        .iter()
        .map(OracleRow::to_exec_row)
        .collect::<Result<Vec<_>, _>>()?;
    let trace_report = check_row_trace_contained_in_footprint(
        footprint,
        checked.selected_alternative_id(),
        &tracer.scanned_batches(),
        &required_fields,
        &relevant_exec_rows,
    );
    if !trace_report.contained {
        return Ok(admitted_failure_outcome(
            case,
            strat,
            trace_report.dependencies_checked,
            trace_report
                .first_differing_dependency
                .unwrap_or_else(|| "row trace escaped footprint".to_owned()),
        ));
    }

    Ok(CaseRunOutcome {
        case_id: case.case_id.clone(),
        admitted: true,
        selected_strategy: Some(strat),
        dependencies_checked: trace_report.dependencies_checked,
        failure: None,
    })
}

/// Verifies the golden EF06/EF09 retraction scenario: a leader (`alpha = 15`) is retracted,
/// restoring `alpha = 10` so the runner-up (`beta = 12`) becomes first in `ORDER BY views DESC LIMIT 1`.
///
/// Cross-checks `ken_history::resolve_assertions`, F08 `SourceRehearsal` admission, F07 checked
/// execution, runtime dependency tracing, and the completely independent Bronze+SQL oracle.
///
/// # Errors
///
/// Returns an error if any step diverges from the independent reference.
pub fn verify_runner_up_becomes_first_after_retraction() -> Result<CaseRunOutcome, String> {
    let env = F10WorldEnv::new()?;
    let ir = parse_sql_to_ir("SELECT repo, views FROM repo_rank ORDER BY views DESC LIMIT 1")
        .map_err(|e| e.to_string())?;
    let obs = vec![
        ObservationKind::Values,
        ObservationKind::RowOrder,
        ObservationKind::Lineage,
    ];

    let (baseline_assertions, retracted_assertions) = build_runner_up_retraction_assertions();
    let baseline_oracle = resolve_oracle_history(&baseline_assertions)?;
    let retracted_oracle = resolve_oracle_history(&retracted_assertions)?;

    let baseline_kh =
        resolve_assertions(CUT_BASE, &to_ken_history_assertions(&baseline_assertions))
            .map_err(|e| e.to_string())?;
    let retracted_kh =
        resolve_assertions(CUT_AFTER, &to_ken_history_assertions(&retracted_assertions))
            .map_err(|e| e.to_string())?;
    let baseline_prod_rows = verify_and_convert_resolved_cut(
        "baseline",
        "repo_rank",
        &env.field_types,
        &baseline_kh,
        &baseline_oracle,
    )?;
    let retracted_prod_rows = verify_and_convert_resolved_cut(
        "retracted",
        "repo_rank",
        &env.field_types,
        &retracted_kh,
        &retracted_oracle,
    )?;

    verify_rehearsal_admission_gate(&env, &ir, &baseline_prod_rows)?;
    verify_retracted_top_one_execution(
        &env,
        &ir,
        &obs,
        baseline_prod_rows,
        &retracted_prod_rows,
        &retracted_oracle.silver_rows,
    )
}

fn verify_and_convert_resolved_cut(
    label: &str,
    relation: &str,
    field_types: &BTreeMap<(String, String), SemanticType>,
    kh: &ResolvedCut,
    oracle: &OracleResolvedHistory,
) -> Result<Vec<OracleRow>, String> {
    if kh.rows.len() != oracle.silver_rows.len() {
        return Err(format!(
            "{label}: ken-history resolved row count ({}) disagreed with independent oracle ({})",
            kh.rows.len(),
            oracle.silver_rows.len()
        ));
    }

    let mut prod_rows = Vec::with_capacity(kh.rows.len());
    let mut seen_facts = BTreeSet::new();
    for silver_row in &kh.rows {
        if !seen_facts.insert(silver_row.fact_id.clone()) {
            return Err(format!(
                "{label}: ken-history emitted duplicate active fact {:?}",
                silver_row.fact_id
            ));
        }
        let Some(oracle_fact) = oracle.facts.get(&silver_row.fact_id) else {
            return Err(format!(
                "{label}: ken-history emitted unexpected fact {:?}",
                silver_row.fact_id
            ));
        };
        let Some(expected_row) = &oracle_fact.active_row else {
            return Err(format!(
                "{label}: ken-history kept inactive fact {:?}",
                silver_row.fact_id
            ));
        };
        let actual_winner = Some((silver_row.winner.run.clone(), silver_row.winner.seq));
        if actual_winner != oracle_fact.winner {
            return Err(format!(
                "{label}: fact {:?} winner mismatch: ken-history={actual_winner:?}, oracle={:?}",
                silver_row.fact_id, oracle_fact.winner
            ));
        }
        let prod_row = decode_silver_row_to_oracle_row(relation, field_types, silver_row)?;
        if prod_row.evidence_refs != expected_row.evidence_refs {
            return Err(format!(
                "{label}: fact {:?} evidence mismatch: ken-history={:?}, oracle={:?}",
                silver_row.fact_id, prod_row.evidence_refs, expected_row.evidence_refs
            ));
        }
        if prod_row.fields != expected_row.fields {
            return Err(format!(
                "{label}: fact {:?} payload mismatch: ken-history={:?}, oracle={:?}",
                silver_row.fact_id, prod_row.fields, expected_row.fields
            ));
        }
        prod_rows.push(prod_row);
    }

    verify_resolved_evidence(label, kh, oracle)?;
    Ok(prod_rows)
}

fn verify_resolved_evidence(
    label: &str,
    kh: &ResolvedCut,
    oracle: &OracleResolvedHistory,
) -> Result<(), String> {
    if kh.evidence.len() != oracle.facts.len() {
        return Err(format!(
            "{label}: ken-history evidence count ({}) disagreed with oracle facts ({})",
            kh.evidence.len(),
            oracle.facts.len()
        ));
    }
    for ev in &kh.evidence {
        let Some(oracle_fact) = oracle.facts.get(&ev.fact_id) else {
            return Err(format!(
                "{label}: ken-history evidence for unknown fact {:?}",
                ev.fact_id
            ));
        };
        let actual_winner = ev.winner.as_ref().map(|w| (w.run.clone(), w.seq));
        if actual_winner != oracle_fact.winner {
            return Err(format!(
                "{label}: evidence winner mismatch for {:?}: ken-history={actual_winner:?}, oracle={:?}",
                ev.fact_id, oracle_fact.winner
            ));
        }
        let actual_considered: Vec<(String, u64)> = ev
            .considered
            .iter()
            .map(|id| (id.run.clone(), id.seq))
            .collect();
        if actual_considered != oracle_fact.considered {
            return Err(format!(
                "{label}: considered assertions mismatch for {:?}: ken-history={actual_considered:?}, oracle={:?}",
                ev.fact_id, oracle_fact.considered
            ));
        }
        let actual_retracted: Vec<(String, u64)> = ev
            .retracted
            .iter()
            .map(|id| (id.run.clone(), id.seq))
            .collect();
        if actual_retracted != oracle_fact.retracted {
            return Err(format!(
                "{label}: retracted assertions mismatch for {:?}: ken-history={actual_retracted:?}, oracle={:?}",
                ev.fact_id, oracle_fact.retracted
            ));
        }
        let expected_disposition = if oracle_fact.tombstoned {
            ResolutionDisposition::Tombstoned
        } else if oracle_fact.active_row.is_some() {
            ResolutionDisposition::Asserted
        } else {
            ResolutionDisposition::Empty
        };
        if ev.disposition != expected_disposition {
            return Err(format!(
                "{label}: disposition mismatch for {:?}: ken-history={:?}, oracle={expected_disposition:?}",
                ev.fact_id, ev.disposition
            ));
        }
    }
    Ok(())
}

fn decode_silver_row_to_oracle_row(
    relation: &str,
    field_types: &BTreeMap<(String, String), SemanticType>,
    silver_row: &SilverRow,
) -> Result<OracleRow, String> {
    let Some(obj) = silver_row.payload.as_object() else {
        return Err(format!(
            "fact {:?} payload is not a JSON object",
            silver_row.fact_id
        ));
    };
    let mut fields = BTreeMap::new();
    for (k, v) in obj {
        let sem_ty = field_types.get(&(relation.to_owned(), k.clone()));
        let decoded = decode_json_field_value(k, v, sem_ty)?;
        fields.insert(k.clone(), decoded);
    }
    Ok(OracleRow {
        fields,
        evidence_refs: vec![silver_row.evidence_sha256.clone()],
    })
}

fn decode_json_field_value(
    field_name: &str,
    value: &serde_json::Value,
    sem_ty: Option<&SemanticType>,
) -> Result<OracleValue, String> {
    match value {
        serde_json::Value::Null => Ok(OracleValue::Null),
        serde_json::Value::Bool(b) => Ok(OracleValue::Bool { value: *b }),
        serde_json::Value::Number(n) => {
            if matches!(sem_ty, Some(SemanticType::ExactInt)) {
                let i = n
                    .as_i64()
                    .map(i128::from)
                    .ok_or_else(|| format!("field {field_name:?} non-integer number {n}"))?;
                Ok(OracleValue::Int { value: i })
            } else {
                let f = n
                    .as_f64()
                    .ok_or_else(|| format!("field {field_name:?} unrepresentable number {n}"))?;
                OracleValue::binary64(f)
                    .ok_or_else(|| format!("field {field_name:?} non-finite float {f}"))
            }
        }
        serde_json::Value::String(s) => match sem_ty {
            Some(SemanticType::ExactInt) => {
                let i = s
                    .parse::<i128>()
                    .map_err(|e| format!("field {field_name:?} invalid exact int {s:?}: {e}"))?;
                Ok(OracleValue::Int { value: i })
            }
            Some(SemanticType::ExactRational) => {
                let (ns, ds) = s
                    .split_once('/')
                    .ok_or_else(|| format!("field {field_name:?} invalid exact rational {s:?}"))?;
                let n = ns.parse::<i128>().map_err(|e| e.to_string())?;
                let d = ds.parse::<i128>().map_err(|e| e.to_string())?;
                OracleValue::rational(n, d)
                    .ok_or_else(|| format!("field {field_name:?} zero denominator rational {s:?}"))
            }
            _ => Ok(OracleValue::String { value: s.clone() }),
        },
        other => Err(format!(
            "field {field_name:?} unsupported JSON payload value {other}"
        )),
    }
}

fn build_runner_up_retraction_assertions() -> (Vec<OracleAssertion>, Vec<OracleAssertion>) {
    let assert_row =
        |run: &str, seq: u64, fact_id: &str, obs_at: i64, repo: &str, views: i128, ev: &str| {
            OracleAssertion {
                run: run.to_owned(),
                seq,
                fact_id: fact_id.to_owned(),
                effective_at: 1,
                observed_at: obs_at,
                kind: OracleAssertionKind::Assert {
                    fields: BTreeMap::from([
                        (
                            "repo".to_owned(),
                            OracleValue::String {
                                value: repo.to_owned(),
                            },
                        ),
                        ("views".to_owned(), OracleValue::Int { value: views }),
                        (
                            "tag".to_owned(),
                            OracleValue::String {
                                value: "core".to_owned(),
                            },
                        ),
                    ]),
                },
                evidence_ref: ev.to_owned(),
            }
        };
    let baseline = vec![
        assert_row("r1", 1, "fact-alpha", 10, "alpha", 10, "ev-alpha-10"),
        assert_row("r1", 2, "fact-alpha", 20, "alpha", 15, "ev-alpha-15"),
        assert_row("r1", 3, "fact-beta", 15, "beta", 12, "ev-beta-12"),
    ];
    let mut retracted = baseline.clone();
    retracted.push(OracleAssertion {
        run: "r2".to_owned(),
        seq: 1,
        fact_id: "fact-alpha".to_owned(),
        effective_at: 1,
        observed_at: 30,
        kind: OracleAssertionKind::Retract {
            target_run: "r1".to_owned(),
            target_seq: 2,
        },
        evidence_ref: "ev-retract-alpha-15".to_owned(),
    });
    (baseline, retracted)
}

fn verify_rehearsal_admission_gate(
    env: &F10WorldEnv,
    ir: &QueryIr,
    baseline_rows: &[OracleRow],
) -> Result<(), String> {
    let subject = env.subject(CUT_BASE, NumericProfile::ExactV1)?;
    let auth = F10WorldEnv::authorization("repo_rank");
    let eval_time = UtcTimestamp::parse(EVAL_TIME).map_err(|e| e.to_string())?;
    let empty_disjoint = BTreeSet::new();

    let silver_seg = SmallWorldSegment {
        segment_id: "seg-silver-all".to_owned(),
        relation: "repo_rank".to_owned(),
        layer: Layer::Silver,
        kind: CompletenessKind::CompleteRelation,
        domain: unrestricted_domain(),
        temporal_axis: None,
        cohort: None,
    };
    let rehearsal_variant = OperationFootprintVariant::SourceRehearsal {
        spec: SourceRehearsalSpec {
            baseline_subject: subject.clone(),
            scenario_id: "scenario-f10-retract-leader".to_owned(),
            scenario_digest: SCENARIO_DIGEST.to_owned(),
            explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
            targets: vec![SourceRetractionTarget {
                fact_id: "fact-alpha".to_owned(),
                run: "r1".to_owned(),
                seq: 2,
            }],
            competing_fact_ids: vec!["fact-alpha".to_owned(), "fact-beta".to_owned()],
        },
    };

    let (sm, si, ss, _) =
        env.build_manifest_and_stores(&subject, baseline_rows, std::slice::from_ref(&silver_seg))?;
    let silver_only = admit_operation(
        &op_req(
            env,
            ir,
            &rehearsal_variant,
            &auth,
            eval_time,
            &empty_disjoint,
            OperationEvidenceBundle::SingleSubject {
                manifest: &sm,
                claim_inputs: &si,
                content_adapter: &ss,
                source_history: None,
            },
        ),
        &env.verifier,
    );
    if silver_only.as_admitted().is_some() {
        return Err(
            "FALSE ADMISSION: SourceRehearsal was admitted without Bronze ResolutionHistory"
                .to_owned(),
        );
    }

    let source_history = build_complete_source_inventory(
        "repo_rank",
        CUT_BASE,
        &[
            ("fact-alpha", &[("r1", 1), ("r1", 2)]),
            ("fact-beta", &[("r1", 3)]),
        ],
    );
    let (bm, bi, bs) = env.build_bronze_manifest_for_inventory(
        &subject,
        baseline_rows,
        silver_seg,
        "repo_rank",
        &source_history,
    )?;
    let admitted = admit_operation(
        &op_req(
            env,
            ir,
            &rehearsal_variant,
            &auth,
            eval_time,
            &empty_disjoint,
            OperationEvidenceBundle::SingleSubject {
                manifest: &bm,
                claim_inputs: &bi,
                content_adapter: &bs,
                source_history: Some(&source_history),
            },
        ),
        &env.verifier,
    );
    if admitted.as_admitted().is_none() {
        return Err(format!(
            "complete Bronze SourceRehearsal unexpectedly refused: {:?}",
            admitted.reason()
        ));
    }
    Ok(())
}

fn verify_retracted_top_one_execution(
    env: &F10WorldEnv,
    ir: &QueryIr,
    obs: &[ObservationKind],
    baseline_prod_rows: Vec<OracleRow>,
    retracted_prod_rows: &[OracleRow],
    retracted_oracle_rows: &[OracleRow],
) -> Result<CaseRunOutcome, String> {
    let silver_only_seg = vec![SmallWorldSegment {
        segment_id: "seg-silver-all".to_owned(),
        relation: "repo_rank".to_owned(),
        layer: Layer::Silver,
        kind: CompletenessKind::CompleteRelation,
        domain: unrestricted_domain(),
        temporal_axis: None,
        cohort: None,
    }];
    let baseline_case = SmallWorldCase {
        case_id: "golden_retraction_baseline_alpha_leads".to_owned(),
        seed: 0,
        relation: "repo_rank".to_owned(),
        ir: ir.clone(),
        requested_observations: obs.to_vec(),
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: baseline_prod_rows,
        segments: silver_only_seg.clone(),
        completions: Vec::new(),
        expected: ExpectedAdmission::MustAdmit,
    };
    if let Some(fail) = run_small_world_case_with_env(env, &baseline_case)?.failure {
        return Err(format!(
            "baseline retraction case failed: {}",
            fail.first_differing_dependency
        ));
    }

    let retracted_case = SmallWorldCase {
        case_id: "golden_retraction_runner_up_beta_wins".to_owned(),
        seed: 0,
        relation: "repo_rank".to_owned(),
        ir: ir.clone(),
        requested_observations: obs.to_vec(),
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: retracted_prod_rows.to_vec(),
        segments: silver_only_seg,
        completions: Vec::new(),
        expected: ExpectedAdmission::MustAdmit,
    };
    let retracted_out = run_small_world_case_with_env(env, &retracted_case)?;
    if let Some(fail) = &retracted_out.failure {
        return Err(format!(
            "retracted runner-up case failed: {}",
            fail.first_differing_dependency
        ));
    }

    let OracleEvalOutcome::Deterministic(prod_winner_rows) =
        evaluate_oracle_query(ir, retracted_prod_rows, obs)?
    else {
        return Err(
            "production retracted runner-up query was unexpectedly non-deterministic".to_owned(),
        );
    };
    let OracleEvalOutcome::Deterministic(oracle_winner_rows) =
        evaluate_oracle_query(ir, retracted_oracle_rows, obs)?
    else {
        return Err("retracted runner-up query was unexpectedly non-deterministic".to_owned());
    };
    if prod_winner_rows != oracle_winner_rows {
        return Err(format!(
            "production-resolved retracted top-1 ({prod_winner_rows:?}) disagreed with independent oracle ({oracle_winner_rows:?})"
        ));
    }
    let Some(first_row) = prod_winner_rows.first() else {
        return Err("retracted runner-up returned zero rows".to_owned());
    };
    if first_row.fields.get("repo")
        != Some(&OracleValue::String {
            value: "beta".to_owned(),
        })
        || first_row.fields.get("views") != Some(&OracleValue::Int { value: 12 })
        || first_row.evidence_refs != vec!["ev-beta-12".to_owned()]
    {
        return Err(format!(
            "expected runner-up beta (12, ev-beta-12) after retraction, got {first_row:?}"
        ));
    }
    Ok(retracted_out)
}

fn op_req<'a>(
    env: &'a F10WorldEnv,
    ir: &'a QueryIr,
    variant: &'a OperationFootprintVariant,
    authorization: &'a CheckedAuthorization,
    evaluation_time: UtcTimestamp,
    required_disjointness_fields: &'a BTreeSet<String>,
    evidence: OperationEvidenceBundle<'a>,
) -> OperationAdmissionRequest<'a> {
    OperationAdmissionRequest {
        ir,
        variant,
        catalog: &env.catalog,
        catalog_pair: &env.pair,
        field_types: &env.field_types,
        evidence,
        trust_snapshot: &env.trust_snapshot,
        authorization,
        evaluation_time,
        live_revocation_verified: false,
        disjointness_evidence: &[],
        required_disjointness_fields,
        footprint_limits: FootprintLimits::DEFAULT,
        domain_budget: DomainBudget::DEFAULT,
        solver_config: &env.solver_config,
    }
}

/// Cross-checks F08 operation cases (`ValueQuery`, `Why`, `ExplainDelta`, `SourceRehearsal`)
/// for Silver-only vs complete Bronze + two-cut Silver coverage (`#90` prerequisite).
///
/// # Errors
///
/// Returns an error if any operation admits falsely or fails token isolation.
pub fn verify_f08_operation_conformance() -> Result<usize, String> {
    let env = F10WorldEnv::new()?;
    let ir = parse_sql_to_ir(
        "SELECT repo, SUM(views) AS views FROM daily_metrics \
         WHERE repo = 'flyingrobots/ken' AND day >= '2026-01-01' AND day < '2026-01-03' \
         GROUP BY repo",
    )
    .map_err(|e| e.to_string())?;
    let auth = F10WorldEnv::authorization("daily_metrics");
    let eval_time = UtcTimestamp::parse(EVAL_TIME).map_err(|e| e.to_string())?;
    let empty_disjoint = BTreeSet::new();

    let subj_before = env.subject(CUT_BASE, NumericProfile::ExactV1)?;
    let subj_after = env.subject(CUT_AFTER, NumericProfile::ExactV1)?;
    let before_rows = vec![
        daily_row("2026-01-01", "flyingrobots/ken", 240, Some(10), "ev-d1"),
        daily_row("2026-01-02", "flyingrobots/ken", 90, Some(5), "ev-d2"),
    ];
    let after_rows = vec![
        daily_row("2026-01-01", "flyingrobots/ken", 200, Some(10), "ev-d1-v2"),
        daily_row("2026-01-02", "flyingrobots/ken", 130, Some(5), "ev-d2-v2"),
    ];

    let silver_seg = day_range_seg("seg-ken-2d", "flyingrobots/ken", "2026-01-01", "2026-01-03");
    let (m_before, i_before, s_before, _) = env.build_manifest_and_stores(
        &subj_before,
        &before_rows,
        std::slice::from_ref(&silver_seg),
    )?;
    let (m_after, i_after, s_after, _) =
        env.build_manifest_and_stores(&subj_after, &after_rows, std::slice::from_ref(&silver_seg))?;
    let (v_query, v_why, v_delta) = build_f08_operation_variants(&subj_before, subj_after);
    let before_in = SubjectEvidenceInput {
        manifest: &m_before,
        claim_inputs: &i_before,
        content_adapter: &s_before,
    };

    let partial_single = OperationEvidenceBundle::SingleSubject {
        manifest: &m_before,
        claim_inputs: &i_before,
        content_adapter: &s_before,
        source_history: None,
    };
    let partial_delta = OperationEvidenceBundle::OrderedPair {
        before: Some(before_in),
        after: None,
        observed_values_equal: Some(true),
    };
    let partial_reqs = build_three_op_reqs(
        &env,
        &ir,
        (&v_query, &v_why, &v_delta),
        &auth,
        eval_time,
        &empty_disjoint,
        partial_single,
        partial_delta,
    );
    verify_f08_partial_matrix(&evaluate_operation_matrix(&partial_reqs, &env.verifier))?;

    let inv =
        build_complete_source_inventory("daily_metrics", CUT_BASE, &[("fact-d1", &[("r1", 1)])]);
    let (m_bronze, i_bronze, s_bronze) = env.build_bronze_manifest_for_inventory(
        &subj_before,
        &before_rows,
        silver_seg,
        "daily_metrics",
        &inv,
    )?;
    let full_single = OperationEvidenceBundle::SingleSubject {
        manifest: &m_bronze,
        claim_inputs: &i_bronze,
        content_adapter: &s_bronze,
        source_history: Some(&inv),
    };
    let full_delta = OperationEvidenceBundle::OrderedPair {
        before: Some(before_in),
        after: Some(SubjectEvidenceInput {
            manifest: &m_after,
            claim_inputs: &i_after,
            content_adapter: &s_after,
        }),
        observed_values_equal: Some(true),
    };
    let full_reqs = build_three_op_reqs(
        &env,
        &ir,
        (&v_query, &v_why, &v_delta),
        &auth,
        eval_time,
        &empty_disjoint,
        full_single,
        full_delta,
    );
    verify_f08_complete_matrix(&evaluate_operation_matrix(&full_reqs, &env.verifier))?;
    verify_f08_delta_transitions(&ir, &before_rows, &after_rows)?;
    Ok(6)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper assembling three operation admission requests"
)]
fn build_three_op_reqs<'a>(
    env: &'a F10WorldEnv,
    ir: &'a QueryIr,
    variants: (
        &'a OperationFootprintVariant,
        &'a OperationFootprintVariant,
        &'a OperationFootprintVariant,
    ),
    auth: &'a CheckedAuthorization,
    eval_time: UtcTimestamp,
    empty_disjoint: &'a BTreeSet<String>,
    single: OperationEvidenceBundle<'a>,
    delta: OperationEvidenceBundle<'a>,
) -> Vec<OperationAdmissionRequest<'a>> {
    vec![
        op_req(env, ir, variants.0, auth, eval_time, empty_disjoint, single),
        op_req(env, ir, variants.1, auth, eval_time, empty_disjoint, single),
        op_req(env, ir, variants.2, auth, eval_time, empty_disjoint, delta),
    ]
}

fn build_f08_operation_variants(
    subj_before: &EvidenceSubject,
    subj_after: EvidenceSubject,
) -> (
    OperationFootprintVariant,
    OperationFootprintVariant,
    OperationFootprintVariant,
) {
    let v_query = OperationFootprintVariant::ValueQuery {
        subject: subj_before.clone(),
        requested_observations: vec![ObservationKind::Values],
    };
    let v_why = OperationFootprintVariant::Why {
        subject: subj_before.clone(),
        selector: WhySelector {
            relation: "daily_metrics".to_owned(),
            fact_ids: vec!["fact-d1".to_owned()],
            grain_keys: BTreeMap::new(),
            explanation_version: DEFAULT_WHY_EXPLANATION_VERSION.to_owned(),
        },
        include_values: false,
    };
    let v_delta = OperationFootprintVariant::ExplainDelta {
        spec: Box::new(DeltaComparisonSpec {
            before_subject: subj_before.clone(),
            after_subject: subj_after,
            explanation_version: DEFAULT_DELTA_EXPLANATION_VERSION.to_owned(),
            grain_fields: vec!["day".to_owned(), "repo".to_owned()],
            selector: None,
            require_lineage: true,
        }),
    };
    (v_query, v_why, v_delta)
}

fn verify_f08_partial_matrix(matrix: &ken_compiler::OperationCoverageMatrix) -> Result<(), String> {
    if !matches!(
        matrix.entry_for(OperationKind::Query).map(|e| &e.outcome),
        Some(OperationAdmissionOutcome::Admitted(_))
    ) {
        return Err("F08 Silver-only ValueQuery unexpectedly refused".to_owned());
    }
    if matrix
        .entry_for(OperationKind::Why)
        .and_then(|e| e.outcome.as_admitted())
        .is_some()
    {
        return Err("FALSE ADMISSION: F08 Why admitted without Bronze history".to_owned());
    }
    if matrix
        .entry_for(OperationKind::ExplainDelta)
        .and_then(|e| e.outcome.as_admitted())
        .is_some()
    {
        return Err(
            "FALSE ADMISSION: F08 ExplainDelta admitted with missing after side".to_owned(),
        );
    }
    Ok(())
}

fn verify_f08_complete_matrix(
    matrix: &ken_compiler::OperationCoverageMatrix,
) -> Result<(), String> {
    for op in [
        OperationKind::Query,
        OperationKind::Why,
        OperationKind::ExplainDelta,
    ] {
        if matrix
            .entry_for(op)
            .and_then(|e| e.outcome.as_admitted())
            .is_none()
        {
            return Err(format!(
                "F08 complete operation {op:?} unexpectedly refused"
            ));
        }
    }
    matrix
        .verify_distinct_admitted_tokens()
        .map_err(|e| format!("token isolation failed: {e:?}"))
}

fn verify_f08_delta_transitions(
    ir: &QueryIr,
    before_rows: &[OracleRow],
    after_rows: &[OracleRow],
) -> Result<(), String> {
    let before_exec: Vec<Row> = before_rows
        .iter()
        .map(OracleRow::to_exec_row)
        .collect::<Result<Vec<_>, _>>()?;
    let after_exec: Vec<Row> = after_rows
        .iter()
        .map(OracleRow::to_exec_row)
        .collect::<Result<Vec<_>, _>>()?;
    let mk_plan = |cut: &str| ken_compiler::AdmittedPlan {
        query_ir_digest: "ir-f10-delta".to_owned(),
        cut_digest: cut.to_owned(),
        catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
        obligations: Vec::new(),
    };
    let exec_ctx = ExecContext::with_scopes(["daily_metrics"]);
    let before_rec = ken_exec::emit_derivation_receipt(
        &mk_plan(CUT_BASE),
        ir,
        &exec_ctx,
        &before_exec,
        default_metadata("f08-delta-before"),
    )
    .map_err(|e| e.to_string())?;
    let after_rec = ken_exec::emit_derivation_receipt(
        &mk_plan(CUT_AFTER),
        ir,
        &exec_ctx,
        &after_exec,
        default_metadata("f08-delta-after"),
    )
    .map_err(|e| e.to_string())?;
    let delta_report = ken_delta::explain_silver_delta(
        &before_rec,
        &before_exec,
        &after_rec,
        &after_exec,
        &["day", "repo"],
    )
    .map_err(|e| e.to_string())?;
    if delta_report.transitions.len() != 2 {
        return Err(format!(
            "expected 2 changed per-grain rows under equal 330 totals, got {}",
            delta_report.transitions.len()
        ));
    }
    Ok(())
}

/// Builds the hand-enumerated golden and boundary small-world cases (`EF06` + `EF09`).
///
/// # Errors
///
/// Returns an error if a static SQL query fails to parse.
pub fn hand_enumerated_cases() -> Result<Vec<SmallWorldCase>, String> {
    let mut cases = Vec::new();
    cases.extend(hand_enumerated_rfc10_range_cases()?);
    cases.extend(hand_enumerated_stats_and_top1_cases()?);
    cases.extend(hand_enumerated_ef06_boundary_cases()?);
    Ok(cases)
}

fn hand_enumerated_rfc10_range_cases() -> Result<Vec<SmallWorldCase>, String> {
    let q_2d = parse_sql_to_ir(
        "SELECT repo, SUM(views) AS views FROM daily_metrics \
         WHERE repo = 'flyingrobots/ken' AND day >= '2026-01-01' AND day < '2026-01-03' \
         GROUP BY repo",
    )
    .map_err(|e| e.to_string())?;
    let q_3d = parse_sql_to_ir(
        "SELECT repo, SUM(views) AS views FROM daily_metrics \
         WHERE repo = 'flyingrobots/ken' AND day >= '2026-01-01' AND day < '2026-01-04' \
         GROUP BY repo",
    )
    .map_err(|e| e.to_string())?;

    let ken_2d = vec![
        daily_row("2026-01-01", "flyingrobots/ken", 240, Some(10), "ev-d1"),
        daily_row("2026-01-02", "flyingrobots/ken", 90, Some(5), "ev-d2"),
    ];
    let mut ken_3d = ken_2d.clone();
    ken_3d.push(daily_row(
        "2026-01-03",
        "flyingrobots/ken",
        70,
        Some(3),
        "ev-d3",
    ));

    let seg_2d = day_range_seg("seg-2d", "flyingrobots/ken", "2026-01-01", "2026-01-03");
    let seg_d3_empty = SmallWorldSegment {
        kind: CompletenessKind::EmptyCompleteRange,
        ..day_range_seg(
            "seg-day3-empty",
            "flyingrobots/ken",
            "2026-01-03",
            "2026-01-04",
        )
    };
    let seg_d2_d3 = day_range_seg(
        "seg-b-d2-d3",
        "flyingrobots/ken",
        "2026-01-02",
        "2026-01-04",
    );

    Ok(vec![
        daily_range_case(
            "golden_rfc10_two_day_330",
            q_2d,
            vec![ObservationKind::Values, ObservationKind::Lineage],
            ken_2d.clone(),
            vec![seg_2d.clone()],
            vec![("hidden_day3_70".to_owned(), ken_3d.clone())],
            ExpectedAdmission::MustAdmit,
        ),
        daily_range_case(
            "golden_rfc10_three_day_gap_refused",
            q_3d.clone(),
            vec![ObservationKind::Values],
            ken_2d.clone(),
            vec![seg_2d.clone()],
            vec![("day3_70_yields_400".to_owned(), ken_3d.clone())],
            ExpectedAdmission::MustRefuse,
        ),
        daily_range_case(
            "golden_rfc10_three_day_empty_extension_330",
            q_3d.clone(),
            vec![ObservationKind::Values, ObservationKind::Lineage],
            ken_2d,
            vec![seg_2d.clone(), seg_d3_empty],
            Vec::new(),
            ExpectedAdmission::MustAdmit,
        ),
        daily_range_case(
            "golden_adjacent_and_overlap_dedup",
            q_3d,
            vec![ObservationKind::Values, ObservationKind::RowMultiplicity],
            ken_3d,
            vec![seg_2d, seg_d2_d3],
            Vec::new(),
            ExpectedAdmission::MustAdmit,
        ),
    ])
}

fn daily_range_case(
    id: &str,
    ir: QueryIr,
    obs: Vec<ObservationKind>,
    hist: Vec<OracleRow>,
    segs: Vec<SmallWorldSegment>,
    comps: Vec<(String, Vec<OracleRow>)>,
    expected: ExpectedAdmission,
) -> SmallWorldCase {
    SmallWorldCase {
        case_id: id.to_owned(),
        seed: 0,
        relation: "daily_metrics".to_owned(),
        ir,
        requested_observations: obs,
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: hist,
        segments: segs,
        completions: comps,
        expected,
    }
}

fn hand_enumerated_stats_and_top1_cases() -> Result<Vec<SmallWorldCase>, String> {
    let q_avg = parse_sql_to_ir(
        "SELECT AVG(success) AS avg_success, SUM(success) AS total_success, \
         COUNT(success) AS non_null_trials, COUNT(*) AS total_trials \
         FROM ab_trials WHERE cohort IN ('c1', 'c2')",
    )
    .map_err(|e| e.to_string())?;
    let mut trial_rows = vec![
        trial_row("c1", "t1", "g1", Some(1), "ev-t1"),
        trial_row("c1", "t2", "g1", Some(0), "ev-t2"),
    ];
    for idx in 1..=9 {
        trial_rows.push(trial_row(
            "c2",
            &format!("t2-{idx}"),
            "g1",
            Some(1),
            &format!("ev-c2-{idx}"),
        ));
    }
    trial_rows.push(trial_row("c2", "t2-10", "g1", Some(0), "ev-c2-10"));

    let q_top1 = parse_sql_to_ir("SELECT repo, views FROM repo_rank ORDER BY views DESC LIMIT 1")
        .map_err(|e| e.to_string())?;
    let rank_rows = vec![
        rank_row("alpha", 15, "core", "ev-alpha"),
        rank_row("beta", 12, "core", "ev-beta"),
    ];

    Ok(vec![
        SmallWorldCase {
            case_id: "golden_f09_sufficient_stats_five_sixths".to_owned(),
            seed: 0,
            relation: "ab_trials".to_owned(),
            ir: q_avg,
            requested_observations: vec![ObservationKind::Values],
            rewrite_policy: SufficientStatsRewritePolicy::Enabled,
            complete_history: trial_rows,
            segments: vec![
                SmallWorldSegment {
                    segment_id: "seg-cohort-1".to_owned(),
                    relation: "ab_trials".to_owned(),
                    layer: Layer::Silver,
                    kind: CompletenessKind::SufficientStatistics,
                    domain: cohort_domain("c1"),
                    temporal_axis: None,
                    cohort: Some(make_cohort(
                        "seg-cohort-1",
                        "c1",
                        Some("1"),
                        "2",
                        "2",
                        "ev-coh-1",
                    )?),
                },
                SmallWorldSegment {
                    segment_id: "seg-cohort-2".to_owned(),
                    relation: "ab_trials".to_owned(),
                    layer: Layer::Silver,
                    kind: CompletenessKind::SufficientStatistics,
                    domain: cohort_domain("c2"),
                    temporal_axis: None,
                    cohort: Some(make_cohort(
                        "seg-cohort-2",
                        "c2",
                        Some("9"),
                        "10",
                        "10",
                        "ev-coh-2",
                    )?),
                },
            ],
            completions: Vec::new(),
            expected: ExpectedAdmission::MustAdmit,
        },
        SmallWorldCase {
            case_id: "golden_top_one_complete_competitors".to_owned(),
            seed: 0,
            relation: "repo_rank".to_owned(),
            ir: q_top1,
            requested_observations: vec![
                ObservationKind::Values,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ],
            rewrite_policy: SufficientStatsRewritePolicy::Disabled,
            complete_history: rank_rows,
            segments: vec![full_relation_seg("seg-rank-complete", "repo_rank")],
            completions: Vec::new(),
            expected: ExpectedAdmission::MustAdmit,
        },
    ])
}

fn hand_enumerated_ef06_boundary_cases() -> Result<Vec<SmallWorldCase>, String> {
    let q_top1 = parse_sql_to_ir("SELECT repo, views FROM repo_rank ORDER BY views DESC LIMIT 1")
        .map_err(|e| e.to_string())?;
    let q_unordered_limit =
        parse_sql_to_ir("SELECT repo, views FROM repo_rank LIMIT 1").map_err(|e| e.to_string())?;
    let q_dropped_grain_tie =
        parse_sql_to_ir("SELECT views FROM repo_rank ORDER BY views DESC LIMIT 1")
            .map_err(|e| e.to_string())?;

    let rank_rows = vec![
        rank_row("alpha", 15, "core", "ev-alpha"),
        rank_row("beta", 12, "core", "ev-beta"),
    ];
    let tied_rows = vec![
        rank_row("alpha", 100, "core", "ev-alpha"),
        rank_row("beta", 100, "core", "ev-beta"),
    ];
    let duplicate_bag_rows = vec![
        rank_row("alpha", 100, "core", "ev-dup-1"),
        rank_row("alpha", 100, "core", "ev-dup-2"),
    ];
    let ordered_lineage = vec![
        ObservationKind::Values,
        ObservationKind::RowOrder,
        ObservationKind::Lineage,
    ];

    Ok(vec![
        SmallWorldCase {
            case_id: "boundary_ef06_preview_missing_competitor".to_owned(),
            seed: 0,
            relation: "repo_rank".to_owned(),
            ir: q_top1.clone(),
            requested_observations: ordered_lineage.clone(),
            rewrite_policy: SufficientStatsRewritePolicy::Disabled,
            complete_history: vec![rank_row("alpha", 15, "core", "ev-alpha")],
            segments: vec![SmallWorldSegment {
                segment_id: "seg-preview-alpha".to_owned(),
                relation: "repo_rank".to_owned(),
                layer: Layer::Silver,
                kind: CompletenessKind::CompleteKeySet,
                domain: repo_eq_domain("alpha"),
                temporal_axis: None,
                cohort: None,
            }],
            completions: vec![(
                "hidden_competitor_gamma_25".to_owned(),
                vec![
                    rank_row("alpha", 15, "core", "ev-alpha"),
                    rank_row("gamma", 25, "core", "ev-gamma"),
                ],
            )],
            expected: ExpectedAdmission::MustRefuse,
        },
        SmallWorldCase {
            case_id: "boundary_ef06_unordered_limit_refused".to_owned(),
            seed: 0,
            relation: "repo_rank".to_owned(),
            ir: q_unordered_limit,
            requested_observations: vec![ObservationKind::Values],
            rewrite_policy: SufficientStatsRewritePolicy::Disabled,
            complete_history: rank_rows,
            segments: vec![full_relation_seg("seg-rank-complete", "repo_rank")],
            completions: Vec::new(),
            expected: ExpectedAdmission::MustRefuse,
        },
        SmallWorldCase {
            case_id: "boundary_ef06_static_lineage_tie_refused".to_owned(),
            seed: 0,
            relation: "repo_rank".to_owned(),
            ir: q_dropped_grain_tie.clone(),
            requested_observations: ordered_lineage.clone(),
            rewrite_policy: SufficientStatsRewritePolicy::Disabled,
            complete_history: tied_rows.clone(),
            segments: vec![full_relation_seg("seg-rank-tied", "repo_rank")],
            completions: Vec::new(),
            expected: ExpectedAdmission::MustRefuse,
        },
        SmallWorldCase {
            case_id: "golden_ef06_values_only_projected_tie_admitted".to_owned(),
            seed: 0,
            relation: "repo_rank".to_owned(),
            ir: q_dropped_grain_tie,
            requested_observations: vec![ObservationKind::Values],
            rewrite_policy: SufficientStatsRewritePolicy::Disabled,
            complete_history: tied_rows,
            segments: vec![full_relation_seg("seg-rank-tied", "repo_rank")],
            completions: Vec::new(),
            expected: ExpectedAdmission::MustAdmit,
        },
        SmallWorldCase {
            case_id: "boundary_ef06_runtime_duplicate_bag_lineage_tie_refused".to_owned(),
            seed: 0,
            relation: "repo_rank".to_owned(),
            ir: q_top1,
            requested_observations: ordered_lineage,
            rewrite_policy: SufficientStatsRewritePolicy::Disabled,
            complete_history: duplicate_bag_rows,
            segments: vec![full_relation_seg("seg-rank-dup", "repo_rank")],
            completions: Vec::new(),
            expected: ExpectedAdmission::MustRefuse,
        },
    ])
}

fn full_relation_seg(segment_id: &str, relation: &str) -> SmallWorldSegment {
    SmallWorldSegment {
        segment_id: segment_id.to_owned(),
        relation: relation.to_owned(),
        layer: Layer::Silver,
        kind: CompletenessKind::CompleteRelation,
        domain: unrestricted_domain(),
        temporal_axis: None,
        cohort: None,
    }
}

/// Generates a bounded deterministic corpus of `count` small-world cases from `base_seed`.
///
/// Covers all 6 `data-query-ir/v1` operators, narrowed/widened predicates, multiple observation
/// combinations, adjacent/overlapping/gapped/preview/empty-extension manifests, and F09 cohorts.
#[must_use]
pub fn generate_seeded_small_world_cases(base_seed: u64, count: usize) -> Vec<SmallWorldCase> {
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let seed = base_seed.wrapping_add(u64::try_from(idx).unwrap_or(0).wrapping_mul(1_009));
        let mut rng = SplitMix64::new(seed);
        let case = match idx % 8 {
            0 => gen_day_range_group_case(seed, idx, &mut rng),
            1 => gen_filter_project_sort_limit_case(seed, idx, &mut rng),
            2 => gen_widened_predicate_case(seed, idx, &mut rng),
            3 => gen_top_k_competitor_case(seed, idx, &mut rng),
            4 => gen_null_and_empty_group_case(seed, idx, &mut rng),
            5 => gen_sufficient_stats_cohort_case(seed, idx, &mut rng),
            6 => gen_key_set_in_case(seed, idx, &mut rng),
            _ => gen_unprojected_filter_and_tie_case(seed, idx, &mut rng),
        };
        out.push(case);
    }
    out
}

/// Shrinks a failing small-world history via bounded ddmin while preserving `predicate`,
/// returning a reproducible [`F10FailureRecord`] retaining seed, minimized history,
/// observation, and first differing dependency (`EF09`).
#[must_use]
pub fn minimize_f10_failure<F>(
    seed: u64,
    case_id: &str,
    original_history: &[OracleRow],
    requested_observations: &[ObservationKind],
    max_iterations: usize,
    mut predicate: F,
) -> Option<F10FailureRecord>
where
    F: FnMut(&[OracleRow]) -> Option<String>,
{
    let initial_diff = predicate(original_history)?;
    let mut current = original_history.to_vec();
    let mut current_diff = initial_diff;
    let mut iterations = 1usize;

    let mut chunk = (current.len() / 2).max(1);
    while current.len() > 1 && iterations < max_iterations {
        let mut removed = false;
        let mut start = 0usize;
        while start < current.len() && iterations < max_iterations {
            let end = (start + chunk).min(current.len());
            if start == 0 && end == current.len() {
                break;
            }
            let mut candidate = Vec::with_capacity(current.len() - (end - start));
            candidate.extend_from_slice(&current[..start]);
            candidate.extend_from_slice(&current[end..]);
            iterations = iterations.saturating_add(1);
            if let Some(diff) = predicate(&candidate) {
                current = candidate;
                current_diff = diff;
                removed = true;
            } else {
                start = start.saturating_add(chunk);
            }
        }
        if chunk == 1 {
            if !removed {
                break;
            }
        } else {
            chunk = (chunk / 2).max(1);
        }
    }

    let reproduced = predicate(&current).is_some_and(|d| d == current_diff);
    Some(F10FailureRecord {
        seed,
        case_id: case_id.to_owned(),
        original_history_len: original_history.len(),
        minimized_history_len: current.len(),
        minimized_history: current,
        requested_observations: requested_observations.to_vec(),
        first_differing_dependency: current_diff,
        shrink_iterations: iterations,
        reproduced,
    })
}

// ---------------------------------------------------------------------------
// Individual seeded case generators
// ---------------------------------------------------------------------------

const DAYS: &[&str] = &["2026-01-01", "2026-01-02", "2026-01-03", "2026-01-04"];
const REPOS: &[&str] = &[
    "flyingrobots/ken",
    "flyingrobots/echo",
    "flyingrobots/wesley",
];

fn gen_daily_history(rng: &mut SplitMix64, seed: u64) -> Vec<OracleRow> {
    let mut rows = Vec::new();
    let mut seq = 0usize;
    for day in DAYS {
        for repo in REPOS {
            if rng.gen_bool(2, 3) {
                let views = i128::from(rng.next_i64_inclusive(0, 200));
                let clones = if rng.gen_bool(1, 4) {
                    None
                } else {
                    Some(i128::from(rng.next_i64_inclusive(0, 50)))
                };
                seq = seq.saturating_add(1);
                rows.push(daily_row(
                    day,
                    repo,
                    views,
                    clones,
                    &format!("ev-{seed}-{seq}"),
                ));
            }
        }
    }
    rows
}

fn day_range_seg(id: &str, repo: &str, lo: &str, hi: &str) -> SmallWorldSegment {
    SmallWorldSegment {
        segment_id: id.to_owned(),
        relation: "daily_metrics".to_owned(),
        layer: Layer::Silver,
        kind: CompletenessKind::CompleteRange,
        domain: ken_day_domain(repo, lo, hi),
        temporal_axis: Some(event_day_axis()),
        cohort: None,
    }
}

fn gen_day_range_group_case(seed: u64, idx: usize, rng: &mut SplitMix64) -> SmallWorldCase {
    let rows = gen_daily_history(rng, seed);
    let repo = *rng.choose(REPOS);
    let has_gap = rng.gen_bool(1, 2);

    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("daily_metrics")),
                predicate: Expr::Boolean {
                    bool_op: BooleanOp::And,
                    args: vec![
                        eq_str("repo", repo),
                        cmp_str(CompareOp::Gte, "day", "2026-01-01"),
                        cmp_str(CompareOp::Lt, "day", "2026-01-04"),
                    ],
                },
            }),
            keys: vec![GroupKey {
                alias: "repo".to_owned(),
                expr: field_expr("repo", SemanticType::String),
            }],
            measures: vec![
                Measure {
                    alias: "total_views".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(field_expr("views", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "row_cnt".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        },
    };

    let segments = if has_gap {
        vec![
            day_range_seg("seg-d1", repo, "2026-01-01", "2026-01-02"),
            day_range_seg("seg-d3", repo, "2026-01-03", "2026-01-04"),
        ]
    } else {
        vec![
            day_range_seg("seg-d1-d2", repo, "2026-01-01", "2026-01-03"),
            day_range_seg("seg-d2-d3", repo, "2026-01-02", "2026-01-04"),
        ]
    };

    let mut completions = Vec::new();
    if has_gap {
        let mut alt: Vec<OracleRow> = rows
            .iter()
            .filter(|r| {
                r.fields.get("day")
                    != Some(&OracleValue::String {
                        value: "2026-01-02".to_owned(),
                    })
            })
            .cloned()
            .collect();
        alt.push(daily_row("2026-01-02", repo, 555, Some(1), "ev-hidden-d2"));
        completions.push(("hidden_middle_day_555".to_owned(), alt));
    }

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_day_range_group"),
        seed,
        relation: "daily_metrics".to_owned(),
        ir,
        requested_observations: pick_observations(rng, false),
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: rows,
        segments,
        completions,
        expected: ExpectedAdmission::SoundnessOnly,
    }
}

fn gen_filter_project_sort_limit_case(
    seed: u64,
    idx: usize,
    rng: &mut SplitMix64,
) -> SmallWorldCase {
    let rows = gen_daily_history(rng, seed);
    let ordered = rng.gen_bool(3, 4);
    let keep_full_grain = rng.gen_bool(3, 4);
    let limit = u64::try_from(rng.next_usize_inclusive(1, 3)).unwrap_or(1);

    let mut proj_fields = vec![
        ProjectedField {
            alias: "repo".to_owned(),
            expr: field_expr("repo", SemanticType::String),
            semantic_type: SemanticType::String,
        },
        ProjectedField {
            alias: "views".to_owned(),
            expr: field_expr("views", SemanticType::ExactInt),
            semantic_type: SemanticType::ExactInt,
        },
    ];
    if keep_full_grain {
        proj_fields.insert(
            0,
            ProjectedField {
                alias: "day".to_owned(),
                expr: field_expr("day", SemanticType::String),
                semantic_type: SemanticType::String,
            },
        );
    }

    let projected = QueryNode::Project {
        input: Box::new(QueryNode::Filter {
            input: Box::new(scan_node("daily_metrics")),
            predicate: cmp_int(CompareOp::Gte, "views", 20),
        }),
        fields: proj_fields,
    };
    let maybe_sorted = if ordered {
        QueryNode::Sort {
            input: Box::new(projected),
            keys: vec![SortKey {
                expr: field_expr("views", SemanticType::ExactInt),
                direction: SortDirection::Desc,
                nulls: NullsOrder::Last,
            }],
        }
    } else {
        projected
    };
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Limit {
            input: Box::new(maybe_sorted),
            count: limit,
        },
    };

    let complete = rng.gen_bool(2, 3);
    let (segments, completions) = if complete {
        (
            vec![full_relation_seg("seg-all", "daily_metrics")],
            Vec::new(),
        )
    } else {
        let mut alt = rows.clone();
        alt.push(daily_row(
            "2026-01-01",
            "flyingrobots/echo",
            9999,
            Some(1),
            "ev-huge-comp",
        ));
        (
            vec![SmallWorldSegment {
                segment_id: "seg-partial-repo".to_owned(),
                relation: "daily_metrics".to_owned(),
                layer: Layer::Silver,
                kind: CompletenessKind::CompleteKeySet,
                domain: repo_eq_domain("flyingrobots/ken"),
                temporal_axis: None,
                cohort: None,
            }],
            vec![("hidden_echo_9999".to_owned(), alt)],
        )
    };

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_linear_sort_limit"),
        seed,
        relation: "daily_metrics".to_owned(),
        ir,
        requested_observations: pick_observations(rng, true),
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: rows,
        segments,
        completions,
        expected: ExpectedAdmission::SoundnessOnly,
    }
}

fn gen_widened_predicate_case(seed: u64, idx: usize, rng: &mut SplitMix64) -> SmallWorldCase {
    let rows = gen_daily_history(rng, seed);
    let pred = match rng.next_usize_inclusive(0, 2) {
        0 => Expr::Boolean {
            bool_op: BooleanOp::Or,
            args: vec![
                eq_str("repo", "flyingrobots/ken"),
                cmp_int(CompareOp::Gt, "views", 100),
            ],
        },
        1 => Expr::Boolean {
            bool_op: BooleanOp::Not,
            args: vec![eq_str("repo", "flyingrobots/echo")],
        },
        _ => Expr::Like {
            input: Box::new(field_expr("repo", SemanticType::String)),
            pattern: "flyingrobots/%".to_owned(),
            case_insensitive: false,
            negated: false,
        },
    };

    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Filter {
            input: Box::new(scan_node("daily_metrics")),
            predicate: pred,
        },
    };

    let complete = rng.gen_bool(1, 2);
    let segments = if complete {
        vec![SmallWorldSegment {
            segment_id: "seg-full".to_owned(),
            relation: "daily_metrics".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::CompleteRelation,
            domain: unrestricted_domain(),
            temporal_axis: None,
            cohort: None,
        }]
    } else {
        vec![SmallWorldSegment {
            segment_id: "seg-ken-only".to_owned(),
            relation: "daily_metrics".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::CompleteKeySet,
            domain: repo_eq_domain("flyingrobots/ken"),
            temporal_axis: None,
            cohort: None,
        }]
    };

    let mut completions = Vec::new();
    if !complete {
        let mut alt = rows.clone();
        alt.push(daily_row(
            "2026-01-01",
            "flyingrobots/wesley",
            500,
            Some(2),
            "ev-hidden-w",
        ));
        completions.push(("hidden_wesley_500".to_owned(), alt));
    }

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_widened_predicate"),
        seed,
        relation: "daily_metrics".to_owned(),
        ir,
        requested_observations: vec![ObservationKind::Values, ObservationKind::RowMultiplicity],
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: rows,
        segments,
        completions,
        expected: ExpectedAdmission::SoundnessOnly,
    }
}

fn gen_top_k_competitor_case(seed: u64, idx: usize, rng: &mut SplitMix64) -> SmallWorldCase {
    let mut rows = Vec::new();
    for (i, repo) in ["alpha", "beta", "gamma"].iter().enumerate() {
        let v = i128::from(rng.next_i64_inclusive(5, 50));
        rows.push(rank_row(repo, v, "core", &format!("ev-{seed}-{i}")));
    }
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Limit {
            input: Box::new(QueryNode::Sort {
                input: Box::new(QueryNode::Project {
                    input: Box::new(scan_node("repo_rank")),
                    fields: vec![
                        ProjectedField {
                            alias: "repo".to_owned(),
                            expr: field_expr("repo", SemanticType::String),
                            semantic_type: SemanticType::String,
                        },
                        ProjectedField {
                            alias: "views".to_owned(),
                            expr: field_expr("views", SemanticType::ExactInt),
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                }),
                keys: vec![SortKey {
                    expr: field_expr("views", SemanticType::ExactInt),
                    direction: SortDirection::Desc,
                    nulls: NullsOrder::Last,
                }],
            }),
            count: 1,
        },
    };

    let preview_only = rng.gen_bool(1, 2);
    let segments = if preview_only {
        vec![SmallWorldSegment {
            segment_id: "seg-preview-alpha".to_owned(),
            relation: "repo_rank".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::CompleteKeySet,
            domain: repo_eq_domain("alpha"),
            temporal_axis: None,
            cohort: None,
        }]
    } else {
        vec![SmallWorldSegment {
            segment_id: "seg-rank-all".to_owned(),
            relation: "repo_rank".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::CompleteRelation,
            domain: unrestricted_domain(),
            temporal_axis: None,
            cohort: None,
        }]
    };

    let mut completions = Vec::new();
    if preview_only {
        let mut alt = rows.clone();
        alt.push(rank_row("delta", 999, "core", "ev-late-leader"));
        completions.push(("late_competitor_delta_999".to_owned(), alt));
    }

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_top1_competitor"),
        seed,
        relation: "repo_rank".to_owned(),
        ir,
        requested_observations: vec![
            ObservationKind::Values,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ],
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: rows,
        segments,
        completions,
        expected: ExpectedAdmission::SoundnessOnly,
    }
}

fn gen_null_and_empty_group_case(seed: u64, idx: usize, rng: &mut SplitMix64) -> SmallWorldCase {
    let rows = gen_daily_history(rng, seed);
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Sort {
            input: Box::new(QueryNode::Group {
                input: Box::new(QueryNode::Filter {
                    input: Box::new(scan_node("daily_metrics")),
                    predicate: Expr::IsNull {
                        input: Box::new(field_expr("clones", SemanticType::ExactInt)),
                        negated: rng.gen_bool(1, 2),
                    },
                }),
                keys: vec![GroupKey {
                    alias: "repo".to_owned(),
                    expr: field_expr("repo", SemanticType::String),
                }],
                measures: vec![
                    Measure {
                        alias: "c_all".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    },
                    Measure {
                        alias: "c_clones".to_owned(),
                        op: AggregateOp::Count,
                        expr: Some(field_expr("clones", SemanticType::ExactInt)),
                        semantic_type: SemanticType::ExactInt,
                    },
                    Measure {
                        alias: "sum_clones".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(field_expr("clones", SemanticType::ExactInt)),
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
            }),
            keys: vec![SortKey {
                expr: field_expr("repo", SemanticType::String),
                direction: SortDirection::Asc,
                nulls: NullsOrder::First,
            }],
        },
    };

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_null_group"),
        seed,
        relation: "daily_metrics".to_owned(),
        ir,
        requested_observations: vec![
            ObservationKind::Values,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ],
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: rows,
        segments: vec![SmallWorldSegment {
            segment_id: "seg-all-nulls".to_owned(),
            relation: "daily_metrics".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::CompleteRelation,
            domain: unrestricted_domain(),
            temporal_axis: None,
            cohort: None,
        }],
        completions: Vec::new(),
        expected: ExpectedAdmission::MustAdmit,
    }
}

fn gen_cohort_rows(
    rng: &mut SplitMix64,
    seed: u64,
    cohort: &str,
    prefix: &str,
    out: &mut Vec<OracleRow>,
) -> (usize, usize, i128) {
    let n = rng.next_usize_inclusive(1, 4);
    let mut sum: i128 = 0;
    let mut nn: usize = 0;
    for i in 0..n {
        if rng.gen_bool(1, 4) {
            out.push(trial_row(
                cohort,
                &format!("{prefix}-{i}"),
                "g1",
                None,
                &format!("ev-{seed}-{prefix}-{i}"),
            ));
        } else {
            let v = i128::from(rng.next_i64_inclusive(0, 10));
            sum += v;
            nn += 1;
            out.push(trial_row(
                cohort,
                &format!("{prefix}-{i}"),
                "g1",
                Some(v),
                &format!("ev-{seed}-{prefix}-{i}"),
            ));
        }
    }
    (n, nn, sum)
}

fn gen_sufficient_stats_cohort_case(seed: u64, idx: usize, rng: &mut SplitMix64) -> SmallWorldCase {
    let mut rows = Vec::new();
    let (n1, nn1, sum1) = gen_cohort_rows(rng, seed, "c1", "t1", &mut rows);
    let (n2, nn2, sum2) = gen_cohort_rows(rng, seed, "c2", "t2", &mut rows);

    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("ab_trials")),
                predicate: Expr::In {
                    input: Box::new(field_expr("cohort", SemanticType::String)),
                    values: vec![
                        Expr::Literal {
                            value: LiteralValue::String("c1".to_owned()),
                        },
                        Expr::Literal {
                            value: LiteralValue::String("c2".to_owned()),
                        },
                    ],
                    negated: false,
                },
            }),
            keys: Vec::new(),
            measures: vec![
                Measure {
                    alias: "avg_s".to_owned(),
                    op: AggregateOp::Avg,
                    expr: Some(field_expr("success", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactRational,
                },
                Measure {
                    alias: "sum_s".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(field_expr("success", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "cnt_s".to_owned(),
                    op: AggregateOp::Count,
                    expr: Some(field_expr("success", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "cnt_all".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        },
    };

    let missing_c2 = rng.gen_bool(1, 3);
    let mk_seg = |seg_id: &str, c: &str, nn: usize, sum: i128, n: usize, ev: &str| {
        let sum_str = (nn > 0).then(|| sum.to_string());
        SmallWorldSegment {
            segment_id: seg_id.to_owned(),
            relation: "ab_trials".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::SufficientStatistics,
            domain: cohort_domain(c),
            temporal_axis: None,
            cohort: make_cohort(
                seg_id,
                c,
                sum_str.as_deref(),
                &nn.to_string(),
                &n.to_string(),
                ev,
            )
            .ok(),
        }
    };

    let mut segments = vec![mk_seg("seg-c1", "c1", nn1, sum1, n1, "ev-c1")];
    let mut completions = Vec::new();
    if missing_c2 {
        let mut alt = rows.clone();
        alt.push(trial_row("c2", "t2-extra", "g1", Some(99), "ev-c2-extra"));
        completions.push(("hidden_cohort_c2_extra".to_owned(), alt));
    } else {
        segments.push(mk_seg("seg-c2", "c2", nn2, sum2, n2, "ev-c2"));
    }

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_sufficient_stats"),
        seed,
        relation: "ab_trials".to_owned(),
        ir,
        requested_observations: vec![ObservationKind::Values],
        rewrite_policy: SufficientStatsRewritePolicy::Enabled,
        complete_history: rows,
        segments,
        completions,
        expected: ExpectedAdmission::SoundnessOnly,
    }
}

fn gen_key_set_in_case(seed: u64, idx: usize, rng: &mut SplitMix64) -> SmallWorldCase {
    let rows = gen_daily_history(rng, seed);
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Group {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node("daily_metrics")),
                predicate: Expr::In {
                    input: Box::new(field_expr("repo", SemanticType::String)),
                    values: vec![
                        Expr::Literal {
                            value: LiteralValue::String("flyingrobots/ken".to_owned()),
                        },
                        Expr::Literal {
                            value: LiteralValue::String("flyingrobots/echo".to_owned()),
                        },
                    ],
                    negated: false,
                },
            }),
            keys: vec![GroupKey {
                alias: "repo".to_owned(),
                expr: field_expr("repo", SemanticType::String),
            }],
            measures: vec![
                Measure {
                    alias: "min_v".to_owned(),
                    op: AggregateOp::Min,
                    expr: Some(field_expr("views", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "max_v".to_owned(),
                    op: AggregateOp::Max,
                    expr: Some(field_expr("views", SemanticType::ExactInt)),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        },
    };

    let complete = rng.gen_bool(2, 3);
    let mut segments = vec![SmallWorldSegment {
        segment_id: "seg-ken".to_owned(),
        relation: "daily_metrics".to_owned(),
        layer: Layer::Silver,
        kind: CompletenessKind::CompleteKeySet,
        domain: repo_eq_domain("flyingrobots/ken"),
        temporal_axis: None,
        cohort: None,
    }];
    let mut completions = Vec::new();
    if complete {
        segments.push(SmallWorldSegment {
            segment_id: "seg-echo".to_owned(),
            relation: "daily_metrics".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::CompleteKeySet,
            domain: repo_eq_domain("flyingrobots/echo"),
            temporal_axis: None,
            cohort: None,
        });
    } else {
        let mut alt = rows.clone();
        alt.push(daily_row(
            "2026-01-01",
            "flyingrobots/echo",
            777,
            Some(1),
            "ev-echo-777",
        ));
        completions.push(("hidden_echo_777".to_owned(), alt));
    }

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_keyset_in"),
        seed,
        relation: "daily_metrics".to_owned(),
        ir,
        requested_observations: vec![ObservationKind::Values, ObservationKind::Lineage],
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: rows,
        segments,
        completions,
        expected: ExpectedAdmission::SoundnessOnly,
    }
}

fn gen_unprojected_filter_and_tie_case(
    seed: u64,
    idx: usize,
    rng: &mut SplitMix64,
) -> SmallWorldCase {
    let rows = gen_daily_history(rng, seed);
    let ir = QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        parameters: BTreeMap::new(),
        root: QueryNode::Sort {
            input: Box::new(QueryNode::Project {
                input: Box::new(QueryNode::Filter {
                    input: Box::new(scan_node("daily_metrics")),
                    predicate: cmp_int(CompareOp::Gte, "clones", 5),
                }),
                fields: vec![
                    ProjectedField {
                        alias: "day".to_owned(),
                        expr: field_expr("day", SemanticType::String),
                        semantic_type: SemanticType::String,
                    },
                    ProjectedField {
                        alias: "repo".to_owned(),
                        expr: field_expr("repo", SemanticType::String),
                        semantic_type: SemanticType::String,
                    },
                    ProjectedField {
                        alias: "views".to_owned(),
                        expr: field_expr("views", SemanticType::ExactInt),
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
            }),
            keys: vec![SortKey {
                expr: field_expr("views", SemanticType::ExactInt),
                direction: SortDirection::Desc,
                nulls: NullsOrder::Last,
            }],
        },
    };

    SmallWorldCase {
        case_id: format!("seeded_{idx:03}_unprojected_filter_sort"),
        seed,
        relation: "daily_metrics".to_owned(),
        ir,
        requested_observations: vec![
            ObservationKind::Values,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ],
        rewrite_policy: SufficientStatsRewritePolicy::Disabled,
        complete_history: rows,
        segments: vec![SmallWorldSegment {
            segment_id: "seg-all-daily".to_owned(),
            relation: "daily_metrics".to_owned(),
            layer: Layer::Silver,
            kind: CompletenessKind::CompleteRelation,
            domain: unrestricted_domain(),
            temporal_axis: None,
            cohort: None,
        }],
        completions: Vec::new(),
        expected: ExpectedAdmission::MustAdmit,
    }
}

// ---------------------------------------------------------------------------
// Catalog, domain, and helper constructors
// ---------------------------------------------------------------------------

fn pick_observations(rng: &mut SplitMix64, allow_order: bool) -> Vec<ObservationKind> {
    match rng.next_usize_inclusive(0, 3) {
        0 => vec![ObservationKind::Values],
        1 => vec![ObservationKind::Values, ObservationKind::RowMultiplicity],
        2 if allow_order => vec![ObservationKind::Values, ObservationKind::RowOrder],
        _ => vec![
            ObservationKind::Values,
            ObservationKind::RowOrder,
            ObservationKind::Lineage,
        ],
    }
}

fn small_world_catalog() -> BTreeMap<String, RelationMeta> {
    BTreeMap::from([
        ("daily_metrics".to_owned(), daily_metrics_relation()),
        ("repo_rank".to_owned(), repo_rank_relation()),
        ("ab_trials".to_owned(), ab_trials_relation()),
    ])
}

fn daily_metrics_relation() -> RelationMeta {
    RelationMeta {
        name: "daily_metrics".to_owned(),
        grain: vec!["day".to_owned(), "repo".to_owned()],
        fields: BTreeMap::from([
            meta_field(
                "day",
                "CalendarDay",
                "day",
                Some(TemporalRole::EventTime),
                MeasureLaw::NonAdditive,
                &[],
            ),
            meta_field(
                "repo",
                "RepositoryId",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            meta_field(
                "views",
                "ViewCount",
                "count",
                None,
                MeasureLaw::Sum,
                &["day", "repo"],
            ),
            meta_field(
                "clones",
                "CloneCount",
                "count",
                None,
                MeasureLaw::Sum,
                &["day", "repo"],
            ),
            meta_field(
                "category",
                "CategoryCode",
                "code",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
        ]),
    }
}

fn repo_rank_relation() -> RelationMeta {
    RelationMeta {
        name: "repo_rank".to_owned(),
        grain: vec!["repo".to_owned()],
        fields: BTreeMap::from([
            meta_field(
                "repo",
                "RepositoryId",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            meta_field(
                "views",
                "ViewCount",
                "count",
                None,
                MeasureLaw::Sum,
                &["repo"],
            ),
            meta_field("tag", "TagCode", "code", None, MeasureLaw::NonAdditive, &[]),
        ]),
    }
}

fn ab_trials_relation() -> RelationMeta {
    RelationMeta {
        name: "ab_trials".to_owned(),
        grain: vec!["cohort".to_owned(), "trial_id".to_owned()],
        fields: BTreeMap::from([
            meta_field(
                "cohort",
                "CohortId",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            meta_field(
                "trial_id",
                "TrialId",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            meta_field(
                "grp",
                "GroupBucket",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            meta_field(
                "success",
                "SuccessCount",
                "count",
                None,
                MeasureLaw::Sum,
                &["cohort", "trial_id", "grp"],
            ),
        ]),
    }
}

fn small_world_field_types() -> BTreeMap<(String, String), SemanticType> {
    BTreeMap::from([
        (
            ("daily_metrics".to_owned(), "day".to_owned()),
            SemanticType::String,
        ),
        (
            ("daily_metrics".to_owned(), "repo".to_owned()),
            SemanticType::String,
        ),
        (
            ("daily_metrics".to_owned(), "views".to_owned()),
            SemanticType::ExactInt,
        ),
        (
            ("daily_metrics".to_owned(), "clones".to_owned()),
            SemanticType::ExactInt,
        ),
        (
            ("daily_metrics".to_owned(), "category".to_owned()),
            SemanticType::String,
        ),
        (
            ("repo_rank".to_owned(), "repo".to_owned()),
            SemanticType::String,
        ),
        (
            ("repo_rank".to_owned(), "views".to_owned()),
            SemanticType::ExactInt,
        ),
        (
            ("repo_rank".to_owned(), "tag".to_owned()),
            SemanticType::String,
        ),
        (
            ("ab_trials".to_owned(), "cohort".to_owned()),
            SemanticType::String,
        ),
        (
            ("ab_trials".to_owned(), "trial_id".to_owned()),
            SemanticType::String,
        ),
        (
            ("ab_trials".to_owned(), "grp".to_owned()),
            SemanticType::String,
        ),
        (
            ("ab_trials".to_owned(), "success".to_owned()),
            SemanticType::ExactInt,
        ),
    ])
}

fn typed_fields_for_relation(relation: &str) -> Result<Vec<TypedFieldRef>, String> {
    match relation {
        "daily_metrics" => Ok(vec![
            tfield("category", SemanticType::String, "code", None),
            tfield("clones", SemanticType::ExactInt, "count", None),
            tfield(
                "day",
                SemanticType::String,
                "day",
                Some(TemporalRole::EventTime),
            ),
            tfield("repo", SemanticType::String, "id", None),
            tfield("views", SemanticType::ExactInt, "count", None),
        ]),
        "repo_rank" => Ok(vec![
            tfield("repo", SemanticType::String, "id", None),
            tfield("tag", SemanticType::String, "code", None),
            tfield("views", SemanticType::ExactInt, "count", None),
        ]),
        "ab_trials" => Ok(vec![
            tfield("cohort", SemanticType::String, "id", None),
            tfield("grp", SemanticType::String, "id", None),
            tfield("success", SemanticType::ExactInt, "count", None),
            tfield("trial_id", SemanticType::String, "id", None),
        ]),
        other => Err(format!("unknown small-world relation {other:?}")),
    }
}

fn tfield(
    id: &str,
    semantic_type: SemanticType,
    unit: &str,
    temporal_role: Option<TemporalRole>,
) -> TypedFieldRef {
    TypedFieldRef {
        field_id: id.to_owned(),
        semantic_type,
        unit: Some(unit.to_owned()),
        currency: None,
        temporal_role,
    }
}

fn meta_field(
    id: &str,
    qk: &str,
    unit: &str,
    temporal_role: Option<TemporalRole>,
    law: MeasureLaw,
    additive_across: &[&str],
) -> (String, FieldMeta) {
    (
        id.to_owned(),
        FieldMeta {
            field_id: id.to_owned(),
            quantity_kind: qk.to_owned(),
            unit: unit.to_owned(),
            currency: None,
            temporal_role,
            law,
            additive_across: additive_across.iter().copied().map(str::to_owned).collect(),
        },
    )
}

pub(crate) fn daily_row(
    day: &str,
    repo: &str,
    views: i128,
    clones: Option<i128>,
    ev: &str,
) -> OracleRow {
    OracleRow {
        fields: BTreeMap::from([
            (
                "day".to_owned(),
                OracleValue::String {
                    value: day.to_owned(),
                },
            ),
            (
                "repo".to_owned(),
                OracleValue::String {
                    value: repo.to_owned(),
                },
            ),
            ("views".to_owned(), OracleValue::Int { value: views }),
            (
                "clones".to_owned(),
                clones.map_or(OracleValue::Null, |v| OracleValue::Int { value: v }),
            ),
            (
                "category".to_owned(),
                OracleValue::String {
                    value: "oss".to_owned(),
                },
            ),
        ]),
        evidence_refs: vec![ev.to_owned()],
    }
}

pub(crate) fn rank_row(repo: &str, views: i128, tag: &str, ev: &str) -> OracleRow {
    OracleRow {
        fields: BTreeMap::from([
            (
                "repo".to_owned(),
                OracleValue::String {
                    value: repo.to_owned(),
                },
            ),
            ("views".to_owned(), OracleValue::Int { value: views }),
            (
                "tag".to_owned(),
                OracleValue::String {
                    value: tag.to_owned(),
                },
            ),
        ]),
        evidence_refs: vec![ev.to_owned()],
    }
}

pub(crate) fn trial_row(
    cohort: &str,
    trial_id: &str,
    grp: &str,
    success: Option<i128>,
    ev: &str,
) -> OracleRow {
    OracleRow {
        fields: BTreeMap::from([
            (
                "cohort".to_owned(),
                OracleValue::String {
                    value: cohort.to_owned(),
                },
            ),
            (
                "trial_id".to_owned(),
                OracleValue::String {
                    value: trial_id.to_owned(),
                },
            ),
            (
                "grp".to_owned(),
                OracleValue::String {
                    value: grp.to_owned(),
                },
            ),
            (
                "success".to_owned(),
                success.map_or(OracleValue::Null, |v| OracleValue::Int { value: v }),
            ),
        ]),
        evidence_refs: vec![ev.to_owned()],
    }
}

pub(crate) fn make_cohort(
    segment_id: &str,
    cohort_val: &str,
    partial_sum: Option<&str>,
    non_null_count: &str,
    row_count: &str,
    ev: &str,
) -> Result<SufficientStatsCohort, String> {
    let ps = match partial_sum {
        Some(s) => Some(ExactPartialSum::ExactInt {
            value: ExactInt::parse(s).map_err(|e| e.to_string())?,
        }),
        None => None,
    };
    let stat = CohortMeasureStat::ExactSumAndCount {
        partial_sum: ps,
        non_null_count: Some(ExactInt::parse(non_null_count).map_err(|e| e.to_string())?),
        unit: "count".to_owned(),
        currency: None,
    };
    Ok(SufficientStatsCohort {
        format: SUFFICIENT_STATS_COHORT_DOMAIN.to_owned(),
        segment_id: segment_id.to_owned(),
        relation: "ab_trials".to_owned(),
        layer: Layer::Silver,
        domain: cohort_domain(cohort_val),
        disjointness: CohortDisjointness::ProvenDisjointDomain,
        groups: vec![CohortGroupStats {
            group_keys: BTreeMap::new(),
            row_count: ExactInt::parse(row_count).map_err(|e| e.to_string())?,
            field_stats: BTreeMap::from([("success".to_owned(), stat)]),
        }],
        cohort_evidence_refs: vec![ev.to_owned()],
    })
}

pub(crate) fn unrestricted_domain() -> PopulationDomain {
    PopulationDomain {
        equalities: Vec::new(),
        key_sets: Vec::new(),
        intervals: Vec::new(),
        null_constraints: Vec::new(),
        temporal_role: None,
        unrestricted: true,
    }
}

pub(crate) fn ken_day_domain(repo: &str, lo: &str, hi: &str) -> PopulationDomain {
    PopulationDomain {
        equalities: vec![FieldEquality {
            field_id: "repo".to_owned(),
            value: CanonicalValue::String(repo.to_owned()),
        }],
        key_sets: Vec::new(),
        intervals: vec![FieldInterval {
            field_id: "day".to_owned(),
            lower_inclusive: Some(CanonicalValue::String(lo.to_owned())),
            upper_exclusive: Some(CanonicalValue::String(hi.to_owned())),
        }],
        null_constraints: Vec::new(),
        temporal_role: Some(TemporalRole::EventTime),
        unrestricted: false,
    }
}

pub(crate) fn repo_eq_domain(repo: &str) -> PopulationDomain {
    PopulationDomain {
        equalities: Vec::new(),
        key_sets: vec![FieldKeySet {
            field_id: "repo".to_owned(),
            values: vec![CanonicalValue::String(repo.to_owned())],
        }],
        intervals: Vec::new(),
        null_constraints: Vec::new(),
        temporal_role: None,
        unrestricted: false,
    }
}

pub(crate) fn cohort_domain(cohort: &str) -> PopulationDomain {
    PopulationDomain {
        equalities: vec![FieldEquality {
            field_id: "cohort".to_owned(),
            value: CanonicalValue::String(cohort.to_owned()),
        }],
        key_sets: Vec::new(),
        intervals: Vec::new(),
        null_constraints: Vec::new(),
        temporal_role: None,
        unrestricted: false,
    }
}

pub(crate) fn event_day_axis() -> TemporalAxis {
    TemporalAxis {
        field_id: "day".to_owned(),
        temporal_role: TemporalRole::EventTime,
    }
}

fn scan_node(name: &str) -> QueryNode {
    QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: name.to_owned(),
            schema_digest: None,
        },
    }
}

fn field_expr(id: &str, ty: SemanticType) -> Expr {
    Expr::Field {
        field_id: id.to_owned(),
        semantic_type: ty,
    }
}

fn eq_str(col: &str, val: &str) -> Expr {
    cmp_str(CompareOp::Eq, col, val)
}

fn cmp_str(cmp: CompareOp, col: &str, val: &str) -> Expr {
    Expr::Compare {
        cmp,
        left: Box::new(field_expr(col, SemanticType::String)),
        right: Box::new(Expr::Literal {
            value: LiteralValue::String(val.to_owned()),
        }),
    }
}

fn cmp_int(cmp: CompareOp, col: &str, val: i64) -> Expr {
    Expr::Compare {
        cmp,
        left: Box::new(field_expr(col, SemanticType::ExactInt)),
        right: Box::new(Expr::Literal {
            value: LiteralValue::ExactInt(val.to_string()),
        }),
    }
}

fn default_metadata(case_id: &str) -> ExecutionMetadata {
    ExecutionMetadata {
        invocation_id: format!("inv-{case_id}"),
        physical_plan_id: "phys-f10".to_owned(),
        elapsed_ms: 1,
        cache_hit: false,
    }
}

fn oracle_row_to_segment_row(row: &OracleRow) -> Result<SegmentRow, String> {
    let mut values = BTreeMap::new();
    for (k, v) in &row.fields {
        let cv = match v {
            OracleValue::Null => CanonicalValue::Null,
            OracleValue::Bool { value } => CanonicalValue::Bool(*value),
            OracleValue::String { value } => CanonicalValue::String(value.clone()),
            OracleValue::Int { value } => CanonicalValue::ExactInt(
                ExactInt::parse(&value.to_string()).map_err(|e| e.to_string())?,
            ),
            OracleValue::Rational { num, den } => CanonicalValue::ExactRational(
                ken_canon::ExactRational::from_i128(*num, *den).map_err(|e| e.to_string())?,
            ),
            OracleValue::Binary64Bits { bits } => {
                CanonicalValue::Binary64Finite(f64::from_bits(*bits))
            }
        };
        values.insert(k.clone(), cv);
    }
    Ok(SegmentRow { values })
}

fn collect_declared_footprint_fields(
    footprint: &EvidenceFootprint,
    selected_alt_id: &str,
) -> BTreeSet<String> {
    let Some(alt) = footprint
        .alternatives
        .iter()
        .find(|a| a.alternative_id == selected_alt_id)
    else {
        return BTreeSet::new();
    };
    let id_set: BTreeSet<&str> = alt.requirement_ids.iter().map(String::as_str).collect();
    footprint
        .requirements
        .iter()
        .filter(|r| id_set.contains(r.id.as_str()))
        .flat_map(|r| r.fields.iter().map(|f| f.field_id.clone()))
        .collect()
}

fn collect_admitted_domains(
    footprint: &EvidenceFootprint,
    selected_alt_id: &str,
) -> Vec<PopulationDomain> {
    let Some(alt) = footprint
        .alternatives
        .iter()
        .find(|a| a.alternative_id == selected_alt_id)
    else {
        return Vec::new();
    };
    let id_set: BTreeSet<&str> = alt.requirement_ids.iter().map(String::as_str).collect();
    footprint
        .requirements
        .iter()
        .filter(|r| id_set.contains(r.id.as_str()))
        .map(|r| r.domain.clone())
        .collect()
}

pub(crate) fn collect_query_base_fields(node: &QueryNode) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let _ = collect_node_fields_inner(node, &mut out);
    out
}

fn collect_node_fields_inner(
    node: &QueryNode,
    out: &mut BTreeSet<String>,
) -> Option<BTreeMap<String, BTreeSet<String>>> {
    match node {
        QueryNode::Scan { .. } => None,
        QueryNode::Filter { input, predicate } => {
            let env = collect_node_fields_inner(input, out);
            collect_expr_fields(predicate, env.as_ref(), out);
            env
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let child_env = collect_node_fields_inner(input, out);
            let mut next_env = BTreeMap::new();
            for k in keys {
                let mut deps = BTreeSet::new();
                collect_expr_fields(&k.expr, child_env.as_ref(), &mut deps);
                out.extend(deps.iter().cloned());
                next_env.insert(k.alias.clone(), deps);
            }
            for m in measures {
                let mut deps = BTreeSet::new();
                if let Some(e) = &m.expr {
                    collect_expr_fields(e, child_env.as_ref(), &mut deps);
                }
                out.extend(deps.iter().cloned());
                next_env.insert(m.alias.clone(), deps);
            }
            Some(next_env)
        }
        QueryNode::Project { input, fields } => {
            let child_env = collect_node_fields_inner(input, out);
            let mut next_env = BTreeMap::new();
            for f in fields {
                let mut deps = BTreeSet::new();
                collect_expr_fields(&f.expr, child_env.as_ref(), &mut deps);
                out.extend(deps.iter().cloned());
                next_env.insert(f.alias.clone(), deps);
            }
            Some(next_env)
        }
        QueryNode::Sort { input, keys } => {
            let env = collect_node_fields_inner(input, out);
            for k in keys {
                collect_expr_fields(&k.expr, env.as_ref(), out);
            }
            env
        }
        QueryNode::Limit { input, .. } => collect_node_fields_inner(input, out),
    }
}

fn collect_expr_fields(
    expr: &Expr,
    env: Option<&BTreeMap<String, BTreeSet<String>>>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Field { field_id, .. } => {
            if let Some(alias_map) = env {
                if let Some(base_deps) = alias_map.get(field_id) {
                    out.extend(base_deps.iter().cloned());
                } else {
                    out.insert(field_id.clone());
                }
            } else {
                out.insert(field_id.clone());
            }
        }
        Expr::AggregateRef { alias, .. } => {
            if let Some(alias_map) = env
                && let Some(base_deps) = alias_map.get(alias)
            {
                out.extend(base_deps.iter().cloned());
            }
        }
        Expr::Literal { .. } => {}
        Expr::Compare { left, right, .. } => {
            collect_expr_fields(left, env, out);
            collect_expr_fields(right, env, out);
        }
        Expr::Boolean { args, .. } => {
            for a in args {
                collect_expr_fields(a, env, out);
            }
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            collect_expr_fields(input, env, out);
        }
        Expr::In { input, values, .. } => {
            collect_expr_fields(input, env, out);
            for v in values {
                collect_expr_fields(v, env, out);
            }
        }
    }
}

fn build_failure_record(case: &SmallWorldCase, reason: String) -> F10FailureRecord {
    F10FailureRecord {
        seed: case.seed,
        case_id: case.case_id.clone(),
        original_history_len: case.complete_history.len(),
        minimized_history_len: case.complete_history.len(),
        minimized_history: case.complete_history.clone(),
        requested_observations: case.requested_observations.clone(),
        first_differing_dependency: reason,
        shrink_iterations: 0,
        reproduced: false,
    }
}

fn minimize_case_failure(
    env: &F10WorldEnv,
    case: &SmallWorldCase,
    raw_fail: F10FailureRecord,
) -> F10FailureRecord {
    let extra_completions: Vec<(String, Vec<OracleRow>)> = case
        .completions
        .iter()
        .map(|(label, comp_rows)| {
            let mut remaining_base = case.complete_history.clone();
            let mut extras = Vec::new();
            for row in comp_rows {
                if let Some(pos) = remaining_base.iter().position(|b| b == row) {
                    remaining_base.remove(pos);
                } else {
                    extras.push(row.clone());
                }
            }
            (label.clone(), extras)
        })
        .collect();

    let resync_cohort_flags: Vec<bool> = case
        .segments
        .iter()
        .map(|seg| {
            seg.cohort.as_ref().is_some_and(|orig| {
                recompute_ab_trials_cohort(seg, &case.complete_history)
                    .is_some_and(|rebuilt| rebuilt == *orig)
            })
        })
        .collect();

    minimize_f10_failure(
        case.seed,
        &case.case_id,
        &case.complete_history,
        &case.requested_observations,
        DEFAULT_CORPUS_SHRINK_ITERATIONS,
        |candidate| {
            let mut shrunk = case.clone();
            shrunk.complete_history = candidate.to_vec();
            shrunk.completions = extra_completions
                .iter()
                .map(|(label, extras)| {
                    let mut rows = candidate.to_vec();
                    rows.extend(extras.iter().cloned());
                    (label.clone(), rows)
                })
                .collect();
            if candidate != case.complete_history.as_slice() {
                for (seg, &should_sync) in shrunk.segments.iter_mut().zip(&resync_cohort_flags) {
                    if should_sync && let Some(rebuilt) = recompute_ab_trials_cohort(seg, candidate)
                    {
                        seg.cohort = Some(rebuilt);
                    }
                }
            }
            run_small_world_case_raw(env, &shrunk)
                .ok()
                .and_then(|outcome| outcome.failure)
                .map(|fail| fail.first_differing_dependency)
        },
    )
    .unwrap_or(F10FailureRecord {
        shrink_iterations: 1,
        reproduced: false,
        ..raw_fail
    })
}

fn recompute_ab_trials_cohort(
    seg: &SmallWorldSegment,
    rows: &[OracleRow],
) -> Option<SufficientStatsCohort> {
    if seg.relation != "ab_trials" {
        return None;
    }
    let orig = seg.cohort.as_ref()?;
    let cohort_val = seg
        .domain
        .equalities
        .iter()
        .find(|e| e.field_id == "cohort")
        .and_then(|e| match &e.value {
            CanonicalValue::String(s) => Some(s.as_str()),
            _ => None,
        })?;
    let ev = orig.cohort_evidence_refs.first().map(String::as_str)?;
    let mut row_count = 0usize;
    let mut non_null_count = 0usize;
    let mut sum: i128 = 0;
    for row in rows {
        if !independent_oracle_row_matches_domain(row, &seg.domain) {
            continue;
        }
        row_count = row_count.saturating_add(1);
        if let Some(OracleValue::Int { value }) = row.fields.get("success") {
            non_null_count = non_null_count.saturating_add(1);
            sum = sum.checked_add(*value)?;
        }
    }
    let partial_sum = (non_null_count > 0).then(|| sum.to_string());
    make_cohort(
        &seg.segment_id,
        cohort_val,
        partial_sum.as_deref(),
        &non_null_count.to_string(),
        &row_count.to_string(),
        ev,
    )
    .ok()
}

fn to_ken_history_assertions(assertions: &[OracleAssertion]) -> Vec<Assertion> {
    assertions
        .iter()
        .map(|a| {
            let kind = match &a.kind {
                OracleAssertionKind::Assert { fields } => {
                    let mut map = serde_json::Map::new();
                    for (k, v) in fields {
                        let jv = match v {
                            OracleValue::Null => serde_json::Value::Null,
                            OracleValue::Bool { value } => serde_json::Value::Bool(*value),
                            OracleValue::String { value } => {
                                serde_json::Value::String(value.clone())
                            }
                            OracleValue::Int { value } => {
                                serde_json::Value::String(value.to_string())
                            }
                            OracleValue::Rational { num, den } => {
                                serde_json::Value::String(format!("{num}/{den}"))
                            }
                            OracleValue::Binary64Bits { bits } => json!(f64::from_bits(*bits)),
                        };
                        map.insert(k.clone(), jv);
                    }
                    AssertionKind::Assert {
                        payload: serde_json::Value::Object(map),
                    }
                }
                OracleAssertionKind::Tombstone => AssertionKind::Tombstone,
                OracleAssertionKind::Retract {
                    target_run,
                    target_seq,
                } => AssertionKind::Retract {
                    target: AssertionId::new(target_run.clone(), *target_seq),
                },
            };
            Assertion {
                id: AssertionId::new(a.run.clone(), a.seq),
                fact_id: a.fact_id.clone(),
                kind,
                effective_at: a.effective_at,
                observed_at: a.observed_at,
                evidence_sha256: a.evidence_ref.clone(),
            }
        })
        .collect()
}

fn build_complete_source_inventory(
    relation: &str,
    cut_digest: &str,
    facts: &[(&str, &[(&str, u64)])],
) -> SourceHistoryInventory {
    let roles = [
        SourceHistoryRole::Considered,
        SourceHistoryRole::Winning,
        SourceHistoryRole::Excluded,
        SourceHistoryRole::Retracted,
        SourceHistoryRole::Tombstoned,
    ];
    let mut entries = Vec::new();
    for (fact_id, refs) in facts {
        let assertion_ids: Vec<NativeAssertionRef> = refs
            .iter()
            .map(|(r, s)| NativeAssertionRef {
                run: (*r).to_owned(),
                seq: *s,
            })
            .collect();
        for role in roles {
            entries.push(SourceRoleEntry {
                fact_id: (*fact_id).to_owned(),
                role,
                state: SourceRoleCoverageState::Complete,
                assertion_ids: if matches!(
                    role,
                    SourceHistoryRole::Considered | SourceHistoryRole::Winning
                ) {
                    assertion_ids.clone()
                } else {
                    Vec::new()
                },
            });
        }
    }
    SourceHistoryInventory {
        relation: relation.to_owned(),
        cut_digest: cut_digest.to_owned(),
        entries,
    }
}

/// Helper exposed for negative controls to obtain a canonical F03 footprint for a query.
pub(crate) fn derive_canonical_footprint_for_control(
    env: &F10WorldEnv,
    ir: &QueryIr,
    obs: &[ObservationKind],
) -> Result<EvidenceFootprint, String> {
    let subject = env.subject(CUT_BASE, NumericProfile::ExactV1)?;
    let mut req = FootprintRequest::query(&subject, &env.catalog, obs.to_vec());
    req.field_types.clone_from(&env.field_types);
    let norm = solve_query_demand(ir, &req, &DomainBudget::DEFAULT).map_err(|e| e.to_string())?;
    Ok(norm.footprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_query_base_fields_resolves_projected_and_grouped_aliases() -> Result<(), String> {
        // Oracle: CR-19 — aliases introduced by Project/Group must resolve to their base
        // inputs rather than being reported as missing base fields.
        let alias_ir = parse_sql_to_ir("SELECT repo AS project FROM repo_rank ORDER BY project")
            .map_err(|e| e.to_string())?;
        assert_eq!(
            collect_query_base_fields(&alias_ir.root),
            BTreeSet::from(["repo".to_owned()])
        );

        let group_alias_ir = parse_sql_to_ir(
            "SELECT repo AS r, SUM(views) AS total_views FROM daily_metrics \
             GROUP BY repo ORDER BY total_views DESC",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            collect_query_base_fields(&group_alias_ir.root),
            BTreeSet::from(["repo".to_owned(), "views".to_owned()])
        );
        Ok(())
    }

    fn build_footprint_omitting_day_2(
        env: &F10WorldEnv,
        ir: &QueryIr,
        obs: &[ObservationKind],
        selected_alt_id: &str,
    ) -> Result<EvidenceFootprint, String> {
        let mut bad_fp = derive_canonical_footprint_for_control(env, ir, obs)?;
        if let Some(first_req) = bad_fp.requirements.first_mut() {
            let mut day3_req = first_req.clone();
            first_req.domain = ken_day_domain("flyingrobots/ken", "2026-01-01", "2026-01-02");
            day3_req.id = format!("{}-day3", first_req.id);
            day3_req.domain = ken_day_domain("flyingrobots/ken", "2026-01-03", "2026-01-04");
            let day3_id = day3_req.id.clone();
            bad_fp.requirements.push(day3_req);
            if let Some(alt) = bad_fp
                .alternatives
                .iter_mut()
                .find(|a| a.alternative_id == selected_alt_id)
            {
                alt.requirement_ids.push(day3_id);
            }
        }
        Ok(bad_fp)
    }

    fn admit_test_case(
        env: &F10WorldEnv,
        case: &SmallWorldCase,
    ) -> Result<(ken_compiler::CheckedExecutionContext, CheckedAuthorization), String> {
        let subject = env.subject(CUT_BASE, NumericProfile::ExactV1)?;
        let auth = F10WorldEnv::authorization(&case.relation);
        let eval_time = UtcTimestamp::parse(EVAL_TIME).map_err(|e| e.to_string())?;
        let (manifest, claim_inputs, row_store, _) =
            env.build_manifest_and_stores(&subject, &case.complete_history, &case.segments)?;
        let empty_disjoint = BTreeSet::new();
        let req = CheckedAdmissionRequest {
            ir: &case.ir,
            operation: OperationKind::Query,
            requested_observations: &case.requested_observations,
            subject: &subject,
            catalog: &env.catalog,
            catalog_pair: &env.pair,
            field_types: &env.field_types,
            manifest: &manifest,
            claim_inputs: &claim_inputs,
            trust_snapshot: &env.trust_snapshot,
            authorization: &auth,
            evaluation_time: eval_time,
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &empty_disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &env.solver_config,
        };
        let CheckedAdmissionOutcome::Admitted(checked) = admit_checked_query_with_rewrite(
            &req,
            SufficientStatsRewritePolicy::Disabled,
            &env.verifier,
            &row_store,
        ) else {
            return Err("setup case must admit".to_owned());
        };
        Ok((*checked, auth))
    }

    #[test]
    fn domain_and_trace_containment_catches_omitted_zero_valued_qualifying_row()
    -> Result<(), String> {
        // Oracle: CR-17 — Values-only SUM over 3 days with a zero-valued middle day must
        // fail trace containment when the footprint omits day 2, even though filtered
        // re-execution produces the same SUM.
        let env = F10WorldEnv::new()?;
        let ir = parse_sql_to_ir(
            "SELECT repo, SUM(views) AS views FROM daily_metrics \
             WHERE repo = 'flyingrobots/ken' AND day >= '2026-01-01' AND day < '2026-01-04' \
             GROUP BY repo",
        )
        .map_err(|e| e.to_string())?;
        let obs = vec![ObservationKind::Values];
        let history = vec![
            daily_row("2026-01-01", "flyingrobots/ken", 240, Some(10), "ev-d1"),
            daily_row("2026-01-02", "flyingrobots/ken", 0, Some(0), "ev-d2-zero"),
            daily_row("2026-01-03", "flyingrobots/ken", 70, Some(2), "ev-d3"),
            daily_row("2026-01-02", "flyingrobots/echo", 999, Some(5), "ev-other"),
        ];
        let case = SmallWorldCase {
            case_id: "test_omitted_zero_row".to_owned(),
            seed: 0,
            relation: "daily_metrics".to_owned(),
            ir: ir.clone(),
            requested_observations: obs.clone(),
            rewrite_policy: SufficientStatsRewritePolicy::Disabled,
            complete_history: history.clone(),
            segments: vec![day_range_seg(
                "seg-ken-3d",
                "flyingrobots/ken",
                "2026-01-01",
                "2026-01-04",
            )],
            completions: Vec::new(),
            expected: ExpectedAdmission::MustAdmit,
        };
        let (checked, auth) = admit_test_case(&env, &case)?;
        let bad_fp =
            build_footprint_omitting_day_2(&env, &ir, &obs, checked.selected_alternative_id())?;

        let exec_rows: Vec<Row> = history
            .iter()
            .map(OracleRow::to_exec_row)
            .collect::<Result<Vec<_>, _>>()?;
        let mut mem = InMemoryCutProvider::new();
        mem.insert(CUT_BASE, "daily_metrics", exec_rows.clone());
        let tracer = TracingCutProvider::new(mem);
        let dispatch_time = UtcTimestamp::parse(DISPATCH_TIME).map_err(|e| e.to_string())?;
        let contracts = CheckedDispatchContracts {
            provider_kind: PROVIDER_KIND,
            namespace: NAMESPACE,
            active_cut_digest: CUT_BASE,
            resolver_version: RESOLVER_VERSION,
            catalog_pair: &env.pair,
            trust_snapshot_digest: &env.trust_digest,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            authorization: &auth,
            dispatch_time,
        };
        let exec_ctx = ExecContext::with_scopes(["daily_metrics"]);
        let _ = execute_checked(
            &CheckedDispatchRequest {
                checked: &checked,
                ir: &ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget: ExactBudget::default(),
                metadata: default_metadata("zero-row-scan"),
            },
            &tracer,
        )
        .map_err(|e| e.to_string())?;
        let OracleEvalOutcome::Deterministic(oracle_rows) =
            evaluate_oracle_query(&ir, &history, &obs)?
        else {
            return Err("oracle must be deterministic".to_owned());
        };

        let outcome = verify_domain_and_trace_containment(
            &case,
            &checked,
            &bad_fp,
            &contracts,
            &exec_ctx,
            default_metadata("zero-row-verify"),
            &exec_rows,
            &oracle_rows,
            &tracer,
        )?;
        let fail = outcome
            .failure
            .ok_or("expected omitted zero-valued day-2 row to fail row-trace containment")?;
        assert!(
            fail.first_differing_dependency.contains("2026-01-02"),
            "failure must identify omitted day 2026-01-02, got: {}",
            fail.first_differing_dependency
        );
        Ok(())
    }

    #[test]
    fn verify_and_convert_resolved_cut_rejects_stale_winner_with_same_row_count()
    -> Result<(), String> {
        // Oracle: CR-18 — a resolver that retains alpha=15 after retraction still returns
        // 2 rows; full payload/winner/evidence comparison must reject it.
        let env = F10WorldEnv::new()?;
        let (baseline_assertions, retracted_assertions) = build_runner_up_retraction_assertions();
        let retracted_oracle = resolve_oracle_history(&retracted_assertions)?;
        // Simulate a buggy production resolver that still returns baseline's 2 rows (alpha=15)!
        let stale_kh =
            resolve_assertions(CUT_BASE, &to_ken_history_assertions(&baseline_assertions))
                .map_err(|e| e.to_string())?;
        assert_eq!(stale_kh.rows.len(), retracted_oracle.silver_rows.len());

        let Err(err) = verify_and_convert_resolved_cut(
            "retracted",
            "repo_rank",
            &env.field_types,
            &stale_kh,
            &retracted_oracle,
        ) else {
            return Err(
                "stale resolver output retaining alpha=15 with same count must be rejected"
                    .to_owned(),
            );
        };
        assert!(
            err.contains("fact-alpha"),
            "mismatch diagnostic must identify fact-alpha, got: {err}"
        );

        // Positive control: real retracted resolution matches and returns production rows.
        let real_kh =
            resolve_assertions(CUT_AFTER, &to_ken_history_assertions(&retracted_assertions))
                .map_err(|e| e.to_string())?;
        let prod_rows = verify_and_convert_resolved_cut(
            "retracted",
            "repo_rank",
            &env.field_types,
            &real_kh,
            &retracted_oracle,
        )?;
        assert_eq!(prod_rows, retracted_oracle.silver_rows);
        Ok(())
    }
}
